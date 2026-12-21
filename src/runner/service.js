import { createHash, randomUUID } from "node:crypto";
import { readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";

import {
  AgentBoundaryError,
  CATALOG_VALIDATED_MODEL,
  CODEX_APP_SERVER_PROCESS,
  CODEX_STORAGE_IDENTITY,
  OUTPUT_EXHAUSTED_DISPOSITION,
  PROVIDER_REGISTRY,
  STRUCTURED_OUTPUT_FAILURE_CLASS,
  reviewTransportDiagnostic,
  terminalAdapterDiagnostic,
} from "../agents/index.js";
import {
  ClarificationError,
  createClarificationService,
} from "../clarifications/index.js";
import {
  assertProjectConfigurationProtected,
  inspectFinalizationFile,
  DEFAULT_ARTIFACT_ROOT,
  loadProjectConfiguration,
  loadRunnerConfiguration,
  PROJECT_CONFIG_FILENAME,
  resolvePipelineConfiguration,
  resolvePipelineSettings,
} from "../config/index.js";
import { createGitService } from "../git/index.js";
import {
  createRunStore,
  getPipeline as registeredPipeline,
  migratePipelineState,
  resolveStopBoundary,
} from "../pipeline-registry.js";
import {
  assertOwnedLaunchAvailable,
  createOwnershipDiagnostic,
  inspectOwnedSessionProcesses,
  ownershipDiagnosticFrom,
  terminateOwnedProcess,
} from "../platform/index.js";
import {
  createWorkspaceService,
  describeSnapshotRace,
  describeSnapshotRaceDetail,
  markSnapshotRaceTurnResult,
  observeSnapshotRace,
  SNAPSHOT_RACE_CODE,
  workspaceChangePause,
  WorkspaceSafetyError,
} from "../workspace/index.js";
import { createRuntimeAdmission } from "../runtime/index.js";
import {
  COMPLETED_REPORT_RETIREMENT_ACTIVITY,
  deepFreeze,
  isTerminalForOperatorStop,
  matchesObservedInactivityExpiry,
  normalizeRunMigration,
  projectObservations,
  projectStorageCustody,
  RunStoreError,
  RUN_STATE_SCHEMA_VERSION,
  runRuntimeCompatibility,
} from "../state/index.js";
import {
  createTrustedValidationService,
  trustedValidationFailureEvidence,
} from "../trusted-validation/index.js";

import {
  assertNonEmptyString,
  isRecord,
  normalizeCreateOptions,
  normalizeInputSubmission,
  normalizeResumeInput,
  normalizeRunInput,
  orderedInputAnswers,
  rejectUnknownFields,
  RunnerError,
} from "./input.js";
import { createDispositionPolicy } from "./dispositions.js";
import { createModelCatalogRecovery } from "./model-catalog.js";
import { createAuthenticationPolicy } from "./authentication.js";
import { createInactivityCoordinator } from "./inactivity.js";
import { persistHeldWritableLoss } from "./observations.js";
import { createAvailabilityCoordinator } from "./availability.js";
import {
  pipelineForRun as resolvePipelineForRun,
  preparePipelineMigration,
} from "./migration.js";
import {
  bindWorkspace,
  captureWorkspacePreparation,
  declareWorkspacePreparation,
  directorySafety,
  inspectBoundWorkspace,
  publishOutputDirectory,
  selectWorkspacePreparation,
  verifyBoundWorkspacePaths,
  workspaceSelection,
} from "./workspace.js";
import { inspectTrustedRequirements } from "./trusted-requirements.js";
import {
  PLAN_PROGRESS_PUBLICATION_CODE,
  createPlanProgressPublisher,
} from "./plan-progress.js";
import { createSetupRuntime } from "./setup.js";
import {
  createStopMonitor,
  hasPendingCertificate,
  hasSubmittedClarificationDrift,
  reconcileOperatorStop,
  restoreOperatorPause,
  retainsTerminalFailure,
  retainsWritableLoss,
  settleCertifiedCheckpoint,
  stopPending,
  stopSettlement,
} from "./stops.js";
import {
  defaultAdapters,
  assertWorkspaceReadiness,
  capabilityAuthorityFingerprint,
  probeRequiredRoles,
  roleAccess,
  roleAdapters,
  validateSourceRoles,
} from "./roles.js";

const RUNNER_OPTION_FIELDS = new Set([
  "runtimeAdmission",
  "inactivityTimers",
  "availabilityClock",
  "availabilityWait",
  "adapters",
  "clarifications",
  "git",
  "workspace",
  "getPipeline",
  "inspectSessionProcesses",
  "launchCapabilityCheck",
  "loadConfiguration",
  "onActivity",
  "providers",
  "runStore",
  "trustedValidation",
]);

function fileHash(content) {
  return createHash("sha256").update(content).digest("hex");
}

async function inputFile(path, { optional = false, workspace, taskPath } = {}) {
  let content;
  try {
    content = workspace
      ? await workspace.readFile({ path, projectPath: taskPath, optional })
      : await readFile(path, "utf8");
  } catch (cause) {
    if (optional && cause?.code === "ENOENT") {
      return null;
    }
    throw cause;
  }
  return content === null
    ? null
    : Object.freeze({ path, content, hash: fileHash(content) });
}

async function readInputs(
  pipeline,
  taskPath,
  directoryWorkspace,
  { workspace, settings, projectPath, stateRoot } = {},
) {
  const extra =
    pipeline.resolveTaskInputs?.({ settings, projectPath, taskPath }) ?? {};
  const inputs = Object.fromEntries(
    await Promise.all(
      Object.entries(extra).map(async ([name, definition]) => [
        name,
        await inputFile(definition.path, {
          optional: definition.optional,
          workspace,
          taskPath: dirname(definition.path),
        }),
      ]),
    ),
  );
  // Static directory inputs are protected by the frozen workspace binding.
  // Only dynamic declarations contribute this supplemental input hash.
  // Deferred workspaces already froze the selection before capture. Re-reading
  // task content here cannot select another preparation on resume.
  const selection =
    pipeline.resolveWorkspace && pipeline.workspace?.preparation !== "deferred"
      ? await workspaceSelection(
          pipeline,
          {
            settingOverrides: settings ?? {},
            projectPath,
            taskPath,
          },
          workspace,
        )
      : undefined;
  if (
    selection &&
    (selection.inputPaths?.length ?? 0) + (selection.sourcePaths?.length ?? 0) >
      0
  ) {
    const snapshot = await workspace.snapshotInputs({
      paths: [
        ...(selection.inputPaths ?? []),
        ...(selection.sourcePaths ?? []),
      ],
      stateRoot: resolve(stateRoot),
    });
    inputs.declaredInputsHash = fileHash(
      JSON.stringify({
        bindings: snapshot.bindings,
        entries: snapshot.entries,
      }),
    );
  }
  return Object.freeze({
    ...inputs,
    ...Object.fromEntries(
      await Promise.all(
        Object.entries(pipeline.taskInputs).map(async ([name, definition]) => [
          name,
          await inputFile(join(taskPath, definition.filename), {
            optional: definition.optional,
            workspace: directoryWorkspace,
            taskPath,
          }),
        ]),
      ),
    ),
  });
}

async function writePlan(taskPath, options) {
  const expectedPath = join(taskPath, "plan.md");
  if (
    !isRecord(options) ||
    options.artifactRoot !== taskPath ||
    options.path !== expectedPath ||
    typeof options.content !== "string"
  ) {
    throw new RunnerError("Plan write is outside the task boundary.", {
      code: "ERR_UNSAFE_PLAN_WRITE",
    });
  }
  const temporaryPath = join(taskPath, `.plan-${randomUUID()}.tmp`);
  try {
    await writeFile(temporaryPath, options.content, {
      encoding: "utf8",
      flag: "wx",
      mode: 0o600,
    });
    await rename(temporaryPath, expectedPath);
  } finally {
    await rm(temporaryPath, { force: true });
  }
  return expectedPath;
}

export function pipelineRequiresWorktreeLease(pipelineId, workspace) {
  return (
    (workspace ?? registeredPipeline(pipelineId)?.workspace)?.lease ===
    "exclusive"
  );
}

const retainedResourceFailures = new WeakSet();

function markResourceRetained(cause) {
  if (!(cause instanceof Error)) return;
  retainedResourceFailures.add(cause);
  // Existing pipeline consumers still accept the marker on their own errors.
  try {
    if (Object.isExtensible(cause)) cause.executionResourceRetained = true;
  } catch {}
}

function isResourceOwnershipFailure(cause) {
  return (
    retainedResourceFailures.has(cause) ||
    cause?.executionResourceRetained === true ||
    cause?.code === "ERR_EXECUTION_RESOURCE_UNVERIFIABLE"
  );
}

const unverifiedCustodyBoundaries = new WeakSet();
const unconfirmedConfigurationRefusals = new WeakSet();

function configurationRefusalUnconfirmed(cause) {
  const error = new RunnerError(
    "Configuration guard outcome could not be confirmed. The active turn remains recoverable.",
    { code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED", cause },
  );
  unconfirmedConfigurationRefusals.add(error);
  return error;
}

function isUnconfirmedExecutionReceipt(cause) {
  return (
    unconfirmedConfigurationRefusals.has(cause) ||
    (cause instanceof RunStoreError &&
      cause.code === "ERR_EXECUTION_RECEIPT_UNPUBLISHED")
  );
}

function isExecutionOwnershipFailure(cause) {
  return (
    unverifiedCustodyBoundaries.has(cause) ||
    isUnconfirmedExecutionReceipt(cause) ||
    isResourceOwnershipFailure(cause) ||
    [
      "ERR_EXECUTION_PROCESS_ACTIVE",
      "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    ].includes(cause?.code)
  );
}

function retainedScratchFailure({ code, failure }) {
  const { availabilityReason, disposition, ...terminal } = failure;
  return new AgentBoundaryError(
    code === "ERR_CODEX_STRUCTURED_OUTPUT"
      ? { code, failureClass: STRUCTURED_OUTPUT_FAILURE_CLASS }
      : { code },
    { ...terminal, retry: "terminal" },
  );
}

function assertRetainedScratchRetryAllowed(run, failure) {
  if (failure != null && failure.restatement === undefined && !stopPending(run))
    throw new RunnerError("The retained writable attempt cannot be retried.", {
      code: "ERR_RETAINED_SCRATCH_RETRY_BLOCKED",
      cause: retainedScratchFailure(failure),
    });
}

export function createRunner(options = {}) {
  rejectUnknownFields(options, RUNNER_OPTION_FIELDS, "runnerOptions");
  const providers = options.providers ?? PROVIDER_REGISTRY;
  if (
    !isRecord(providers) ||
    !Array.isArray(providers.ids) ||
    !Array.isArray(providers.sourceSessionIds) ||
    typeof providers.get !== "function" ||
    typeof providers.createAdapters !== "function" ||
    typeof providers.supportsClientAttribution !== "function" ||
    typeof providers.validateExecutionOptions !== "function" ||
    typeof providers.supportsSourceSessionFork !== "function" ||
    typeof providers.classifyFailure !== "function" ||
    typeof providers.isDiagnosticClass !== "function"
  ) {
    throw new RunnerError("Runner services are invalid.", {
      code: "ERR_INVALID_RUNNER_OPTIONS",
    });
  }
  const adapters = options.adapters;
  const clarifications = options.clarifications ?? createClarificationService();
  const git = options.git ?? createGitService();
  const workspace = options.workspace ?? createWorkspaceService();
  const getPipeline = options.getPipeline ?? registeredPipeline;
  const pipelineForRun = (run, pipeline, settings) =>
    resolvePipelineForRun(
      run,
      pipeline ?? getPipeline(run.pipelineId),
      settings,
    );
  const requiresLease = (run) =>
    run.workspace?.lease === "exclusive" ||
    (run.workspace == null &&
      getPipeline(run.pipelineId)?.workspace?.lease === "exclusive");
  const leasePath = (run) =>
    run.workspacePreparation?.leasePath ??
    run.workspace?.leasePath ??
    run.projectPath;
  const publishPlanProgress = createPlanProgressPublisher({ git });
  const inspectSessionProcesses =
    options.inspectSessionProcesses ?? inspectOwnedSessionProcesses;
  const { launchCapabilityCheck } = options;
  const loadConfiguration =
    options.loadConfiguration ?? (() => loadRunnerConfiguration(providers));
  const onActivity = options.onActivity ?? (async () => {});
  const runStore = options.runStore ?? createRunStore({ resolveStopBoundary });
  const runtimeAdmission =
    options.runtimeAdmission ?? createRuntimeAdmission({ runStore });
  const trustedValidation =
    options.trustedValidation ??
    createTrustedValidationService({ git, workspace });
  // Stop recovery must reuse the exact in-process reservation; failed
  // reconciliation keeps its handle for same-owner retry and its durable
  // lease for safe reclamation after owner loss.
  const heldWorktreeLeases = new Map();
  const heldInfrastructureLeases = new Map();
  const retainedRunLeases = new Map();
  // The execution lease outlives the stop monitor and can discover a later stop
  // during release. A new execution owner cannot inherit unpublished proof.
  const heldWritableLosses = new WeakMap();
  const heldScratch = new WeakMap();
  // Frozen receipts must be compared with native readiness observed during
  // the current operation, never during an earlier one. Production adapters
  // and their probe memos therefore live only as long as one run lease.
  const operationAdapters = new WeakMap();
  if (
    (adapters !== undefined && !isRecord(adapters)) ||
    !isRecord(clarifications) ||
    !isRecord(git) ||
    !isRecord(workspace) ||
    typeof getPipeline !== "function" ||
    typeof inspectSessionProcesses !== "function" ||
    (launchCapabilityCheck !== undefined &&
      typeof launchCapabilityCheck !== "function") ||
    typeof loadConfiguration !== "function" ||
    typeof onActivity !== "function" ||
    (options.inactivityTimers !== undefined &&
      (!isRecord(options.inactivityTimers) ||
        typeof options.inactivityTimers.setTimeout !== "function" ||
        typeof options.inactivityTimers.clearTimeout !== "function")) ||
    (options.availabilityClock !== undefined &&
      typeof options.availabilityClock !== "function") ||
    (options.availabilityWait !== undefined &&
      typeof options.availabilityWait !== "function") ||
    !isRecord(runStore) ||
    !isRecord(runtimeAdmission) ||
    typeof runtimeAdmission.withAdmission !== "function" ||
    !isRecord(trustedValidation) ||
    typeof trustedValidation.preflight !== "function" ||
    typeof trustedValidation.execute !== "function"
  ) {
    throw new RunnerError("Runner services are invalid.", {
      code: "ERR_INVALID_RUNNER_OPTIONS",
    });
  }

  async function assertLaunchCapability() {
    assertOwnedLaunchAvailable();
    await launchCapabilityCheck?.();
  }

  function validateClientAttribution(run) {
    const unsupportedBackend = Object.values(run.roles)
      .map(({ backend }) => backend)
      .find(
        (backend) =>
          !providers.supportsClientAttribution(backend, run.clientAttribution),
      );
    if (unsupportedBackend !== undefined) {
      throw new RunnerError(
        `Client attribution is not supported by active backend: ${unsupportedBackend}.`,
        { code: "ERR_UNSUPPORTED_CLIENT_ATTRIBUTION" },
      );
    }
  }

  function adaptersFor(run, lease) {
    validateClientAttribution(run);
    if (adapters !== undefined) return adapters;
    let selected =
      lease === undefined ? undefined : operationAdapters.get(lease);
    if (selected === undefined) {
      selected = defaultAdapters(run.clientAttribution, providers);
      if (lease !== undefined) operationAdapters.set(lease, selected);
    }
    return selected;
  }

  async function publish(activity, run, { progress = true } = {}) {
    const pipeline = getPipeline(run.pipelineId);
    // Derived output cannot interrupt stop reconciliation. Regenerate after
    // durable settlement; consumed effects also defer publication below.
    if (progress && !stopPending(run))
      await publishPlanProgress(
        run,
        pipeline.projections.planProgress?.(run) ?? null,
      );
    if (activity === undefined || activity === null) {
      return;
    }
    await onActivity(
      Object.freeze({
        runId: run.runId,
        revision: run.revision,
        recordedAt: run.updatedAt,
        ...activity,
        ...(run.workspacePreparation == null
          ? {}
          : { workspacePreparation: { status: "pending" } }),
        ...(pipeline.projections.planProgress === undefined
          ? {}
          : {
              refinementProgress: deepFreeze(
                pipeline.projections.status(run).refinementProgress,
              ),
            }),
      }),
    );
  }

  async function guardProjectConfiguration(run, proofInspection) {
    const directory =
      run.workspacePreparation != null || run.workspace?.kind === "directory";
    await assertProjectConfigurationProtected({
      inspectPath:
        proofInspection ??
        ((input) => (directory ? workspace : git).inspectPath(input)),
      workspaceKind: directory ? "directory" : "git",
      projectPath: run.projectPath,
      protection: run.projectConfigurationProtection,
    });
  }

  function isNonResumable(run) {
    return (
      retainsTerminalFailure(run) ||
      getPipeline(run.pipelineId)?.workflow.nonResumableStates?.includes(
        run.pipelineState.workflowState,
      ) === true
    );
  }

  // A pipeline-owned workspace blocker stays authoritative, even beneath an
  // operator stop, so later drift cannot replace its diagnosis.
  function retainsWorkspaceBlocker(run, pause) {
    return (
      getPipeline(run.pipelineId)?.retainsWorkspaceBlocker?.(pause) === true
    );
  }

  function recordsConfigurationRefusal(run) {
    return (
      run.activeTurn !== null &&
      run.projectConfigurationProtection != null &&
      getPipeline(run.pipelineId)?.settlesConsumedAttempt?.(run) === true
    );
  }

  async function recoverConfigurationRefusal(lease, run) {
    if (!recordsConfigurationRefusal(run)) return run;
    try {
      return (await runStore.recoverConfigurationRefusal(lease)) ?? run;
    } catch (cause) {
      throw configurationRefusalUnconfirmed(cause);
    }
  }

  // Open custody before inspecting. A lost outcome cannot be inferred from a
  // later clean read, but a newly observed refusal can resolve that custody.
  async function checkProjectConfiguration(lease, run) {
    const recordsRefusal = recordsConfigurationRefusal(run);
    let guard;
    try {
      if (recordsRefusal)
        guard = await runStore.beginConfigurationGuard(lease, run.activeTurn);
      try {
        await guardProjectConfiguration(run);
      } catch (failure) {
        if (failure?.code !== "ERR_PROJECT_CONFIGURATION_CHANGED")
          throw failure;
        if (!recordsRefusal) return { run, failure };
        const intent = await runStore.prepareConfigurationRefusal(
          lease,
          run.activeTurn,
        );
        run = await runStore.recordConfigurationRefusal(lease, intent);
        return { run, failure };
      }
      if (guard != null) await runStore.finishConfigurationGuard(lease, guard);
      return { run, failure: null };
    } catch (cause) {
      if (!recordsRefusal) throw cause;
      throw configurationRefusalUnconfirmed(cause);
    }
  }

  function inventoryCheckpoint(pipeline, run) {
    return (
      hasPendingCertificate(pipeline, run) ||
      (pipeline?.certifiedSettlement !== undefined &&
        retainsWorkspaceBlocker(
          run,
          run.pause?.operatorResume?.pause ?? run.pause,
        ))
    );
  }

  // Verify identity and confinement before certifying or changing the
  // checkpoint. Byte drift alone leaves its evidence and recovery route intact.
  async function verifyInventoryWorkspace(run, lease) {
    if (
      run.preparation != null ||
      run.executionProcess !== null ||
      run.executionResource !== null ||
      heldScratch.has(lease)
    )
      throw new RunnerError(
        "Certified settlement requires retired execution custody.",
        { code: "ERR_EXECUTION_PROCESS_ACTIVE" },
      );
    try {
      if (requiresLease(run))
        await runStore.assertWorkspaceLease(
          lease,
          heldWorktreeLeases.get(run.runId)?.lease,
          leasePath(run),
        );
      await validatePersistedBoundary(run, {
        frozenContent: false,
        verifyDeclarations: true,
      });
      if (run.workspace?.kind !== "directory") {
        const expected =
          run.pipelineState.repositoryBaseline.worktreeFingerprint;
        if (
          expected === undefined ||
          (await git.worktreeFingerprint(run.projectPath)) !== expected
        )
          throw new RunnerError("Certified Git worktree identity changed.", {
            code: "ERR_RUN_PATH_CHANGED",
          });
      }
    } catch (cause) {
      if (cause instanceof Error) unverifiedCustodyBoundaries.add(cause);
      throw cause;
    }
  }

  async function settleInventoryCheckpoint(run, lease, dispatch = null) {
    await verifyInventoryWorkspace(run, lease);
    const { pipeline, run: compatible } = pipelineForRun(run, undefined, {
      allowMigration: true,
    });
    if (requiresRunMigration(run, compatible))
      run = await migrateCompatibleRun(lease, pipeline, compatible, {
        progress: false,
      });
    if (hasPendingCertificate(pipeline, run))
      return settleCertifiedCheckpoint({
        pipeline,
        lease,
        runStore,
        publish,
        dispatch,
      });

    return runStore.settleCheckpoint(
      lease,
      (latest) => {
        const patch =
          latest.pause.reason === "operator_paused"
            ? restoreOperatorPause(latest)
            : {
                pipelineState: latest.pipelineState,
                pause: latest.pause,
                activeTurn: null,
              };
        return stopSettlement(latest, patch, {
          actor: "runner",
          phase: "stop",
          kind: "resumed",
          message: "Operator pause resumed at its preserved checkpoint.",
        });
      },
      { validate: pipeline.workflow.validateRun, dispatch },
    );
  }

  function retainsRestatementStop(run) {
    return getPipeline(run.pipelineId)?.retainsRestatementStop?.(run) === true;
  }

  async function pauseForProjectConfiguration(run, lease) {
    if (inventoryCheckpoint(getPipeline(run.pipelineId), run)) return run;
    const savedPause = run.pause?.operatorResume?.pause ?? run.pause;
    // The common snapshot-race contract can give configuration precedence.
    if (
      isNonResumable(run) ||
      retainsWorkspaceBlocker(run, savedPause) ||
      run.pause?.reason === "project_configuration_changed" ||
      (run.pause?.reason === "workspace_changed" &&
        run.pause.snapshotRace === undefined) ||
      retainsRestatementStop(run) ||
      retainsWritableLoss(getPipeline(run.pipelineId), run)
    )
      return run;
    const activity = {
      actor: "runner",
      phase: "configuration",
      kind: "changed",
      message: "Resolved project configuration changed; execution stopped.",
    };
    const next = await runStore.transitionRun(
      lease,
      {
        pipelineState: {
          ...run.pipelineState,
          workflowState: "WAITING_FOR_USER",
        },
        pause: {
          reason: "project_configuration_changed",
          code: "ERR_PROJECT_CONFIGURATION_CHANGED",
          ...(savedPause?.snapshotRace !== undefined
            ? { snapshotRace: savedPause.snapshotRace }
            : {}),
        },
        activeTurn: null,
      },
      { activity },
    );
    await publish(activity, next);
    return next;
  }

  // Persist the pipeline's retryable pause for a refused derived publication at
  // the inspected checkpoint. A stop accepted meanwhile keeps its precedence.
  async function pauseForProgressPublication(pipeline, run, lease, failure) {
    const patch = pipeline.progressPublicationPause(run);
    if (patch === null) throw failure;
    const activity = {
      actor: "runner",
      phase: "plan-progress",
      kind: "publication-refused",
      message:
        "Plan progress publication failed; execution paused at its checkpoint.",
    };
    let next;
    try {
      next = await runStore.transitionRun(
        lease,
        patch,
        { activity, expectedRevision: run.revision },
        { validate: pipeline.workflow.validateRun },
      );
    } catch (cause) {
      if (
        cause?.code === "ERR_STOP_RECONCILIATION_REQUIRED" ||
        cause?.code === "ERR_RUN_REVISION_CHANGED"
      )
        return { stopRace: cause };
      throw cause;
    }
    // The refused artifact stays untouched until an operator resume.
    await publish(activity, next, { progress: false });
    return { run: next };
  }

  async function pauseForEarlyBoundaryRace(
    run,
    lease,
    cause,
    { configurationFailure = null, onRecoveryStage = () => {} } = {},
  ) {
    if (
      lease === undefined ||
      run.workspace?.kind !== "directory" ||
      run.pipelineState.planKind !== "custom" ||
      cause?.code !== SNAPSHOT_RACE_CODE
    )
      return null;
    const settle = async (current) => {
      if (
        isNonResumable(current) ||
        ["DONE", "FAILED", "CANCELED"].includes(
          current.pipelineState.workflowState,
        )
      )
        return null;
      const ownership = heldWorktreeLeases.get(current.runId);
      await runStore.assertWorkspaceLease(
        lease,
        ownership?.lease,
        leasePath(current),
      );
      const reconcileRace = () =>
        reconcilePendingStop(lease, current.runId, {
          boundaryFailure: cause,
          configurationFailure,
          onRecoveryStage,
        });
      const retainExecutionCustody =
        current.preparation != null ||
        current.executionProcess !== null ||
        current.executionResource !== null ||
        heldScratch.has(lease);
      if (heldWritableLosses.has(lease) || heldScratch.has(lease)) {
        if (stopPending(current)) return reconcileRace();
        await verifyCustodyBoundary(current, lease);
        current = await retirePreparation(current, lease, onRecoveryStage);
        current = await retireRecordedCustody(current, lease, onRecoveryStage);
        current = await confirmHeldWritableLoss(lease, current);
        if (stopPending(current)) return reconcileRace();
        return pauseForWorkspaceDrift(current, lease, cause, {
          configurationFailure,
        });
      }
      if (stopPending(current) && !retainExecutionCustody)
        return reconcileRace();
      // Verified configuration drift governs; the race labels stay secondary.
      const blocked = await pauseForWorkspaceDrift(current, lease, cause, {
        retainExecutionCustody,
        configurationFailure,
      });
      if (!retainExecutionCustody) return blocked;
      // Stop reconciliation retires custody before any pipeline migration.
      if (stopPending(blocked)) return reconcileRace();
      await verifyCustodyBoundary(blocked, lease);
      let recovered = blocked;
      if (recovered.preparation != null) {
        // Preparation custody binds its issued envelope and journal prefix.
        // Retire it under that contract before any pipeline migration.
        recovered = await retirePreparation(recovered, lease, onRecoveryStage);
        if (
          recovered.executionProcess === null &&
          recovered.executionResource === null
        )
          return recovered;
      }
      recovered = await retireRecordedCustody(
        recovered,
        lease,
        onRecoveryStage,
      );
      // A predecessor migrates through its ordinary owner once all recorded
      // custody has been retired.
      const { pipeline, run: compatible } = pipelineForRun(
        recovered,
        undefined,
        { allowMigration: true },
      );
      if (requiresRunMigration(recovered, compatible))
        recovered = await migrateCompatibleRun(lease, pipeline, compatible);
      // The saved blocker limits execution to attempt accounting recovery.
      return execute(pipeline, recovered, lease, null, true, null, {
        onRecoveryStage,
        configurationFailure,
      });
    };
    return heldWorktreeLeases.has(run.runId)
      ? settle(await runStore.loadRun(run.runId))
      : withStopReconciliationLease(run, settle, lease, {
          requireWorkspaceLease: true,
        });
  }

  async function retirePreparation(run, lease, onRecoveryStage) {
    if (run.preparation == null) return run;
    onRecoveryStage("process-recovery");
    return runStore.recoverPreparation(lease, (owner, inspect) =>
      terminateOwnedProcess(owner.pid, inspect, { inspectSessionProcesses }),
    );
  }

  // Retire recorded process and storage custody under the saved checkpoint
  // before any field-changing migration.
  async function retireRecordedCustody(run, lease, onRecoveryStage) {
    let recovered = run;
    if (recovered.executionProcess !== null) {
      onRecoveryStage("process-recovery");
      const owner = await runStore.inspectExecutionProcess(recovered.runId);
      await terminateOwnedProcess(
        owner.pid,
        () => runStore.inspectExecutionProcess(recovered.runId),
        { inspectSessionProcesses },
      );
      noteScratchRetirement(lease, recovered);
      recovered = await runStore.recordExecutionProcess(lease, null);
    }
    onRecoveryStage("resource-recovery");
    return cleanupExecutionResource(recovered, lease);
  }

  async function pauseForWorkspaceDrift(
    run,
    lease,
    cause,
    { retainExecutionCustody = false, configurationFailure = null } = {},
  ) {
    const custom = run.pipelineState.planKind === "custom";
    const retained = run.pause?.operatorResume?.pause ?? run.pause;
    const pipeline = getPipeline(run.pipelineId);
    if (inventoryCheckpoint(pipeline, run)) {
      if (retainExecutionCustody || cause?.code !== "ERR_WORKSPACE_DRIFT")
        throw cause;
      return hasPendingCertificate(pipeline, run) || stopPending(run)
        ? settleInventoryCheckpoint(run, lease)
        : run;
    }
    if (
      retainsWorkspaceBlocker(run, retained) ||
      retained?.reason === "workspace_changed" ||
      (custom &&
        ["project_configuration_changed", "validation_policy_blocked"].includes(
          retained?.reason,
        ))
    )
      return run;
    const race = custom ? describeSnapshotRace(cause) : null;
    const pause =
      configurationFailure !== null
        ? {
            reason: "project_configuration_changed",
            code: "ERR_PROJECT_CONFIGURATION_CHANGED",
            ...(race === null ? {} : { snapshotRace: race.snapshotRace }),
          }
        : custom
          ? workspaceChangePause(cause)
          : { reason: "workspace_changed", code: "ERR_WORKSPACE_DRIFT" };
    const activity = {
      actor: "runner",
      phase: "workspace",
      kind: custom && !pause.workspaceDriftVerified ? "blocked" : "changed",
      message:
        race?.message ??
        (custom && !pause.workspaceDriftVerified
          ? "Workspace verification blocked execution. The cause is unknown."
          : "Frozen workspace inputs or controls changed; execution stopped."),
    };
    let settlementActivity = activity;
    const next = custom
      ? await runStore.settleCheckpoint(
          lease,
          (latest) => {
            // The operator can accept a stop against this exact checkpoint
            // while the execution and workspace leases remain held.
            if (
              latest.revision !== run.revision &&
              !(
                stopPending(latest) &&
                latest.stopRequest.checkpoint.revision === run.revision
              )
            )
              throw new RunnerError(
                "Run changed before workspace settlement.",
                { code: "ERR_RUN_REVISION_CHANGED" },
              );
            // Custody and a predecessor envelope keep the saved checkpoint's
            // contract. Their owners migrate it after the blocker is durable.
            const compatible =
              retainExecutionCustody ||
              latest.schemaVersion !== RUN_STATE_SCHEMA_VERSION ||
              latest.pipelineStateVersion === 52
                ? latest
                : pipelineForRun(latest, undefined, { allowMigration: true })
                    .run;
            const retainedPause =
              latest.pause?.reason === "operator_paused" && !stopPending(latest)
                ? {
                    ...latest.pause,
                    operatorResume: {
                      workflowState: "WAITING_FOR_USER",
                      pause,
                      activeTurn: null,
                    },
                  }
                : pause;
            const patch = {
              pipelineState: {
                ...compatible.pipelineState,
                workflowState: "WAITING_FOR_USER",
              },
              pause: retainedPause,
              activeTurn: null,
            };
            const settlement = retainExecutionCustody
              ? { patch, activity }
              : stopSettlement(latest, patch, activity);
            settlementActivity = settlement.activity;
            return {
              ...settlement,
              pipelineStateVersion:
                compatible.pipelineStateVersion === latest.pipelineStateVersion
                  ? undefined
                  : compatible.pipelineStateVersion,
            };
          },
          {
            validate: (next) =>
              pipelineForRun(next, undefined, { allowMigration: true }),
            retainExecutionCustody,
          },
        )
      : await runStore.transitionRun(
          lease,
          {
            pipelineState: {
              ...run.pipelineState,
              workflowState: "WAITING_FOR_USER",
            },
            pause,
            activeTurn: null,
          },
          { activity },
        );
    await publish(settlementActivity, next);
    return next;
  }

  async function pauseForSubmittedInitTranscriptDrift(
    pipeline,
    run,
    lease,
    cause,
  ) {
    if (pipeline.id !== "init") return null;
    const edit = run.pipelineState.pendingEdit;
    const request = run.pause?.inputRequest;
    if (
      run.pipelineState.workflowState !== "WAITING_FOR_USER" ||
      !(
        cause instanceof WorkspaceSafetyError ||
        cause?.cause instanceof WorkspaceSafetyError
      ) ||
      edit == null ||
      request?.id !== edit.id ||
      request.artifactPath !== edit.transcriptPath ||
      run.pause.inputResponse?.requestId !== edit.id
    )
      return null;
    const ownership = heldWorktreeLeases.get(run.runId);
    await runStore.assertWorkspaceLease(
      lease,
      ownership?.lease,
      leasePath(run),
    );
    try {
      const isolatedPathChanged = await workspace.hasFileIsolationDrift({
        path: edit.transcriptPath,
        projectPath: edit.artifactRoot,
      });
      if (!isolatedPathChanged) return null;
    } catch (inspectionFailure) {
      if (inspectionFailure instanceof WorkspaceSafetyError) return null;
      throw inspectionFailure;
    }
    const activity = {
      actor: "runner",
      phase: "clarification",
      kind: "changed",
      message: "The submitted clarification transcript is no longer isolated.",
    };
    let settlementActivity;
    const next = await runStore.settleCheckpoint(
      lease,
      (latest) => {
        const settlement = stopSettlement(
          latest,
          {
            pipelineState: latest.pipelineState,
            pause: {
              reason: "workspace_changed",
              code: "ERR_CLARIFICATIONS_CHANGED",
              resumeState: latest.pause.resumeState,
              inputRequest: latest.pause.inputRequest,
              inputResponse: latest.pause.inputResponse,
            },
            activeTurn: null,
          },
          activity,
        );
        settlementActivity = settlement.activity;
        return settlement;
      },
      { validate: pipeline.workflow.validateRun },
    );
    await publish(settlementActivity, next);
    return next;
  }

  async function pauseForInspectionFailure(
    pipeline,
    run,
    lease,
    cause,
    phase = "recovery",
  ) {
    if (pipeline.inspectionFailure?.(run, cause, phase) == null) return null;
    const activity = {
      actor: "runner",
      phase: "inspection",
      kind: "blocked",
      message:
        "Complete init inspection failed; inspect the saved diagnosis before continuing.",
    };
    const settle = async () => {
      const ownership = heldWorktreeLeases.get(run.runId);
      if (ownership === undefined || ownership.projectPath !== leasePath(run))
        throw new RunnerError(
          "Inspection settlement requires canonical ownership.",
          {
            code: "ERR_INVALID_WORKTREE_LEASE",
          },
        );
      await runStore.assertWorkspaceLease(
        lease,
        ownership.lease,
        ownership.projectPath,
      );
      let settlementActivity;
      const next = await runStore.settleCheckpoint(
        lease,
        (latest) => {
          const patch = pipeline.inspectionFailure(latest, cause, phase);
          if (patch == null) throw cause;
          const settlement = stopSettlement(latest, patch, activity);
          settlementActivity = settlement.activity;
          return settlement;
        },
        { validate: pipeline.workflow.validateRun },
      );
      await publish(settlementActivity, next);
      return next;
    };
    return heldWorktreeLeases.has(run.runId)
      ? settle()
      : withStopReconciliationLease(run, settle, lease);
  }

  function frozenFinalizationPaths(run) {
    const state = run.pipelineState;
    const guidance = state?.finalizationGuidance;
    const selected = guidance?.skillPath;
    const infrastructure =
      run.projectConfigurationProtection?.infrastructureRoot;
    const labels = new Set([
      ...(state?.validationInfrastructure ?? []),
      ...(state?.finalizationResult?.validationInfrastructure ?? []),
    ]);
    labels.delete(selected);
    const paths = [...labels].map((path) => resolve(run.projectPath, path));
    if (typeof selected === "string") {
      paths.push(
        guidance.selection === "file" && guidance.configuredPolicy !== "auto"
          ? resolve(
              infrastructure ?? run.projectPath,
              guidance.configuredPolicy,
            )
          : resolve(run.projectPath, selected),
      );
    }
    return paths;
  }

  function storageForbiddenPaths(run, includeFinalization = false) {
    const base = [
      run.projectPath,
      run.taskPath,
      runStore.rootPath,
      run.projectConfigurationProtection?.infrastructureRoot,
      ...(includeFinalization ? frozenFinalizationPaths(run) : []),
    ].filter((path) => typeof path === "string");
    if (run.workspace?.policy == null) return [...new Set(base)];
    // Relative inspection exclusions are already protected by the workspace root.
    const roots = [
      ...new Set(
        [
          ...base,
          ...Object.entries(run.workspace.policy).flatMap(([field, value]) =>
            field !== "inspectionPaths" && Array.isArray(value) ? value : [],
          ),
        ].filter(
          (path) =>
            typeof path === "string" &&
            isAbsolute(path) &&
            resolve(path) === path,
        ),
      ),
    ];
    if (includeFinalization) return roots;
    return roots.filter(
      (path) =>
        !roots.some((root) => {
          if (root === path) return false;
          const name = relative(root, path);
          return (
            !isAbsolute(name) && name !== ".." && !name.startsWith(`..${sep}`)
          );
        }),
    );
  }

  async function recordAdapterCleanupPending(run, lease) {
    if (
      run.executionResource === null ||
      run.preparation != null ||
      run.executionProcess !== null ||
      stopPending(run)
    )
      return;
    const activity = {
      actor: "runner",
      phase: "environment",
      kind: "cleanup-pending",
      message:
        "Agent environment_cleanup remains pending before checkpoint acceptance.",
    };
    const next = await runStore.transitionRun(
      lease,
      {},
      { activity, expectedRevision: run.revision },
    );
    await publish(activity, next);
  }

  function codexCustodyFailure(cause) {
    return new RunnerError("Codex writable-attempt storage custody is held.", {
      code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
      cause,
    });
  }

  async function recordAdapterStorageCustody(
    lease,
    runId,
    role,
    resource,
    operation,
  ) {
    if (operation.kind === "intent") {
      if (heldScratch.has(lease)) throw codexCustodyFailure();
      heldScratch.set(lease, { id: resource.id, cleanup: operation.cleanup });
    }
    const result = await runStore.recordStorageCustody(
      lease,
      heldWorktreeLeases.get(runId)?.lease,
      resource,
      operation.kind === "clear"
        ? { ...operation, writableLoss: heldWritableLosses.get(lease)?.proof }
        : operation,
      role,
    );
    if (operation.kind === "clear") heldScratch.delete(lease);
    return result;
  }

  function noteScratchRetirement(lease, run) {
    const held = heldScratch.get(lease);
    if (held !== undefined && run.executionResource?.id === held.id)
      held.retired = true;
  }

  function inspectDirectoryCleanup(run, options) {
    const { kind: _kind, ...declarations } = run.workspace.policy;
    // Deleted inputs still contribute their paths and discovered controls.
    return workspace.inspect({
      ...declarations,
      inputPaths: [],
      sourcePaths: [],
      configurationPaths: [],
      artifactPaths: [
        ...declarations.artifactPaths,
        ...declarations.inputPaths,
        ...declarations.sourcePaths,
        ...declarations.configurationPaths,
      ],
      ...options,
    });
  }

  async function inspectGitCleanup(run, reacquisition) {
    const result = await workspace.inspectControls({
      workspacePath: run.projectPath,
      paths: [
        run.taskPath,
        run.projectConfigurationProtection?.infrastructureRoot,
      ].filter((path) => typeof path === "string"),
      stateRoot: runStore.rootPath,
      reacquisition,
    });
    const gitPath = join(run.projectPath, ".git");
    const entries = new Map(result.evidence.entries);
    if (
      entries.get(`probe:${gitPath}`)?.kind !== "directory" &&
      !entries.has(`pointer:${gitPath}`)
    )
      throw new WorkspaceSafetyError("Git control route is unavailable.");
    return result;
  }

  async function cleanupExecutionResource(run, lease, absence = null) {
    const held = heldScratch.get(lease);
    const resource = run.executionResource;
    if (
      resource?.commandIdentity === CODEX_STORAGE_IDENTITY ||
      held !== undefined
    ) {
      const owner = PROVIDER_REGISTRY.list().find(
        ({ resources }) => resources?.identity === CODEX_STORAGE_IDENTITY,
      );
      const selected = providers.get(owner.id)?.resources;
      if (
        selected?.identity !== CODEX_STORAGE_IDENTITY ||
        selected.recover !== owner.resources.recover ||
        run.preparation != null ||
        run.executionProcess !== null
      )
        throw codexCustodyFailure();
      try {
        if (
          held !== undefined &&
          (resource === null || resource.id === held.id)
        ) {
          await held.cleanup(held.retired === true);
          return await runStore.loadRun(run.runId);
        }
        await selected.recover();
      } catch (cause) {
        throw codexCustodyFailure(cause);
      }
      throw codexCustodyFailure();
    }
    if (resource === null) return run;
    const owner = providers.ids
      .map((id) => providers.get(id).resources)
      .find((owner) => owner?.identity === resource.commandIdentity);
    const adapterRecovery = owner?.recover;
    const recover = adapterRecovery ?? trustedValidation.recoverResources;
    if (
      run.preparation != null ||
      run.executionProcess !== null ||
      typeof recover !== "function"
    ) {
      throw new RunnerError(
        "Execution storage cleanup requires verified process retirement.",
        {
          ownershipDiagnostic: createOwnershipDiagnostic(
            "trusted-resource-custody",
          ),
          code: "ERR_TRUSTED_VALIDATION_RESOURCE_UNVERIFIABLE",
        },
      );
    }
    const assessAbsence =
      absence !== null &&
      resource.provenance !== undefined &&
      typeof owner?.reconcileAbsence === "function";
    try {
      const forbiddenPaths = storageForbiddenPaths(run);
      let directoryInspection;
      if (assessAbsence) {
        const candidate = await runStore.assessVolatileAbsence(lease, absence);
        let outcome;
        if (candidate?.kind === "candidate") {
          const inspect = async (reacquisition) => {
            if (run.workspace?.kind !== "directory")
              return inspectGitCleanup(run, reacquisition);
            const inspection = await inspectDirectoryCleanup(run, {
              reacquisition,
            });
            directoryInspection ??= inspection;
            return {
              controlPaths: inspection.controlPaths,
              evidence: inspection.controlEvidence,
            };
          };
          outcome = await owner.reconcileAbsence({
            resource: candidate.resource,
            storageForbiddenPaths: forbiddenPaths,
            sampleControls: () => inspect(null),
            replayControls: inspect,
            verifyControlRoutes: workspace.verifyControlRoutesSync,
            commit: (confirm) =>
              runStore.clearAbsentExecutionResource(
                lease,
                { ...candidate, dispatch: absence.dispatch },
                confirm,
              ),
          });
        }
        run = await runStore.loadRun(run.runId);
        if (stopPending(run) || run.executionResource === null) return run;
        if (candidate?.kind === "candidate" && outcome !== "present")
          throw new RunnerError(
            "Execution storage absence could not be reconciled.",
            { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
          );
      }
      if (
        adapterRecovery !== undefined &&
        run.workspace?.kind === "directory"
      ) {
        const inspection =
          directoryInspection ?? (await inspectDirectoryCleanup(run));
        forbiddenPaths.push(...inspection.controlPaths);
        if (assessAbsence) {
          run = await runStore.loadRun(run.runId);
          if (stopPending(run)) return run;
        }
      }
      await recover({
        resource: run.executionResource,
        projectPath: run.projectPath,
        workspacePolicy: run.workspace?.policy ?? undefined,
        storageForbiddenPaths: forbiddenPaths,
        onResource: (value) => runStore.recordExecutionResource(lease, value),
      });
    } catch (cause) {
      const current = assessAbsence ? await runStore.loadRun(run.runId) : null;
      if (current !== null && stopPending(current)) return current;
      // A consumed restatement must be able to retry cleanup with the same
      // lease if retirement is still unconfirmed.
      if (
        cause instanceof Error &&
        getPipeline(run.pipelineId)?.settlesConsumedAttempt?.(run) === true
      )
        markResourceRetained(cause);
      if (adapterRecovery !== undefined) {
        try {
          await recordAdapterCleanupPending(
            current ?? (await runStore.loadRun(run.runId)),
            lease,
          );
        } catch {
          // A stop can acquire the mutation lock between the read and append.
          if (assessAbsence) {
            const latest = await runStore.loadRun(run.runId);
            if (stopPending(latest)) return latest;
          }
        }
      }
      throw cause;
    }
    return runStore.loadRun(run.runId);
  }

  // An opted-in precheck labels its own failures. Stop and configuration
  // rechecks around its single bound retry keep their routes.
  async function assertClarificationResources(
    run,
    request,
    { reacquisition, onControlRefusal } = {},
  ) {
    if (reacquisition === undefined)
      return checkClarificationResources(
        run,
        request,
        undefined,
        onControlRefusal,
      );
    let rechecking = false;
    try {
      await checkClarificationResources(run, request, async () => {
        rechecking = true;
        await reacquisition.beforeRetry();
        rechecking = false;
      });
    } catch (cause) {
      if (!rechecking && cause !== null && typeof cause === "object")
        cause.clarificationCheck =
          {
            listing_race: "control_listing_race_repeated",
            binding_changed: "control_binding_changed",
          }[workspace.classifyControlFailure(cause)] ??
          {
            ERR_UNSAFE_CLARIFICATION_PATH: "protected_overlap",
            ERR_REPOSITORY_ARTIFACT_NOT_IGNORED: "transcript_not_ignored",
          }[cause.code] ??
          "control_inspection";
      throw cause;
    }
    // A stop accepted during either traversal prevents the guarded use.
    await reacquisition.beforeUse();
  }

  async function checkClarificationResources(
    run,
    request,
    beforeRetry,
    onControlRefusal,
  ) {
    const selected = Object.hasOwn(run.pipelineState, "clarificationRoot");
    if (!selected && run.workspace?.kind !== "directory") return;
    if (selected) {
      // An unselected legacy run uses the pipeline's verified preflight root.
      const rootPath =
        run.pipelineState.clarificationRoot ?? request.artifactRoot;
      const transcriptPath = join(
        rootPath,
        run.pipelineState.artifactRoot ?? DEFAULT_ARTIFACT_ROOT,
        "agent-runner",
        run.runId,
        "clarifications.md",
      );
      const overlaps = (left, right) => {
        const name = relative(left, right);
        return (
          name === "" ||
          (!isAbsolute(name) && name !== ".." && !name.startsWith(`..${sep}`))
        );
      };
      const assertDisjoint = (controlPaths) => {
        const protectedPaths = [
          run.taskPath,
          runStore.rootPath,
          run.projectConfigurationProtection?.path,
          ...(run.workspace?.policy?.outputPaths ?? []),
          ...controlPaths,
        ].filter(Boolean);
        if (
          request.artifactRoot !== rootPath ||
          request.transcriptPath !== transcriptPath ||
          protectedPaths.some(
            (path) =>
              overlaps(path, transcriptPath) || overlaps(transcriptPath, path),
          )
        )
          throw new RunnerError(
            "Clarification path overlaps protected resources.",
            {
              code: "ERR_UNSAFE_CLARIFICATION_PATH",
            },
          );
      };
      const owners = [...new Set([run.projectPath, rootPath])];
      const inspect = (workspacePath, reacquisition) =>
        workspace.inspectControls({
          workspacePath,
          paths: [transcriptPath],
          stateRoot: runStore.rootPath,
          ...(beforeRetry === undefined ? {} : { reacquisition }),
        });
      const controlPaths = [];
      if (beforeRetry === undefined) {
        try {
          for (const owner of owners)
            controlPaths.push(...(await inspect(owner)));
        } catch (cause) {
          onControlRefusal?.(cause);
          throw cause;
        }
      } else {
        // First pass: record each reached owner's route evidence. A listing
        // race keeps its partial evidence and accumulated protected paths.
        const evidence = new Map();
        let raced = false;
        for (const owner of owners) {
          try {
            const result = await inspect(owner, null);
            evidence.set(owner, result.evidence);
            controlPaths.push(...result.controlPaths);
          } catch (cause) {
            if (workspace.classifyControlFailure(cause) !== "listing_race")
              throw cause;
            evidence.set(owner, cause.evidence);
            controlPaths.push(...cause.evidence.paths);
            raced = true;
            break;
          }
        }
        if (raced) {
          // An established overlap needs no second traversal.
          assertDisjoint(controlPaths);
          await beforeRetry();
          // One bound retry; a repeated race is terminal.
          for (const owner of owners)
            controlPaths.push(
              ...(await inspect(owner, evidence.get(owner) ?? null))
                .controlPaths,
            );
        }
      }
      assertDisjoint(controlPaths);
    }
    // Check the artifact's own enclosing worktree, including external resources.
    let parent = request.artifactRoot;
    if (selected) {
      parent = dirname(request.transcriptPath);
      while (parent !== request.artifactRoot) {
        const inspected = await workspace.inspectPath({
          projectPath: request.artifactRoot,
          path: parent,
        });
        if (inspected.exists) break;
        parent = dirname(parent);
      }
    }
    const root = await workspace.exclusionPath({ workspacePath: parent });
    const marker = await workspace.inspectPath({
      projectPath: root,
      path: join(root, ".git"),
    });
    if (marker.exists) {
      const artifact = await git.inspectPath({
        projectPath: root,
        path: request.transcriptPath,
      });
      if (artifact.tracked || !artifact.ignored)
        throw new RunnerError(
          "Repository-local artifact path must be ignored and untracked.",
          {
            code: "ERR_REPOSITORY_ARTIFACT_NOT_IGNORED",
          },
        );
    }
  }

  function runtimeFor(
    pipeline,
    lease,
    run,
    selectedAdapters,
    monitor,
    onConfigurationFailure = () => {},
  ) {
    const finalizationRoot = (policy) =>
      policy === "auto"
        ? run.projectPath
        : (run.projectConfigurationProtection?.infrastructureRoot ??
          run.projectPath);
    let providerResponseRole = null;
    let completedReportRole = null;
    let completedRestatementFingerprint;
    let startedTurnPhase;
    let startedTurnRevision;
    let startedReviewRetry;
    let reviewProcessStart;
    let reviewTransportFailure;
    const reviewTransportSupported =
      pipeline.reviewTransportCheckpoint !== undefined &&
      PROVIDER_REGISTRY.get(run.roles.reviewer?.backend)?.failures
        .reviewTransportLosses !== undefined;
    const readReviewHistory = () =>
      runStore.loadRunHistory(run.runId, { stream: true });
    const reviewControlRefusals = new WeakMap();
    function observeReviewControlRefusal(cause) {
      const detail = describeSnapshotRaceDetail(cause);
      if (
        detail?.workspaceGuard !== "control-directory" ||
        detail.comparison === undefined ||
        detail.scopes === undefined
      )
        return;
      reviewControlRefusals.set(
        cause,
        Object.freeze({
          checkpoint: "review-post-turn",
          guard: detail.workspaceGuard,
          comparison: detail.comparison,
          scopes: Object.freeze(detail.scopes),
        }),
      );
    }
    let writableLossTurn;
    const custom =
      run.workspace?.kind === "directory" &&
      run.pipelineState.planKind === "custom";
    // Declaring pipelines own the persisted diagnostic; custom runs keep theirs.
    const raceDiagnostics =
      run.workspace?.kind === "directory" &&
      pipeline.snapshotRaceDiagnostics === true;
    const observeAdapterSnapshot = (checkpoint, operation) =>
      custom || raceDiagnostics
        ? observeSnapshotRace(
            { guard: "runner-adapter", checkpoint },
            operation,
          )
        : operation();
    const inspectOperation = (phase, operation) =>
      pipeline.inspectOperation
        ? pipeline.inspectOperation(phase, operation)
        : operation();
    const safety =
      run.workspace?.kind === "directory"
        ? pipeline.setup
          ? directorySafety(run.workspace, workspace, async () =>
              inspectPipelineWorkspace(await runStore.loadRun(run.runId)),
            )
          : directorySafety(run.workspace, workspace, undefined, git)
        : git;
    const authentication = createAuthenticationPolicy({ providers });
    const outputExhaustion = createDispositionPolicy({
      providers,
      disposition: OUTPUT_EXHAUSTED_DISPOSITION,
    });
    const modelCompletions = new Set(Object.keys(run.modelCompletionReceipts));
    const catalogRetry = createModelCatalogRecovery({
      run,
      providers,
      monitor,
      async verify() {
        await checkConfiguration();
        await monitor.check();
      },
    });
    const availability =
      monitor === undefined
        ? undefined
        : createAvailabilityCoordinator({
            runId: run.runId,
            lease,
            runStore,
            providers,
            git: safety,
            publish,
            monitor,
            clock: options.availabilityClock,
            wait: options.availabilityWait,
            validateRun: pipeline.workflow.validateRun,
            initialRun: run,
          });
    const inactivity =
      monitor === undefined
        ? undefined
        : createInactivityCoordinator({
            runId: run.runId,
            lease,
            runStore,
            git: safety,
            monitor,
            publish,
            initialRun: run,
            timers: options.inactivityTimers,
          });
    // A declaring pipeline derives a private binding from the actual reply of
    // a read-only turn; the store records it with the completed attempt.
    const bindResponse = (request) =>
      pipeline.responseBinding === undefined ||
      request.access !== "read-only" ||
      startedTurnRevision === undefined
        ? undefined
        : (started, response, attemptId) =>
            pipeline.responseBinding(started, response?.structured, {
              turnStartRevision: startedTurnRevision,
              attemptId,
            });
    async function reconcileProviderResponse(options) {
      if (providerResponseRole === null) return undefined;
      const recovered = await inactivity.completed(
        providerResponseRole,
        options,
      );
      const next = await availability.completed(
        providerResponseRole,
        recovered === undefined
          ? options
          : { expectedRevision: recovered.revision },
      );
      providerResponseRole = null;
      return next ?? recovered;
    }
    async function checkConfiguration({ recordRefusal = false } = {}) {
      try {
        if (!recordRefusal) await guardProjectConfiguration(run);
        else {
          const check = async () => {
            let current;
            try {
              current = await runStore.loadRun(run.runId);
            } catch (cause) {
              throw configurationRefusalUnconfirmed(cause);
            }
            return checkProjectConfiguration(lease, current);
          };
          const { failure } =
            monitor === undefined
              ? await check()
              : await monitor.persist(check);
          if (failure !== null) throw failure;
        }
      } catch (cause) {
        const held = heldWritableLosses.get(lease);
        if (
          held !== undefined &&
          cause?.code === "ERR_PROJECT_CONFIGURATION_CHANGED"
        )
          held.configurationFailure = cause;
        onConfigurationFailure(cause);
        throw cause;
      }
    }
    async function withResourceRetention(operation) {
      try {
        return await operation();
      } catch (cause) {
        // Post-operation drift checks may replace a cleanup failure. Preserve
        // durable ownership on the final error so lease handles remain usable.
        const current = await runStore.loadRun(run.runId);
        if (current.executionResource !== null) markResourceRetained(cause);
        throw cause;
      }
    }
    return Object.freeze({
      authentication,
      // Reporting checks share the Runner's configuration stop; offer-time
      // proofs only throw.
      checkConfiguration: ({
        report = true,
        recordRefusal = false,
        proofInspection,
      } = {}) =>
        report
          ? checkConfiguration({ recordRefusal })
          : guardProjectConfiguration(run, proofInspection),
      protectedInputPaths: ({ guidancePath, policy }) => ({
        guidance:
          guidancePath === null
            ? []
            : [resolve(finalizationRoot(policy), guidancePath)],
        configuration: run.projectConfigurationProtection
          ? [run.projectConfigurationProtection.path]
          : [],
      }),
      terminalAdapterDiagnostic: (cause) =>
        terminalAdapterDiagnostic(cause, providers),
      ownershipDiagnosticFrom,
      ...(!reviewTransportSupported || monitor === undefined
        ? {}
        : {
            reviewTransport: Object.freeze({
              async hasRetry() {
                const { pipelineProof } = await readReviewHistory();
                return pipeline.hasReviewTransportRetry(pipelineProof);
              },
              async completedRetry() {
                const { run: current, pipelineProof } =
                  await readReviewHistory();
                return pipeline.completedReviewTransportRetry(
                  current,
                  pipelineProof,
                );
              },
              async retryDisposition() {
                const { run: current, pipelineProof } =
                  await readReviewHistory();
                return pipeline.reviewRetryDisposition(current, pipelineProof);
              },
              async settled(cause) {
                if (
                  reviewTransportFailure === undefined ||
                  reviewTransportFailure.cause !== cause
                )
                  return null;
                const diagnostic = reviewTransportDiagnostic(
                  run.roles.reviewer.backend,
                  cause,
                );
                if (diagnostic === null) return null;
                const { run: current, pipelineProof } =
                  await readReviewHistory();
                return pipeline.matchesReviewTransportRetirement(
                  current,
                  pipelineProof,
                  reviewTransportFailure.binding,
                )
                  ? { diagnostic, revision: current.revision, run: current }
                  : null;
              },
            }),
          }),
      ...(pipeline.writableTurnLoss === true && monitor !== undefined
        ? {
            writableLoss: Object.freeze({
              forTurn: (turn, revision) => {
                const held = heldWritableLosses.get(lease);
                return held?.proof.turnStartRevision === revision &&
                  isDeepStrictEqual(held.turn, turn)
                  ? { cause: held.cause, proof: held.proof }
                  : undefined;
              },
              read: () => runStore.loadRunHistory(run.runId, { stream: true }),
              persist: (current) =>
                persistHeldWritableLoss(
                  runStore,
                  lease,
                  current,
                  heldWritableLosses.get(lease),
                ),
            }),
          }
        : {}),
      ...(pipeline.setup
        ? {
            setup: createSetupRuntime({
              run,
              workspace,
              git,
              runStore,
              providers,
              loadConfiguration,
              executionLease: lease,
              withInfrastructureOwnership: (path, operation) =>
                withInfrastructureLease(run.runId, path, operation, lease),
              getRun: () => run,
              extendReadScope: async (roots) => {
                const latest = await runStore.loadRun(run.runId);
                if (
                  latest.pipelineState.selection !== null ||
                  latest.activeTurn !== null ||
                  !latest.pipelineState.reinspectionRequired
                )
                  throw new RunnerError(
                    "Setup read scopes can change only during authorized clarification.",
                    { code: "ERR_UNSAFE_WORKSPACE_ACCESS" },
                  );
                await monitor.check();
                await guardProjectConfiguration(latest);
                await inspectBoundWorkspace(latest.workspace, workspace, git);
                const selection = {
                  ...latest.workspace.policy,
                  kind: "directory",
                  lease: "exclusive",
                  infrastructurePaths: [
                    ...new Set([
                      ...latest.workspace.policy.infrastructurePaths,
                      ...roots.filter((path) => path !== latest.projectPath),
                    ]),
                  ],
                };
                const rebound = await bindWorkspace({
                  selection,
                  projectPath: latest.projectPath,
                  taskPath: latest.taskPath,
                  taskInputs: pipeline.taskInputs,
                  configurationPath:
                    latest.projectConfigurationProtection?.path,
                  stateRoot: runStore.rootPath,
                  workspace,
                });
                const providerPolicies = await probeRequiredRoles(
                  pipeline,
                  latest.roles,
                  adaptersFor(latest, lease),
                  latest.sessionLineage.source === null
                    ? null
                    : { id: latest.sessionLineage.source },
                  providers,
                  rebound.policy,
                  (role, proof) =>
                    assertSetupProviderAuthority(latest, role, proof),
                );
                await inspectBoundWorkspace(latest.workspace, workspace, git);
                run = await runStore.bindWorkspaceReads(lease, {
                  workspace: rebound,
                  providerPolicies,
                  expectedRevision: latest.revision,
                  worktreeLease: heldWorktreeLeases.get(run.runId)?.lease,
                  assertAuthorized: (candidate) => {
                    if (
                      candidate.pipelineState.selection !== null ||
                      !candidate.pipelineState.reinspectionRequired
                    )
                      throw new RunnerError(
                        "Setup clarification read scope is frozen.",
                        { code: "ERR_UNSAFE_WORKSPACE_ACCESS" },
                      );
                  },
                });
                selectedAdapters = selectedRoleAdapters(pipeline, run, lease);
                return run;
              },
              assertLease: async () => {
                await monitor?.check();
                await checkConfiguration();
                await runStore.assertWorkspaceLease(
                  lease,
                  heldWorktreeLeases.get(run.runId)?.lease,
                  run.workspace.leasePath,
                );
              },
              publishDirectory: (request) =>
                monitor.invoke(
                  ({ signal, onProcess }) =>
                    publishOutputDirectory(request, {
                      signal,
                      onProcess,
                      cwd: run.projectPath,
                    }),
                  {},
                ),
            }),
          }
        : {}),
      finalization: {
        inspectFile: ({ path, policy }) =>
          inspectFinalizationFile({
            path,
            projectPath: run.projectPath,
            infrastructureRoot: finalizationRoot(policy),
          }),
      },
      outputExhaustion,
      catalogRetry,
      availability,
      inactivity,
      matchesObservedInactivityExpiry,
      adapters:
        monitor === undefined
          ? selectedAdapters
          : Object.fromEntries(
              Object.keys(selectedAdapters).map((role) => [
                role,
                {
                  assertWorkspaceReady: async (options) => {
                    await monitor.check();
                    await checkConfiguration();
                    return selectedAdapters[role].assertWorkspaceReady(options);
                  },
                  probe: async (options) => {
                    await monitor.check();
                    return selectedAdapters[role].probe(options);
                  },
                  canReadFiles: async (request) => {
                    await monitor.check();
                    return selectedAdapters[role].canReadFiles(request);
                  },
                  async run(request) {
                    const singleNativeTurn = request.singleNativeTurn === true;
                    // Worker restatement owns its configuration-refusal proof.
                    const restatement =
                      role === "worker" &&
                      request.access === "read-only" &&
                      singleNativeTurn &&
                      startedReviewRetry === undefined;
                    await checkConfiguration({ recordRefusal: restatement });
                    const directory = run.workspace?.kind === "directory";
                    const before = directory
                      ? await observeAdapterSnapshot(
                          request.access === "workspace-write" &&
                            startedTurnPhase === "implement"
                            ? "implementation-capture-after-turn-start"
                            : "adapter-before-invocation",
                          () =>
                            inspectOperation("preparation", () =>
                              safety.snapshot(),
                            ),
                        )
                      : null;
                    if (directory && request.access === "local-commit")
                      throw new RunnerError(
                        "Directory workflows cannot request Git effects.",
                        { code: "ERR_UNSAFE_WORKSPACE_ACCESS" },
                      );
                    const codexScratch =
                      request.access === "workspace-write" &&
                      providers.get(run.roles[role].backend)?.resources
                        ?.identity === CODEX_STORAGE_IDENTITY;
                    const storageRun = codexScratch
                      ? await runStore.loadRun(run.runId)
                      : run;
                    let response;
                    let turnResult = "failed";
                    let inFlight;
                    let heldLossCause;
                    let scratchFailure;
                    let retiredReviewProcess;
                    const readPostTurn = () =>
                      runStore.loadRun(run.runId).catch((cause) => {
                        // An unavailable snapshot cannot discharge custody.
                        const scratchHeld = heldScratch.has(lease);
                        const heldFailure =
                          heldLossCause ?? (scratchHeld ? inFlight : undefined);
                        if (scratchHeld) markResourceRetained(heldFailure);
                        throw heldFailure ?? cause;
                      });
                    try {
                      response = await monitor.invoke(
                        (value) =>
                          inactivity.invoke(
                            role,
                            async (attempt) => {
                              if (
                                startedReviewRetry !== undefined &&
                                role === "reviewer"
                              ) {
                                const {
                                  run: current,
                                  activeTurnStart,
                                  pipelineProof,
                                } = await readReviewHistory();
                                pipeline.assertReviewTransportRetryStart(
                                  current,
                                  pipelineProof,
                                  activeTurnStart?.previousRevision ===
                                    startedTurnRevision - 1,
                                );
                                await startedReviewRetry();
                                await checkConfiguration();
                                attempt.signal?.throwIfAborted();
                              }
                              return selectedAdapters[role].run(attempt);
                            },
                            value,
                            request.access === "workspace-write" &&
                              writableLossTurn?.role === role
                              ? writableLossTurn
                              : undefined,
                            bindResponse(request),
                          ),
                        {
                          ...request,
                          ...(directory
                            ? { workspacePolicy: run.workspace.policy }
                            : {}),
                          storageForbiddenPaths: storageForbiddenPaths(
                            storageRun,
                            codexScratch,
                          ),
                          async onResource(value, operation) {
                            if (operation === undefined) {
                              const readOnly =
                                request.access === "read-only" &&
                                roleAccess(
                                  pipeline,
                                  role,
                                  run.workspace?.policy ?? undefined,
                                ).includes("read-only");
                              return runStore.recordExecutionResource(
                                lease,
                                value,
                                { readOnly },
                              );
                            }
                            const recorded = await recordAdapterStorageCustody(
                              lease,
                              run.runId,
                              role,
                              value,
                              operation,
                            );
                            if (operation.kind === "clear")
                              scratchFailure = recorded;
                            return recorded;
                          },
                        },
                        role === "reviewer" &&
                          request.access === "read-only" &&
                          reviewProcessStart !== undefined
                          ? {
                              purpose: CODEX_APP_SERVER_PROCESS,
                              turnStartRevision: reviewProcessStart,
                              retired(binding) {
                                retiredReviewProcess = binding;
                              },
                            }
                          : undefined,
                      );
                      if (heldScratch.has(lease)) throw codexCustodyFailure();
                      turnResult = "completed";
                    } catch (cause) {
                      inFlight = cause;
                      if (heldWritableLosses.get(lease)?.cause === cause)
                        heldLossCause = cause;
                      if (
                        scratchFailure === undefined &&
                        (authentication.eligible(cause) ||
                          outputExhaustion.eligible(cause))
                      ) {
                        providerResponseRole = role;
                      }
                      // Keep stronger provider failures intact while preventing
                      // fingerprints or turn settlement over retained storage.
                      const current = await readPostTurn();
                      if (
                        current.executionResource !== null ||
                        heldScratch.has(lease)
                      ) {
                        markResourceRetained(cause);
                        try {
                          await recordAdapterCleanupPending(current, lease);
                        } finally {
                          throw cause;
                        }
                      }
                      if (scratchFailure !== undefined)
                        throw retainedScratchFailure(scratchFailure);
                      // Single-native turns cannot claim a catalog retry.
                      if (!singleNativeTurn)
                        await catalogRetry.observeFailure(
                          cause,
                          role,
                          request,
                          current,
                        );
                      if (retiredReviewProcess != null)
                        reviewTransportFailure = {
                          cause,
                          binding: retiredReviewProcess,
                        };
                      throw cause;
                    } finally {
                      if (restatement) {
                        try {
                          await checkConfiguration({ recordRefusal: true });
                        } catch (cause) {
                          // Refusal evidence is journaled; ownership keeps
                          // precedence over the configuration error.
                          throw (
                            heldLossCause ??
                            (isExecutionOwnershipFailure(inFlight)
                              ? inFlight
                              : cause)
                          );
                        }
                      } else {
                        try {
                          await checkConfiguration();
                        } catch (cause) {
                          throw (
                            heldLossCause ??
                            (isExecutionOwnershipFailure(inFlight)
                              ? inFlight
                              : cause)
                          );
                        }
                      }
                      const retired =
                        directory && !heldScratch.has(lease)
                          ? await readPostTurn()
                          : null;
                      if (
                        retired !== null &&
                        retired.executionResource === null &&
                        retired.executionProcess === null &&
                        retired.preparation == null
                      ) {
                        await inspectOperation("post-turn", async () => {
                          const after = await observeAdapterSnapshot(
                            request.access === "read-only"
                              ? "adapter-after-read-only"
                              : "adapter-after-write",
                            async () => {
                              try {
                                return await safety.snapshot();
                              } catch (cause) {
                                if (
                                  raceDiagnostics &&
                                  request.access === "read-only"
                                )
                                  markSnapshotRaceTurnResult(cause, turnResult);
                                throw cause;
                              }
                            },
                          );
                          workspace.assertUnchanged({
                            before,
                            after,
                            allowOutputs: request.access === "workspace-write",
                          });
                        }).catch((cause) => {
                          const held = heldWritableLosses.get(lease);
                          if (
                            held !== undefined &&
                            held.cause === heldLossCause &&
                            cause?.code?.startsWith("ERR_WORKSPACE_")
                          )
                            held.workspaceFailure = cause;
                          throw cause;
                        });
                      }
                    }
                    if (
                      !modelCompletions.has(role) &&
                      request.model !== undefined &&
                      response?.[CATALOG_VALIDATED_MODEL] === request.model
                    ) {
                      try {
                        await runStore.recordModelCompletion(
                          lease,
                          role,
                          request,
                        );
                      } catch (cause) {
                        // A lost acknowledgement may follow a complete event.
                        // Unconfirmed publication leaves this turn for recovery.
                        const current = await runStore
                          .loadRun(run.runId)
                          .catch(() => null);
                        if (
                          current === null ||
                          !Object.hasOwn(current.modelCompletionReceipts, role)
                        )
                          throw new RunnerError(
                            "Model completion receipt could not be confirmed. The active turn remains recoverable.",
                            {
                              code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
                              cause,
                            },
                          );
                      }
                      modelCompletions.add(role);
                    }
                    providerResponseRole = role;
                    completedReportRole =
                      response?.structured?.status === "COMPLETED"
                        ? role
                        : null;
                    if (restatement)
                      completedRestatementFingerprint =
                        pipeline.completedRestatementFingerprint?.(
                          response?.structured,
                        );
                    return response;
                  },
                },
              ]),
            ),
      clarifications: Object.freeze(
        Object.fromEntries(
          Object.entries(clarifications).map(([operation, invoke]) => [
            operation,
            async (request, ...args) => {
              // Only an explicit internal routing argument selects the
              // frozen-bootstrap read; it is stripped before the service call.
              const bootstrapRead =
                operation === "inspectTranscript" &&
                isDeepStrictEqual(args, [
                  { controlReacquisition: "bootstrap" },
                ]);
              const reviewRead =
                operation === "inspectTranscript" &&
                pipeline.id === "plan-execution" &&
                (run.workspace?.kind ?? "git") === "git" &&
                isDeepStrictEqual(args, [{ reviewPostTurn: true }]);
              await monitor?.check();
              // Stop reconciliation still verifies frozen inputs after drift.
              if (operation !== "inspectTranscript") await checkConfiguration();
              await assertClarificationResources(
                run,
                request,
                (run.workspace?.kind ?? "git") === "git" &&
                  ((operation === "freezeTranscript" &&
                    pipeline.clarificationFreezeReacquisition === true) ||
                    (bootstrapRead &&
                      pipeline.clarificationBootstrapReacquisition === true))
                  ? {
                      reacquisition: {
                        async beforeRetry() {
                          await monitor?.check();
                          await checkConfiguration();
                        },
                        beforeUse: async () => monitor?.check(),
                      },
                    }
                  : reviewRead
                    ? { onControlRefusal: observeReviewControlRefusal }
                    : {},
              );
              return operation === "inspectTranscript"
                ? invoke(request)
                : invoke(request, ...args);
            },
          ]),
        ),
      ),
      workspace: Object.freeze({
        kind: run.workspace?.kind ?? "git",
        reviewControlRefusal: (cause) => reviewControlRefusals.get(cause),
        policy: run.workspace?.policy ?? null,
        snapshot: (...args) => safety.snapshot(...args),
        assertUnchanged: (...args) => safety.assertUnchanged(...args),
        inspectPath: (...args) => safety.inspectPath(...args),
        ...(raceDiagnostics
          ? {
              snapshotRace: Object.freeze({
                describe: describeSnapshotRaceDetail,
              }),
            }
          : {}),
        ...(custom
          ? {
              snapshotRace: Object.freeze({
                observe: (checkpoint, operation) =>
                  observeSnapshotRace(
                    { guard: "execution-workflow", checkpoint },
                    operation,
                  ),
                describe: describeSnapshotRace,
                async appendSettlement(expected, cause) {
                  const race = describeSnapshotRace(cause);
                  if (race === null || monitor === undefined) return;
                  await monitor.check();
                  await runStore.assertWorkspaceLease(
                    lease,
                    heldWorktreeLeases.get(run.runId)?.lease,
                    run.workspace.leasePath,
                  );
                  // A supervised publisher normally advances the journal twice.
                  // Its callbacks have retired before the capture can fail.
                  const current = await runStore.loadRun(run.runId);
                  if (
                    stopPending(current) ||
                    current.activeTurn !== null ||
                    current.executionProcess !== null ||
                    current.executionResource !== null ||
                    current.preparation != null ||
                    !isDeepStrictEqual(current.pause, expected.pause) ||
                    !isDeepStrictEqual(
                      current.pipelineState,
                      expected.pipelineState,
                    )
                  )
                    return;
                  if (
                    race.snapshotRace.checkpoint === "output-after-publication"
                  )
                    pipeline.assertOutputPreparation(
                      current,
                      expected.pipelineState.customResults?.preparation?.intent,
                    );
                  await runStore.transitionRun(
                    lease,
                    {},
                    {
                      expectedRevision: current.revision,
                      activity: {
                        actor: "runner",
                        phase: "custom-settlement",
                        kind: "snapshot-race",
                        message: race.message,
                      },
                    },
                  );
                },
              }),
            }
          : {}),
        ...(run.workspace?.kind === "directory"
          ? {
              baseline: (...args) => safety.baseline(...args),
              outputBaseline: (...args) => safety.outputBaseline(...args),
              async reportArtifact(request, options) {
                await monitor?.check();
                await checkConfiguration();
                const path = join(run.taskPath, pipeline.reportFilename ?? "");
                const temporaryPath = join(
                  run.taskPath,
                  `.${pipeline.reportFilename}.tmp`,
                );
                if (
                  !pipeline.reportFilename ||
                  request.path !== path ||
                  request.temporaryPath !== temporaryPath
                )
                  throw new RunnerError("Undeclared report publication.", {
                    code: "ERR_UNSAFE_WORKSPACE_ACCESS",
                  });
                const root = await workspace.exclusionPath({
                  workspacePath: run.taskPath,
                });
                if (
                  (
                    await workspace.inspectPath({
                      projectPath: root,
                      path: join(root, ".git"),
                    })
                  ).exists
                ) {
                  for (const artifactPath of [path, temporaryPath]) {
                    const artifact = await git.inspectPath({
                      projectPath: root,
                      path: artifactPath,
                    });
                    if (artifact.tracked || !artifact.ignored)
                      throw new RunnerError(
                        "Repository-local report artifacts must be ignored and untracked.",
                        { code: "ERR_REPOSITORY_ARTIFACT_NOT_IGNORED" },
                      );
                  }
                }
                return safety.reportArtifact(request, options);
              },
              inspectOutputDirectory: (path) =>
                safety.inspectOutputDirectory(path),
              async prepareOutputDirectory(intent) {
                await monitor?.check();
                await checkConfiguration();
                if (typeof pipeline.assertOutputPreparation !== "function")
                  throw new RunnerError(
                    "This pipeline cannot prepare output roots.",
                    { code: "ERR_UNSAFE_WORKSPACE_ACCESS" },
                  );
                const current = await runStore.loadRun(run.runId);
                pipeline.assertOutputPreparation(current, intent);
                await assertWorkspaceReadiness(
                  pipeline,
                  current.roles,
                  providers,
                  current.workspace?.policy ?? undefined,
                  "ERR_PROVIDER_POLICY_CHANGED",
                );
                const prepared = await (monitor === undefined
                  ? safety.prepareOutputDirectory(intent)
                  : monitor.invoke(
                      ({ signal, onProcess }) =>
                        safety.prepareOutputDirectory(intent, {
                          signal,
                          beforeCreate: () => monitor.check(),
                          publishDirectory: (request) =>
                            publishOutputDirectory(request, {
                              signal,
                              onProcess,
                              cwd: run.projectPath,
                            }),
                        }),
                      {},
                    ));
                return { prepared, run: await runStore.loadRun(run.runId) };
              },
            }
          : {}),
      }),
      git:
        run.workspace?.kind === "directory"
          ? undefined
          : monitor === undefined
            ? git
            : {
                ...git,
                stagePolishingHandoff: async (value, witness, scope) => {
                  await monitor.check();
                  return git.stagePolishingHandoff(value, witness, {
                    ...scope,
                    beforeAdd: () => monitor.check(),
                    stopSignal: monitor.signal,
                    checkConfiguration: (inspectPath) =>
                      guardProjectConfiguration(run, inspectPath),
                  });
                },
                prepareCommit: async (value) => {
                  await monitor.check();
                  await checkConfiguration();
                  return git.prepareCommit(value);
                },
                consumeCommit: async (authorization, options) => {
                  monitor.resetCommitRejection();
                  try {
                    await monitor.check();
                    await checkConfiguration();
                    return await git.consumeCommit(authorization, options);
                  } catch (cause) {
                    monitor.rejectBeforeCommit(authorization?.id, cause);
                    throw cause;
                  }
                },
              },
      trustedValidation:
        monitor === undefined
          ? trustedValidation
          : {
              failureEvidence: trustedValidationFailureEvidence,
              preflight: async (value) => {
                await checkConfiguration();
                await trustedValidation.preflight({
                  ...value,
                  projectPath: run.projectPath,
                  workspacePolicy: run.workspace?.policy ?? undefined,
                  storageForbiddenPaths: storageForbiddenPaths(run),
                });
                await validatePersistedBoundary(run);
              },
              inspectRequirements: (request) =>
                withResourceRetention(() =>
                  inspectTrustedRequirements(
                    {
                      trustedValidation,
                      runStore,
                      lease,
                      run,
                      monitor,
                      checkConfiguration,
                      validatePersistedBoundary,
                      storageForbiddenPaths,
                    },
                    request,
                  ),
                ),
              execute: (request) =>
                withResourceRetention(async () => {
                  await checkConfiguration();
                  if (run.workspace?.kind === "directory")
                    await validatePersistedBoundary(run);
                  try {
                    return await monitor.invoke(
                      (value) =>
                        trustedValidation.execute({
                          ...value,
                          projectPath: run.projectPath,
                          workspacePolicy: run.workspace?.policy ?? undefined,
                          storageForbiddenPaths: storageForbiddenPaths(run),
                          onResource: (resource) =>
                            runStore.recordExecutionResource(lease, resource),
                        }),
                      request,
                    );
                  } finally {
                    await checkConfiguration();
                    await validatePersistedBoundary(run);
                  }
                }),
            },
      preservation:
        run.workspace?.kind === "directory"
          ? undefined
          : Object.freeze({
              async capture(request) {
                await monitor?.check();
                await checkConfiguration();
                const current = await runStore.loadRun(run.runId);
                const saved = current.preservationRecords.some(
                  ({ id }) => id === request.preservationId,
                )
                  ? await runStore.readPreservation(
                      run.runId,
                      request.preservationId,
                    )
                  : null;
                const capture = (value) =>
                  runStore.capturePreservation(lease, {
                    ...value,
                    expectedRevision:
                      saved?.binding.revision ?? current.revision,
                    worktreeLease: heldWorktreeLeases.get(run.runId)?.lease,
                    git,
                  });
                if (monitor === undefined) await capture(request);
                else await monitor.invoke(capture, request);
                return runStore.loadRun(run.runId);
              },
              async restore(request) {
                await monitor?.check();
                await checkConfiguration();
                const restore = (value) =>
                  runStore.restorePreservation(lease, {
                    ...value,
                    worktreeLease: heldWorktreeLeases.get(run.runId)?.lease,
                    git,
                  });
                const receipt =
                  monitor === undefined
                    ? await restore(request)
                    : await monitor.invoke(restore, request);
                return { run: await runStore.loadRun(run.runId), receipt };
              },
              async reconcile(request) {
                const receipt = await runStore.reconcilePreservation(lease, {
                  ...request,
                  worktreeLease: heldWorktreeLeases.get(run.runId)?.lease,
                  git,
                });
                return { run: await runStore.loadRun(run.runId), receipt };
              },
              read: (preservationId) =>
                runStore.readPreservation(run.runId, preservationId, {
                  includeSources: true,
                }),
            }),
      readInputs: ({ taskPath }) =>
        readInputs(
          pipeline,
          taskPath,
          run.workspace?.kind === "directory" ? workspace : undefined,
          {
            workspace,
            settings: run.pipelineState.settings,
            projectPath: run.projectPath,
            stateRoot: runStore.rootPath,
          },
        ),
      async startAgentTurn(
        activeTurn,
        {
          pipelineState,
          preparePipelineState,
          catalogCheckpoint,
          writableLossCheckpoint,
          reviewPauseRevision,
          reviewRetry,
        } = {},
      ) {
        try {
          await monitor?.check();
          if (heldScratch.has(lease)) throw codexCustodyFailure();
          if (heldWritableLosses.has(lease))
            await confirmHeldWritableLoss(
              lease,
              await runStore.loadRun(run.runId),
            );
          completedReportRole = null;
          completedRestatementFingerprint = undefined;
          const activity =
            reviewPauseRevision !== undefined
              ? pipeline.reviewRetryActivity
              : {
                  actor: activeTurn?.role,
                  phase: activeTurn?.phase,
                  kind: "turn-started",
                  message: `${activeTurn?.role} ${activeTurn?.phase} turn started.`,
                };
          const next = await runStore.startAgentTurn(lease, activeTurn, {
            activity,
            catalogCheckpoint,
            writableLossCheckpoint,
            pipelineState,
            preparePipelineState,
            ...(reviewPauseRevision === undefined
              ? {}
              : {
                  expectedRevision: reviewPauseRevision,
                  resumePausedReview: true,
                }),
            validate: pipeline.workflow.validateRun,
          });
          reviewTransportFailure = undefined;
          startedReviewRetry = reviewRetry;
          reviewProcessStart =
            catalogCheckpoint === undefined &&
            reviewTransportSupported &&
            pipeline.reviewTransportCheckpoint(next)
              ? next.revision
              : undefined;
          startedTurnPhase = next.activeTurn?.phase;
          startedTurnRevision = next.revision;
          monitor?.recordWritableNoEffect(null);
          if (pipeline.writableTurnLoss === true && monitor !== undefined) {
            heldWritableLosses.delete(lease);
            writableLossTurn =
              writableLossCheckpoint === undefined
                ? undefined
                : {
                    role: activeTurn.role,
                    checkpoint: writableLossCheckpoint,
                    turnStartRevision: next.revision,
                    providers,
                    hold: (cause, proof) =>
                      heldWritableLosses.set(lease, {
                        cause,
                        proof,
                        turn: next.activeTurn,
                      }),
                  };
          }
          await publish(activity, next);
          return next;
        } catch (cause) {
          if (
            activeTurn?.phase === "commit" &&
            cause?.effectStarted === false
          ) {
            const current = await runStore.loadRun(run.runId);
            const pending = current.pipelineState.pendingCommit;
            if (pending?.status === "consumed")
              monitor?.rejectBeforeCommit(pending.authorization.id, cause);
          }
          throw cause;
        }
      },
      async finishAgentTurn(
        activeTurn,
        {
          repositoryReconciled = true,
          repository,
          patch,
          activity,
          completedReport = false,
        } = {},
      ) {
        await reconcileProviderResponse({ repositoryReconciled, repository });
        const restatementFingerprint = completedRestatementFingerprint;
        completedRestatementFingerprint = undefined;
        if (
          completedReport ||
          (repositoryReconciled && restatementFingerprint !== undefined)
        ) {
          if (
            completedReportRole !== activeTurn.role ||
            patch !== undefined ||
            activity !== undefined
          )
            throw new RunnerError(
              "Completed report retirement does not match the returned response.",
              { code: "ERR_INVALID_AGENT_TURN" },
            );
          const next = await runStore.finishCompletedReportTurn(
            lease,
            activeTurn,
            restatementFingerprint,
          );
          completedReportRole = null;
          await publish(COMPLETED_REPORT_RETIREMENT_ACTIVITY, next);
          return next;
        }
        completedReportRole = null;
        if (patch === undefined)
          return runStore.finishAgentTurn(lease, activeTurn);
        const next = await runStore.finishAgentTurn(lease, activeTurn, {
          patch,
          activity,
          validate: pipeline.workflow.validateRun,
        });
        await publish(activity, next);
        return next;
      },
      async recordInventoryChangeCertificate(resolve, { activity }) {
        if (run.workspace?.kind !== "directory")
          await verifyInventoryWorkspace(
            await runStore.loadRun(run.runId),
            lease,
          );
        const next = await runStore.recordInventoryChangeCertificate(
          lease,
          resolve,
          { activity, validate: pipeline.workflow.validateRun },
        );
        await publish(activity, next);
        return next;
      },
      // Clear only the certified response's bound recovery, then publish its
      // exact blocker atomically with Reviewer retirement, wrapping a stop.
      async settleCertifiedInventoryChange() {
        // The certificate owns this response's recovery; ordinary
        // reconciliation must not clear unrelated episodes.
        providerResponseRole = null;
        const current = await runStore.loadRun(run.runId);
        return settleInventoryCheckpoint(current, lease);
      },
      async recordChildSession(child, { activity } = {}) {
        const next = await runStore.recordChildSession(lease, child, {
          activity,
        });
        await publish(activity, next);
        return next;
      },
      async settleVerifiedCommit(
        patch,
        { activity, expectedPipelineState, verifiedCommit },
      ) {
        if (run.workspace?.kind === "directory")
          throw new RunnerError(
            "Directory workflows cannot settle Git effects.",
            { code: "ERR_UNSAFE_WORKSPACE_ACCESS" },
          );
        await reconcileProviderResponse();
        let configurationFailure = null;
        try {
          await checkConfiguration();
        } catch (cause) {
          if (cause?.code !== "ERR_PROJECT_CONFIGURATION_CHANGED") throw cause;
          configurationFailure = cause;
        }
        // Drain any already detected stop activity before taking the lease.
        try {
          await monitor?.check();
        } catch (cause) {
          if (cause?.code !== "ERR_OPERATOR_STOP_BEFORE_COMMIT") throw cause;
        }
        let settlementActivity;
        const next = await runStore.settleCheckpoint(
          lease,
          (latest) => {
            if (
              !isDeepStrictEqual(latest.pipelineState, expectedPipelineState)
            ) {
              throw new RunnerError(
                "Commit checkpoint changed before settlement.",
                { code: "ERR_RUN_REVISION_CHANGED" },
              );
            }
            const settlement = stopSettlement(
              latest,
              patch,
              activity,
              configurationFailure,
              latest.stopRequest?.effectiveTiming === "after-current-commit" &&
                isDeepStrictEqual(
                  pipeline.resolveStopBoundary?.(
                    deepFreeze({ ...latest, ...patch }),
                  ),
                  latest.stopRequest.targetBoundary,
                ),
            );
            settlementActivity = settlement.activity;
            return {
              ...settlement,
              settlement: { kind: "commit", commit: verifiedCommit },
            };
          },
          { validate: pipeline.workflow.validateRun },
        );
        await publish(settlementActivity, next);
        return next;
      },
      async transition(
        patch,
        {
          activity,
          beforeAppend,
          expectedRevision,
          retainProviderRecovery,
          validate,
          retireTurnObservation,
          writableTurnLoss,
        } = {},
      ) {
        // Recovery completion appends bypass the validator, so a guarded
        // settlement never combines with pending response reconciliation.
        if (
          (beforeAppend !== undefined ||
            validate !== undefined ||
            retireTurnObservation !== undefined ||
            writableTurnLoss !== undefined) &&
          (providerResponseRole !== null || retainProviderRecovery)
        )
          throw new RunnerError(
            "A guarded transition cannot reconcile a provider response.",
            { code: "ERR_INVALID_TRANSITION_OPTIONS" },
          );
        // Reconcile safe content and correction accounting atomically with the
        // response reset, so owner loss cannot turn a retry into a second fix.
        const reconciled = retainProviderRecovery
          ? undefined
          : await reconcileProviderResponse({ patch, expectedRevision });
        if (retainProviderRecovery) providerResponseRole = null;
        if (reconciled !== undefined && activity == null) return reconciled;
        const next = await runStore.transitionRun(
          lease,
          patch,
          {
            activity,
            expectedRevision: reconciled?.revision ?? expectedRevision,
            writableCatalogRejection: catalogRetry.writableRejectionFor(
              patch.pause,
            ),
            commitCatalogRejection: catalogRetry.commitRejectionFor(
              patch.pipelineState?.pendingCommit,
            ),
          },
          { beforeAppend, validate, retireTurnObservation, writableTurnLoss },
        );
        await publish(activity, next);
        return next;
      },
      writePlan: async (writeOptions) => {
        await monitor?.check();
        return writePlan(run.taskPath, writeOptions);
      },
      writeRunArtifact: ({ path, content }) =>
        runStore.writeRunArtifact(lease, path, content),
    });
  }

  function selectedRoleAdapters(pipeline, run, lease) {
    const currentPolicies = { ...run.providerPolicies };
    let pendingPolicyReceipt = Promise.resolve();
    return roleAdapters(
      run,
      pipeline,
      adaptersFor(run, lease),
      providers,
      (role, receipt) => {
        const operation = pendingPolicyReceipt.then(async () => {
          const expected = currentPolicies[role];
          if (expected !== null) {
            if (!isDeepStrictEqual(expected, receipt)) {
              throw new RunnerError(
                `Provider policy changed for role ${role}.`,
                { code: "ERR_PROVIDER_POLICY_CHANGED" },
              );
            }
            return;
          }
          const next = await runStore.recordProviderPolicy(
            lease,
            role,
            receipt,
          );
          currentPolicies[role] = next.providerPolicies[role];
          await publish(
            {
              actor: "runner",
              phase: "runtime",
              kind: "provider-policy-recorded",
              message: `Recorded immutable provider policy for ${role}.`,
            },
            next,
          );
        });
        pendingPolicyReceipt = operation.catch(() => {});
        return operation;
      },
      async (role, sessionId, { status }) => {
        const activity = {
          actor: role,
          phase: "session",
          kind: "session-naming",
          message: `Session naming: ${status}.`,
        };
        const next = await runStore.recordSessionNaming(lease, {
          role,
          sessionId,
          status,
        });
        await publish(activity, next);
      },
    );
  }

  async function execute(
    pipeline,
    run,
    lease,
    action = null,
    verifyProviderPolicies = false,
    dispatch = null,
    {
      onRecoveryStage = () => {},
      configurationFailure = null,
      workspaceCaptured = false,
      volatileAbsence = false,
    } = {},
  ) {
    if (run.pipelineState.workflowState === "CANCELED") return run;
    if (
      run.schemaVersion !== RUN_STATE_SCHEMA_VERSION ||
      !isDeepStrictEqual(run.runtimeCompatibility, runRuntimeCompatibility(run))
    ) {
      throw new RunnerError(
        `Run ${run.runId} requires a persisted runtime migration.`,
        { code: "ERR_RUNTIME_MIGRATION_REQUIRED" },
      );
    }
    pipelineForRun(run, pipeline);
    if (inventoryCheckpoint(pipeline, run) && stopPending(run))
      return settleInventoryCheckpoint(run, lease);
    run = await recoverConfigurationRefusal(lease, run);
    if (configurationFailure === null)
      ({ run, failure: configurationFailure } = await checkProjectConfiguration(
        lease,
        run,
      ));
    if (
      configurationFailure !== null &&
      !isNonResumable(run) &&
      !stopPending(run) &&
      run.activeTurn === null &&
      run.preparation == null &&
      run.executionProcess === null &&
      run.executionResource == null
    ) {
      return pauseForProjectConfiguration(run, lease);
    }
    const settings = run.pipelineState.settings;
    if (!isRecord(settings)) {
      throw new RunnerError(`Run ${run.runId} has no resolved settings.`, {
        code: "ERR_MISSING_RUN_SETTINGS",
      });
    }
    let selected = selectedRoleAdapters(pipeline, run, lease);
    let baseRuntime =
      run.workspacePreparation == null
        ? runtimeFor(pipeline, lease, run, selected)
        : null;
    const reconcileStop = () =>
      reconcileStopCheckpoint({
        onRecoveryStage,
        inspectSessionProcesses,
        onRetiredProcess: (current) => noteScratchRetirement(lease, current),
        cleanupResources: (current) => cleanupExecutionResource(current, lease),
        run,
        pipeline,
        lease,
        runStore,
        runtime: baseRuntime,
        publish,
        configurationFailure,
        heldWritableTurnLoss: heldWritableLosses.get(lease),
      });
    if (stopPending(run)) return reconcileStop();
    // Recover an orphaned supervised process before examining or replaying work.
    let absence =
      volatileAbsence && run.preparation == null && !isNonResumable(run)
        ? { retired: null, dispatch }
        : null;
    run = await retirePreparation(run, lease, onRecoveryStage);
    const retired = run.executionProcess;
    if (retired !== null) {
      onRecoveryStage("process-recovery");
      const owner = await runStore.inspectExecutionProcess(run.runId);
      if (absence !== null) {
        const { status: _status, previousBoot, ...record } = owner ?? {};
        absence =
          previousBoot === true && isDeepStrictEqual(record, retired)
            ? { retired, dispatch }
            : null;
      }
      await terminateOwnedProcess(
        owner.pid,
        () => runStore.inspectExecutionProcess(run.runId),
        { inspectSessionProcesses },
      );
      noteScratchRetirement(lease, run);
      run = await runStore.recordExecutionProcess(lease, null);
      const checked = await checkProjectConfiguration(lease, run);
      run = checked.run;
      if (checked.failure !== null) configurationFailure = checked.failure;
    }
    if (configurationFailure !== null) absence = null;
    onRecoveryStage("resource-recovery");
    run = await cleanupExecutionResource(run, lease, absence);
    if (absence !== null && stopPending(run)) return reconcileStop();
    onRecoveryStage("state-recovery");
    run = await confirmHeldWritableLoss(lease, run);
    if (run.observations?.attempts.at(-1).status === "active")
      run = await runStore.recoverRun(lease);
    // Terminal pipeline states still retire owned work, but grant no new work.
    if (isNonResumable(run)) return run;
    if (
      configurationFailure !== null &&
      !stopPending(run) &&
      run.pause?.reason === "workspace_changed"
    )
      return pauseForProjectConfiguration(run, lease);
    if (
      ([
        "project_configuration_changed",
        "validation_policy_blocked",
        "workspace_changed",
      ].includes(run.pause?.reason) ||
        retainsWorkspaceBlocker(run, run.pause)) &&
      !stopPending(run)
    ) {
      // Saved safety blockers permit owned cleanup, never checkpoint replay.
      return run;
    }
    if (
      configurationFailure !== null &&
      !stopPending(run) &&
      (run.activeTurn === null || run.workspace?.kind === "directory")
    ) {
      return pauseForProjectConfiguration(run, lease);
    }
    assertRetainedScratchRetryAllowed(
      run,
      await runStore.loadRetainedScratchFailure?.(run.runId),
    );
    if (run.workspacePreparation != null) {
      // Detached readiness acknowledges durable, exclusively owned preparation;
      // it never waits for recursive capture or grants provider authority.
      const monitor = createStopMonitor({
        runId: run.runId,
        lease,
        runStore,
        publish,
      });
      try {
        await monitor.check();
        if (dispatch !== null) {
          run = await runStore.recordRecoveryDispatch(lease, dispatch, true);
          dispatch = null;
        }
        run = await runStore.loadRun(run.runId);
        run = await monitor.wait((signal) =>
          runStore.captureWorkspacePreparation(lease, {
            worktreeLease: heldWorktreeLeases.get(run.runId)?.lease,
            expectedRevision: run.revision,
            signal,
            select: (pending) =>
              selectWorkspacePreparation(pending, git, signal),
            capture: (pending) =>
              captureWorkspacePreparation(pending, workspace, signal, git),
          }),
        );
        await publish(
          {
            actor: "runner",
            phase: "workspace-preparation",
            kind: "captured",
            message: "Verified workspace preparation completed.",
          },
          run,
        );
      } catch (cause) {
        run = await runStore.loadRun(run.runId);
        if (!stopPending(run)) {
          if (!cause?.code?.startsWith("ERR_WORKSPACE_")) throw cause;
          return pauseForWorkspaceDrift(run, lease, cause);
        }
      } finally {
        await monitor.close();
      }
      run = await runStore.loadRun(run.runId);
      if (stopPending(run))
        return reconcileStopCheckpoint({
          onRecoveryStage,
          inspectSessionProcesses,
          onRetiredProcess: (current) => noteScratchRetirement(lease, current),
          cleanupResources: (current) =>
            cleanupExecutionResource(current, lease),
          run,
          pipeline,
          lease,
          runStore,
          runtime:
            run.workspacePreparation == null
              ? runtimeFor(
                  pipeline,
                  lease,
                  run,
                  selectedRoleAdapters(pipeline, run, lease),
                )
              : null,
          publish,
        });
      // The complete directory policy is now available to capability probes.
      await assertWorkspaceReadiness(
        pipeline,
        run.roles,
        providers,
        run.workspace?.policy ?? undefined,
      );
      selected = selectedRoleAdapters(pipeline, run, lease);
      baseRuntime = runtimeFor(pipeline, lease, run, selected);
      verifyProviderPolicies = true;
      workspaceCaptured = true;
    }
    // Capture already verified this exact complete binding under both owners.
    if (run.workspace?.kind === "directory" && !workspaceCaptured) {
      // This refusal uses persisted evidence and grants no workspace effects.
      const refusal = pipeline.preInspectionPause?.(run);
      if (refusal != null)
        return runStore.transitionRun(
          lease,
          refusal,
          { expectedRevision: run.revision },
          { validate: pipeline.workflow.validateRun },
        );
      try {
        await validatePersistedBoundary(run);
      } catch (cause) {
        // A failed capture cannot replace a terminal custom disposition.
        if (
          run.pipelineState.planKind === "custom" &&
          cause?.code === SNAPSHOT_RACE_CODE &&
          ["DONE", "FAILED"].includes(run.pipelineState.workflowState)
        )
          throw cause;
        const blocked = await pauseForEarlyBoundaryRace(run, lease, cause, {
          configurationFailure,
          onRecoveryStage,
        });
        if (blocked !== null) return blocked;
        const transcriptDrift = await pauseForSubmittedInitTranscriptDrift(
          pipeline,
          run,
          lease,
          cause,
        );
        if (transcriptDrift !== null) return transcriptDrift;
        const diagnosed = await pauseForInspectionFailure(
          pipeline,
          run,
          lease,
          cause,
        );
        if (diagnosed !== null) return diagnosed;
        if (!cause?.code?.startsWith("ERR_WORKSPACE_")) throw cause;
        return pauseForWorkspaceDrift(run, lease, cause);
      }
    }
    onRecoveryStage("checkpoint-continuation");
    if (
      verifyProviderPolicies &&
      pipeline.setup &&
      (run.pipelineState.publication !== null ||
        run.pipelineState.setupBaseline !== null)
    ) {
      // Runner-created directories change native read-policy identities. Accept
      // fresh read-only receipts only after the original publication proof,
      // without changing its selection or granting provider writes.
      const providerPolicies = await probeRequiredRoles(
        pipeline,
        run.roles,
        adaptersFor(run, lease),
        run.sessionLineage.source,
        providers,
        run.workspace.policy,
        (role, proof) => assertSetupProviderAuthority(run, role, proof),
      );
      try {
        await validatePersistedBoundary(run);
      } catch (cause) {
        const transcriptDrift = await pauseForSubmittedInitTranscriptDrift(
          pipeline,
          run,
          lease,
          cause,
        );
        if (transcriptDrift !== null) return transcriptDrift;
        const diagnosed = await pauseForInspectionFailure(
          pipeline,
          run,
          lease,
          cause,
        );
        if (diagnosed !== null) return diagnosed;
        throw cause;
      }
      if (!isDeepStrictEqual(providerPolicies, run.providerPolicies)) {
        if (run.activeTurn !== null)
          run = await runStore.finishAgentTurn(lease, run.activeTurn);
        const expectedPublication = run.pipelineState.publication;
        const expectedBaseline = run.pipelineState.setupBaseline;
        run = await runStore.bindWorkspaceReads(lease, {
          workspace: run.workspace,
          providerPolicies,
          expectedRevision: run.revision,
          worktreeLease: heldWorktreeLeases.get(run.runId)?.lease,
          assertAuthorized: (candidate) => {
            if (
              !isDeepStrictEqual(
                candidate.pipelineState.publication,
                expectedPublication,
              ) ||
              !isDeepStrictEqual(
                candidate.pipelineState.setupBaseline,
                expectedBaseline,
              )
            )
              throw new RunnerError(
                "Setup publication changed before read-policy recovery.",
                { code: "ERR_UNSAFE_WORKSPACE_ACCESS" },
              );
          },
        });
        selected = selectedRoleAdapters(pipeline, run, lease);
      }
    }
    const readHistory = async () => {
      const history = await runStore.loadRunHistory(run.runId, {
        stream: true,
        includeMigrationProof: true,
      });
      if (!isDeepStrictEqual(history.run, run))
        throw new RunnerError("Run changed before checkpoint continuation.", {
          code: "ERR_RUN_REVISION_CHANGED",
        });
      return history;
    };
    const lossHistory =
      pipeline.writableTurnLoss === true &&
      run.activeTurn !== null &&
      runStore.loadRunHistory !== undefined
        ? await readHistory()
        : null;
    if (
      configurationFailure !== null &&
      lossHistory?.writableTurnLoss != null &&
      !stopPending(run)
    )
      return pauseForProjectConfiguration(run, lease);
    // A proven loss only reconciles the saved effects. Provider readiness
    // cannot block settlement or restoration of its terminal checkpoint.
    const settlesWritableLoss =
      lossHistory?.writableTurnLoss != null ||
      retainsWritableLoss(pipeline, run);
    // A cold audit can finish report recovery without provider work. Its
    // workflow checks the frozen role policy before reserving another pass.
    if (
      verifyProviderPolicies &&
      (workspaceCaptured || !pipeline.deferResumeProviderProbes?.(run)) &&
      !settlesWritableLoss &&
      (run.pause?.reason !== "environment_blocked" ||
        run.pause.code === PLAN_PROGRESS_PUBLICATION_CODE) &&
      // The pipeline runs these probes itself after consuming its offer.
      pipeline.defersProviderProbes?.(run) !== true
    ) {
      const migrationRequired = Object.entries(run.providerPolicies).some(
        ([role, receipt]) => role !== "arbiter" && receipt === null,
      );
      for (const [role, adapter] of Object.entries(selected)) {
        if (role !== "arbiter") await adapter.probe();
      }
      if (migrationRequired) {
        run = await runStore.loadRun(run.runId);
      }
    }
    if (dispatch !== null)
      run = await runStore.recordRecoveryDispatch(lease, dispatch, true);
    let interruptedWritableNoEffect = false;
    if (pipeline.prepareRecovery !== undefined && runStore.loadRunHistory) {
      const history =
        lossHistory?.run.revision === run.revision
          ? lossHistory
          : await readHistory();
      await pipeline.prepareRecovery(run, history);
      interruptedWritableNoEffect =
        history.hasWritableCatalogRejection === true;
    }
    const monitor = createStopMonitor({
      runId: run.runId,
      lease,
      runStore,
      publish,
    });
    let completed;
    let inspectionFailure = null;
    let workspaceFailure = null;
    let progressFailure = null;
    let executionFailure;
    try {
      await monitor.check();
      await publishPlanProgress(
        run,
        pipeline.projections.planProgress?.(run) ?? null,
      );
      completed = await pipeline.workflow.run({
        action,
        run,
        settings,
        interruptedWritableNoEffect,
        runtime: runtimeFor(
          pipeline,
          lease,
          run,
          selected,
          monitor,
          (cause) => {
            if (cause?.code === "ERR_PROJECT_CONFIGURATION_CHANGED") {
              configurationFailure = cause;
            }
          },
        ),
      });
    } catch (cause) {
      executionFailure = cause;
      if (cause?.code === "ERR_PROJECT_CONFIGURATION_CHANGED") {
        configurationFailure = cause;
      } else if (
        unverifiedCustodyBoundaries.has(cause) ||
        isUnconfirmedExecutionReceipt(cause)
      ) {
        // A stopped attempt needs confirmed ownership and publication proof.
        throw cause;
      } else if (
        cause !== undefined &&
        heldWritableLosses.get(lease)?.workspaceFailure === cause
      ) {
        workspaceFailure = cause;
      } else {
        const latest = await runStore
          .loadRun(run.runId)
          .catch((readFailure) => {
            if (heldWritableLosses.get(lease)?.cause === cause) {
              if (heldScratch.has(lease)) markResourceRetained(cause);
              throw cause;
            }
            throw readFailure;
          });
        if (pipeline.inspectionFailure?.(latest, cause, null) != null)
          inspectionFailure = cause;
        else if (
          cause?.code === PLAN_PROGRESS_PUBLICATION_CODE &&
          !stopPending(latest) &&
          latest.activeTurn === null &&
          latest.executionProcess === null &&
          latest.executionResource === null &&
          latest.preparation == null &&
          pipeline.progressPublicationPause?.(latest) != null
        )
          progressFailure = cause;
        else if (!stopPending(latest)) throw cause;
      }
    } finally {
      try {
        await monitor.close();
      } catch (cause) {
        const established = isExecutionOwnershipFailure(executionFailure)
          ? executionFailure
          : heldScratch.has(lease)
            ? (heldWritableLosses.get(lease)?.cause ?? executionFailure)
            : undefined;
        if (established === undefined) throw cause;
        markResourceRetained(established);
        throw established;
      }
    }
    let latest = await runStore.loadRun(run.runId);
    const heldLoss = heldWritableLosses.get(lease);
    if (inspectionFailure !== null) {
      const diagnosed = await pauseForInspectionFailure(
        pipeline,
        latest,
        lease,
        inspectionFailure,
      );
      if (diagnosed === null) throw inspectionFailure;
      return diagnosed;
    }
    if (
      heldLoss !== undefined &&
      !stopPending(latest) &&
      (configurationFailure !== null || workspaceFailure !== null)
    )
      latest = await persistHeldWritableLoss(runStore, lease, latest, heldLoss);
    if (progressFailure !== null && !stopPending(latest)) {
      const paused = await pauseForProgressPublication(
        pipeline,
        latest,
        lease,
        progressFailure,
      );
      if (paused.stopRace === undefined) return paused.run;
      latest = await runStore.loadRun(run.runId);
      if (!stopPending(latest)) throw paused.stopRace;
    }
    if (stopPending(latest)) {
      if (inventoryCheckpoint(pipeline, latest))
        return settleInventoryCheckpoint(latest, lease);
      // Reconcile any saved observation before stop settlement can retire
      // the turn, even if project configuration has since been restored.
      const current = await recoverConfigurationRefusal(lease, latest);
      return reconcileStopCheckpoint({
        onRecoveryStage,
        inspectSessionProcesses,
        onRetiredProcess: (current) => noteScratchRetirement(lease, current),
        cleanupResources: (current) => cleanupExecutionResource(current, lease),
        run: current,
        pipeline,
        lease,
        runStore,
        runtime: baseRuntime,
        publish,
        preEffectRejection: monitor.preEffectRejection,
        writableNoEffectTurn: monitor.writableNoEffectTurn,
        heldWritableTurnLoss: heldLoss,
        boundaryFailure: workspaceFailure,
        configurationFailure,
      });
    }
    if (workspaceFailure !== null)
      return pauseForWorkspaceDrift(latest, lease, workspaceFailure, {
        configurationFailure,
      });
    if (
      configurationFailure !== null &&
      latest.pipelineState.workflowState !== "CANCELED" &&
      latest.pause?.reason !== "operator_paused"
    ) {
      return pauseForProjectConfiguration(latest, lease);
    }
    return completed;
  }

  function isCustomDirectoryRun(run) {
    return (
      run.workspace?.kind === "directory" &&
      run.pipelineState.planKind === "custom"
    );
  }

  // Stop settlement retaining a saved custom blocker can also migrate its
  // checkpoint, which custody kept at the saved pipeline state version.
  function retainsCustomBlocker(run) {
    return (
      isCustomDirectoryRun(run) &&
      [
        "workspace_changed",
        "project_configuration_changed",
        "validation_policy_blocked",
      ].includes((run.pause?.operatorResume?.pause ?? run.pause)?.reason)
    );
  }

  function reconcileStopCheckpoint(options) {
    return reconcileOperatorStop({
      ...options,
      recoverActions: options.pipeline.recoverActions
        ? (run) => recoverPipelineActions(options.pipeline, run)
        : undefined,
    });
  }

  async function reconcilePendingStop(
    lease,
    runId,
    {
      boundaryFailure = null,
      configurationFailure = null,
      onRecoveryStage = () => {},
    } = {},
  ) {
    let current = await runStore.loadRun(runId);
    const heldLoss = heldWritableLosses.get(lease);
    boundaryFailure ??= heldLoss?.workspaceFailure ?? null;
    configurationFailure ??= heldLoss?.configurationFailure ?? null;
    const { pipeline, run: compatible } = pipelineForRun(current, undefined, {
      allowMigration:
        isCustomDirectoryRun(current) ||
        inventoryCheckpoint(getPipeline(current.pipelineId), current),
    });
    if (inventoryCheckpoint(pipeline, current))
      return settleInventoryCheckpoint(current, lease);
    try {
      await verifyCustodyBoundary(current, lease);
    } catch (cause) {
      if (boundaryFailure === null) {
        const blocked = await pauseForEarlyBoundaryRace(current, lease, cause, {
          configurationFailure,
          onRecoveryStage,
        });
        if (blocked !== null) return blocked;
      }
      throw cause;
    }
    current = await recoverConfigurationRefusal(lease, current);
    if (configurationFailure === null)
      ({ run: current, failure: configurationFailure } =
        await checkProjectConfiguration(lease, current));
    const migrationNeeded = requiresRunMigration(current, compatible);
    const savedPause = current.pause?.operatorResume?.pause ?? current.pause;
    // Publish a newly observed boundary failure with the upgrade so that an
    // interrupted acknowledgement cannot leave a clean-looking pending stop.
    const combinedMigration =
      migrationNeeded &&
      (boundaryFailure !== null ||
        (current.schemaVersion === RUN_STATE_SCHEMA_VERSION &&
          compatible.pipelineStateVersion !== current.pipelineStateVersion &&
          retainsCustomBlocker(current) &&
          (configurationFailure === null ||
            savedPause?.snapshotRace !== undefined ||
            savedPause?.reason === "project_configuration_changed")));
    // State 52 can publish the safety outcome at its saved checkpoint.
    // Its exact upgrade cannot carry a second, field-changing settlement.
    const settleBeforeMigration =
      combinedMigration && current.pipelineStateVersion === 52;
    return reconcileStopCheckpoint({
      onRecoveryStage,
      inspectSessionProcesses,
      onRetiredProcess: (current) => noteScratchRetirement(lease, current),
      cleanupResources: (current) => cleanupExecutionResource(current, lease),
      run: current,
      pipeline,
      lease,
      runStore,
      publish,
      runtime:
        current.workspacePreparation == null
          ? runtimeFor(
              pipeline,
              lease,
              current,
              selectedRoleAdapters(pipeline, current, lease),
            )
          : null,
      configurationFailure,
      boundaryFailure,
      heldWritableTurnLoss: heldLoss,
      ...(settleBeforeMigration
        ? {
            validate: (next) =>
              pipelineForRun(next, pipeline, { allowMigration: true }),
          }
        : combinedMigration
          ? { compatibleWorkspaceState: compatible }
          : migrationNeeded
            ? {
                migrateAfterRetirement: (retired) =>
                  migrateCompatibleRun(
                    lease,
                    pipeline,
                    pipelineForRun(retired, pipeline, { allowMigration: true })
                      .run,
                  ),
              }
            : {}),
    });
  }

  async function confirmHeldWritableLoss(lease, run) {
    return persistHeldWritableLoss(
      runStore,
      lease,
      run,
      heldWritableLosses.get(lease),
    );
  }

  async function assertHeldCustodyConfirmed(
    lease,
    runId,
    { reconcileStop = false } = {},
  ) {
    if (heldScratch.has(lease)) {
      const run = await runStore.loadRun(runId);
      if (reconcileStop && stopPending(run))
        throw new RunnerError("Storage settlement precedes lease release.", {
          code: "ERR_STOP_RECONCILIATION_REQUIRED",
        });
      throw codexCustodyFailure();
    }
    const held = heldWritableLosses.get(lease);
    let needsStop;
    try {
      // The store's lease also guards durable custody on release. A minimal
      // injected store can expose only that release boundary on early failure.
      if (
        held === undefined &&
        !(await runStore.hasPendingRetainedWritableLoss?.(runId))
      )
        return;
      const run = await runStore.loadRun(runId);
      needsStop =
        reconcileStop &&
        stopPending(run) &&
        (run.preparation != null ||
          run.executionProcess !== null ||
          run.executionResource !== null);
      const alreadyConfirmed =
        held !== undefined &&
        run.observations?.attempts.some(({ writableTurnLoss }) =>
          isDeepStrictEqual(writableTurnLoss, held.proof),
        );
      if (!needsStop && !alreadyConfirmed)
        await confirmHeldWritableLoss(lease, run);
    } catch (cause) {
      const error = new RunnerError(
        "The held writable-loss proof is not confirmed.",
        {
          cause,
          code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
        },
      );
      error.executionResourceRetained = true;
      throw error;
    }
    if (needsStop)
      throw new RunnerError(
        "Storage settlement precedes writable-loss confirmation.",
        {
          code: "ERR_STOP_RECONCILIATION_REQUIRED",
        },
      );
  }

  async function releaseRunLease(lease, runId, { reconcileStop = true } = {}) {
    try {
      for (let attempt = 0; attempt < 5; attempt += 1) {
        try {
          await assertHeldCustodyConfirmed(lease, runId, { reconcileStop });
          await lease.release();
          heldWritableLosses.delete(lease);
          return;
        } catch (cause) {
          if (
            !reconcileStop ||
            cause?.code !== "ERR_STOP_RECONCILIATION_REQUIRED"
          )
            throw cause;
          const current = await runStore.loadRun(runId);
          try {
            await withStopReconciliationLease(
              current,
              () => reconcilePendingStop(lease, runId),
              lease,
            );
          } catch (reconciliationCause) {
            // Publication may fail after durable settlement. The state-owned
            // release still rejects any pending stop or uncertain execution.
            try {
              await assertHeldCustodyConfirmed(lease, runId);
              await lease.release();
              heldWritableLosses.delete(lease);
            } catch {}
            throw reconciliationCause;
          }
        }
      }
      throw new RunnerError("Operator stop reconciliation is still pending.", {
        code: "ERR_STOP_RECONCILIATION_REQUIRED",
      });
    } finally {
      // A retained handle starts its next operation with fresh native probes.
      operationAdapters.delete(lease);
    }
  }

  async function withStopReconciliationLease(
    run,
    operation,
    executionLease,
    { requireWorkspaceLease = false } = {},
  ) {
    const current = await runStore.loadRun(run.runId);
    const { pipeline } = pipelineForRun(current, undefined, {
      allowMigration:
        isCustomDirectoryRun(current) ||
        inventoryCheckpoint(getPipeline(current.pipelineId), current),
    });
    let ownership = heldWorktreeLeases.get(current.runId);
    if (
      !requireWorkspaceLease &&
      stopPending(current) &&
      pipeline.classifyStopCheckpoint?.(
        current,
        await runStore.loadStopCheckpoint(current.runId),
      ) === "pre-work" &&
      ownership === undefined
    ) {
      return operation(current);
    }
    if (!requiresLease(current)) {
      return operation(current);
    }
    if (ownership === undefined) {
      ownership = {
        lease: await runStore.acquireWorktreeLease(
          leasePath(current),
          current.runId,
        ),
        projectPath: leasePath(current),
        runId: current.runId,
      };
      heldWorktreeLeases.set(current.runId, ownership);
    } else if (ownership.projectPath !== leasePath(current)) {
      throw new RunnerError("Held worktree lease boundary changed.", {
        code: "ERR_RUN_PATH_CHANGED",
      });
    }
    return withHeldWorktreeLease(
      ownership,
      () => operation(current),
      executionLease,
    );
  }

  async function releaseWorktreeLease(
    ownership,
    executionLease,
    { reconcileStop = true } = {},
  ) {
    for (let attempt = 0; ; attempt += 1) {
      try {
        await releaseHeldWorktreeLease(ownership, executionLease, {
          reconcileStop,
        });
        return;
      } catch (cause) {
        if (
          !reconcileStop ||
          cause?.code !== "ERR_STOP_RECONCILIATION_REQUIRED" ||
          executionLease === undefined ||
          attempt >= 4
        ) {
          throw cause;
        }
        try {
          await reconcilePendingStop(executionLease, ownership.runId);
        } catch (reconciliationCause) {
          // Settlement may have committed before its public activity failed.
          // Release only if durable state now permits it, then retain the
          // reconciliation failure as the operation's primary result.
          try {
            await releaseHeldWorktreeLease(ownership, executionLease, {
              reconcileStop: false,
            });
          } catch {}
          throw reconciliationCause;
        }
      }
    }
  }

  async function releaseHeldWorktreeLease(
    ownership,
    executionLease,
    { reconcileStop },
  ) {
    await assertHeldCustodyConfirmed(executionLease, ownership.runId, {
      reconcileStop,
    });
    const infrastructure = heldInfrastructureLeases.get(ownership.runId);
    if (infrastructure !== undefined)
      await releaseInfrastructureLease(infrastructure);
    await ownership.lease.release();
    if (heldWorktreeLeases.get(ownership.runId) === ownership) {
      heldWorktreeLeases.delete(ownership.runId);
    }
  }

  async function releaseInfrastructureLease(ownership) {
    await ownership.lease.release();
    if (heldInfrastructureLeases.get(ownership.runId) === ownership)
      heldInfrastructureLeases.delete(ownership.runId);
  }

  async function withInfrastructureLease(
    runId,
    projectPath,
    operation,
    executionLease,
  ) {
    const ownership = heldInfrastructureLeases.get(runId) ?? {
      lease: await runStore.acquireInfrastructureLease(projectPath, runId),
      projectPath,
      runId,
    };
    if (ownership.projectPath !== projectPath)
      throw new RunnerError("Held infrastructure lease boundary changed.", {
        code: "ERR_RUN_PATH_CHANGED",
      });
    heldInfrastructureLeases.set(runId, ownership);
    let operationFailure = null;
    try {
      return await operation(ownership.lease);
    } catch (cause) {
      operationFailure = cause;
      throw cause;
    } finally {
      // The enclosing workspace release will confirm any retained loss before
      // releasing either reservation.
      if (
        !heldWritableLosses.has(executionLease) &&
        !heldScratch.has(executionLease)
      ) {
        try {
          await releaseInfrastructureLease(ownership);
        } catch (cause) {
          // Durable scratch alone triggers this release guard after process
          // retirement. Preserve the refusal that explains the custody hold.
          if (
            operationFailure instanceof RunnerError &&
            operationFailure.code === "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" &&
            ownershipDiagnosticFrom(operationFailure)?.site ===
              "codex-cold-scratch-custody" &&
            cause instanceof RunStoreError &&
            cause.code === "ERR_EXECUTION_PROCESS_ACTIVE" &&
            ownershipDiagnosticFrom(cause)?.site === "state-process-active"
          )
            throw operationFailure;
          throw cause;
        }
      }
    }
  }

  async function withWorktreeLease(
    run,
    operation,
    executionLease,
    {
      onInspectionFailure = (diagnosed) => diagnosed,
      configurationFailure = null,
    } = {},
  ) {
    if (!requiresLease(run)) {
      return operation();
    }
    const ownership = heldWorktreeLeases.get(run.runId) ?? {
      lease: await runStore.acquireWorktreeLease(leasePath(run), run.runId),
      projectPath: leasePath(run),
      runId: run.runId,
    };
    if (ownership.projectPath !== leasePath(run))
      throw new RunnerError("Held worktree boundary changed.", {
        code: "ERR_RUN_PATH_CHANGED",
      });
    heldWorktreeLeases.set(run.runId, ownership);
    return withHeldWorktreeLease(
      ownership,
      async () => {
        if (
          run.workspace?.kind === "directory" &&
          !inventoryCheckpoint(getPipeline(run.pipelineId), run)
        ) {
          try {
            await validatePersistedBoundary(run, { frozenContent: false });
          } catch (cause) {
            const blocked = await pauseForEarlyBoundaryRace(
              run,
              executionLease,
              cause,
              { configurationFailure },
            );
            if (blocked !== null) return onInspectionFailure(blocked);
            const pipeline = getPipeline(run.pipelineId);
            if (executionLease === undefined || !pipeline?.inspectionFailure)
              throw cause;
            await runStore.assertWorkspaceLease(
              executionLease,
              ownership.lease,
              ownership.projectPath,
            );
            const diagnosed = await pauseForInspectionFailure(
              pipeline,
              await runStore.loadRun(run.runId),
              executionLease,
              cause,
              "preparation",
            );
            if (diagnosed === null) throw cause;
            return onInspectionFailure(diagnosed);
          }
        }
        const root = run.pipelineState.clarificationRoot;
        const name =
          typeof root === "string" ? relative(ownership.projectPath, root) : "";
        return isAbsolute(name) || name === ".." || name.startsWith(`..${sep}`)
          ? withInfrastructureLease(run.runId, root, operation, executionLease)
          : operation();
      },
      executionLease,
    );
  }

  async function withHeldWorktreeLease(ownership, operation, executionLease) {
    let operationFailure = null;
    try {
      return await operation();
    } catch (cause) {
      operationFailure = cause;
      throw cause;
    } finally {
      try {
        await releaseWorktreeLease(ownership, executionLease, {
          reconcileStop:
            !unverifiedCustodyBoundaries.has(operationFailure) &&
            !isUnconfirmedExecutionReceipt(operationFailure),
        });
      } catch (cause) {
        if (
          isExecutionOwnershipFailure(operationFailure) ||
          (operationFailure != null &&
            cause?.code === "ERR_EXECUTION_RECEIPT_UNPUBLISHED" &&
            cause.cause === operationFailure)
        ) {
          throw operationFailure;
        }
        throw cause;
      }
    }
  }

  async function discoverWorkspaceBoundary(
    pipeline,
    input,
    configuration,
    initialBoundary,
  ) {
    const boundary = await runStore.validateStateBoundary(input);
    const settings = resolvePipelineSettings(
      pipeline.id,
      configuration,
      input.settingOverrides,
      providers,
    );
    const selection = await workspaceSelection(
      pipeline,
      {
        ...input,
        ...boundary,
        settingOverrides: settings,
        preliminary: true,
      },
      workspace,
    );
    const configurationPath = resolve(
      boundary.projectPath,
      input.projectConfigurationPath ??
        join(DEFAULT_ARTIFACT_ROOT, PROJECT_CONFIG_FILENAME),
    );
    const localPath = relative(boundary.projectPath, configurationPath);
    const external =
      input.projectConfigurationPath !== undefined &&
      (isAbsolute(localPath) ||
        localPath === ".." ||
        localPath.startsWith(`..${sep}`));
    if (!pipeline.resolveWorkspace) {
      // Fixed Git workspaces also rebase the target; retain external selectors.
      return {
        ...(initialBoundary ??
          (await validateBoundary({ ...input, ...boundary }, selection))),
        ...(external ? { projectConfigurationPath: configurationPath } : {}),
      };
    }
    // Resolve an explicit external overlay before selecting Git versus directory
    // semantics, just as with an existing integrated project configuration.
    if (external) {
      try {
        await loadProjectConfiguration({
          configurationPath,
          inspectPath: (request) => workspace.inspectPath(request),
          workspaceKind: "directory",
          projectPath: boundary.projectPath,
          providers,
          runnerConfiguration: configuration,
        });
        return boundary;
      } catch (cause) {
        if (cause?.code !== "ERR_PROJECT_CONFIGURATION_BINDING") throw cause;
      }
      // A Git selection may name a subdirectory of the bound target. Keep the
      // exact external selector when resolving that target to its worktree root.
      return {
        ...(await runStore.validateStateBoundary({
          ...boundary,
          projectPath: await workspace.exclusionPath({
            workspacePath: boundary.projectPath,
          }),
        })),
        projectConfigurationPath: configurationPath,
      };
    }
    if (selection.kind === "directory" && selection.sourceScope !== "git")
      return boundary;
    if (
      localPath !== "" &&
      !isAbsolute(localPath) &&
      localPath !== ".." &&
      !localPath.startsWith(`..${sep}`) &&
      (
        await workspace.inspectPath({
          projectPath: boundary.projectPath,
          path: configurationPath,
        })
      ).exists
    )
      return boundary;
    return runStore.validateStateBoundary({
      ...boundary,
      projectPath: await workspace.exclusionPath({
        workspacePath: boundary.projectPath,
      }),
    });
  }

  async function validateBoundary(input, selection) {
    const projectPath = assertNonEmptyString(
      input?.projectPath,
      "run.projectPath",
    );
    const taskPath = assertNonEmptyString(input?.taskPath, "run.taskPath");
    if (
      selection === undefined &&
      getPipeline(input.pipelineId)?.resolveWorkspace
    ) {
      const normalized = normalizeRunInput(input, providers);
      const pipeline = getPipeline(input.pipelineId);
      const configuration = await loadConfiguration();
      const boundary = await discoverWorkspaceBoundary(
        pipeline,
        normalized,
        configuration,
      );
      const project = await loadProjectConfiguration({
        configurationPath:
          boundary.projectConfigurationPath ??
          normalized.projectConfigurationPath,
        inspectPath: (request) => workspace.inspectPath(request),
        workspaceKind: "directory",
        projectPath: boundary.projectPath,
        providers,
        runnerConfiguration: configuration,
      });
      const resolved = resolvePipelineConfiguration(
        pipeline.id,
        configuration,
        normalized.roleOverrides,
        normalized.executionOverrides,
        normalized.sourceSession,
        project?.configuration ?? null,
        normalized.settingOverrides,
        providers,
      );
      selection = await workspaceSelection(
        pipeline,
        {
          ...normalized,
          ...boundary,
          settingOverrides: resolved.settings,
        },
        workspace,
      );
      const selectedBoundary = await validateBoundary(
        selection.kind === "directory"
          ? normalized
          : { ...normalized, ...boundary },
        selection,
      );
      if (
        project !== null &&
        project.protection.projectPath !== selectedBoundary.projectPath
      ) {
        await loadProjectConfiguration({
          configurationPath: project.path,
          inspectPath: (request) =>
            (selection.kind === "directory" ? workspace : git).inspectPath(
              request,
            ),
          workspaceKind: selection.kind,
          projectPath: selectedBoundary.projectPath,
          providers,
          runnerConfiguration: configuration,
        });
      }
      return selectedBoundary;
    }
    selection ??=
      input.pipelineId === undefined
        ? { kind: "git" }
        : await workspaceSelection(
            getPipeline(input.pipelineId),
            normalizeRunInput(input, providers),
            workspace,
          );
    if (selection.kind === "directory") {
      const boundary = await runStore.validateStateBoundary({
        projectPath:
          selection.sourceScope === "git"
            ? await git.resolveProject(projectPath)
            : projectPath,
        taskPath,
      });
      if (selection.preparation !== "deferred")
        await workspace.inspect({
          workspacePath: boundary.projectPath,
          taskPath: boundary.taskPath,
          stateRoot: resolve(runStore.rootPath),
        });
      await runStore.validateStateBoundary({
        projectPath: await workspace.exclusionPath({
          workspacePath: boundary.projectPath,
        }),
        taskPath: boundary.taskPath,
      });
      return boundary;
    }
    const discovery = await git.preflight({
      allowedPaths: [],
      projectPath,
      requireClean: false,
      requireIdentity: false,
      requiredIgnoredPaths: [],
    });
    const repositoryPath = discovery?.snapshot?.projectPath;
    if (
      typeof repositoryPath !== "string" ||
      resolve(repositoryPath) !== repositoryPath
    ) {
      throw new RunnerError("Git preflight returned an invalid project root.", {
        code: "ERR_INVALID_PROJECT_ROOT",
      });
    }
    return runStore.validateStateBoundary({
      projectPath: repositoryPath,
      taskPath,
    });
  }

  async function validatePersistedBoundary(
    run,
    { frozenContent = true, verifyDeclarations = false } = {},
  ) {
    const inspectBoundary = (operation) =>
      observeSnapshotRace(
        { guard: "persisted-boundary", checkpoint: "resume-boundary" },
        operation,
      );
    // A saved rendering refusal with nothing to retire needs only canonical
    // paths and the exclusion key, so it stops before walking any artifact.
    // Any recorded custody keeps control confinement before its retirement.
    const deferred =
      run.workspacePreparation != null ||
      (run.workspace?.kind === "directory" &&
        (verifyDeclarations ||
          (run.activeTurn == null &&
            run.preparation == null &&
            run.executionProcess == null &&
            run.executionResource == null &&
            getPipeline(run.pipelineId)?.preInspectionPause?.(run) != null)));
    const boundary = await inspectBoundary(() =>
      validateBoundary(
        run,
        deferred
          ? { kind: "directory", preparation: "deferred" }
          : (run.workspace ?? { kind: "git" }),
      ),
    );
    if (
      boundary.projectPath !== run.projectPath ||
      boundary.taskPath !== run.taskPath
    ) {
      throw new RunnerError(
        `Run ${run.runId} canonical project or task path changed.`,
        { code: "ERR_RUN_PATH_CHANGED" },
      );
    }
    const binding = run.workspacePreparation ?? run.workspace;
    if (
      run.workspacePreparation != null ||
      run.workspace?.kind === "directory"
    ) {
      if (resolve(runStore.rootPath) !== binding.policy.stateRoot)
        throw new RunnerError("Workspace state binding changed.", {
          code: "ERR_RUN_PATH_CHANGED",
        });
      if (verifyDeclarations && run.workspacePreparation == null)
        return inspectBoundary(() =>
          verifyBoundWorkspacePaths(binding, workspace),
        );
      if (
        (await inspectBoundary(() =>
          workspace.exclusionPath({ workspacePath: run.projectPath }),
        )) !== binding.leasePath
      )
        throw new RunnerError("Workspace exclusion key changed.", {
          code: "ERR_RUN_PATH_CHANGED",
        });
      // Retirement needs canonical paths and current control confinement, not
      // acceptance of the inspected bytes. Frozen inputs are checked after
      // verified process/resource recovery and before any new provider work.
      if (frozenContent && run.workspacePreparation == null)
        await inspectBoundary(() => inspectPipelineWorkspace(run));
    }
  }

  async function verifyCustodyBoundary(run, lease) {
    if (
      run.workspace?.kind !== "directory" ||
      run.pipelineState.planKind !== "custom" ||
      (run.preparation == null &&
        run.executionProcess === null &&
        run.executionResource === null)
    )
      return;
    try {
      await runStore.assertWorkspaceLease(
        lease,
        heldWorktreeLeases.get(run.runId)?.lease,
        leasePath(run),
      );
      await validatePersistedBoundary(run, { frozenContent: false });
    } catch (cause) {
      if (cause instanceof Error) unverifiedCustodyBoundaries.add(cause);
      throw cause;
    }
  }

  function setupInspectionRuntime(run) {
    return createSetupRuntime({
      run,
      workspace,
      git,
      runStore,
      providers,
      loadConfiguration,
    });
  }

  function recoverPipelineActions(pipeline, run) {
    if (pipeline.recoverActions)
      return pipeline.recoverActions(run, setupInspectionRuntime(run));
  }

  async function inspectPipelineWorkspace(run) {
    const pipeline = getPipeline(run.pipelineId);
    if (
      pipeline?.inspectWorkspace &&
      (run.pipelineState.publication !== null ||
        run.pipelineState.setupBaseline !== null)
    )
      return pipeline.inspectWorkspace(run, setupInspectionRuntime(run));
    return inspectBoundWorkspace(run.workspace, workspace, git);
  }

  function assertSetupProviderAuthority(run, role, proof) {
    if (
      capabilityAuthorityFingerprint(proof) !==
      run.pipelineState.providerAuthority[role]
    )
      throw new RunnerError(
        "Setup provider authority changed; start a new run.",
        { code: "ERR_PROVIDER_POLICY_CHANGED" },
      );
  }

  async function result(run, status = {}) {
    return Object.freeze({
      directoryPath: await runStore.getRunDirectory(run.runId),
      run,
      observations: deepFreeze(projectObservations(run)),
      ...status,
    });
  }

  function projectRetainedScratchFailure(run, failure) {
    if (failure == null || failure.restatement !== undefined) return {};
    const pending = stopPending(run);
    if (!pending && (isTerminalForOperatorStop(run) || isNonResumable(run)))
      return {};
    return {
      retainedScratchFailure: {
        providerCode: failure.code,
        diagnosticClass: failure.failure.failureClass,
        nextAction: pending ? "resume-stop" : "cancel",
      },
    };
  }

  async function executionResult(runId) {
    if (!runStore.loadRunHistory) return result(await runStore.loadRun(runId));
    const { run, retainedScratchFailure } = await runStore.loadRunHistory(
      runId,
      { stream: true },
    );
    return result(
      run,
      run.pause?.reason === "operator_paused"
        ? projectRetainedScratchFailure(run, retainedScratchFailure)
        : {},
    );
  }

  function requiresRunMigration(stored, compatible) {
    return (
      stored.schemaVersion !== RUN_STATE_SCHEMA_VERSION ||
      !isDeepStrictEqual(
        stored.runtimeCompatibility,
        runRuntimeCompatibility({
          pipelineId: stored.pipelineId,
          pipelineStateVersion: compatible.pipelineStateVersion,
        }),
      ) ||
      stored.pipelineStateVersion !== compatible.pipelineStateVersion
    );
  }

  async function migrateCompatibleRun(
    lease,
    pipeline,
    compatible,
    { progress = true } = {},
  ) {
    const { runnerVersion, runStateVersion } =
      runRuntimeCompatibility(compatible);
    const activity = {
      actor: "runner",
      phase: "runtime",
      kind: "migrated",
      message:
        `Migrated run state for ${pipeline.id} to runtime ` +
        `${runnerVersion}:${runStateVersion} and pipeline state ` +
        `${compatible.pipelineStateVersion}.`,
    };
    const run = await runStore.migrateRun(
      lease,
      {
        pipelineState: compatible.pipelineState,
        pipelineStateVersion: compatible.pipelineStateVersion,
      },
      { activity },
    );
    await publish(activity, run, { progress });
    return run;
  }

  async function recoverCompatibleRun(
    lease,
    runId,
    { validatePreparedRun, onRecoveryStage = () => {} } = {},
  ) {
    let storedRun = await runStore.loadRun(runId);
    if (await runStore.hasPendingRetainedWritableLoss?.(runId))
      storedRun = await confirmHeldWritableLoss(lease, storedRun);
    storedRun = await recoverConfigurationRefusal(lease, storedRun);
    let configurationFailure = null;
    // Restoring a retained safety blocker grants no workspace access.
    const retained = storedRun.pause?.operatorResume?.pause;
    if (
      storedRun.pipelineState.workflowState !== "CANCELED" &&
      !hasSubmittedClarificationDrift(storedRun, retained ?? null) &&
      !(
        retained?.reason === "project_configuration_changed" &&
        retained.snapshotRace !== undefined
      )
    ) {
      ({ run: storedRun, failure: configurationFailure } =
        await checkProjectConfiguration(lease, storedRun));
      // A published restatement safety stop, a settled native writable
      // loss, or a certified or published pipeline blocker retains its own
      // evidence.
      if (
        configurationFailure !== null &&
        (retainsRestatementStop(storedRun) ||
          retainsWritableLoss(getPipeline(storedRun.pipelineId), storedRun) ||
          hasPendingCertificate(getPipeline(storedRun.pipelineId), storedRun) ||
          retainsWorkspaceBlocker(storedRun, retained ?? storedRun.pause))
      )
        configurationFailure = null;
      if (
        configurationFailure !== null &&
        !isNonResumable(storedRun) &&
        !stopPending(storedRun) &&
        storedRun.activeTurn === null &&
        storedRun.preparation == null &&
        storedRun.executionProcess === null &&
        storedRun.executionResource == null
      ) {
        const pipeline = getPipeline(storedRun.pipelineId);
        if (pipeline === undefined) {
          throw new RunnerError(`Unknown pipeline: ${storedRun.pipelineId}.`, {
            code: "ERR_UNKNOWN_PIPELINE",
          });
        }
        return Object.freeze({
          pipeline,
          run: await pauseForProjectConfiguration(storedRun, lease),
          configurationBlocked: true,
          configurationFailure,
        });
      }
    }
    const prepared = pipelineForRun(storedRun, undefined, {
      allowMigration: true,
    });
    try {
      await validatePersistedBoundary(storedRun, { frozenContent: false });
    } catch (cause) {
      if (
        hasSubmittedClarificationDrift(storedRun, retained ?? storedRun.pause)
      ) {
        // Classify the read error without proposing a replacement pause.
        const diagnosis = await prepared.pipeline
          .inspectOperation("recovery", () => {
            throw cause;
          })
          .catch((failure) => failure);
        if (
          diagnosis === cause ||
          diagnosis?.constraint !== "inspection_unavailable" ||
          storedRun.preparation != null ||
          storedRun.executionProcess !== null ||
          storedRun.executionResource !== null
        )
          throw cause;
        // A temporary read failure cannot unsettle proven drift. The normal
        // stop path can record or restore this checkpoint without workspace effects.
      } else {
        let diagnosed = await pauseForEarlyBoundaryRace(
          storedRun,
          lease,
          cause,
          { configurationFailure, onRecoveryStage },
        );
        if (
          diagnosed === null &&
          storedRun.pipelineStateVersion ===
            prepared.run.pipelineStateVersion &&
          storedRun.schemaVersion === RUN_STATE_SCHEMA_VERSION
        ) {
          diagnosed = await pauseForInspectionFailure(
            prepared.pipeline,
            storedRun,
            lease,
            cause,
          );
        }
        if (diagnosed === null) throw cause;
        const configurationBlocked =
          diagnosed.pause?.reason === "project_configuration_changed";
        return {
          pipeline: prepared.pipeline,
          run: diagnosed,
          inspectionBlocked: !configurationBlocked,
          configurationBlocked,
          configurationFailure,
        };
      }
    }
    validatePreparedRun?.(prepared.run);
    let deferMigration = false;
    let migrated = false;
    if (requiresRunMigration(storedRun, prepared.run)) {
      // Custody binds the issued envelope and original journal prefix. Settle
      // it under that contract before publishing either kind of migration.
      const custody =
        storedRun.preparation != null ||
        storedRun.executionProcess !== null ||
        storedRun.executionResource !== null;
      if (isCustomDirectoryRun(storedRun) && stopPending(storedRun)) {
        // Stop reconciliation upgrades its checkpoint after retiring custody.
        deferMigration = true;
      } else if (isCustomDirectoryRun(storedRun) && custody) {
        let diagnosed = null;
        await withStopReconciliationLease(
          storedRun,
          async (current) => {
            const reconcile = () =>
              reconcilePendingStop(lease, runId, {
                onRecoveryStage,
                configurationFailure,
              });
            if (stopPending(current)) return reconcile();
            try {
              await verifyCustodyBoundary(current, lease);
            } catch (cause) {
              // The leased recheck saves its race before cleanup or migration.
              diagnosed = await pauseForEarlyBoundaryRace(
                current,
                lease,
                cause,
                { configurationFailure, onRecoveryStage },
              );
              if (diagnosed !== null) return;
              throw cause;
            }
            current = await retirePreparation(current, lease, onRecoveryStage);
            current = await retireRecordedCustody(
              current,
              lease,
              onRecoveryStage,
            );
            if (stopPending(current)) return reconcile();
            const compatible = pipelineForRun(current, prepared.pipeline, {
              allowMigration: true,
            }).run;
            if (requiresRunMigration(current, compatible)) {
              await migrateCompatibleRun(lease, prepared.pipeline, compatible);
              migrated = true;
            }
          },
          lease,
          { requireWorkspaceLease: true },
        );
        if (diagnosed !== null) {
          const configurationBlocked =
            diagnosed.pause?.reason === "project_configuration_changed";
          return {
            pipeline: prepared.pipeline,
            run: diagnosed,
            inspectionBlocked: !configurationBlocked,
            configurationBlocked,
            configurationFailure,
          };
        }
      } else {
        if (storedRun.preparation != null) {
          await retirePreparation(storedRun, lease, onRecoveryStage);
          onRecoveryStage("state-recovery");
        }
        await migrateCompatibleRun(lease, prepared.pipeline, prepared.run);
        migrated = true;
      }
    }
    let run = await runStore.loadRun(runId);
    const held =
      heldWritableLosses.has(lease) ||
      (await runStore.hasPendingRetainedWritableLoss?.(runId));
    const custody =
      run.preparation != null ||
      run.executionProcess !== null ||
      run.executionResource !== null;
    // The workspace- or stop-owned path must settle custody before the
    // compatible-run probe can publish or supersede held loss evidence.
    if (!heldScratch.has(lease) && !(held && (custody || stopPending(run)))) {
      run = await confirmHeldWritableLoss(lease, run);
      run = await runStore.recoverRun(lease);
    }
    pipelineForRun(run, prepared.pipeline, { allowMigration: deferMigration });
    return Object.freeze({
      pipeline: prepared.pipeline,
      run,
      configurationBlocked: false,
      configurationFailure,
      migrated,
    });
  }

  async function prepare(input, options = {}) {
    const normalized = normalizeRunInput(input, providers);
    const createOptions = { ...normalizeCreateOptions(options) };
    createOptions.runId ??= randomUUID();
    if (typeof normalized.proactiveClarification !== "boolean") {
      throw new RunnerError("run.proactiveClarification must be a boolean.", {
        code: "ERR_INVALID_RUNNER_INPUT",
      });
    }
    if (!isRecord(normalized.roleOverrides)) {
      throw new RunnerError("run.roleOverrides must be an object.", {
        code: "ERR_INVALID_RUNNER_INPUT",
      });
    }
    if (!isRecord(normalized.executionOverrides)) {
      throw new RunnerError("run.executionOverrides must be an object.", {
        code: "ERR_INVALID_RUNNER_INPUT",
      });
    }
    if (!isRecord(normalized.settingOverrides)) {
      throw new RunnerError("run.settingOverrides must be an object.", {
        code: "ERR_INVALID_RUNNER_INPUT",
      });
    }
    const pipeline = getPipeline(normalized.pipelineId);
    if (pipeline === undefined) {
      throw new RunnerError(`Unknown pipeline: ${normalized.pipelineId}.`, {
        code: "ERR_UNKNOWN_PIPELINE",
      });
    }
    let selection = pipeline.resolveWorkspace
      ? { kind: "directory" }
      : await workspaceSelection(pipeline, normalized, workspace);
    const initialBoundary = pipeline.resolveWorkspace
      ? null
      : await validateBoundary(normalized, selection);
    const configuration = await loadConfiguration();
    const boundary = await discoverWorkspaceBoundary(
      pipeline,
      normalized,
      configuration,
      initialBoundary,
    );
    let { projectPath, taskPath } = boundary;
    let projectConfiguration = await loadProjectConfiguration({
      configurationPath:
        boundary.projectConfigurationPath ??
        normalized.projectConfigurationPath,
      inspectPath: (options) =>
        (selection.kind === "directory" ? workspace : git).inspectPath(options),
      workspaceKind: selection.kind,
      projectPath,
      providers,
      runnerConfiguration: configuration,
    });
    let resolved;
    const resolveConfiguration = () =>
      resolvePipelineConfiguration(
        pipeline.id,
        configuration,
        normalized.roleOverrides,
        normalized.executionOverrides,
        normalized.sourceSession,
        projectConfiguration?.configuration ?? null,
        normalized.settingOverrides,
        providers,
      );
    try {
      resolved = resolveConfiguration();
      selection = await workspaceSelection(
        pipeline,
        {
          ...normalized,
          projectPath,
          taskPath,
          settingOverrides: resolved.settings,
          infrastructureRoot:
            projectConfiguration?.infrastructure.rootPath ?? projectPath,
          runId: createOptions.runId,
          artifactRoot: resolved.artifactRoot,
          artifactPath: projectConfiguration?.artifactPath,
        },
        workspace,
      );
      const selectedBoundary = await validateBoundary(
        selection.kind === "directory"
          ? normalized
          : { ...normalized, ...boundary },
        selection,
      );
      projectPath = selectedBoundary.projectPath;
      taskPath = selectedBoundary.taskPath;
      if (
        pipeline.resolveWorkspace &&
        (selection.kind === "git" ||
          (projectConfiguration !== null &&
            projectConfiguration.protection.projectPath !== projectPath))
      ) {
        projectConfiguration = await loadProjectConfiguration({
          configurationPath:
            projectConfiguration?.path ?? normalized.projectConfigurationPath,
          inspectPath: (request) =>
            (selection.kind === "directory" ? workspace : git).inspectPath(
              request,
            ),
          workspaceKind: selection.kind,
          projectPath,
          providers,
          runnerConfiguration: configuration,
        });
        resolved = resolveConfiguration();
        selection = await workspaceSelection(
          pipeline,
          {
            ...normalized,
            projectPath,
            taskPath,
            settingOverrides: resolved.settings,
            infrastructureRoot:
              projectConfiguration?.infrastructure.rootPath ?? projectPath,
            runId: createOptions.runId,
            artifactRoot: resolved.artifactRoot,
            artifactPath: projectConfiguration?.artifactPath,
          },
          workspace,
        );
        const rebound = await validateBoundary(
          selection.kind === "directory"
            ? normalized
            : { ...normalized, ...boundary },
          selection,
        );
        projectPath = rebound.projectPath;
        taskPath = rebound.taskPath;
      }
    } catch (cause) {
      if (cause?.code !== "ERR_SOURCE_BACKEND_MISMATCH") {
        throw cause;
      }
      throw new RunnerError(cause.message, {
        cause,
        code: "ERR_SOURCE_BACKEND_MISMATCH",
      });
    }
    validateSourceRoles(
      pipeline,
      resolved.roles,
      normalized.sourceSession,
      providers,
    );
    const workspaceRequest = {
      selection,
      projectPath,
      taskPath,
      taskInputs: pipeline.taskInputs,
      configurationPath: projectConfiguration?.path,
      stateRoot: runStore.rootPath,
      workspace,
    };
    const workspacePreparation =
      selection.preparation === "deferred"
        ? await declareWorkspacePreparation({
            ...workspaceRequest,
            configuration: projectConfiguration,
          })
        : null;
    const boundWorkspace =
      workspacePreparation === null
        ? await bindWorkspace(workspaceRequest)
        : null;
    if (workspacePreparation !== null || boundWorkspace.kind === "directory")
      await runStore.validateStateBoundary({
        projectPath: (workspacePreparation ?? boundWorkspace).leasePath,
        taskPath,
      });
    let capabilityFailure = null;
    if (
      workspacePreparation === null &&
      (resolved.trustedValidation?.commands.length ?? 0) > 0
    ) {
      try {
        await trustedValidation.preflight({
          projectPath,
          workspacePolicy: boundWorkspace.policy ?? undefined,
          snapshot: resolved.trustedValidation,
          storageForbiddenPaths: storageForbiddenPaths({
            projectPath,
            taskPath,
            workspace: boundWorkspace,
          }),
        });
      } catch (cause) {
        if (
          ![
            "ERR_TRUSTED_VALIDATION_CAPABILITY_UNAVAILABLE",
            "ERR_TRUSTED_VALIDATION_ISOLATION_UNAVAILABLE",
          ].includes(cause?.code)
        )
          throw cause;
        capabilityFailure = cause;
      }
    }
    let providerPolicies = Object.fromEntries(
      Object.keys(resolved.roles).map((role) => [role, null]),
    );
    const providerAuthority = {};
    let creationAdapters;
    if (workspacePreparation === null && capabilityFailure === null) {
      creationAdapters = adaptersFor(resolved);
      providerPolicies = await probeRequiredRoles(
        pipeline,
        resolved.roles,
        creationAdapters,
        normalized.sourceSession,
        providers,
        boundWorkspace.policy ?? undefined,
        pipeline.setup
          ? (role, proof) => {
              providerAuthority[role] = capabilityAuthorityFingerprint(proof);
            }
          : undefined,
      );
    }
    const pipelineState = pipeline.workflow.createState({
      artifactRoot: resolved.artifactRoot,
      clarificationRoot:
        projectConfiguration?.infrastructure.rootPath ?? projectPath,
      artifactPath:
        projectConfiguration?.artifactPath ??
        resolve(projectPath, resolved.artifactRoot),
      proactiveClarification: normalized.proactiveClarification,
      settings: resolved.settings,
      ...(pipeline.setup
        ? {
            configurationPath:
              normalized.projectConfigurationPath === undefined
                ? null
                : resolve(projectPath, normalized.projectConfigurationPath),
          }
        : {}),
      ...(pipeline.setup ? { providerAuthority } : {}),
      ...(resolved.trustedValidation === undefined
        ? {}
        : { trustedValidation: resolved.trustedValidation }),
    });
    const activity = {
      actor: "runner",
      phase: "run",
      kind: "created",
      message: `${pipeline.id} run created.${workspacePreparation === null ? "" : " Workspace preparation pending."}`,
    };
    let created = await runStore.createRun({
      ...(createOptions.runId === undefined
        ? {}
        : { runId: createOptions.runId }),
      pipelineId: pipeline.id,
      pipelineStateVersion: pipeline.stateVersion,
      projectPath,
      taskPath,
      workspace: boundWorkspace,
      workspacePreparation,
      projectConfigurationProtection: projectConfiguration?.protection ?? null,
      clientAttribution: resolved.clientAttribution,
      clientAttributionFingerprint: resolved.clientAttributionFingerprint,
      roles: resolved.roles,
      providerPolicies,
      providerInactivityTimeoutMs: resolved.providerInactivityTimeoutMs,
      availabilityPolicy: resolved.availabilityPolicy,
      sourceSession: normalized.sourceSession?.id ?? null,
      sourceProfile: resolved.sourceProfile,
      pipelineState,
      activity,
    });
    // Foreground execution compares receipts with the probes that froze them.
    if (creationAdapters !== undefined)
      operationAdapters.set(created.lease, creationAdapters);
    try {
      if (capabilityFailure !== null) {
        const state = await runStore.transitionRun(created.lease, {
          pipelineState: {
            ...created.state.pipelineState,
            workflowState: "WAITING_FOR_USER",
          },
          pause: {
            reason: "environment_blocked",
            code: capabilityFailure.code,
            explanation:
              "The frozen trusted execution request is unavailable. Repair the environment and resume; changing declarations requires a new run.",
            evidence: [
              "Trusted execution preflight failed before provider work.",
            ],
          },
        });
        created = { ...created, state };
      }
      await publish(activity, created.state);
    } catch (cause) {
      await releaseRunLease(created.lease, created.state.runId);
      throw cause;
    }
    return Object.freeze({ created, pipeline });
  }

  async function create(input, options = {}) {
    const { created } = await prepare(input, options);
    await releaseRunLease(created.lease, created.state.runId);
    return result(await runStore.loadRun(created.state.runId));
  }

  async function run(input) {
    const { created, pipeline } = await prepare(input);
    let executionFailure = null;
    try {
      if (created.state.pause?.reason !== "environment_blocked") {
        await withWorktreeLease(
          created.state,
          () => execute(pipeline, created.state, created.lease),
          created.lease,
        );
      }
    } catch (cause) {
      executionFailure = cause;
      throw cause;
    } finally {
      try {
        await releaseRunLease(created.lease, created.state.runId, {
          reconcileStop:
            !unverifiedCustodyBoundaries.has(executionFailure) &&
            !isUnconfirmedExecutionReceipt(executionFailure),
        });
      } catch (cause) {
        // Process, preparation or resource ownership can prevent release even
        // when another failure replaced the original ownership diagnosis.
        if (
          heldWritableLosses.has(created.lease) ||
          heldScratch.has(created.lease) ||
          isExecutionOwnershipFailure(executionFailure) ||
          isExecutionOwnershipFailure(cause) ||
          (await runStore.loadRun(created.state.runId)).executionResource !==
            null
        ) {
          retainedRunLeases.set(created.state.runId, created.lease);
          if (executionFailure !== null) throw executionFailure;
        }
        throw cause;
      }
    }
    return executionResult(created.state.runId);
  }

  async function resumeLeased(normalized, lease, onRecoveryStage) {
    onRecoveryStage("state-recovery");
    if (normalized.stopCheckpointRevision !== null) {
      const current = await runStore.loadRun(normalized.runId);
      if (
        !stopPending(current) ||
        current.stopRequest.checkpoint.revision !==
          normalized.stopCheckpointRevision
      ) {
        return current;
      }
    }
    // A retained pipeline workspace blocker refuses resume before recovery can
    // reinspect, pause for configuration or unwrap an operator checkpoint. A
    // pending stop still reconciles first.
    const stored = await runStore.loadRun(normalized.runId);
    const descriptor = getPipeline(stored.pipelineId);
    if (inventoryCheckpoint(descriptor, stored)) {
      const { pipeline } = pipelineForRun(stored, descriptor, {
        allowMigration: true,
      });
      const run = stored;
      if (run.pipelineState.workflowState === "CANCELED")
        throw new RunnerError("Canceled runs cannot resume.", {
          code: "ERR_RUN_CANCELED",
        });
      if (!stopPending(run)) {
        try {
          pipeline.validateResumeAction(run, normalized.action);
        } catch (cause) {
          throw new RunnerError(cause.message, {
            cause,
            code: "ERR_INAPPLICABLE_RESUME_ACTION",
          });
        }
      }
      onRecoveryStage("worktree-lease");
      const settle = () => {
        onRecoveryStage("checkpoint-continuation");
        return settleInventoryCheckpoint(
          run,
          lease,
          stopPending(run) ? null : normalized.dispatch,
        );
      };
      return stopPending(run)
        ? withStopReconciliationLease(run, settle, lease, {
            requireWorkspaceLease: true,
          })
        : withWorktreeLease(run, settle, lease);
    }
    if (
      !stopPending(stored) &&
      retainsWorkspaceBlocker(
        stored,
        stored.pause?.reason === "operator_paused"
          ? stored.pause.operatorResume?.pause
          : stored.pause,
      )
    ) {
      const { pipeline, run } = pipelineForRun(stored, undefined, {
        allowMigration: true,
      });
      try {
        pipeline.validateResumeAction(run, normalized.action);
      } catch (cause) {
        throw new RunnerError(cause.message, {
          cause,
          code: "ERR_INAPPLICABLE_RESUME_ACTION",
        });
      }
    }
    const {
      pipeline,
      run: loaded,
      configurationBlocked,
      configurationFailure,
      inspectionBlocked,
      migrated,
    } = await recoverCompatibleRun(lease, normalized.runId, {
      onRecoveryStage,
    });
    if (configurationBlocked || inspectionBlocked) return loaded;
    let recovered = loaded;
    const safetyPaused = [
      "project_configuration_changed",
      "workspace_changed",
    ].includes(recovered.pause?.reason);
    if (
      safetyPaused &&
      !stopPending(recovered) &&
      recovered.preparation == null &&
      recovered.executionProcess === null &&
      recovered.executionResource === null
    ) {
      if (
        configurationFailure !== null &&
        recovered.pause.reason === "workspace_changed"
      )
        return pauseForProjectConfiguration(recovered, lease);
      return recovered;
    }
    if (recovered.pipelineState.workflowState === "CANCELED") {
      throw new RunnerError("Canceled runs cannot resume.", {
        code: "ERR_RUN_CANCELED",
      });
    }
    if (
      normalized.stopCheckpointRevision !== null &&
      (!stopPending(recovered) ||
        recovered.stopRequest.checkpoint.revision !==
          normalized.stopCheckpointRevision)
    ) {
      return recovered;
    }
    if (stopPending(recovered)) {
      onRecoveryStage("worktree-lease");
      return withStopReconciliationLease(
        recovered,
        async (current) => {
          // The stop owner retires custody before upgrading its checkpoint.
          if (
            requiresRunMigration(current, {
              pipelineStateVersion: pipeline.stateVersion,
            })
          )
            return reconcilePendingStop(lease, current.runId, {
              onRecoveryStage,
              configurationFailure,
            });
          try {
            await verifyCustodyBoundary(current, lease);
          } catch (cause) {
            const blocked = await pauseForEarlyBoundaryRace(
              current,
              lease,
              cause,
              { onRecoveryStage, configurationFailure },
            );
            if (blocked !== null) return blocked;
            throw cause;
          }
          onRecoveryStage("checkpoint-continuation");
          return execute(pipeline, current, lease, null, true, null, {
            onRecoveryStage,
            configurationFailure,
          });
        },
        lease,
      );
    }
    const restoresTerminalFailure =
      recovered.pause?.reason === "operator_paused" &&
      isNonResumable(recovered);
    if (
      (configurationFailure !== null && !restoresTerminalFailure) ||
      safetyPaused
    ) {
      onRecoveryStage("worktree-lease");
      return withWorktreeLease(
        recovered,
        () => {
          onRecoveryStage("checkpoint-continuation");
          return execute(pipeline, recovered, lease, null, true, null, {
            onRecoveryStage,
            configurationFailure,
          });
        },
        lease,
        { configurationFailure },
      );
    }
    let operatorRestore = null;
    if (recovered.pause?.reason === "operator_paused") {
      operatorRestore = restoreOperatorPause(recovered);
      if (normalized.action !== null)
        throw new RunnerError("Resume an operator pause with a null action.", {
          code: "ERR_INAPPLICABLE_RESUME_ACTION",
        });
      if (operatorRestore.pipelineState.workflowState === "WAITING_FOR_USER") {
        return runStore.transitionRun(
          lease,
          {
            pipelineState: operatorRestore.pipelineState,
            pause: operatorRestore.pause,
            activeTurn: operatorRestore.activeTurn,
          },
          {
            activity: {
              actor: "runner",
              phase: "stop",
              kind: "resumed",
              message: "Operator pause resumed at its preserved checkpoint.",
            },
          },
        );
      }
    }
    if (
      recovered.pipelineState.workflowState === "WAITING_FOR_USER" ||
      normalized.action !== null
    ) {
      try {
        pipeline.validateResumeAction(recovered, normalized.action);
      } catch (cause) {
        throw new RunnerError(cause.message, {
          cause,
          code: "ERR_INAPPLICABLE_RESUME_ACTION",
        });
      }
    }
    onRecoveryStage("worktree-lease");
    return withWorktreeLease(
      recovered,
      async () => {
        onRecoveryStage("checkpoint-continuation");
        await recoverPipelineActions(pipeline, recovered);
        const verifyBeforeUnpause =
          operatorRestore !== null && isCustomDirectoryRun(recovered);
        if (verifyBeforeUnpause) {
          try {
            await validatePersistedBoundary(recovered);
          } catch (cause) {
            const blocked = await pauseForEarlyBoundaryRace(
              recovered,
              lease,
              cause,
              { onRecoveryStage },
            );
            if (blocked !== null) return blocked;
            if (!cause?.code?.startsWith("ERR_WORKSPACE_")) throw cause;
            return pauseForWorkspaceDrift(recovered, lease, cause);
          }
        }
        if (operatorRestore !== null) {
          recovered = await runStore.transitionRun(
            lease,
            {
              pipelineState: operatorRestore.pipelineState,
              pause: operatorRestore.pause,
              activeTurn: operatorRestore.activeTurn,
            },
            {
              activity: {
                actor: "runner",
                phase: "stop",
                kind: "resumed",
                message: "Operator pause resumed at its preserved checkpoint.",
              },
            },
          );
        }
        if (!verifyBeforeUnpause) {
          try {
            await validatePersistedBoundary(recovered, {
              frozenContent: false,
            });
          } catch (cause) {
            const blocked = await pauseForEarlyBoundaryRace(
              recovered,
              lease,
              cause,
            );
            if (blocked !== null) return blocked;
            const diagnosed = await pauseForInspectionFailure(
              pipeline,
              recovered,
              lease,
              cause,
            );
            if (diagnosed !== null) return diagnosed;
            throw cause;
          }
        }
        return execute(
          pipeline,
          recovered,
          lease,
          normalized.action,
          true,
          normalized.dispatch,
          {
            onRecoveryStage,
            workspaceCaptured: verifyBeforeUnpause,
            volatileAbsence:
              normalized.action === null &&
              normalized.stopCheckpointRevision === null &&
              operatorRestore === null &&
              configurationFailure === null &&
              !safetyPaused &&
              !migrated &&
              !heldWritableLosses.has(lease) &&
              !heldScratch.has(lease),
          },
        );
      },
      lease,
    );
  }

  async function resume(input, { onRecoveryStage = () => {} } = {}) {
    onRecoveryStage("runtime-compatibility");
    const normalized = normalizeResumeInput(input);
    const retained = retainedRunLeases.get(normalized.runId);
    // Taking the private handle synchronously excludes concurrent resumes; all
    // other callers still encounter the live durable lease and are rejected.
    retainedRunLeases.delete(normalized.runId);
    let lease;
    onRecoveryStage("execution-lease");
    try {
      lease = await runStore.acquireRunLease(normalized.runId, retained);
    } catch (cause) {
      // Revalidation never releases a retained handle. Keep it for a later
      // verified retry even when reading the lease or snapshot fails.
      if (retained !== undefined)
        retainedRunLeases.set(normalized.runId, retained);
      throw cause;
    }
    let executionFailure = null;
    try {
      onRecoveryStage("state-recovery");
      const history = await runStore.loadRunHistory?.(normalized.runId, {
        stream: true,
      });
      const inspected =
        history?.run ?? (await runStore.loadRun(normalized.runId));
      if (
        normalized.expectedRevision !== null &&
        inspected.revision !== normalized.expectedRevision
      ) {
        throw new RunnerError("Resume request revision is stale.", {
          code: "ERR_RUN_REVISION_CHANGED",
        });
      }
      // Refuse ordinary resume before recovery can restore the preserved
      // checkpoint. Use the retained failure from the same journal snapshot.
      if (
        normalized.stopCheckpointRevision === null &&
        inspected.pause?.reason === "operator_paused" &&
        !isNonResumable(inspected)
      )
        assertRetainedScratchRetryAllowed(
          inspected,
          history?.retainedScratchFailure,
        );
      if (normalized.dispatch !== null)
        await runStore.recordRecoveryDispatch(lease, normalized.dispatch);
      await resumeLeased(normalized, lease, onRecoveryStage);
      if (
        normalized.dispatch !== null &&
        normalized.stopCheckpointRevision === null &&
        !stopPending(inspected) &&
        !inventoryCheckpoint(getPipeline(inspected.pipelineId), inspected)
      ) {
        await runStore.recordRecoveryDispatch(lease, normalized.dispatch, true);
      }
    } catch (cause) {
      executionFailure = cause;
      // Directory boundary inspection can fail before cleanup marks retained
      // storage. Preserve its owner for same-instance recovery in that case.
      const current = await runStore
        .loadRun(normalized.runId)
        .catch(() => null);
      if (
        current?.workspace?.kind === "directory" &&
        current.executionResource !== null
      )
        markResourceRetained(cause);
      throw cause;
    } finally {
      try {
        await releaseRunLease(lease, normalized.runId, {
          reconcileStop:
            !unverifiedCustodyBoundaries.has(executionFailure) &&
            !isUnconfirmedExecutionReceipt(executionFailure),
        });
      } catch (cause) {
        // Process or preparation ownership can prevent release before boundary
        // inspection reaches cleanup. Keep the handle and the original failure.
        if (
          retained !== undefined ||
          heldWritableLosses.has(lease) ||
          heldScratch.has(lease) ||
          isExecutionOwnershipFailure(executionFailure) ||
          isExecutionOwnershipFailure(cause)
        ) {
          retainedRunLeases.set(normalized.runId, lease);
          if (executionFailure !== null) throw executionFailure;
        }
        throw cause;
      }
    }
    return executionResult(normalized.runId);
  }

  async function status(runId, { observe = false } = {}) {
    assertNonEmptyString(runId, "runId");
    const history = runStore.loadRunHistory
      ? await runStore.loadRunHistory(runId, {
          stream: true,
          observe,
          includeMigrationProof: true,
        })
      : { run: await runStore.loadRun(runId, { observe }), events: [] };
    const { pipeline, run } = pipelineForRun(history.run, undefined, {
      allowMigration: true,
    });
    await pipeline.prepareRecovery?.(run, history);
    const retainedFailure = projectRetainedScratchFailure(
      run,
      history.retainedScratchFailure,
    );
    const retainedLease = retainedRunLeases.get(runId);
    const codexStorage =
      run.executionResource?.commandIdentity === CODEX_STORAGE_IDENTITY;
    if (!codexStorage && !heldScratch.has(retainedLease))
      // The journal binds the marker to this unchanged resource. It reports
      // no cause, owner or action and grants no recovery authority.
      return result(run, {
        ...retainedFailure,
        ...(history.storageCleanupPending === true
          ? { environmentCleanup: { status: "pending" } }
          : {}),
      });
    const leaseOwner = await runStore.inspectRunLeaseOwner(runId, { observe });
    // The execution lease covers allocation and settlement between processes.
    // A recorded cleanup hold is visible even to observers without its handle.
    const storageCustody = projectStorageCustody(
      leaseOwner,
      retainedLease !== undefined ||
        (codexStorage && history.storageCleanupPending === true),
    );
    return result(run, {
      ...retainedFailure,
      storageCustody,
      canReconcileStorage:
        storageCustody.status === "held" &&
        leaseOwner?.status !== "unverifiable" &&
        (leaseOwner?.status !== "live" || retainedLease !== undefined),
    });
  }

  // A descriptor can require fresh slots or restrict a window to an editor close.
  function structuredInput(pipeline, run) {
    if (pipeline.structuredInput === undefined) return {};
    const binding = pipeline.structuredInput(run);
    if (binding === null)
      throw staleInputRequest(
        "Pending input accepts only an authorized editor close; edit the clarification artifact and resume.",
      );
    return binding;
  }

  function staleInputRequest(
    message = "Pending input request does not match.",
  ) {
    return new RunnerError(message, { code: "ERR_STALE_INPUT_REQUEST" });
  }

  function samePersistedState(left, right) {
    // Omit absent optional fields, as the journal does.
    return isDeepStrictEqual(
      JSON.parse(JSON.stringify(left)),
      JSON.parse(JSON.stringify(right)),
    );
  }

  async function withJournaledResponseAction(normalized, action, operation) {
    const identity = {
      key: action.key,
      tool: "run_respond",
      arguments: {
        runId: normalized.runId,
        requestId: normalized.requestId,
        expectedRevision: normalized.expectedRevision,
        answers: normalized.answers.map(({ questionId, answer }) => ({
          questionId,
          answer,
        })),
      },
    };
    let verified = false;
    try {
      return await runStore.holdActionIntent(
        action.handle,
        identity,
        async (record, acquired) => {
          const context = record?.context;
          if (
            !acquired.reopened ||
            record?.status !== "intent" ||
            !isDeepStrictEqual(acquired.context, context) ||
            context.runId !== normalized.runId ||
            context.requestId !== normalized.requestId ||
            context.expectedRevision !== normalized.expectedRevision ||
            context.responseHash !== normalized.responseHash ||
            context.submittedRevision !== null
          )
            throw staleInputRequest();
          verified = true;
          return operation();
        },
      );
    } catch (cause) {
      if (verified) throw cause;
      throw staleInputRequest();
    }
  }

  // Only supported migrations of the complete saved checkpoint can intervene
  // between the request revision and recovery of its already-written response.
  async function assertLegacyResponseCheckpoint(pipeline, run, normalized) {
    const edit = run.pipelineState.pendingEdit;
    const request = run.pause?.inputRequest;
    if (
      run.pipelineState.workflowState !== "WAITING_FOR_USER" ||
      edit?.id !== normalized.requestId ||
      request?.id !== normalized.requestId ||
      request.kind !== "clarification" ||
      request.artifactPath !== edit.transcriptPath ||
      run.pause.inputResponse !== undefined ||
      normalized.responseHash === edit.preEditorHash ||
      run.revision < normalized.expectedRevision
    )
      throw staleInputRequest();
    if (run.revision === normalized.expectedRevision) {
      orderedInputAnswers(run, normalized);
      return;
    }
    await assertInputCheckpointHistory(pipeline, run, normalized);
  }

  async function assertInputCheckpointHistory(pipeline, run, input, receipt) {
    const history = await runStore.loadRunHistory(run.runId, {
      stream: true,
      includeMigrationProof: true,
    });
    let previous = null;
    let submitted = false;
    for await (const {
      revision,
      activity,
      state,
      migrationProof,
    } of history.events) {
      if (revision < input.expectedRevision) continue;
      if (revision === input.expectedRevision) {
        if (
          !isDeepStrictEqual(
            state.pause?.inputRequest,
            run.pause.inputRequest,
          ) ||
          !isDeepStrictEqual(
            state.pipelineState.pendingEdit,
            run.pipelineState.pendingEdit,
          )
        )
          throw staleInputRequest();
        orderedInputAnswers(state, input);
        previous = state;
        continue;
      }
      if (
        activity?.phase === "clarification" &&
        activity.kind === "submitted"
      ) {
        if (
          previous === null ||
          receipt === undefined ||
          submitted ||
          activity.actor !== "runner" ||
          !samePersistedState(state, {
            ...previous,
            revision,
            updatedAt: state.updatedAt,
            pause: { ...previous.pause, inputResponse: receipt },
          })
        )
          throw staleInputRequest();
        submitted = true;
        previous = state;
        continue;
      }
      if (
        previous === null ||
        activity?.actor !== "runner" ||
        activity.phase !== "runtime" ||
        activity.kind !== "migrated" ||
        previous.preparation != null ||
        state.schemaVersion < previous.schemaVersion ||
        state.pipelineStateVersion < previous.pipelineStateVersion ||
        (state.pipelineStateVersion === previous.pipelineStateVersion &&
          state.schemaVersion === previous.schemaVersion &&
          isDeepStrictEqual(
            state.runtimeCompatibility,
            previous.runtimeCompatibility,
          ))
      )
        throw staleInputRequest();
      let expected;
      try {
        expected = normalizeRunMigration(
          previous,
          {
            ...previous,
            pipelineStateVersion: state.pipelineStateVersion,
            pipelineState: migratePipelineState(
              previous,
              state.pipelineStateVersion,
              migrationProof,
            ),
          },
          {
            schemaVersion: state.schemaVersion,
            revision: state.revision,
            runtimeCompatibility: state.runtimeCompatibility,
            updatedAt: state.updatedAt,
          },
          activity,
        );
      } catch {
        throw staleInputRequest();
      }
      if (
        !samePersistedState(state, expected) ||
        !isDeepStrictEqual(
          state.pause?.inputRequest,
          previous.pause.inputRequest,
        ) ||
        !isDeepStrictEqual(
          state.pause?.inputResponse,
          previous.pause.inputResponse,
        ) ||
        !isDeepStrictEqual(
          state.pipelineState.pendingEdit,
          previous.pipelineState.pendingEdit,
        )
      )
        throw staleInputRequest();
      previous = state;
    }
    // Replay the saved head as written, then verify the read-only projection.
    if (
      previous === null ||
      submitted !== (receipt !== undefined) ||
      history.run.revision !== run.revision ||
      !samePersistedState(previous, history.run) ||
      !samePersistedState(preparePipelineMigration(history.run, pipeline), run)
    )
      throw staleInputRequest();
  }

  async function matchesLegacyNoopReceipt(run, input, legacyHash) {
    const edit = run.pipelineState.pendingEdit;
    const request = run.pause?.inputRequest;
    const receipt = run.pause?.inputResponse;
    if (
      run.runId !== input.runId ||
      run.revision <= input.expectedRevision ||
      run.pipelineState.workflowState !== "WAITING_FOR_USER" ||
      input.answers.length !== 0 ||
      request?.id !== input.requestId ||
      request.kind !== "clarification" ||
      request.questions.length !== 0 ||
      edit?.id !== request.id ||
      edit.transcriptPath !== request.artifactPath ||
      receipt?.requestId !== request.id
    )
      return false;
    try {
      await assertInputCheckpointHistory(
        getPipeline(run.pipelineId),
        run,
        input,
        receipt,
      );
      await guardProjectConfiguration(run);
      await assertClarificationResources(run, edit);
      return await clarifications.matchesLegacyNoopResponse(
        edit,
        legacyHash,
        receipt.transcriptHash,
      );
    } catch (cause) {
      if (
        cause instanceof ClarificationError ||
        cause?.code === "ERR_STALE_INPUT_REQUEST"
      )
        return false;
      throw cause;
    }
  }

  async function previewInput(input) {
    const normalized = normalizeInputSubmission(input);
    const { run } = await status(normalized.runId);
    const answers = orderedInputAnswers(run, normalized);
    const binding = structuredInput(getPipeline(run.pipelineId), run);
    await guardProjectConfiguration(run);
    await assertClarificationResources(run, run.pipelineState.pendingEdit);
    const preview = await clarifications.previewEditAnswers(
      run.pipelineState.pendingEdit,
      answers,
      binding,
    );
    return Object.freeze({
      runId: run.runId,
      requestId: normalized.requestId,
      revision: run.revision,
      responseHash: preview.hash,
    });
  }

  async function submitInput(input, { respondAction } = {}) {
    const normalized = normalizeInputSubmission(input, {
      requireResponseHash: true,
    });
    const lease = await runStore.acquireRunLease(normalized.runId);
    try {
      let answers;
      let binding;
      let recovery = false;
      const {
        run,
        configurationBlocked,
        configurationFailure,
        inspectionBlocked,
      } = await recoverCompatibleRun(lease, normalized.runId, {
        validatePreparedRun(preparedRun) {
          const pipeline = getPipeline(preparedRun.pipelineId);
          recovery =
            respondAction != null &&
            preparedRun.pipelineState.pendingEdit?.action ===
              "clarification-answers" &&
            pipeline.structuredInput?.(preparedRun) === null;
          if (recovery) return;
          answers = orderedInputAnswers(preparedRun, normalized);
          binding = structuredInput(pipeline, preparedRun);
        },
      });
      if (inspectionBlocked && run.pause?.reason === "workspace_changed")
        throw new RunnerError(
          "Workspace verification blocked this run before input submission.",
          { code: run.pause.code },
        );
      if (inspectionBlocked)
        throw new RunnerError(
          "Init inspection failed; inspect the saved diagnosis before supplying input.",
          { code: "ERR_INIT_INSPECTION" },
        );
      if (configurationBlocked || configurationFailure !== null) {
        throw new RunnerError(
          "The resolved project configuration changed during the run.",
          { code: "ERR_PROJECT_CONFIGURATION_CHANGED" },
        );
      }
      if (stopPending(run) || run.pipelineState.workflowState === "CANCELED") {
        throw new RunnerError("Stopped runs cannot accept input mutations.", {
          code: "ERR_STOP_RECONCILIATION_REQUIRED",
        });
      }
      const pipeline = getPipeline(run.pipelineId);
      if (recovery)
        await assertLegacyResponseCheckpoint(pipeline, run, normalized);
      const deliver = () =>
        withWorktreeLease(
          run,
          async () => {
            if (run.workspace?.kind === "directory") {
              try {
                await validatePersistedBoundary(run);
              } catch (cause) {
                const blocked = await pauseForEarlyBoundaryRace(
                  run,
                  lease,
                  cause,
                );
                if (blocked !== null)
                  throw new RunnerError(
                    "Workspace verification blocked this run before input submission.",
                    { code: blocked.pause.code },
                  );
                const diagnosed = await pauseForInspectionFailure(
                  pipeline,
                  run,
                  lease,
                  cause,
                  "preparation",
                );
                if (diagnosed === null) throw cause;
                throw new RunnerError(
                  "Init inspection failed; inspect the saved diagnosis before supplying input.",
                  { code: "ERR_INIT_INSPECTION" },
                );
              }
            }
            let transcript;
            const inspectRead = pipeline.inspectOperation
              ? (operation) =>
                  pipeline.inspectOperation("preparation", operation)
              : (operation) => operation();
            try {
              await guardProjectConfiguration(run);
              const edit = run.pipelineState.pendingEdit;
              await assertClarificationResources(run, edit);
              if (recovery) {
                // The journaled legacy response must already be on disk.
                transcript = await inspectRead(() =>
                  clarifications.inspectTranscript({
                    artifactRoot: edit.artifactRoot,
                    transcriptPath: edit.transcriptPath,
                  }),
                );
                if (
                  transcript.artifactRoot !== edit.artifactRoot ||
                  transcript.transcriptPath !== edit.transcriptPath ||
                  transcript.hash !== normalized.responseHash ||
                  transcript.hash === edit.preEditorHash
                )
                  throw staleInputRequest(
                    "The clarification transcript does not match the journaled response.",
                  );
              } else
                transcript = await clarifications.writeEditAnswers(
                  edit,
                  answers,
                  {
                    ...binding,
                    expectedHash: normalized.responseHash,
                    inspectRead,
                  },
                );
            } catch (cause) {
              const diagnosed = await pauseForInspectionFailure(
                pipeline,
                await runStore.loadRun(run.runId),
                lease,
                cause,
                null,
              );
              if (diagnosed === null) throw cause;
              throw new RunnerError(
                "Init inspection failed; inspect the saved diagnosis before supplying input.",
                { code: "ERR_INIT_INSPECTION" },
              );
            }
            const next = await runStore.transitionRun(
              lease,
              {
                pause: {
                  ...run.pause,
                  inputResponse: {
                    requestId: normalized.requestId,
                    transcriptHash: transcript.hash,
                  },
                },
              },
              {
                expectedRevision: run.revision,
                activity: {
                  actor: "runner",
                  phase: "clarification",
                  kind: "submitted",
                  message: "Pending user input was recorded.",
                },
              },
            );
            await publish(
              {
                actor: "runner",
                phase: "clarification",
                kind: "submitted",
                message: "Pending user input was recorded.",
              },
              next,
            );
            return result(next);
          },
          lease,
          {
            onInspectionFailure(diagnosed) {
              throw new RunnerError(
                "Workspace inspection failed; inspect the saved stop before supplying input.",
                { code: diagnosed.pause?.code ?? "ERR_WORKSPACE_INSPECTION" },
              );
            },
          },
        );
      return await (recovery
        ? withJournaledResponseAction(normalized, respondAction, deliver)
        : deliver());
    } finally {
      await releaseRunLease(lease, normalized.runId);
    }
  }

  return Object.freeze({
    requestOperatorStop: (input) => runStore.requestOperatorStop(input),
    async create(input, ...args) {
      await assertLaunchCapability();
      return runtimeAdmission.withAdmission(
        "run",
        () => create(input, ...args),
        async () =>
          [input?.projectPath, input?.taskPath].filter(
            (path) => typeof path === "string",
          ),
      );
    },
    previewInput,
    matchesLegacyNoopReceipt,
    resume: (input, ...args) =>
      runtimeAdmission.withAdmission(
        "resume",
        () => resume(input, ...args),
        async () => {
          const state = await runStore.loadRun(input?.runId);
          return [state.projectPath, state.taskPath];
        },
      ),
    async run(input) {
      await assertLaunchCapability();
      return runtimeAdmission.withAdmission(
        "run",
        () => run(input),
        async () =>
          [input?.projectPath, input?.taskPath].filter(
            (path) => typeof path === "string",
          ),
      );
    },
    status,
    submitInput,
    validateBoundary,
  });
}
