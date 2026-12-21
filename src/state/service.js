import { createHash, randomUUID } from "node:crypto";
import { watch } from "node:fs";
import { lstat, mkdir, realpath, rm, rmdir, unlink } from "node:fs/promises";
import { homedir, hostname } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";

import {
  createOwnershipDiagnostic,
  processIsAlive as defaultProcessIsAlive,
} from "../platform/index.js";
import {
  clientAttributionFingerprint,
  DEFAULT_CLIENT_ATTRIBUTION,
  normalizeSessionNamingDiagnostic,
} from "../agents/index.js";
import { openRuntimeStorage } from "../runtime/index.js";

import { createActionStore } from "./actions.js";
import { resolveStateLocationDecision } from "./location/index.js";
import {
  createRuntimeAdmissionStore,
  openManagedProjection,
} from "./runtime-admission.js";
import {
  certifiedDispatchActivity,
  changesOnly,
  dispatchActivity,
  isRecoveryPreparation,
  isStopRecoveryPreparation,
  normalizeDispatchOwner,
  normalizeRecoveryDispatch,
  restoresCertifiedCheckpoint,
} from "./dispatch.js";
import {
  availabilityActivity,
  availabilityDelayMs,
  DEFAULT_AVAILABILITY_POLICY,
  isRestatementReplacingActiveTurn,
  matchesObservedAvailabilityRetirement,
} from "./availability.js";
import {
  atomicWriteFile,
  listManagedDirectory,
  publishExclusiveFile,
  readOptionalPublishedText,
  resolveRunArtifactPath,
  syncDirectory,
  withHeldRecord,
} from "./files.js";
import {
  DEFAULT_PROVIDER_INACTIVITY_TIMEOUT_MS,
  providerInactivityFingerprint,
  inactivityActivity,
} from "./inactivity.js";
import {
  hasCompletedModelAttempt,
  matchesCatalogResumeTransition,
  modelCompletionFingerprint,
  nextCatalogResume,
  readOnlyCatalogAttempt,
  writableCatalogAttempt,
} from "./model-completion.js";
import {
  configurationRefusalIntent,
  configurationRefusalIntentPath,
  createStateJournal,
  hasCompletedReportAttempt,
  isCompletedReportFingerprint,
  readConfigurationRefusalIntent,
} from "./journal.js";
import { createLeaseManager } from "./lease.js";
import { createMutationBoundary } from "./mutation.js";
import { bindPrivateStorage, privateStorageFor } from "./private-storage.js";
import {
  createPreparationService,
  hasPreparationCustody,
} from "./preparation.js";
import {
  activeTurnAttempt,
  assertTrueCommandSummary,
  beginObservationAttempt,
  interruptObservations,
  recordObservations,
  observationActivity,
  writableTurnLossAttempt,
} from "./observations.js";
import {
  inspectProcessOwner,
  readProcessIdentity,
  verifyRegistrationIdentity,
} from "./process-owner.js";
import { createPreservationStore } from "./preservation.js";
import { createRecoveryFailureStore } from "./recovery-failures.js";
import {
  createStopService,
  matchesCheckpointSafetyMigration,
} from "./stops.js";
import {
  createStorageCustody,
  hasStorageCustody,
  storageCustodyError,
  unconfirmedRetainedWritableLoss,
} from "./storage-custody.js";
import {
  createWorkspacePreparation,
  createWorkspacePreparationService,
} from "./workspace-preparation.js";
import { certifyVolatileAbsence } from "./volatile-absence.js";
import {
  canMigrateRun,
  isMigrationActivity,
  normalizeRunMigration,
} from "./migration.js";
import {
  assertRunCanAdvance,
  assertStopProgress,
  assertRunCanReleaseOwnership,
  runRetainsOwnership,
  stopIsPending,
} from "./stop-policy.js";
import {
  assertRunId,
  COMPLETED_REPORT_RETIREMENT_ACTIVITY,
  CONFIGURATION_REFUSAL_ACTIVITY,
  deepFreeze,
  normalizeChildSession,
  normalizeCallerActivity,
  normalizeExecutionResource,
  normalizePublicActivity,
  normalizeRunState,
  normalizeRoles,
  normalizeTransitionPatch,
  validateProcessIdentity,
  RUN_STATE_SCHEMA_VERSION,
  RunObservationBusyError,
  RunStoreError,
  runRuntimeCompatibility,
} from "./validation.js";

export {
  RUNTIME_COMPATIBILITY,
  RUNTIME_COMPATIBILITY_TOKEN,
  RUNTIME_VERSION_SKEW_EXIT_CODE,
  RUN_STATE_SCHEMA_VERSION,
  RunStoreError,
} from "./validation.js";

const RUNS_DIRECTORY = "runs";
const WORKTREES_DIRECTORY = "worktrees";
const CREATE_RUN_FIELDS = new Set([
  "runId",
  "pipelineId",
  "pipelineStateVersion",
  "projectPath",
  "taskPath",
  "projectConfigurationProtection",
  "workspace",
  "workspacePreparation",
  "clientAttribution",
  "clientAttributionFingerprint",
  "roles",
  "providerPolicies",
  "providerInactivityTimeoutMs",
  "availabilityPolicy",
  "counters",
  "hashes",
  "pause",
  "sourceSession",
  "sourceProfile",
  "childSessions",
  "pipelineState",
  "activity",
]);
const MAX_RUN_ARTIFACT_BYTES = 1024 * 1024;
const DEFAULT_ACTIVITY_LIMIT = 50;
const MAX_ACTIVITY_LIMIT = 100;
const MAX_JOURNAL_PUBLICATION_RETRIES = 2;
const LEASE_OWNER_STATUSES = Object.freeze([
  "none",
  "live",
  "unverifiable",
  "dead",
  "replaced",
]);

function isRecord(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function rejectUnknownFields(value, fields, path) {
  const unknownField = Object.keys(value).find((field) => !fields.has(field));
  if (unknownField !== undefined) {
    throw new RunStoreError(`${path}.${unknownField} is not supported.`, {
      code: "ERR_INVALID_RUN_STATE",
    });
  }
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

async function canonicalDirectory(directoryPath, name) {
  if (typeof directoryPath !== "string" || directoryPath.trim().length === 0) {
    throw new RunStoreError(`${name} must be a non-empty path.`, {
      code: "ERR_INVALID_RUN_PATH",
    });
  }

  try {
    const canonicalPath = await realpath(resolve(directoryPath));
    if (!(await lstat(canonicalPath)).isDirectory()) {
      throw new RunStoreError(`${name} must be a directory.`, {
        code: "ERR_INVALID_RUN_PATH",
      });
    }
    return canonicalPath;
  } catch (cause) {
    if (cause instanceof RunStoreError) {
      throw cause;
    }
    throw new RunStoreError(`Cannot resolve ${name.toLowerCase()}.`, {
      cause,
      code: "ERR_INVALID_RUN_PATH",
    });
  }
}

async function canonicalPotentialPath(path) {
  const missingComponents = [];
  let currentPath = resolve(path);

  while (true) {
    try {
      const canonicalParent = await realpath(currentPath);
      return resolve(canonicalParent, ...missingComponents.reverse());
    } catch (cause) {
      if (cause?.code !== "ENOENT") {
        throw cause;
      }
      try {
        const metadata = await lstat(currentPath);
        // Another creator may have made this directory after realpath failed.
        // Resolve it again so containment still uses its canonical path.
        if (metadata.isDirectory()) continue;
        throw new RunStoreError(
          "State path cannot resolve through a dangling link.",
          {
            code: "ERR_UNSAFE_STATE_ROOT",
          },
        );
      } catch (inspectionCause) {
        if (inspectionCause?.code !== "ENOENT") throw inspectionCause;
      }
      const parentPath = dirname(currentPath);
      if (parentPath === currentPath) {
        throw cause;
      }
      missingComponents.push(currentPath.slice(parentPath.length + 1));
      currentPath = parentPath;
    }
  }
}

function assertDisjointStateRoot(stateRoot, projectPath, taskPath) {
  for (const [boundaryPath, name] of [
    [projectPath, "project"],
    [taskPath, "task directory"],
  ]) {
    if (
      isWithin(boundaryPath, stateRoot) ||
      isWithin(stateRoot, boundaryPath)
    ) {
      throw new RunStoreError(
        `State root and ${name} must remain disjoint: ${stateRoot}.`,
        { code: "ERR_UNSAFE_STATE_ROOT" },
      );
    }
  }
}

function resolveStateRootDecision({
  env = process.env,
  homeDirectory = homedir(),
} = {}) {
  const location = resolveStateLocationDecision({ env, homeDirectory });
  if (location === null) {
    throw new RunStoreError("State-directory base path must be absolute.", {
      code: "ERR_INVALID_STATE_ROOT",
    });
  }

  return location;
}

export function resolveStateRoot(options) {
  return resolveStateRootDecision(options).path;
}

export function matchesRunMigration(previous, migrated, next, activity) {
  const expected = normalizeRunMigration(previous, migrated, next, activity);
  return (
    isDeepStrictEqual(next, expected) ||
    matchesCheckpointSafetyMigration(previous, expected, next)
  );
}

export function createRunStore({
  stateRoot,
  clock = () => new Date(),
  runIdFactory = randomUUID,
  leaseTokenFactory = randomUUID,
  hostName = hostname(),
  processId = process.pid,
  processIsAlive = defaultProcessIsAlive,
  processIdentity = readProcessIdentity,
  runtimeProcessNamespace,
  runtimeCompareBootEvidence,
  onLeasePublicationBoundary = async () => {},
  onRecoveryFailurePublicationBoundary = async () => {},
  onPreservationBoundary = async () => {},
  onTransitionBoundary = async () => {},
  onPreparationBoundary = async () => {},
  onStorageClearBoundary = async () => {},
  onRuntimeBoundary = async () => {},
  resolveStopBoundary = null,
  matchesCatalogReservation = null,
  assertCatalogTransition = null,
  matchesAvailabilityRetirement = null,
  readRestatementStart = null,
  retainedScratchRestatement = null,
  migratePipelineState = null,
  bindPipelineMigration = (_previous, state) => state,
  assertInitialRun = null,
  assertProposedTransition = null,
  mayRetireConfigurationGuard = null,
  validatePipelineCheckpoint = null,
  allowsWritableTurnLoss = null,
  allowsVolatileAbsence = null,
  certifiedProviderEpisodes = null,
  hasPendingCertificate = null,
  hasCertifiedBlocker = null,
  ownerProbeIntervalMs = 1000,
} = {}) {
  const defaultLocation =
    stateRoot === undefined ? resolveStateRootDecision() : null;
  stateRoot = defaultLocation?.path ?? stateRoot;
  if (typeof stateRoot !== "string" || !isAbsolute(stateRoot)) {
    throw new RunStoreError("State root must be an absolute path.", {
      code: "ERR_INVALID_STATE_ROOT",
    });
  }
  if (
    (resolveStopBoundary !== null &&
      typeof resolveStopBoundary !== "function") ||
    (matchesCatalogReservation !== null &&
      typeof matchesCatalogReservation !== "function") ||
    (assertCatalogTransition !== null &&
      typeof assertCatalogTransition !== "function") ||
    (matchesAvailabilityRetirement !== null &&
      typeof matchesAvailabilityRetirement !== "function") ||
    (readRestatementStart !== null &&
      typeof readRestatementStart !== "function") ||
    (retainedScratchRestatement !== null &&
      typeof retainedScratchRestatement !== "function") ||
    (migratePipelineState !== null &&
      typeof migratePipelineState !== "function") ||
    typeof bindPipelineMigration !== "function" ||
    (assertInitialRun !== null && typeof assertInitialRun !== "function") ||
    (assertProposedTransition !== null &&
      typeof assertProposedTransition !== "function") ||
    (mayRetireConfigurationGuard !== null &&
      typeof mayRetireConfigurationGuard !== "function") ||
    (validatePipelineCheckpoint !== null &&
      typeof validatePipelineCheckpoint !== "function") ||
    (allowsWritableTurnLoss !== null &&
      typeof allowsWritableTurnLoss !== "function") ||
    (allowsVolatileAbsence !== null &&
      typeof allowsVolatileAbsence !== "function") ||
    (certifiedProviderEpisodes !== null &&
      typeof certifiedProviderEpisodes !== "function") ||
    (hasPendingCertificate !== null &&
      typeof hasPendingCertificate !== "function") ||
    (hasCertifiedBlocker !== null &&
      typeof hasCertifiedBlocker !== "function") ||
    typeof onStorageClearBoundary !== "function" ||
    typeof clock !== "function" ||
    typeof runIdFactory !== "function" ||
    typeof leaseTokenFactory !== "function" ||
    typeof processIsAlive !== "function" ||
    typeof processIdentity !== "function" ||
    (runtimeProcessNamespace !== undefined &&
      typeof runtimeProcessNamespace !== "function") ||
    (runtimeCompareBootEvidence !== undefined &&
      typeof runtimeCompareBootEvidence !== "function") ||
    typeof onLeasePublicationBoundary !== "function" ||
    typeof onRecoveryFailurePublicationBoundary !== "function" ||
    typeof onPreservationBoundary !== "function" ||
    typeof onTransitionBoundary !== "function" ||
    typeof onPreparationBoundary !== "function" ||
    typeof onRuntimeBoundary !== "function" ||
    typeof hostName !== "string" ||
    hostName.length === 0 ||
    hostName.length > 255 ||
    /[\p{Cc}\p{Zl}\p{Zp}]/u.test(hostName) ||
    !Number.isSafeInteger(processId) ||
    processId < 1 ||
    !Number.isSafeInteger(ownerProbeIntervalMs) ||
    ownerProbeIntervalMs < 1 ||
    ownerProbeIntervalMs > 2_147_483_647
  ) {
    throw new RunStoreError("Run-store options are invalid.", {
      code: "ERR_INVALID_RUN_STORE_OPTIONS",
    });
  }

  const requestedStateRoot = resolve(stateRoot);
  // An explicit root is prepared beneath its raw immediate parent.
  const privateStorage = bindPrivateStorage(
    requestedStateRoot,
    defaultLocation ?? { path: stateRoot, base: dirname(stateRoot) },
  );
  // NTFS resolves the state name only through its no-follow parent anchors.
  const potentialStateBoundary = () =>
    privateStorage.enabled
      ? requestedStateRoot
      : canonicalPotentialPath(requestedStateRoot);
  let rootInitialization;

  function currentDate() {
    let date;
    try {
      date = new Date(clock());
    } catch (cause) {
      throw new RunStoreError("Run-store clock returned an invalid date.", {
        cause,
        code: "ERR_INVALID_RUN_STORE_OPTIONS",
      });
    }
    if (Number.isNaN(date.valueOf())) {
      throw new RunStoreError("Run-store clock returned an invalid date.", {
        code: "ERR_INVALID_RUN_STORE_OPTIONS",
      });
    }
    return date;
  }

  function timestamp(notBefore) {
    const currentTimestamp = currentDate().toISOString();
    return notBefore !== undefined && currentTimestamp < notBefore
      ? notBefore
      : currentTimestamp;
  }

  const journal = createStateJournal({
    onTransitionBoundary,
    resolveStopBoundary,
    matchesCatalogReservation,
    assertCatalogTransition,
    matchesAvailabilityRetirement,
    readRestatementStart,
    retainedScratchRestatement,
    migratePipelineState,
    assertInitialRun,
    assertProposedTransition,
    mayRetireConfigurationGuard,
    validatePipelineCheckpoint,
    allowsWritableTurnLoss,
    hasPendingCertificate,
    certifiedProviderEpisodes,
    hasCertifiedBlocker,
  });
  const mutate = createMutationBoundary({
    hostName,
    processId,
    processIsAlive,
    processIdentity,
    onPublicationBoundary: onLeasePublicationBoundary,
  });
  const withRunMutation = privateStorage.wrap(
    async (record, operation, leaseDirectory) => {
      if (privateStorage.enabled) return mutate(leaseDirectory, operation);
      let directory;
      try {
        directory = await getRunDirectory(record.runId);
      } catch (cause) {
        if (cause?.code !== "ERR_RUN_NOT_FOUND") throw cause;
        // Guidance owners have no run; serialize their writes in the lease directory.
        directory = leaseDirectory;
      }
      return mutate(directory, operation);
    },
  );
  async function beforeRelease(record) {
    let run;
    try {
      const snapshot = await loadSnapshot(
        await getRunDirectory(record.runId),
        record.runId,
      );
      if (snapshot.pendingRetainedWritableLoss !== null)
        throw unconfirmedRetainedWritableLoss();
      run = snapshot.state;
    } catch (cause) {
      if (cause?.code === "ERR_RUN_NOT_FOUND") return;
      throw cause;
    }
    assertRunCanReleaseOwnership(run);
  }
  const runLeases = createLeaseManager({
    withMutation: withRunMutation,
    wrap: privateStorage.wrap,
    beforeRelease,
    hostName,
    processId,
    processIsAlive,
    processIdentity,
    onPublicationBoundary: onLeasePublicationBoundary,
    timestamp,
    tokenFactory: leaseTokenFactory,
  });
  const worktreeLeases = createLeaseManager({
    withMutation: withRunMutation,
    async withOwnerMutation(record, leaseDirectory, operation) {
      if (!privateStorage.enabled) return operation();
      let ownerDirectory;
      try {
        ownerDirectory = await getRunDirectory(record.runId);
      } catch (cause) {
        if (cause?.code !== "ERR_RUN_NOT_FOUND") throw cause;
        // Guidance owners have only the already-held workspace boundary.
        return operation();
      }
      // Workspace target first, then its recorded owner's run. Run-held
      // operations pin workspace lease files without acquiring this target gate.
      if (ownerDirectory === leaseDirectory) return operation();
      return mutate(ownerDirectory, operation);
    },
    wrap: privateStorage.wrap,
    beforeRelease,
    async canReclaim(record, requestingRunId) {
      if (record.runId === requestingRunId) return true;
      try {
        const snapshot = await loadSnapshot(
          await getRunDirectory(record.runId),
          record.runId,
        );
        return (
          snapshot.pendingRetainedWritableLoss === null &&
          !runRetainsOwnership(snapshot.state)
        );
      } catch (cause) {
        if (cause?.code === "ERR_RUN_NOT_FOUND") return true;
        throw cause;
      }
    },
    activeLeaseDescription: "Worktree lease",
    conflictCode: "ERR_WORKTREE_LEASED",
    hostName,
    invalidLeaseCode: "ERR_INVALID_WORKTREE_LEASE",
    leaseDescription: "Worktree lease",
    leaseSubject: (runId, ownerRunId = runId) =>
      ownerRunId === runId
        ? `Run ${runId}'s Git worktree`
        : `Git worktree requested by run ${runId} (recorded lease owner: run ${ownerRunId})`,
    processId,
    processIsAlive,
    processIdentity,
    onPublicationBoundary: onLeasePublicationBoundary,
    reclaimingLeaseDescription: "Reclaiming worktree lease",
    requireMatchingRunId: false,
    timestamp,
    tokenFactory: leaseTokenFactory,
  });
  const actionOptions = {
    clock,
    hostName,
    processId,
    processIsAlive,
    processIdentity,
    onPublicationBoundary: onLeasePublicationBoundary,
    stateRoot: requestedStateRoot,
    tokenFactory: leaseTokenFactory,
  };
  const sharedActions = createActionStore({
    ...actionOptions,
    privateHost: privateStorage.enabled,
  });
  const actions = privateStorage.enabled
    ? createActionStore({
        ...actionOptions,
        managed: true,
        tools: "ordinary",
        actionsPath: "ordinary-actions",
        rebind: privateStorage.rebind,
        prepareRoot: ensureRoot,
      })
    : sharedActions;
  // Runtime actions on the private root use their own reserved records under
  // the runtime admission tree, outside the shared action tree.
  const runtimeActions = privateStorage.enabled
    ? createActionStore({
        ...actionOptions,
        managed: true,
        actionsPath: join("runtime-admission", "actions"),
      })
    : null;
  const recoveryFailures = createRecoveryFailureStore({
    getRunDirectory,
    hostName,
    processId,
    processIdentity,
    onPublicationBoundary: onRecoveryFailurePublicationBoundary,
  });
  const preservation = createPreservationStore({
    getRunDirectory,
    loadRun,
    onBoundary: onPreservationBoundary,
    withLease: (lease, worktreeLease, operation, recoveryId = null) =>
      runLeases.runExclusive(lease, ({ record, runDirectory }) =>
        worktreeLeases.holdCurrent(worktreeLease, async (worktree) => {
          let snapshot = await loadSnapshot(runDirectory, record.runId);
          const state = snapshot.state;
          if (
            worktree.record.runId !== state.runId ||
            worktree.runDirectory !==
              (await getWorktreeLeaseDirectory(state.projectPath))
          )
            throw new RunStoreError(
              "Preservation requires the run's worktree lease.",
              { code: "ERR_INVALID_PRESERVATION" },
            );
          // Stop recovery may settle an existing preservation intent, never
          // create one or acquire additional workspace authority.
          if (!(recoveryId !== null && stopIsPending(state)))
            assertRunCanAdvance(state, resolveStopBoundary);
          if (
            state.schemaVersion !== RUN_STATE_SCHEMA_VERSION ||
            state.activeTurn !== null ||
            state.executionProcess !== null ||
            state.executionResource !== null ||
            state.preparation != null
          )
            throw new RunStoreError(
              "Preservation requires a migrated, reconciled checkpoint.",
              { code: "ERR_INVALID_PRESERVATION" },
            );
          return operation({
            runDirectory,
            state,
            async publish(reference) {
              const records = [...snapshot.state.preservationRecords];
              const index = records.findIndex(({ id }) => id === reference.id);
              if (index === -1) records.push(reference);
              else records[index] = reference;
              const next = normalizeRunState(
                {
                  ...snapshot.state,
                  preservationRecords: records,
                  revision: snapshot.state.revision + 1,
                  updatedAt: timestamp(snapshot.state.updatedAt),
                },
                record.runId,
              );
              await journal.appendTransition(runDirectory, next, snapshot, {
                actor: "runner",
                phase: "preservation",
                kind: "preservation-recorded",
                message: "Durable unfinished-work authority recorded.",
              });
              snapshot = await loadSnapshot(runDirectory, record.runId);
            },
          });
        }),
      ),
  });

  const runtimeAdmission = createRuntimeAdmissionStore({
    rootPath: requestedStateRoot,
    openStorage: openRuntimeStorage,
    ensureRoot,
    ensureDirectory: ensureManagedDirectory,
    // Private storage keeps runtime actions and the projection on its own
    // reserved records.
    ...(privateStorage.enabled
      ? { actions: runtimeActions, openProjection: openManagedProjection }
      : { actions }),
    hostName,
    processId,
    processIdentity,
    processIsAlive,
    processNamespace: runtimeProcessNamespace,
    compareBootEvidence: runtimeCompareBootEvidence,
    onPublicationBoundary: onLeasePublicationBoundary,
    onBoundary: onRuntimeBoundary,
  });

  async function inspectRoot() {
    const storage = await privateStorageFor(requestedStateRoot);
    if (storage !== null) {
      const runsPath = join(requestedStateRoot, RUNS_DIRECTORY);
      await storage.inspectDirectory(runsPath);
      return { rootPath: requestedStateRoot, runsPath };
    }
    const canonicalRoot = await realpath(requestedStateRoot);
    const runsPath = join(canonicalRoot, RUNS_DIRECTORY);
    const metadata = await lstat(runsPath);
    if (metadata.isSymbolicLink() || !metadata.isDirectory()) {
      throw new RunStoreError("State runs path must be a real directory.", {
        code: "ERR_UNSAFE_STATE_ROOT",
      });
    }
    return { rootPath: canonicalRoot, runsPath };
  }

  async function ensureRoot() {
    const storage = await privateStorageFor(requestedStateRoot, {
      create: true,
    });
    if (storage !== null) {
      await ensureManagedDirectory(
        join(requestedStateRoot, RUNS_DIRECTORY),
        "State runs path",
      );
      return inspectRoot();
    }
    if (rootInitialization === undefined) {
      rootInitialization = (async () => {
        await mkdir(requestedStateRoot, { recursive: true, mode: 0o700 });
        const canonicalRoot = await realpath(requestedStateRoot);
        const runsPath = join(canonicalRoot, RUNS_DIRECTORY);
        await mkdir(runsPath, { recursive: true, mode: 0o700 });
      })().catch((error) => {
        rootInitialization = undefined;
        throw error;
      });
    }
    await rootInitialization;
    return inspectRoot();
  }

  async function mkdirManaged(directoryPath, options) {
    const storage = await privateStorageFor(directoryPath);
    if (storage !== null) await storage.mkdir(directoryPath, options);
    else await mkdir(directoryPath, { mode: 0o700 });
  }

  async function ensureManagedDirectory(directoryPath, description) {
    try {
      await mkdirManaged(directoryPath, { allowExisting: true });
    } catch (cause) {
      if (cause?.code !== "EEXIST") {
        throw cause;
      }
    }
    return inspectManagedDirectory(directoryPath, description);
  }

  async function inspectManagedDirectory(directoryPath, description) {
    const storage = await privateStorageFor(directoryPath);
    if (storage !== null) {
      await storage.inspectDirectory(directoryPath);
      return directoryPath;
    }
    const metadata = await lstat(directoryPath);
    if (metadata.isSymbolicLink() || !metadata.isDirectory()) {
      throw new RunStoreError(`${description} must be a real directory.`, {
        code: "ERR_UNSAFE_STATE_ROOT",
      });
    }
    return directoryPath;
  }

  async function getWorktreeLeaseDirectory(
    projectPath,
    allowMissing = false,
    readOnly = false,
    allowMissingKey = false,
  ) {
    const [canonicalProjectPath, potentialStateRoot] = await Promise.all([
      allowMissing
        ? canonicalPotentialPath(projectPath)
        : canonicalDirectory(projectPath, "Project path"),
      potentialStateBoundary(),
    ]);
    assertDisjointStateRoot(
      potentialStateRoot,
      canonicalProjectPath,
      canonicalProjectPath,
    );
    const { rootPath } = await (readOnly ? inspectRoot() : ensureRoot());
    assertDisjointStateRoot(
      rootPath,
      canonicalProjectPath,
      canonicalProjectPath,
    );
    const worktreesPath = join(rootPath, WORKTREES_DIRECTORY);
    const key = createHash("sha256").update(canonicalProjectPath).digest("hex");
    const leasePath = join(worktreesPath, key);
    const managedDirectory = readOnly
      ? inspectManagedDirectory
      : ensureManagedDirectory;
    try {
      await managedDirectory(worktreesPath, "State worktrees path");
    } catch (cause) {
      if (readOnly && cause?.code === "ENOENT") return null;
      throw cause;
    }
    try {
      return await managedDirectory(leasePath, "Worktree lease path");
    } catch (cause) {
      if (readOnly && cause?.code === "ENOENT") {
        return allowMissingKey ? leasePath : null;
      }
      throw cause;
    }
  }

  async function getRunDirectory(runId) {
    assertRunId(runId);
    let runsPath;
    try {
      ({ runsPath } = await inspectRoot());
    } catch (cause) {
      if (cause?.code === "ENOENT") {
        throw new RunStoreError(`Run not found: ${runId}.`, {
          cause,
          code: "ERR_RUN_NOT_FOUND",
        });
      }
      throw cause;
    }
    const runDirectory = join(runsPath, runId);
    try {
      if (privateStorage.enabled) {
        await inspectManagedDirectory(runDirectory, "Run path");
      } else {
        const metadata = await lstat(runDirectory);
        if (metadata.isSymbolicLink() || !metadata.isDirectory()) {
          throw new RunStoreError("Run path must be a real directory.", {
            code: "ERR_INVALID_RUN_STATE",
          });
        }
      }
    } catch (cause) {
      if (cause?.code === "ENOENT") {
        throw new RunStoreError(`Run not found: ${runId}.`, {
          cause,
          code: "ERR_RUN_NOT_FOUND",
        });
      }
      throw cause;
    }
    return runDirectory;
  }

  async function createRun(input) {
    if (!isRecord(input)) {
      throw new RunStoreError("Run input must be an object.", {
        code: "ERR_INVALID_RUN_STATE",
      });
    }
    rejectUnknownFields(input, CREATE_RUN_FIELDS, "runInput");
    const workspacePreparation = structuredClone(
      input.workspacePreparation ?? null,
    );

    const [projectPath, taskPath, potentialStateRoot] = await Promise.all([
      canonicalDirectory(input.projectPath, "Project path"),
      canonicalDirectory(input.taskPath, "Task path"),
      potentialStateBoundary(),
    ]);
    assertDisjointStateRoot(potentialStateRoot, projectPath, taskPath);

    const { rootPath, runsPath } = await ensureRoot();
    assertDisjointStateRoot(rootPath, projectPath, taskPath);

    let runId = input.runId;
    let runDirectory;
    const attempts = runId === undefined ? 10 : 1;
    for (let attempt = 0; attempt < attempts; attempt += 1) {
      runId ??= runIdFactory();
      assertRunId(runId);
      runDirectory = join(runsPath, runId);
      try {
        await mkdirManaged(runDirectory);
        break;
      } catch (cause) {
        if (cause?.code !== "EEXIST") {
          throw cause;
        }
        if (input.runId !== undefined) {
          throw new RunStoreError(`Run already exists: ${runId}.`, {
            cause,
            code: "ERR_RUN_ID_COLLISION",
          });
        }
        runDirectory = undefined;
        runId = undefined;
      }
    }
    if (runDirectory === undefined) {
      throw new RunStoreError("Cannot allocate a unique run ID.", {
        code: "ERR_RUN_ID_COLLISION",
      });
    }

    let lease;
    try {
      if (!privateStorage.enabled)
        lease = await runLeases.acquire(runDirectory, runId);
      const createdAt = timestamp();
      const clientAttribution =
        input.clientAttribution === undefined
          ? DEFAULT_CLIENT_ATTRIBUTION
          : input.clientAttribution;
      let attributionFingerprint = input.clientAttributionFingerprint;
      if (attributionFingerprint === undefined) {
        try {
          attributionFingerprint =
            clientAttributionFingerprint(clientAttribution);
        } catch (cause) {
          throw new RunStoreError("run.clientAttribution is invalid.", {
            cause,
            code: "ERR_INVALID_RUN_STATE",
          });
        }
      }
      let state = normalizeRunState(
        {
          schemaVersion: RUN_STATE_SCHEMA_VERSION,
          revision: 1,
          runId,
          pipelineId: input.pipelineId,
          pipelineStateVersion: input.pipelineStateVersion,
          runtimeCompatibility: runRuntimeCompatibility(input),
          projectPath,
          taskPath,
          workspace: input.workspace ?? null,
          workspacePreparation: null,
          projectConfigurationProtection:
            input.projectConfigurationProtection === undefined
              ? null
              : input.projectConfigurationProtection,
          clientAttribution,
          clientAttributionFingerprint: attributionFingerprint,
          roles: normalizeRoles(input.roles),
          availabilityPolicy:
            input.availabilityPolicy === undefined
              ? DEFAULT_AVAILABILITY_POLICY
              : input.availabilityPolicy,
          providerInactivityTimeoutMs:
            input.providerInactivityTimeoutMs === undefined
              ? DEFAULT_PROVIDER_INACTIVITY_TIMEOUT_MS
              : input.providerInactivityTimeoutMs,
          providerInactivityFingerprint: providerInactivityFingerprint(
            input.providerInactivityTimeoutMs === undefined
              ? DEFAULT_PROVIDER_INACTIVITY_TIMEOUT_MS
              : input.providerInactivityTimeoutMs,
          ),
          inactivityRecovery: null,
          observations: null,
          modelCompletionReceipts: {},
          availabilityRetry: null,
          providerPolicies:
            input.providerPolicies === undefined
              ? Object.fromEntries(
                  Object.keys(input.roles).map((role) => [role, null]),
                )
              : input.providerPolicies,
          counters: input.counters === undefined ? {} : input.counters,
          hashes: input.hashes === undefined ? {} : input.hashes,
          pause: input.pause === undefined ? null : input.pause,
          sessionLineage: {
            source:
              input.sourceSession === undefined ? null : input.sourceSession,
            sourceProfile:
              input.sourceProfile === undefined ? null : input.sourceProfile,
            children:
              input.childSessions === undefined ? [] : input.childSessions,
          },
          activeTurn: null,
          executionProcess: null,
          executionResource: null,
          preparation: null,
          preservationRecords: [],
          stopRequest: null,
          pipelineState:
            input.pipelineState === undefined ? {} : input.pipelineState,
          createdAt,
          updatedAt: createdAt,
        },
        runId,
      );
      state = normalizeRunState(
        {
          ...state,
          workspacePreparation: await createWorkspacePreparation(
            workspacePreparation,
            state,
            rootPath,
          ),
        },
        runId,
      );
      const activity = normalizeCallerActivity(
        input.activity === undefined
          ? {
              actor: "runner",
              phase: "run",
              kind: "created",
              message: "Run created.",
            }
          : input.activity,
      );
      lease ??= await runLeases.acquire(runDirectory, runId);
      const publishInitialTransition = () =>
        journal.appendTransition(
          runDirectory,
          state,
          {
            lastEvent: null,
            hasPartialTail: false,
            validByteLength: 0,
            snapshotFile: null,
          },
          activity,
        );
      if (privateStorage.enabled)
        await runLeases.runExclusive(lease, publishInitialTransition);
      else await publishInitialTransition();

      return Object.freeze({
        directoryPath: runDirectory,
        lease,
        state: deepFreeze(state),
      });
    } catch (cause) {
      // A failure can leave a native lease or journal publication awaiting proof.
      if (privateStorage.enabled) throw cause;
      if (lease === undefined) {
        try {
          await rmdir(runDirectory);
        } catch (cleanupCause) {
          if (!["EEXIST", "ENOENT", "ENOTEMPTY"].includes(cleanupCause?.code)) {
            throw cleanupCause;
          }
        }
      } else {
        await rm(runDirectory, { recursive: true, force: true });
      }
      throw cause;
    }
  }

  async function validateStateBoundary({ projectPath, taskPath }) {
    const [project, task, potentialStateRoot] = await Promise.all([
      canonicalDirectory(projectPath, "Project path"),
      canonicalDirectory(taskPath, "Task path"),
      potentialStateBoundary(),
    ]);
    assertDisjointStateRoot(potentialStateRoot, project, task);
    return Object.freeze({ projectPath: project, taskPath: task });
  }

  async function assertRuntimeBoundary(paths) {
    if (
      !Array.isArray(paths) ||
      paths.some((path) => typeof path !== "string" || !path)
    )
      throw new RunStoreError("Runtime boundaries are invalid.", {
        code: "ERR_UNSAFE_STATE_ROOT",
      });
    const root = await potentialStateBoundary();
    for (const path of paths) {
      const boundary = await canonicalPotentialPath(resolve(path));
      assertDisjointStateRoot(root, boundary, boundary);
    }
  }

  async function acquireRunLease(runId, retainedLease) {
    if (retainedLease !== undefined && retainedLease?.runId !== runId) {
      throw new RunStoreError(
        "Retained execution lease belongs to another run.",
        { code: "ERR_INVALID_RUN_LEASE" },
      );
    }
    const runDirectory = await getRunDirectory(runId);
    await loadSnapshot(runDirectory, runId);
    const lease =
      retainedLease ?? (await runLeases.acquire(runDirectory, runId));
    try {
      await runLeases.runExclusive(lease, () =>
        loadSnapshot(runDirectory, runId),
      );
      return lease;
    } catch (cause) {
      if (retainedLease === undefined) await lease.release();
      throw cause;
    }
  }

  // Custody and state-root checks every service snapshot passes. Only a caller
  // supplying `reload` may reread once before rejecting unmerged custody.
  async function authorizeSnapshot(runDirectory, snapshot, reload = null) {
    if (privateStorage.enabled) {
      const { projectPath, taskPath } = snapshot.state;
      assertDisjointStateRoot(requestedStateRoot, projectPath, taskPath);
      const [project, task] = await Promise.all([
        canonicalPotentialPath(projectPath),
        canonicalPotentialPath(taskPath),
      ]);
      assertDisjointStateRoot(requestedStateRoot, project, task);
    }
    if (
      snapshot.state.preparation === null &&
      (await hasPreparationCustody(runDirectory))
    ) {
      // A lock-free read may precede reservation publication. Reload before
      // rejecting custody whose canonical authority was lost or rolled back.
      if (reload !== null) {
        const reloaded = await reload();
        if (reloaded !== null) return authorizeSnapshot(runDirectory, reloaded);
      }
      throw new RunStoreError(
        "Unmerged preparation custody has no authority.",
        {
          code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
          ownershipDiagnostic: createOwnershipDiagnostic("state-custody"),
        },
      );
    }
    assertDisjointStateRoot(
      runDirectory,
      snapshot.state.projectPath,
      snapshot.state.taskPath,
    );
    return snapshot;
  }

  async function loadSnapshot(runDirectory, runId, observe = false) {
    const load = () => journal.loadSnapshot(runDirectory, runId, observe);
    const snapshot = await load();
    return authorizeSnapshot(runDirectory, snapshot, () =>
      snapshot.detached
        ? journal.reloadObservedSnapshot(runDirectory, snapshot)
        : load(),
    );
  }

  async function observeJournalSnapshot(runDirectory, source, observe, drain) {
    const extend = (snapshot) =>
      journal.extendSnapshot(runDirectory, snapshot, observe);
    for (let retries = 0; ; retries += 1) {
      try {
        return await drain(source);
      } catch (cause) {
        if (
          !(cause instanceof RunStoreError) ||
          cause.code !== "ERR_INVALID_EVENT_LOG"
        )
          throw cause;
        // A later authoritative revision must extend the original bytes.
        // Error codes alone grant neither a retry nor a retryable outcome.
        const extended = await extend(source);
        if (extended === null) throw cause;
        source = await authorizeSnapshot(runDirectory, extended, () =>
          extend(extended),
        );
        if (retries === MAX_JOURNAL_PUBLICATION_RETRIES)
          throw new RunObservationBusyError();
      }
    }
  }

  async function loadRun(runId, { observe = false } = {}) {
    const runDirectory = await getRunDirectory(runId);
    return deepFreeze((await loadSnapshot(runDirectory, runId, observe)).state);
  }

  // A durable append can outlive its acknowledgement. Accept only the
  // intended complete event as read back from the certified journal.
  async function appendCertifiedTransition(
    runDirectory,
    state,
    snapshot,
    activity,
    certifiedProviderReset,
  ) {
    await journal.appendTransition(runDirectory, state, snapshot, activity, {
      confirmAppend: true,
      certifiedProviderReset,
    });
  }

  // Internal runtime evidence from one validated prefix. Runtime recovery uses
  // replay rather than retaining complete historical state copies in memory.
  async function loadRunHistory(
    runId,
    { stream = false, observe = false, includeMigrationProof = false } = {},
  ) {
    const runDirectory = await getRunDirectory(runId);
    const snapshot = await loadSnapshot(runDirectory, runId, observe);
    const readOnlyAttempt = readOnlyCatalogAttempt(
      snapshot.state,
      snapshot.activeTurnStart,
    );
    const eventSource = {
      async *[Symbol.asyncIterator]() {
        for await (const event of journal.replaySnapshot(
          runDirectory,
          snapshot,
          { includeMigrationProof },
        ))
          yield deepFreeze(event);
      },
    };
    const events =
      privateStorage.enabled && stream
        ? privateStorage.iterate(eventSource)
        : eventSource;
    return deepFreeze({
      run: snapshot.state,
      activeTurnStart: snapshot.activeTurnStart,
      pipelineProof: snapshot.pipelineProof,
      pendingRetainedWritableLoss: snapshot.pendingRetainedWritableLoss,
      retainedScratchFailure: snapshot.retainedScratchFailure,
      storageCleanupPending: snapshot.storageCleanupPending,
      events: stream ? events : await Array.fromAsync(events),
      writableTurnLoss:
        writableTurnLossAttempt(snapshot.state, snapshot.activeTurnStart)
          ?.writableTurnLoss ?? null,
      hasWritableCatalogRejection:
        writableCatalogAttempt(snapshot.state, snapshot.activeTurnStart) !==
        null,
      readOnlyCatalogRejection:
        readOnlyAttempt !== null &&
        readOnlyAttempt.id ===
          snapshot.stopProof?.checkpoint.readOnlyRejectionAttemptId &&
        Object.hasOwn(
          snapshot.state.modelCompletionReceipts,
          readOnlyAttempt.role,
        )
          ? { attempt: readOnlyAttempt, turnStart: snapshot.activeTurnStart }
          : null,
    });
  }

  async function hasPendingRetainedWritableLoss(runId) {
    return (
      (await loadSnapshot(await getRunDirectory(runId), runId))
        .pendingRetainedWritableLoss !== null
    );
  }

  async function loadRetainedScratchFailure(runId) {
    const snapshot = await loadSnapshot(await getRunDirectory(runId), runId);
    return deepFreeze(snapshot.retainedScratchFailure);
  }

  async function runIsLeased(runId) {
    const runDirectory = await getRunDirectory(runId);
    const snapshot = await loadSnapshot(runDirectory, runId);
    return (
      snapshot.pendingRetainedWritableLoss !== null ||
      runRetainsOwnership(snapshot.state) ||
      runLeases.isLeased(runDirectory, runId)
    );
  }

  async function runLeaseOwnerIsLive(runId) {
    const runDirectory = await getRunDirectory(runId);
    return runLeases.ownerIsLive(runDirectory, runId);
  }

  async function acquireWorktreeLease(
    projectPath,
    runId,
    allowMissing = false,
  ) {
    assertRunId(runId);
    const worktreeDirectory = await getWorktreeLeaseDirectory(
      projectPath,
      allowMissing,
    );
    const scope = allowMissing
      ? await canonicalPotentialPath(projectPath)
      : await canonicalDirectory(projectPath, "Project path");
    // Serialize admission, rather than check then acquire: parent and child
    // scopes have distinct keys but must never both gain exclusive ownership.
    return mutate(dirname(worktreeDirectory), async () => {
      if (privateStorage.enabled) {
        try {
          await loadSnapshot(await getRunDirectory(runId), runId);
        } catch (cause) {
          if (cause?.code !== "ERR_RUN_NOT_FOUND") throw cause;
        }
      }
      const scopePath = join(worktreeDirectory, "scope.json");
      const source = `${JSON.stringify({ schemaVersion: 1, path: scope })}\n`;
      const saved = await readOptionalPublishedText(scopePath);
      if (saved === null) await publishExclusiveFile(scopePath, source);
      else if (saved !== source)
        throw new RunStoreError("Workspace lease scope changed.", {
          code: "ERR_INVALID_WORKTREE_LEASE",
        });
      const owner = await overlappingWorktreeOwner(
        worktreeDirectory,
        scope,
        runId,
      );
      if (owner !== null)
        throw new RunStoreError("An overlapping workspace is already leased.", {
          code: "ERR_WORKTREE_LEASED",
        });
      return worktreeLeases.acquire(worktreeDirectory, runId);
    });
  }

  async function overlappingWorktreeOwner(directory, scope, runId) {
    const within = (root, path) => {
      const name = relative(root, path);
      return (
        name === "" ||
        (!isAbsolute(name) && name !== ".." && !name.startsWith(`..${sep}`))
      );
    };
    for (const key of await listManagedDirectory(dirname(directory))) {
      if (
        !/^[a-f0-9]{64}$/u.test(key) ||
        join(dirname(directory), key) === directory
      )
        continue;
      const openDirectory = privateStorage.enabled
        ? inspectManagedDirectory
        : ensureManagedDirectory;
      let candidate;
      try {
        candidate = await openDirectory(
          join(dirname(directory), key),
          "Workspace lease path",
        );
      } catch (cause) {
        if (privateStorage.enabled && cause?.code === "ENOENT") continue;
        throw cause;
      }
      const source = await readOptionalPublishedText(
        join(candidate, "scope.json"),
      );
      if (source === null) continue; // Legacy Git keys still use exact exclusion.
      let binding;
      try {
        binding = JSON.parse(source);
      } catch {}
      if (
        binding?.schemaVersion !== 1 ||
        Object.keys(binding).sort().join() !== "path,schemaVersion" ||
        typeof binding.path !== "string" ||
        !isAbsolute(binding.path) ||
        resolve(binding.path) !== binding.path ||
        createHash("sha256").update(binding.path).digest("hex") !== key
      )
        throw new RunStoreError("Workspace lease scope is invalid.", {
          code: "ERR_INVALID_WORKTREE_LEASE",
        });
      if (!within(scope, binding.path) && !within(binding.path, scope))
        continue;
      const owner = await worktreeLeases.reservationOwner(candidate, runId);
      if (owner !== null) return owner;
    }
    return null;
  }

  async function worktreeIsLeased(projectPath, runId) {
    return (await worktreeLeaseOwner(projectPath, runId)) !== null;
  }

  async function worktreeLeaseOwner(projectPath, runId) {
    assertRunId(runId);
    let worktreeDirectory;
    try {
      worktreeDirectory = await getWorktreeLeaseDirectory(
        projectPath,
        false,
        privateStorage.enabled,
        privateStorage.enabled,
      );
    } catch (cause) {
      if (privateStorage.enabled && cause?.code === "ENOENT") return null;
      throw cause;
    }
    if (worktreeDirectory === null) return null;
    return (
      (await worktreeLeases.owner(worktreeDirectory, runId)) ??
      (await overlappingWorktreeOwner(
        worktreeDirectory,
        await canonicalDirectory(projectPath, "Project path"),
        runId,
      ))
    );
  }

  async function withGuidanceLease(projectPath, operation) {
    if (typeof operation !== "function") {
      throw new RunStoreError("Guidance publication requires an operation.", {
        code: "ERR_INVALID_RUN_STORE_OPTIONS",
      });
    }
    await validateStateBoundary({ projectPath, taskPath: projectPath });
    const lease = await acquireWorktreeLease(projectPath, randomUUID());
    const assertOwnership = () =>
      worktreeLeases.runExclusive(lease, async () => {});
    try {
      await assertOwnership();
      return await operation(assertOwnership);
    } finally {
      await lease.release();
    }
  }

  async function assertWorkspaceLease(lease, workspaceLease, projectPath) {
    return runLeases.runExclusive(lease, ({ record }) =>
      worktreeLeases.holdCurrent(workspaceLease, async (owner) => {
        if (
          owner.record.runId !== record.runId ||
          owner.runDirectory !==
            (await getWorktreeLeaseDirectory(projectPath, true))
        )
          throw new RunStoreError(
            "Setup requires the current workspace lease.",
            { code: "ERR_INVALID_WORKTREE_LEASE" },
          );
      }),
    );
  }

  async function waitForRunChange(
    runId,
    {
      afterRevision,
      timeoutMs,
      signal,
      includeOwnership = false,
      ownerBaseline,
      observe = false,
    } = {},
  ) {
    if (
      !Number.isSafeInteger(afterRevision) ||
      afterRevision < 0 ||
      !Number.isSafeInteger(timeoutMs) ||
      timeoutMs < 0 ||
      typeof includeOwnership !== "boolean" ||
      (ownerBaseline !== undefined &&
        (!includeOwnership || !LEASE_OWNER_STATUSES.includes(ownerBaseline))) ||
      (signal !== undefined && !(signal instanceof AbortSignal))
    ) {
      throw new RunStoreError("Run wait options are invalid.", {
        code: "ERR_INVALID_RUN_WAIT",
      });
    }

    const read = () => loadRun(runId, { observe });
    const initial = await read();
    if (initial.revision > afterRevision || timeoutMs === 0) {
      return initial;
    }
    if (signal?.aborted) {
      throw signal.reason ?? new DOMException("Aborted", "AbortError");
    }

    const runDirectory = await getRunDirectory(runId);
    const directories = [runDirectory];
    if (includeOwnership) {
      const worktreeDirectory = await getWorktreeLeaseDirectory(
        initial.workspace?.leasePath ?? initial.projectPath,
        false,
        observe || privateStorage.enabled,
      );
      if (worktreeDirectory !== null) directories.push(worktreeDirectory);
    }
    return new Promise((resolvePromise, rejectPromise) => {
      let settled = false;
      let timer;
      let ownerProbe;
      let probing = false;
      let baseline = ownerBaseline;
      const watchers = [];
      let ownershipChanged = false;
      let loading = false;
      let reload = false;

      const finish = (operation, value) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        clearInterval(ownerProbe);
        signal?.removeEventListener("abort", onAbort);
        for (const watcher of watchers) watcher.close();
        operation(value);
      };
      const load = async () => {
        if (settled) return;
        if (loading) {
          reload = true;
          return;
        }
        loading = true;
        try {
          const current = await read();
          if (current.revision > afterRevision || ownershipChanged) {
            finish(resolvePromise, current);
          }
        } catch (cause) {
          finish(rejectPromise, cause);
        } finally {
          loading = false;
          if (reload && !settled) {
            reload = false;
            void load();
          }
        }
      };
      const onAbort = () =>
        finish(
          rejectPromise,
          signal.reason ?? new DOMException("Aborted", "AbortError"),
        );
      // Node cannot observe the exit of a non-child owner, and its death need
      // not change any file. A changed loss classification or a pending
      // native publication can end an ownership wait without repairing it.
      const probe = async () => {
        if (settled || probing) return;
        probing = true;
        try {
          const owner = await runLeases.inspect(runDirectory, runId, {
            observe,
          });
          const status = owner?.status ?? "none";
          baseline ??= status;
          if (
            status !== baseline &&
            (["dead", "replaced"].includes(status) ||
              (privateStorage.enabled && status === "unverifiable"))
          ) {
            ownershipChanged = true;
            void load();
          }
        } catch {
          // An unreadable owner is not evidence of loss; the timeout bounds it.
        } finally {
          probing = false;
        }
      };

      try {
        for (const directory of directories) {
          const watcher = watch(
            directory,
            { persistent: false },
            (_eventType, filename) => {
              if (
                includeOwnership &&
                (filename === null ||
                  [
                    ".lease",
                    ".lease-reclaiming",
                    ".lease-publication",
                  ].includes(filename.toString()))
              )
                ownershipChanged = true;
              if (
                ownershipChanged ||
                filename === null ||
                filename.toString() === "state.json" ||
                /^events(?:-[0-9]+)?\.jsonl$/u.test(filename.toString())
              ) {
                void load();
              }
            },
          );
          watchers.push(watcher);
          watcher.on("error", (cause) => finish(rejectPromise, cause));
        }
      } catch (cause) {
        finish(rejectPromise, cause);
        return;
      }
      signal?.addEventListener("abort", onAbort, { once: true });
      if (signal?.aborted) {
        onAbort();
        return;
      }
      timer = setTimeout(async () => {
        try {
          finish(resolvePromise, await read());
        } catch (cause) {
          finish(rejectPromise, cause);
        }
      }, timeoutMs);
      void load();
      if (includeOwnership) {
        ownerProbe = setInterval(probe, ownerProbeIntervalMs);
        void probe();
      }
    });
  }

  async function recoverRun(lease) {
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await journal.recover(
        runDirectory,
        await loadSnapshot(runDirectory, record.runId),
      );
      // Diagnostic retirement cannot precede proof that owned work is settled.
      if (
        snapshot.state.preparation != null ||
        snapshot.state.executionProcess !== null ||
        snapshot.state.executionResource !== null
      )
        return deepFreeze(snapshot.state);
      if (snapshot.pendingRetainedWritableLoss !== null)
        throw unconfirmedRetainedWritableLoss();
      return persistObservations(
        runDirectory,
        snapshot,
        interruptObservations(snapshot.state.observations),
        {
          actor: "runner",
          phase: "runtime",
          kind: "observations-interrupted",
          message: "Interrupted attempt accounting remains incomplete.",
        },
      );
    });
  }

  async function persistObservations(
    runDirectory,
    snapshot,
    observations,
    activity = null,
    boundCompletion,
    onActivityAppended,
  ) {
    if (isDeepStrictEqual(snapshot.state.observations, observations))
      return deepFreeze(snapshot.state);
    const next = normalizeRunState(
      {
        ...snapshot.state,
        observations,
        revision: snapshot.state.revision + 1,
        updatedAt: timestamp(snapshot.state.updatedAt),
      },
      snapshot.state.runId,
    );
    const saved = deepFreeze(next);
    // The certified event alone supplies a summary-bearing activity for later
    // live publication; capturing it cannot fail the write.
    function captureActivity() {
      try {
        onActivityAppended?.(
          deepFreeze({
            activity: { ...activity },
            revision: saved.revision,
            recordedAt: saved.updatedAt,
          }),
        );
      } catch {
        // The journal remains the receipt's durable surface.
      }
    }
    await journal.appendTransition(
      runDirectory,
      saved,
      snapshot,
      activity,
      boundCompletion === undefined
        ? onActivityAppended === undefined
          ? undefined
          : { onCertifiedAppend: captureActivity }
        : {
            confirmAppend: true,
            onCertifiedAppend(certificate) {
              captureActivity();
              boundCompletion.onBoundCompletion?.(async () => {
                await journal.verifyCertificate(runDirectory, certificate);
                return saved;
              });
            },
          },
    );
    return saved;
  }

  async function startObservationAttempt(lease, identity, measurements) {
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      if (snapshot.pendingRetainedWritableLoss !== null)
        throw unconfirmedRetainedWritableLoss();
      const observations = beginObservationAttempt(
        snapshot.state,
        identity,
        measurements,
        snapshot.activeTurnStart,
      );
      return persistObservations(
        runDirectory,
        snapshot,
        observations,
        observationActivity(observations.attempts.at(-1)),
      );
    });
  }

  async function recordObservationBatch(
    lease,
    identity,
    records,
    {
      status = "active",
      incomplete = false,
      resultBytes,
      structuredResultBytes,
      ownershipDiagnostic,
      writableRejection,
      writableRetryEligible,
      readOnlyRejection,
      commitRejection,
      writableTurnLoss,
      responseBinding,
      onBoundCompletion,
      confirmHeldLoss = false,
      trueCommand,
      onActivityAppended,
    } = {},
  ) {
    assertTrueCommandSummary(status, trueCommand);
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      // Terminal diagnostics may flush during a stop or process cleanup. This
      // operation changes no workflow, process, retry, or effect authority.
      const observations = recordObservations(
        snapshot.state,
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
          turnStart: snapshot.activeTurnStart,
        },
      );
      const heldLoss =
        confirmHeldLoss &&
        writableTurnLoss !== undefined &&
        status === "interrupted";
      // Only the batch that settled this exact attempt carries the summary; a
      // stale identity leaves the attempt unchanged and renders none.
      const latest = observations?.attempts.at(-1);
      const settled =
        latest !== undefined &&
        latest.status === status &&
        ["id", "role", "checkpoint"].every(
          (field) => latest[field] === identity[field],
        );
      const summary = heldLoss || !settled ? undefined : trueCommand;
      return persistObservations(
        runDirectory,
        snapshot,
        observations,
        observations === null
          ? null
          : heldLoss
            ? {
                actor: "runner",
                phase: "runtime",
                kind: "held-writable-loss-confirmed",
                message:
                  "Held writable-loss proof confirmed after custody settlement.",
              }
            : observationActivity(latest, summary),
        responseBinding === undefined ? undefined : { onBoundCompletion },
        summary === undefined ? undefined : onActivityAppended,
      );
    });
  }

  const pendingCertificate = (state) =>
    state !== null && hasPendingCertificate?.(state) === true;
  const canRestoreCertified = (state) =>
    state?.pause?.reason === "operator_paused" &&
    hasCertifiedBlocker?.(state) === true;
  const settlesStop = (state) =>
    state.stopRequest?.reconciledRevision === state.revision;

  function settlesCertifiedCheckpoint(previous, next) {
    return (
      (pendingCertificate(previous) && !pendingCertificate(next)) ||
      (canRestoreCertified(previous) &&
        restoresCertifiedCheckpoint(previous, next))
    );
  }

  // A response-only reset of one certified provider episode is recovery
  // preparation; nothing else may change.
  function isCertifiedReset(previous, event) {
    const field = event.certifiedProviderReset;
    return (
      field !== undefined &&
      pendingCertificate(previous) &&
      pendingCertificate(event.state) &&
      (certifiedProviderEpisodes?.(previous) ?? []).includes(field) &&
      event.state[field] === null &&
      changesOnly(previous, event.state, [field])
    );
  }

  // Certified replay has already validated the exact leased version upgrade.
  // It can prepare the same admission without settling it.
  function isCertifiedMigration(previous, event) {
    return (
      previous.pipelineId === "plan-execution" &&
      previous.pipelineStateVersion === 52 &&
      event.state.pipelineStateVersion === 53 &&
      isMigrationActivity(event.activity) &&
      (pendingCertificate(previous) || canRestoreCertified(previous)) &&
      changesOnly(previous, event.state, [
        "pipelineStateVersion",
        "runtimeCompatibility",
      ])
    );
  }

  // Retry only across preparation for the admitted checkpoint. An ordinary
  // dispatch uses its readiness event. A stop uses its own settlement receipt.
  async function dispatchProof(events, dispatch, stopCheckpointRevision) {
    let started = false;
    let certified = false;
    let ready = false;
    let retryable = true;
    let previous = null;
    let stopRequest = null;
    for await (const event of events) {
      if (event.revision === dispatch.expectedRevision + 1) {
        certified =
          pendingCertificate(previous) || canRestoreCertified(previous);
        const stop = previous.stopRequest;
        if (
          stop?.reconciledRevision === null &&
          stop.checkpoint.revision === stopCheckpointRevision
        )
          stopRequest = stop;
        started =
          isDeepStrictEqual(event.activity, dispatchActivity(dispatch)) &&
          (stopCheckpointRevision === null || stopRequest !== null) &&
          ((!certified && stopRequest === null) ||
            changesOnly(previous, event.state, []));
      }
      if (started && event.revision > dispatch.expectedRevision + 1) {
        if (certified) {
          ready ||=
            stopRequest === null &&
            retryable &&
            settlesCertifiedCheckpoint(previous, event.state) &&
            isDeepStrictEqual(
              event.activity,
              certifiedDispatchActivity(dispatch),
            );
          retryable &&=
            isCertifiedReset(previous, event) ||
            isCertifiedMigration(previous, event);
        } else {
          ready ||=
            stopRequest === null &&
            isDeepStrictEqual(event.activity, dispatchActivity(dispatch, true));
          retryable &&=
            isRecoveryPreparation(previous, event) ||
            (stopRequest !== null &&
              isStopRecoveryPreparation(previous, event, stopRequest));
        }
      }
      previous = event.state;
    }
    retryable &&= started && !ready;
    return { started, ready, retryable, certified };
  }

  async function inspectRecoveryDispatch(
    runId,
    value,
    { stopCheckpointRevision = null } = {},
  ) {
    const dispatch = normalizeRecoveryDispatch(value);
    const directory = await getRunDirectory(runId);
    const observe = stopCheckpointRevision === null;
    const snapshot = await loadSnapshot(directory, runId, observe);
    const prove = async (source) => {
      const proof = await proveRecoveryDispatch(
        directory,
        source,
        dispatch,
        stopCheckpointRevision,
      );
      // Both first acknowledgement and receipt repair require durable bytes.
      if (proof.ready && !proof.certified)
        await journal.verifyDurablePrefix(directory, source, {
          exactEndpoint: true,
          requireDirectorySync: false,
        });
      return proof;
    };
    const { started, ready, retryable } = observe
      ? await observeJournalSnapshot(directory, snapshot, observe, prove)
      : await prove(snapshot);
    return { started, ready, retryable };
  }

  async function inspectStopRecovery(runId, checkpointRevision) {
    const directory = await getRunDirectory(runId);
    const snapshot = await loadSnapshot(directory, runId);
    let settlement;
    // Drain the captured prefix before using even a historical settlement.
    for await (const { state } of journal.replaySnapshot(directory, snapshot, {
      certify: true,
    })) {
      if (
        settlesStop(state) &&
        state.stopRequest.checkpoint.revision === checkpointRevision
      )
        settlement = state;
    }
    if (settlement === undefined) return false;
    if (hasCertifiedBlocker?.(settlement) === true)
      await journal.verifyDurablePrefix(directory, snapshot);
    return true;
  }

  async function proveRecoveryDispatch(
    directory,
    snapshot,
    dispatch,
    stopCheckpointRevision = null,
  ) {
    const proof = await dispatchProof(
      journal.replaySnapshot(directory, snapshot, { certify: true }),
      dispatch,
      stopCheckpointRevision,
    );
    // A detached reader can see a complete line before its writer syncs.
    // The receipt for a certified settlement requires durable bytes as well.
    if (proof.certified && proof.ready)
      await journal.verifyDurablePrefix(directory, snapshot, {
        exactEndpoint: true,
      });
    return proof;
  }

  async function appendSettledCheckpoint(
    runDirectory,
    next,
    snapshot,
    activity,
    value,
  ) {
    const settlesCheckpoint = settlesCertifiedCheckpoint(snapshot.state, next);
    if (value !== null) {
      const dispatch = normalizeRecoveryDispatch(value);
      const { certified, retryable } = await proveRecoveryDispatch(
        runDirectory,
        snapshot,
        dispatch,
      );
      if (!settlesCheckpoint || !certified || !retryable)
        throw new RunStoreError("Detached recovery revision is stale.", {
          code: "ERR_RUN_REVISION_CHANGED",
        });
      activity = certifiedDispatchActivity(dispatch);
    }
    const append =
      settlesCheckpoint ||
      (settlesStop(next) && hasCertifiedBlocker?.(next) === true)
        ? appendCertifiedTransition
        : journal.appendTransition;
    await append(runDirectory, next, snapshot, activity);
  }

  async function recordRecoveryDispatch(lease, value, ready = false) {
    const dispatch = normalizeRecoveryDispatch(value);
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const {
        started,
        ready: alreadyReady,
        certified,
      } = await proveRecoveryDispatch(runDirectory, snapshot, dispatch);
      if (
        typeof ready !== "boolean" ||
        (ready
          ? !started || (certified && !alreadyReady)
          : snapshot.state.revision !== dispatch.expectedRevision)
      ) {
        throw new RunStoreError("Detached recovery revision is stale.", {
          code: "ERR_RUN_REVISION_CHANGED",
        });
      }
      if (
        ready &&
        (snapshot.state.preparation != null ||
          snapshot.state.executionProcess !== null ||
          snapshot.state.executionResource !== null)
      ) {
        throw new RunStoreError(
          "Detached recovery retains execution resources.",
          {
            ownershipDiagnostic: createOwnershipDiagnostic(
              "state-process-active",
            ),
            code: "ERR_EXECUTION_PROCESS_ACTIVE",
          },
        );
      }
      const activity = dispatchActivity(dispatch, ready);
      if (ready && alreadyReady) return deepFreeze(snapshot.state);
      const next = normalizeRunState(
        {
          ...snapshot.state,
          revision: snapshot.state.revision + 1,
          updatedAt: timestamp(snapshot.state.updatedAt),
        },
        record.runId,
      );
      // This records admission before potentially long process/worktree recovery.
      await journal.appendTransition(runDirectory, next, snapshot, activity);
      return deepFreeze(next);
    });
  }

  async function inspectDispatchOwner(record) {
    return inspectProcessOwner(normalizeDispatchOwner(record), {
      hostName,
      processIsAlive,
      processIdentity,
    });
  }

  async function migrateRun(
    lease,
    { pipelineState, pipelineStateVersion },
    { activity } = {},
  ) {
    const normalizedActivity = normalizePublicActivity(activity);
    if (!isMigrationActivity(normalizedActivity)) {
      throw new RunStoreError("Run migration activity is invalid.", {
        code: "ERR_INVALID_RUN_MIGRATION",
      });
    }

    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const current = snapshot.state;
      if (
        !canMigrateRun(current, RUN_STATE_SCHEMA_VERSION, pipelineStateVersion)
      ) {
        throw new RunStoreError("Run migration target is invalid.", {
          code: "ERR_INVALID_RUN_MIGRATION",
        });
      }
      const nextState = normalizeRunMigration(
        current,
        {
          ...current,
          pipelineStateVersion,
          pipelineState: bindPipelineMigration(
            current,
            pipelineState,
            pipelineStateVersion,
            snapshot.pipelineProof,
          ),
        },
        {
          schemaVersion: RUN_STATE_SCHEMA_VERSION,
          revision: current.revision + 1,
          runtimeCompatibility: runRuntimeCompatibility({
            pipelineId: current.pipelineId,
            pipelineStateVersion,
          }),
          updatedAt: timestamp(current.updatedAt),
        },
        normalizedActivity,
      );
      await journal.appendTransition(
        runDirectory,
        nextState,
        snapshot,
        normalizedActivity,
      );
      return deepFreeze(nextState);
    });
  }

  async function transitionRun(
    lease,
    patch,
    {
      activity,
      expectedRevision,
      catalogCheckpoint,
      writableLossCheckpoint,
      writableCatalogRejection,
      commitCatalogRejection,
    } = {},
    {
      beforeAppend,
      preparePipelineState,
      validate,
      retireTurnObservation = false,
      writableTurnLoss,
    } = {},
  ) {
    if (
      expectedRevision !== undefined &&
      (!Number.isSafeInteger(expectedRevision) || expectedRevision < 1)
    ) {
      throw new RunStoreError("Expected run revision is invalid.", {
        code: "ERR_RUN_REVISION_CHANGED",
      });
    }
    const normalizedPatch = normalizeTransitionPatch(patch);
    const normalizedActivity = normalizeCallerActivity(activity);
    if (
      Object.keys(normalizedPatch).length === 0 &&
      normalizedActivity === null
    ) {
      throw new RunStoreError(
        "A transition must change state or publish activity.",
        { code: "ERR_EMPTY_RUN_TRANSITION" },
      );
    }

    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      assertRunCanAdvance(snapshot.state, resolveStopBoundary, {
        allowWorkspacePreparation: true,
      });
      if (
        expectedRevision !== undefined &&
        snapshot.state.revision !== expectedRevision
      ) {
        throw new RunStoreError("Run changed before transition.", {
          code: "ERR_RUN_REVISION_CHANGED",
        });
      }
      if (
        normalizedActivity === null &&
        Object.entries(normalizedPatch).every(([field, value]) =>
          isDeepStrictEqual(snapshot.state[field], value),
        )
      ) {
        throw new RunStoreError(
          "A transition must change state or publish activity.",
          { code: "ERR_EMPTY_RUN_TRANSITION" },
        );
      }
      const current = snapshot.state;
      if (
        retireTurnObservation &&
        (current.activeTurn === null || normalizedPatch.activeTurn !== null)
      )
        throw new RunStoreError(
          "Only a transition that clears the active turn can retire its observation.",
          { code: "ERR_INVALID_AGENT_TURN" },
        );
      const next = { ...current, ...normalizedPatch };
      // A guarded settlement retires only the cleared turn's own open attempt.
      if (writableTurnLoss !== undefined) {
        const attempt = retireTurnObservation
          ? activeTurnAttempt(current, snapshot.activeTurnStart)
          : null;
        if (
          attempt === null ||
          next.pipelineState.workflowState !== "FAILED" ||
          expectedRevision === undefined ||
          typeof validate !== "function"
        )
          throw new RunStoreError(
            "Writable loss requires a guarded failed turn settlement.",
            { code: "ERR_INVALID_AGENT_TURN" },
          );
        const { id, role, checkpoint } = attempt;
        next.observations = recordObservations(
          current,
          { id, role, checkpoint },
          [],
          "interrupted",
          true,
          { writableTurnLoss, turnStart: snapshot.activeTurnStart },
        );
      } else if (
        retireTurnObservation &&
        activeTurnAttempt(current, snapshot.activeTurnStart) !== null
      )
        next.observations = interruptObservations(current.observations);
      // A permitted deferred stop can advance the turn's journal predecessor.
      if (preparePipelineState !== undefined)
        next.pipelineState = preparePipelineState(
          next.pipelineState,
          current.revision,
        );
      if (
        isRestatementReplacingActiveTurn(
          current,
          next,
          normalizedActivity,
          readRestatementStart,
        )
      )
        throw new RunStoreError(
          "Retire the active agent turn before starting a restatement.",
          { code: "ERR_INVALID_AGENT_TURN" },
        );
      const retainedBinding = nextCatalogResume(current, next);
      if (
        !matchesCatalogResumeTransition(
          current,
          next,
          retainedBinding,
          { activity: normalizedActivity, catalogCheckpoint },
          matchesCatalogReservation,
        )
      )
        throw new RunStoreError(
          "Model catalog retry changed its frozen checkpoint.",
          {
            code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED",
          },
        );
      const nextState = normalizeRunState(
        {
          ...next,
          modelCatalogResume: retainedBinding,
          revision: snapshot.state.revision + 1,
          updatedAt: timestamp(snapshot.state.updatedAt),
        },
        record.runId,
      );
      assertStopProgress(snapshot.state, nextState, resolveStopBoundary);
      validate?.(deepFreeze(nextState), deepFreeze(structuredClone(current)));
      await journal.appendTransition(
        runDirectory,
        nextState,
        snapshot,
        normalizedActivity,
        {
          catalogCheckpoint,
          writableLossCheckpoint,
          writableCatalogRejection,
          commitCatalogRejection,
          beforeAppend,
        },
      );
      return deepFreeze(nextState);
    });
  }

  async function scheduleAvailabilityRetry(
    lease,
    input,
    { pipelineState, reconciledTurn } = {},
  ) {
    if (!isRecord(input)) {
      throw new RunStoreError("Availability retry input is invalid.", {
        code: "ERR_INVALID_RUN_STATE",
      });
    }
    rejectUnknownFields(
      input,
      new Set([
        "role",
        "checkpoint",
        "reason",
        "contentFingerprint",
        "expectedRevision",
      ]),
      "availabilityRetry",
    );
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const state = snapshot.state;
      assertRunCanAdvance(state, resolveStopBoundary);
      if (input.expectedRevision !== state.revision) {
        throw new RunStoreError("Run changed before availability scheduling.", {
          code: "ERR_RUN_REVISION_CHANGED",
        });
      }
      if (
        state.schemaVersion !== RUN_STATE_SCHEMA_VERSION ||
        (reconciledTurn === undefined
          ? state.activeTurn !== null
          : reconciledTurn?.role !== input.role ||
            !isDeepStrictEqual(state.activeTurn, reconciledTurn)) ||
        state.preparation != null ||
        state.executionProcess !== null ||
        state.executionResource !== null
      ) {
        throw new RunStoreError(
          "Availability scheduling requires a migrated, reconciled checkpoint.",
          { code: "ERR_INVALID_RUN_STATE" },
        );
      }
      const previous = state.availabilityRetry;
      const attempt =
        previous === null
          ? 1
          : Math.min(Number.MAX_SAFE_INTEGER, previous.attempt + 1);
      const delayMs = availabilityDelayMs(state.availabilityPolicy, attempt);
      const scheduledAt = timestamp(state.updatedAt);
      const nextState = normalizeRunState(
        {
          ...state,
          ...(pipelineState === undefined ? {} : { pipelineState }),
          ...(reconciledTurn === undefined ? {} : { activeTurn: null }),
          revision: state.revision + 1,
          updatedAt: scheduledAt,
          availabilityRetry: {
            id: previous?.id ?? randomUUID(),
            role: input.role,
            checkpoint: input.checkpoint,
            reason: input.reason,
            attempt,
            delayMs,
            scheduledAt,
            nextRetryAt: new Date(
              Date.parse(scheduledAt) + delayMs,
            ).toISOString(),
            contentFingerprint: input.contentFingerprint,
            reconciledRevision: state.revision,
          },
        },
        record.runId,
      );
      if (
        reconciledTurn !== undefined &&
        !matchesObservedAvailabilityRetirement(
          state,
          nextState,
          matchesAvailabilityRetirement,
          snapshot.activeTurnStart,
        )
      ) {
        throw new RunStoreError(
          "Availability scheduling does not own a reconciled read-only restatement.",
          { code: "ERR_INVALID_RUN_STATE" },
        );
      }
      await journal.appendTransition(
        runDirectory,
        nextState,
        snapshot,
        normalizePublicActivity(
          availabilityActivity(nextState.availabilityRetry, "retry-scheduled"),
        ),
      );
      return deepFreeze(nextState);
    });
  }

  async function recordInactivity(lease, recovery, kind) {
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const state = snapshot.state;
      if (recovery?.status !== "expired")
        assertRunCanAdvance(state, resolveStopBoundary);
      if (
        state.schemaVersion !== RUN_STATE_SCHEMA_VERSION ||
        (state.activeTurn?.role !== recovery?.role &&
          recovery?.status === "expired")
      ) {
        throw new RunStoreError(
          "Inactivity expiry requires a current active turn.",
          { code: "ERR_INVALID_AGENT_TURN" },
        );
      }
      // Expiry is evidence about still-owned execution, not workflow advancement.
      // Keep every other field unchanged while journaling before termination.
      const next = normalizeRunState(
        {
          ...state,
          inactivityRecovery: {
            ...recovery,
            expiryRevision:
              kind === "expired"
                ? state.revision + 1
                : (state.inactivityRecovery?.expiryRevision ?? null),
            reconstructionRevision:
              kind === "reconstructing"
                ? state.revision + 1
                : (state.inactivityRecovery?.reconstructionRevision ?? null),
          },
          revision: state.revision + 1,
          updatedAt: timestamp(state.updatedAt),
        },
        record.runId,
      );
      await journal.appendTransition(
        runDirectory,
        next,
        snapshot,
        normalizePublicActivity(inactivityActivity(recovery, kind)),
      );
      return deepFreeze(next);
    });
  }

  function configurationRefusalBinding(snapshot, activeTurn) {
    if (
      snapshot.state.activeTurn === null ||
      !isDeepStrictEqual(snapshot.state.activeTurn, activeTurn) ||
      snapshot.activeTurnStart == null
    )
      throw new RunStoreError(
        "Configuration refusal requires the current certified agent turn.",
        { code: "ERR_INVALID_AGENT_TURN" },
      );
    return {
      activeTurn: snapshot.state.activeTurn,
      startRevision: snapshot.activeTurnStart.previousRevision + 1,
    };
  }

  function assertConfigurationRefusalIntent(source, runId, binding, checking) {
    if (source !== configurationRefusalIntent(runId, binding, checking))
      throw new RunStoreError(
        "Configuration refusal intent does not match the current certified agent turn.",
        { code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED" },
      );
  }

  const openConfigurationGuards = new WeakMap();

  async function beginConfigurationGuard(lease, activeTurn) {
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const binding = configurationRefusalBinding(snapshot, activeTurn);
      const existing = await readConfigurationRefusalIntent(runDirectory);
      if (existing !== null) {
        assertConfigurationRefusalIntent(
          existing.text,
          record.runId,
          binding,
          true,
        );
        // A later matching configuration cannot prove an earlier guard passed.
        return null;
      }
      const identity = await atomicWriteFile(
        configurationRefusalIntentPath(runDirectory),
        configurationRefusalIntent(record.runId, binding, true),
        { priorIdentity: null },
      );
      openConfigurationGuards.set(binding, { lease, identity });
      return deepFreeze(binding);
    });
  }

  async function clearConfigurationRefusalIntent(
    runDirectory,
    intent,
    witnesses,
  ) {
    const path = configurationRefusalIntentPath(runDirectory);
    const storage = await privateStorageFor(path);
    if (storage !== null)
      await storage.changeName(path, undefined, intent.metadata, {
        expectedText: intent.text,
        witnesses,
      });
    else await unlink(path);
    await syncDirectory(runDirectory);
  }

  async function finishConfigurationGuard(lease, binding) {
    const guard = openConfigurationGuards.get(binding);
    if (guard === undefined || guard.lease !== lease)
      throw new RunStoreError(
        "Only the guard that opened custody can confirm a clean outcome.",
        { code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED" },
      );
    openConfigurationGuards.delete(binding);
    await runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const current = configurationRefusalBinding(snapshot, binding.activeTurn);
      const intent = await readConfigurationRefusalIntent(runDirectory);
      assertConfigurationRefusalIntent(
        intent?.text,
        record.runId,
        current,
        true,
      );
      const storage = await privateStorageFor(runDirectory);
      if (
        !isDeepStrictEqual(current, binding) ||
        (storage !== null &&
          storage.identityKey(intent.metadata) !==
            storage.identityKey(guard.identity))
      )
        throw new RunStoreError(
          "Configuration guard belongs to a different turn or intent file.",
          { code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED" },
        );
      await clearConfigurationRefusalIntent(runDirectory, intent);
    });
  }

  // Persist the observation independently of the journal write it authorizes.
  async function prepareConfigurationRefusal(lease, activeTurn) {
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const binding = configurationRefusalBinding(snapshot, activeTurn);
      const existing = await readConfigurationRefusalIntent(runDirectory);
      if (
        existing === null ||
        existing.text ===
          configurationRefusalIntent(record.runId, binding, true)
      )
        await atomicWriteFile(
          configurationRefusalIntentPath(runDirectory),
          configurationRefusalIntent(record.runId, binding),
          {
            priorIdentity: existing?.metadata ?? null,
            priorText: existing?.text,
          },
        );
      else
        assertConfigurationRefusalIntent(existing.text, record.runId, binding);
      return deepFreeze(binding);
    });
  }

  // Evidence only: publication never advances the workflow.
  async function appendConfigurationRefusal(runDirectory, snapshot) {
    const state = snapshot.state;
    const next = normalizeRunState(
      {
        ...state,
        revision: state.revision + 1,
        updatedAt: timestamp(state.updatedAt),
      },
      state.runId,
    );
    await journal.appendTransition(
      runDirectory,
      next,
      snapshot,
      normalizePublicActivity(CONFIGURATION_REFUSAL_ACTIVITY),
    );
    return deepFreeze(next);
  }

  async function recordConfigurationRefusal(
    lease,
    { activeTurn, startRevision } = {},
  ) {
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const binding = configurationRefusalBinding(snapshot, activeTurn);
      if (binding.startRevision !== startRevision)
        throw new RunStoreError(
          "Configuration refusal requires the current certified agent turn.",
          { code: "ERR_INVALID_AGENT_TURN" },
        );
      const intent = await readConfigurationRefusalIntent(runDirectory);
      if (intent !== null)
        assertConfigurationRefusalIntent(intent.text, record.runId, binding);
      const state = await appendConfigurationRefusal(runDirectory, snapshot);
      if (intent !== null)
        await clearConfigurationRefusalIntent(runDirectory, intent);
      return state;
    });
  }

  async function recoverConfigurationRefusal(lease) {
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const intent = await readConfigurationRefusalIntent(runDirectory);
      if (intent === null) return null;
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const binding = configurationRefusalBinding(
        snapshot,
        snapshot.state.activeTurn,
      );
      if (
        intent.text === configurationRefusalIntent(record.runId, binding, true)
      ) {
        // A certified refusal for this turn already supplies the stop even
        // if a subsequent guard was interrupted without a recorded outcome.
        let refused = false;
        for await (const event of journal.replaySnapshot(
          runDirectory,
          snapshot,
          { certify: true },
        )) {
          if (
            event.revision > binding.startRevision &&
            isDeepStrictEqual(event.activity, CONFIGURATION_REFUSAL_ACTIVITY)
          )
            refused = true;
        }
        if (!refused) return null;
        return journal.withProtectedPrefix(
          runDirectory,
          snapshot,
          async (witnesses) => {
            await clearConfigurationRefusalIntent(
              runDirectory,
              intent,
              witnesses,
            );
            return deepFreeze(snapshot.state);
          },
        );
      }
      assertConfigurationRefusalIntent(intent.text, record.runId, binding);
      const append = () => appendConfigurationRefusal(runDirectory, snapshot);
      const storage = await privateStorageFor(runDirectory);
      const state =
        storage === null
          ? await append()
          : await withHeldRecord(
              storage,
              configurationRefusalIntentPath(runDirectory),
              512,
              intent,
              append,
            );
      await clearConfigurationRefusalIntent(runDirectory, intent);
      return state;
    });
  }

  // Lock-free read of the certified start revision of the current turn.
  async function inspectActiveTurnStart(runId) {
    const runDirectory = await getRunDirectory(runId);
    const snapshot = await loadSnapshot(runDirectory, runId);
    return snapshot.state.activeTurn === null ||
      snapshot.activeTurnStart == null
      ? null
      : snapshot.activeTurnStart.previousRevision + 1;
  }

  function completeAvailabilityTurn(lease, role, options) {
    return completeProviderRecovery(
      lease,
      role,
      "availabilityRetry",
      availabilityActivity,
      options,
    );
  }

  function completeInactivityTurn(lease, role, options) {
    return completeProviderRecovery(
      lease,
      role,
      "inactivityRecovery",
      inactivityActivity,
      options,
    );
  }

  async function completeProviderRecovery(
    lease,
    role,
    field,
    activityFor,
    { patch = {}, expectedRevision } = {},
  ) {
    const normalizedPatch = normalizeTransitionPatch(patch);
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const state = snapshot.state;
      if (state[field] === null) return deepFreeze(state);
      if (
        expectedRevision !== undefined &&
        state.revision !== expectedRevision
      ) {
        throw new RunStoreError("Run changed before transition.", {
          code: "ERR_RUN_REVISION_CHANGED",
        });
      }
      if (Object.keys(normalizedPatch).length > 0) {
        assertRunCanAdvance(state, resolveStopBoundary);
      }
      assertRetiredProviderResponse(state, field, role);
      // A response-only reset can race a stop. Reconciliation patches still
      // obey normal advancement rules; the supervisor owns stop settlement.
      const next = normalizeRunState(
        {
          ...state,
          ...normalizedPatch,
          [field]: null,
          revision: state.revision + 1,
          updatedAt: timestamp(state.updatedAt),
        },
        record.runId,
      );
      assertStopProgress(state, next, resolveStopBoundary);
      await journal.appendTransition(
        runDirectory,
        next,
        snapshot,
        normalizePublicActivity(activityFor(state[field], "recovered")),
      );
      return deepFreeze(next);
    });
  }

  function assertRetiredProviderResponse(state, field, role) {
    if (
      state[field] == null ||
      state.activeTurn?.role !== role ||
      state[field].role !== role ||
      state.preparation != null ||
      state.executionProcess !== null ||
      state.executionResource !== null
    )
      throw new RunStoreError(
        "Provider recovery completion requires a retired provider response.",
        { code: "ERR_INVALID_AGENT_TURN" },
      );
  }

  // Dedicated certification of a completed provider response. It leaves that
  // response's recovery pending, so ordinary reconciliation cannot clear it
  // first; the pipeline derives its patch from the leased state, and its hook
  // validates the exact binding on append and replay.
  async function recordInventoryChangeCertificate(
    lease,
    resolve,
    { activity, validate } = {},
  ) {
    if (typeof resolve !== "function" || typeof validate !== "function")
      throw new RunStoreError("Inventory change certification is invalid.", {
        code: "ERR_INVALID_RUN_TRANSITION",
      });
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const current = snapshot.state;
      if (snapshot.pendingRetainedWritableLoss !== null)
        throw unconfirmedRetainedWritableLoss();
      // An immediate stop recorded first keeps ordinary reconciliation.
      assertRunCanAdvance(current, resolveStopBoundary);
      if (
        current.activeTurn === null ||
        current.preparation != null ||
        current.executionProcess !== null ||
        current.executionResource !== null
      )
        throw new RunStoreError(
          "Certification requires the retired response of the active turn.",
          { code: "ERR_INVALID_AGENT_TURN" },
        );
      const patch = normalizeTransitionPatch(
        resolve(deepFreeze(structuredClone(current))),
      );
      if (
        Reflect.ownKeys(patch).length !== 1 ||
        !Object.hasOwn(patch, "pipelineState")
      )
        throw new RunStoreError("Inventory change certification is invalid.", {
          code: "ERR_INVALID_RUN_TRANSITION",
        });
      const next = normalizeRunState(
        {
          ...current,
          ...patch,
          revision: current.revision + 1,
          updatedAt: timestamp(current.updatedAt),
        },
        record.runId,
      );
      assertStopProgress(current, next, resolveStopBoundary);
      validate(deepFreeze(next), deepFreeze(structuredClone(current)));
      await appendCertifiedTransition(
        runDirectory,
        next,
        snapshot,
        normalizeCallerActivity(activity),
      );
      return deepFreeze(next);
    });
  }

  // Response-only resets of the exact provider episodes bound by a durable
  // certificate, on live, cold and stop settlement alike. Each reset is one
  // event; unrelated episodes and spent accounting stay unchanged.
  async function completeCertifiedInventoryChangeRecovery(lease) {
    for (;;) {
      const { state, settled } = await runLeases.runExclusive(
        lease,
        async ({ record, runDirectory }) => {
          const snapshot = await loadSnapshot(runDirectory, record.runId);
          const state = snapshot.state;
          const [field] = certifiedProviderEpisodes?.(state) ?? [];
          if (field === undefined)
            return { state: deepFreeze(state), settled: true };
          assertRetiredProviderResponse(state, field, state[field]?.role);
          const reset = normalizeRunState(
            {
              ...state,
              [field]: null,
              revision: state.revision + 1,
              updatedAt: timestamp(state.updatedAt),
            },
            record.runId,
          );
          assertStopProgress(state, reset, resolveStopBoundary);
          await appendCertifiedTransition(
            runDirectory,
            reset,
            snapshot,
            normalizePublicActivity(
              (field === "availabilityRetry"
                ? availabilityActivity
                : inactivityActivity)(state[field], "recovered"),
            ),
            field,
          );
          return { state: deepFreeze(reset), settled: false };
        },
      );
      if (settled) return state;
    }
  }

  async function recordModelCompletion(lease, role, preferences) {
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const state = snapshot.state;
      const configuration = state.roles[role];
      const receipt = modelCompletionFingerprint(role, configuration);
      if (
        receipt === null ||
        !hasCompletedModelAttempt(state, role, snapshot.activeTurnStart) ||
        ["profile", "model", "effort"].some(
          (field) => (preferences[field] ?? "current") !== configuration[field],
        )
      )
        throw new RunStoreError(
          "Model completion does not match the retired role turn.",
          {
            code: "ERR_INVALID_AGENT_TURN",
          },
        );
      if (Object.hasOwn(state.modelCompletionReceipts, role))
        return deepFreeze(state);
      assertRunCanAdvance(state, resolveStopBoundary);
      const next = normalizeRunState(
        {
          ...state,
          modelCompletionReceipts: {
            ...state.modelCompletionReceipts,
            [role]: receipt,
          },
          revision: state.revision + 1,
          updatedAt: timestamp(state.updatedAt),
        },
        record.runId,
      );
      await journal.appendTransition(runDirectory, next, snapshot, {
        actor: "runner",
        phase: "runtime",
        kind: "model-completion-recorded",
        message: "Recorded a completed explicit-model turn.",
      });
      return deepFreeze(next);
    });
  }

  async function recordProviderPolicy(lease, role, receipt) {
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      if (!Object.hasOwn(snapshot.state.providerPolicies, role)) {
        throw new RunStoreError(`Run role is unavailable: ${role}.`, {
          code: "ERR_INVALID_PROVIDER_POLICY",
        });
      }
      const normalizedPolicies = normalizeRunState(
        {
          ...snapshot.state,
          providerPolicies: {
            ...snapshot.state.providerPolicies,
            [role]: receipt,
          },
        },
        record.runId,
      ).providerPolicies;
      if (normalizedPolicies[role] === null) {
        throw new RunStoreError("Provider policy receipt is unavailable.", {
          code: "ERR_INVALID_PROVIDER_POLICY",
        });
      }
      const previous = snapshot.state.providerPolicies[role];
      if (previous !== null) {
        if (!isDeepStrictEqual(previous, normalizedPolicies[role])) {
          throw new RunStoreError(`Provider policy changed for role ${role}.`, {
            code: "ERR_PROVIDER_POLICY_CHANGED",
          });
        }
        return deepFreeze(snapshot.state);
      }
      assertRunCanAdvance(snapshot.state, resolveStopBoundary);
      const nextState = normalizeRunState(
        {
          ...snapshot.state,
          providerPolicies: normalizedPolicies,
          revision: snapshot.state.revision + 1,
          updatedAt: timestamp(snapshot.state.updatedAt),
        },
        record.runId,
      );
      await journal.appendTransition(runDirectory, nextState, snapshot, {
        actor: "runner",
        phase: "runtime",
        kind: "provider-policy-recorded",
        message: `Recorded immutable provider policy for ${role}.`,
      });
      return deepFreeze(nextState);
    });
  }

  // A pipeline may bind additional exact read trees before its inputs close.
  // Ordinary transitions cannot replace workspace or provider-policy bindings.
  async function bindWorkspaceReads(
    lease,
    {
      workspace,
      providerPolicies,
      expectedRevision,
      worktreeLease,
      assertAuthorized,
    },
  ) {
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) =>
      worktreeLeases.holdCurrent(worktreeLease, async (owner) => {
        const snapshot = await loadSnapshot(runDirectory, record.runId);
        const state = snapshot.state;
        assertRunCanAdvance(state, resolveStopBoundary);
        const old = state.workspace;
        const { infrastructurePaths: previousReads, ...previousPolicy } =
          old.policy ?? {};
        const { infrastructurePaths: nextReads, ...nextPolicy } =
          workspace.policy ?? {};
        if (
          state.revision !== expectedRevision ||
          old.kind !== "directory" ||
          workspace.kind !== "directory" ||
          state.activeTurn !== null ||
          state.preparation != null ||
          state.executionProcess !== null ||
          state.executionResource !== null ||
          owner.record.runId !== state.runId ||
          owner.runDirectory !==
            (await getWorktreeLeaseDirectory(old.leasePath)) ||
          workspace.leasePath !== old.leasePath ||
          !isDeepStrictEqual(previousPolicy, nextPolicy) ||
          !Array.isArray(nextReads) ||
          !previousReads.every((path) => nextReads.includes(path)) ||
          !isDeepStrictEqual(
            workspace.absentInputPaths,
            old.absentInputPaths,
          ) ||
          !isDeepStrictEqual(
            workspace.retrievalPermissions,
            old.retrievalPermissions,
          ) ||
          typeof assertAuthorized !== "function"
        )
          throw new RunStoreError(
            "Workspace read rebinding is not authorized.",
            { code: "ERR_UNSAFE_WORKSPACE_ACCESS" },
          );
        await assertAuthorized(deepFreeze(state));
        const next = normalizeRunState(
          {
            ...state,
            workspace,
            providerPolicies,
            revision: state.revision + 1,
            updatedAt: timestamp(state.updatedAt),
          },
          record.runId,
        );
        await journal.appendTransition(runDirectory, next, snapshot, {
          actor: "runner",
          phase: "clarify",
          kind: "read-scopes-bound",
          message:
            "Bound additional inspected setup read scopes before clarification closed.",
        });
        return deepFreeze(next);
      }),
    );
  }

  async function startAgentTurn(
    lease,
    activeTurn,
    {
      activity,
      expectedRevision,
      pipelineState,
      resumePausedReview = false,
      preparePipelineState,
      catalogCheckpoint,
      writableLossCheckpoint,
      validate,
    } = {},
  ) {
    const normalizedPatch = normalizeTransitionPatch({
      activeTurn,
      ...(resumePausedReview ? { pause: null } : {}),
      ...(pipelineState === undefined ? {} : { pipelineState }),
    });
    const normalizedActivity = normalizeCallerActivity(activity);
    if (
      normalizedPatch.activeTurn === null ||
      normalizedActivity?.actor !== normalizedPatch.activeTurn.role ||
      normalizedActivity.phase !== normalizedPatch.activeTurn.phase ||
      normalizedActivity.kind !== "turn-started"
    ) {
      throw new RunStoreError("Agent turn activity is invalid.", {
        code: "ERR_INVALID_AGENT_TURN",
      });
    }
    return transitionRun(
      lease,
      normalizedPatch,
      {
        activity: normalizedActivity,
        expectedRevision,
        catalogCheckpoint,
        writableLossCheckpoint,
      },
      { preparePipelineState, validate },
    );
  }

  // An optional settlement records only the workflow outcome of the retired
  // turn, in the same event that clears it.
  async function retireAgentTurn(
    lease,
    activeTurn,
    { patch, activity, validate } = {},
    completedReport = false,
    completedReportFingerprint,
  ) {
    const retirementActivity = completedReport
      ? COMPLETED_REPORT_RETIREMENT_ACTIVITY
      : normalizeCallerActivity(activity);
    const normalized = normalizeTransitionPatch({ activeTurn }).activeTurn;
    if (normalized === null) {
      throw new RunStoreError("Active agent turn is invalid.", {
        code: "ERR_INVALID_AGENT_TURN",
      });
    }
    const settled = patch !== undefined;
    const fields = settled && isRecord(patch) ? Reflect.ownKeys(patch) : null;
    if (
      settled &&
      (fields === null ||
        fields.some((field) => field !== "pipelineState" && field !== "pause"))
    )
      throw new RunStoreError("Agent turn settlement is invalid.", {
        code: "ERR_INVALID_AGENT_TURN",
      });
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      if (snapshot.pendingRetainedWritableLoss !== null)
        throw unconfirmedRetainedWritableLoss();
      assertRunCanAdvance(snapshot.state, resolveStopBoundary);
      if (!isDeepStrictEqual(snapshot.state.activeTurn, normalized)) {
        throw new RunStoreError("Active agent turn does not match.", {
          code: "ERR_INVALID_AGENT_TURN",
        });
      }
      if (
        completedReport &&
        (!hasCompletedReportAttempt(snapshot.state, snapshot.activeTurnStart) ||
          (completedReportFingerprint !== undefined &&
            !isCompletedReportFingerprint(completedReportFingerprint)))
      )
        throw new RunStoreError(
          "Completed report retirement requires the current turn's completed response.",
          { code: "ERR_INVALID_AGENT_TURN" },
        );
      if (settled && snapshot.state.executionResource !== null)
        throw new RunStoreError(
          "Agent turn settlement requires a retired provider response.",
          { code: "ERR_INVALID_AGENT_TURN" },
        );
      const nextState = normalizeRunState(
        {
          ...snapshot.state,
          ...(settled
            ? normalizeTransitionPatch(
                Object.fromEntries(
                  fields.map((field) => [field, patch[field]]),
                ),
              )
            : {}),
          activeTurn: null,
          observations: interruptObservations(snapshot.state.observations),
          revision: snapshot.state.revision + 1,
          updatedAt: timestamp(snapshot.state.updatedAt),
        },
        record.runId,
      );
      if (settled) {
        assertStopProgress(snapshot.state, nextState, resolveStopBoundary);
        validate?.(
          deepFreeze(nextState),
          deepFreeze(structuredClone(snapshot.state)),
        );
      }
      await journal.appendTransition(
        runDirectory,
        nextState,
        snapshot,
        retirementActivity,
        { completedReportFingerprint },
      );
      return deepFreeze(nextState);
    });
  }

  function finishAgentTurn(lease, activeTurn, options) {
    return retireAgentTurn(lease, activeTurn, options);
  }

  function finishCompletedReportTurn(lease, activeTurn, fingerprint) {
    return retireAgentTurn(lease, activeTurn, undefined, true, fingerprint);
  }

  async function recordChildSession(lease, childSession, { activity } = {}) {
    const normalizedChild = normalizeChildSession(childSession);
    const normalizedActivity = normalizeCallerActivity(activity);

    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      assertRunCanAdvance(snapshot.state, resolveStopBoundary, {
        childRole: normalizedChild.role,
      });
      if (
        snapshot.state.sessionLineage.children.some(
          (child) => child.sessionId === normalizedChild.sessionId,
        )
      ) {
        throw new RunStoreError("Child session ID is already recorded.", {
          code: "ERR_DUPLICATE_CHILD_SESSION",
        });
      }

      const nextState = normalizeRunState(
        {
          ...snapshot.state,
          revision: snapshot.state.revision + 1,
          sessionLineage: {
            ...snapshot.state.sessionLineage,
            children: [
              ...snapshot.state.sessionLineage.children,
              normalizedChild,
            ],
          },
          updatedAt: timestamp(snapshot.state.updatedAt),
        },
        record.runId,
      );
      await journal.appendTransition(
        runDirectory,
        nextState,
        snapshot,
        normalizedActivity,
      );
      return deepFreeze(nextState);
    });
  }

  async function recordSessionNaming(lease, input) {
    if (!isRecord(input)) {
      throw new RunStoreError("Session naming input is invalid.", {
        code: "ERR_INVALID_RUN_STATE",
      });
    }
    rejectUnknownFields(
      input,
      new Set(["role", "sessionId", "status"]),
      "sessionNaming",
    );
    const { role, sessionId } = normalizeChildSession(
      { role: input.role, sessionId: input.sessionId },
      "sessionNaming",
    );
    let status;
    try {
      ({ status } = normalizeSessionNamingDiagnostic({ status: input.status }));
    } catch {
      throw new RunStoreError("Session naming status is invalid.", {
        code: "ERR_INVALID_RUN_STATE",
      });
    }
    const activity = normalizePublicActivity({
      actor: role,
      phase: "session",
      kind: "session-naming",
      message: `Session naming: ${status}.`,
    });

    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      assertRunCanAdvance(snapshot.state, resolveStopBoundary, {
        childRole: role,
      });
      if (
        snapshot.state.activeTurn?.role !== role ||
        !snapshot.state.sessionLineage.children.some(
          (child) => child.role === role && child.sessionId === sessionId,
        )
      ) {
        throw new RunStoreError("Session naming requires a recorded child.", {
          code: "ERR_INVALID_CHILD_SESSION",
        });
      }

      const nextState = normalizeRunState(
        {
          ...snapshot.state,
          revision: snapshot.state.revision + 1,
          updatedAt: timestamp(snapshot.state.updatedAt),
        },
        record.runId,
      );
      await journal.appendTransition(
        runDirectory,
        nextState,
        snapshot,
        activity,
      );
      return deepFreeze(nextState);
    });
  }

  async function writeRunArtifact(lease, relativePath, content) {
    if (
      !(typeof content === "string" || content instanceof Uint8Array) ||
      Buffer.byteLength(content) > MAX_RUN_ARTIFACT_BYTES
    ) {
      throw new RunStoreError(
        `Run artifact must not exceed ${MAX_RUN_ARTIFACT_BYTES} bytes.`,
        { code: "ERR_INVALID_RUN_ARTIFACT" },
      );
    }

    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      assertRunCanAdvance(
        (await loadSnapshot(runDirectory, record.runId)).state,
        resolveStopBoundary,
      );
      const artifactPath = await resolveRunArtifactPath(
        runDirectory,
        relativePath,
      );
      await atomicWriteFile(artifactPath, content);
      return artifactPath;
    });
  }

  async function readPublicActivity(
    runId,
    { afterRevision = 0, limit = DEFAULT_ACTIVITY_LIMIT, observe = false } = {},
  ) {
    if (
      !Number.isSafeInteger(afterRevision) ||
      afterRevision < 0 ||
      !Number.isSafeInteger(limit) ||
      limit < 1 ||
      limit > MAX_ACTIVITY_LIMIT
    ) {
      throw new RunStoreError("Public activity cursor or limit is invalid.", {
        code: "ERR_INVALID_ACTIVITY_CURSOR",
      });
    }

    const runDirectory = await getRunDirectory(runId);
    const snapshot = await loadSnapshot(runDirectory, runId, observe);
    if (afterRevision > snapshot.state.revision) {
      throw new RunStoreError("Public activity cursor is ahead of the run.", {
        code: "ERR_INVALID_ACTIVITY_CURSOR",
      });
    }
    const drain = async (source) => {
      const activities = [];
      let cursor = source.state.revision;
      for await (const activity of journal.publicActivities(
        runDirectory,
        source,
        afterRevision,
        observe,
      )) {
        // Drain the certified prefix even after filling the bounded page.
        if (activities.length === limit) continue;
        activities.push(activity);
        if (activities.length === limit) {
          cursor = activity.revision;
        }
      }
      return deepFreeze({ activities, cursor });
    };

    return observeJournalSnapshot(runDirectory, snapshot, observe, drain);
  }

  const preparation = createPreparationService({
    runLeases,
    journal,
    loadSnapshot,
    timestamp,
    hostName,
    processId,
    processIdentity,
    processIsAlive,
    resolveStopBoundary,
    onBoundary: onPreparationBoundary,
    gate: createMutationBoundary({
      hostName,
      processId,
      processIsAlive,
      processIdentity,
      onPublicationBoundary: onLeasePublicationBoundary,
      prefix: ".custody-",
    }),
  });
  const workspacePreparation = createWorkspacePreparationService({
    runLeases,
    worktreeLeases,
    getWorktreeLeaseDirectory,
    loadSnapshot,
    journal,
    timestamp,
    resolveStopBoundary,
  });
  const stops = createStopService({
    preparation,
    appendSettledCheckpoint,
    bindPipelineMigration,
    resolveStopBoundary,
    actions,
    getRunDirectory,
    loadSnapshot,
    journal,
    mutate,
    runLeases,
    timestamp,
  });
  const storageCustody = createStorageCustody({
    runLeases,
    mutate,
    loadSnapshot,
    journal,
    timestamp,
    hostName,
    resolveStopBoundary,
    beforeClear: onStorageClearBoundary,
    recordRetirementProcess: (runDirectory, snapshot, pid, proof, certify) =>
      writeExecutionProcess(runDirectory, snapshot, pid, proof, true, certify),
    withWorkspace: (lease, run, operation) =>
      worktreeLeases.holdCurrent(lease, async (owner, assertCurrent) => {
        if (
          owner.record.runId !== run.runId ||
          owner.runDirectory !==
            (await getWorktreeLeaseDirectory(
              run.workspace?.leasePath ?? run.projectPath,
              true,
            ))
        )
          throw storageCustodyError();
        return operation(assertCurrent);
      }),
  });

  async function inspectRunLeaseOwner(runId, options) {
    return runLeases.inspect(await getRunDirectory(runId), runId, options);
  }
  async function recordExecutionProcess(
    lease,
    pid,
    proof = null,
    processBinding,
  ) {
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      return storageCustody.trackProcess(
        lease,
        runDirectory,
        snapshot,
        pid,
        (certify) =>
          writeExecutionProcess(
            runDirectory,
            snapshot,
            pid,
            proof,
            false,
            certify,
            processBinding,
          ),
      );
    });
  }

  async function writeExecutionProcess(
    runDirectory,
    snapshot,
    pid,
    proof = null,
    retiringScratch = false,
    onCertifiedAppend,
    processBinding,
  ) {
    if (pid !== null) {
      if (!retiringScratch)
        assertRunCanAdvance(snapshot.state, resolveStopBoundary);
      if (snapshot.state.executionProcess !== null) {
        throw new RunStoreError(
          "The preceding execution process must stop first.",
          {
            ownershipDiagnostic: createOwnershipDiagnostic(
              "state-process-active",
            ),
            code: "ERR_EXECUTION_PROCESS_ACTIVE",
          },
        );
      }
    } else if (snapshot.state.executionProcess === null) return snapshot.state;
    const { identity, launchCutoff } = await verifyRegistrationIdentity(
      pid,
      proof,
      { processIdentity },
    );
    const ancestryBaseline =
      pid === null ||
      proof === null ||
      !Object.hasOwn(proof, "ancestryBaseline")
        ? null
        : proof.ancestryBaseline;
    const next = normalizeRunState(
      {
        ...snapshot.state,
        executionProcess:
          pid === null
            ? null
            : {
                pid,
                hostname: hostName,
                processIdentity: identity,
                namespaceId: proof?.namespaceId ?? null,
                launchCutoff,
                ancestryBaseline,
                controlGroup: proof?.controlGroup ?? null,
              },
        revision: snapshot.state.revision + 1,
        updatedAt: timestamp(snapshot.state.updatedAt),
      },
      snapshot.state.runId,
    );
    const activity = {
      actor: "runner",
      phase: "execution",
      kind:
        pid === null
          ? "stopped"
          : retiringScratch
            ? "storage-retirement-started"
            : "started",
      message:
        pid === null
          ? "Owned execution process stopped."
          : "Owned execution process recorded before launch.",
    };
    await journal.appendTransition(runDirectory, next, snapshot, activity, {
      onCertifiedAppend,
      processBinding,
      confirmAppend: processBinding !== undefined,
    });
    return deepFreeze(next);
  }
  async function recordExecutionResource(lease, resource, { readOnly } = {}) {
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const normalized = normalizeExecutionResource(
        resource,
        snapshot.state.schemaVersion,
        { allocationClaim: true },
      );
      if (snapshot.state.preparation != null) {
        throw new RunStoreError(
          "Preparation custody must settle before storage changes.",
          {
            ownershipDiagnostic: createOwnershipDiagnostic(
              "state-process-active",
            ),
            code: "ERR_EXECUTION_PROCESS_ACTIVE",
          },
        );
      }
      const previous = snapshot.state.executionResource;
      if (hasStorageCustody(previous) || hasStorageCustody(normalized))
        throw storageCustodyError();
      if (normalized?.provenance !== undefined) {
        const claim = normalized.provenance;
        delete normalized.provenance;
        if (normalized.phase === "allocating" && readOnly === true) {
          const attempt = activeTurnAttempt(
            snapshot.state,
            snapshot.activeTurnStart,
          );
          if (attempt !== null)
            normalized.provenance = {
              ...claim,
              attemptId: attempt.id,
              turnStartRevision: snapshot.activeTurnStart.previousRevision + 1,
            };
        } else if (
          normalized.phase === "allocated" &&
          previous?.provenance !== undefined
        ) {
          const { bootId, fileSystem } = previous.provenance;
          // The exact transition below requires the stamps on a repeated claim.
          if (isDeepStrictEqual(claim, { bootId, fileSystem }))
            normalized.provenance = previous.provenance;
        }
      }
      const { owner: previousOwner, ...withoutOwner } = previous ?? {};
      const settlesAcquisition =
        previous?.phase === "acquiring" &&
        isDeepStrictEqual(normalized, { ...withoutOwner, phase: "allocated" });
      if (["allocating", "acquiring"].includes(normalized?.phase))
        assertRunCanAdvance(snapshot.state, resolveStopBoundary);
      if (
        (normalized?.phase === "allocating" && previous !== null) ||
        (normalized?.phase === "acquiring" &&
          (previous?.phase !== "allocated" ||
            snapshot.state.executionProcess !== null ||
            !isDeepStrictEqual(
              { ...previous, phase: "acquiring", owner: normalized.owner },
              normalized,
            ))) ||
        (normalized?.phase === "allocated" &&
          !settlesAcquisition &&
          (previous?.phase !== "allocating" ||
            !isDeepStrictEqual(
              { ...normalized, phase: "allocating", directory: null },
              previous,
            ))) ||
        (normalized === null && snapshot.state.executionProcess !== null)
      ) {
        throw new RunStoreError("Execution resource transition is unsafe.", {
          ownershipDiagnostic: createOwnershipDiagnostic(
            "state-resource-custody",
          ),
          code: "ERR_EXECUTION_RESOURCE_ACTIVE",
        });
      }
      if (normalized === null && previous === null) return snapshot.state;
      const next = normalizeRunState(
        {
          ...snapshot.state,
          executionResource: normalized,
          revision: snapshot.state.revision + 1,
          updatedAt: timestamp(snapshot.state.updatedAt),
        },
        record.runId,
      );
      await journal.appendTransition(runDirectory, next, snapshot, {
        actor: "runner",
        phase: "execution",
        kind: normalized === null ? "resource-cleaned" : "resource-recorded",
        message:
          normalized === null
            ? "Owned execution storage cleaned."
            : "Execution storage ownership recorded before launch.",
      });
      return deepFreeze(next);
    });
  }
  async function inspectExecutionProcess(runId) {
    const record = (await loadRun(runId)).executionProcess;
    const localIdentity =
      record?.hostname === hostName ? await processIdentity(processId) : null;
    return record === null
      ? null
      : deepFreeze({
          ...record,
          status: await inspectProcessOwner(record, {
            hostName,
            processIsAlive,
            processIdentity,
          }),
          previousBoot:
            record.processIdentity !== null &&
            localIdentity !== null &&
            record.processIdentity.bootId !== localIdentity.bootId,
        });
  }

  async function certifyAbsentResource(
    runDirectory,
    snapshot,
    { retired, dispatch },
  ) {
    if (stopIsPending(snapshot.state)) return { kind: "stop" };
    const identity = await processIdentity(processId);
    return certifyVolatileAbsence(
      {
        ...snapshot,
        events: journal.replaySnapshot(runDirectory, snapshot, {
          includeMigrationProof: true,
        }),
      },
      {
        retired,
        dispatch: dispatch == null ? null : normalizeRecoveryDispatch(dispatch),
      },
      identity?.bootId,
      allowsVolatileAbsence,
    );
  }

  async function assessVolatileAbsence(lease, options = {}) {
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      return deepFreeze(
        await certifyAbsentResource(runDirectory, snapshot, options),
      );
    });
  }

  async function clearAbsentExecutionResource(
    lease,
    { revision, resource, retired, dispatch } = {},
    confirm,
  ) {
    if (typeof confirm !== "function")
      throw new RunStoreError("An absence confirmation callback is required.", {
        code: "ERR_EXECUTION_RESOURCE_ACTIVE",
      });

    // The run lease uses the same mutation lock as operator stop admission.
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      const candidate = await certifyAbsentResource(runDirectory, snapshot, {
        retired,
        dispatch,
      });
      if (candidate?.kind === "stop")
        throw new RunStoreError(
          "Operator stop must reconcile execution storage.",
          { code: "ERR_STOP_RECONCILIATION_REQUIRED" },
        );
      if (snapshot.state.revision !== revision)
        throw new RunStoreError("Absence assessment revision is stale.", {
          code: "ERR_RUN_REVISION_CHANGED",
        });
      const refuse = () =>
        new RunStoreError("Execution storage absence cannot be confirmed.", {
          code: "ERR_EXECUTION_RESOURCE_ACTIVE",
        });
      if (
        candidate?.kind !== "candidate" ||
        !isDeepStrictEqual(candidate.resource, resource)
      )
        throw refuse();

      const next = normalizeRunState(
        {
          ...snapshot.state,
          executionResource: null,
          revision: revision + 1,
          updatedAt: timestamp(snapshot.state.updatedAt),
        },
        record.runId,
      );
      await journal.appendTransition(
        runDirectory,
        next,
        snapshot,
        {
          actor: "runner",
          phase: "execution",
          kind: "resource-cleaned",
          message: "Owned execution storage confirmed absent.",
        },
        {
          beforeAppend: async () => {
            if ((await confirm()) !== "absent") throw refuse();
          },
        },
      );
      return deepFreeze(next);
    });
  }

  const methods = {
    captureWorkspacePreparation: workspacePreparation.capture,
    capturePreservation: preservation.capture,
    restorePreservation: preservation.restore,
    reconcilePreservation: preservation.reconcile,
    readPreservation: preservation.read,
    reservePreparation: preparation.reserve,
    recordPreparationProcess: preparation.record,
    settlePreparation: preparation.settle,
    recoverPreparation: preparation.recover,
    startObservationAttempt,
    recordObservationBatch,
    recordExecutionResource,
    assessVolatileAbsence,
    clearAbsentExecutionResource,
    recordStorageCustody: storageCustody.record,
    confirmStorageProcessClear: storageCustody.confirmProcessClear,
    hasPendingRetainedWritableLoss,
    loadRetainedScratchFailure,
    recordExecutionProcess,
    inspectExecutionProcess,
    requestOperatorStop: stops.request,
    recordStopActivity: stops.activity,
    completeOperatorStop: stops.complete,
    settleCheckpoint: stops.settleCheckpoint,
    loadStopCheckpoint: stops.checkpoint,
    inspectRunLeaseOwner,
    beginAction: actions.begin,
    admitRuntime: runtimeAdmission.admit,
    assertRuntimeBoundary,
    activateRuntime: runtimeAdmission.activate,
    readRuntime: runtimeAdmission.read,
    releaseRuntime: runtimeAdmission.release,
    rootPath: requestedStateRoot,
    acquireRunLease,
    acquireWorktreeLease,
    acquireInfrastructureLease: (path, runId) =>
      acquireWorktreeLease(path, runId, true),
    assertWorkspaceLease,
    bindWorkspaceReads,
    createRun,
    getRunDirectory,
    finishAgentTurn,
    finishCompletedReportTurn,
    loadRun,
    loadRunHistory,
    migrateRun,
    readPublicActivity,
    readAction: actions.read,
    holdActionIntent: actions.holdIntent,
    recordChildSession,
    recordInventoryChangeCertificate,
    completeCertifiedInventoryChangeRecovery,
    recordModelCompletion,
    recordProviderPolicy,
    recordSessionNaming,
    scheduleAvailabilityRetry,
    completeAvailabilityTurn,
    completeInactivityTurn,
    recordInactivity,
    beginConfigurationGuard,
    finishConfigurationGuard,
    prepareConfigurationRefusal,
    recordConfigurationRefusal,
    recoverConfigurationRefusal,
    inspectActiveTurnStart,
    recoverRun,
    inspectRecoveryDispatch,
    inspectStopRecovery,
    recordRecoveryDispatch,
    recordRecoveryFailure: recoveryFailures.record,
    readRecoveryFailure: recoveryFailures.read,
    inspectDispatchOwner,
    runIsLeased,
    runLeaseOwnerIsLive,
    startAgentTurn,
    transitionRun,
    validateStateBoundary,
    waitForRunChange,
    worktreeIsLeased,
    worktreeLeaseOwner,
    withGuidanceLease,
    withIssueLease: sharedActions.withIssueLease,
    writeRunArtifact,
  };
  if (privateStorage.enabled) {
    // Ordinary action methods rebind their own scopes, including inside the
    // stop service's outer scope. Issue leases retain their separate storage.
    const otherStorage = new Set([
      "beginAction",
      "readAction",
      "holdActionIntent",
      "withIssueLease",
    ]);
    for (const [name, method] of Object.entries(methods)) {
      if (typeof method === "function" && !otherStorage.has(name))
        methods[name] = privateStorage.wrap(method);
    }
  }
  return Object.freeze(methods);
}
