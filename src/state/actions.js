import { createHash, randomUUID } from "node:crypto";
import { lstat, mkdir, realpath, stat } from "node:fs/promises";
import { hostname } from "node:os";
import { basename, isAbsolute, join, relative, sep } from "node:path";

import { isOrdinaryTool, isRuntimeTool } from "./action-tools.js";
import { STOP_TIMINGS, validStopTiming } from "./stop-contract.js";
import { atomicWriteFile, openHeldRecord, readOptionalText } from "./files.js";
import { createLeaseManager } from "./lease.js";
import { createMutationBoundary } from "./mutation.js";
import { privateStorageFor, withStorageCleanup } from "./private-storage.js";
import { readProcessIdentity } from "./process-owner.js";
import {
  observeReserved,
  publishReserved,
  reconcileReserved,
} from "./reserved-publication.js";
import { assertRunId, deepFreeze, RunStoreError } from "./validation.js";

const ACTION_SCHEMA_VERSION = 3;
const ACTIONS_DIRECTORY = "actions";
const ACTION_FILENAME = "action.json";
const DOCUMENT_HASH = /^[a-f0-9]{64}$/u;
const MAX_KEY_LENGTH = 1_024;
const MAX_ACTION_BYTES = 256 * 1_024;
const PENDING_ACTION = Object.freeze({ pending: true });
// Refusals raised by the managed store's own record and reservation checks.
const invalidRecords = new WeakSet();
const managedHandles = new WeakSet();
const ACTION_FIELDS = new Set([
  "schemaVersion",
  "keyHash",
  "tool",
  "argumentsHash",
  "status",
  "context",
  "result",
  "createdAt",
  "updatedAt",
]);

function hash(value) {
  return createHash("sha256").update(value).digest("hex");
}

export function canonicalJson(value) {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  if (value !== null && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function isRecord(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function actionError(message, code = "ERR_INVALID_MCP_ACTION") {
  return new RunStoreError(message, { code });
}

export function actionKeyHash(key, tool) {
  if (
    typeof key !== "string" ||
    key.trim().length === 0 ||
    key.length > MAX_KEY_LENGTH ||
    /[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(key) ||
    !(isRuntimeTool(tool) || isOrdinaryTool(tool))
  ) {
    throw actionError("MCP action input is invalid.");
  }
  return hash(key);
}

function actionIdentity(key, tool, actionArguments) {
  const keyHash = actionKeyHash(key, tool);
  let legacyArgumentsHash = null;
  if (["run_pause", "run_cancel"].includes(tool)) {
    if (
      !isRecord(actionArguments) ||
      Object.keys(actionArguments).some(
        (field) => !["runId", "expectedRevision", "timing"].includes(field),
      )
    )
      throw actionError("Stop action arguments are invalid.");
    const timing = actionArguments.timing ?? "immediate";
    if (
      !STOP_TIMINGS.has(timing) ||
      (Object.hasOwn(actionArguments, "timing") &&
        actionArguments.timing !== timing)
    )
      throw actionError("Stop action timing is invalid.");
    if (timing === "immediate") {
      legacyArgumentsHash = hash(
        canonicalJson({
          runId: actionArguments.runId,
          expectedRevision: actionArguments.expectedRevision,
        }),
      );
    }
    actionArguments = { ...actionArguments, timing };
  }
  return Object.freeze({
    keyHash,
    argumentsHash: hash(canonicalJson(actionArguments)),
    legacyArgumentsHash,
  });
}

// The exact identity under which the managed store keeps a runtime action.
export function runtimeActionIdentity({
  key,
  tool,
  arguments: actionArguments,
}) {
  if (!isRuntimeTool(tool))
    throw actionError("Managed actions accept only runtime tools.");
  const { keyHash, argumentsHash } = actionIdentity(key, tool, actionArguments);
  return { keyHash, tool, argumentsHash };
}

function invalidRecord(error) {
  invalidRecords.add(error);
  return error;
}

// Whether a managed store refused a stored record or reservation as
// malformed or foreign, as opposed to any storage, lease, clock or cleanup
// failure. An unsafe-file refusal carries the record refusal as its cause.
export function invalidActionRecord(error) {
  const refusal = error?.code === "ERR_UNSAFE_STATE_FILE" ? error.cause : error;
  return invalidRecords.has(refusal);
}

export function keepsFirstFailure(action) {
  return managedHandles.has(action);
}

// The caller retains its original failure or mapped outcome. Shared actions
// keep the cleanup precedence of their path-based store.
export async function releaseAction(action, failure) {
  try {
    await action.release();
  } catch (cause) {
    if (failure === undefined || !keepsFirstFailure(action)) throw cause;
  }
}

function parseRecord(source, keyHash) {
  if (Buffer.byteLength(source) > MAX_ACTION_BYTES)
    throw actionError("MCP action record is too large.");
  let value;
  try {
    value = JSON.parse(source);
  } catch (cause) {
    throw new RunStoreError("MCP action record contains invalid JSON.", {
      cause,
      code: "ERR_INVALID_MCP_ACTION",
    });
  }
  const createdAt = new Date(value?.createdAt);
  const updatedAt = new Date(value?.updatedAt);
  if (
    !isRecord(value) ||
    Object.keys(value).some((field) => !ACTION_FIELDS.has(field)) ||
    ![1, 2, ACTION_SCHEMA_VERSION].includes(value.schemaVersion) ||
    (value.schemaVersion === 1 &&
      ["run_pause", "run_cancel"].includes(value.tool)) ||
    value.keyHash !== keyHash ||
    !(isRuntimeTool(value.tool) || isOrdinaryTool(value.tool)) ||
    !/^[a-f0-9]{64}$/u.test(value.argumentsHash) ||
    !["intent", "completed"].includes(value.status) ||
    !isRecord(value.context) ||
    (value.status === "intent" && value.result !== null) ||
    (value.status === "completed" && !isRecord(value.result)) ||
    Number.isNaN(createdAt.valueOf()) ||
    createdAt.toISOString() !== value.createdAt ||
    Number.isNaN(updatedAt.valueOf()) ||
    updatedAt.toISOString() !== value.updatedAt ||
    updatedAt < createdAt
  ) {
    throw actionError("MCP action record is invalid.");
  }
  if (["run_pause", "run_cancel"].includes(value.tool)) {
    assertRunId(value.context.runId);
    if (Object.keys(value.context).length !== 1)
      throw actionError("Stop action context is invalid.");
    if (value.status === "completed") {
      const result = value.result;
      const modern = Object.hasOwn(result, "timing");
      if (
        Object.keys(result).length !== (modern ? 8 : 5) ||
        (modern && (value.schemaVersion < 3 || !validStopTiming(result))) ||
        result.runId !== value.context.runId ||
        result.requestId !== keyHash ||
        result.kind !==
          (value.tool === "run_pause"
            ? "pause_requested"
            : "cancel_requested") ||
        !Number.isSafeInteger(result.expectedRevision) ||
        result.expectedRevision < 1 ||
        !Number.isSafeInteger(result.revision) ||
        result.revision <= result.expectedRevision ||
        hash(
          canonicalJson({
            runId: result.runId,
            expectedRevision: result.expectedRevision,
            ...(modern ? { timing: result.timing } : {}),
          }),
        ) !== value.argumentsHash
      ) {
        throw actionError("Stop action receipt is invalid.");
      }
    }
  }
  return value;
}

function processIsAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (cause) {
    if (cause?.code === "ESRCH") {
      return false;
    }
    if (cause?.code === "EPERM") {
      return true;
    }
    throw cause;
  }
}

async function ensureDirectory(path) {
  await mkdir(path, { recursive: true, mode: 0o700 });
  const metadata = await lstat(path);
  if (metadata.isSymbolicLink() || !metadata.isDirectory()) {
    throw actionError("MCP action path must be a real directory.");
  }
  return realpath(path);
}

// The shared store keeps the `actions/<keyHash>/action.json` contract. A
// managed store publishes each record through an exact reservation on the
// private root. Runtime actions are the default managed tool family.
export function createActionStore({
  stateRoot,
  managed = false,
  tools = "runtime",
  actionsPath = ACTIONS_DIRECTORY,
  rebind,
  prepareRoot,
  privateHost = false,
  clock = () => new Date(),
  hostName = hostname(),
  processId = process.pid,
  processIsAlive: checkProcess = processIsAlive,
  processIdentity = readProcessIdentity,
  onPublicationBoundary,
  tokenFactory = randomUUID,
}) {
  const ordinary = managed && tools === "ordinary";

  function timestamp(notBefore) {
    const value = new Date(clock());
    if (Number.isNaN(value.valueOf())) {
      throw actionError("MCP action clock returned an invalid date.");
    }
    const current = value.toISOString();
    return notBefore !== undefined && current < notBefore ? notBefore : current;
  }

  const mutate = createMutationBoundary({
    hostName,
    processId,
    processIsAlive: checkProcess,
    processIdentity,
    onPublicationBoundary,
    retainLostClaims: ordinary,
  });
  const leases = createLeaseManager({
    // Action intents retain PID-only recovery for identity-free leases;
    // execution and worktree ownership keep the exact-identity default.
    allowIdentityFreeReclaim: true,
    wrap: ordinary ? rebind : undefined,
    retryReleaseSync: ordinary,
    // Only ordinary release refuses behind its own lost claim; every other
    // acquisition keeps the bounded wait.
    withMutation: (_record, operation, directory, options) =>
      mutate(
        directory,
        operation,
        ordinary && options?.release ? { refuseLostClaim: true } : undefined,
      ),
    activeLeaseDescription: "MCP action lease",
    conflictCode: "ERR_MCP_ACTION_IN_PROGRESS",
    invalidLeaseCode: "ERR_INVALID_MCP_ACTION_LEASE",
    leaseDescription: "MCP action lease",
    reclaimingLeaseDescription: "Reclaiming MCP action lease",
    leaseSubject: () => "MCP action",
    includeRunId: false,
    requireMatchingRunId: false,
    timestamp,
    hostName,
    processId,
    processIsAlive: checkProcess,
    processIdentity,
    onPublicationBoundary,
    tokenFactory,
  });
  const issueLeases = createLeaseManager({
    allowIdentityFreeReclaim: true,
    withMutation: (_record, operation, directory) =>
      mutate(directory, operation),
    activeLeaseDescription: "Issue lease",
    conflictCode: "ERR_ISSUE_IN_PROGRESS",
    invalidLeaseCode: "ERR_INVALID_ISSUE_LEASE",
    leaseDescription: "Issue lease",
    reclaimingLeaseDescription: "Reclaiming issue lease",
    leaseSubject: () => "Issue",
    includeRunId: false,
    requireMatchingRunId: false,
    timestamp,
    hostName,
    processId,
    processIsAlive: checkProcess,
    processIdentity,
    onPublicationBoundary,
    tokenFactory,
  });

  // Serializes mutations of one issue without any worktree or run lease. The
  // caller supplies a private descriptor-bound directory owned by the shared
  // issue store, so every writer to that store coordinates there regardless of
  // its state root; the issue store owns its link and identity guards.
  // Its ledger records the document hash intended for each revision before the
  // replacement, so a later retry can tell whether its revision was published.
  async function withIssueLease(directory, operation) {
    if (
      typeof directory !== "string" ||
      !isAbsolute(directory) ||
      typeof operation !== "function"
    ) {
      throw actionError("Issue coordination input is invalid.");
    }
    if (!(await stat(directory)).isDirectory()) {
      throw actionError("Issue coordination path must be a directory.");
    }
    const revisionPath = (revision) => {
      if (!Number.isSafeInteger(revision) || revision < 2) {
        throw actionError("Issue revision is invalid.");
      }
      return join(directory, `revision-${revision}`);
    };
    const lease = await issueLeases.acquire(directory, null);
    try {
      return await operation(
        Object.freeze({
          async readRevision(revision) {
            const source = await readOptionalText(revisionPath(revision), {
              maxBytes: 65,
            });
            if (source === null) return null;
            const documentHash = source.slice(0, -1);
            if (!DOCUMENT_HASH.test(documentHash) || !source.endsWith("\n")) {
              throw actionError("Issue revision record is invalid.");
            }
            return documentHash;
          },
          async recordRevision(revision, documentHash) {
            if (
              typeof documentHash !== "string" ||
              !DOCUMENT_HASH.test(documentHash)
            ) {
              throw actionError("Issue revision record is invalid.");
            }
            await atomicWriteFile(revisionPath(revision), `${documentHash}\n`);
          },
        }),
      );
    } finally {
      await lease.release();
    }
  }

  // Store-owned facts about each begun handle: whether it
  // reopened an existing intent and that intent's context at acquisition.
  const begun = new WeakMap();

  // Action tools on a private-storage host belong to the managed stores.
  function assertSharedToolsAvailable() {
    if (privateHost)
      throw actionError("Actions require their managed private store.");
  }

  async function begin({ key, tool, arguments: actionArguments, context }) {
    assertSharedToolsAvailable();
    if (!isRecord(context)) {
      throw actionError("MCP action input is invalid.");
    }

    const { keyHash, argumentsHash, legacyArgumentsHash } = actionIdentity(
      key,
      tool,
      actionArguments,
    );
    const actionsPath = await ensureDirectory(
      join(stateRoot, ACTIONS_DIRECTORY),
    );
    const actionDirectory = join(actionsPath, keyHash);
    try {
      await mkdir(actionDirectory, { mode: 0o700 });
    } catch (cause) {
      if (cause?.code !== "EEXIST") {
        throw cause;
      }
    }
    await ensureDirectory(actionDirectory);
    const lease = await leases.acquire(actionDirectory, null);
    const release = () => lease.release();
    const recordPath = join(actionDirectory, ACTION_FILENAME);

    try {
      const source = await readOptionalText(recordPath);
      const created = source === null;
      let record;
      if (source === null) {
        const createdAt = timestamp();
        record = {
          schemaVersion: ACTION_SCHEMA_VERSION,
          keyHash,
          tool,
          argumentsHash,
          status: "intent",
          context,
          result: null,
          createdAt,
          updatedAt: createdAt,
        };
        const serialized = `${JSON.stringify(record)}\n`;
        if (Buffer.byteLength(serialized) > MAX_ACTION_BYTES) {
          throw actionError("MCP action record is too large.");
        }
        parseRecord(serialized, keyHash);
        await atomicWriteFile(recordPath, serialized);
      } else {
        record = parseRecord(source, keyHash);
        if (
          record.tool !== tool ||
          (record.argumentsHash !== argumentsHash &&
            record.argumentsHash !== legacyArgumentsHash)
        ) {
          throw actionError(
            "Idempotency key was already used with different arguments.",
            "ERR_MCP_IDEMPOTENCY_CONFLICT",
          );
        }
      }

      let released = false;
      const action = Object.freeze({
        created,
        get legacyIdentity() {
          return record.argumentsHash === legacyArgumentsHash;
        },
        get record() {
          return deepFreeze(structuredClone(record));
        },
        async updateContext(nextContext) {
          if (
            released ||
            record.status !== "intent" ||
            !isRecord(nextContext)
          ) {
            throw actionError("MCP action context cannot be updated.");
          }
          const updated = {
            ...record,
            schemaVersion: ACTION_SCHEMA_VERSION,
            context: nextContext,
            updatedAt: timestamp(record.updatedAt),
          };
          const serialized = `${JSON.stringify(updated)}\n`;
          if (Buffer.byteLength(serialized) > MAX_ACTION_BYTES) {
            throw actionError("MCP action record is too large.");
          }
          parseRecord(serialized, keyHash);
          await atomicWriteFile(recordPath, serialized);
          record = updated;
          return deepFreeze(structuredClone(updated));
        },
        async complete(result) {
          if (released || record.status !== "intent" || !isRecord(result)) {
            throw actionError("MCP action cannot be completed.");
          }
          const completed = {
            ...record,
            schemaVersion: ACTION_SCHEMA_VERSION,
            status: "completed",
            result,
            updatedAt: timestamp(record.updatedAt),
          };
          const serialized = `${JSON.stringify(completed)}\n`;
          if (Buffer.byteLength(serialized) > MAX_ACTION_BYTES) {
            throw actionError("MCP action receipt is too large.");
          }
          parseRecord(serialized, keyHash);
          await atomicWriteFile(recordPath, serialized);
          record = completed;
          return deepFreeze(structuredClone(completed));
        },
        async release() {
          if (!released) {
            await release();
            released = true;
          }
        },
      });
      begun.set(action, {
        lease,
        acquired: deepFreeze({
          reopened: !created && record.status === "intent",
          context: structuredClone(record.context),
        }),
      });
      return action;
    } catch (cause) {
      await release();
      throw cause;
    }
  }

  async function withAction(request, operation) {
    const action = await begin(request);
    try {
      return await operation(action);
    } finally {
      await action.release();
    }
  }

  async function read({ key, tool, arguments: actionArguments }) {
    assertSharedToolsAvailable();
    const identity =
      typeof actionArguments === "function"
        ? { keyHash: actionKeyHash(key, tool) }
        : actionIdentity(key, tool, actionArguments);
    const { keyHash } = identity;
    let canonicalRoot;
    try {
      canonicalRoot = await realpath(stateRoot);
    } catch (cause) {
      if (cause?.code === "ENOENT") {
        return null;
      }
      throw cause;
    }
    const actionsPath = join(canonicalRoot, ACTIONS_DIRECTORY);
    const actionDirectory = join(actionsPath, keyHash);
    for (const directoryPath of [actionsPath, actionDirectory]) {
      try {
        const metadata = await lstat(directoryPath);
        if (metadata.isSymbolicLink() || !metadata.isDirectory()) {
          throw actionError("MCP action path must be a real directory.");
        }
      } catch (cause) {
        if (cause?.code === "ENOENT") {
          return null;
        }
        throw cause;
      }
    }
    const source = await readOptionalText(
      join(actionDirectory, ACTION_FILENAME),
    );
    if (source === null) {
      return null;
    }
    const record = parseRecord(source, keyHash);
    // Recovery may need saved context before it can inspect the run journal.
    // Resolve its arguments read-only, retaining the exact identity check.
    const { argumentsHash, legacyArgumentsHash } =
      typeof actionArguments === "function"
        ? actionIdentity(
            key,
            tool,
            actionArguments(deepFreeze(structuredClone(record.context))),
          )
        : identity;
    if (
      record.tool !== tool ||
      (record.argumentsHash !== argumentsHash &&
        record.argumentsHash !== legacyArgumentsHash)
    ) {
      throw actionError(
        "Idempotency key was already used with different arguments.",
        "ERR_MCP_IDEMPOTENCY_CONFLICT",
      );
    }
    return deepFreeze(structuredClone(record));
  }

  // Runs an operation while the caller's own begun handle still holds this
  // exact action's lease, passing the record read under that lease and the
  // store-owned reopen facts captured when the lease was acquired.
  async function holdIntent(action, identity, operation) {
    assertSharedToolsAvailable();
    const handle = begun.get(action);
    if (handle === undefined)
      throw actionError("MCP action handle is not a begun action.");
    const { keyHash } = actionIdentity(
      identity.key,
      identity.tool,
      identity.arguments,
    );
    return leases.holdCurrent(handle.lease, async ({ runDirectory }) => {
      if (basename(runDirectory) !== keyHash)
        throw actionError("MCP action lease belongs to another action.");
      return operation(await read(identity), handle.acquired);
    });
  }

  if (!managed)
    return Object.freeze({
      begin,
      holdIntent,
      read,
      withAction,
      withIssueLease,
    });

  const actionsRoot = join(stateRoot, actionsPath);
  const actionFamily = ordinary ? "Ordinary" : "Runtime";

  // Each operation resolves the scope's driver once and passes it to every
  // helper call. Without a private scope covering the root nothing is touched.
  async function managedStorage() {
    const storage = await privateStorageFor(actionsRoot);
    if (storage === null)
      throw actionError(
        `${actionFamily} actions require private state storage.`,
      );
    return storage;
  }

  function identityConflict() {
    return invalidRecord(
      actionError(
        "Idempotency key was already used with different arguments.",
        "ERR_MCP_IDEMPOTENCY_CONFLICT",
      ),
    );
  }

  // A managed record's stored hash must itself be a SHA-256 digest before any
  // caller can adopt or compare it. Every refusal of the stored record,
  // including another tool's own checks, is an invalid action record.
  function parseManaged(source, keyHash) {
    let record;
    try {
      record = parseRecord(source, keyHash);
    } catch (cause) {
      throw invalidRecord(
        cause?.code === "ERR_INVALID_MCP_ACTION"
          ? cause
          : new RunStoreError("MCP action record is invalid.", {
              cause,
              code: "ERR_INVALID_MCP_ACTION",
            }),
      );
    }
    if (
      typeof record.argumentsHash !== "string" ||
      !DOCUMENT_HASH.test(record.argumentsHash) ||
      (ordinary && record.schemaVersion !== ACTION_SCHEMA_VERSION)
    )
      throw invalidRecord(actionError("MCP action record is invalid."));
    return record;
  }

  // Every settled or recovered record must match the caller exactly. Managed
  // records never accept a legacy hash.
  function settledIdentity(record, tool, argumentsHash) {
    if (record.tool !== tool || record.argumentsHash !== argumentsHash)
      throw identityConflict();
    return record;
  }

  async function ensureActionDirectory(storage, directory) {
    let path = stateRoot;
    for (const component of relative(stateRoot, directory).split(sep)) {
      path = join(path, component);
      await storage.mkdir(path, { allowExisting: true });
    }
    await storage.inspectDirectory(directory);
  }

  function managedIntent({ keyHash, tool, argumentsHash }, context) {
    const createdAt = timestamp();
    return {
      schemaVersion: ACTION_SCHEMA_VERSION,
      keyHash,
      tool,
      argumentsHash,
      status: "intent",
      context,
      result: null,
      createdAt,
      updatedAt: createdAt,
    };
  }

  function prepareManaged(next, message) {
    const text = `${JSON.stringify(next)}\n`;
    if (Buffer.byteLength(text) > MAX_ACTION_BYTES) throw actionError(message);
    return { text, record: parseManaged(text, next.keyHash) };
  }

  function publishManaged(storage, directory, { record, text }, predecessor) {
    const { keyHash, tool, argumentsHash } = record;
    return publishReserved({
      storage,
      directory,
      target: ACTION_FILENAME,
      binding: { keyHash, tool, argumentsHash },
      text,
      predecessor,
      maxBytes: MAX_ACTION_BYTES,
      allowOrdinaryTools: ordinary,
    });
  }

  function updateManaged(record, context) {
    if (record.status !== "intent" || !isRecord(context))
      throw actionError("MCP action context cannot be updated.");
    return prepareManaged(
      {
        ...record,
        schemaVersion: ACTION_SCHEMA_VERSION,
        context,
        updatedAt: timestamp(record.updatedAt),
      },
      "MCP action record is too large.",
    );
  }

  function completeManaged(record, result, options) {
    const context = Object.hasOwn(options, "context")
      ? options.context
      : record.context;
    if (record.status !== "intent" || !isRecord(result) || !isRecord(context))
      throw actionError("MCP action cannot be completed.");
    return prepareManaged(
      {
        ...record,
        schemaVersion: ACTION_SCHEMA_VERSION,
        status: "completed",
        context,
        result,
        updatedAt: timestamp(record.updatedAt),
      },
      "MCP action receipt is too large.",
    );
  }

  async function holdManagedRecord(storage, directory, capture, operation) {
    const pin = await openHeldRecord(
      storage,
      join(directory, ACTION_FILENAME),
      MAX_ACTION_BYTES,
      capture,
      { writable: true },
    );
    return withStorageCleanup(
      storage,
      async () => {
        await pin.sync();
        await storage.syncDirectory(directory);
        return operation();
      },
      () => pin.close(),
    );
  }

  async function settleManaged(
    storage,
    directory,
    { keyHash, tool, argumentsHash, resolveArgumentsHash },
    { retainUnpublished = false } = {},
  ) {
    let record = null;
    function checkRecord(value) {
      settledIdentity(value, tool, argumentsHash ?? value.argumentsHash);
      if (resolveArgumentsHash !== undefined)
        settledIdentity(value, tool, resolveArgumentsHash(value.context));
      record = value;
    }

    // Both checks run before any reconciliation effect, so a mismatched
    // caller never retires, rolls back or recovers another caller's record.
    const settled = await reconcileReserved({
      storage,
      directory,
      target: ACTION_FILENAME,
      maxBytes: MAX_ACTION_BYTES,
      allowOrdinaryTools: ordinary,
      retainUnpublished,
      expectBinding(binding) {
        if (
          Object.keys(binding).sort().join() !== "argumentsHash,keyHash,tool" ||
          (!ordinary && binding.keyHash !== keyHash)
        )
          throw new RunStoreError(
            `${actionFamily} action reservation belongs to another action.`,
            {
              cause: invalidRecord(
                actionError(`${actionFamily} action binding is invalid.`),
              ),
              code: "ERR_UNSAFE_STATE_FILE",
            },
          );
        if (
          binding.keyHash !== keyHash ||
          binding.tool !== tool ||
          (argumentsHash !== null && binding.argumentsHash !== argumentsHash)
        )
          throw identityConflict();
        // Existing-only recovery adopts the reserved hash.
        argumentsHash ??= binding.argumentsHash;
      },
      expectRecord(text) {
        let value;
        try {
          value = parseManaged(text, keyHash);
        } catch (cause) {
          throw new RunStoreError(`${actionFamily} action record is invalid.`, {
            cause,
            code: "ERR_UNSAFE_STATE_FILE",
          });
        }
        checkRecord(value);
      },
    });
    const { capture } = settled;
    if (settled.status === "none" && capture !== null)
      checkRecord(parseManaged(capture.text, keyHash));
    return { capture, record };
  }

  async function openManaged(identity, context, operation) {
    const storage = await managedStorage();
    const directory = join(actionsRoot, identity.keyHash);
    if (context === undefined) {
      try {
        await storage.inspectDirectory(directory);
      } catch (cause) {
        if (cause?.code === "ENOENT") return null;
        throw cause;
      }
    } else {
      await ensureActionDirectory(storage, directory);
    }
    const lease = await leases.acquire(directory, null);
    let capture = null;
    let record = null;
    let created = false;
    let closed = false;

    async function publish(next) {
      capture = await publishManaged(storage, directory, next, capture);
      record = next.record;
    }

    async function settle() {
      ({ capture, record } = await settleManaged(storage, directory, identity));
      if (record === null && context !== undefined) {
        await publish(
          prepareManaged(
            managedIntent(identity, context),
            "MCP action record is too large.",
          ),
        );
        created = true;
      }
    }

    // Handle methods refuse once the callback has returned, even when the
    // lease release failed and the lease is still recorded as held.
    async function exclusive(operation) {
      if (closed) throw actionError("MCP action handle is no longer held.");
      return leases.runExclusive(lease, () => operation());
    }

    const action = Object.freeze({
      get created() {
        return created;
      },
      get record() {
        return deepFreeze(structuredClone(record));
      },
      updateContext: (nextContext) =>
        exclusive(async () => {
          await publish(updateManaged(record, nextContext));
          return action.record;
        }),
      // A completion may also replace the context in the same receipt.
      complete: (result, options = {}) =>
        exclusive(async () => {
          await publish(completeManaged(record, result, options));
          return action.record;
        }),
      // Pin the exact completed receipt across the effect that depends on it.
      holdReceipt: (operation) =>
        exclusive(() => {
          if (record.status !== "completed")
            throw actionError("MCP action has no completed receipt.");
          return holdManagedRecord(storage, directory, capture, operation);
        }),
    });

    return withStorageCleanup(
      storage,
      async () => {
        await leases.runExclusive(lease, settle);
        if (record === null) return null;
        return operation(action);
      },
      async () => {
        closed = true;
        await lease.release();
      },
    );
  }

  if (ordinary) {
    async function openExistingStorage() {
      try {
        return await managedStorage();
      } catch (cause) {
        if (cause?.code === "ENOENT") return null;
        throw cause;
      }
    }

    async function rejectLegacy(storage, keyHash) {
      try {
        await storage.inspectDirectory(
          join(stateRoot, ACTIONS_DIRECTORY, keyHash),
        );
      } catch (cause) {
        if (cause?.code === "ENOENT") return;
        throw new RunStoreError("Legacy MCP action path cannot be used.", {
          cause,
          code: "ERR_INVALID_MCP_ACTION",
        });
      }
      throw actionError("Legacy MCP action path cannot be used.");
    }

    async function inspectOrdinary(storage, directory, keyHash) {
      await rejectLegacy(storage, keyHash);
      try {
        await storage.inspectDirectory(directory);
        return true;
      } catch (cause) {
        if (cause?.code === "ENOENT") return false;
        throw cause;
      }
    }

    async function openOrdinary(keyHash, create, operation) {
      const directory = join(actionsRoot, keyHash);
      let lease;
      let result;
      try {
        result = await rebind(async () => {
          if (create) await prepareRoot();
          const storage = create
            ? await managedStorage()
            : await openExistingStorage();
          if (storage === null) return null;
          if (create) {
            await ensureActionDirectory(storage, directory);
          } else if (!(await inspectOrdinary(storage, directory, keyHash))) {
            return null;
          }
          lease = await leases.acquire(directory, null, (acquired) => {
            lease = acquired;
          });
          return leases.runExclusive(lease, () =>
            operation(storage, directory, lease),
          );
        })();
      } catch (cause) {
        return withStorageCleanup(
          rebind,
          () => Promise.reject(cause),
          () => lease?.release(),
        );
      }
      // Only a successful begin transfers custody to an action handle.
      if (!create) await lease?.release();
      return result;
    }

    const readOrdinary = rebind(async (keyHash) => {
      const storage = await openExistingStorage();
      const directory = join(actionsRoot, keyHash);
      if (
        storage === null ||
        !(await inspectOrdinary(storage, directory, keyHash))
      )
        return null;
      return observeReserved({
        storage,
        directory,
        target: ACTION_FILENAME,
        maxBytes: MAX_ACTION_BYTES,
        inspectBinding: true,
        allowOrdinaryTools: true,
      });
    });

    function ordinaryHandle(lease, directory, settled, created) {
      let { capture, record } = settled;
      let closed = false;
      let unsettled = false;
      let active = false;
      const acquired = deepFreeze({
        reopened: !created && record.status === "intent",
        context: structuredClone(record.context),
      });

      async function using(operation, onFailure) {
        if (closed || unsettled)
          throw actionError("MCP action handle is no longer usable.");
        if (active)
          throw actionError(
            "MCP action is already in use.",
            "ERR_RUN_LEASE_BUSY",
          );
        active = true;
        try {
          return await rebind(operation)();
        } catch (cause) {
          onFailure?.();
          throw cause;
        } finally {
          active = false;
        }
      }

      function write(prepare) {
        let publishing = false;
        return using(
          () =>
            leases.runExclusive(lease, async () => {
              const storage = await managedStorage();
              await storage.inspectDirectory(directory);
              const next = prepare(record);
              publishing = true;
              capture = await publishManaged(storage, directory, next, capture);
              record = next.record;
              return action.record;
            }),
          () => {
            if (publishing) unsettled = true;
          },
        );
      }

      const action = Object.freeze({
        created,
        legacyIdentity: false,
        get record() {
          return deepFreeze(structuredClone(record));
        },
        updateContext: (context) =>
          write((current) => updateManaged(current, context)),
        complete: (result, options = {}) =>
          write((current) => completeManaged(current, result, options)),
        async release() {
          closed = true;
          if (active)
            throw actionError(
              "MCP action is already in use.",
              "ERR_RUN_LEASE_BUSY",
            );
          await lease.release();
        },
      });

      managedHandles.add(action);
      begun.set(action, (identity, operation) =>
        using(async () => {
          if (
            !isOrdinaryTool(identity.tool) ||
            typeof operation !== "function" ||
            record.status !== "intent"
          )
            throw actionError("MCP action intent cannot be held.");
          const { keyHash, argumentsHash } = actionIdentity(
            identity.key,
            identity.tool,
            identity.arguments,
          );
          if (record.keyHash !== keyHash)
            throw actionError("MCP action lease belongs to another action.");
          settledIdentity(record, identity.tool, argumentsHash);
          return leases.holdCurrent(lease, async () => {
            const storage = await managedStorage();
            await storage.inspectDirectory(directory);
            return holdManagedRecord(storage, directory, capture, () =>
              operation(action.record, acquired),
            );
          });
        }),
      );
      return action;
    }

    return Object.freeze({
      async begin({ key, tool, arguments: actionArguments, context }) {
        if (!isOrdinaryTool(tool) || !isRecord(context))
          throw actionError("MCP action input is invalid.");
        const { keyHash, argumentsHash } = actionIdentity(
          key,
          tool,
          actionArguments,
        );
        const identity = { keyHash, tool, argumentsHash };
        await rebind(async () => {
          const storage = await openExistingStorage();
          if (storage !== null) await rejectLegacy(storage, keyHash);
        })();
        return openOrdinary(
          keyHash,
          true,
          async (storage, directory, lease) => {
            const settled = await settleManaged(storage, directory, identity);
            const created = settled.record === null;
            if (created) {
              const next = prepareManaged(
                managedIntent(identity, context),
                "MCP action record is too large.",
              );
              settled.capture = await publishManaged(
                storage,
                directory,
                next,
                null,
              );
              settled.record = next.record;
            }
            return ordinaryHandle(lease, directory, settled, created);
          },
        );
      },
      async read(
        { key, tool, arguments: actionArguments },
        { settlePending = false, retireUnpublished = false } = {},
      ) {
        if (!isOrdinaryTool(tool))
          throw actionError("MCP action input is invalid.");
        const keyHash = actionKeyHash(key, tool);
        const resolving = typeof actionArguments === "function";
        const resolveArgumentsHash = resolving
          ? (context) => {
              const resolved = actionArguments(
                deepFreeze(structuredClone(context)),
              );
              if (typeof resolved?.then === "function") {
                if (resolved instanceof Promise) void resolved.catch(() => {});
                throw actionError(
                  "MCP action arguments must resolve synchronously.",
                );
              }
              return actionIdentity(key, tool, resolved).argumentsHash;
            }
          : undefined;
        const argumentsHash = resolving
          ? null
          : actionIdentity(key, tool, actionArguments).argumentsHash;
        const observed = await readOrdinary(keyHash);
        if (observed === null) return null;
        if (observed.status === "settled") {
          if (observed.capture === null) return null;
          const record = parseManaged(observed.capture.text, keyHash);
          if (record.tool !== tool) throw identityConflict();
          settledIdentity(
            record,
            tool,
            argumentsHash ?? resolveArgumentsHash(record.context),
          );
          return deepFreeze(record);
        }

        const { binding } = observed;
        if (binding !== undefined) {
          if (Object.hasOwn(binding, "id"))
            throw new RunStoreError("Ordinary action binding is invalid.", {
              code: "ERR_UNSAFE_STATE_FILE",
            });
          if (
            binding.keyHash !== keyHash ||
            binding.tool !== tool ||
            (argumentsHash !== null && binding.argumentsHash !== argumentsHash)
          )
            throw identityConflict();
        }
        if (!settlePending || binding === undefined)
          throw actionError(
            "MCP action publication is still pending.",
            "ERR_MCP_ACTION_IN_PROGRESS",
          );
        if (retireUnpublished && resolving)
          throw actionError(
            "Retiring an unpublished action requires concrete arguments.",
          );
        return openOrdinary(keyHash, false, async (storage, directory) => {
          const { record } = await settleManaged(
            storage,
            directory,
            { ...binding, resolveArgumentsHash },
            { retainUnpublished: !retireUnpublished },
          );
          return deepFreeze(record);
        });
      },
      async holdIntent(action, identity, operation) {
        const hold = begun.get(action);
        if (hold === undefined)
          throw actionError("MCP action handle is not a begun action.");
        return hold(identity, operation);
      },
    });
  }

  return Object.freeze({
    async withAction(
      { key, tool, arguments: actionArguments, context },
      operation,
    ) {
      if (!isRecord(context) || typeof operation !== "function")
        throw actionError("MCP action input is invalid.");
      return openManaged(
        runtimeActionIdentity({ key, tool, arguments: actionArguments }),
        context,
        operation,
      );
    },
    // Recovery never creates a record.
    async withExistingAction({ keyHash, tool, argumentsHash }, operation) {
      if (
        typeof keyHash !== "string" ||
        !DOCUMENT_HASH.test(keyHash) ||
        !isRuntimeTool(tool) ||
        (argumentsHash !== null &&
          (typeof argumentsHash !== "string" ||
            !DOCUMENT_HASH.test(argumentsHash))) ||
        typeof operation !== "function"
      )
        throw actionError("MCP action input is invalid.");
      return openManaged(
        { keyHash, tool, argumentsHash },
        undefined,
        operation,
      );
    },
    // Effect-free. An observed reservation reports a pending action.
    async read({ key, tool, arguments: actionArguments }) {
      const { keyHash, argumentsHash } = runtimeActionIdentity({
        key,
        tool,
        arguments: actionArguments,
      });
      const storage = await managedStorage();
      const directory = join(actionsRoot, keyHash);
      try {
        await storage.inspectDirectory(directory);
      } catch (cause) {
        if (cause?.code === "ENOENT") return null;
        throw cause;
      }
      const observed = await observeReserved({
        storage,
        directory,
        target: ACTION_FILENAME,
        maxBytes: MAX_ACTION_BYTES,
      });
      if (observed.status === "pending") return PENDING_ACTION;
      if (observed.capture === null) return null;
      const record = settledIdentity(
        parseManaged(observed.capture.text, keyHash),
        tool,
        argumentsHash,
      );
      return deepFreeze(structuredClone(record));
    },
  });
}
