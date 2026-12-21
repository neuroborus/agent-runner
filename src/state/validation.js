import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { dirname, isAbsolute, parse, relative, resolve, sep } from "node:path";

import {
  createOwnershipDiagnostic,
  normalizeOwnershipDiagnostic,
  ownershipDiagnosticFrom,
} from "../platform/index.js";
import {
  CLAUDE_STORAGE_IDENTITY,
  clientAttributionFingerprint,
  CODEX_STORAGE_IDENTITY,
  DEFAULT_CLIENT_ATTRIBUTION,
  isAdapterDiagnosticClass,
  normalizeClientAttribution,
} from "../agents/index.js";
import { normalizeReadOnlySnapshotChanges } from "../git/index.js";
import { normalizeCapabilityMismatchDiagnostic } from "../trusted-validation/index.js";
import {
  normalizeSnapshotRace,
  SNAPSHOT_RACE_CODE,
} from "../workspace/index.js";
import { normalizeInactivityState } from "./inactivity.js";
import { normalizeAvailabilityState } from "./availability.js";
import { normalizeLaunchRecovery } from "./launch-recovery.js";
import {
  MODEL_CATALOG_RETRY_CODE,
  normalizeCatalogResume,
  normalizeModelCompletions,
} from "./model-completion.js";
import { normalizeObservationState } from "./observations.js";
import { normalizeStorageCustody } from "./storage-custody.js";
import {
  validStopBoundary,
  validStopTiming,
  validStopSettlement,
} from "./stop-contract.js";

export const RUN_STATE_SCHEMA_VERSION = 35;
export const RUNTIME_COMPATIBILITY_VERSION = 1;
export const RUNTIME_COMPATIBILITY = Object.freeze({
  runnerVersion: RUNTIME_COMPATIBILITY_VERSION,
  runStateVersion: RUN_STATE_SCHEMA_VERSION,
});
const SCOPED_FINDING_RUNTIME_COMPATIBILITY = Object.freeze({
  runnerVersion: 2,
  runStateVersion: RUN_STATE_SCHEMA_VERSION,
});
const TERMINAL_OWNERSHIP_RUNTIME_COMPATIBILITY = Object.freeze({
  runnerVersion: 3,
  runStateVersion: RUN_STATE_SCHEMA_VERSION,
});
const INVENTORY_CHANGE_RUNTIME_COMPATIBILITY = Object.freeze({
  runnerVersion: 4,
  runStateVersion: RUN_STATE_SCHEMA_VERSION,
});
const usesScopedFindingEvidence = ({ pipelineId, pipelineStateVersion }) =>
  pipelineId === "plan-execution" && pipelineStateVersion >= 50;

const REVIEW_TRANSPORT_RUNTIME_COMPATIBILITY = Object.freeze({
  runnerVersion: 5,
  runStateVersion: RUN_STATE_SCHEMA_VERSION,
});

const REVIEW_CONTROL_RUNTIME_COMPATIBILITY = Object.freeze({
  runnerVersion: 6,
  runStateVersion: RUN_STATE_SCHEMA_VERSION,
});

// Same-envelope fences are checked by predecessor readers.
export function runRuntimeCompatibility(run) {
  if (
    (run.pipelineId === "plan-authoring" && run.pipelineStateVersion >= 13) ||
    (run.pipelineId === "polishing" && run.pipelineStateVersion >= 29)
  )
    return REVIEW_TRANSPORT_RUNTIME_COMPATIBILITY;
  if (run.pipelineId === "plan-execution" && run.pipelineStateVersion >= 53)
    return REVIEW_CONTROL_RUNTIME_COMPATIBILITY;
  if (run.pipelineId === "plan-execution" && run.pipelineStateVersion >= 52)
    return INVENTORY_CHANGE_RUNTIME_COMPATIBILITY;
  if (run.pipelineId === "plan-execution" && run.pipelineStateVersion >= 51)
    return TERMINAL_OWNERSHIP_RUNTIME_COMPATIBILITY;
  return usesScopedFindingEvidence(run)
    ? SCOPED_FINDING_RUNTIME_COMPATIBILITY
    : RUNTIME_COMPATIBILITY;
}

export const RUNTIME_COMPATIBILITY_TOKEN =
  `${RUNTIME_COMPATIBILITY.runnerVersion}:` +
  `${RUNTIME_COMPATIBILITY.runStateVersion}`;
export const RUNTIME_VERSION_SKEW_EXIT_CODE = 78;

const LEGACY_RUN_STATE_SCHEMA_VERSION = 1;
const ACTIVITY_RUN_STATE_SCHEMA_VERSION = 3;
const PROVIDER_POLICY_SCHEMA_VERSION = 13;
const CLIENT_ATTRIBUTION_SCHEMA_VERSION = 16;
export const SUPPORTED_RUN_STATE_SCHEMA_VERSIONS = new Set([
  LEGACY_RUN_STATE_SCHEMA_VERSION,
  2,
  3,
  4,
  5,
  6,
  7,
  8,
  9,
  10,
  11,
  12,
  13,
  14,
  15,
  16,
  17,
  18,
  19,
  20,
  21,
  22,
  23,
  24,
  25,
  26,
  27,
  28,
  29,
  30,
  31,
  // Version 32 was withdrawn and is not readable.
  33,
  34,
  RUN_STATE_SCHEMA_VERSION,
]);

const IDENTIFIER_PATTERN = /^[a-z][a-z0-9-]{0,63}$/u;
const BOOT_ID_PATTERN = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/u;
const ACTIVITY_KIND_PATTERN = /^[a-z][a-z0-9.-]{0,63}$/u;
const UNSAFE_TEXT_PATTERN = /[\p{Cc}\p{Zl}\p{Zp}]/u;
const RUN_ID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const STATE_FIELDS = new Set([
  "schemaVersion",
  "revision",
  "runId",
  "pipelineId",
  "pipelineStateVersion",
  "runtimeCompatibility",
  "projectPath",
  "taskPath",
  "projectConfigurationProtection",
  "workspace",
  "workspacePreparation",
  "clientAttribution",
  "clientAttributionFingerprint",
  "roles",
  "providerPolicies",
  "modelCompletionReceipts",
  "modelCatalogResume",
  "providerInactivityTimeoutMs",
  "providerInactivityFingerprint",
  "inactivityRecovery",
  "observations",
  "availabilityPolicy",
  "availabilityRetry",
  "counters",
  "hashes",
  "pause",
  "sessionLineage",
  "activeTurn",
  "executionProcess",
  "executionResource",
  "preparation",
  "preservationRecords",
  "stopRequest",
  "pipelineState",
  "createdAt",
  "updatedAt",
]);
const SESSION_LINEAGE_FIELDS = new Set(["source", "sourceProfile", "children"]);
const CHILD_SESSION_FIELDS = new Set(["role", "sessionId", "contextKey"]);
const ACTIVITY_FIELDS = new Set(["actor", "phase", "kind", "message"]);
const ACTIVE_TURN_FIELDS = new Set(["role", "phase"]);
const PROVIDER_ACCESS_ORDER = Object.freeze([
  "read-only",
  "workspace-write",
  "local-commit",
]);
const INPUT_REQUEST_FIELDS = new Set([
  "id",
  "kind",
  "questions",
  "rationale",
  "artifactPath",
]);
const INPUT_QUESTION_FIELDS = new Set([
  "id",
  "question",
  "options",
  "rationale",
]);
const INPUT_RESPONSE_FIELDS = new Set(["requestId", "transcriptHash"]);
const TRANSITION_FIELDS = new Set([
  "inactivityRecovery",
  "availabilityRetry",
  "counters",
  "hashes",
  "pause",
  "activeTurn",
  "pipelineState",
]);
const RUNTIME_COMPATIBILITY_FIELDS = new Set([
  "runnerVersion",
  "runStateVersion",
]);
const PROJECT_CONFIGURATION_PROTECTION_FIELDS = new Set([
  "schemaVersion",
  "path",
  "projectPath",
  "relativePath",
  "contentHash",
  "identity",
  "ancestors",
]);
const EXTERNAL_CONFIGURATION_PROTECTION_FIELDS = new Set([
  ...PROJECT_CONFIGURATION_PROTECTION_FIELDS,
  "infrastructureRoot",
  "projectAncestors",
]);
const FILE_IDENTITY_FIELDS = new Set([
  "device",
  "inode",
  "size",
  "modifiedNs",
  "changedNs",
]);
const ANCESTOR_IDENTITY_FIELDS = new Set(["path", "device", "inode"]);
// Pipeline results can be retained in several inventories and gate records.
const MAX_STATE_BYTES = 32 * 1024 * 1024;
export const MAX_WORKSPACE_PREPARATION_BYTES = 1024 * 1024;
const MAX_JSON_DEPTH = 20;
const MAX_COLLECTION_LENGTH = 10_000;
const MAX_OBJECT_KEYS = 1_000;
const MAX_KEY_LENGTH = 256;
const MAX_STRING_LENGTH = 100_000;
const MAX_SESSION_REFERENCE_LENGTH = 1_024;
const MAX_ACTIVITY_MESSAGE_LENGTH = 500;
const MAX_INPUT_ITEMS = 32;
const MAX_INPUT_OPTIONS = 16;
const MAX_INPUT_TEXT_LENGTH = 4_000;
const MAX_PROCESS_ANCESTRY_BASELINE_ENTRIES = 4_096;
// Only coding pipelines save the required-check capability pause.
const CAPABILITY_DIAGNOSTIC_PIPELINES = new Set([
  "plan-execution",
  "polishing",
]);
const CAPABILITY_DIAGNOSTIC_CODE = "ERR_REQUIRED_CHECK_CAPABILITY_UNAVAILABLE";
const INVALID_CAPABILITY_DIAGNOSTIC =
  "run.pause.capabilityDiagnostic is invalid.";
const INVALID_OPERATOR_RESUME = "Operator resume checkpoint is invalid.";
const INVALID_TERMINAL_OWNERSHIP_DIAGNOSTIC =
  "Terminal ownership diagnostic is invalid.";

export class RunStoreError extends Error {
  constructor(
    message,
    { cause, code = "ERR_RUN_STORE", ownershipDiagnostic } = {},
  ) {
    super(message, { cause });
    this.name = "RunStoreError";
    this.code = code;
    this.ownershipDiagnostic = ownershipDiagnosticFrom(
      ownershipDiagnostic === undefined ? cause : { ownershipDiagnostic },
    );
  }
}

export class RunObservationBusyError extends RunStoreError {
  constructor() {
    super("Concurrent publication exhausted the bounded activity read.", {
      code: "ERR_RUN_OBSERVATION_BUSY",
    });
    this.name = "RunObservationBusyError";
    this.retryable = true;
  }
}

function fail(message, code = "ERR_INVALID_RUN_STATE", ownershipDiagnostic) {
  throw new RunStoreError(message, { code, ownershipDiagnostic });
}

export function preservationError(cause) {
  return new RunStoreError(
    "Durable preservation ownership or content is invalid.",
    {
      cause,
      code: "ERR_INVALID_PRESERVATION",
    },
  );
}

function normalizePreservationRecords(value, schemaVersion) {
  if (schemaVersion < 23 && value === undefined) return [];
  if (
    !Array.isArray(value) ||
    value.length > 1024 ||
    (schemaVersion < 23 && value.length !== 0)
  )
    throw preservationError();
  const ids = new Set();
  return value.map((record) => {
    if (
      !record ||
      Object.keys(record).sort().join() !== "fileId,hash,id,identity" ||
      !/^[a-f0-9]{64}$/u.test(record.hash) ||
      !record.identity ||
      Object.keys(record.identity).sort().join() !== "device,inode" ||
      ![record.identity.device, record.identity.inode].every(
        (part) => typeof part === "string" && /^\d+$/u.test(part),
      )
    )
      throw preservationError();
    assertRunId(record.id);
    assertRunId(record.fileId);
    if (ids.has(record.id)) throw preservationError();
    ids.add(record.id);
    return structuredClone(record);
  });
}

function isRecord(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function assertRecord(value, path, code) {
  if (!isRecord(value)) {
    fail(`${path} must be a plain object.`, code);
  }
}

// Returns the one key snapshot it checked so callers can bound its size.
function rejectUnknownFields(value, fields, path, code) {
  const keys = Object.keys(value);
  const unknownField = keys.find((field) => !fields.has(field));
  if (unknownField !== undefined) {
    fail(`${path}.${unknownField} is not supported.`, code);
  }
  return keys;
}

function assertIdentifier(value, path, pattern = IDENTIFIER_PATTERN, code) {
  if (typeof value !== "string" || !pattern.test(value)) {
    fail(`${path} must be a lowercase kebab-case identifier.`, code);
  }

  return value;
}

function assertSessionReference(value, path) {
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.length > MAX_SESSION_REFERENCE_LENGTH ||
    UNSAFE_TEXT_PATTERN.test(value)
  ) {
    fail(`${path} must be a concise opaque string.`);
  }

  return value;
}

function assertContextKey(value, path) {
  if (typeof value !== "string" || !/^[a-f0-9]{64}$/u.test(value)) {
    fail(`${path} is invalid.`);
  }

  return value;
}

function assertInputText(value, path, maximumLength = MAX_INPUT_TEXT_LENGTH) {
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.length > maximumLength ||
    UNSAFE_TEXT_PATTERN.test(value)
  ) {
    fail(`${path} must be concise plain text.`);
  }
  return value;
}

function isCapabilityPause(pause) {
  return (
    pause?.reason === "environment_blocked" &&
    pause.code === CAPABILITY_DIAGNOSTIC_CODE
  );
}

function normalizeCapabilityDiagnostic(source, pause = source) {
  try {
    if (isCapabilityPause(pause))
      return cloneRecord(
        normalizeCapabilityMismatchDiagnostic(source.capabilityDiagnostic),
        "run.pause.capabilityDiagnostic",
      );
  } catch {
    // Accessors and the owning normalizer can both throw private details.
  }
  fail(INVALID_CAPABILITY_DIAGNOSTIC);
}

function hasCapabilityDiagnostic(pause) {
  try {
    return Object.hasOwn(pause, "capabilityDiagnostic");
  } catch {
    fail(INVALID_CAPABILITY_DIAGNOSTIC);
  }
}

// Event-local public evidence: undefined for other pauses and null when a
// capability pause has no saved diagnostic. Absence is never reconstructed.
export function projectCapabilityDiagnostic(pipelineId, pause) {
  if (
    !CAPABILITY_DIAGNOSTIC_PIPELINES.has(pipelineId) ||
    !isCapabilityPause(pause)
  )
    return undefined;
  return hasCapabilityDiagnostic(pause)
    ? normalizeCapabilityDiagnostic(pause)
    : null;
}

// Reads through the descriptor that was just checked, so an accessor that ran
// earlier cannot substitute a different field.
function readDescriptor(record, descriptor) {
  if (Object.hasOwn(descriptor, "value")) return descriptor.value;
  return descriptor.get === undefined
    ? undefined
    : Reflect.apply(descriptor.get, record, []);
}

function readTerminalOwnershipDiagnostic(pause, descriptor) {
  try {
    if (descriptor?.enumerable) {
      const diagnostic = normalizeOwnershipDiagnostic(
        readDescriptor(pause, descriptor),
      );
      if (diagnostic !== null) return diagnostic;
    }
  } catch {
    // Accessors and the owning normalizer can throw private details.
  }
  fail(INVALID_TERMINAL_OWNERSHIP_DIAGNOSTIC);
}

// Defer capability diagnostics until the ordinary pause fields are cloned. The
// reason was already checked and read once inside the operator checkpoint
// boundary, so its captured visibility and value are reused.
function preparePauseForCloning(pause, reason) {
  let keys;
  try {
    keys = Reflect.ownKeys(pause);
  } catch {
    fail(INVALID_CAPABILITY_DIAGNOSTIC);
  }
  if (reason.present && !keys.includes("reason")) fail(INVALID_OPERATOR_RESUME);
  const entries = [];
  for (const key of keys) {
    if (
      typeof key !== "string" ||
      key === "operatorResume" ||
      key === "capabilityDiagnostic"
    )
      continue;
    if (key === "reason") {
      if (reason.present) entries.push([key, reason.value]);
      continue;
    }
    let descriptor;
    try {
      descriptor = Object.getOwnPropertyDescriptor(pause, key);
    } catch {
      fail(INVALID_CAPABILITY_DIAGNOSTIC);
    }
    if (key === "ownershipDiagnostic") {
      // Generic cloning would erase non-enumerable fields from the evidence.
      if (keys.length !== 3) fail(INVALID_TERMINAL_OWNERSHIP_DIAGNOSTIC);
      entries.push([key, readTerminalOwnershipDiagnostic(pause, descriptor)]);
    } else if (descriptor?.enumerable)
      entries.push([key, readDescriptor(pause, descriptor)]);
  }
  return Object.fromEntries(entries);
}

function isOperatorReason(reason) {
  return ["operator_paused", "operator_canceled"].includes(reason);
}

// JSON cloning skips a hidden field, so it is rejected without being read.
// A visible field is read exactly once through its checked descriptor.
function readVisibleField(record, key, message = INVALID_OPERATOR_RESUME) {
  const descriptor = Object.getOwnPropertyDescriptor(record, key);
  if (descriptor === undefined) return { present: false, value: undefined };
  if (!descriptor.enumerable) fail(message);
  return { present: true, value: readDescriptor(record, descriptor) };
}

function hasOperatorResume(pause) {
  try {
    return Object.hasOwn(pause, "operatorResume");
  } catch {
    fail(INVALID_OPERATOR_RESUME);
  }
}

// Reflection and accessor failures share one fixed message so untrusted
// checkpoint content never reaches the error.
function readOperatorResume(value) {
  try {
    const reason = readVisibleField(value, "reason");
    const operatorPause = isOperatorReason(reason.value);
    // Inspected after the reason accessor, so it cannot swap in a hidden
    // checkpoint. JSON cloning ignores a hidden checkpoint, so it is never read.
    const descriptor = Object.getOwnPropertyDescriptor(value, "operatorResume");
    if (
      (descriptor !== undefined) !== operatorPause ||
      (operatorPause && !descriptor.enumerable)
    )
      fail(INVALID_OPERATOR_RESUME);
    if (!operatorPause) return { reason, checkpoint: null };

    const source = readDescriptor(value, descriptor);
    assertRecord(source, "run.pause.operatorResume");
    // Every allowed field is visible in one key snapshot before any is read.
    const keys = rejectUnknownFields(
      source,
      new Set(["workflowState", "pause", "activeTurn"]),
      "run.pause.operatorResume",
    );
    if (keys.length !== 3) fail(INVALID_OPERATOR_RESUME);
    const workflowState = readVisibleField(source, "workflowState").value;
    if (
      typeof workflowState !== "string" ||
      !/^[A-Z][A-Z_]{0,63}$/u.test(workflowState)
    )
      fail(INVALID_OPERATOR_RESUME);

    // Reject forbidden retained nesting before reading auxiliary fields, and
    // again after the retained reason accessor has run.
    const pause = readVisibleField(source, "pause").value;
    if (pause !== null && (!isRecord(pause) || hasOperatorResume(pause)))
      fail(INVALID_OPERATOR_RESUME);
    const retainedReason =
      pause === null
        ? { present: false, value: undefined }
        : readVisibleField(pause, "reason");
    if (
      isOperatorReason(retainedReason.value) ||
      (pause !== null && hasOperatorResume(pause))
    )
      fail(INVALID_OPERATOR_RESUME);
    return {
      reason,
      source,
      checkpoint: {
        workflowState,
        pause,
        activeTurn: normalizeActiveTurn(
          readVisibleField(source, "activeTurn").value,
        ),
      },
      retainedReason,
    };
  } catch {
    fail(INVALID_OPERATOR_RESUME);
  }
}

function normalizePause(value) {
  assertRecord(value, "run.pause");
  // Reject nested operator checkpoints before cloning can traverse them.
  const { reason, source, checkpoint, retainedReason } =
    readOperatorResume(value);
  const prepared = preparePauseForCloning(value, reason);
  // Cloning treats each original record as the ancestor of its prepared copy,
  // so a back-reference is rejected as circular instead of being reread, and
  // rejects any other reference to an original before traversing it.
  const sources = new Map([[prepared, value]]);
  if (checkpoint !== null) {
    const retained =
      checkpoint.pause === null
        ? null
        : preparePauseForCloning(checkpoint.pause, retainedReason);
    prepared.operatorResume = { ...checkpoint, pause: retained };
    sources.set(prepared.operatorResume, source);
    if (retained !== null) sources.set(retained, checkpoint.pause);
  }
  const pause = cloneRecord(prepared, "run.pause", sources);
  if (checkpoint?.pause != null)
    normalizePauseFields(checkpoint.pause, pause.operatorResume.pause, false);
  return normalizePauseFields(value, pause, checkpoint !== null);
}

function normalizePauseFields(source, pause, hasCheckpoint) {
  if (hasCapabilityDiagnostic(source)) {
    if (Object.keys(pause).length >= MAX_OBJECT_KEYS)
      fail(INVALID_CAPABILITY_DIAGNOSTIC);
    pause.capabilityDiagnostic = normalizeCapabilityDiagnostic(source, pause);
  }
  if (
    hasOperatorResume(source) !== hasCheckpoint ||
    isOperatorReason(pause.reason) !== hasCheckpoint
  )
    fail(INVALID_OPERATOR_RESUME);
  if (hasCheckpoint && Object.hasOwn(pause, "proposalFingerprint"))
    fail("An operator pause cannot carry a proposal fingerprint.");

  if (Object.hasOwn(pause, "launchRecovery")) {
    if (pause.reason !== "backend_unavailable") {
      fail("run.pause.launchRecovery is invalid.");
    }
    try {
      pause.launchRecovery = normalizeLaunchRecovery(pause.launchRecovery);
    } catch {
      fail("run.pause.launchRecovery is invalid.");
    }
  }
  if (
    Object.hasOwn(pause, "diagnosticClass") &&
    !isAdapterDiagnosticClass(pause.diagnosticClass)
  ) {
    fail("run.pause.diagnosticClass is invalid.");
  }
  if (Object.hasOwn(pause, "snapshotChanges")) {
    const labels = normalizeReadOnlySnapshotChanges(pause.snapshotChanges);
    if (labels === null || !isDeepStrictEqual(labels, pause.snapshotChanges)) {
      fail("run.pause.snapshotChanges is invalid.");
    }
  }
  if (Object.hasOwn(pause, "snapshotRace")) {
    const configurationBlocker =
      pause.reason === "project_configuration_changed" &&
      pause.code === "ERR_PROJECT_CONFIGURATION_CHANGED";
    if (
      (!configurationBlocker &&
        (pause.code !== SNAPSHOT_RACE_CODE ||
          !["internal_failure", "workspace_changed"].includes(pause.reason))) ||
      normalizeSnapshotRace(pause.snapshotRace) === null
    )
      fail("run.pause.snapshotRace is invalid.");
  }
  if (Object.hasOwn(pause, "workspaceDriftVerified")) {
    if (
      pause.reason !== "workspace_changed" ||
      (pause.code !== "ERR_WORKSPACE_DRIFT" &&
        !(
          pause.code === SNAPSHOT_RACE_CODE &&
          Object.hasOwn(pause, "snapshotRace")
        )) ||
      pause.workspaceDriftVerified !== true
    )
      fail("run.pause.workspaceDriftVerified is invalid.");
  }
  const hasRequest = Object.hasOwn(pause, "inputRequest");
  const hasResponse = Object.hasOwn(pause, "inputResponse");
  if (!hasRequest) {
    if (hasResponse) {
      fail("run.pause.inputResponse requires inputRequest.");
    }
    return pause;
  }

  const request = pause.inputRequest;
  assertRecord(request, "run.pause.inputRequest");
  rejectUnknownFields(request, INPUT_REQUEST_FIELDS, "run.pause.inputRequest");
  if (
    Object.keys(request).length !== INPUT_REQUEST_FIELDS.size ||
    !["clarification", "product-decision"].includes(request.kind) ||
    typeof request.artifactPath !== "string" ||
    !isAbsolute(request.artifactPath) ||
    resolve(request.artifactPath) !== request.artifactPath ||
    !Array.isArray(request.questions) ||
    request.questions.length > MAX_INPUT_ITEMS
  ) {
    fail("run.pause.inputRequest is invalid.");
  }
  assertInputText(request.id, "run.pause.inputRequest.id", 256);
  assertInputText(request.rationale, "run.pause.inputRequest.rationale");
  request.questions.forEach((question, index) => {
    const path = `run.pause.inputRequest.questions[${index}]`;
    assertRecord(question, path);
    rejectUnknownFields(question, INPUT_QUESTION_FIELDS, path);
    if (
      ![3, 4].includes(Object.keys(question).length) ||
      !Object.hasOwn(question, "id") ||
      !Object.hasOwn(question, "question") ||
      !Object.hasOwn(question, "options") ||
      !Array.isArray(question.options) ||
      question.options.length > MAX_INPUT_OPTIONS
    ) {
      fail(`${path} is invalid.`);
    }
    assertInputText(question.id, `${path}.id`, 256);
    assertInputText(question.question, `${path}.question`);
    question.options.forEach((option, optionIndex) =>
      assertInputText(option, `${path}.options[${optionIndex}]`),
    );
    if (Object.hasOwn(question, "rationale")) {
      assertInputText(question.rationale, `${path}.rationale`);
    }
  });

  if (hasResponse) {
    const response = pause.inputResponse;
    assertRecord(response, "run.pause.inputResponse");
    rejectUnknownFields(
      response,
      INPUT_RESPONSE_FIELDS,
      "run.pause.inputResponse",
    );
    if (
      Object.keys(response).length !== INPUT_RESPONSE_FIELDS.size ||
      response.requestId !== request.id ||
      typeof response.transcriptHash !== "string" ||
      !/^[a-f0-9]{64}$/u.test(response.transcriptHash)
    ) {
      fail("run.pause.inputResponse is invalid.");
    }
  }
  return pause;
}

function cloneJson(value, path, depth, ancestors, links) {
  if (value === null || typeof value === "boolean") {
    return value;
  }
  if (typeof value === "string") {
    if (value.length > MAX_STRING_LENGTH) {
      fail(`${path} exceeds the maximum string length.`);
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      fail(`${path} must contain only finite numbers.`);
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (typeof value !== "object" || value === undefined) {
    fail(`${path} must contain only JSON values.`);
  }
  if (depth >= MAX_JSON_DEPTH) {
    fail(`${path} exceeds the maximum nesting depth.`);
  }
  const source = links?.sources.get(value);
  if (ancestors.has(value) || (source !== undefined && ancestors.has(source))) {
    fail(`${path} must not contain circular references.`);
  }
  if (links?.originals.has(value)) {
    fail(`${path} must not reference a pause record.`);
  }

  ancestors.add(value);
  if (source !== undefined) ancestors.add(source);
  try {
    if (Array.isArray(value)) {
      if (value.length > MAX_COLLECTION_LENGTH) {
        fail(`${path} exceeds the maximum array length.`);
      }
      return Array.from({ length: value.length }, (_, index) => {
        if (!Object.hasOwn(value, index)) {
          fail(`${path} must not contain sparse arrays.`);
        }
        return cloneJson(
          value[index],
          `${path}[${index}]`,
          depth + 1,
          ancestors,
          links,
        );
      });
    }

    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      fail(`${path} must contain only plain objects.`);
    }

    const entries = Object.entries(value);
    if (entries.length > MAX_OBJECT_KEYS) {
      fail(`${path} exceeds the maximum object size.`);
    }

    return Object.fromEntries(
      entries.map(([key, entry]) => {
        if (
          key.length === 0 ||
          key.length > MAX_KEY_LENGTH ||
          key === "__proto__" ||
          key === "prototype" ||
          key === "constructor"
        ) {
          fail(`${path} contains an unsupported field name.`);
        }
        return [
          key,
          cloneJson(entry, `${path}.${key}`, depth + 1, ancestors, links),
        ];
      }),
    );
  } finally {
    ancestors.delete(value);
    if (source !== undefined) ancestors.delete(source);
  }
}

// Optional sources map prepared copies to the originals they replace.
function cloneRecord(value, path, sources) {
  assertRecord(value, path);
  const links = sources && {
    sources,
    originals: new WeakSet(sources.values()),
  };
  return cloneJson(value, path, 0, new WeakSet(), links);
}

function assertSerializedSize(value, path) {
  if (Buffer.byteLength(JSON.stringify(value)) > MAX_STATE_BYTES) {
    fail(`${path} exceeds ${MAX_STATE_BYTES} serialized bytes.`);
  }
}

function normalizeTimestamp(value, path) {
  if (
    typeof value !== "string" ||
    Number.isNaN(Date.parse(value)) ||
    new Date(value).toISOString() !== value
  ) {
    fail(`${path} must be an ISO 8601 timestamp.`);
  }

  return value;
}

function normalizeRuntimeCompatibility(value, run) {
  const { schemaVersion } = run;
  if (schemaVersion === LEGACY_RUN_STATE_SCHEMA_VERSION) {
    if (value !== undefined && value !== null) {
      fail(
        "Legacy run state must not declare runtime compatibility.",
        "ERR_RUNTIME_VERSION_SKEW",
      );
    }
    return null;
  }

  assertRecord(value, "run.runtimeCompatibility");
  rejectUnknownFields(
    value,
    RUNTIME_COMPATIBILITY_FIELDS,
    "run.runtimeCompatibility",
  );
  if (
    Object.keys(value).length !== RUNTIME_COMPATIBILITY_FIELDS.size ||
    !Number.isSafeInteger(value.runnerVersion) ||
    value.runnerVersion < 1 ||
    !Number.isSafeInteger(value.runStateVersion) ||
    value.runStateVersion < 1
  ) {
    fail("run.runtimeCompatibility is invalid.");
  }
  if (
    value.runnerVersion !== runRuntimeCompatibility(run).runnerVersion ||
    value.runStateVersion !== schemaVersion
  ) {
    fail(
      "Run state requires an incompatible Agent Runner runtime " +
        `(runner ${value.runnerVersion}, state ${value.runStateVersion}); ` +
        "use the Agent Runner version that created the run or a version " +
        "with an explicit migration.",
      "ERR_RUNTIME_VERSION_SKEW",
    );
  }

  return { ...value };
}

function normalizeClientAttributionSnapshot(value, fingerprint, schemaVersion) {
  if (schemaVersion < CLIENT_ATTRIBUTION_SCHEMA_VERSION) {
    if (value !== undefined || fingerprint !== undefined) {
      let legacyAttribution;
      try {
        legacyAttribution = normalizeClientAttribution(value);
      } catch {
        fail("Legacy run state cannot grant custom client attribution.");
      }
      if (
        fingerprint !==
          clientAttributionFingerprint(DEFAULT_CLIENT_ATTRIBUTION) ||
        legacyAttribution.name !== DEFAULT_CLIENT_ATTRIBUTION.name ||
        legacyAttribution.title !== DEFAULT_CLIENT_ATTRIBUTION.title
      ) {
        fail("Legacy run state cannot grant custom client attribution.");
      }
    }
    return {
      clientAttribution: DEFAULT_CLIENT_ATTRIBUTION,
      clientAttributionFingerprint: clientAttributionFingerprint(
        DEFAULT_CLIENT_ATTRIBUTION,
      ),
    };
  }
  let clientAttribution;
  try {
    clientAttribution = normalizeClientAttribution(value);
  } catch {
    fail("run.clientAttribution is invalid.");
  }
  if (
    typeof fingerprint !== "string" ||
    fingerprint !== clientAttributionFingerprint(clientAttribution)
  ) {
    fail("run.clientAttributionFingerprint is invalid.");
  }
  return { clientAttribution, clientAttributionFingerprint: fingerprint };
}

function decimalIdentity(value, path) {
  if (typeof value !== "string" || !/^(?:0|[1-9][0-9]*)$/u.test(value)) {
    fail(`${path} must be a decimal identity.`);
  }
  return value;
}

function normalizeProjectConfigurationProtection(value, state) {
  if ((value === undefined && state.schemaVersion < 6) || value === null) {
    return null;
  }
  assertRecord(value, "run.projectConfigurationProtection");
  const external = value.schemaVersion === 2;
  const fields = external
    ? EXTERNAL_CONFIGURATION_PROTECTION_FIELDS
    : PROJECT_CONFIGURATION_PROTECTION_FIELDS;
  const basePath = external ? value.infrastructureRoot : state.projectPath;
  rejectUnknownFields(value, fields, "run.projectConfigurationProtection");
  if (
    Object.keys(value).length !== fields.size ||
    ![1, 2].includes(value.schemaVersion) ||
    value.projectPath !== state.projectPath ||
    typeof value.path !== "string" ||
    !isAbsolute(value.path) ||
    resolve(value.path) !== value.path ||
    typeof value.relativePath !== "string" ||
    value.relativePath.length === 0 ||
    value.relativePath.includes("\\") ||
    typeof basePath !== "string" ||
    !isAbsolute(basePath) ||
    resolve(basePath) !== basePath ||
    resolve(basePath, value.relativePath) !== value.path ||
    relative(basePath, value.path).split(sep).join("/") !==
      value.relativePath ||
    typeof value.contentHash !== "string" ||
    !/^[a-f0-9]{64}$/u.test(value.contentHash)
  ) {
    fail("run.projectConfigurationProtection is invalid.");
  }
  if (external) {
    const within = (parent, child) => {
      const path = relative(parent, child);
      return (
        path === "" ||
        (!isAbsolute(path) && path !== ".." && !path.startsWith(`..${sep}`))
      );
    };
    if (
      UNSAFE_TEXT_PATTERN.test(basePath) ||
      within(basePath, state.projectPath) ||
      within(state.projectPath, basePath) ||
      !within(basePath, value.path) ||
      value.path === basePath
    ) {
      fail("run.projectConfigurationProtection.infrastructureRoot is invalid.");
    }
  }
  assertRecord(value.identity, "run.projectConfigurationProtection.identity");
  rejectUnknownFields(
    value.identity,
    FILE_IDENTITY_FIELDS,
    "run.projectConfigurationProtection.identity",
  );
  if (Object.keys(value.identity).length !== FILE_IDENTITY_FIELDS.size) {
    fail("run.projectConfigurationProtection.identity is invalid.");
  }
  const identity = Object.fromEntries(
    [...FILE_IDENTITY_FIELDS].map((field) => [
      field,
      decimalIdentity(
        value.identity[field],
        `run.projectConfigurationProtection.identity.${field}`,
      ),
    ]),
  );
  const ancestors = normalizeConfigurationAncestors(
    value.ancestors,
    value.path,
    external ? parse(value.path).root : state.projectPath,
    "run.projectConfigurationProtection.ancestors",
  );
  return {
    schemaVersion: value.schemaVersion,
    path: value.path,
    projectPath: value.projectPath,
    relativePath: value.relativePath,
    contentHash: value.contentHash,
    identity,
    ancestors,
    ...(external
      ? {
          infrastructureRoot: value.infrastructureRoot,
          projectAncestors: normalizeConfigurationAncestors(
            value.projectAncestors,
            resolve(state.projectPath, "binding"),
            parse(state.projectPath).root,
            "run.projectConfigurationProtection.projectAncestors",
          ),
        }
      : {}),
  };
}

function normalizeConfigurationAncestors(value, filePath, rootPath, fieldPath) {
  if (!Array.isArray(value) || value.length === 0) {
    fail(`${fieldPath} is invalid.`);
  }
  const expectedPaths = [];
  for (let current = dirname(filePath); ; current = dirname(current)) {
    expectedPaths.unshift(current);
    if (current === rootPath) break;
    if (current === dirname(current)) {
      fail(`${fieldPath} is invalid.`);
    }
  }
  if (value.length !== expectedPaths.length) {
    fail(`${fieldPath} is invalid.`);
  }
  return value.map((ancestor, index) => {
    const path = `${fieldPath}[${index}]`;
    assertRecord(ancestor, path);
    rejectUnknownFields(ancestor, ANCESTOR_IDENTITY_FIELDS, path);
    if (
      Object.keys(ancestor).length !== ANCESTOR_IDENTITY_FIELDS.size ||
      ancestor.path !== expectedPaths[index]
    ) {
      fail(`${path} is invalid.`);
    }
    return {
      path: ancestor.path,
      device: decimalIdentity(ancestor.device, `${path}.device`),
      inode: decimalIdentity(ancestor.inode, `${path}.inode`),
    };
  });
}

export function assertRunId(runId) {
  if (typeof runId !== "string" || !RUN_ID_PATTERN.test(runId)) {
    fail("Run ID is invalid.", "ERR_INVALID_RUN_ID");
  }

  return runId;
}

export function normalizeChildSession(value, path = "childSession") {
  assertRecord(value, path);
  rejectUnknownFields(value, CHILD_SESSION_FIELDS, path);

  return {
    role: assertIdentifier(value.role, `${path}.role`),
    sessionId: assertSessionReference(value.sessionId, `${path}.sessionId`),
    ...(value.contextKey === undefined
      ? {}
      : {
          contextKey: assertContextKey(value.contextKey, `${path}.contextKey`),
        }),
  };
}

function normalizeSessionLineage(value) {
  assertRecord(value, "run.sessionLineage");
  rejectUnknownFields(value, SESSION_LINEAGE_FIELDS, "run.sessionLineage");

  const source =
    value.source === null
      ? null
      : assertSessionReference(value.source, "run.sessionLineage.source");
  const sourceProfile =
    value.sourceProfile === undefined || value.sourceProfile === null
      ? null
      : assertIdentifier(
          value.sourceProfile,
          "run.sessionLineage.sourceProfile",
        );
  if (source === null && sourceProfile !== null) {
    fail("run.sessionLineage.sourceProfile requires a source session.");
  }
  if (!Array.isArray(value.children)) {
    fail("run.sessionLineage.children must be an array.");
  }
  if (value.children.length > MAX_COLLECTION_LENGTH) {
    fail("run.sessionLineage.children exceeds the maximum array length.");
  }

  const children = Array.from({ length: value.children.length }, (_, index) => {
    if (!Object.hasOwn(value.children, index)) {
      fail("run.sessionLineage.children must not be sparse.");
    }
    return normalizeChildSession(
      value.children[index],
      `run.sessionLineage.children[${index}]`,
    );
  });
  const sessionIds = new Set(children.map((child) => child.sessionId));
  if (sessionIds.size !== children.length) {
    fail("run.sessionLineage.children must contain unique session IDs.");
  }

  return { source, sourceProfile, children };
}

export function normalizeRoles(value, { allowMissingEffort = true } = {}) {
  assertRecord(value, "run.roles");
  const roles = cloneRecord(value, "run.roles");
  for (const [role, configuration] of Object.entries(roles)) {
    assertRecord(configuration, `run.roles.${role}`);
    if (allowMissingEffort && !Object.hasOwn(configuration, "effort")) {
      configuration.effort = "current";
    }
    if (
      !["current", "low", "medium", "high", "xhigh", "max"].includes(
        configuration.effort,
      )
    ) {
      fail(`run.roles.${role}.effort is invalid.`);
    }
    for (const field of ["profile", "model", "contextSize"]) {
      if (
        !Object.hasOwn(configuration, field) ||
        (field === "model" && configuration[field] === null)
      ) {
        configuration[field] = "current";
      }
    }
  }
  return roles;
}

function normalizeProviderPolicies(value, roles, schemaVersion) {
  if (schemaVersion < PROVIDER_POLICY_SCHEMA_VERSION) {
    if (value !== undefined) {
      fail("Legacy run state cannot contain provider policies.");
    }
    return Object.fromEntries(Object.keys(roles).map((role) => [role, null]));
  }
  assertRecord(value, "run.providerPolicies");
  const roleNames = Object.keys(roles);
  if (
    Object.keys(value).length !== roleNames.length ||
    roleNames.some((role) => !Object.hasOwn(value, role))
  ) {
    fail("run.providerPolicies must match the active roles.");
  }
  return Object.fromEntries(
    roleNames.map((role) => {
      const receipt = value[role];
      if (receipt === null) return [role, null];
      assertRecord(receipt, `run.providerPolicies.${role}`);
      if (
        Object.keys(receipt).length !== 3 ||
        receipt.schemaVersion !== 1 ||
        typeof receipt.fingerprint !== "string" ||
        !/^[a-f0-9]{64}$/u.test(receipt.fingerprint) ||
        !Array.isArray(receipt.supportedAccess) ||
        receipt.supportedAccess.length > PROVIDER_ACCESS_ORDER.length ||
        receipt.supportedAccess.some((access, index, values) => {
          const position = PROVIDER_ACCESS_ORDER.indexOf(access);
          return (
            position === -1 ||
            values.indexOf(access) !== index ||
            (index > 0 &&
              PROVIDER_ACCESS_ORDER.indexOf(values[index - 1]) >= position)
          );
        })
      ) {
        fail(`run.providerPolicies.${role} is invalid.`);
      }
      return [
        role,
        {
          schemaVersion: 1,
          fingerprint: receipt.fingerprint,
          supportedAccess: [...receipt.supportedAccess],
        },
      ];
    }),
  );
}

function normalizeActiveTurn(value, schemaVersion = RUN_STATE_SCHEMA_VERSION) {
  if (schemaVersion < ACTIVITY_RUN_STATE_SCHEMA_VERSION) {
    if (value !== undefined) {
      fail("Legacy run state must not declare an active turn.");
    }
    return null;
  }
  if (value === null) {
    return null;
  }

  assertRecord(value, "run.activeTurn");
  const keys = rejectUnknownFields(value, ACTIVE_TURN_FIELDS, "run.activeTurn");
  if (keys.length !== ACTIVE_TURN_FIELDS.size) {
    fail("run.activeTurn is invalid.");
  }
  // Each field is read through its checked descriptor, so an earlier getter
  // cannot hide a later field after the key snapshot.
  const read = (key) =>
    assertIdentifier(
      readVisibleField(value, key, "run.activeTurn is invalid.").value,
      `run.activeTurn.${key}`,
    );
  return { role: read("role"), phase: read("phase") };
}

export function normalizeStopRequest(value, state) {
  if (value === undefined && state.schemaVersion < 4) return null;
  if (value === null) return null;
  if (state.schemaVersion < 4)
    fail("Legacy state cannot contain a stop request.");
  assertRecord(value, "run.stopRequest");
  const legacy = !Object.hasOwn(value, "timing");
  if (
    legacy &&
    ["effectiveTiming", "targetBoundary", "settlement", "identityVersion"].some(
      (field) => Object.hasOwn(value, field),
    )
  )
    fail("Partial stop timing is invalid.");
  if (legacy) {
    value = {
      ...value,
      timing: "immediate",
      effectiveTiming: "immediate",
      targetBoundary: null,
      settlement: null,
      identityVersion: 1,
    };
  }
  const fields = new Set([
    "requestId",
    "kind",
    "expectedRevision",
    "acceptedRevision",
    "requestedAt",
    "checkpoint",
    "reconciledRevision",
    "timing",
    "effectiveTiming",
    "targetBoundary",
    "settlement",
    "identityVersion",
  ]);
  rejectUnknownFields(value, fields, "run.stopRequest");
  if (
    Object.keys(value).length !== fields.size ||
    !validStopTiming(value) ||
    ![1, 2].includes(value.identityVersion) ||
    (state.schemaVersion < 7 && value.identityVersion !== 1) ||
    (value.identityVersion === 1 &&
      (value.timing !== "immediate" || value.settlement !== null)) ||
    (value.settlement !== null &&
      (!validStopSettlement(value.settlement) ||
        value.reconciledRevision === null)) ||
    (value.identityVersion === 2 &&
      value.reconciledRevision !== null &&
      value.settlement === null) ||
    !["pause_requested", "cancel_requested"].includes(value.kind) ||
    !Number.isSafeInteger(value.expectedRevision) ||
    value.expectedRevision < 1 ||
    !Number.isSafeInteger(value.acceptedRevision) ||
    value.acceptedRevision <= value.expectedRevision ||
    value.acceptedRevision > state.revision ||
    (value.reconciledRevision !== null &&
      (!Number.isSafeInteger(value.reconciledRevision) ||
        value.reconciledRevision <= value.acceptedRevision ||
        value.reconciledRevision > state.revision))
  ) {
    fail("run.stopRequest is invalid.");
  }
  assertContextKey(value.requestId, "run.stopRequest.requestId");
  normalizeTimestamp(value.requestedAt, "run.stopRequest.requestedAt");
  if (
    value.requestedAt < state.createdAt ||
    value.requestedAt > state.updatedAt
  )
    fail("Stop request timestamp is invalid.");
  if (
    value.kind === "cancel_requested" &&
    value.reconciledRevision !== null &&
    state.pipelineState?.workflowState !== "CANCELED"
  )
    fail("Reconciled cancellation must remain terminal.");
  const checkpoint = value.checkpoint;
  assertRecord(checkpoint, "run.stopRequest.checkpoint");
  rejectUnknownFields(
    checkpoint,
    new Set(["revision", "workflowState", "activeTurn", "resumeAction"]),
    "run.stopRequest.checkpoint",
  );
  if (
    Object.keys(checkpoint).length !== 4 ||
    !Number.isSafeInteger(checkpoint.revision) ||
    checkpoint.revision < 1 ||
    checkpoint.revision > value.expectedRevision ||
    typeof checkpoint.workflowState !== "string" ||
    !/^[A-Z][A-Z_]{0,63}$/u.test(checkpoint.workflowState) ||
    checkpoint.resumeAction !== null
  )
    fail("Stop checkpoint is invalid.");
  return {
    ...value,
    checkpoint: {
      ...checkpoint,
      activeTurn: normalizeActiveTurn(checkpoint.activeTurn),
    },
  };
}

export function isBootId(value) {
  return typeof value === "string" && BOOT_ID_PATTERN.test(value);
}

export function validateProcessIdentity(value) {
  if (value === null) return null;
  if (
    value === undefined ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== 2 ||
    !isBootId(value.bootId) ||
    typeof value.startTicks !== "string" ||
    !/^(?:0|[1-9][0-9]{0,31})$/u.test(value.startTicks)
  ) {
    throw new RunStoreError("Process identity is invalid.", {
      code: "ERR_INVALID_PROCESS_IDENTITY",
    });
  }
  return { bootId: value.bootId, startTicks: value.startTicks };
}

function normalizeProcessAncestryBaseline(value, processIdentity) {
  if (value === null) return null;
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    value.length > MAX_PROCESS_ANCESTRY_BASELINE_ENTRIES ||
    processIdentity === null
  ) {
    fail("Run execution process ancestry baseline is invalid.");
  }
  let previousPid = 0;
  return value.map((entry, index) => {
    const path = `run.executionProcess.ancestryBaseline[${index}]`;
    assertRecord(entry, path);
    rejectUnknownFields(entry, new Set(["bootId", "pid", "startTicks"]), path);
    if (
      Object.keys(entry).length !== 3 ||
      entry.bootId !== processIdentity.bootId ||
      !Number.isSafeInteger(entry.pid) ||
      entry.pid <= previousPid ||
      typeof entry.startTicks !== "string" ||
      !/^(?:0|[1-9][0-9]{0,31})$/u.test(entry.startTicks)
    ) {
      fail(`${path} is invalid.`);
    }
    previousPid = entry.pid;
    return {
      bootId: entry.bootId,
      pid: entry.pid,
      startTicks: entry.startTicks,
    };
  });
}

export function normalizeExecutionProcess(
  value,
  schemaVersion = RUN_STATE_SCHEMA_VERSION,
) {
  if ((value === undefined && schemaVersion < 5) || value === null) return null;
  assertRecord(value, "run.executionProcess");
  const fields = ["pid", "hostname", "processIdentity", "namespaceId"];
  if (schemaVersion >= 11) fields.push("launchCutoff");
  if (schemaVersion >= 12) fields.push("ancestryBaseline");
  if (schemaVersion >= 14) fields.push("controlGroup");
  rejectUnknownFields(value, new Set(fields), "run.executionProcess");
  if (
    schemaVersion < 5 ||
    (schemaVersion < 11
      ? ![3, 4].includes(Object.keys(value).length)
      : Object.keys(value).length !== fields.length) ||
    (value.namespaceId != null &&
      (typeof value.namespaceId !== "string" ||
        !/^pid:\[\d{1,20}\]$/u.test(value.namespaceId))) ||
    !Number.isSafeInteger(value.pid) ||
    value.pid < 1 ||
    typeof value.hostname !== "string" ||
    value.hostname.length < 1 ||
    value.hostname.length > 255 ||
    UNSAFE_TEXT_PATTERN.test(value.hostname)
  )
    fail("Run execution process is invalid.");
  const processIdentity = validateProcessIdentity(value.processIdentity);
  const launchCutoff =
    schemaVersion < 11
      ? processIdentity === null
        ? null
        : { ...processIdentity }
      : validateProcessIdentity(value.launchCutoff);
  if (
    (processIdentity === null) !== (launchCutoff === null) ||
    (processIdentity !== null &&
      (processIdentity.bootId !== launchCutoff.bootId ||
        processIdentity.startTicks !== launchCutoff.startTicks))
  ) {
    fail("Run execution process launch cutoff is invalid.");
  }
  const ancestryBaseline =
    schemaVersion < 12
      ? null
      : normalizeProcessAncestryBaseline(
          value.ancestryBaseline,
          processIdentity,
        );
  const controlGroup = schemaVersion < 14 ? null : value.controlGroup;
  if (
    controlGroup !== null &&
    (typeof controlGroup !== "string" || !/^[a-f0-9]{64}$/u.test(controlGroup))
  ) {
    fail("Run execution process control group is invalid.");
  }
  return {
    pid: value.pid,
    hostname: value.hostname,
    processIdentity,
    namespaceId: value.namespaceId ?? null,
    launchCutoff,
    ancestryBaseline,
    controlGroup,
  };
}

export function preparationHeader(reservation) {
  return {
    runId: reservation.owner.runId,
    id: reservation.id,
    revision: reservation.revision,
    digest: reservation.digest,
  };
}

export function normalizePreparationCustody(records, reservation) {
  const invalid = () =>
    fail(
      "Preparation custody is invalid.",
      "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
      createOwnershipDiagnostic("state-custody"),
    );
  if (!Array.isArray(records) || records.length < 1 || records.length > 16)
    invalid();
  let previous = null;
  let process = null;
  let admitted = null;
  let retired = false;
  let stopRevision = reservation.revision;
  const stopIds = new Set();
  let denied =
    reservation.stopRequest?.reconciledRevision === null &&
    (reservation.stopRequest.effectiveTiming !== "after-current-commit" ||
      !isDeepStrictEqual(
        reservation.stopRequest.targetBoundary,
        reservation.targetBoundary,
      ));
  for (const record of records) {
    assertRecord(record, "preparation custody record");
    const line = JSON.stringify(record);
    if (
      Object.keys(record).length !== 3 ||
      record.previous !== previous ||
      !Object.hasOwn(record, "value")
    )
      invalid();
    const { kind, value } = record;
    if (previous === null) {
      if (
        kind !== "reserved" ||
        !isDeepStrictEqual(value, preparationHeader(reservation))
      )
        invalid();
    } else if (kind === "attached") {
      if (process !== null || admitted !== null || retired) invalid();
      process = normalizeExecutionProcess(value);
      if (
        process === null ||
        process.processIdentity === null ||
        process.namespaceId === null ||
        !isDeepStrictEqual(process, value)
      )
        invalid();
    } else if (kind === "admitted") {
      if (
        process === null ||
        admitted !== null ||
        retired ||
        typeof value !== "boolean" ||
        (value && denied)
      )
        invalid();
      admitted = value;
    } else if (kind === "stop") {
      assertRecord(value, "preparation stop disposition");
      if (
        retired ||
        value.reservationId !== reservation.id ||
        Object.keys(value).length !== 7 ||
        !/^[a-f0-9]{64}$/u.test(value.requestId) ||
        !Number.isSafeInteger(value.expectedRevision) ||
        value.expectedRevision < 1 ||
        !Number.isSafeInteger(value.acceptedRevision) ||
        value.acceptedRevision <= value.expectedRevision ||
        value.acceptedRevision <= stopRevision ||
        stopIds.has(value.requestId) ||
        !["pause_requested", "cancel_requested"].includes(value.kind) ||
        !(value.effectiveTiming === "immediate"
          ? value.targetBoundary === null
          : value.effectiveTiming === "after-current-commit" &&
            validStopBoundary(value.targetBoundary))
      )
        invalid();
      stopRevision = value.acceptedRevision;
      stopIds.add(value.requestId);
      denied ||=
        value.effectiveTiming !== "after-current-commit" ||
        !isDeepStrictEqual(value.targetBoundary, reservation.targetBoundary);
    } else if (kind === "revoked") {
      if (value !== null || retired) invalid();
      denied = true;
    } else if (kind === "no-launch") {
      if (retired || process !== null || value !== null) invalid();
      retired = true;
    } else if (kind === "retired") {
      if (retired || value !== null || process === null) invalid();
      retired = true;
    } else invalid();
    previous = createHash("sha256").update(line).digest("hex");
  }
  return { records, endpoint: previous, process, admitted, retired, denied };
}

function normalizePreparation(value, state) {
  if ((value === undefined && state.schemaVersion < 22) || value === null)
    return null;
  assertRecord(value, "run.preparation");
  const fields = new Set([
    "id",
    "revision",
    "owner",
    "certificate",
    "bindings",
    "resource",
    "targetBoundary",
    "stopRequest",
    "settlement",
    "digest",
  ]);
  rejectUnknownFields(value, fields, "run.preparation");
  assertRunId(value.id);
  assertRecord(value.owner, "preparation.owner");
  assertRunId(value.owner.token);
  assertRecord(value.certificate, "preparation.certificate");
  assertRecord(value.bindings, "preparation.bindings");
  for (const [name, keys] of [
    [
      "owner",
      [
        "schemaVersion",
        "runId",
        "token",
        "pid",
        "hostname",
        "processIdentity",
        "acquiredAt",
      ],
    ],
    [
      "bindings",
      [
        "commandIdentity",
        "commandFingerprint",
        "configurationFingerprint",
        "contentFingerprint",
        "inputFingerprint",
      ],
    ],
    [
      "certificate",
      ["runId", "firstRevision", "lastRevision", "directory", "bindings"],
    ],
  ]) {
    rejectUnknownFields(value[name], new Set(keys), `preparation.${name}`);
    if (Object.keys(value[name]).length !== keys.length)
      fail("Preparation authority is incomplete.");
  }
  if (
    state.schemaVersion < 22 ||
    Object.keys(value).length !== fields.size ||
    !Number.isSafeInteger(value.revision) ||
    value.revision < 2 ||
    value.revision > state.revision ||
    value.certificate.runId !== state.runId ||
    value.certificate.firstRevision !== 1 ||
    value.certificate.lastRevision !== value.revision - 1 ||
    !Array.isArray(value.certificate.bindings) ||
    value.certificate.bindings.length < 1 ||
    value.certificate.bindings.length > 1024 ||
    value.owner.runId !== state.runId ||
    value.owner.schemaVersion !== 2 ||
    typeof value.owner.hostname !== "string" ||
    value.owner.hostname.length < 1 ||
    value.owner.hostname.length > 255 ||
    UNSAFE_TEXT_PATTERN.test(value.owner.hostname) ||
    !Number.isSafeInteger(value.owner.pid) ||
    value.owner.pid < 1 ||
    validateProcessIdentity(value.owner.processIdentity) === null ||
    !(
      value.targetBoundary === null || validStopBoundary(value.targetBoundary)
    ) ||
    !Object.hasOwn(value, "stopRequest") ||
    (value.settlement !== null &&
      (!Array.isArray(value.settlement.records) ||
        value.settlement.records.length > 16 ||
        !/^[a-f0-9]{64}$/u.test(value.settlement.endpoint)))
  )
    fail("Preparation reservation is invalid.");
  normalizeTimestamp(value.owner.acquiredAt, "preparation.owner.acquiredAt");
  normalizeExecutionResource(value.resource);
  normalizeStopRequest(value.stopRequest, {
    ...state,
    revision: value.revision - 1,
  });
  for (const key of [
    "commandIdentity",
    "commandFingerprint",
    "configurationFingerprint",
    "contentFingerprint",
    "inputFingerprint",
  ])
    if (!/^[a-f0-9]{64}$/u.test(value.bindings[key]))
      fail("Preparation bindings are invalid.");
  const { digest, settlement, ...authority } = value;
  if (
    digest !==
    createHash("sha256").update(JSON.stringify(authority)).digest("hex")
  )
    fail("Preparation authority digest is invalid.");
  if (settlement !== null) {
    const facts = normalizePreparationCustody(settlement.records, value);
    if (
      Object.keys(settlement).length !== 2 ||
      !facts.retired ||
      facts.endpoint !== settlement.endpoint
    )
      fail("Preparation settlement is invalid.");
  }
  return cloneRecord(value, "run.preparation");
}

function normalizeExecutionResourceProvenance(value, allocationClaim) {
  assertRecord(value, "resource.provenance");
  const keys = Reflect.ownKeys(value);
  const fields = allocationClaim
    ? ["bootId", "fileSystem"]
    : ["bootId", "fileSystem", "attemptId", "turnStartRevision"];
  if (
    keys.length !== fields.length ||
    fields.some((field) => !keys.includes(field))
  )
    fail("Resource provenance is invalid.");

  const { bootId, fileSystem } = value;
  if (!isBootId(bootId) || fileSystem !== "tmpfs")
    fail("Resource provenance is invalid.");
  if (allocationClaim) return { bootId, fileSystem };

  const { attemptId, turnStartRevision } = value;
  if (
    !Number.isSafeInteger(attemptId) ||
    attemptId < 1 ||
    !Number.isSafeInteger(turnStartRevision) ||
    turnStartRevision < 1
  )
    fail("Resource provenance attempt binding is invalid.");
  return { bootId, fileSystem, attemptId, turnStartRevision };
}

export function normalizeExecutionResource(
  resource,
  schemaVersion = RUN_STATE_SCHEMA_VERSION,
  { allocationClaim = false } = {},
) {
  if (resource === null || (resource === undefined && schemaVersion < 9))
    return null;
  if (schemaVersion < 9) fail("Legacy runs cannot grant storage ownership.");
  assertRecord(resource, "run.executionResource");
  const hasProvenance = Object.hasOwn(resource, "provenance");
  // Capture the claim reference and its enclosing fields before validation.
  const value = hasProvenance ? { ...resource } : resource;
  if (!hasProvenance && value.commandIdentity === CODEX_STORAGE_IDENTITY)
    return normalizeStorageCustody(value, schemaVersion);
  const fields = [
    "id",
    "hostname",
    "commandIdentity",
    "phase",
    "root",
    "directory",
    ...(value.phase === "acquiring" ? ["owner"] : []),
    ...(schemaVersion >= 35 &&
    value.commandIdentity === CLAUDE_STORAGE_IDENTITY &&
    hasProvenance
      ? ["provenance"]
      : []),
  ];
  if (
    (hasProvenance ? Reflect.ownKeys(resource) : Object.keys(value)).length !==
      fields.length ||
    fields.some((key) => !Object.hasOwn(value, key)) ||
    typeof value.id !== "string" ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
      value.id,
    ) ||
    typeof value.hostname !== "string" ||
    value.hostname.length < 1 ||
    value.hostname.length > 255 ||
    UNSAFE_TEXT_PATTERN.test(value.hostname) ||
    typeof value.commandIdentity !== "string" ||
    !/^[a-f0-9]{64}$/u.test(value.commandIdentity) ||
    !["allocating", "allocated", "acquiring"].includes(value.phase)
  )
    fail("Run execution resource is invalid.");
  if (hasProvenance)
    value.provenance = normalizeExecutionResourceProvenance(
      value.provenance,
      allocationClaim,
    );
  if (value.phase === "acquiring") {
    if (schemaVersion < 10)
      fail("Legacy runs cannot grant acquisition ownership.");
    assertRecord(value.owner, "resource.owner");
    if (
      Object.keys(value.owner).length !== 2 ||
      !Number.isSafeInteger(value.owner.pid) ||
      value.owner.pid < 1 ||
      validateProcessIdentity(value.owner.processIdentity) === null
    )
      fail("Resource acquisition owner is invalid.");
  }
  assertRecord(value.root, "resource.root");
  if (
    Object.keys(value.root).length !== 3 ||
    typeof value.root.path !== "string" ||
    !isAbsolute(value.root.path) ||
    resolve(value.root.path) !== value.root.path
  )
    fail("Resource root is invalid.");
  for (const identity of [
    value.root,
    ...(value.phase !== "allocating" ? [value.directory] : []),
  ]) {
    assertRecord(identity, "resource.identity");
    if (
      typeof identity.device !== "string" ||
      typeof identity.inode !== "string" ||
      !/^\d{1,32}$/u.test(identity.device) ||
      !/^\d{1,32}$/u.test(identity.inode)
    )
      fail("Resource identity is invalid.");
  }
  if (
    value.phase === "allocating"
      ? value.directory !== null
      : Object.keys(value.directory).length !== 2
  )
    fail("Resource allocation identity is invalid.");
  return structuredClone(value);
}

export function normalizeDirectoryPolicy(policy, run) {
  const paths = [
    "inputPaths",
    "sourcePaths",
    "outputPaths",
    "configurationPaths",
    "artifactPaths",
    "infrastructurePaths",
  ];
  const optional = ["inspectionPaths", "inspectionFilesOnly", "excludePaths"];
  const canonical = (path) =>
    typeof path === "string" &&
    isAbsolute(path) &&
    resolve(path) === path &&
    path !== sep &&
    !/[\0\r\n]/u.test(path);
  assertRecord(policy, "workspace policy");
  rejectUnknownFields(
    policy,
    new Set([
      "kind",
      "workspacePath",
      "taskPath",
      "stateRoot",
      ...paths,
      ...optional,
    ]),
    "workspace policy",
  );
  if (
    (run.schemaVersion < 25 &&
      optional.some((name) => Object.hasOwn(policy, name))) ||
    policy.kind !== "directory" ||
    policy.workspacePath !== run.projectPath ||
    policy.taskPath !== run.taskPath ||
    !canonical(policy.stateRoot) ||
    paths.some(
      (name) =>
        !Array.isArray(policy[name]) ||
        policy[name].length > 256 ||
        policy[name].some((path) => !canonical(path)) ||
        new Set(policy[name]).size !== policy[name].length,
    ) ||
    (Object.hasOwn(policy, "inspectionPaths") &&
      (!Array.isArray(policy.inspectionPaths) ||
        policy.inspectionPaths.length > 10_000 ||
        policy.inspectionPaths.some(
          (path) =>
            !canonical(path) ||
            (path !== run.projectPath &&
              !path.startsWith(`${run.projectPath}${sep}`)),
        ) ||
        new Set(policy.inspectionPaths).size !==
          policy.inspectionPaths.length)) ||
    (Object.hasOwn(policy, "inspectionFilesOnly") &&
      (typeof policy.inspectionFilesOnly !== "boolean" ||
        !Object.hasOwn(policy, "inspectionPaths"))) ||
    (Object.hasOwn(policy, "excludePaths") &&
      (!Array.isArray(policy.excludePaths) ||
        policy.excludePaths.length > 256 ||
        policy.excludePaths.some(
          (path) =>
            typeof path !== "string" ||
            path.length === 0 ||
            isAbsolute(path) ||
            path.split(sep).some((part) => ["", ".", ".."].includes(part)) ||
            /[\0\r\n]/u.test(path),
        ) ||
        new Set(policy.excludePaths).size !== policy.excludePaths.length))
  )
    fail("Directory workspace policy is invalid.");
  return structuredClone(policy);
}

function normalizeWorkspace(value, run) {
  if (value == null) return null; // Legacy runs retain Git semantics, never new authority.
  assertRecord(value, "run.workspace");
  const fields = new Set([
    "schemaVersion",
    "kind",
    "lease",
    "leasePath",
    "policy",
    "bindingFingerprint",
    "protectedFingerprint",
    "ancestorBindings",
    "absentInputPaths",
    "retrievalPermissions",
    ...(Object.hasOwn(value, "sourceSelection") ? ["sourceSelection"] : []),
  ]);
  rejectUnknownFields(value, fields, "run.workspace");
  const canonical = (path) =>
    typeof path === "string" &&
    isAbsolute(path) &&
    resolve(path) === path &&
    path !== sep &&
    !/[\0\r\n]/u.test(path);
  const contains = (root, path) => {
    const name = relative(root, path);
    return (
      name === "" ||
      (!isAbsolute(name) && name !== ".." && !name.startsWith(`..${sep}`))
    );
  };
  if (
    run.schemaVersion < 24 ||
    Object.keys(value).length !== fields.size ||
    value.schemaVersion !== 1 ||
    !["git", "directory"].includes(value.kind) ||
    !["none", "exclusive"].includes(value.lease) ||
    !canonical(value.leasePath) ||
    !contains(value.leasePath, run.projectPath) ||
    !Array.isArray(value.ancestorBindings) ||
    !Array.isArray(value.absentInputPaths) ||
    value.absentInputPaths.length > 256 ||
    value.absentInputPaths.some(
      (path, index) =>
        !canonical(path) ||
        path === run.taskPath ||
        !contains(run.taskPath, path) ||
        (index > 0 && value.absentInputPaths[index - 1] >= path),
    ) ||
    value.ancestorBindings.length > 4096 ||
    value.ancestorBindings.some(
      (entry, index) =>
        !isRecord(entry) ||
        Object.keys(entry).sort().join() !== "device,inode,mode,path" ||
        (!canonical(entry.path) && entry.path !== sep) ||
        [entry.device, entry.inode, entry.mode].some(
          (field) => typeof field !== "string" || !/^[0-9]+$/u.test(field),
        ) ||
        (index > 0 && value.ancestorBindings[index - 1].path >= entry.path),
    ) ||
    !Array.isArray(value.retrievalPermissions) ||
    value.retrievalPermissions.length !== 0
  )
    fail("run.workspace is invalid.");
  if (value.kind === "git") {
    if (
      Object.hasOwn(value, "sourceSelection") ||
      value.leasePath !== run.projectPath ||
      value.policy !== null ||
      value.bindingFingerprint !== null ||
      value.protectedFingerprint !== null ||
      value.ancestorBindings.length !== 0 ||
      value.absentInputPaths.length !== 0
    )
      fail("Git workspace binding is invalid.");
  } else {
    normalizeDirectoryPolicy(value.policy, run);
    normalizeSourceSelection(value.sourceSelection, value.policy, run);
    if (
      value.lease !== "exclusive" ||
      [value.bindingFingerprint, value.protectedFingerprint].some(
        (entry) => typeof entry !== "string" || !/^[a-f0-9]{64}$/u.test(entry),
      )
    )
      fail("Directory workspace binding is invalid.");
  }
  return structuredClone(value);
}

function normalizeSourceSelection(value, policy, run, pending = false) {
  if (value === undefined) return;
  if (
    run.schemaVersion < 26 ||
    !isRecord(value) ||
    Object.keys(value).sort().join() !== "fingerprint,kind" ||
    value.kind !== "git" ||
    (value.fingerprint === null
      ? !pending ||
        ["inspectionPaths", "inspectionFilesOnly", "excludePaths"].some(
          (name) => Object.hasOwn(policy, name),
        )
      : typeof value.fingerprint !== "string" ||
        !/^[a-f0-9]{64}$/u.test(value.fingerprint) ||
        !Array.isArray(policy.inspectionPaths) ||
        policy.inspectionFilesOnly !== true ||
        (policy.excludePaths?.length ?? 0) !== 0)
  )
    fail("Frozen Git source selection is invalid.");
}

// Pausing changes only the workflow state, never the admitted configuration,
// inputs, counters, sessions or settings used to reconstruct capture.
export function workspacePreparationInputFingerprint(run) {
  const { workflowState, ...pipelineState } = run.pipelineState;
  return createHash("sha256")
    .update(
      JSON.stringify({
        roles: run.roles,
        hashes: run.hashes,
        counters: run.counters,
        protection: run.projectConfigurationProtection,
        sessionLineage: run.sessionLineage,
        pipelineState,
      }),
    )
    .digest("hex");
}

export function normalizeWorkspacePreparation(value, run) {
  if (value === null || (value === undefined && run.schemaVersion < 25))
    return null;
  const canonical = (path) =>
    typeof path === "string" &&
    path.length <= 4096 &&
    isAbsolute(path) &&
    resolve(path) === path &&
    !/[\0\r\n]/u.test(path);
  const exact = (value, keys) =>
    value &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).sort().join() === keys;
  const sha = (value) =>
    typeof value === "string" && /^[a-f0-9]{64}$/u.test(value);
  const validIdentity = (value, file = false) =>
    exact(
      value,
      file
        ? "changedNs,device,inode,mode,modifiedNs,size"
        : "device,inode,mode",
    ) &&
    Object.values(value).every(
      (part) => typeof part === "string" && /^\d{1,32}$/u.test(part),
    );
  const invalid = () =>
    fail(
      "Frozen workspace preparation is invalid or changed.",
      "ERR_WORKSPACE_PREPARATION_CHANGED",
    );
  if (
    !exact(
      value,
      `inputFingerprint,inputs,leasePath,policy,rootBindings,schemaVersion${Object.hasOwn(value ?? {}, "sourceSelection") ? ",sourceSelection" : ""}`,
    ) ||
    run.schemaVersion < 25 ||
    value.schemaVersion !== 1 ||
    run.workspace != null ||
    run.activeTurn != null ||
    run.preparation != null ||
    run.executionProcess != null ||
    run.executionResource != null ||
    run.observations != null ||
    run.inactivityRecovery != null ||
    run.availabilityRetry != null ||
    run.preservationRecords?.length > 0 ||
    Object.values(run.providerPolicies ?? {}).some(
      (receipt) => receipt !== null,
    ) ||
    run.sessionLineage.children.length !== 0 ||
    !["CLARIFY", "WAITING_FOR_USER", "CANCELED"].includes(
      run.pipelineState.workflowState,
    ) ||
    !canonical(value.leasePath) ||
    (value.leasePath !== run.projectPath &&
      !run.projectPath.startsWith(`${value.leasePath}${sep}`)) ||
    !Array.isArray(value.rootBindings) ||
    value.rootBindings.length > 4096 ||
    value.rootBindings.some(
      (entry, index) =>
        !exact(entry, "device,inode,mode,path") ||
        !canonical(entry.path) ||
        !validIdentity((({ path, ...rest }) => rest)(entry)) ||
        (index > 0 && value.rootBindings[index - 1].path >= entry.path),
    ) ||
    !Array.isArray(value.inputs) ||
    value.inputs.length > 256 ||
    value.inputs.some(
      (entry, index) =>
        !exact(entry, "contentHash,identity,path") ||
        !canonical(entry.path) ||
        (entry.contentHash === null
          ? entry.identity !== null
          : !sha(entry.contentHash) || !validIdentity(entry.identity, true)) ||
        (index > 0 && value.inputs[index - 1].path >= entry.path),
    ) ||
    value.inputFingerprint !== workspacePreparationInputFingerprint(run) ||
    Buffer.byteLength(JSON.stringify(value)) > MAX_WORKSPACE_PREPARATION_BYTES
  )
    invalid();
  normalizeDirectoryPolicy(value.policy, run);
  normalizeSourceSelection(value.sourceSelection, value.policy, run, true);
  const configuration = run.projectConfigurationProtection;
  const roots = new Set(value.rootBindings.map(({ path }) => path));
  if (
    value.inputs.some(
      ({ path, contentHash }) =>
        !(
          path.startsWith(`${run.taskPath}${sep}`) ||
          (contentHash !== null &&
            [
              ...value.policy.inputPaths,
              ...value.policy.configurationPaths,
            ].includes(path))
        ),
    ) ||
    (configuration != null &&
      !value.inputs.some(
        ({ path, contentHash }) =>
          path === configuration.path &&
          contentHash === configuration.contentHash,
      )) ||
    value.rootBindings.some(
      ({ path }) => path !== sep && !roots.has(dirname(path)),
    ) ||
    [
      run.projectPath,
      run.taskPath,
      value.policy.stateRoot,
      value.leasePath,
      ...value.inputs.map(({ path }) => dirname(path)),
    ].some((path) => !roots.has(path))
  )
    invalid();
  return structuredClone(value);
}

export function normalizeRunState(value, expectedRunId) {
  assertRecord(value, "run");
  rejectUnknownFields(value, STATE_FIELDS, "run");

  if (!Number.isSafeInteger(value.schemaVersion) || value.schemaVersion < 1) {
    fail("run.schemaVersion must be a positive safe integer.");
  }
  if (!SUPPORTED_RUN_STATE_SCHEMA_VERSIONS.has(value.schemaVersion)) {
    fail(
      `Unsupported run.schemaVersion: ${String(value.schemaVersion)}; ` +
        "use the Agent Runner version that created the run or a version " +
        "with an explicit migration.",
      "ERR_RUNTIME_VERSION_SKEW",
    );
  }
  if (!Number.isSafeInteger(value.revision) || value.revision < 1) {
    fail("run.revision must be a positive safe integer.");
  }

  const runId = assertRunId(value.runId);
  if (expectedRunId !== undefined && runId !== expectedRunId) {
    fail("Run ID does not match its state directory.");
  }
  const pipelineId = assertIdentifier(value.pipelineId, "run.pipelineId");
  if (
    !Number.isSafeInteger(value.pipelineStateVersion) ||
    value.pipelineStateVersion < 1
  ) {
    fail("run.pipelineStateVersion must be a positive safe integer.");
  }
  if (pipelineId === "plan-execution" && value.pipelineStateVersion === 48) {
    fail(
      "Plan-execution state version 48 is reserved and cannot be loaded.",
      "ERR_RUNTIME_VERSION_SKEW",
    );
  }
  if (
    pipelineId === "plan-execution" &&
    value.pipelineStateVersion >= 53 &&
    value.schemaVersion < 35
  ) {
    fail(
      "Execution state 53 or later requires envelope 35 or later.",
      "ERR_RUNTIME_VERSION_SKEW",
    );
  }
  if (usesScopedFindingEvidence(value) && value.schemaVersion < 34) {
    fail(
      "Execution state 50 or later requires envelope 34 or later.",
      "ERR_RUNTIME_VERSION_SKEW",
    );
  }
  for (const [field, path] of [
    [value.projectPath, "run.projectPath"],
    [value.taskPath, "run.taskPath"],
  ]) {
    if (
      typeof field !== "string" ||
      !isAbsolute(field) ||
      resolve(field) !== field
    ) {
      fail(`${path} must be an absolute canonical path.`);
    }
  }

  const pause = value.pause === null ? null : normalizePause(value.pause);
  const operatorResume = pause?.operatorResume;
  const checkpointPause = operatorResume?.pause ?? pause;
  if (
    pipelineId !== "plan-execution" &&
    [pause, checkpointPause].some((item) =>
      Object.hasOwn(item ?? {}, "reviewControlRefusal"),
    )
  )
    fail("Reviewer control refusal requires the plan-execution pipeline.");
  if (
    Object.hasOwn(pause ?? {}, "ownershipDiagnostic") ||
    Object.hasOwn(checkpointPause ?? {}, "ownershipDiagnostic")
  ) {
    if (
      (operatorResume !== undefined &&
        (Object.hasOwn(pause, "ownershipDiagnostic") ||
          operatorResume.activeTurn !== null ||
          value.activeTurn !== null ||
          pause.resumeAction !== null ||
          value.pipelineState?.workflowState !==
            (pause.reason === "operator_canceled"
              ? "CANCELED"
              : "WAITING_FOR_USER"))) ||
      pipelineId !== "plan-execution" ||
      value.pipelineStateVersion < 51 ||
      value.pipelineState?.planKind !== "commit" ||
      (operatorResume?.workflowState ?? value.pipelineState.workflowState) !==
        "FAILED" ||
      value.pipelineState.pendingCommit !== null ||
      checkpointPause.reason !== "internal_failure" ||
      typeof checkpointPause.code !== "string" ||
      !/^[A-Z0-9_]{1,64}$/u.test(checkpointPause.code) ||
      Object.keys(checkpointPause).length !== 3
    )
      fail(INVALID_TERMINAL_OWNERSHIP_DIAGNOSTIC);
  }
  if (
    checkpointPause?.reason === "audit_report_identity_conflict" &&
    (pipelineId !== "audit" ||
      value.schemaVersion < 31 ||
      value.pipelineStateVersion < 12)
  )
    fail(
      "Audit identity conflict requires envelope 31 and audit state 12 or later.",
    );
  if (
    Object.hasOwn(checkpointPause ?? {}, "proposalFingerprint") &&
    (pipelineId !== "plan-execution" ||
      value.schemaVersion < 33 ||
      value.pipelineStateVersion < 49)
  )
    fail(
      "A fingerprint-bound replacement repair pause requires envelope 33 and execution state 49 or later.",
    );
  if (
    !CAPABILITY_DIAGNOSTIC_PIPELINES.has(pipelineId) &&
    [pause, pause?.operatorResume?.pause].some((item) =>
      Object.hasOwn(item ?? {}, "capabilityDiagnostic"),
    )
  ) {
    fail(INVALID_CAPABILITY_DIAGNOSTIC);
  }
  const createdAt = normalizeTimestamp(value.createdAt, "run.createdAt");
  const updatedAt = normalizeTimestamp(value.updatedAt, "run.updatedAt");
  if (Date.parse(updatedAt) < Date.parse(createdAt)) {
    fail("run.updatedAt must not precede run.createdAt.");
  }

  const roles = normalizeRoles(value.roles, {
    allowMissingEffort: value.schemaVersion < 8,
  });
  const clientAttribution = normalizeClientAttributionSnapshot(
    value.clientAttribution,
    value.clientAttributionFingerprint,
    value.schemaVersion,
  );
  const normalized = {
    schemaVersion: value.schemaVersion,
    revision: value.revision,
    runId,
    pipelineId,
    pipelineStateVersion: value.pipelineStateVersion,
    runtimeCompatibility: normalizeRuntimeCompatibility(
      value.runtimeCompatibility,
      value,
    ),
    projectPath: value.projectPath,
    taskPath: value.taskPath,
    workspace: normalizeWorkspace(value.workspace, value),
    workspacePreparation: normalizeWorkspacePreparation(
      value.workspacePreparation,
      value,
    ),
    projectConfigurationProtection: normalizeProjectConfigurationProtection(
      value.projectConfigurationProtection,
      value,
    ),
    ...clientAttribution,
    roles,
    providerPolicies: normalizeProviderPolicies(
      value.providerPolicies,
      roles,
      value.schemaVersion,
    ),
    counters: cloneRecord(value.counters, "run.counters"),
    hashes: cloneRecord(value.hashes, "run.hashes"),
    pause,
    sessionLineage: normalizeSessionLineage(value.sessionLineage),
    activeTurn: normalizeActiveTurn(value.activeTurn, value.schemaVersion),
    executionProcess: normalizeExecutionProcess(
      value.executionProcess,
      value.schemaVersion,
    ),
    executionResource: normalizeExecutionResource(
      value.executionResource,
      value.schemaVersion,
    ),
    preparation: normalizePreparation(value.preparation, value),
    preservationRecords: normalizePreservationRecords(
      value.preservationRecords,
      value.schemaVersion,
    ),
    stopRequest: normalizeStopRequest(value.stopRequest, value),
    pipelineState: cloneRecord(value.pipelineState, "run.pipelineState"),
    createdAt,
    updatedAt,
  };
  try {
    Object.assign(
      normalized,
      normalizeAvailabilityState({ ...value, roles }),
      normalizeInactivityState({ ...value, roles }),
    );
    normalized.observations = normalizeObservationState({ ...value, roles });
  } catch {
    fail("Run provider recovery policy or observation evidence is invalid.");
  }
  try {
    normalized.modelCompletionReceipts = normalizeModelCompletions(
      value.modelCompletionReceipts,
      roles,
      value.schemaVersion,
    );
    normalized.modelCatalogResume = normalizeCatalogResume(
      normalized,
      value.modelCatalogResume,
    );
    for (const checkpoint of [pause, pause?.operatorResume?.pause]) {
      if (checkpoint?.code !== MODEL_CATALOG_RETRY_CODE) continue;
      if (
        !["backend_unavailable", "provider_interrupted"].includes(
          checkpoint.reason,
        ) ||
        normalized.activeTurn !== null ||
        normalized.preparation !== null ||
        normalized.executionProcess !== null ||
        normalized.executionResource !== null ||
        typeof checkpoint.role !== "string" ||
        !Object.hasOwn(normalized.modelCompletionReceipts, checkpoint.role) ||
        typeof checkpoint.resumeState !== "string" ||
        typeof checkpoint.checkpoint !== "string" ||
        !/^[A-Za-z][A-Za-z0-9:._-]{0,127}$/u.test(checkpoint.checkpoint)
      )
        fail("Model catalog pause has an invalid role or checkpoint.");
    }
  } catch {
    fail("Run model catalog evidence is invalid.");
  }
  assertSerializedSize(normalized, "run");
  return normalized;
}

export function normalizeTransitionPatch(value) {
  const patch = value === undefined ? {} : value;
  assertRecord(patch, "transition");
  rejectUnknownFields(patch, TRANSITION_FIELDS, "transition");

  const normalized = {};
  if (Object.hasOwn(patch, "inactivityRecovery")) {
    normalized.inactivityRecovery =
      patch.inactivityRecovery === null
        ? null
        : cloneRecord(
            patch.inactivityRecovery,
            "transition.inactivityRecovery",
          );
  }
  if (Object.hasOwn(patch, "availabilityRetry")) {
    normalized.availabilityRetry =
      patch.availabilityRetry === null
        ? null
        : cloneRecord(patch.availabilityRetry, "transition.availabilityRetry");
  }
  for (const field of ["counters", "hashes", "pipelineState"]) {
    if (Object.hasOwn(patch, field)) {
      normalized[field] = cloneRecord(patch[field], `transition.${field}`);
    }
  }
  if (Object.hasOwn(patch, "pause")) {
    normalized.pause =
      patch.pause === null ? null : normalizePause(patch.pause);
  }
  if (Object.hasOwn(patch, "activeTurn")) {
    normalized.activeTurn = normalizeActiveTurn(patch.activeTurn);
  }

  return normalized;
}

export function normalizePublicActivity(value) {
  if (value === undefined || value === null) {
    return null;
  }

  assertRecord(value, "activity", "ERR_INVALID_PUBLIC_ACTIVITY");
  rejectUnknownFields(
    value,
    ACTIVITY_FIELDS,
    "activity",
    "ERR_INVALID_PUBLIC_ACTIVITY",
  );

  const rawMessage = typeof value.message === "string" ? value.message : "";
  const message =
    rawMessage.length <= MAX_ACTIVITY_MESSAGE_LENGTH * 2
      ? rawMessage.trim()
      : "";
  if (
    message.length === 0 ||
    [...message].length > MAX_ACTIVITY_MESSAGE_LENGTH ||
    UNSAFE_TEXT_PATTERN.test(message)
  ) {
    fail(
      "activity.message must be one concise line of at most " +
        `${MAX_ACTIVITY_MESSAGE_LENGTH} Unicode code points.`,
      "ERR_INVALID_PUBLIC_ACTIVITY",
    );
  }

  return {
    actor: assertIdentifier(
      value.actor,
      "activity.actor",
      IDENTIFIER_PATTERN,
      "ERR_INVALID_PUBLIC_ACTIVITY",
    ),
    phase: assertIdentifier(
      value.phase,
      "activity.phase",
      IDENTIFIER_PATTERN,
      "ERR_INVALID_PUBLIC_ACTIVITY",
    ),
    kind: assertIdentifier(
      value.kind,
      "activity.kind",
      ACTIVITY_KIND_PATTERN,
      "ERR_INVALID_PUBLIC_ACTIVITY",
    ),
    message,
  };
}

// State-owned evidence that configuration changed while an active turn's
// execution custody was unresolved. Only the store may journal it.
export const CONFIGURATION_REFUSAL_ACTIVITY = Object.freeze({
  actor: "runner",
  phase: "configuration",
  kind: "refused-during-custody",
  message:
    "Project configuration changed while execution custody was unresolved.",
});

export function isConfigurationRefusalActivity(activity) {
  return (
    activity?.phase === CONFIGURATION_REFUSAL_ACTIVITY.phase &&
    activity.kind === CONFIGURATION_REFUSAL_ACTIVITY.kind
  );
}

export const COMPLETED_REPORT_RETIREMENT_ACTIVITY = Object.freeze({
  actor: "runner",
  phase: "execution",
  kind: "completed-report-retired",
  message: "Agent turn retired after returning COMPLETED.",
});

export function isCompletedReportRetirementActivity(activity) {
  return (
    activity?.phase === COMPLETED_REPORT_RETIREMENT_ACTIVITY.phase &&
    activity.kind === COMPLETED_REPORT_RETIREMENT_ACTIVITY.kind
  );
}

export const CERTIFIED_DISPATCH_READY_KIND = "certified-dispatch-ready";

// State-owned evidence is published only by its dedicated operation.
export function normalizeCallerActivity(value) {
  const activity = normalizePublicActivity(value);
  if (isConfigurationRefusalActivity(activity))
    fail(
      "Configuration refusal activity is reserved for the state store.",
      "ERR_INVALID_PUBLIC_ACTIVITY",
    );
  if (isCompletedReportRetirementActivity(activity))
    fail(
      "Completed report retirement activity is reserved for the state store.",
      "ERR_INVALID_PUBLIC_ACTIVITY",
    );
  if (activity?.kind === CERTIFIED_DISPATCH_READY_KIND)
    fail(
      "Certified dispatch readiness is reserved for checkpoint settlement.",
      "ERR_INVALID_PUBLIC_ACTIVITY",
    );
  return activity;
}

export function deepFreeze(value) {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const entry of Object.values(value)) {
      deepFreeze(entry);
    }
  }

  return value;
}
