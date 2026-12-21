import { createHash } from "node:crypto";
import { isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";

import { PlanExecutionWorkflowError } from "./errors.js";
import {
  MAX_PLAN_LENGTH,
  planKindPolicy,
  requiredRoleCapabilities,
  completedStepCount,
} from "./step-policy.js";

import {
  normalizeCustomResults,
  normalizeCustomResult,
  executionContentFingerprint,
} from "./custom-results.js";
import { assertWritableResult, assertRepairReport } from "./writable-result.js";
import { validImplementationEvidence } from "./implementation-evidence.js";
import {
  assertCommitSizeAssessment,
  COMMIT_SIZE_DEFAULTS,
  commitSizeThreshold,
  createCommitSizeAssessment,
} from "./commit-size-assessment.js";
import {
  effectivePlanAuthority,
  validStepAssessment,
} from "./plan-position.js";
import {
  assertEffectivePlanRevisions,
  createEffectivePlanRevisions,
  effectivePlanRepairPauseValid,
  effectivePlanRevisionCheckpoint,
  isEffectivePlanRepairPause,
} from "./effective-plan.js";
import {
  validCapabilityReports,
  freezeReport,
} from "./capability-requirements.js";
import {
  candidateGatePassed,
  commitGatePassed,
  finalizationGatePassed,
} from "./gate-evidence.js";
import {
  executionPolicy,
  combinedReview,
  stagnationOutputRetryEligible,
} from "./mode-policy.js";
import { replacementInputReview } from "./replacement-inputs.js";
import {
  findingHistoryScope,
  isFinalizationFindingOverride,
  MAX_FINDING_OVERRIDES,
  MAX_RETAINED_FINDING_OVERRIDES,
  MAX_WORKING_FINDING_DECISIONS,
  workingDisputeIds,
} from "./replacement-findings.js";
import {
  deriveValidationSchedule,
  scheduledChecks,
  validationCatalog,
  validationEvidenceFingerprint,
} from "./validation-schedule.js";

export { PlanExecutionWorkflowError, MAX_PLAN_LENGTH };

export const MAX_CLARIFICATION_ROUNDS = 3;
export const DEFAULT_FINALIZATION_POLICY = "auto";
export const CONVENTIONAL_FINALIZATION_SKILL_PATHS = Object.freeze([
  ".agents/skills/finalization/SKILL.md",
  ".claude/skills/finalization/SKILL.md",
]);

export const WORKFLOW_STATES = Object.freeze([
  "CANCELED",
  "CLARIFY",
  "BOOTSTRAP",
  "IMPLEMENT",
  "REVIEW",
  "CHECK_AND_FIX",
  "CLEAN_CONFIRM",
  "FINALIZE",
  "CONFIRM",
  "RESOLVE_FINDINGS",
  "COMMIT",
  "ACCEPT",
  "WAITING_FOR_USER",
  "DONE",
  "FAILED",
]);

const PIPELINE_STATE_FIELDS = new Set([
  "workflowState",
  "planKind",
  "customResults",
  "customCandidate",
  "customWritePolicy",
  "planContextVersion",
  "stepImplementation",
  "writableResult",
  "implementationEvidenceLegacy",
  "artifactRoot",
  "clarificationRoot",
  "preflightComplete",
  "settings",
  "commitSizeAssessment",
  "effectivePlanRevisions",
  "effectiveValidation",
  "replacementExecution",
  "finalizationGuidance",
  "repositoryBaseline",
  "backendVersions",
  "proactiveClarification",
  "proactiveClarificationComplete",
  "clarificationPath",
  "clarificationFrozen",
  "pendingEdit",
  "pendingClarificationAppend",
  "canonicalPlan",
  "workerSummary",
  "reviewerSummary",
  "workerValidation",
  "reviewerValidation",
  "resolvedSummary",
  "bootstrapProgress",
  "bootstrapDisagreement",
  "bootstrapArbitrationUsed",
  "bootstrapCorrections",
  "pendingBootstrapCorrection",
  "finalizationCorrections",
  "pendingFinalizationCorrection",
  "finalizationRecovery",
  "reviewCorrection",
  "pendingReviewCorrection",
  "confirmationCorrection",
  "pendingConfirmationCorrection",
  "lazyCorrections",
  "pendingLazyCorrection",
  "primaryFindings",
  "workReports",
  "candidateReviewResult",
  "candidateReviewedFingerprint",
  "candidateConfirmationFingerprint",
  "candidateMigrationPending",
  "cleanConfirmationFingerprint",
  "lazySourceForkConsumed",
  "authenticationSourceForkRecovery",
  "inventoryChangeCertificate",
  "compatibilityCheckRequired",
  "currentStep",
  "reviewerStep",
  "implementationDirection",
  "finalizationResult",
  "finalizedFingerprint",
  "requiredChecks",
  "validationSchedule",
  "validationAmendment",
  "validationScopeLegacy",
  "validationInfrastructure",
  "validationInfrastructureFingerprint",
  "trustedValidation",
  "validationMigrationPending",
  "validationMigrationDisagreement",
  "reviewResult",
  "reviewedFingerprint",
  "findings",
  "previousFindings",
  "pendingDisputes",
  "disputeCounts",
  "disputeHistory",
  "findingArbitrations",
  "correctionHistory",
  "sameFindingRounds",
  "pendingCorrection",
  "availabilityCorrectionCharged",
  "blockedSinceStagnation",
  "stagnationArbitrationUsed",
  "stagnationDirection",
  "reviewReconsideration",
  "additionalFixRounds",
  "findingOverrides",
  "pendingCommit",
  "completedCommits",
]);
const COUNTER_FIELDS = Object.freeze([
  "clarificationRounds",
  "productDecisions",
  "fixRounds",
  "correctionRounds",
]);
const PENDING_EDIT_FIELDS = new Set([
  "schemaVersion",
  "id",
  "artifactRoot",
  "transcriptPath",
  "suspendedState",
  "action",
  "preEditorHash",
]);
const HASH_PATTERN = /^[a-f0-9]{64}$/u;
const COMPACT_CUSTOM_BASELINE_FIELDS = Object.freeze([
  "schemaVersion",
  "workspacePath",
  "outputPaths",
  "entryCount",
  "entriesHash",
  "contentFingerprint",
  "identityFingerprint",
  "remainderCount",
  "remainderHash",
  "outputs",
  "allowedPaths",
  "projectPath",
]);
const FINALIZATION_GUIDANCE_FIELDS = Object.freeze([
  "configuredPolicy",
  "selection",
  "skillPath",
  "selectedFileFingerprint",
  "decisionFingerprint",
]);
const DIAGNOSTIC_CODE_PATTERN = /^[A-Z0-9_]{1,64}$/u;
const OBJECT_ID_PATTERN = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u;
const RUN_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/u;
const REVIEW_FINDING_ID_PATTERN = /^R[1-9][0-9]{0,8}$/u;
const FINALIZATION_ISSUE_ID_PATTERN = /^F[1-9][0-9]{0,8}$/u;
const REQUIRED_CHECK_ID_PATTERN = /^C[1-9][0-9]{0,8}$/u;
export const MAX_TEXT_LENGTH = 4_000;
export const MAX_SUMMARY_LENGTH = 20_000;
export const MAX_ITEMS = 32;
export const MAX_BOOTSTRAP_ITEMS = 256;
export const MAX_VALIDATION_ITEMS = MAX_BOOTSTRAP_ITEMS * 2;
export const MAX_OPTIONS = 16;
export const MAX_DIAGNOSTIC_ITEMS = 32;
const MAX_CORRECTION_FINDINGS = MAX_ITEMS * 2;

export function resolveActiveRoles(settings) {
  return executionPolicy(settings).activeRoles;
}

const MAX_STRUCTURED_RESULT_BYTES = 2 * 1024 * 1024;
const INVALID_OUTPUT_CODE = "ERR_INVALID_PLAN_EXECUTION_OUTPUT";
export const INVALID_EXECUTION_INPUT_CODE = "ERR_INVALID_EXECUTION_INPUT";
export const PLAN_EXECUTION_STATE_VERSION = 53;
const OUTPUT_DIAGNOSTIC_FIELDS = Object.freeze([
  "role",
  "phase",
  "contract",
  "field",
  "constraint",
]);
// Terminal-only initial bootstrap boundaries; correction ledgers keep `bootstrap`.
export const BOOTSTRAP_FAILURE_CONTRACTS = Object.freeze({
  discovery: "bootstrap-discovery",
  "catalog-correction": "bootstrap-catalog-correction",
  applicability: "bootstrap-applicability",
});
const LEGACY_OUTPUT_FAILURE_FIELDS = Object.freeze(["reason", "code"]);
const OUTPUT_FAILURE_FIELDS = Object.freeze([
  ...LEGACY_OUTPUT_FAILURE_FIELDS,
  "diagnostic",
]);
const ADAPTER_FAILURE_FIELDS = Object.freeze([
  ...LEGACY_OUTPUT_FAILURE_FIELDS,
  "diagnosticClass",
]);
// Runner labels for a failed frozen-bootstrap clarification control check.
// Pipelines cannot import each other, so Polishing declares the same set.
export const CLARIFICATION_CHECKS = Object.freeze([
  "control_listing_race_repeated",
  "control_binding_changed",
  "protected_overlap",
  "transcript_not_ignored",
  "control_inspection",
]);
const CLARIFICATION_FAILURE_FIELDS = Object.freeze([
  ...LEGACY_OUTPUT_FAILURE_FIELDS,
  "clarificationCheck",
]);
const COMMIT_REJECTION_DIAGNOSTIC_FIELDS = Object.freeze([
  "reason",
  "code",
  "resumeState",
  "diagnosticClass",
]);
const ADAPTER_DIAGNOSTIC_CLASS_PATTERN = /^[a-z][a-z0-9_]{0,63}$/u;
const OUTPUT_DIAGNOSTIC_VALUE_PATTERN = /^[a-zA-Z0-9_.[\]-]{1,128}$/u;
const BOOTSTRAP_CORRECTION_FIELDS = Object.freeze(["attempt", "diagnostics"]);
const FINALIZATION_CORRECTION_FIELDS = Object.freeze([
  "attempt",
  "step",
  "guidance",
  "contentFingerprint",
  "diagnostics",
]);
export const MAX_FINALIZATION_CORRECTION_ATTEMPTS = 2;
const REVIEW_CORRECTION_FIELDS = Object.freeze([
  "attempt",
  "step",
  "contentFingerprint",
  "validationInfrastructureFingerprint",
  "diagnostics",
]);
const LAZY_CORRECTION_FIELDS = Object.freeze([
  "attempt",
  "fixRoundCharged",
  "step",
  "phase",
  "contentFingerprint",
  "validationInfrastructureFingerprint",
  "diagnostics",
]);
const REVIEW_RESULT_FIELDS = Object.freeze([
  "status",
  "findings",
  "validationChange",
  "validationEvidence",
  "finalizationFindingIds",
  "question",
  "options",
  "whyBlocked",
  "evidence",
]);
const TERMINAL_REVIEW_RESULT_FIELDS = Object.freeze([
  ...REVIEW_RESULT_FIELDS,
  "inventoryChangeRequest",
]);
const INVENTORY_CHANGE_REQUEST_FIELDS = Object.freeze([
  "findingId",
  "checkId",
  "command",
  "disposition",
]);
export const INVENTORY_CHANGE_DISPOSITIONS = Object.freeze([
  "REMOVE",
  "REPLACE",
]);
const CANDIDATE_REVIEW_RESULT_FIELDS = Object.freeze([
  "status",
  "findings",
  "question",
  "options",
  "whyBlocked",
  "evidence",
]);
const BOOTSTRAP_RESULT_FIELDS = Object.freeze([
  "stepAssessment",
  "capabilityRequirements",
  "environmentBlockers",
  "status",
  "summary",
  "requiredChecks",
  "validationInfrastructure",
  "capacityField",
  "capacityLimit",
  "reason",
  "question",
  "options",
  "whyBlocked",
  "evidence",
]);
const RECONCILIATION_RESULT_FIELDS = Object.freeze([
  "stepAssessment",
  "status",
  "summary",
  "disagreement",
  "reason",
  "question",
  "options",
  "whyBlocked",
  "evidence",
]);
const ARBITRATION_RESULT_FIELDS = Object.freeze([
  "stepAssessment",
  "direction",
  "summary",
  "rationale",
  "reason",
  "question",
  "options",
  "whyBlocked",
  "evidence",
]);
const REQUIRED_CHECK_FIELDS = Object.freeze(["id", "command"]);
const INDEX_WRITING_GIT_COMMANDS = new Set([
  "add",
  "am",
  "checkout",
  "checkout-index",
  "cherry-pick",
  "clean",
  "commit",
  "commit-tree",
  "merge",
  "merge-index",
  "read-tree",
  "rebase",
  "reset",
  "restore",
  "revert",
  "rm",
  "stash",
  "switch",
  "update-index",
  "write-tree",
]);
const INDEX_INSPECTING_GIT_COMMANDS = new Set([
  "diff-files",
  "diff-index",
  "ls-files",
  "status",
]);
const SHELL_SEPARATOR_PATTERN = /^[;&|()<>]$/u;
const EXPLICIT_TREE_PATTERN =
  /^(?:HEAD(?:[~^][0-9]*)*|[a-f0-9]{7,64}|refs\/(?:heads|remotes|tags)\/[^\s]+)$/iu;
const PERSISTED_CHECK_RESULT_FIELDS = Object.freeze([
  "checkId",
  "command",
  "status",
  "evidence",
  "executor",
  "commandIdentity",
  "exitCode",
  "signal",
  "timedOut",
]);
const TRUSTED_COMMAND_FIELDS = Object.freeze([
  "alias",
  "command",
  "executable",
  "arguments",
  "identity",
]);
const TRUSTED_VALIDATION_FIELDS = Object.freeze([
  "schemaVersion",
  "commands",
  "commandFingerprint",
  "configurationFingerprint",
]);
const MAX_TRUSTED_COMMAND_TIMEOUT_MS = 2_147_483_647;
const TRUSTED_ALIAS_PATTERN = /^[a-z][a-z0-9-]{0,63}$/u;
const SETTINGS_FIELDS = Object.freeze([
  "planKind",
  "automaticCommitSplitting",
  "preferredCommitLineLimit",
  "commitSizeAssessmentMultiplier",
  "finalization",
  "maxFixRoundsPerStep",
  "maxDisputesPerFinding",
  "maxSameFindingRounds",
  "mode",
  "stagnationWindowRounds",
  "trustedChecks",
]);
const NUMERIC_SETTINGS_FIELDS = SETTINGS_FIELDS.filter(
  (field) =>
    ![
      "automaticCommitSplitting",
      "finalization",
      "mode",
      "trustedChecks",
      "planKind",
    ].includes(field),
);
const EDIT_PAUSE_REASONS = Object.freeze({
  "clarification-answers": "clarification_answers_required",
  "product-decision": "product_decision_required",
  "proactive-clarification": "proactive_clarification",
});
export const PAUSE_RESUME_STATES = Object.freeze({
  arbitration_output_invalid: Object.freeze(["RESOLVE_FINDINGS"]),
  output_exhausted: Object.freeze([
    "CLARIFY",
    "BOOTSTRAP",
    "IMPLEMENT",
    "FINALIZE",
    "CHECK_AND_FIX",
    "CLEAN_CONFIRM",
    "CONFIRM",
    "REVIEW",
    "RESOLVE_FINDINGS",
    "COMMIT",
  ]),
  authentication_required: Object.freeze([
    "CLARIFY",
    "BOOTSTRAP",
    "IMPLEMENT",
    "FINALIZE",
    "CHECK_AND_FIX",
    "CLEAN_CONFIRM",
    "CONFIRM",
    "REVIEW",
    "RESOLVE_FINDINGS",
    "COMMIT",
  ]),
  bootstrap_disagreement: Object.freeze([
    "BOOTSTRAP",
    "IMPLEMENT",
    "CHECK_AND_FIX",
    "REVIEW",
    "FINALIZE",
    "CONFIRM",
    "RESOLVE_FINDINGS",
  ]),
  backend_unavailable: Object.freeze([
    "CLARIFY",
    "BOOTSTRAP",
    "IMPLEMENT",
    "FINALIZE",
    "CHECK_AND_FIX",
    "CLEAN_CONFIRM",
    "CONFIRM",
    "REVIEW",
    "RESOLVE_FINDINGS",
    "COMMIT",
  ]),
  commit_failed: Object.freeze(["COMMIT"]),
  environment_blocked: Object.freeze([
    "CLARIFY",
    "BOOTSTRAP",
    "IMPLEMENT",
    "FINALIZE",
    "CHECK_AND_FIX",
    "CLEAN_CONFIRM",
    "REVIEW",
    "RESOLVE_FINDINGS",
    "CONFIRM",
    "COMMIT",
  ]),
  confirmation_output_invalid: Object.freeze(["CONFIRM"]),
  writable_output_invalid: Object.freeze(["IMPLEMENT", "RESOLVE_FINDINGS"]),
  finding_repair_required: Object.freeze(["RESOLVE_FINDINGS"]),
  finalization_cannot_pass: Object.freeze(["FINALIZE"]),
  finalization_skill_invalid: Object.freeze(["FINALIZE"]),
  finalization_skill_missing: Object.freeze(["FINALIZE"]),
  finalization_transition_invalid: Object.freeze(["FINALIZE"]),
  finalization_evidence_rejected: Object.freeze(["FINALIZE"]),
  fix_limit_reached: Object.freeze([
    "IMPLEMENT",
    "CHECK_AND_FIX",
    "RESOLVE_FINDINGS",
  ]),
  no_progress: Object.freeze(["CHECK_AND_FIX", "RESOLVE_FINDINGS"]),
  lazy_output_invalid: Object.freeze([
    "FINALIZE",
    "CHECK_AND_FIX",
    "CLEAN_CONFIRM",
  ]),
  review_output_invalid: Object.freeze(["REVIEW"]),
  effective_plan_output_invalid: Object.freeze([
    "IMPLEMENT",
    "CHECK_AND_FIX",
    "CLEAN_CONFIRM",
    "REVIEW",
    "CONFIRM",
  ]),
});
const COMMIT_AUTHORIZATION_FIELDS = Object.freeze([
  "schemaVersion",
  "id",
  "projectPath",
  "expectedHead",
  "expectedBranch",
  "expectedRefsFingerprint",
  "expectedOtherRefsFingerprint",
  "expectedContentFingerprint",
  "expectedIndexFingerprint",
  "expectedRemoteConfigurationFingerprint",
  "expectedIdentityFingerprint",
  "expectedAuthorIdentityFingerprint",
  "expectedCommitterIdentityFingerprint",
  "subject",
]);

export function isRecord(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export function workflowError(
  message,
  code = "ERR_INVALID_PLAN_EXECUTION_STATE",
  diagnostic,
) {
  return new PlanExecutionWorkflowError(message, { code, diagnostic });
}

export function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function finalizationGuidanceFingerprint({
  configuredPolicy,
  selection,
  skillPath,
  selectedFileFingerprint,
}) {
  return sha256(
    JSON.stringify({
      configuredPolicy,
      selection,
      skillPath,
      selectedFileFingerprint,
    }),
  );
}

export function createFinalizationGuidanceDecision({
  configuredPolicy,
  skillPath = null,
  selectedFileFingerprint = null,
  selection = skillPath === null ? "fallback" : "skill",
}) {
  return normalizeFinalizationGuidanceDecision({
    configuredPolicy,
    selection,
    skillPath,
    selectedFileFingerprint,
    decisionFingerprint: finalizationGuidanceFingerprint({
      configuredPolicy,
      selection,
      skillPath,
      selectedFileFingerprint,
    }),
  });
}

export function normalizeFinalizationGuidanceDecision(value) {
  if (value === null) return null;
  assertExactFields(
    value,
    FINALIZATION_GUIDANCE_FIELDS,
    "Plan-execution finalization guidance",
  );
  const fallback = value.selection === "fallback";
  const selected = ["skill", "file"].includes(value.selection);
  const configuredPolicy = value.configuredPolicy;
  const selectedPath =
    value.selection === "file" &&
    typeof value.skillPath === "string" &&
    value.skillPath.startsWith("finalization://")
      ? value.skillPath.slice("finalization://".length)
      : value.skillPath;
  const validSelectedPath =
    selected &&
    isFinalizationPolicy(selectedPath) &&
    !["auto", "none"].includes(selectedPath) &&
    (value.selection !== "skill" ||
      value.skillPath === "SKILL.md" ||
      value.skillPath.endsWith("/SKILL.md")) &&
    HASH_PATTERN.test(value.selectedFileFingerprint ?? "") &&
    (configuredPolicy === "auto"
      ? CONVENTIONAL_FINALIZATION_SKILL_PATHS.includes(value.skillPath)
      : configuredPolicy === selectedPath);
  if (
    !isFinalizationPolicy(configuredPolicy) ||
    (!fallback && !selected) ||
    (fallback &&
      (!["auto", "none"].includes(configuredPolicy) ||
        value.skillPath !== null ||
        value.selectedFileFingerprint !== null)) ||
    (selected && !validSelectedPath) ||
    !HASH_PATTERN.test(value.decisionFingerprint) ||
    value.decisionFingerprint !== finalizationGuidanceFingerprint(value)
  ) {
    throw workflowError("Plan-execution finalization guidance is invalid.");
  }
  return value;
}

function capabilityError() {
  return workflowError("Trusted execution capabilities are invalid.");
}

function normalizeCapabilities(value, { sourceProjection = true } = {}) {
  const allowed = [
    "scratch",
    "cache",
    "artifacts",
    ...(sourceProjection ? ["sourceProjection"] : []),
  ];
  if (
    !isRecord(value) ||
    Object.keys(value).some((key) => !allowed.includes(key))
  ) {
    throw capabilityError();
  }
  const normalized = {};
  for (const key of ["scratch", "cache"]) {
    if (Object.hasOwn(value, key)) {
      if (value[key] !== true) throw capabilityError();
      normalized[key] = true;
    }
  }
  if (Object.hasOwn(value, "sourceProjection")) {
    if (value.sourceProjection !== true) throw capabilityError();
    normalized.sourceProjection = true;
  }
  if (Object.hasOwn(value, "artifacts")) {
    if (
      !Array.isArray(value.artifacts) ||
      value.artifacts.length === 0 ||
      value.artifacts.length > 32
    )
      throw capabilityError();
    normalized.artifacts = Object.freeze(
      value.artifacts.map((artifact) => {
        if (
          !isRecord(artifact) ||
          Object.keys(artifact).length !== 2 ||
          !Object.hasOwn(artifact, "url") ||
          !Object.hasOwn(artifact, "sha256") ||
          typeof artifact.url !== "string" ||
          artifact.url.length > 4000 ||
          typeof artifact.sha256 !== "string" ||
          !/^[a-f0-9]{64}$/u.test(artifact.sha256)
        )
          throw capabilityError();
        let url;
        try {
          url = new URL(artifact.url);
        } catch {
          throw capabilityError();
        }
        // DNS and connection enforcement belong to acquisition, never the check.
        if (
          url.protocol !== "https:" ||
          url.username ||
          url.password ||
          artifact.url.includes("#") ||
          url.port ||
          url.href !== artifact.url ||
          !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/u.test(url.hostname) ||
          /(?:^|\.)(?:localhost|local|internal|test|invalid)$/u.test(
            url.hostname,
          ) ||
          /^[0-9.]+$/u.test(url.hostname)
        )
          throw capabilityError();
        return Object.freeze({ url: url.href, sha256: artifact.sha256 });
      }),
    );
    if (
      new Set(normalized.artifacts.map(({ url }) => url)).size !==
      normalized.artifacts.length
    )
      throw capabilityError();
  }
  return Object.freeze(normalized);
}

function trustedCommandIdentity(command) {
  return sha256(
    JSON.stringify({
      alias: command.alias,
      command: command.command,
      executable: command.executable,
      arguments: command.arguments,
      ...(command.capabilities === undefined
        ? {}
        : { capabilities: command.capabilities }),
    }),
  );
}

function trustedValidationFingerprints(
  commands,
  schemaVersion = 1,
  timeoutMs = undefined,
) {
  return Object.freeze({
    commandFingerprint: sha256(
      JSON.stringify(commands.map(({ identity }) => identity)),
    ),
    configurationFingerprint: sha256(
      JSON.stringify({
        schemaVersion,
        commands: commands.map(
          ({
            alias,
            command,
            executable,
            arguments: argumentsList,
            capabilities,
          }) => ({
            alias,
            command,
            executable,
            arguments: argumentsList,
            ...(capabilities === undefined ? {} : { capabilities }),
          }),
        ),
        ...(schemaVersion >= 3 ? { timeoutMs } : {}),
      }),
    ),
  });
}

function normalizeExactVectorText(
  value,
  name,
  { allowEmpty = false, allowLineFeeds = false, requireTrimmed = false } = {},
) {
  const inspected =
    allowLineFeeds && typeof value === "string"
      ? value.replaceAll("\n", "")
      : value;
  if (
    typeof value !== "string" ||
    (!allowEmpty && value.length === 0) ||
    characterLength(value) > MAX_TEXT_LENGTH ||
    /[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(inspected) ||
    (requireTrimmed && value.trim() !== value)
  ) {
    throw workflowError(`${name} is invalid.`);
  }
  return value;
}

function normalizeTrustedValidation(value) {
  const snapshotVersion = value?.schemaVersion;
  const snapshotFields = [
    ...TRUSTED_VALIDATION_FIELDS,
    ...(snapshotVersion >= 3 ? ["timeoutMs"] : []),
  ];
  if (
    !isRecord(value) ||
    !hasExactFields(value, snapshotFields) ||
    ![1, 2, 3, 4].includes(snapshotVersion) ||
    !Array.isArray(value.commands) ||
    value.commands.length > MAX_ITEMS ||
    !HASH_PATTERN.test(value.commandFingerprint) ||
    !HASH_PATTERN.test(value.configurationFingerprint) ||
    (snapshotVersion >= 3 &&
      (!Number.isInteger(value.timeoutMs) ||
        value.timeoutMs < 1 ||
        value.timeoutMs > MAX_TRUSTED_COMMAND_TIMEOUT_MS))
  ) {
    throw workflowError("Plan-execution trusted validation is invalid.");
  }
  const commandFields = [
    ...TRUSTED_COMMAND_FIELDS,
    ...(snapshotVersion >= 2 ? ["capabilities"] : []),
  ];
  const commands = Object.freeze(
    value.commands.map((command, index) => {
      if (
        !isRecord(command) ||
        !hasExactFields(command, commandFields) ||
        !TRUSTED_ALIAS_PATTERN.test(command.alias) ||
        !Array.isArray(command.arguments) ||
        command.arguments.length > 64 ||
        !HASH_PATTERN.test(command.identity)
      ) {
        throw workflowError(
          `Plan-execution trusted command ${index + 1} is invalid.`,
        );
      }
      const normalized = Object.freeze({
        alias: command.alias,
        command: normalizeExactVectorText(
          command.command,
          `trusted command ${command.alias} command`,
          { requireTrimmed: true },
        ),
        executable: normalizeExactVectorText(
          command.executable,
          `trusted command ${command.alias} executable`,
          { requireTrimmed: true },
        ),
        arguments: Object.freeze(
          command.arguments.map((argument) =>
            normalizeExactVectorText(
              argument,
              `trusted command ${command.alias} argument`,
              { allowEmpty: true, allowLineFeeds: true },
            ),
          ),
        ),
        ...(snapshotVersion >= 2
          ? {
              capabilities: normalizeCapabilities(command.capabilities, {
                sourceProjection: snapshotVersion >= 4,
              }),
            }
          : {}),
        identity: command.identity,
      });
      if (trustedCommandIdentity(normalized) !== command.identity) {
        throw workflowError(
          `Plan-execution trusted command ${command.alias} identity is invalid.`,
        );
      }
      return normalized;
    }),
  );
  if (
    new Set(commands.map(({ alias }) => alias)).size !== commands.length ||
    new Set(commands.map(({ command }) => command)).size !== commands.length ||
    new Set(commands.map(({ identity }) => identity)).size !== commands.length
  ) {
    throw workflowError("Plan-execution trusted commands must be unique.");
  }
  const fingerprints = trustedValidationFingerprints(
    commands,
    snapshotVersion,
    value.timeoutMs,
  );
  if (
    value.commandFingerprint !== fingerprints.commandFingerprint ||
    value.configurationFingerprint !== fingerprints.configurationFingerprint
  ) {
    throw workflowError(
      "Plan-execution trusted validation fingerprint is invalid.",
    );
  }
  return Object.freeze({
    schemaVersion: snapshotVersion,
    ...(snapshotVersion >= 3 ? { timeoutMs: value.timeoutMs } : {}),
    commands,
    ...fingerprints,
  });
}

export const EMPTY_TRUSTED_VALIDATION = Object.freeze(
  normalizeTrustedValidation({
    schemaVersion: 1,
    commands: Object.freeze([]),
    ...trustedValidationFingerprints([]),
  }),
);

function outputConstraint(field, constraint) {
  return Object.freeze({ field, constraint });
}

function outputError(message, diagnostic) {
  return workflowError(message, INVALID_OUTPUT_CODE, diagnostic);
}

function outputErrorBatch(message, diagnostics) {
  return new PlanExecutionWorkflowError(message, {
    code: INVALID_OUTPUT_CODE,
    diagnostic: diagnostics[0],
    diagnostics,
  });
}

export function isOutputDiagnostic(value) {
  return (
    isRecord(value) &&
    Object.keys(value).length === OUTPUT_DIAGNOSTIC_FIELDS.length &&
    OUTPUT_DIAGNOSTIC_FIELDS.every(
      (field) =>
        typeof value[field] === "string" &&
        OUTPUT_DIAGNOSTIC_VALUE_PATTERN.test(value[field]),
    )
  );
}

function isAdapterDiagnosticClass(value) {
  return (
    typeof value === "string" && ADAPTER_DIAGNOSTIC_CLASS_PATTERN.test(value)
  );
}

// Provider-neutral constraints; native readiness interpretation stays in adapters.
export function commitReadinessConstraint(diagnosticClass) {
  switch (diagnosticClass) {
    case "commit_readiness_declined":
      return "Readiness was declined; the reason is unknown.";
    case "commit_readiness_not_object":
      return "Readiness confirmation must be an object.";
    case "commit_readiness_not_boolean":
      return "Readiness confirmation requires a boolean ready field.";
    case "commit_readiness_extra_fields":
      return "Readiness confirmation permits only the ready field.";
    default:
      return null;
  }
}

export function commitModelSelectionConstraint(diagnosticClass) {
  switch (diagnosticClass) {
    case "model_catalog_invalid":
      return "The model catalog response was invalid or incomplete.";
    case "effort_unsupported":
      return "The selected reasoning effort is unsupported.";
    default:
      return null;
  }
}

export function commitLaunchConstraint(diagnosticClass) {
  return diagnosticClass === "operation_settings_capacity"
    ? "The provider settings exceed the adapter's argument limit or cause the supervised launch to exceed the host's per-string limit."
    : null;
}

// Resume rediscovers capability requirements for unversioned plan context or
// any persisted validation inventory that predates them.
export function needsCapabilityRediscovery(state) {
  return (
    state.planContextVersion === 0 ||
    [state.workerValidation, state.reviewerValidation].some(
      (value) => value !== null && value.capabilityRequirements === null,
    )
  );
}

// Saved-state validation and resume admission share this one check; it no
// longer applies once resume has cleared the pause.
export function stagnationOutputPauseValid(run) {
  return (
    run.pause?.reason === "arbitration_output_invalid" &&
    hasExactFields(run.pause, ["reason", "code", "resumeState"]) &&
    run.pause.code === INVALID_OUTPUT_CODE &&
    run.pause.resumeState === "RESOLVE_FINDINGS" &&
    run.activeTurn === null &&
    run.pipelineState.workflowState === "WAITING_FOR_USER" &&
    stagnationOutputRetryEligible(run.pipelineState)
  );
}

export function hasExactFields(value, fields) {
  return (
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

export function isCommitCatalogRejectionProof(rejection) {
  const proof = rejection?.catalog;
  return (
    isRecord(rejection) &&
    hasExactFields(rejection, ["code", "recoverable", "catalog"]) &&
    rejection.code === "ERR_CODEX_MODEL_UNAVAILABLE" &&
    rejection.recoverable === false &&
    isRecord(proof) &&
    hasExactFields(proof, ["effect", "commitExecutor"]) &&
    proof.effect === "none" &&
    proof.commitExecutor === "not_started"
  );
}

const isCount = (value) => Number.isSafeInteger(value) && value >= 0;
const isHash = (value) => typeof value === "string" && HASH_PATTERN.test(value);
const isDecimal = (value) =>
  typeof value === "string" && /^[0-9]{1,32}$/u.test(value);
// Captured timestamps keep String(stat.mtimeNs), negative before 1970.
const isTimestamp = (value) =>
  typeof value === "string" && /^-?[0-9]{1,32}$/u.test(value);

// Captured entries keep their closed snapshot shapes; a derived output root is
// the closed missing record.
function isCustomBaselineEntry(entry, path) {
  if (!isRecord(entry) || entry.path !== path) return false;
  if (entry.kind === "missing")
    return (
      hasExactFields(entry, ["path", "kind", "mode", "size", "hash"]) &&
      entry.mode === null &&
      entry.size === 0 &&
      entry.hash === null
    );
  const directory = entry.kind === "directory";
  return (
    ["directory", "file", "symlink"].includes(entry.kind) &&
    hasExactFields(entry, [
      "path",
      "kind",
      "mode",
      "size",
      "hash",
      "identity",
      ...(directory ? [] : ["modifiedNs", "changedNs"]),
    ]) &&
    Number.isSafeInteger(entry.mode) &&
    entry.mode >= 0 &&
    entry.mode <= 0o777 &&
    (directory
      ? entry.size === 0 && entry.hash === null
      : isCount(entry.size) &&
        isHash(entry.hash) &&
        isTimestamp(entry.modifiedNs) &&
        isTimestamp(entry.changedNs)) &&
    isRecord(entry.identity) &&
    hasExactFields(entry.identity, ["device", "inode", "mode"]) &&
    Object.values(entry.identity).every(isDecimal)
  );
}

function isCompactCustomBaseline(baseline, run) {
  const outputPaths = run.workspace?.policy?.outputPaths;
  return (
    hasExactFields(baseline, COMPACT_CUSTOM_BASELINE_FIELDS) &&
    baseline.workspacePath === run.projectPath &&
    baseline.projectPath === run.projectPath &&
    Array.isArray(outputPaths) &&
    isDeepStrictEqual(baseline.outputPaths, outputPaths) &&
    isCount(baseline.entryCount) &&
    isCount(baseline.remainderCount) &&
    [
      baseline.entriesHash,
      baseline.contentFingerprint,
      baseline.identityFingerprint,
      baseline.remainderHash,
    ].every(isHash) &&
    Array.isArray(baseline.outputs) &&
    baseline.outputs.length === outputPaths.length &&
    baseline.outputs.every(
      (output, index) =>
        isRecord(output) &&
        hasExactFields(output, [
          "path",
          "entry",
          "descendantCount",
          "descendantsHash",
        ]) &&
        output.path === outputPaths[index] &&
        isCustomBaselineEntry(output.entry, output.path) &&
        isCount(output.descendantCount) &&
        isHash(output.descendantsHash),
    )
  );
}

function assertExactOutputFields(value, fields, field = "result") {
  if (!hasExactFields(value, fields)) {
    throw outputError(
      "Structured role result has an invalid field set.",
      outputConstraint(field, "exact-field-set"),
    );
  }
}

export function assertStructuredResultSize(
  payload,
  diagnostic = outputConstraint("result", "maximum-2-mebibytes"),
) {
  let serialized;
  try {
    serialized = JSON.stringify(payload);
  } catch {
    throw outputError(
      "Structured role result must be serializable.",
      outputConstraint("result", "serializable-json"),
    );
  }
  if (
    typeof serialized !== "string" ||
    Buffer.byteLength(serialized) > MAX_STRUCTURED_RESULT_BYTES
  ) {
    throw outputError("Structured role result is too large.", diagnostic);
  }
}

function characterLength(value) {
  return [...value].length;
}

function normalizeText(
  value,
  name,
  maximumLength = MAX_TEXT_LENGTH,
  code = "ERR_INVALID_PLAN_EXECUTION_STATE",
  diagnostic,
) {
  // A fixed branch label lets callers name the failed rule without the value.
  const textViolation =
    typeof value !== "string" || value.trim().length === 0
      ? "invalid"
      : characterLength(value) > maximumLength
        ? "length"
        : /[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(value)
          ? "control"
          : undefined;
  if (textViolation !== undefined) {
    throw Object.assign(
      workflowError(`${name} must be concise plain text.`, code, diagnostic),
      { textViolation },
    );
  }
  return value.trim().replace(/\s+/gu, " ");
}

export function normalizeSummary(
  value,
  name,
  code = "ERR_INVALID_PLAN_EXECUTION_STATE",
  diagnostic,
) {
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    characterLength(value) > MAX_SUMMARY_LENGTH ||
    /\0|\p{Zl}|\p{Zp}/u.test(value)
  ) {
    throw workflowError(`${name} must be concise Markdown.`, code, diagnostic);
  }
  return value.trim();
}

function normalizeTextList(
  value,
  name,
  {
    allowEmpty = false,
    code = "ERR_INVALID_PLAN_EXECUTION_STATE",
    diagnosticField,
    maximum = MAX_ITEMS,
  } = {},
) {
  if (
    !Array.isArray(value) ||
    (!allowEmpty && value.length === 0) ||
    value.length > maximum
  ) {
    throw workflowError(
      `${name} has an invalid number of items.`,
      code,
      diagnosticField === undefined
        ? undefined
        : outputConstraint(
            diagnosticField,
            `${allowEmpty ? "array" : "nonempty-array"}-up-to-${maximum}-items`,
          ),
    );
  }
  return Object.freeze(
    value.map((item, index) =>
      normalizeText(
        item,
        `${name}[${index}]`,
        MAX_TEXT_LENGTH,
        code,
        diagnosticField === undefined
          ? undefined
          : outputConstraint(
              `${diagnosticField}[${index}]`,
              "nonempty-plain-text-up-to-4000-characters",
            ),
      ),
    ),
  );
}

function assertInputPause(run, state) {
  const request = run.pause?.inputRequest;
  if (
    state.workflowState !== "WAITING_FOR_USER" ||
    state.pendingEdit === null
  ) {
    if (request !== undefined || run.pause?.inputResponse !== undefined) {
      throw workflowError("Plan-execution input pause is invalid.");
    }
    return;
  }
  if (request === undefined) {
    return;
  }
  if (!isRecord(request) || !Array.isArray(request.questions)) {
    throw workflowError("Plan-execution input request is invalid.");
  }

  const action = state.pendingEdit.action;
  const productDecision = action === "product-decision";
  const invalidQuestions =
    action === "proactive-clarification"
      ? request.questions.length !== 0
      : productDecision
        ? request.questions.length !== 1 ||
          !isRecord(request.questions[0]) ||
          !Array.isArray(request.questions[0].options) ||
          request.questions[0].id !== "decision" ||
          request.questions[0].rationale !== undefined
        : request.questions.length === 0 ||
          request.questions.some(
            (question, index) =>
              !isRecord(question) ||
              !Array.isArray(question.options) ||
              question.id !== `q${index + 1}` ||
              question.options.length !== 0 ||
              question.rationale === undefined,
          );
  if (
    request.id !== state.pendingEdit.id ||
    request.kind !== (productDecision ? "product-decision" : "clarification") ||
    request.artifactPath !== state.pendingEdit.transcriptPath ||
    invalidQuestions
  ) {
    throw workflowError("Plan-execution input request is invalid.");
  }
}

function emptyArray(value) {
  return Array.isArray(value) && value.length === 0;
}

function emptyDecision(payload, { ignoreEvidence = false } = {}) {
  return (
    payload.question === "" &&
    payload.whyBlocked === "" &&
    emptyArray(payload.options) &&
    (ignoreEvidence || emptyArray(payload.evidence))
  );
}

function inactiveDecisionField(payload) {
  return ["question", "whyBlocked", "options", "evidence"].find((field) =>
    field === "question" || field === "whyBlocked"
      ? payload[field] !== ""
      : !emptyArray(payload[field]),
  );
}

function normalizeProductDecision(payload) {
  return Object.freeze({
    question: normalizeText(
      payload.question,
      "product decision question",
      MAX_TEXT_LENGTH,
      INVALID_OUTPUT_CODE,
      outputConstraint("question", "nonempty-plain-text-up-to-4000-characters"),
    ),
    options: normalizeTextList(payload.options, "product decision options", {
      allowEmpty: true,
      code: INVALID_OUTPUT_CODE,
      diagnosticField: "options",
      maximum: MAX_OPTIONS,
    }),
    whyBlocked: normalizeText(
      payload.whyBlocked,
      "product decision rationale",
      MAX_TEXT_LENGTH,
      INVALID_OUTPUT_CODE,
      outputConstraint(
        "whyBlocked",
        "nonempty-plain-text-up-to-4000-characters",
      ),
    ),
    evidence: normalizeTextList(payload.evidence, "product decision evidence", {
      code: INVALID_OUTPUT_CODE,
      diagnosticField: "evidence",
    }),
  });
}

function normalizeLiveProductDecision(payload) {
  const decision = normalizeProductDecision(payload);
  // Match the transcript writer's limit on normalized UTF-16 text.
  const fields = [
    ["question", decision.question],
    ["whyBlocked", decision.whyBlocked],
    ...decision.options.map((text, index) => [`options[${index}]`, text]),
    ...decision.evidence.map((text, index) => [`evidence[${index}]`, text]),
  ];
  for (const [field, text] of fields) {
    if (text.length > MAX_TEXT_LENGTH) {
      throw outputError(
        `Product decision ${field} must be at most ${MAX_TEXT_LENGTH} UTF-16 code units after normalization.`,
        outputConstraint(field, "normalized-text-up-to-4000-utf16-code-units"),
      );
    }
  }
  return decision;
}

function normalizePlanRevision(payload, discriminator = "status") {
  if (!emptyDecision(payload, { ignoreEvidence: true })) {
    throw outputError(
      "Plan-revision result contains inapplicable fields.",
      outputConstraint(discriminator, `${discriminator}-field-consistency`),
    );
  }
  return Object.freeze({
    status: "PLAN_REVISION_REQUIRED",
    reason: normalizeText(
      payload.reason,
      "plan-revision reason",
      MAX_TEXT_LENGTH,
      INVALID_OUTPUT_CODE,
      outputConstraint("reason", "nonempty-plain-text-up-to-4000-characters"),
    ),
    evidence: normalizeTextList(payload.evidence, "plan-revision evidence", {
      code: INVALID_OUTPUT_CODE,
      diagnosticField: "evidence",
    }),
  });
}

export function assertStepAssessment(value) {
  if (!validStepAssessment(value))
    throw outputError(
      "Invalid runner-step assessment.",
      outputConstraint("stepAssessment", "bounded-step-assessment"),
    );
}

function normalizeClarificationQuestions(questions) {
  if (!Array.isArray(questions) || questions.length > MAX_ITEMS)
    throw outputError("Worker returned invalid clarification questions.");
  return Object.freeze(
    questions.map((question, index) => {
      if (!isRecord(question)) {
        throw outputError(`clarification question ${index + 1} is invalid.`);
      }
      return Object.freeze({
        question: normalizeText(
          question.question,
          `clarification question ${index + 1}`,
          MAX_TEXT_LENGTH,
          INVALID_OUTPUT_CODE,
        ),
        whyItMatters: normalizeText(
          question.whyItMatters,
          `clarification rationale ${index + 1}`,
          MAX_TEXT_LENGTH,
          INVALID_OUTPUT_CODE,
        ),
      });
    }),
  );
}

export function normalizeClarificationResult(payload) {
  assertStepAssessment(payload?.stepAssessment);
  const statuses = [
    "READY",
    "QUESTIONS",
    "PLAN_REVISION_REQUIRED",
    "PRODUCT_DECISION_REQUIRED",
  ];
  if (!isRecord(payload) || !statuses.includes(payload.status)) {
    throw outputError("Worker returned an invalid clarification result.");
  }
  assertStructuredResultSize(payload);
  if (payload.status === "PRODUCT_DECISION_REQUIRED") {
    if (!emptyArray(payload.questions) || payload.reason !== "") {
      throw outputError("Product decision contains inapplicable fields.");
    }
    return Object.freeze({
      status: payload.status,
      decision: normalizeLiveProductDecision(payload),
    });
  }
  if (payload.status === "PLAN_REVISION_REQUIRED") {
    if (!emptyArray(payload.questions)) {
      throw outputError("Plan revision must not contain questions.");
    }
    return normalizePlanRevision(payload);
  }
  if (payload.reason !== "" || !emptyDecision(payload)) {
    throw outputError("Clarification result contains inapplicable fields.");
  }
  const questions = normalizeClarificationQuestions(payload.questions);
  if (
    (payload.status === "READY" && questions.length !== 0) ||
    (payload.status === "QUESTIONS" && questions.length === 0)
  ) {
    throw outputError("Clarification status does not match its questions.");
  }
  return Object.freeze({ status: payload.status, questions });
}

export function normalizeCompatibilityResult(payload) {
  assertStepAssessment(payload?.stepAssessment);
  if (
    !isRecord(payload) ||
    !["READY", "PLAN_REVISION_REQUIRED"].includes(payload.status)
  ) {
    throw outputError("Worker returned an invalid compatibility result.");
  }
  assertStructuredResultSize(payload);
  if (payload.status === "PLAN_REVISION_REQUIRED") {
    return Object.freeze({
      status: payload.status,
      reason: normalizeText(
        payload.reason,
        "plan-revision reason",
        MAX_TEXT_LENGTH,
        INVALID_OUTPUT_CODE,
      ),
      evidence: normalizeTextList(payload.evidence, "plan-revision evidence", {
        code: INVALID_OUTPUT_CODE,
      }),
    });
  }
  if (payload.reason !== "" || !emptyArray(payload.evidence)) {
    throw outputError("Compatible result contains inapplicable fields.");
  }
  return Object.freeze({ status: payload.status });
}

export function normalizeBootstrapResultCandidate(
  payload,
  role,
  stepCount,
  { trustedCommands = [], allowEmpty = false, legacy = false } = {},
) {
  assertStepAssessment(payload?.stepAssessment);
  const statuses = [
    "READY",
    "CAPACITY_EXHAUSTED",
    "PLAN_REVISION_REQUIRED",
    "PRODUCT_DECISION_REQUIRED",
  ];
  if (!isRecord(payload) || !statuses.includes(payload.status)) {
    throw outputError(
      `${role} returned an invalid bootstrap result.`,
      outputConstraint("status", "supported-status"),
    );
  }
  assertStructuredResultSize(
    payload,
    outputConstraint("result", "maximum-2-mebibytes"),
  );
  assertExactOutputFields(payload, BOOTSTRAP_RESULT_FIELDS);
  if (
    payload.status !== "READY" &&
    (!emptyArray(payload.capabilityRequirements) ||
      !emptyArray(payload.environmentBlockers))
  ) {
    throw outputError(
      "Inactive capability reports must be empty.",
      outputConstraint("capabilityRequirements", "status-field-consistency"),
    );
  }
  if (payload.status === "CAPACITY_EXHAUSTED") {
    if (
      payload.summary !== "" ||
      !emptyArray(payload.requiredChecks) ||
      !emptyArray(payload.validationInfrastructure) ||
      payload.reason !== "" ||
      !emptyDecision(payload) ||
      !["requiredChecks", "validationInfrastructure"].includes(
        payload.capacityField,
      ) ||
      payload.capacityLimit !== MAX_BOOTSTRAP_ITEMS
    ) {
      throw outputError(
        "Bootstrap capacity result contains inapplicable fields.",
        outputConstraint("status", "status-field-consistency"),
      );
    }
    return Object.freeze({
      result: Object.freeze({
        status: payload.status,
        capacityField: payload.capacityField,
        capacityLimit: payload.capacityLimit,
      }),
      diagnostics: Object.freeze([]),
    });
  }
  if (payload.capacityField !== "" || payload.capacityLimit !== 0) {
    throw outputError(
      "Bootstrap result contains inapplicable capacity fields.",
      outputConstraint("status", "status-field-consistency"),
    );
  }
  if (payload.status === "PRODUCT_DECISION_REQUIRED") {
    if (
      payload.summary !== "" ||
      payload.reason !== "" ||
      !emptyArray(payload.requiredChecks) ||
      !emptyArray(payload.validationInfrastructure)
    ) {
      throw outputError(
        "Product decision contains inapplicable fields.",
        outputConstraint("status", "status-field-consistency"),
      );
    }
    return Object.freeze({
      result: Object.freeze({
        status: payload.status,
        decision: normalizeLiveProductDecision(payload),
      }),
      diagnostics: Object.freeze([]),
    });
  }
  if (payload.status === "PLAN_REVISION_REQUIRED") {
    if (
      payload.summary !== "" ||
      !emptyArray(payload.requiredChecks) ||
      !emptyArray(payload.validationInfrastructure)
    ) {
      throw outputError(
        "Plan revision must not contain a summary.",
        outputConstraint("status", "status-field-consistency"),
      );
    }
    return Object.freeze({
      result: normalizePlanRevision(payload),
      diagnostics: Object.freeze([]),
    });
  }
  if (payload.reason !== "" || !emptyDecision(payload)) {
    throw outputError(
      "Bootstrap result contains inapplicable fields.",
      outputConstraint("status", "status-field-consistency"),
    );
  }
  const requiredChecks = normalizeRequiredChecks(
    payload.requiredChecks,
    INVALID_OUTPUT_CODE,
    { maxItems: MAX_BOOTSTRAP_ITEMS, scoped: true, stepCount, allowEmpty },
  );
  if (
    !validCapabilityReports(payload, requiredChecks, trustedCommands, {
      legacy,
    })
  ) {
    throw outputError(
      "Capability reports must contain actual needs and match the frozen command inventory.",
      outputConstraint(
        "capabilityRequirements",
        "exact-command-capability-reports",
      ),
    );
  }
  const diagnostics = stagingDependentCheckDiagnostics(requiredChecks);
  return Object.freeze({
    result: Object.freeze({
      status: payload.status,
      summary: normalizeSummary(
        payload.summary,
        `${role} bootstrap summary`,
        INVALID_OUTPUT_CODE,
        outputConstraint("summary", "concise-markdown-up-to-20000-characters"),
      ),
      requiredChecks,
      capabilityRequirements: freezeReport(
        structuredClone(payload.capabilityRequirements),
      ),
      environmentBlockers: freezeReport(
        structuredClone(payload.environmentBlockers),
      ),
      validationInfrastructure: normalizeValidationInfrastructure(
        payload.validationInfrastructure,
        INVALID_OUTPUT_CODE,
        { maxItems: MAX_BOOTSTRAP_ITEMS },
      ),
    }),
    diagnostics,
  });
}

export function normalizeBootstrapResult(payload, role, stepCount, options) {
  const candidate = normalizeBootstrapResultCandidate(
    payload,
    role,
    stepCount,
    options,
  );
  if (candidate.diagnostics.length !== 0) {
    throw new PlanExecutionWorkflowError(
      "Required checks must be staging-independent.",
      {
        code: INVALID_OUTPUT_CODE,
        diagnostic: candidate.diagnostics[0],
        diagnostics: candidate.diagnostics,
      },
    );
  }
  return candidate.result;
}

export function normalizeReconciliationResult(payload) {
  assertStepAssessment(payload?.stepAssessment);
  const statuses = [
    "RESOLVED",
    "DISAGREEMENT",
    "PLAN_REVISION_REQUIRED",
    "PRODUCT_DECISION_REQUIRED",
  ];
  if (!isRecord(payload) || !statuses.includes(payload.status)) {
    throw outputError(
      "Worker returned an invalid reconciliation result.",
      outputConstraint("status", "supported-status"),
    );
  }
  assertStructuredResultSize(
    payload,
    outputConstraint("result", "maximum-2-mebibytes"),
  );
  assertExactOutputFields(payload, RECONCILIATION_RESULT_FIELDS);
  if (payload.status === "PRODUCT_DECISION_REQUIRED") {
    if (
      payload.summary !== "" ||
      payload.disagreement !== "" ||
      payload.reason !== ""
    ) {
      throw outputError(
        "Product decision contains inapplicable fields.",
        outputConstraint("status", "status-field-consistency"),
      );
    }
    return Object.freeze({
      status: payload.status,
      decision: normalizeLiveProductDecision(payload),
    });
  }
  if (payload.status === "PLAN_REVISION_REQUIRED") {
    if (payload.summary !== "" || payload.disagreement !== "") {
      throw outputError(
        "Plan revision contains inapplicable fields.",
        outputConstraint("status", "status-field-consistency"),
      );
    }
    return normalizePlanRevision(payload);
  }
  if (payload.status === "RESOLVED") {
    if (
      payload.disagreement !== "" ||
      payload.reason !== "" ||
      !emptyDecision(payload)
    ) {
      throw outputError(
        "Resolved reconciliation must not contain a disagreement.",
        outputConstraint("status", "status-field-consistency"),
      );
    }
    return Object.freeze({
      status: payload.status,
      summary: normalizeSummary(
        payload.summary,
        "resolved bootstrap summary",
        INVALID_OUTPUT_CODE,
        outputConstraint("summary", "concise-markdown-up-to-20000-characters"),
      ),
    });
  }
  if (
    payload.summary !== "" ||
    payload.reason !== "" ||
    payload.question !== "" ||
    payload.whyBlocked !== "" ||
    !emptyArray(payload.options)
  ) {
    throw outputError(
      "Bootstrap disagreement must not contain a summary.",
      outputConstraint("status", "status-field-consistency"),
    );
  }
  return Object.freeze({
    status: payload.status,
    disagreement: Object.freeze({
      description: normalizeText(
        payload.disagreement,
        "bootstrap disagreement",
        MAX_TEXT_LENGTH,
        INVALID_OUTPUT_CODE,
        outputConstraint(
          "disagreement",
          "nonempty-plain-text-up-to-4000-characters",
        ),
      ),
      evidence: normalizeTextList(
        payload.evidence,
        "bootstrap disagreement evidence",
        { code: INVALID_OUTPUT_CODE, diagnosticField: "evidence" },
      ),
    }),
  });
}

export function normalizeBootstrapArbitration(payload) {
  assertStepAssessment(payload?.stepAssessment);
  const directions = [
    "USE_WORKER",
    "USE_REVIEWER",
    "SYNTHESIZE",
    "PLAN_REVISION_REQUIRED",
    "PRODUCT_DECISION_REQUIRED",
  ];
  if (!isRecord(payload) || !directions.includes(payload.direction)) {
    throw outputError(
      "Arbiter returned an invalid bootstrap direction.",
      outputConstraint("direction", "supported-direction"),
    );
  }
  assertStructuredResultSize(
    payload,
    outputConstraint("result", "maximum-2-mebibytes"),
  );
  assertExactOutputFields(payload, ARBITRATION_RESULT_FIELDS);
  const rationale = normalizeText(
    payload.rationale,
    "bootstrap arbitration rationale",
    MAX_TEXT_LENGTH,
    INVALID_OUTPUT_CODE,
    outputConstraint("rationale", "nonempty-plain-text-up-to-4000-characters"),
  );
  if (payload.direction === "PRODUCT_DECISION_REQUIRED") {
    if (payload.summary !== "" || payload.reason !== "") {
      throw outputError(
        "Product decision contains inapplicable fields.",
        outputConstraint("direction", "direction-field-consistency"),
      );
    }
    return Object.freeze({
      direction: payload.direction,
      rationale,
      decision: normalizeLiveProductDecision(payload),
    });
  }
  if (payload.direction === "PLAN_REVISION_REQUIRED") {
    if (payload.summary !== "") {
      throw outputError(
        "Plan revision must not contain a summary.",
        outputConstraint("direction", "direction-field-consistency"),
      );
    }
    const revision = normalizePlanRevision(payload, "direction");
    return Object.freeze({
      direction: payload.direction,
      rationale,
      reason: revision.reason,
      evidence: revision.evidence,
    });
  }
  if (payload.reason !== "" || !emptyDecision(payload)) {
    throw outputError(
      "Bootstrap arbitration contains inapplicable fields.",
      outputConstraint("direction", "direction-field-consistency"),
    );
  }
  return Object.freeze({
    direction: payload.direction,
    rationale,
    summary: normalizeSummary(
      payload.summary,
      "arbitrated bootstrap summary",
      INVALID_OUTPUT_CODE,
      outputConstraint("summary", "concise-markdown-up-to-20000-characters"),
    ),
  });
}

function normalizeOptionalEvidence(value, name, code = INVALID_OUTPUT_CODE) {
  return normalizeTextList(value, name, {
    allowEmpty: true,
    code,
  });
}

function normalizeRelativePath(
  value,
  name,
  code = INVALID_OUTPUT_CODE,
  diagnostic,
) {
  const path = normalizeText(value, name, MAX_TEXT_LENGTH, code, diagnostic);
  if (
    isAbsolute(path) ||
    path === "." ||
    path.split(/[\\/]/u).some((part) => part === "..")
  ) {
    throw workflowError(
      `${name} must be repository-relative.`,
      code,
      diagnostic,
    );
  }
  return path;
}

function normalizeExactCommand(value, name, code, diagnostic) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    characterLength(value) > MAX_TEXT_LENGTH ||
    value.trim() !== value ||
    /[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(value)
  ) {
    throw workflowError(
      `${name} must be an exact single-line command.`,
      code,
      diagnostic,
    );
  }
  return value;
}

function shellWords(command) {
  const words = [];
  let word = "";
  let quote = null;
  let escaped = false;
  function finishWord() {
    if (word.length > 0) {
      words.push(word);
      word = "";
    }
  }
  for (const character of command) {
    if (escaped) {
      word += character;
      escaped = false;
    } else if (character === "\\" && quote !== "'") {
      escaped = true;
    } else if (quote !== null) {
      if (character === quote) {
        quote = null;
      } else {
        word += character;
      }
    } else if (character === "'" || character === '"') {
      quote = character;
    } else if (/\s/u.test(character)) {
      finishWord();
    } else if (SHELL_SEPARATOR_PATTERN.test(character)) {
      finishWord();
      words.push(character);
    } else {
      word += character;
    }
  }
  finishWord();
  return words.flatMap((candidate) =>
    /\s/u.test(candidate) ? shellWords(candidate) : candidate,
  );
}

function gitSubcommand(words, gitIndex) {
  let index = gitIndex + 1;
  while (index < words.length && !SHELL_SEPARATOR_PATTERN.test(words[index])) {
    const word = words[index];
    if (
      [
        "-C",
        "-c",
        "--config-env",
        "--git-dir",
        "--namespace",
        "--work-tree",
      ].includes(word)
    ) {
      index += 2;
    } else if (word.startsWith("-")) {
      index += 1;
    } else {
      return Object.freeze({ command: word.toLowerCase(), index });
    }
  }
  return null;
}

function diffUsesExplicitTrees(words, commandIndex) {
  for (let index = commandIndex + 1; index < words.length; index += 1) {
    const word = words[index];
    if (SHELL_SEPARATOR_PATTERN.test(word)) {
      break;
    }
    if (word === "--no-index" || EXPLICIT_TREE_PATTERN.test(word)) {
      return true;
    }
  }
  return false;
}

function gitArgumentsUseIndex(words, commandIndex) {
  const argumentsList = [];
  for (let index = commandIndex + 1; index < words.length; index += 1) {
    if (SHELL_SEPARATOR_PATTERN.test(words[index])) {
      break;
    }
    argumentsList.push(words[index]);
  }
  return (
    argumentsList.some(
      (word) =>
        /^:(?:[0-3]:)?[^/]/u.test(word) ||
        [
          "--3way",
          "--index",
          "--intent-to-add",
          "--ita-invisible-in-index",
          "--ita-visible-in-index",
        ].includes(word),
    ) ||
    argumentsList.some(
      (word, index) =>
        word === "--git-path" && argumentsList[index + 1] === "index",
    )
  );
}

function isStagingIndependentCommand(command) {
  if (
    /(?:^|[^a-zA-Z0-9_])GIT_INDEX_FILE\s*=/u.test(command) ||
    /(?:^|[\s'"(])(?:\.git|\$GIT_DIR)\/index(?:$|[\s'"),;&|])/u.test(command) ||
    /(?:^|[\s'"=])--(?:cached|staged)(?:$|[\s'",);&|])/iu.test(command) ||
    /(?:draft|prepare)[-_:]?commit(?:[-_:]?(?:msg|message))?/iu.test(command)
  ) {
    return false;
  }
  const words = shellWords(command);
  for (const [index, word] of words.entries()) {
    if (!/(?:^|\/)git$/iu.test(word)) {
      continue;
    }
    const subcommand = gitSubcommand(words, index);
    if (subcommand === null) {
      continue;
    }
    if (
      INDEX_WRITING_GIT_COMMANDS.has(subcommand.command) ||
      INDEX_INSPECTING_GIT_COMMANDS.has(subcommand.command) ||
      gitArgumentsUseIndex(words, subcommand.index) ||
      (subcommand.command === "diff" &&
        !diffUsesExplicitTrees(words, subcommand.index))
    ) {
      return false;
    }
  }
  return true;
}

export function stagingDependentCheckDiagnostics(checks) {
  return Object.freeze(
    checks.flatMap((check, index) =>
      isStagingIndependentCommand(check.command)
        ? []
        : [
            outputConstraint(
              `requiredChecks[${index}].command`,
              "staging-independent-validation-command",
            ),
          ],
    ),
  );
}

export function normalizePhaseSafeRequiredChecks(value, code, options) {
  const { collectDiagnostics = false, ...normalizationOptions } = options ?? {};
  const checks = normalizeRequiredChecks(value, code, normalizationOptions);
  const diagnostics = stagingDependentCheckDiagnostics(checks);
  if (diagnostics.length !== 0) {
    throw new PlanExecutionWorkflowError(
      "Required checks must be staging-independent.",
      {
        code,
        diagnostic: diagnostics[0],
        ...(collectDiagnostics ? { diagnostics } : {}),
      },
    );
  }
  return checks;
}

function normalizeValidationInfrastructurePath(value, name, code, diagnostic) {
  // This non-path namespace cannot shadow a canonical repository-relative file.
  if (typeof value === "string" && value.startsWith("finalization://")) {
    const path = value.slice("finalization://".length);
    if (
      isFinalizationPolicy(path) &&
      path.endsWith(".md") &&
      path.trim() === path
    ) {
      return value;
    }
  }
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    characterLength(value) > MAX_TEXT_LENGTH ||
    value.trim() !== value ||
    value.includes("\\") ||
    value.endsWith("/") ||
    /^[a-zA-Z]:\//u.test(value) ||
    /[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(value) ||
    posix.isAbsolute(value) ||
    posix.normalize(value) !== value ||
    value === "." ||
    value === ".git" ||
    value.startsWith(".git/") ||
    value.split("/").some((part) => part === "..")
  ) {
    throw workflowError(
      `${name} must be an exact repository-relative path.`,
      code,
      diagnostic,
    );
  }
  return value;
}

export function normalizeRequiredChecks(
  value,
  code,
  {
    allowEmpty = false,
    maxItems = MAX_VALIDATION_ITEMS,
    scoped = false,
    stepCount,
  } = {},
) {
  if (
    !Array.isArray(value) ||
    (!allowEmpty && value.length === 0) ||
    value.length > maxItems
  ) {
    throw workflowError(
      "Required-check inventory is invalid.",
      code,
      outputConstraint(
        "requiredChecks",
        allowEmpty
          ? `array-up-to-${maxItems}-items`
          : `nonempty-array-up-to-${maxItems}-items`,
      ),
    );
  }
  const checks = Object.freeze(
    value.map((check, index) => {
      const fields = scoped
        ? [...REQUIRED_CHECK_FIELDS, "steps"]
        : REQUIRED_CHECK_FIELDS;
      if (!isRecord(check) || !hasExactFields(check, fields)) {
        throw workflowError(
          "Required check has an invalid field set.",
          code,
          outputConstraint(`requiredChecks[${index}]`, "exact-field-set"),
        );
      }
      if (!REQUIRED_CHECK_ID_PATTERN.test(check.id)) {
        throw workflowError(
          "Required check has an invalid ID.",
          code,
          outputConstraint(`requiredChecks[${index}].id`, "required-check-id"),
        );
      }
      if (
        scoped &&
        (!Array.isArray(check.steps) ||
          check.steps.length === 0 ||
          check.steps.some(
            (step, position) =>
              !Number.isSafeInteger(step) ||
              step < 1 ||
              (stepCount !== undefined && step > stepCount) ||
              (position > 0 && step <= check.steps[position - 1]),
          ))
      ) {
        throw workflowError(
          "Required-check applicability is invalid.",
          code,
          outputConstraint(
            `requiredChecks[${index}].steps`,
            "ascending-canonical-plan-steps",
          ),
        );
      }
      return Object.freeze({
        id: check.id,
        ...(scoped ? { steps: Object.freeze([...check.steps]) } : {}),
        command: normalizeExactCommand(
          check.command,
          `required check ${check.id} command`,
          code,
          outputConstraint(
            `requiredChecks[${index}].command`,
            "exact-single-line-command-up-to-4000-characters",
          ),
        ),
      });
    }),
  );
  if (
    new Set(checks.map(({ id }) => id)).size !== checks.length ||
    new Set(checks.map(({ command }) => command)).size !== checks.length
  ) {
    throw workflowError(
      "Required checks must have unique IDs and commands.",
      code,
      outputConstraint("requiredChecks", "unique-ids-and-commands"),
    );
  }
  if (
    scoped &&
    !allowEmpty &&
    stepCount !== undefined &&
    new Set(checks.flatMap(({ steps }) => steps)).size !== stepCount
  ) {
    throw workflowError(
      "Every plan step requires a complete validation procedure.",
      code,
      outputConstraint("requiredChecks", "complete-plan-step-coverage"),
    );
  }
  return checks;
}

export function normalizeValidationInfrastructure(
  value,
  code,
  { maxItems = MAX_VALIDATION_ITEMS } = {},
) {
  if (!Array.isArray(value) || value.length > maxItems) {
    throw workflowError(
      "Validation infrastructure is invalid.",
      code,
      outputConstraint(
        "validationInfrastructure",
        `array-up-to-${maxItems}-items`,
      ),
    );
  }
  const paths = Object.freeze(
    value.map((path, index) =>
      normalizeValidationInfrastructurePath(
        path,
        `validation infrastructure[${index}]`,
        code,
        outputConstraint(
          `validationInfrastructure[${index}]`,
          "exact-repository-relative-path-up-to-4000-characters",
        ),
      ),
    ),
  );
  if (new Set(paths).size !== paths.length) {
    throw workflowError(
      "Validation infrastructure paths must be unique.",
      code,
      outputConstraint("validationInfrastructure", "unique-paths"),
    );
  }
  return paths;
}

function normalizeCheckResults(
  value,
  requiredChecks,
  code,
  { trustedCommands = new Set() } = {},
) {
  if (!Array.isArray(value) || value.length !== requiredChecks.length) {
    throw workflowError(
      "Finalization check evidence is incomplete.",
      code,
      outputConstraint("checks", "complete-ordered-check-results"),
    );
  }
  const diagnostics = [];
  const inspect = (normalize) => {
    try {
      return normalize();
    } catch (cause) {
      if (cause?.code !== code || cause.diagnostic === undefined) throw cause;
      diagnostics.push(cause.diagnostic);
      return undefined;
    }
  };
  const checks = value.map((result, index) => {
    const required = requiredChecks[index];
    const field = `checks[${index}]`;
    if (
      !isRecord(result) ||
      !hasExactFields(result, ["checkId", "command", "status", "evidence"])
    ) {
      diagnostics.push(outputConstraint(field, "exact-field-set"));
      return undefined;
    }
    if (result.checkId !== required.id)
      diagnostics.push(
        outputConstraint(`${field}.checkId`, "required-check-id-in-order"),
      );
    if (!["PASS", "FAIL", "BLOCKED", "NOT_RUN"].includes(result.status))
      diagnostics.push(
        outputConstraint(`${field}.status`, "check-result-status"),
      );
    else if (
      trustedCommands.has(required.command)
        ? result.status !== "NOT_RUN"
        : result.status === "NOT_RUN"
    )
      diagnostics.push(
        outputConstraint(
          `${field}.status`,
          trustedCommands.has(required.command)
            ? "runner-trusted-not-run"
            : "agent-executed-check-status",
        ),
      );
    const command = inspect(() =>
      normalizeExactCommand(
        result.command,
        "finalization check command",
        code,
        outputConstraint(
          `${field}.command`,
          "exact-single-line-command-up-to-4000-characters",
        ),
      ),
    );
    if (command !== undefined && command !== required.command)
      diagnostics.push(
        outputConstraint(`${field}.command`, "required-check-command"),
      );
    return Object.freeze({
      checkId: result.checkId,
      command,
      status: result.status,
      evidence: inspect(() =>
        normalizeTextList(result.evidence, "finalization check evidence", {
          code,
          diagnosticField: `${field}.evidence`,
        }),
      ),
    });
  });
  if (diagnostics.length !== 0)
    throw new PlanExecutionWorkflowError(
      "Finalization check evidence was substituted or has invalid check evidence.",
      {
        code,
        diagnostic: diagnostics[0],
        diagnostics: diagnostics.slice(0, MAX_VALIDATION_ITEMS),
      },
    );
  return Object.freeze(checks);
}

function normalizeReviewFinding(value, code, index) {
  const field = `findings[${index}]`;
  if (!isRecord(value)) {
    throw workflowError(
      "Reviewer finding has an invalid ID.",
      code,
      outputConstraint(field, "object"),
    );
  }
  if (!REVIEW_FINDING_ID_PATTERN.test(value.id)) {
    throw workflowError(
      "Reviewer finding has an invalid ID.",
      code,
      outputConstraint(`${field}.id`, "review-finding-id"),
    );
  }
  const text = (name, label) =>
    normalizeText(
      value[name],
      `finding ${value.id} ${label}`,
      MAX_TEXT_LENGTH,
      code,
      outputConstraint(
        `${field}.${name}`,
        "nonempty-plain-text-up-to-4000-characters",
      ),
    );
  return Object.freeze({
    id: value.id,
    file: normalizeRelativePath(
      value.file,
      `finding ${value.id} file`,
      code,
      outputConstraint(
        `${field}.file`,
        "repository-relative-path-up-to-4000-characters",
      ),
    ),
    problem: text("problem", "problem"),
    reason: text("reason", "reason"),
    suggestedAction: text("suggestedAction", "suggested action"),
  });
}

export function normalizeReviewFindings(
  value,
  code = INVALID_OUTPUT_CODE,
  maximum = MAX_ITEMS,
) {
  if (!Array.isArray(value) || value.length > maximum) {
    throw workflowError(
      "Reviewer findings have an invalid number of items.",
      code,
      outputConstraint("findings", `array-up-to-${maximum}-items`),
    );
  }
  const findings = Object.freeze(
    value.map((finding, index) => normalizeReviewFinding(finding, code, index)),
  );
  if (new Set(findings.map(({ id }) => id)).size !== findings.length) {
    throw workflowError(
      "Reviewer finding IDs must be unique.",
      code,
      outputConstraint("findings", "unique-ids"),
    );
  }
  return findings;
}

function normalizeFinalizationIssues(value, code = INVALID_OUTPUT_CODE) {
  if (!Array.isArray(value) || value.length > MAX_ITEMS) {
    throw workflowError(
      "Finalization issues have an invalid number of items.",
      code,
      outputConstraint("issues", "array-up-to-32-items"),
    );
  }
  const issues = Object.freeze(
    value.map((issue, index) => {
      const field = `issues[${index}]`;
      if (
        !isRecord(issue) ||
        !hasExactFields(issue, ["id", "command", "problem", "evidence"])
      ) {
        throw workflowError(
          "Finalization issue has an invalid field set.",
          code,
          outputConstraint(field, "exact-field-set"),
        );
      }
      if (
        typeof issue.id !== "string" ||
        !FINALIZATION_ISSUE_ID_PATTERN.test(issue.id)
      ) {
        throw workflowError(
          "Finalization issue has an invalid ID.",
          code,
          outputConstraint(`${field}.id`, "finalization-issue-id"),
        );
      }
      return Object.freeze({
        id: issue.id,
        command: normalizeText(
          issue.command,
          "finalization issue command",
          MAX_TEXT_LENGTH,
          code,
          outputConstraint(
            `${field}.command`,
            "nonempty-plain-text-up-to-4000-characters",
          ),
        ),
        problem: normalizeText(
          issue.problem,
          "finalization issue problem",
          MAX_TEXT_LENGTH,
          code,
          outputConstraint(
            `${field}.problem`,
            "nonempty-plain-text-up-to-4000-characters",
          ),
        ),
        evidence: normalizeTextList(
          issue.evidence,
          "finalization issue evidence",
          { code, diagnosticField: `${field}.evidence` },
        ),
      });
    }),
  );
  if (new Set(issues.map(({ id }) => id)).size !== issues.length) {
    throw workflowError(
      "Finalization issue IDs must be unique.",
      code,
      outputConstraint("issues", "unique-ids"),
    );
  }
  return issues;
}

function assertEmptyOutputFields(payload, textFields, arrayFields = []) {
  for (const field of textFields) {
    if (payload[field] !== "")
      throw outputError(
        "Structured role result contains an inapplicable field.",
        outputConstraint(field, "empty-string"),
      );
  }
  for (const field of arrayFields) {
    if (!emptyArray(payload[field]))
      throw outputError(
        "Structured role result contains an inapplicable field.",
        outputConstraint(field, "empty-array"),
      );
  }
}

function normalizeValidationPolicyBlocked(payload) {
  for (const field of ["summary", "skillPath", "question", "whyBlocked"])
    if (Object.hasOwn(payload, field) && payload[field] !== "")
      throw outputError(
        "Policy stop contains an inactive field.",
        outputConstraint(field, "empty-string"),
      );
  for (const field of [
    "decisions",
    "issues",
    "requiredChecks",
    "validationInfrastructure",
    "checks",
    "options",
  ])
    if (Object.hasOwn(payload, field) && !emptyArray(payload[field]))
      throw outputError(
        "Policy stop contains an inactive field.",
        outputConstraint(field, "empty-array"),
      );
  const reason = normalizeText(
    payload.reason,
    "validation policy blocker",
    MAX_TEXT_LENGTH,
    INVALID_OUTPUT_CODE,
    outputConstraint("reason", "nonempty-plain-text-up-to-4000-characters"),
  );
  const evidence = normalizeTextList(
    payload.evidence,
    "validation policy evidence",
    { code: INVALID_OUTPUT_CODE, diagnosticField: "evidence" },
  );
  if (evidence.length !== 3)
    throw outputError(
      "Policy stop requires execution, requirement and disposition evidence.",
      outputConstraint("evidence", "exactly-three-policy-evidence-items"),
    );
  return Object.freeze({
    status: "VALIDATION_POLICY_BLOCKED",
    reason,
    evidence,
  });
}

export function normalizeImplementationResult(payload) {
  if (!isRecord(payload))
    throw outputError(
      "Worker returned an invalid implementation result.",
      outputConstraint("result", "object"),
    );
  assertStructuredResultSize(payload);
  assertExactOutputFields(payload, [
    "status",
    "summary",
    "reason",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ]);
  if (
    ![
      "COMPLETED",
      "BLOCKED",
      "VALIDATION_POLICY_BLOCKED",
      "PRODUCT_DECISION_REQUIRED",
    ].includes(payload.status)
  )
    throw outputError(
      "Worker returned an invalid implementation status.",
      outputConstraint("status", "implementation-status"),
    );
  if (payload.status === "VALIDATION_POLICY_BLOCKED")
    return normalizeValidationPolicyBlocked(payload);
  if (payload.status === "PRODUCT_DECISION_REQUIRED") {
    assertEmptyOutputFields(payload, ["summary", "reason"]);
    return Object.freeze({
      status: payload.status,
      decision: normalizeLiveProductDecision(payload),
    });
  }
  if (payload.status === "BLOCKED") {
    assertEmptyOutputFields(
      payload,
      ["summary", "question", "whyBlocked"],
      ["options"],
    );
    return Object.freeze({
      status: payload.status,
      reason: normalizeText(
        payload.reason,
        "implementation blocker",
        MAX_TEXT_LENGTH,
        INVALID_OUTPUT_CODE,
        outputConstraint("reason", "nonempty-plain-text-up-to-4000-characters"),
      ),
      evidence: normalizeTextList(payload.evidence, "implementation evidence", {
        code: INVALID_OUTPUT_CODE,
        diagnosticField: "evidence",
      }),
    });
  }
  assertEmptyOutputFields(
    payload,
    ["reason", "question", "whyBlocked"],
    ["options", "evidence"],
  );
  return Object.freeze({
    status: payload.status,
    summary: normalizeSummary(
      payload.summary,
      "implementation summary",
      INVALID_OUTPUT_CODE,
      outputConstraint("summary", "concise-markdown-up-to-20000-characters"),
    ),
  });
}

export function normalizeCheckAndFixResult(payload) {
  const fields = [
    "status",
    "summary",
    "reason",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ];
  if (
    !isRecord(payload) ||
    ![
      "CHANGED",
      "UNCHANGED",
      "BLOCKED",
      "VALIDATION_POLICY_BLOCKED",
      "PRODUCT_DECISION_REQUIRED",
    ].includes(payload.status)
  ) {
    throw outputError("Worker returned an invalid check/fix result.");
  }
  assertExactOutputFields(payload, fields);
  assertStructuredResultSize(payload);
  if (payload.status === "VALIDATION_POLICY_BLOCKED")
    return normalizeValidationPolicyBlocked(payload);
  if (payload.status === "PRODUCT_DECISION_REQUIRED") {
    if (payload.summary !== "" || payload.reason !== "") {
      throw outputError("Product decision contains inapplicable fields.");
    }
    return Object.freeze({
      status: payload.status,
      decision: normalizeLiveProductDecision(payload),
    });
  }
  if (payload.status === "BLOCKED") {
    if (
      payload.summary !== "" ||
      payload.question !== "" ||
      payload.whyBlocked !== "" ||
      !emptyArray(payload.options)
    ) {
      throw outputError(
        "Blocked check/fix result contains inapplicable fields.",
      );
    }
    return Object.freeze({
      status: payload.status,
      reason: normalizeText(
        payload.reason,
        "check/fix blocker",
        MAX_TEXT_LENGTH,
        INVALID_OUTPUT_CODE,
      ),
      evidence: normalizeTextList(payload.evidence, "check/fix evidence", {
        code: INVALID_OUTPUT_CODE,
      }),
    });
  }
  if (payload.reason !== "" || !emptyDecision(payload)) {
    throw outputError("Check/fix result contains inapplicable fields.");
  }
  return Object.freeze({
    status: payload.status,
    summary: normalizeSummary(
      payload.summary,
      "check/fix summary",
      INVALID_OUTPUT_CODE,
    ),
  });
}

export function normalizeCandidateReviewResult(
  payload,
  previousFindings = [],
  { clean = false } = {},
) {
  const acceptedStatus = clean ? "CLEAN" : "APPROVED";
  if (!isRecord(payload)) {
    throw outputError(
      "Agent returned an invalid candidate-review result.",
      outputConstraint("result", "object"),
    );
  }
  assertExactOutputFields(payload, CANDIDATE_REVIEW_RESULT_FIELDS);
  if (
    ![acceptedStatus, "FINDINGS", "PRODUCT_DECISION_REQUIRED"].includes(
      payload.status,
    )
  ) {
    throw outputError(
      "Agent returned an invalid candidate-review result.",
      outputConstraint("status", "supported-status"),
    );
  }
  assertStructuredResultSize(payload);
  if (payload.status === "PRODUCT_DECISION_REQUIRED") {
    if (!emptyArray(payload.findings)) {
      throw outputError(
        "Product decision must not include findings.",
        outputConstraint("findings", "empty-for-product-decision"),
      );
    }
    return Object.freeze({
      status: payload.status,
      decision: normalizeLiveProductDecision(payload),
    });
  }
  if (!emptyDecision(payload)) {
    throw outputError(
      "Candidate review contains inapplicable fields.",
      outputConstraint(inactiveDecisionField(payload), "empty-for-review"),
    );
  }
  const findings = normalizeReviewFindings(payload.findings);
  if (
    (payload.status === acceptedStatus && findings.length !== 0) ||
    (payload.status === "FINDINGS" && findings.length === 0)
  ) {
    throw outputError(
      "Candidate-review status does not match its findings.",
      outputConstraint(
        "findings",
        payload.status === "FINDINGS"
          ? "nonempty-when-findings"
          : clean
            ? "empty-when-clean"
            : "empty-when-approved",
      ),
    );
  }
  for (const [index, finding] of findings.entries()) {
    const previous = previousFindings.find(
      (candidate) =>
        candidate.file === finding.file &&
        candidate.problem === finding.problem,
    );
    if (previous !== undefined && previous.id !== finding.id) {
      throw outputError(
        "Agent changed the ID of an unchanged finding.",
        outputConstraint(`findings[${index}].id`, "stable-finding-id"),
      );
    }
  }
  return Object.freeze({ status: payload.status, findings });
}

export function normalizeFinalizationResult(
  payload,
  { trustedCommands = [], allowEmpty = false } = {},
) {
  if (!isRecord(payload))
    throw outputError(
      "Worker returned an invalid finalization result.",
      outputConstraint("result", "object"),
    );
  assertStructuredResultSize(payload);
  assertExactOutputFields(payload, [
    "status",
    "skillPath",
    "summary",
    "issues",
    "requiredChecks",
    "validationInfrastructure",
    "checks",
    "reason",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ]);
  if (
    ![
      "PASS",
      "FAIL",
      "SKILL_MISSING",
      "SKILL_INVALID",
      "BLOCKED",
      "VALIDATION_POLICY_BLOCKED",
      "PRODUCT_DECISION_REQUIRED",
    ].includes(payload.status)
  )
    throw outputError(
      "Worker returned an invalid finalization status.",
      outputConstraint("status", "finalization-status"),
    );
  const trustedCommandSet = new Set(trustedCommands);
  if (
    trustedCommandSet.size !== trustedCommands.length ||
    trustedCommands.some((command) => typeof command !== "string")
  ) {
    throw workflowError("Trusted finalization commands are invalid.");
  }
  const diagnostics = [];
  let rejectionMessage;
  const inspect = (normalize) => {
    try {
      return normalize();
    } catch (cause) {
      if (cause?.code !== INVALID_OUTPUT_CODE || cause.diagnostic === undefined)
        throw cause;
      rejectionMessage ??= cause.message;
      diagnostics.push(
        ...(cause.diagnostics ?? [cause.diagnostic]).slice(
          0,
          Math.max(0, MAX_VALIDATION_ITEMS - diagnostics.length),
        ),
      );
      return undefined;
    }
  };
  const emptyFields = (textFields, arrayFields) => {
    for (const field of textFields)
      if (payload[field] !== "")
        diagnostics.push(outputConstraint(field, "empty-string"));
    for (const field of arrayFields)
      if (!emptyArray(payload[field]))
        diagnostics.push(outputConstraint(field, "empty-array"));
  };
  const complete = (result) => {
    if (diagnostics.length !== 0)
      throw outputErrorBatch(
        rejectionMessage ?? "Finalization status does not match its issues.",
        diagnostics.slice(0, MAX_VALIDATION_ITEMS),
      );
    return Object.freeze(result);
  };
  if (payload.status === "VALIDATION_POLICY_BLOCKED")
    return normalizeValidationPolicyBlocked(payload);
  if (payload.status === "PRODUCT_DECISION_REQUIRED") {
    emptyFields(
      ["skillPath", "summary", "reason"],
      ["issues", "requiredChecks", "validationInfrastructure", "checks"],
    );
    return complete({
      status: payload.status,
      decision: inspect(() => normalizeLiveProductDecision(payload)),
    });
  }
  const unavailable = ["SKILL_MISSING", "SKILL_INVALID"].includes(
    payload.status,
  );
  const blocked = payload.status === "BLOCKED";
  // Retain every unsafe inventory command before filling the bounded batch
  // with independent result-field violations.
  const requiredChecks = unavailable
    ? undefined
    : inspect(() =>
        normalizePhaseSafeRequiredChecks(
          payload.requiredChecks,
          INVALID_OUTPUT_CODE,
          { collectDiagnostics: true, allowEmpty },
        ),
      );
  if (unavailable || blocked) {
    emptyFields(["summary", "question", "whyBlocked"], ["issues", "options"]);
    if (unavailable)
      emptyFields([], ["requiredChecks", "validationInfrastructure", "checks"]);
    if (payload.status === "SKILL_INVALID" && payload.skillPath === "")
      diagnostics.push(
        outputConstraint("skillPath", "selected-finalization-guidance"),
      );
  } else {
    emptyFields(["reason", "question", "whyBlocked"], ["options", "evidence"]);
  }
  const skillPath =
    payload.skillPath === ""
      ? null
      : inspect(() =>
          normalizeRelativePath(
            payload.skillPath,
            "finalization skill path",
            INVALID_OUTPUT_CODE,
            outputConstraint(
              "skillPath",
              "repository-relative-path-up-to-4000-characters",
            ),
          ),
        );
  const reason =
    unavailable || blocked
      ? inspect(() =>
          normalizeText(
            payload.reason,
            "finalization blocker",
            MAX_TEXT_LENGTH,
            INVALID_OUTPUT_CODE,
            outputConstraint(
              "reason",
              "nonempty-plain-text-up-to-4000-characters",
            ),
          ),
        )
      : undefined;
  const evidence =
    unavailable || blocked
      ? inspect(() =>
          normalizeTextList(payload.evidence, "finalization blocker evidence", {
            code: INVALID_OUTPUT_CODE,
            diagnosticField: "evidence",
            allowEmpty: unavailable,
          }),
        )
      : undefined;
  if (unavailable)
    return complete({
      status: payload.status,
      skillPath,
      reason,
      evidence,
      requiredChecks: Object.freeze([]),
      validationInfrastructure: Object.freeze([]),
      checks: Object.freeze([]),
    });

  const issues = blocked
    ? []
    : inspect(() => normalizeFinalizationIssues(payload.issues));
  const validationInfrastructure = inspect(() =>
    normalizeValidationInfrastructure(
      payload.validationInfrastructure,
      INVALID_OUTPUT_CODE,
    ),
  );
  // Check identities and statuses depend on a valid ordered inventory.
  const checks =
    requiredChecks === undefined
      ? undefined
      : inspect(() =>
          normalizeCheckResults(
            payload.checks,
            requiredChecks,
            INVALID_OUTPUT_CODE,
            { trustedCommands: trustedCommandSet },
          ),
        );
  if (
    issues !== undefined &&
    ((payload.status === "PASS" && issues.length !== 0) ||
      (payload.status === "FAIL" && issues.length === 0))
  )
    diagnostics.push(outputConstraint("issues", "finalization-status-issues"));
  if (
    checks !== undefined &&
    ((blocked &&
      (!checks.some(({ status }) => status === "BLOCKED") ||
        checks.some(({ status }) => status === "FAIL"))) ||
      (payload.status === "PASS" &&
        checks.some(
          ({ command, status }) =>
            status !== "PASS" &&
            !(trustedCommandSet.has(command) && status === "NOT_RUN"),
        )) ||
      (payload.status === "FAIL" &&
        (checks.some(({ status }) => status === "BLOCKED") ||
          (!allowEmpty && !checks.some(({ status }) => status === "FAIL")))))
  ) {
    if (blocked)
      rejectionMessage ??= "Blocked finalization has invalid check evidence.";
    diagnostics.push(outputConstraint("checks", "finalization-status-checks"));
  }
  if (blocked)
    return complete({
      status: payload.status,
      skillPath,
      reason,
      evidence,
      requiredChecks,
      validationInfrastructure,
      checks,
    });
  const summary = inspect(() =>
    normalizeSummary(
      payload.summary,
      "finalization summary",
      INVALID_OUTPUT_CODE,
      outputConstraint("summary", "concise-markdown-up-to-20000-characters"),
    ),
  );
  return complete({
    status: payload.status,
    skillPath,
    summary,
    issues,
    requiredChecks,
    validationInfrastructure,
    checks,
  });
}

export const MAX_SEMANTIC_FINALIZATION_RETRIES = 2;

export function createFinalizationRecovery() {
  return Object.freeze({
    attempts: 0,
    additionalAttempts: 0,
    required: false,
    pending: false,
    feedback: null,
  });
}

export function finalizationFeedbackFindings(state) {
  const feedback = state.finalizationRecovery?.feedback ?? null;
  return feedback === null
    ? []
    : feedback.findings.filter(({ id }) =>
        feedback.finalizationFindingIds.includes(id),
      );
}

export function findingOverrideTarget(state, pause, id) {
  const savedFeedback = state.finalizationRecovery?.feedback;
  const feedback =
    savedFeedback != null &&
    savedFeedback.contentFingerprint === executionContentFingerprint(state)
      ? savedFeedback
      : null;
  if (pause?.reason !== "finalization_evidence_rejected") {
    const finding = state.findings.find((entry) => entry.id === id);
    if (finding !== undefined) {
      const fromTerminalFeedback =
        feedback !== null &&
        !feedback.finalizationFindingIds.includes(id) &&
        feedback.findings.some((entry) => isDeepStrictEqual(entry, finding));
      const fingerprint =
        state.reviewedFingerprint ??
        state.candidateReviewedFingerprint ??
        (fromTerminalFeedback ? feedback.contentFingerprint : null) ??
        (state.finalizationResult?.status === "PASS"
          ? state.finalizedFingerprint
          : null);
      return fingerprint == null
        ? null
        : { finding, fingerprint, finalizationEvidence: false };
    }
  }
  if (!feedback?.finalizationFindingIds.includes(id)) return null;
  return {
    finding: feedback.findings.find((entry) => entry.id === id),
    fingerprint: feedback.contentFingerprint,
    finalizationEvidence: true,
  };
}

function normalizeFinalizationFindingIds(
  value,
  findings,
  rejected,
  code = INVALID_OUTPUT_CODE,
) {
  if (
    !Array.isArray(value) ||
    value.length > MAX_ITEMS ||
    new Set(value).size !== value.length ||
    value.some(
      (id) =>
        !REVIEW_FINDING_ID_PATTERN.test(id) ||
        !findings.some((finding) => finding.id === id),
    ) ||
    (!rejected && value.length !== 0)
  ) {
    const message =
      "Finalization finding IDs must be a unique evidence-only subset of rejected terminal findings.";
    if (code === INVALID_OUTPUT_CODE) {
      throw outputError(
        message,
        outputConstraint(
          "finalizationFindingIds",
          "unique-rejected-finding-subset",
        ),
      );
    }
    throw workflowError(message, code);
  }
  return Object.freeze([...value]);
}

function normalizeFinalizationRecovery(value, state) {
  assertExactFields(
    value,
    ["attempts", "additionalAttempts", "required", "pending", "feedback"],
    "Finalization recovery",
  );
  if (
    !Number.isSafeInteger(value.attempts) ||
    value.attempts < 0 ||
    !Number.isSafeInteger(value.additionalAttempts) ||
    value.additionalAttempts < 0 ||
    !Number.isSafeInteger(
      value.additionalAttempts + MAX_SEMANTIC_FINALIZATION_RETRIES,
    ) ||
    value.attempts >
      value.additionalAttempts + MAX_SEMANTIC_FINALIZATION_RETRIES ||
    (value.additionalAttempts > 0 &&
      (value.attempts < MAX_SEMANTIC_FINALIZATION_RETRIES ||
        value.attempts <
          MAX_SEMANTIC_FINALIZATION_RETRIES + value.additionalAttempts - 1 ||
        (!value.required &&
          value.attempts !==
            MAX_SEMANTIC_FINALIZATION_RETRIES + value.additionalAttempts))) ||
    typeof value.required !== "boolean" ||
    typeof value.pending !== "boolean" ||
    (value.pending &&
      (!value.required ||
        value.attempts === 0 ||
        !["FINALIZE", "WAITING_FOR_USER", "FAILED"].includes(
          state.workflowState,
        ))) ||
    (!value.required && value.feedback !== null) ||
    (value.required &&
      (state.finalizationResult !== null ||
        state.reviewResult !== null ||
        state.finalizedFingerprint !== null ||
        state.reviewedFingerprint !== null)) ||
    (state.currentStep === null &&
      !isDeepStrictEqual(value, createFinalizationRecovery()))
  ) {
    throw workflowError(
      "Plan-execution finalization recovery is inconsistent.",
    );
  }
  if (value.feedback !== null) {
    const feedback = value.feedback;
    assertExactFields(
      feedback,
      [
        "contentFingerprint",
        "validationInfrastructureFingerprint",
        "findings",
        "finalizationFindingIds",
      ],
      "Finalization feedback",
    );
    if (
      !HASH_PATTERN.test(feedback.contentFingerprint) ||
      !HASH_PATTERN.test(feedback.validationInfrastructureFingerprint)
    ) {
      throw workflowError("Finalization feedback scope is invalid.");
    }
    const findings = normalizeReviewFindings(
      feedback.findings,
      "ERR_INVALID_PLAN_EXECUTION_STATE",
    );
    if (!isDeepStrictEqual(findings, feedback.findings)) {
      throw workflowError("Finalization feedback findings must be normalized.");
    }
    normalizeFinalizationFindingIds(
      feedback.finalizationFindingIds,
      findings,
      true,
      "ERR_INVALID_PLAN_EXECUTION_STATE",
    );
  }
  return value;
}

export function normalizeReviewResult(payload, previousFindings = []) {
  if (!isRecord(payload)) {
    throw outputError(
      "Reviewer returned an invalid review result.",
      outputConstraint("result", "object"),
    );
  }
  assertExactOutputFields(payload, REVIEW_RESULT_FIELDS);
  if (
    !["APPROVED", "FINDINGS", "PRODUCT_DECISION_REQUIRED"].includes(
      payload.status,
    )
  ) {
    throw outputError(
      "Reviewer returned an invalid review result.",
      outputConstraint("status", "review-status"),
    );
  }
  assertStructuredResultSize(payload);
  if (payload.status === "PRODUCT_DECISION_REQUIRED") {
    const diagnostics = [
      ...(!emptyArray(payload.findings)
        ? [outputConstraint("findings", "empty-for-product-decision")]
        : []),
      ...(payload.validationChange !== "UNCHANGED"
        ? [
            outputConstraint(
              "validationChange",
              "unchanged-for-product-decision",
            ),
          ]
        : []),
      ...(!emptyArray(payload.finalizationFindingIds)
        ? [
            outputConstraint(
              "finalizationFindingIds",
              "empty-for-product-decision",
            ),
          ]
        : []),
      ...(!emptyArray(payload.validationEvidence)
        ? [outputConstraint("validationEvidence", "empty-for-product-decision")]
        : []),
    ];
    if (diagnostics.length !== 0) {
      throw outputErrorBatch(
        "Product decision must not include findings.",
        diagnostics,
      );
    }
    return Object.freeze({
      status: payload.status,
      decision: normalizeLiveProductDecision(payload),
    });
  }
  if (!emptyDecision(payload)) {
    const diagnostics = [
      ...(payload.question !== ""
        ? [outputConstraint("question", "empty-for-review")]
        : []),
      ...(payload.whyBlocked !== ""
        ? [outputConstraint("whyBlocked", "empty-for-review")]
        : []),
      ...(!emptyArray(payload.options)
        ? [outputConstraint("options", "empty-for-review")]
        : []),
      ...(!emptyArray(payload.evidence)
        ? [outputConstraint("evidence", "empty-for-review")]
        : []),
    ];
    throw outputErrorBatch(
      "Review result contains inapplicable fields.",
      diagnostics.length === 0
        ? [outputConstraint("result", "review-field-consistency")]
        : diagnostics,
    );
  }
  const findings = normalizeReviewFindings(payload.findings);
  if (
    !["UNCHANGED", "ACCEPTED", "REJECTED"].includes(payload.validationChange)
  ) {
    throw outputError(
      "Review validation-change decision is invalid.",
      outputConstraint("validationChange", "validation-change-decision"),
    );
  }
  const validationEvidence = normalizeTextList(
    payload.validationEvidence,
    "review validation evidence",
    {
      allowEmpty: payload.validationChange === "UNCHANGED",
      code: INVALID_OUTPUT_CODE,
      diagnosticField: "validationEvidence",
    },
  );
  const diagnostics = [
    ...(payload.status === "APPROVED" && findings.length !== 0
      ? [outputConstraint("findings", "empty-when-approved")]
      : []),
    ...(payload.status === "FINDINGS" && findings.length === 0
      ? [outputConstraint("findings", "nonempty-when-findings")]
      : []),
    ...(payload.status === "APPROVED" && payload.validationChange === "REJECTED"
      ? [outputConstraint("validationChange", "not-rejected-when-approved")]
      : []),
  ];
  if (diagnostics.length !== 0) {
    throw outputErrorBatch(
      "Review status does not match its findings.",
      diagnostics,
    );
  }
  for (const [index, finding] of findings.entries()) {
    const previous = previousFindings.find(
      (candidate) =>
        candidate.file === finding.file &&
        candidate.problem === finding.problem,
    );
    if (previous !== undefined && previous.id !== finding.id) {
      throw outputError(
        "Reviewer changed the ID of an unchanged finding.",
        outputConstraint(`findings[${index}].id`, "stable-finding-id"),
      );
    }
  }
  return Object.freeze({
    status: payload.status,
    findings,
    validationChange: payload.validationChange,
    validationEvidence,
    finalizationFindingIds: normalizeFinalizationFindingIds(
      payload.finalizationFindingIds,
      findings,
      payload.validationChange === "REJECTED",
    ),
  });
}

// Deterministic structure only: whether the requested change is warranted is a
// semantic Reviewer judgment, never inferred from the command or its evidence.
function normalizeInventoryChangeRequest(value, result) {
  if (!Array.isArray(value) || value.length > 1)
    throw outputError(
      "Inventory change request must contain at most one record.",
      outputConstraint("inventoryChangeRequest", "zero-or-one-request"),
    );
  if (value.length === 0) return Object.freeze([]);
  if (result.status === "PRODUCT_DECISION_REQUIRED")
    throw outputError(
      "Product decision must not request an inventory change.",
      outputConstraint("inventoryChangeRequest", "empty-for-product-decision"),
    );
  const [request] = value;
  if (
    !isRecord(request) ||
    !hasExactFields(request, INVENTORY_CHANGE_REQUEST_FIELDS)
  )
    throw outputError(
      "Inventory change request has an invalid field set.",
      outputConstraint("inventoryChangeRequest[0]", "exact-field-set"),
    );
  const field = (name) => `inventoryChangeRequest[0].${name}`;
  let command = null;
  try {
    command = normalizeExactCommand(
      request.command,
      "Inventory change request command",
      INVALID_OUTPUT_CODE,
    );
  } catch {
    command = null;
  }
  const linked = result.findings?.some(({ id }) => id === request.findingId);
  const diagnostics = [
    ...(typeof request.findingId !== "string" ||
    !REVIEW_FINDING_ID_PATTERN.test(request.findingId)
      ? [outputConstraint(field("findingId"), "review-finding-id")]
      : []),
    ...(typeof request.checkId !== "string" ||
    !REQUIRED_CHECK_ID_PATTERN.test(request.checkId)
      ? [outputConstraint(field("checkId"), "required-check-id")]
      : []),
    ...(command === null
      ? [outputConstraint(field("command"), "exact-command")]
      : []),
    ...(!INVENTORY_CHANGE_DISPOSITIONS.includes(request.disposition)
      ? [outputConstraint(field("disposition"), "inventory-change-disposition")]
      : []),
    ...(result.status !== "FINDINGS" || result.validationChange !== "REJECTED"
      ? [
          outputConstraint(
            "inventoryChangeRequest",
            "rejected-findings-for-request",
          ),
        ]
      : []),
    ...(!linked || result.finalizationFindingIds?.includes(request.findingId)
      ? [outputConstraint(field("findingId"), "linked-content-finding")]
      : []),
  ];
  if (diagnostics.length !== 0)
    throw outputErrorBatch(
      "Inventory change request is inconsistent.",
      diagnostics,
    );
  return Object.freeze([
    Object.freeze({
      findingId: request.findingId,
      checkId: request.checkId,
      command,
      disposition: request.disposition,
    }),
  ]);
}

// Only the plan-execution terminal Reviewer schema carries the typed request;
// lazy confirmation keeps the shared review shape without it.
export function normalizeTerminalReviewResult(payload, previousFindings = []) {
  if (!isRecord(payload)) {
    throw outputError(
      "Reviewer returned an invalid review result.",
      outputConstraint("result", "object"),
    );
  }
  assertExactOutputFields(payload, TERMINAL_REVIEW_RESULT_FIELDS);
  const { inventoryChangeRequest, ...review } = payload;
  const result = normalizeReviewResult(review, previousFindings);
  const request = normalizeInventoryChangeRequest(
    inventoryChangeRequest,
    result,
  );
  return result.status === "PRODUCT_DECISION_REQUIRED"
    ? result
    : Object.freeze({ ...result, inventoryChangeRequest: request });
}

// Shared by terminal routing and the completed-response binding so both
// accept exactly the same validation-change decisions.
export function confirmationValidationChangeDiagnostics(
  result,
  validationChanged,
) {
  if (result.status === "PRODUCT_DECISION_REQUIRED") return [];
  return [
    ...((validationChanged && result.validationChange === "UNCHANGED") ||
    (!validationChanged && result.validationChange === "ACCEPTED")
      ? [
          {
            field: "validationChange",
            constraint: "matches-finalization-change",
          },
        ]
      : []),
    ...(result.validationChange === "REJECTED" && result.status !== "FINDINGS"
      ? [
          {
            field: "status",
            constraint: "findings-when-validation-rejected",
          },
        ]
      : []),
  ];
}

export function normalizeCleanConfirmationResult(
  payload,
  previousFindings = [],
) {
  if (
    !isRecord(payload) ||
    !["CLEAN", "FINDINGS", "PRODUCT_DECISION_REQUIRED"].includes(payload.status)
  ) {
    throw outputError("Worker returned an invalid clean confirmation result.");
  }
  const result = normalizeReviewResult(
    {
      ...payload,
      status: payload.status === "CLEAN" ? "APPROVED" : payload.status,
    },
    previousFindings,
  );
  return result.status === "APPROVED"
    ? Object.freeze({ ...result, status: "CLEAN" })
    : result;
}

export function normalizeResolutionResult(
  payload,
  blockers,
  arbitratedIds,
  { recoveryOnly = false } = {},
) {
  if (!isRecord(payload))
    throw outputError(
      "Worker returned an invalid finding resolution.",
      outputConstraint("result", "object"),
    );
  assertStructuredResultSize(payload);
  assertExactOutputFields(payload, [
    "status",
    "decisions",
    "reason",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ]);
  if (
    ![
      "RESOLVED",
      "BLOCKED",
      "VALIDATION_POLICY_BLOCKED",
      "PRODUCT_DECISION_REQUIRED",
      ...(recoveryOnly && blockers.length ? ["UNFINISHED"] : []),
    ].includes(payload.status)
  )
    throw outputError(
      "Worker returned an invalid finding-resolution status.",
      outputConstraint("status", "resolution-status"),
    );
  if (payload.status === "VALIDATION_POLICY_BLOCKED")
    return normalizeValidationPolicyBlocked(payload);
  if (payload.status === "PRODUCT_DECISION_REQUIRED") {
    assertEmptyOutputFields(payload, ["reason"], ["decisions"]);
    return Object.freeze({
      status: payload.status,
      decision: normalizeLiveProductDecision(payload),
    });
  }
  if (["BLOCKED", "UNFINISHED"].includes(payload.status)) {
    assertEmptyOutputFields(
      payload,
      ["question", "whyBlocked"],
      ["decisions", "options"],
    );
    return Object.freeze({
      status: payload.status,
      reason: normalizeText(
        payload.reason,
        "finding-resolution blocker",
        MAX_TEXT_LENGTH,
        INVALID_OUTPUT_CODE,
        outputConstraint("reason", "nonempty-plain-text-up-to-4000-characters"),
      ),
      evidence: normalizeTextList(
        payload.evidence,
        "finding-resolution blocker evidence",
        { code: INVALID_OUTPUT_CODE, diagnosticField: "evidence" },
      ),
    });
  }
  assertEmptyOutputFields(
    payload,
    ["reason", "question", "whyBlocked"],
    ["options", "evidence"],
  );
  if (!Array.isArray(payload.decisions) || payload.decisions.length > MAX_ITEMS)
    throw outputError(
      "Finding resolution has an invalid number of decisions.",
      outputConstraint("decisions", "array-up-to-32-items"),
    );
  const expectedIds = blockers.map(({ id }) => id).sort();
  const decisions = Object.freeze(
    payload.decisions.map((decision, index) => {
      const field = `decisions[${index}]`;
      if (!isRecord(decision))
        throw outputError(
          "Worker returned an invalid finding decision.",
          outputConstraint(field, "object"),
        );
      assertExactOutputFields(
        decision,
        ["id", "decision", "reason", "evidence"],
        field,
      );
      if (
        typeof decision.id !== "string" ||
        !/^(?:R|F)[1-9][0-9]{0,8}$/u.test(decision.id) ||
        !expectedIds.includes(decision.id)
      )
        throw outputError(
          "Finding decision must identify a current blocker.",
          outputConstraint(`${field}.id`, "current-blocker-id"),
        );
      if (!["FIX", "DISPUTE"].includes(decision.decision))
        throw outputError(
          "Worker returned an invalid finding disposition.",
          outputConstraint(`${field}.decision`, "fix-or-dispute"),
        );
      if (
        decision.decision === "DISPUTE" &&
        (decision.id.startsWith("F") || arbitratedIds.has(decision.id))
      )
        throw outputError(
          "This blocker cannot be disputed.",
          outputConstraint(`${field}.decision`, "disputable-blocker-only"),
        );
      return Object.freeze({
        id: decision.id,
        decision: decision.decision,
        reason: normalizeText(
          decision.reason,
          "finding decision reason",
          MAX_TEXT_LENGTH,
          INVALID_OUTPUT_CODE,
          outputConstraint(
            `${field}.reason`,
            "nonempty-plain-text-up-to-4000-characters",
          ),
        ),
        evidence: normalizeTextList(
          decision.evidence,
          "finding decision evidence",
          {
            allowEmpty: decision.decision === "FIX",
            code: INVALID_OUTPUT_CODE,
            diagnosticField: `${field}.evidence`,
          },
        ),
      });
    }),
  );
  const actualIds = decisions.map(({ id }) => id).sort();
  if (
    decisions.length !== blockers.length ||
    new Set(actualIds).size !== actualIds.length ||
    actualIds.some((id, index) => id !== expectedIds[index])
  )
    throw outputError(
      "Worker must resolve every current blocker exactly once.",
      outputConstraint("decisions", "every-current-blocker-exactly-once"),
    );
  return Object.freeze({ status: payload.status, decisions });
}

export function normalizeReconsiderationResult(payload, disputes) {
  if (
    !isRecord(payload) ||
    !["RESOLVED", "PRODUCT_DECISION_REQUIRED"].includes(payload.status)
  ) {
    throw outputError("Reviewer returned an invalid dispute reconsideration.");
  }
  assertStructuredResultSize(payload);
  if (payload.status === "PRODUCT_DECISION_REQUIRED") {
    if (!emptyArray(payload.decisions)) {
      throw outputError("Product decision must not include dispute decisions.");
    }
    return Object.freeze({
      status: payload.status,
      decision: normalizeLiveProductDecision(payload),
    });
  }
  if (!emptyDecision(payload) || !Array.isArray(payload.decisions)) {
    throw outputError("Dispute reconsideration contains inapplicable fields.");
  }
  const expectedIds = disputes.map(({ findingId }) => findingId).sort();
  const decisions = Object.freeze(
    payload.decisions.map((decision) => {
      if (
        !isRecord(decision) ||
        !["WITHDRAW", "UPHOLD"].includes(decision.direction) ||
        !expectedIds.includes(decision.id)
      ) {
        throw outputError("Reviewer returned an invalid dispute decision.");
      }
      return Object.freeze({
        findingId: decision.id,
        direction: decision.direction,
        reason: normalizeText(
          decision.reason,
          `dispute ${decision.id} reconsideration`,
          MAX_TEXT_LENGTH,
          INVALID_OUTPUT_CODE,
        ),
        evidence: normalizeOptionalEvidence(
          decision.evidence,
          `dispute ${decision.id} reconsideration evidence`,
        ),
      });
    }),
  );
  const actualIds = decisions.map(({ findingId }) => findingId).sort();
  if (
    decisions.length !== disputes.length ||
    new Set(actualIds).size !== actualIds.length ||
    actualIds.some((id, index) => id !== expectedIds[index])
  ) {
    throw outputError("Reviewer must reconsider every dispute exactly once.");
  }
  return Object.freeze({ status: payload.status, decisions });
}

export function normalizeFindingArbitration(payload) {
  assertStepAssessment(payload?.stepAssessment);
  const directions = [
    "WORKER_CORRECT",
    "REVIEWER_CORRECT",
    "REQUIREMENT_AMBIGUOUS",
  ];
  if (!isRecord(payload) || !directions.includes(payload.direction)) {
    throw outputError("Arbiter returned an invalid finding direction.");
  }
  assertStructuredResultSize(payload);
  const rationale = normalizeText(
    payload.rationale,
    "finding arbitration rationale",
    MAX_TEXT_LENGTH,
    INVALID_OUTPUT_CODE,
  );
  if (payload.direction === "REQUIREMENT_AMBIGUOUS") {
    return Object.freeze({
      direction: payload.direction,
      rationale,
      decision: normalizeLiveProductDecision(payload),
    });
  }
  if (!emptyDecision(payload)) {
    throw outputError("Finding arbitration contains inapplicable fields.");
  }
  return Object.freeze({ direction: payload.direction, rationale });
}

// Fixed Runner-owned labels for the stagnation normalizer's own semantic
// rejections; public activity never carries provider content.
const INACTIVE_FOR_DIRECTION = Object.freeze([
  "inactive-for-continue-fixes",
  "inactive-for-rework-implementation",
  "inactive-for-reconsider-findings",
]);
const INACTIVE_DECISION_FIELD = Object.freeze([
  "inactive-for-plan-revision",
  ...INACTIVE_FOR_DIRECTION,
]);
// Fixed labels for the shared normalizeText branches, by its textViolation.
const STAGNATION_TEXT_CONSTRAINTS = Object.freeze({
  invalid: "nonblank-string",
  length: `up-to-${MAX_TEXT_LENGTH}-code-points`,
  control: "single-line-without-control-characters",
});
// Exactly the field/constraint pairs that the semantic branches below throw.
const STAGNATION_REJECTION_PAIRS = Object.freeze({
  direction: ["stagnation-direction"],
  rationale: Object.values(STAGNATION_TEXT_CONSTRAINTS),
  findingIds: [
    "inactive-for-product-decision",
    "inactive-for-plan-revision",
    "finding-id-array",
    "review-finding-id-pattern",
    "nonempty-for-reconsider-findings",
    "unique-finding-ids",
    "current-finding-ids",
    "inactive-for-continue-fixes",
    "inactive-for-rework-implementation",
  ],
  reason: [
    "inactive-for-product-decision",
    ...Object.values(STAGNATION_TEXT_CONSTRAINTS),
    ...INACTIVE_FOR_DIRECTION,
  ],
  question: INACTIVE_DECISION_FIELD,
  whyBlocked: INACTIVE_DECISION_FIELD,
  options: INACTIVE_DECISION_FIELD,
  evidence: [
    "nonempty-plain-text-list-up-to-32-items",
    ...INACTIVE_FOR_DIRECTION,
  ],
});
const STAGNATION_REJECTIONS = Object.freeze(
  Object.fromEntries(
    Object.entries(STAGNATION_REJECTION_PAIRS).map(([field, constraints]) => [
      field,
      Object.freeze(
        Object.fromEntries(
          constraints.map((constraint) => [
            constraint,
            outputConstraint(field, constraint),
          ]),
        ),
      ),
    ]),
  ),
);
const STAGNATION_INACTIVE_CONSTRAINTS = Object.freeze({
  CONTINUE_FIXES: "inactive-for-continue-fixes",
  REWORK_IMPLEMENTATION: "inactive-for-rework-implementation",
  RECONSIDER_FINDINGS: "inactive-for-reconsider-findings",
});

export function isStagnationRejection(value) {
  return (
    isRecord(value) &&
    typeof value.field === "string" &&
    typeof value.constraint === "string" &&
    Object.hasOwn(STAGNATION_REJECTIONS, value.field) &&
    Object.hasOwn(STAGNATION_REJECTIONS[value.field], value.constraint) &&
    STAGNATION_REJECTIONS[value.field][value.constraint] === value
  );
}

function stagnationRejectionError(message, field, constraint) {
  return Object.assign(outputError(message), {
    rejection: STAGNATION_REJECTIONS[field][constraint],
  });
}

// A constraint map selects the label of the failed shared text rule; an
// unresolved label attaches nothing and keeps the generic pause message.
function labeledStagnationText(normalize, field, constraints) {
  try {
    return normalize();
  } catch (cause) {
    const constraint =
      typeof constraints === "string"
        ? constraints
        : Object.hasOwn(constraints, cause?.textViolation ?? "")
          ? constraints[cause.textViolation]
          : undefined;
    if (
      cause?.code === INVALID_OUTPUT_CODE &&
      cause.diagnostic === undefined &&
      constraint !== undefined
    )
      cause.rejection = STAGNATION_REJECTIONS[field][constraint];
    throw cause;
  }
}

export function normalizeStagnationResult(payload, pipelineState) {
  assertStepAssessment(payload?.stepAssessment);
  const directions = [
    "CONTINUE_FIXES",
    "REWORK_IMPLEMENTATION",
    "RECONSIDER_FINDINGS",
    "PLAN_REVISION_REQUIRED",
    "PRODUCT_DECISION_REQUIRED",
  ];
  if (!isRecord(payload) || !directions.includes(payload.direction)) {
    throw stagnationRejectionError(
      "Arbiter returned an invalid stagnation direction.",
      "direction",
      "stagnation-direction",
    );
  }
  assertStructuredResultSize(payload);
  const rationale = labeledStagnationText(
    () =>
      normalizeText(
        payload.rationale,
        "stagnation rationale",
        MAX_TEXT_LENGTH,
        INVALID_OUTPUT_CODE,
      ),
    "rationale",
    STAGNATION_TEXT_CONSTRAINTS,
  );
  if (payload.direction === "PRODUCT_DECISION_REQUIRED") {
    const inactive = !emptyArray(payload.findingIds)
      ? "findingIds"
      : payload.reason !== ""
        ? "reason"
        : undefined;
    if (inactive !== undefined) {
      throw stagnationRejectionError(
        "Product decision contains inapplicable fields.",
        inactive,
        "inactive-for-product-decision",
      );
    }
    return Object.freeze({
      direction: payload.direction,
      rationale,
      decision: normalizeLiveProductDecision(payload),
    });
  }
  if (payload.direction === "PLAN_REVISION_REQUIRED") {
    const inactive = ["findingIds", "question", "whyBlocked", "options"].find(
      (field) =>
        field === "question" || field === "whyBlocked"
          ? payload[field] !== ""
          : !emptyArray(payload[field]),
    );
    if (inactive !== undefined) {
      throw stagnationRejectionError(
        "Plan revision contains inapplicable fields.",
        inactive,
        "inactive-for-plan-revision",
      );
    }
    return Object.freeze({
      direction: payload.direction,
      rationale,
      reason: labeledStagnationText(
        () =>
          normalizeText(
            payload.reason,
            "plan-revision reason",
            MAX_TEXT_LENGTH,
            INVALID_OUTPUT_CODE,
          ),
        "reason",
        STAGNATION_TEXT_CONSTRAINTS,
      ),
      evidence: labeledStagnationText(
        () =>
          normalizeTextList(payload.evidence, "plan-revision evidence", {
            code: INVALID_OUTPUT_CODE,
          }),
        "evidence",
        "nonempty-plain-text-list-up-to-32-items",
      ),
    });
  }
  const inactiveConstraint = STAGNATION_INACTIVE_CONSTRAINTS[payload.direction];
  const inactive =
    payload.reason !== "" ? "reason" : inactiveDecisionField(payload);
  if (inactive !== undefined) {
    throw stagnationRejectionError(
      "Stagnation result contains inapplicable fields.",
      inactive,
      inactiveConstraint,
    );
  }
  if (!Array.isArray(payload.findingIds)) {
    throw stagnationRejectionError(
      "Stagnation finding IDs are invalid.",
      "findingIds",
      "finding-id-array",
    );
  }
  const findingIds = payload.findingIds.map((id) => {
    if (!REVIEW_FINDING_ID_PATTERN.test(id)) {
      throw stagnationRejectionError(
        "Stagnation finding ID is invalid.",
        "findingIds",
        "review-finding-id-pattern",
      );
    }
    return id;
  });
  const currentFindingIds = new Set(pipelineState.findings.map(({ id }) => id));
  const findingConstraint =
    payload.direction !== "RECONSIDER_FINDINGS"
      ? findingIds.length === 0
        ? undefined
        : inactiveConstraint
      : findingIds.length === 0
        ? "nonempty-for-reconsider-findings"
        : new Set(findingIds).size !== findingIds.length
          ? "unique-finding-ids"
          : findingIds.some((id) => !currentFindingIds.has(id))
            ? "current-finding-ids"
            : undefined;
  if (findingConstraint !== undefined) {
    throw stagnationRejectionError(
      "Stagnation direction names inapplicable findings.",
      "findingIds",
      findingConstraint,
    );
  }
  return Object.freeze({
    direction: payload.direction,
    rationale,
    findingIds: Object.freeze(findingIds),
  });
}

export function normalizeResumeAction(value) {
  if (value === undefined || value === null) {
    return null;
  }
  if (
    !isRecord(value) ||
    !["extra-fix-rounds", "override-finding"].includes(value.type)
  ) {
    throw workflowError("Plan-execution resume action is invalid.");
  }
  if (
    value.type === "extra-fix-rounds" &&
    Object.keys(value).length === 2 &&
    Number.isSafeInteger(value.amount) &&
    value.amount > 0
  ) {
    return Object.freeze({ type: value.type, amount: value.amount });
  }
  if (
    value.type === "override-finding" &&
    Object.keys(value).length === 2 &&
    REVIEW_FINDING_ID_PATTERN.test(value.findingId)
  ) {
    return Object.freeze({ type: value.type, findingId: value.findingId });
  }
  throw workflowError("Plan-execution resume action is invalid.");
}

function normalizePendingEdit(value) {
  if (value === null) {
    return null;
  }
  if (
    !isRecord(value) ||
    Object.keys(value).length !== PENDING_EDIT_FIELDS.size ||
    Object.keys(value).some((field) => !PENDING_EDIT_FIELDS.has(field)) ||
    value.schemaVersion !== 1 ||
    typeof value.id !== "string" ||
    value.id.trim().length === 0 ||
    value.id !== value.id.trim() ||
    value.id.length > 256 ||
    /[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(value.id) ||
    typeof value.artifactRoot !== "string" ||
    !isAbsolute(value.artifactRoot) ||
    typeof value.transcriptPath !== "string" ||
    !isAbsolute(value.transcriptPath) ||
    !HASH_PATTERN.test(value.preEditorHash)
  ) {
    throw workflowError("Plan-execution pending edit is invalid.");
  }
  const expectedStates = {
    "clarification-answers": ["CLARIFY"],
    "product-decision": ["CLARIFY", "BOOTSTRAP", "IMPLEMENT"],
    "proactive-clarification": ["CLARIFY"],
  }[value.action];
  if (!expectedStates?.includes(value.suspendedState)) {
    throw workflowError("Plan-execution pending edit is invalid.");
  }
  return value;
}

function normalizeDisagreement(value) {
  if (value === null) {
    return null;
  }
  if (
    !isRecord(value) ||
    Object.keys(value).length !== 2 ||
    !Object.hasOwn(value, "description") ||
    !Object.hasOwn(value, "evidence")
  ) {
    throw workflowError("Plan-execution bootstrap disagreement is invalid.");
  }
  return Object.freeze({
    description: normalizeText(value.description, "bootstrap disagreement"),
    evidence: normalizeTextList(
      value.evidence,
      "bootstrap disagreement evidence",
    ),
  });
}

function normalizeBootstrapCorrection(correction) {
  if (
    !isRecord(correction) ||
    !hasExactFields(correction, BOOTSTRAP_CORRECTION_FIELDS) ||
    correction.attempt !== 1 ||
    !Array.isArray(correction.diagnostics) ||
    correction.diagnostics.length === 0 ||
    correction.diagnostics.length > MAX_VALIDATION_ITEMS
  ) {
    throw workflowError("Plan-execution bootstrap correction is invalid.");
  }
  const identities = new Set();
  let context;
  for (const diagnostic of correction.diagnostics) {
    if (!isOutputDiagnostic(diagnostic)) {
      throw workflowError("Plan-execution bootstrap correction is invalid.");
    }
    const validContext =
      (["finding-arbitration", "stagnation"].includes(diagnostic.contract) &&
        diagnostic.role === "arbiter") ||
      (["clarification", "compatibility"].includes(diagnostic.contract) &&
        diagnostic.role === "worker") ||
      (diagnostic.contract === "bootstrap" &&
        ["worker", "reviewer"].includes(diagnostic.role)) ||
      (diagnostic.contract === "bootstrap-reconciliation" &&
        diagnostic.role === "worker") ||
      (diagnostic.contract === "bootstrap-arbitration" &&
        diagnostic.role === "arbiter");
    const currentContext = `${diagnostic.role}\0${diagnostic.phase}\0${diagnostic.contract}`;
    const identity = `${diagnostic.field}\0${diagnostic.constraint}`;
    const validPhase = ["bootstrap", "validation-migration"].includes(
      diagnostic.phase,
    )
      ? [
          "bootstrap",
          "bootstrap-reconciliation",
          "bootstrap-arbitration",
        ].includes(diagnostic.contract)
      : diagnostic.phase === diagnostic.contract;
    if (
      !validPhase ||
      !validContext ||
      (context !== undefined && context !== currentContext) ||
      identities.has(identity)
    ) {
      throw workflowError("Plan-execution bootstrap correction is invalid.");
    }
    context = currentContext;
    identities.add(identity);
  }
  return correction;
}

function normalizeBootstrapCorrections(value) {
  if (!Array.isArray(value) || value.length > MAX_ITEMS) {
    throw workflowError("Plan-execution bootstrap corrections are invalid.");
  }
  const contexts = new Set();
  for (const correction of value) {
    normalizeBootstrapCorrection(correction);
    const diagnostic = correction.diagnostics[0];
    const context = `${diagnostic.role}\0${diagnostic.phase}\0${diagnostic.contract}`;
    if (contexts.has(context)) {
      throw workflowError(
        "Plan-execution bootstrap corrections must be unique.",
      );
    }
    contexts.add(context);
  }
  return value;
}

function normalizeFinalizationCorrection(value, planSteps) {
  if (
    !isRecord(value) ||
    !hasExactFields(value, FINALIZATION_CORRECTION_FIELDS) ||
    !Number.isSafeInteger(value.attempt) ||
    value.attempt < 1 ||
    value.attempt > MAX_FINALIZATION_CORRECTION_ATTEMPTS ||
    !Number.isSafeInteger(value.step) ||
    value.step < 1 ||
    value.step > (planSteps?.length ?? 0) ||
    !["resolved", "fallback"].includes(value.guidance) ||
    !HASH_PATTERN.test(value.contentFingerprint) ||
    !Array.isArray(value.diagnostics) ||
    value.diagnostics.length === 0 ||
    value.diagnostics.length > MAX_VALIDATION_ITEMS
  ) {
    throw workflowError("Plan-execution finalization correction is invalid.");
  }
  const identities = new Set();
  for (const diagnostic of value.diagnostics) {
    if (
      !isOutputDiagnostic(diagnostic) ||
      diagnostic.role !== "worker" ||
      diagnostic.phase !== "finalization" ||
      diagnostic.contract !== "finalization"
    ) {
      throw workflowError("Plan-execution finalization correction is invalid.");
    }
    const identity = `${diagnostic.field}\0${diagnostic.constraint}`;
    if (identities.has(identity)) {
      throw workflowError(
        "Plan-execution finalization correction diagnostics must be unique.",
      );
    }
    identities.add(identity);
  }
  return value;
}

function normalizeFinalizationCorrections(value, planSteps) {
  if (
    !Array.isArray(value) ||
    value.length > MAX_FINALIZATION_CORRECTION_ATTEMPTS
  ) {
    throw workflowError("Plan-execution finalization corrections are invalid.");
  }
  const previousDiagnostics = new Set();
  let scope = null;
  for (const [index, correction] of value.entries()) {
    normalizeFinalizationCorrection(correction, planSteps);
    const currentScope = `${correction.step}\0${correction.contentFingerprint}`;
    if (
      correction.attempt !== index + 1 ||
      (scope !== null && scope !== currentScope)
    ) {
      throw workflowError(
        "Plan-execution finalization corrections are inconsistent.",
      );
    }
    scope = currentScope;
    for (const diagnostic of correction.diagnostics) {
      const identity = `${diagnostic.field}\0${diagnostic.constraint}`;
      if (previousDiagnostics.has(identity)) {
        throw workflowError(
          "Plan-execution finalization correction diagnostics must be fresh.",
        );
      }
      previousDiagnostics.add(identity);
    }
  }
  return value;
}

function normalizeScopedCorrection(
  value,
  planSteps,
  { name, roles, phase, contract },
) {
  if (
    !isRecord(value) ||
    !hasExactFields(value, REVIEW_CORRECTION_FIELDS) ||
    value.attempt !== 1 ||
    !Number.isSafeInteger(value.step) ||
    value.step < 1 ||
    value.step > (planSteps?.length ?? 0) ||
    !HASH_PATTERN.test(value.contentFingerprint) ||
    !HASH_PATTERN.test(value.validationInfrastructureFingerprint) ||
    !Array.isArray(value.diagnostics) ||
    value.diagnostics.length === 0 ||
    value.diagnostics.length > MAX_DIAGNOSTIC_ITEMS
  ) {
    throw workflowError(`Plan-execution ${name} correction is invalid.`);
  }
  const identities = new Set();
  for (const diagnostic of value.diagnostics) {
    if (
      !isOutputDiagnostic(diagnostic) ||
      !roles.includes(diagnostic.role) ||
      diagnostic.phase !== phase ||
      diagnostic.contract !== contract
    ) {
      throw workflowError(`Plan-execution ${name} correction is invalid.`);
    }
    const identity = `${diagnostic.field}\0${diagnostic.constraint}`;
    if (identities.has(identity)) {
      throw workflowError(
        `Plan-execution ${name} correction diagnostics must be unique.`,
      );
    }
    identities.add(identity);
  }
  return value;
}

function normalizeReviewCorrection(value, planSteps) {
  return normalizeScopedCorrection(value, planSteps, {
    name: "review",
    roles: ["reviewer"],
    phase: "review",
    contract: "candidate-review",
  });
}

function normalizeConfirmationCorrection(value, planSteps) {
  return normalizeScopedCorrection(value, planSteps, {
    name: "confirmation",
    roles: ["worker", "reviewer"],
    phase: "confirmation",
    contract: "confirmation",
  });
}

function sameReviewCorrectionScope(left, right) {
  return (
    left.attempt === right.attempt &&
    left.step === right.step &&
    left.contentFingerprint === right.contentFingerprint &&
    left.validationInfrastructureFingerprint ===
      right.validationInfrastructureFingerprint
  );
}

function normalizeLazyCorrection(value, planSteps) {
  if (
    !isRecord(value) ||
    !hasExactFields(value, LAZY_CORRECTION_FIELDS) ||
    value.attempt !== 1 ||
    typeof value.fixRoundCharged !== "boolean" ||
    !Number.isSafeInteger(value.step) ||
    value.step < 1 ||
    value.step > (planSteps?.length ?? 0) ||
    !["CHECK_AND_FIX", "CLEAN_CONFIRM"].includes(value.phase) ||
    (value.phase === "CLEAN_CONFIRM" && value.fixRoundCharged) ||
    !HASH_PATTERN.test(value.contentFingerprint) ||
    !HASH_PATTERN.test(value.validationInfrastructureFingerprint) ||
    !Array.isArray(value.diagnostics) ||
    value.diagnostics.length === 0 ||
    value.diagnostics.length > MAX_DIAGNOSTIC_ITEMS
  ) {
    throw workflowError("Plan-execution lazy correction is invalid.");
  }
  const expectedPhase =
    value.phase === "CHECK_AND_FIX" ? "check-and-fix" : "clean-confirm";
  const expectedContract =
    value.phase === "CHECK_AND_FIX"
      ? "lazy-check-and-fix"
      : "lazy-clean-confirm";
  const identities = new Set();
  for (const diagnostic of value.diagnostics) {
    if (
      !isOutputDiagnostic(diagnostic) ||
      diagnostic.role !== "worker" ||
      diagnostic.phase !== expectedPhase ||
      diagnostic.contract !== expectedContract
    ) {
      throw workflowError("Plan-execution lazy correction is invalid.");
    }
    const identity = `${diagnostic.field}\0${diagnostic.constraint}`;
    if (identities.has(identity)) {
      throw workflowError("Plan-execution lazy correction is invalid.");
    }
    identities.add(identity);
  }
  return value;
}

function sameLazyCorrectionScope(left, right) {
  return (
    left.attempt === right.attempt &&
    left.step === right.step &&
    left.phase === right.phase &&
    left.contentFingerprint === right.contentFingerprint &&
    left.validationInfrastructureFingerprint ===
      right.validationInfrastructureFingerprint
  );
}

function normalizeLazyCorrections(value, planSteps) {
  if (!Array.isArray(value) || value.length > MAX_ITEMS) {
    throw workflowError("Plan-execution lazy corrections are invalid.");
  }
  const scopes = new Set();
  for (const correction of value) {
    normalizeLazyCorrection(correction, planSteps);
    const scope = [
      correction.step,
      correction.phase,
      correction.contentFingerprint,
      correction.validationInfrastructureFingerprint,
    ].join("\0");
    if (scopes.has(scope)) {
      throw workflowError("Plan-execution lazy corrections must be unique.");
    }
    scopes.add(scope);
  }
  return value;
}

function normalizedSummary(value, name) {
  return value === null ? null : normalizeSummary(value, name);
}

function assertExactFields(value, fields, name) {
  if (
    !isRecord(value) ||
    Object.keys(value).length !== fields.length ||
    fields.some((field) => !Object.hasOwn(value, field))
  ) {
    throw workflowError(`${name} is invalid.`);
  }
}

function assertResolutionReport(decisions) {
  try {
    if (
      !Array.isArray(decisions) ||
      decisions.length === 0 ||
      decisions.length > MAX_ITEMS ||
      decisions.some(
        (decision) =>
          typeof decision?.id !== "string" ||
          !/^(?:R|F)[1-9][0-9]{0,8}$/u.test(decision.id),
      )
    )
      throw workflowError("Invalid resolution report decisions.");
    const result = normalizeResolutionResult(
      {
        status: "RESOLVED",
        decisions,
        reason: "",
        question: "",
        options: [],
        whyBlocked: "",
        evidence: [],
      },
      decisions.map((decision) => ({ id: decision?.id })),
      new Set(),
    );
    if (!isDeepStrictEqual(result.decisions, decisions))
      throw workflowError(
        "Resolution report must contain normalized decisions.",
      );
  } catch {
    throw workflowError("Invalid resolution report decisions.");
  }
}

function assertCheckReport(checks) {
  try {
    if (!Array.isArray(checks) || checks.length === 0)
      throw workflowError("Invalid historical check report.");
    const requiredChecks = normalizeRequiredChecks(
      checks.map((check) => ({ id: check?.checkId, command: check?.command })),
      "ERR_INVALID_PLAN_EXECUTION_STATE",
    );
    // Historical NOT_RUN is a reported reservation, never execution authority.
    const trustedCommands = new Set(
      checks
        .filter((check) => check.status === "NOT_RUN")
        .map((check) => check.command),
    );
    const normalized = normalizeCheckResults(
      checks,
      requiredChecks,
      "ERR_INVALID_PLAN_EXECUTION_STATE",
      { trustedCommands },
    );
    if (!isDeepStrictEqual(normalized, checks))
      throw workflowError("Historical checks must be normalized.");
  } catch {
    throw workflowError("Invalid historical check report.");
  }
}

function assertReconsiderationReport(decisions) {
  try {
    if (
      !Array.isArray(decisions) ||
      decisions.length === 0 ||
      decisions.length > MAX_ITEMS ||
      decisions.some(
        (decision) =>
          typeof decision?.findingId !== "string" ||
          !REVIEW_FINDING_ID_PATTERN.test(decision.findingId),
      )
    )
      throw workflowError("Invalid reconsideration report decisions.");
    const result = normalizeReconsiderationResult(
      {
        status: "RESOLVED",
        decisions: decisions.map(({ findingId, ...decision }) => ({
          id: findingId,
          ...decision,
        })),
        question: "",
        options: [],
        whyBlocked: "",
        evidence: [],
      },
      decisions,
    );
    if (!isDeepStrictEqual(result.decisions, decisions))
      throw workflowError(
        "Reconsideration report must contain normalized decisions.",
      );
  } catch {
    throw workflowError("Invalid reconsideration report decisions.");
  }
}

// Accepted reports are context, never current blockers or validation evidence.
function normalizeWorkReports(reports) {
  if (
    !Array.isArray(reports) ||
    reports.length > 256 ||
    Buffer.byteLength(JSON.stringify(reports)) > 2 * 1024 * 1024
  ) {
    throw workflowError(
      "Work report history exceeds its bounded context capacity.",
    );
  }
  for (const [index, report] of reports.entries()) {
    if (!isRecord(report)) throw workflowError("Invalid work report history.");
    if (report.status === "UNFINISHED") {
      assertExactFields(
        report,
        ["step", "phase", "status", "reason", "evidence", "recovery"],
        "Unfinished repair report",
      );
      if (
        report.phase !== "RESOLVE_FINDINGS" ||
        !Number.isSafeInteger(report.step) ||
        report.step < 1
      )
        throw workflowError("Invalid unfinished repair checkpoint.");
      try {
        const normalized = normalizeResolutionResult(
          {
            status: "BLOCKED",
            reason: report.reason,
            evidence: report.evidence,
            decisions: [],
            question: "",
            options: [],
            whyBlocked: "",
          },
          [],
          new Set(),
        );
        if (
          !isDeepStrictEqual(normalized, {
            status: "BLOCKED",
            reason: report.reason,
            evidence: report.evidence,
          })
        )
          throw workflowError("Unfinished repair report must be normalized.");
      } catch {
        throw workflowError("Invalid unfinished repair report.");
      }
      assertRepairReport(report, reports.slice(0, index));
      continue;
    }
    if (report.status === "BLOCKED") {
      assertExactFields(
        report,
        ["step", "phase", "status", "reason", "evidence"],
        "Blocked work report",
      );
      if (
        !["IMPLEMENT", "CHECK_AND_FIX", "RESOLVE_FINDINGS"].includes(
          report.phase,
        ) ||
        !Number.isSafeInteger(report.step) ||
        report.step < 1
      )
        throw workflowError("Invalid blocked work report checkpoint.");
      try {
        const normalized = normalizeCheckAndFixResult({
          status: "BLOCKED",
          summary: "",
          reason: report.reason,
          evidence: report.evidence,
          question: "",
          options: [],
          whyBlocked: "",
        });
        if (
          !isDeepStrictEqual(normalized, {
            status: report.status,
            reason: report.reason,
            evidence: report.evidence,
          })
        )
          throw workflowError("Blocked work report must be normalized.");
      } catch {
        throw workflowError("Invalid blocked work report.");
      }
      continue;
    }
    const findingReport = ["CLEAN_CONFIRM", "REVIEW", "CONFIRM"].includes(
      report.phase,
    );
    const inventoryArbitration = [
      "ARBITRATE_BOOTSTRAP",
      "ARBITRATE_VALIDATION_MIGRATION",
    ].includes(report.phase);
    const arbitrationReport =
      inventoryArbitration ||
      ["ARBITRATE_FINDING", "ARBITRATE_STAGNATION"].includes(report.phase);
    const validStep =
      report.phase === "ARBITRATE_BOOTSTRAP"
        ? report.step === null
        : (report.phase === "ARBITRATE_VALIDATION_MIGRATION" &&
            report.step === null) ||
          (Number.isSafeInteger(report.step) && report.step >= 1);
    // Terminal confirmations may retain validation evidence without findings.
    const reportFields = ["RESOLVE_FINDINGS", "RECONSIDER_DISPUTES"].includes(
      report.phase,
    )
      ? ["decisions"]
      : arbitrationReport
        ? ["arbitration"]
        : report.phase === "CONFIRM"
          ? ["findings", "validationEvidence"].filter((field) =>
              Object.hasOwn(report, field),
            )
          : findingReport
            ? ["findings"]
            : ["summary"];
    assertExactFields(
      report,
      [
        "step",
        "phase",
        ...reportFields,
        ...(report.phase === "FINALIZE"
          ? ["issues", "checks", "evidence"].filter((field) =>
              Object.hasOwn(report, field),
            )
          : []),
      ],
      "Work report",
    );
    if (
      ![
        "IMPLEMENT",
        "CHECK_AND_FIX",
        "FINALIZE",
        "CLEAN_CONFIRM",
        "REVIEW",
        "CONFIRM",
        "RESOLVE_FINDINGS",
        "RECONSIDER_DISPUTES",
        "ARBITRATE_FINDING",
        "ARBITRATE_STAGNATION",
        "ARBITRATE_BOOTSTRAP",
        "ARBITRATE_VALIDATION_MIGRATION",
      ].includes(report.phase) ||
      !validStep
    ) {
      throw workflowError("Invalid work report checkpoint.");
    }
    if (report.phase === "RESOLVE_FINDINGS") {
      assertResolutionReport(report.decisions);
    } else if (report.phase === "RECONSIDER_DISPUTES") {
      assertReconsiderationReport(report.decisions);
    } else if (arbitrationReport) {
      // History admits question outcomes without widening active arbitration authority.
      const finding = report.phase === "ARBITRATE_FINDING";
      const arbitration = report.arbitration;
      assertExactFields(
        arbitration,
        [...(finding ? ["findingId"] : []), "direction", "rationale"],
        "Historical arbitration",
      );
      const directions = inventoryArbitration
        ? [
            "USE_WORKER",
            "USE_REVIEWER",
            "SYNTHESIZE",
            "PLAN_REVISION_REQUIRED",
            ...(report.phase === "ARBITRATE_BOOTSTRAP"
              ? ["PRODUCT_DECISION_REQUIRED"]
              : []),
          ]
        : finding
          ? ["WORKER_CORRECT", "REVIEWER_CORRECT", "REQUIREMENT_AMBIGUOUS"]
          : [
              "CONTINUE_FIXES",
              "REWORK_IMPLEMENTATION",
              "RECONSIDER_FINDINGS",
              "PRODUCT_DECISION_REQUIRED",
              "PLAN_REVISION_REQUIRED",
            ];
      if (
        (finding &&
          (typeof arbitration.findingId !== "string" ||
            !REVIEW_FINDING_ID_PATTERN.test(arbitration.findingId))) ||
        !directions.includes(arbitration.direction) ||
        normalizeText(
          arbitration.rationale,
          "historical arbitration rationale",
        ) !== arbitration.rationale
      )
        throw workflowError("Invalid normalized historical arbitration.");
    } else if (findingReport) {
      if (
        reportFields.length === 0 ||
        (Object.hasOwn(report, "findings") &&
          normalizePersistedFindings(report.findings).length === 0)
      )
        throw workflowError("Finding report must be nonempty.");
      if (Object.hasOwn(report, "validationEvidence")) {
        const evidence = normalizeTextList(
          report.validationEvidence,
          "terminal validation evidence report",
          { code: "ERR_INVALID_PLAN_EXECUTION_STATE" },
        );
        if (!isDeepStrictEqual(evidence, report.validationEvidence))
          throw workflowError(
            "Terminal validation evidence must be normalized.",
          );
      }
    } else {
      normalizeSummary(report.summary, "Worker work summary");
      if (Object.hasOwn(report, "checks")) assertCheckReport(report.checks);
      if (Object.hasOwn(report, "evidence")) {
        const evidence = normalizeTextList(
          report.evidence,
          "finalization report evidence",
          { code: "ERR_INVALID_PLAN_EXECUTION_STATE" },
        );
        if (!isDeepStrictEqual(evidence, report.evidence))
          throw workflowError(
            "Finalization report evidence must be normalized.",
          );
      }
      if (Object.hasOwn(report, "issues")) {
        const issues = normalizeFinalizationIssues(
          report.issues,
          "ERR_INVALID_PLAN_EXECUTION_STATE",
        );
        if (issues.length === 0 || !isDeepStrictEqual(issues, report.issues))
          throw workflowError(
            "Finalization report must contain normalized nonempty issues.",
          );
      }
    }
  }
  return reports;
}

export function retainWorkReport(reports, report) {
  const next = reports.some((previous) => isDeepStrictEqual(previous, report))
    ? reports
    : [...reports, report];
  return normalizeWorkReports(next);
}

function normalizePersistedFindings(
  value,
  name = "Plan-execution findings",
  maximum = MAX_ITEMS,
) {
  try {
    return normalizeReviewFindings(
      value,
      "ERR_INVALID_PLAN_EXECUTION_STATE",
      maximum,
    );
  } catch (cause) {
    throw new PlanExecutionWorkflowError(`${name} are invalid.`, {
      cause,
      code: "ERR_INVALID_PLAN_EXECUTION_STATE",
    });
  }
}

function normalizePersistedFinalization(value, allowEmpty = false) {
  if (value === null) {
    return null;
  }
  assertExactFields(
    value,
    [
      "status",
      "step",
      "skillPath",
      "summary",
      "issues",
      "requiredChecks",
      "validationInfrastructure",
      "validationInfrastructureFingerprint",
      "checks",
      "trustedCommandFingerprint",
      "trustedConfigurationFingerprint",
      "validationChanged",
      "fingerprint",
    ],
    "Plan-execution finalization result",
  );
  if (
    !["PASS", "FAIL"].includes(value.status) ||
    (value.step !== null &&
      (!Number.isSafeInteger(value.step) || value.step < 1)) ||
    !HASH_PATTERN.test(value.fingerprint)
  ) {
    throw workflowError("Plan-execution finalization result is invalid.");
  }
  if (value.skillPath !== null) {
    normalizeRelativePath(
      value.skillPath,
      "finalization skill path",
      "ERR_INVALID_PLAN_EXECUTION_STATE",
    );
  }
  const summary = normalizeSummary(value.summary, "finalization summary");
  const issues = normalizeFinalizationIssues(
    value.issues,
    "ERR_INVALID_PLAN_EXECUTION_STATE",
  );
  if (
    (value.status === "PASS" && issues.length !== 0) ||
    (value.status === "FAIL" && issues.length === 0) ||
    typeof value.validationChanged !== "boolean" ||
    !HASH_PATTERN.test(value.validationInfrastructureFingerprint) ||
    !HASH_PATTERN.test(value.trustedCommandFingerprint) ||
    !HASH_PATTERN.test(value.trustedConfigurationFingerprint)
  ) {
    throw workflowError("Plan-execution finalization result is inconsistent.");
  }
  const requiredChecks = normalizeRequiredChecks(
    value.requiredChecks,
    "ERR_INVALID_PLAN_EXECUTION_STATE",
    { allowEmpty },
  );
  const validationInfrastructure = normalizeValidationInfrastructure(
    value.validationInfrastructure,
    "ERR_INVALID_PLAN_EXECUTION_STATE",
  );
  if (
    !Array.isArray(value.checks) ||
    value.checks.length !== requiredChecks.length
  ) {
    throw workflowError("Plan-execution check evidence is incomplete.");
  }
  const checks = value.checks.map((check, index) => {
    if (
      !isRecord(check) ||
      !hasExactFields(check, PERSISTED_CHECK_RESULT_FIELDS)
    ) {
      throw workflowError("Plan-execution check evidence is invalid.");
    }
    const [normalized] = normalizeCheckResults(
      [
        {
          checkId: check.checkId,
          command: check.command,
          status: check.status,
          evidence: check.evidence,
        },
      ],
      [requiredChecks[index]],
      "ERR_INVALID_PLAN_EXECUTION_STATE",
    );
    const runnerResult = check.executor === "runner";
    const validRunnerResult =
      runnerResult &&
      !check.timedOut &&
      ((check.status === "PASS" &&
        check.exitCode === 0 &&
        check.signal === null) ||
        (check.status === "FAIL" &&
          (check.exitCode === null || check.exitCode !== 0) &&
          (check.exitCode !== null || check.signal !== null)));
    if (
      !["agent", "runner"].includes(check.executor) ||
      !["PASS", "FAIL"].includes(check.status) ||
      typeof check.timedOut !== "boolean" ||
      (runnerResult
        ? !HASH_PATTERN.test(check.commandIdentity) ||
          (check.exitCode !== null && !Number.isSafeInteger(check.exitCode)) ||
          (check.signal !== null &&
            (typeof check.signal !== "string" || check.signal.length > 32)) ||
          !validRunnerResult
        : check.commandIdentity !== null ||
          check.exitCode !== null ||
          check.signal !== null ||
          check.timedOut)
    ) {
      throw workflowError("Plan-execution check executor evidence is invalid.");
    }
    return Object.freeze({
      ...normalized,
      executor: check.executor,
      commandIdentity: check.commandIdentity,
      exitCode: check.exitCode,
      signal: check.signal,
      timedOut: check.timedOut,
    });
  });
  if (
    (value.status === "PASS" &&
      checks.some(({ status }) => status !== "PASS")) ||
    (value.status === "FAIL" &&
      !allowEmpty &&
      !checks.some(({ status }) => status === "FAIL"))
  ) {
    throw workflowError("Plan-execution check evidence is inconsistent.");
  }
  return Object.freeze({
    status: value.status,
    step: value.step,
    skillPath: value.skillPath,
    summary,
    issues,
    requiredChecks,
    validationInfrastructure,
    validationInfrastructureFingerprint:
      value.validationInfrastructureFingerprint,
    checks: Object.freeze(checks),
    trustedCommandFingerprint: value.trustedCommandFingerprint,
    trustedConfigurationFingerprint: value.trustedConfigurationFingerprint,
    validationChanged: value.validationChanged,
    fingerprint: value.fingerprint,
  });
}

/** Constructs the canonical persisted Worker and runner finalization tuple. */
export function createPersistedFinalizationEvidence({
  step = null,
  allowEmpty = false,
  workerResult,
  issues,
  checks,
  validationInfrastructureFingerprint,
  trustedCommandFingerprint,
  trustedConfigurationFingerprint,
  validationChanged,
  fingerprint,
}) {
  const status = issues.length === 0 ? "PASS" : "FAIL";
  return normalizePersistedFinalization(
    {
      status,
      step,
      skillPath: workerResult.skillPath,
      summary:
        status === workerResult.status
          ? workerResult.summary
          : "The project finalization procedure found blocking failures.",
      issues,
      requiredChecks: workerResult.requiredChecks,
      validationInfrastructure: workerResult.validationInfrastructure,
      validationInfrastructureFingerprint,
      checks,
      trustedCommandFingerprint,
      trustedConfigurationFingerprint,
      validationChanged,
      fingerprint,
    },
    allowEmpty,
  );
}

function normalizePersistedValidation(
  value,
  name,
  stepCount,
  allowLegacy,
  trustedCommands,
  allowEmpty = false,
) {
  if (value === null) {
    return null;
  }
  assertExactFields(
    value,
    [
      "requiredChecks",
      "validationInfrastructure",
      "capabilityRequirements",
      "environmentBlockers",
    ],
    name,
  );
  normalizeRequiredChecks(
    value.requiredChecks,
    "ERR_INVALID_PLAN_EXECUTION_STATE",
    {
      maxItems: MAX_BOOTSTRAP_ITEMS,
      allowEmpty,
      scoped:
        !allowLegacy ||
        (Array.isArray(value.requiredChecks) &&
          value.requiredChecks.some(
            (check) => isRecord(check) && Object.hasOwn(check, "steps"),
          )),
      stepCount,
    },
  );
  normalizeValidationInfrastructure(
    value.validationInfrastructure,
    "ERR_INVALID_PLAN_EXECUTION_STATE",
    { maxItems: MAX_BOOTSTRAP_ITEMS },
  );
  if (
    !(
      value.capabilityRequirements === null &&
      value.environmentBlockers === null
    ) &&
    !validCapabilityReports(value, value.requiredChecks, trustedCommands, {
      legacy: true,
    })
  )
    throw workflowError("Persisted capability reports are invalid.");
  return value;
}

function validateValidationSchedule(state, planSteps, validations) {
  if (state.validationScopeLegacy || state.resolvedSummary === null) {
    if (
      state.validationSchedule !== null ||
      state.validationAmendment !== null
    ) {
      throw workflowError(
        "Unestablished validation cannot carry a scoped schedule.",
      );
    }
    return;
  }
  if (
    !planSteps ||
    validations[0] === null ||
    (executionPolicy(state.settings).independentBootstrap &&
      validations[1] === null)
  ) {
    throw workflowError(
      "Scoped validation requires every active role's assignments.",
    );
  }
  const receipt = [
    ...(state.effectiveValidation ?? []),
    ...(state.replacementExecution?.inputChanges ?? [])
      .flatMap(({ validation }) => (validation === null ? [] : [validation]))
      .reverse(),
  ].find(
    (entry) =>
      entry.schedule !== null &&
      entry.revision === state.validationSchedule?.effectivePlan?.revision,
  );
  const expected =
    receipt?.schedule ??
    deriveValidationSchedule(
      validations,
      planKindPolicy(state.planKind).parse(state.canonicalPlan).steps.length,
    );
  if (
    !isDeepStrictEqual(state.validationSchedule, expected) ||
    expected.steps.some(
      ({ commandIndexes }) =>
        (state.planKind !== "custom" && commandIndexes.length === 0) ||
        commandIndexes.length > MAX_VALIDATION_ITEMS,
    ) ||
    validationCatalog(state).length > MAX_VALIDATION_ITEMS
  ) {
    throw workflowError(
      "Validation schedule does not preserve the accepted role assignments.",
    );
  }
  const step = state.currentStep ?? completedStepCount(state);
  // Frozen-plan declarations remain historical evidence after revision
  // acceptance. They cannot select replacement work; its receipts are separate.
  let checks = scheduledChecks(
    {
      ...state,
      effectivePlanRevisions: {
        revisions: state.effectivePlanRevisions.revisions.filter(
          (entry) =>
            entry.number <=
            (state.validationSchedule?.effectivePlan?.revision ?? 0),
        ),
      },
    },
    step,
  );
  if (state.validationAmendment !== null) {
    const amendment = state.validationAmendment;
    assertExactFields(
      amendment,
      ["step", "requiredChecks", "confirmationFingerprint"],
      "Validation amendment",
    );
    if (
      amendment.step !== step ||
      !HASH_PATTERN.test(amendment.confirmationFingerprint)
    ) {
      throw workflowError(
        "A validation amendment may affect only the current step.",
      );
    }
    checks = normalizePhaseSafeRequiredChecks(
      amendment.requiredChecks,
      "ERR_INVALID_PLAN_EXECUTION_STATE",
      { allowEmpty: state.planKind === "custom" },
    );
  }
  if (!isDeepStrictEqual(state.requiredChecks, checks)) {
    throw workflowError(
      "Active validation does not match the selected plan step.",
    );
  }
}

export function normalizePersistedReview(value) {
  if (value === null) {
    return null;
  }
  const hasFindingReview =
    isRecord(value) && Object.hasOwn(value, "findingReview");
  assertExactFields(
    value,
    [
      "status",
      "validationChange",
      "validationEvidence",
      "fingerprint",
      "validationTupleFingerprint",
      ...(hasFindingReview ? ["findingReview"] : []),
    ],
    "Plan-execution review result",
  );
  if (
    !["APPROVED", "FINDINGS"].includes(value.status) ||
    !["UNCHANGED", "ACCEPTED", "REJECTED"].includes(value.validationChange) ||
    (value.validationTupleFingerprint !== null &&
      !HASH_PATTERN.test(value.validationTupleFingerprint)) ||
    !HASH_PATTERN.test(value.fingerprint)
  ) {
    throw workflowError("Plan-execution review result is invalid.");
  }
  normalizeTextList(value.validationEvidence, "review validation evidence", {
    allowEmpty: value.validationChange === "UNCHANGED",
    code: "ERR_INVALID_PLAN_EXECUTION_STATE",
  });
  const rejected = value.validationChange === "REJECTED";
  if (rejected && !hasFindingReview)
    throw workflowError("Rejected terminal review requires finding evidence.");
  if (value.status === "APPROVED" && (rejected || hasFindingReview)) {
    throw workflowError("Plan-execution review result is inconsistent.");
  }
  if (hasFindingReview) {
    const report = value.findingReview;
    if (report?.legacy === true) {
      assertExactFields(report, ["legacy"], "Legacy terminal finding review");
      return value;
    }
    assertExactFields(
      report,
      ["findings", "finalizationFindingIds"],
      "Terminal finding review",
    );
    const code = "ERR_INVALID_PLAN_EXECUTION_STATE";
    const findings = normalizeReviewFindings(report.findings, code);
    if (findings.length === 0 || !isDeepStrictEqual(findings, report.findings))
      throw workflowError("Terminal finding review is inconsistent.");
    normalizeFinalizationFindingIds(
      report.finalizationFindingIds,
      findings,
      rejected,
      code,
    );
  }
  return value;
}

export function normalizePersistedCandidateReview(value) {
  if (value === null) {
    return null;
  }
  const legacy =
    isRecord(value) && Object.hasOwn(value, "legacyOverrideFindingIds");
  const scoped = isRecord(value) && Object.hasOwn(value, "findingFingerprints");
  assertExactFields(
    value,
    [
      "status",
      "findingIds",
      "fingerprint",
      ...(legacy ? ["legacyOverrideFindingIds"] : []),
      ...(scoped ? ["findingFingerprints"] : []),
    ],
    "Plan-execution candidate-review result",
  );
  if (
    !["APPROVED", "FINDINGS"].includes(value.status) ||
    !Array.isArray(value.findingIds) ||
    value.findingIds.length > MAX_ITEMS ||
    value.findingIds.some((id) => !REVIEW_FINDING_ID_PATTERN.test(id)) ||
    new Set(value.findingIds).size !== value.findingIds.length ||
    (value.status === "APPROVED") !== (value.findingIds.length === 0) ||
    !HASH_PATTERN.test(value.fingerprint) ||
    (scoped &&
      (legacy ||
        value.status !== "FINDINGS" ||
        !Array.isArray(value.findingFingerprints) ||
        value.findingFingerprints.length !== value.findingIds.length ||
        value.findingFingerprints.some(
          (fingerprint) => !HASH_PATTERN.test(fingerprint),
        ))) ||
    (legacy &&
      (!Array.isArray(value.legacyOverrideFindingIds) ||
        value.legacyOverrideFindingIds.length === 0 ||
        new Set(value.legacyOverrideFindingIds).size !==
          value.legacyOverrideFindingIds.length ||
        value.legacyOverrideFindingIds.some(
          (id) => !value.findingIds.includes(id),
        )))
  ) {
    throw workflowError("Plan-execution candidate-review result is invalid.");
  }
  return value;
}

function normalizeStringCountRecord(
  value,
  name,
  maximum = MAX_DIAGNOSTIC_ITEMS,
) {
  if (!isRecord(value) || Object.keys(value).length > maximum) {
    throw workflowError(`${name} is invalid.`);
  }
  for (const [id, count] of Object.entries(value)) {
    if (
      !REVIEW_FINDING_ID_PATTERN.test(id) ||
      !Number.isSafeInteger(count) ||
      count < 1
    ) {
      throw workflowError(`${name} is invalid.`);
    }
  }
  return value;
}

function normalizePendingDisputes(value) {
  if (!Array.isArray(value) || value.length > MAX_ITEMS) {
    throw workflowError("Plan-execution pending disputes are invalid.");
  }
  const disputes = value.map((dispute) => {
    assertExactFields(
      dispute,
      ["findingId", "reason", "evidence"],
      "Plan-execution pending dispute",
    );
    if (!REVIEW_FINDING_ID_PATTERN.test(dispute.findingId)) {
      throw workflowError("Plan-execution pending dispute is invalid.");
    }
    normalizeText(dispute.reason, `dispute ${dispute.findingId} reason`);
    normalizeTextList(
      dispute.evidence,
      `dispute ${dispute.findingId} evidence`,
    );
    return dispute;
  });
  if (
    new Set(disputes.map(({ findingId }) => findingId)).size !== disputes.length
  ) {
    throw workflowError("Plan-execution pending disputes must be unique.");
  }
  return value;
}

function normalizeDisputeHistory(value) {
  if (!Array.isArray(value) || value.length > MAX_WORKING_FINDING_DECISIONS) {
    throw workflowError("Plan-execution dispute history is invalid.");
  }
  for (const entry of value) {
    assertExactFields(
      entry,
      [
        "findingId",
        "attempt",
        "direction",
        "workerReason",
        "workerEvidence",
        "reviewerReason",
        "reviewerEvidence",
      ],
      "Plan-execution dispute history entry",
    );
    if (
      !REVIEW_FINDING_ID_PATTERN.test(entry.findingId) ||
      !Number.isSafeInteger(entry.attempt) ||
      entry.attempt < 1 ||
      !["WITHDRAW", "UPHOLD"].includes(entry.direction)
    ) {
      throw workflowError("Plan-execution dispute history entry is invalid.");
    }
    normalizeText(entry.workerReason, "dispute Worker reason");
    normalizeTextList(entry.workerEvidence, "dispute Worker evidence");
    normalizeText(entry.reviewerReason, "dispute Reviewer reason");
    normalizeTextList(entry.reviewerEvidence, "dispute Reviewer evidence", {
      allowEmpty: true,
    });
  }
  return value;
}

function normalizeFindingArbitrations(value) {
  if (!Array.isArray(value) || value.length > MAX_WORKING_FINDING_DECISIONS) {
    throw workflowError("Plan-execution finding arbitrations are invalid.");
  }
  for (const entry of value) {
    assertExactFields(
      entry,
      ["findingId", "direction", "rationale"],
      "Plan-execution finding arbitration",
    );
    if (
      !REVIEW_FINDING_ID_PATTERN.test(entry.findingId) ||
      !["WORKER_CORRECT", "REVIEWER_CORRECT"].includes(entry.direction)
    ) {
      throw workflowError("Plan-execution finding arbitration is invalid.");
    }
    normalizeText(entry.rationale, "finding arbitration rationale");
  }
  if (new Set(value.map(({ findingId }) => findingId)).size !== value.length) {
    throw workflowError("Plan-execution finding arbitrations must be unique.");
  }
  return value;
}

function normalizeCorrectionHistory(value) {
  if (!Array.isArray(value) || value.length > MAX_DIAGNOSTIC_ITEMS) {
    throw workflowError("Plan-execution correction history is invalid.");
  }
  for (const entry of value) {
    assertExactFields(
      entry,
      ["round", "fingerprint", "finalizationIssueIds", "findingIds"],
      "Plan-execution correction history entry",
    );
    if (
      !Number.isSafeInteger(entry.round) ||
      entry.round < 1 ||
      !HASH_PATTERN.test(entry.fingerprint) ||
      !Array.isArray(entry.finalizationIssueIds) ||
      !Array.isArray(entry.findingIds) ||
      entry.findingIds.length > MAX_CORRECTION_FINDINGS ||
      entry.finalizationIssueIds.some(
        (id) => !FINALIZATION_ISSUE_ID_PATTERN.test(id),
      ) ||
      entry.findingIds.some((id) => !REVIEW_FINDING_ID_PATTERN.test(id)) ||
      new Set(entry.finalizationIssueIds).size !==
        entry.finalizationIssueIds.length ||
      new Set(entry.findingIds).size !== entry.findingIds.length ||
      (entry.finalizationIssueIds.length === 0) ===
        (entry.findingIds.length === 0)
    ) {
      throw workflowError(
        "Plan-execution correction history entry is invalid.",
      );
    }
  }
  return value;
}

function normalizeDirection(value, name, directions) {
  if (value === null) {
    return null;
  }
  assertExactFields(value, ["direction", "rationale"], name);
  if (!directions.includes(value.direction)) {
    throw workflowError(`${name} is invalid.`);
  }
  normalizeText(value.rationale, `${name} rationale`);
  return value;
}

function normalizeFindingOverrides(
  value,
  { allowEvidence = false, contentLimit = MAX_FINDING_OVERRIDES } = {},
) {
  if (
    !Array.isArray(value) ||
    value.length > contentLimit + (allowEvidence ? MAX_FINDING_OVERRIDES : 0)
  ) {
    throw workflowError("Plan-execution finding overrides are invalid.");
  }
  const identities = new Set();
  let evidenceCount = 0;
  for (const entry of value) {
    const evidence =
      isRecord(entry) && Object.hasOwn(entry, "findingFingerprint");
    const content =
      isRecord(entry) && Object.hasOwn(entry, "contentFindingFingerprint");
    assertExactFields(
      entry,
      [
        "findingId",
        "fingerprint",
        ...(evidence ? ["findingFingerprint"] : []),
        ...(content ? ["contentFindingFingerprint"] : []),
      ],
      "Plan-execution finding override",
    );
    if (
      !REVIEW_FINDING_ID_PATTERN.test(entry.findingId) ||
      !HASH_PATTERN.test(entry.fingerprint) ||
      (evidence &&
        (!allowEvidence ||
          content ||
          !HASH_PATTERN.test(entry.findingFingerprint))) ||
      (content && !HASH_PATTERN.test(entry.contentFindingFingerprint))
    ) {
      throw workflowError("Plan-execution finding override is invalid.");
    }
    const identity = `${entry.findingId}\0${entry.fingerprint}\0${evidence ? "evidence" : "content"}\0${entry.findingFingerprint ?? entry.contentFindingFingerprint ?? ""}`;
    if (identities.has(identity)) {
      throw workflowError("Plan-execution finding overrides must be unique.");
    }
    identities.add(identity);
    if (evidence) evidenceCount++;
  }
  if (
    evidenceCount > MAX_FINDING_OVERRIDES ||
    value.length - evidenceCount > contentLimit
  )
    throw workflowError("Plan-execution finding overrides are invalid.");
  return value;
}

export function assertFindingHistory(state) {
  if (!Object.hasOwn(state, "findingHistory")) return;
  const history = state.findingHistory;
  assertExactFields(
    history,
    ["step", "revisionFingerprint", "overrides", "decisions"],
    "Finding history",
  );
  normalizeFindingOverrides(history.overrides, {
    contentLimit: MAX_RETAINED_FINDING_OVERRIDES,
  });
  const scope = findingHistoryScope(state);
  const independent = executionPolicy(state.settings).independentReview;
  if (
    !state.preflightComplete ||
    !Number.isSafeInteger(history.step) ||
    history.step < 1 ||
    history.step !== scope.step ||
    history.revisionFingerprint !== scope.revisionFingerprint ||
    (!independent && history.overrides.length > 0) ||
    history.overrides.some(
      (entry) => !Object.hasOwn(entry, "contentFindingFingerprint"),
    ) ||
    !Array.isArray(history.decisions) ||
    (history.overrides.length === 0 && history.decisions.length === 0)
  )
    throw workflowError("Plan-execution finding history is invalid.");

  const versions = new Set();
  for (const decision of history.decisions) {
    assertExactFields(
      decision,
      [
        "id",
        "fingerprint",
        "disputeCounts",
        "disputeHistory",
        "findingArbitrations",
        "sameFindingRounds",
      ],
      "Finding history decision",
    );
    const {
      id,
      fingerprint,
      disputeCounts,
      disputeHistory,
      findingArbitrations,
      sameFindingRounds,
    } = decision;
    normalizeStringCountRecord(disputeCounts, "Historical dispute count", 1);
    normalizeStringCountRecord(
      sameFindingRounds,
      "Historical finding rounds",
      1,
    );
    normalizeDisputeHistory(disputeHistory);
    normalizeFindingArbitrations(findingArbitrations);
    const version = `${id}:${fingerprint}`;
    if (
      !REVIEW_FINDING_ID_PATTERN.test(id) ||
      !HASH_PATTERN.test(fingerprint) ||
      versions.has(version) ||
      [disputeCounts, sameFindingRounds].some((counts) =>
        Object.keys(counts).some((entry) => entry !== id),
      ) ||
      disputeHistory.length > 1 ||
      disputeHistory.some(
        ({ findingId, attempt }) =>
          findingId !== id || attempt > (disputeCounts[id] ?? 0),
      ) ||
      findingArbitrations.some(({ findingId }) => findingId !== id) ||
      (disputeCounts[id] ?? 0) > state.settings.maxDisputesPerFinding ||
      (!independent &&
        (Object.keys(disputeCounts).length > 0 ||
          findingArbitrations.length > 0))
    )
      throw workflowError(
        "Plan-execution historical finding decision is invalid.",
      );
    versions.add(version);
  }
  if (!independent && history.overrides.length > 0)
    throw workflowError(
      "Plan-execution historical overrides are inapplicable.",
    );
}

function normalizePendingCommit(value) {
  if (value === null) {
    return null;
  }
  assertExactFields(
    value,
    ["status", "authorization", "preEffectRejection"],
    "Plan-execution pending commit",
  );
  if (!["prepared", "consumed"].includes(value.status)) {
    throw workflowError("Plan-execution pending commit is invalid.");
  }
  const authorization = value.authorization;
  assertExactFields(
    authorization,
    COMMIT_AUTHORIZATION_FIELDS,
    "Plan-execution commit authorization",
  );
  if (
    authorization.schemaVersion !== 1 ||
    typeof authorization.id !== "string" ||
    authorization.id.length === 0 ||
    typeof authorization.projectPath !== "string" ||
    !isAbsolute(authorization.projectPath) ||
    resolve(authorization.projectPath) !== authorization.projectPath ||
    !OBJECT_ID_PATTERN.test(authorization.expectedHead) ||
    (authorization.expectedBranch !== null &&
      (typeof authorization.expectedBranch !== "string" ||
        authorization.expectedBranch.length === 0)) ||
    [
      "expectedRefsFingerprint",
      "expectedOtherRefsFingerprint",
      "expectedContentFingerprint",
      "expectedIndexFingerprint",
      "expectedRemoteConfigurationFingerprint",
      "expectedIdentityFingerprint",
      "expectedAuthorIdentityFingerprint",
      "expectedCommitterIdentityFingerprint",
    ].some((field) => !HASH_PATTERN.test(authorization[field])) ||
    typeof authorization.subject !== "string" ||
    authorization.subject.length === 0 ||
    authorization.subject.trim() !== authorization.subject ||
    /[\0\r\n]/u.test(authorization.subject) ||
    [...authorization.subject].length > 72
  ) {
    throw workflowError("Plan-execution commit authorization is invalid.");
  }
  if (value.preEffectRejection !== null) {
    const hasAvailability =
      isRecord(value.preEffectRejection) &&
      Object.hasOwn(value.preEffectRejection, "availability");
    const hasAuthentication =
      isRecord(value.preEffectRejection) &&
      Object.hasOwn(value.preEffectRejection, "authentication");
    const hasOutputExhaustion =
      isRecord(value.preEffectRejection) &&
      Object.hasOwn(value.preEffectRejection, "outputExhaustion");
    const hasCatalog =
      isRecord(value.preEffectRejection) &&
      Object.hasOwn(value.preEffectRejection, "catalog");
    const hasDiagnosticClass =
      isRecord(value.preEffectRejection) &&
      Object.hasOwn(value.preEffectRejection, "diagnosticClass");
    assertExactFields(
      value.preEffectRejection,
      [
        "code",
        "recoverable",
        ...(hasAvailability ? ["availability"] : []),
        ...(hasAuthentication ? ["authentication"] : []),
        ...(hasOutputExhaustion ? ["outputExhaustion"] : []),
        ...(hasDiagnosticClass ? ["diagnosticClass"] : []),
        ...(hasCatalog ? ["catalog"] : []),
      ],
      "Plan-execution pre-effect rejection",
    );
    if (
      value.status !== "consumed" ||
      !DIAGNOSTIC_CODE_PATTERN.test(value.preEffectRejection.code) ||
      typeof value.preEffectRejection.recoverable !== "boolean" ||
      (hasDiagnosticClass &&
        !isAdapterDiagnosticClass(value.preEffectRejection.diagnosticClass)) ||
      ((commitReadinessConstraint(value.preEffectRejection.diagnosticClass) !==
        null ||
        commitModelSelectionConstraint(
          value.preEffectRejection.diagnosticClass,
        ) !== null ||
        commitLaunchConstraint(value.preEffectRejection.diagnosticClass) !==
          null) &&
        value.preEffectRejection.recoverable) ||
      [
        hasAvailability,
        hasAuthentication,
        hasOutputExhaustion,
        hasDiagnosticClass,
        hasCatalog,
      ].filter(Boolean).length > 1
    ) {
      throw workflowError("Plan-execution pre-effect rejection is invalid.");
    }
    if (hasCatalog && !isCommitCatalogRejectionProof(value.preEffectRejection))
      throw workflowError("Plan-execution commit catalog proof is invalid.");
    const proof = value.preEffectRejection.availability;
    if (hasAvailability) {
      assertExactFields(
        proof,
        ["reason", "commitExecutor"],
        "Commit availability proof",
      );
      if (
        !value.preEffectRejection.recoverable ||
        proof.commitExecutor !== "not_started" ||
        ![
          "transport_unavailable",
          "temporarily_overloaded",
          "model_busy",
          "server_unavailable",
        ].includes(proof.reason)
      ) {
        throw workflowError("Commit availability proof is invalid.");
      }
    }
    if (hasOutputExhaustion) {
      const proof = value.preEffectRejection.outputExhaustion;
      assertExactFields(
        proof,
        ["disposition", "commitExecutor"],
        "Commit output exhaustion proof",
      );
      if (
        value.preEffectRejection.recoverable ||
        value.preEffectRejection.code !== "ERR_OUTPUT_EXHAUSTED" ||
        proof.disposition !== "output_exhausted" ||
        proof.commitExecutor !== "not_started"
      ) {
        throw workflowError("Commit output exhaustion proof is invalid.");
      }
    }
    const authentication = value.preEffectRejection.authentication;
    if (hasAuthentication) {
      assertExactFields(
        authentication,
        ["disposition", "commitExecutor"],
        "Commit authentication proof",
      );
      if (
        value.preEffectRejection.recoverable ||
        value.preEffectRejection.code !== "ERR_AUTHENTICATION_REQUIRED" ||
        authentication.disposition !== "authentication_required" ||
        authentication.commitExecutor !== "not_started"
      ) {
        throw workflowError("Commit authentication proof is invalid.");
      }
    }
  }
  return value;
}

function normalizeCompletedCommits(value) {
  if (
    !Array.isArray(value) ||
    value.some((commit) => !OBJECT_ID_PATTERN.test(commit)) ||
    new Set(value).size !== value.length
  ) {
    throw workflowError("Plan-execution completed commits are invalid.");
  }
  return value;
}

export const INVENTORY_CHANGE_REQUESTED = "inventory_change_requested";
export const INVENTORY_CHANGE_REQUESTED_CODE = "ERR_INVENTORY_CHANGE_REQUESTED";
export const INVENTORY_CHANGE_PROVIDER_FIELDS = Object.freeze([
  "availabilityRetry",
  "inactivityRecovery",
]);
const INVENTORY_CHANGE_BINDING_FIELDS = Object.freeze([
  "turnStartRevision",
  "attemptId",
  "checkpoint",
  "step",
  "request",
  "findingDigest",
  "reportDigest",
  "reportBytes",
  "fingerprint",
  "validationTupleFingerprint",
]);
const INVENTORY_CHANGE_CERTIFICATE_FIELDS = Object.freeze([
  ...INVENTORY_CHANGE_BINDING_FIELDS,
  "reportRetention",
  "providerEpisodes",
  "sourceForkContextKey",
]);
const INVENTORY_CHANGE_BLOCKER_FIELDS = Object.freeze([
  "reason",
  "code",
  "checkpoint",
  "step",
  "checkId",
  "disposition",
  "binding",
]);

// The exact check identity must be current in both the established inventory
// and the finalized evidence, so a permitted amendment that moved it still
// matches while a stale, invented or substituted identity never does.
export function inventoryChangeRequestApplies(state, request) {
  return (
    Array.isArray(state.requiredChecks) &&
    state.requiredChecks.some(
      ({ id, command }) =>
        id === request.checkId && command === request.command,
    ) &&
    Array.isArray(state.finalizationResult?.checks) &&
    state.finalizationResult.checks.some(
      ({ checkId, command }) =>
        checkId === request.checkId && command === request.command,
    )
  );
}

// Canonical digest shared by the completed-response observation and the
// durable certificate; retention and episode receipts are certification facts.
export function inventoryChangeBindingDigest(binding) {
  return sha256(
    JSON.stringify(
      INVENTORY_CHANGE_BINDING_FIELDS.map((field) =>
        field === "request"
          ? INVENTORY_CHANGE_REQUEST_FIELDS.map((name) => binding.request[name])
          : binding[field],
      ),
    ),
  );
}

export function providerEpisodeDigest(episode) {
  return sha256(JSON.stringify(episode));
}

// The terminal Reviewer's observed attempt checkpoints, normal or correction.
export function inventoryChangeCheckpoints(step) {
  return [
    `confirm:read-only:commit:${step}`,
    `confirm:read-only:confirmation-correction:${step}`,
  ];
}

// Recovery episodes of the certified response's own Reviewer checkpoint.
export function boundProviderEpisode(recovery, checkpoint) {
  return recovery?.role === "reviewer" && recovery.checkpoint === checkpoint;
}

function normalizeInventoryChangeCertificate(value, state) {
  if (value === null) return;
  assertExactFields(
    value,
    INVENTORY_CHANGE_CERTIFICATE_FIELDS,
    "Plan-execution inventory change certificate",
  );
  assertExactFields(
    value.request,
    INVENTORY_CHANGE_REQUEST_FIELDS,
    "Plan-execution inventory change request",
  );
  const positive = (number) => Number.isSafeInteger(number) && number > 0;
  const episodes = value.providerEpisodes;
  if (
    !positive(value.turnStartRevision) ||
    !positive(value.attemptId) ||
    value.attemptId <= value.turnStartRevision ||
    value.step !== state.currentStep ||
    !positive(value.step) ||
    !inventoryChangeCheckpoints(value.step).includes(value.checkpoint) ||
    (value.sourceForkContextKey !== null &&
      (state.authenticationSourceForkRecovery?.role !== "reviewer" ||
        state.authenticationSourceForkRecovery.contextKey !==
          value.sourceForkContextKey)) ||
    typeof value.request.findingId !== "string" ||
    !REVIEW_FINDING_ID_PATTERN.test(value.request.findingId) ||
    typeof value.request.checkId !== "string" ||
    !REQUIRED_CHECK_ID_PATTERN.test(value.request.checkId) ||
    !INVENTORY_CHANGE_DISPOSITIONS.includes(value.request.disposition) ||
    normalizeExactCommand(
      value.request.command,
      "Inventory change request command",
    ) !== value.request.command ||
    [
      "findingDigest",
      "reportDigest",
      "fingerprint",
      "validationTupleFingerprint",
    ]
      .map((field) => value[field])
      .some(
        (digest) => typeof digest !== "string" || !HASH_PATTERN.test(digest),
      ) ||
    !positive(value.reportBytes) ||
    value.reportBytes > MAX_STRUCTURED_RESULT_BYTES ||
    !["appended", "duplicate", "receipt"].includes(value.reportRetention) ||
    !Array.isArray(episodes) ||
    episodes.length > INVENTORY_CHANGE_PROVIDER_FIELDS.length ||
    episodes.some(
      (episode, index) =>
        !isRecord(episode) ||
        !hasExactFields(episode, ["field", "digest"]) ||
        !INVENTORY_CHANGE_PROVIDER_FIELDS.includes(episode.field) ||
        typeof episode.digest !== "string" ||
        !HASH_PATTERN.test(episode.digest) ||
        episodes.findIndex(({ field }) => field === episode.field) !== index,
    ) ||
    !state.preflightComplete ||
    state.workflowState !== "CONFIRM" ||
    executionPolicy(state.settings).terminalConfirmer !== "reviewer" ||
    state.finalizationResult?.status !== "PASS" ||
    state.finalizedFingerprint !== value.fingerprint ||
    validationEvidenceFingerprint(state.finalizationResult) !==
      value.validationTupleFingerprint ||
    !inventoryChangeRequestApplies(state, value.request)
  )
    throw workflowError(
      "Plan-execution inventory change certificate is invalid.",
    );
}

export function inventoryChangeBlocker(certificate) {
  return Object.freeze({
    reason: INVENTORY_CHANGE_REQUESTED,
    code: INVENTORY_CHANGE_REQUESTED_CODE,
    checkpoint: "CONFIRM",
    step: certificate.step,
    checkId: certificate.request.checkId,
    disposition: certificate.request.disposition,
    binding: inventoryChangeBindingDigest(certificate),
  });
}

export function isInventoryChangeBlocker(pause) {
  return pause?.reason === INVENTORY_CHANGE_REQUESTED;
}

function assertInventoryChangeBlocker(pause, state, checkpoint) {
  if (
    !hasExactFields(pause, INVENTORY_CHANGE_BLOCKER_FIELDS) ||
    pause.code !== INVENTORY_CHANGE_REQUESTED_CODE ||
    pause.checkpoint !== "CONFIRM" ||
    pause.step !== state.currentStep ||
    typeof pause.checkId !== "string" ||
    !REQUIRED_CHECK_ID_PATTERN.test(pause.checkId) ||
    !state.requiredChecks?.some(({ id }) => id === pause.checkId) ||
    !INVENTORY_CHANGE_DISPOSITIONS.includes(pause.disposition) ||
    typeof pause.binding !== "string" ||
    !HASH_PATTERN.test(pause.binding) ||
    checkpoint.workflowState !== "WAITING_FOR_USER" ||
    checkpoint.activeTurn !== null ||
    state.inventoryChangeCertificate !== null ||
    state.pendingEdit !== null ||
    state.pendingCommit !== null ||
    state.pendingConfirmationCorrection !== null
  )
    throw workflowError("Invalid inventory change request pause.");
}

const REVIEW_CONTROL_REFUSAL_SCOPES = [
  "external",
  "infrastructure",
  "state",
  "workspace",
];

export function assertReviewControlRefusal(run) {
  const retained = run?.pause?.operatorResume;
  const pause = retained?.pause ?? run?.pause;
  if (retained && Object.hasOwn(run.pause, "reviewControlRefusal"))
    throw workflowError("Plan-execution Reviewer control refusal is invalid.");
  if (!Object.hasOwn(pause ?? {}, "reviewControlRefusal")) return;
  const detail = pause.reviewControlRefusal;
  const stop = run.stopRequest;
  if (
    run.pipelineStateVersion < 53 ||
    (run.workspace?.kind ?? "git") !== "git" ||
    run.pipelineState.planKind !== "commit" ||
    (retained?.workflowState ?? run.pipelineState.workflowState) !== "FAILED" ||
    run.activeTurn !== null ||
    (retained &&
      (retained.activeTurn !== null ||
        run.pause.resumeAction !== null ||
        !operatorStopRequestValid(
          stop,
          run.pause.reason === "operator_canceled",
        ) ||
        (stop.identityVersion === 2 &&
          stop.reconciledRevision !== null &&
          stop.settlement?.kind !== "quiescent"))) ||
    run.pipelineState.pendingCommit !== null ||
    !hasExactFields(pause, ["reason", "code", "reviewControlRefusal"]) ||
    pause.reason !== "internal_failure" ||
    pause.code !== "ERR_WORKSPACE_SNAPSHOT_RACE" ||
    !isRecord(detail) ||
    !hasExactFields(detail, ["checkpoint", "guard", "comparison", "scopes"]) ||
    detail.checkpoint !== "review-post-turn" ||
    detail.guard !== "control-directory" ||
    !["metadata_mismatch", "resolved_path_mismatch"].includes(
      detail.comparison,
    ) ||
    !Array.isArray(detail.scopes) ||
    detail.scopes.length === 0 ||
    !isDeepStrictEqual(
      detail.scopes,
      REVIEW_CONTROL_REFUSAL_SCOPES.filter((scope) =>
        detail.scopes.includes(scope),
      ),
    )
  )
    throw workflowError("Plan-execution Reviewer control refusal is invalid.");
}

// The descriptor validates a pending certificate against its active Reviewer
// and a published blocker directly or beneath one operator checkpoint.
// Unrelated provider recovery is preserved; a bound episode stays exact.
export function assertInventoryChangeCheckpoint(
  run,
  state = run.pipelineState,
) {
  if (run.pipelineStateVersion < 52) {
    if (
      state.inventoryChangeCertificate != null ||
      isInventoryChangeBlocker(run.pause) ||
      isInventoryChangeBlocker(run.pause?.operatorResume?.pause)
    )
      throw workflowError(
        "Inventory change requests require plan-execution state 52.",
      );
    return;
  }
  const certificate = state.inventoryChangeCertificate;
  if (certificate !== null) {
    normalizeInventoryChangeCertificate(certificate, state);
    if (
      run.activeTurn?.role !== "reviewer" ||
      run.activeTurn.phase !== "confirm" ||
      run.pause !== null ||
      run.preparation != null ||
      run.executionProcess !== null ||
      run.executionResource !== null ||
      certificate.providerEpisodes.some(({ field, digest }) => {
        const recovery = run[field] ?? null;
        return (
          recovery !== null &&
          (!boundProviderEpisode(recovery, certificate.checkpoint) ||
            providerEpisodeDigest(recovery) !== digest)
        );
      })
    )
      throw workflowError(
        "Inventory change certificate requires its active Reviewer turn.",
      );
  }
  if (isInventoryChangeBlocker(run.pause))
    assertInventoryChangeBlocker(run.pause, state, {
      workflowState: state.workflowState,
      activeTurn: run.activeTurn ?? null,
    });
  if (
    ["operator_paused", "operator_canceled"].includes(run.pause?.reason) &&
    isInventoryChangeBlocker(run.pause.operatorResume?.pause)
  )
    assertInventoryChangeBlocker(
      run.pause.operatorResume.pause,
      state,
      run.pause.operatorResume,
    );
}

export function normalizePipelineState(value) {
  if (!isRecord(value)) {
    throw workflowError("Plan-execution state must be an object.");
  }
  if (!Object.hasOwn(value, "artifactRoot")) {
    value = { ...value, artifactRoot: "LOCAL_ARTIFACTS" };
  }
  const {
    catalogReviewInfrastructureFingerprint,
    findingHistory: _findingHistory,
    ...fields
  } = value;
  if (
    Object.keys(fields).length !== PIPELINE_STATE_FIELDS.size ||
    Object.keys(fields).some((field) => !PIPELINE_STATE_FIELDS.has(field)) ||
    (Object.hasOwn(value, "catalogReviewInfrastructureFingerprint") &&
      (typeof catalogReviewInfrastructureFingerprint !== "string" ||
        !HASH_PATTERN.test(catalogReviewInfrastructureFingerprint) ||
        value.preflightComplete !== true ||
        !["REVIEW", "CLEAN_CONFIRM", "WAITING_FOR_USER"].includes(
          value.workflowState,
        ))) ||
    !WORKFLOW_STATES.includes(value.workflowState) ||
    !["commit", "custom"].includes(value.planKind)
  ) {
    throw workflowError("Plan-execution state is invalid.");
  }
  const stepPolicy = planKindPolicy(value.planKind);
  if (
    value.planKind === "commit" &&
    (value.customResults !== null ||
      value.customCandidate !== null ||
      value.customWritePolicy !== null)
  )
    throw workflowError(
      "Commit execution cannot carry custom result authority.",
    );
  if (
    value.clarificationRoot !== null &&
    (typeof value.clarificationRoot !== "string" ||
      !isAbsolute(value.clarificationRoot) ||
      resolve(value.clarificationRoot) !== value.clarificationRoot ||
      /[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(value.clarificationRoot))
  ) {
    throw workflowError("Clarification confinement root is invalid.");
  }
  if (value.preflightComplete && value.clarificationRoot === null)
    throw workflowError("Clarification confinement root is missing.");
  if (
    typeof value.artifactRoot !== "string" ||
    value.artifactRoot.includes("\\") ||
    /^[a-zA-Z]:\//u.test(value.artifactRoot) ||
    posix.isAbsolute(value.artifactRoot) ||
    posix.normalize(value.artifactRoot) !== value.artifactRoot ||
    value.artifactRoot === "." ||
    value.artifactRoot === ".." ||
    value.artifactRoot.startsWith("../") ||
    value.artifactRoot === ".git" ||
    value.artifactRoot.startsWith(".git/") ||
    /[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(value.artifactRoot)
  ) {
    throw workflowError("Plan-execution artifact root is invalid.");
  }
  if (
    !Array.isArray(value.effectiveValidation) ||
    typeof value.implementationEvidenceLegacy !== "boolean" ||
    (value.stepImplementation !== null &&
      (!validImplementationEvidence(value.stepImplementation, value) ||
        value.implementationEvidenceLegacy))
  )
    throw workflowError("Invalid step implementation evidence.");
  if (![0, 1].includes(value.planContextVersion))
    throw workflowError("Invalid plan context version.");
  for (const field of [
    "preflightComplete",
    "proactiveClarification",
    "proactiveClarificationComplete",
    "clarificationFrozen",
    "bootstrapArbitrationUsed",
    "compatibilityCheckRequired",
    "validationMigrationPending",
    "validationScopeLegacy",
    "candidateMigrationPending",
    "pendingCorrection",
    "availabilityCorrectionCharged",
    "stagnationArbitrationUsed",
  ]) {
    if (typeof value[field] !== "boolean") {
      throw workflowError(`Plan-execution state field ${field} is invalid.`);
    }
  }
  if (value.settings !== null) {
    const settings = normalizeSettings(value.settings);
    assertSettings(settings);
    if (value.planKind !== settings.planKind)
      throw workflowError("Execution kind differs from frozen settings.");
    if (settings !== value.settings) {
      value = { ...value, settings };
    }
  }
  try {
    assertCommitSizeAssessment(
      value.commitSizeAssessment,
      value.settings,
      value.replacementExecution?.inputChanges,
    );
  } catch {
    throw workflowError("Invalid persisted commit-size assessment.");
  }
  // Eligibility is frozen at creation from the resolved switch.
  if (
    value.settings !== null &&
    value.commitSizeAssessment.eligible !==
      (value.settings.planKind === "commit" &&
        value.settings.automaticCommitSplitting)
  )
    throw workflowError(
      "Commit-size eligibility differs from frozen automatic commit splitting.",
    );
  const finalizationGuidance = normalizeFinalizationGuidanceDecision(
    value.finalizationGuidance,
  );
  const guidanceMayBeLegacyPending =
    value.planContextVersion === 0 ||
    value.validationMigrationPending ||
    [value.workerValidation, value.reviewerValidation].some(
      (validation) => validation?.capabilityRequirements === null,
    ) ||
    (["CLARIFY", "BOOTSTRAP", "WAITING_FOR_USER"].includes(
      value.workflowState,
    ) &&
      value.resolvedSummary === null) ||
    (value.workflowState === "CONFIRM" && value.finalizationResult !== null);
  const guidanceExempt =
    ["DONE", "FAILED", "CANCELED"].includes(value.workflowState) ||
    value.pendingCommit?.status === "consumed";
  if (
    (!value.preflightComplete && finalizationGuidance !== null) ||
    (value.preflightComplete &&
      !guidanceExempt &&
      !guidanceMayBeLegacyPending &&
      finalizationGuidance === null) ||
    (finalizationGuidance !== null &&
      value.settings !== null &&
      finalizationGuidance.configuredPolicy !== value.settings.finalization)
  ) {
    throw workflowError(
      "Plan-execution finalization guidance is inconsistent.",
    );
  }
  const policy = executionPolicy(value.settings);
  const workReports = normalizeWorkReports(value.workReports);
  const primaryFindings = normalizePersistedFindings(value.primaryFindings);
  const inputChanges = value.replacementExecution?.inputChanges;
  const retainsPrimaryFindingsAfterAnswer =
    ["IMPLEMENT", "CANCELED"].includes(value.workflowState) &&
    Array.isArray(inputChanges) &&
    inputChanges.at(-1)?.after != null &&
    primaryFindings.every((finding) =>
      workReports.some(
        (report) =>
          report.step === value.currentStep &&
          report.phase === "CLEAN_CONFIRM" &&
          report.findings?.some((item) => isDeepStrictEqual(item, finding)),
      ),
    );
  if (
    primaryFindings.length > 0 &&
    (value.candidateConfirmationFingerprint !== null ||
      !combinedReview(value.settings) ||
      (!retainsPrimaryFindingsAfterAnswer &&
        ![
          "CHECK_AND_FIX",
          "CLEAN_CONFIRM",
          "WAITING_FOR_USER",
          "FAILED",
        ].includes(value.workflowState)))
  ) {
    throw workflowError("Plan-execution primary findings are inapplicable.");
  }
  if (!policy.bootstrapArbitration && value.bootstrapArbitrationUsed) {
    throw workflowError("Plan-execution bootstrap arbitration is unavailable.");
  }
  if (
    value.cleanConfirmationFingerprint !== null &&
    (typeof value.cleanConfirmationFingerprint !== "string" ||
      !HASH_PATTERN.test(value.cleanConfirmationFingerprint))
  ) {
    throw workflowError(
      "Plan-execution clean confirmation fingerprint is invalid.",
    );
  }
  for (const [field, label] of [
    ["candidateReviewedFingerprint", "candidate-reviewed"],
    ["candidateConfirmationFingerprint", "candidate-confirmation"],
  ]) {
    if (
      value[field] !== null &&
      (typeof value[field] !== "string" || !HASH_PATTERN.test(value[field]))
    ) {
      throw workflowError(`Plan-execution ${label} fingerprint is invalid.`);
    }
  }
  if (typeof value.lazySourceForkConsumed !== "boolean") {
    throw workflowError("Plan-execution source-fork state is invalid.");
  }
  normalizeInventoryChangeCertificate(value.inventoryChangeCertificate, value);
  if (value.authenticationSourceForkRecovery !== null) {
    assertExactFields(
      value.authenticationSourceForkRecovery,
      ["role", "contextKey"],
      "Plan-execution authentication source-fork recovery",
    );
    if (
      !value.preflightComplete ||
      value.authenticationSourceForkRecovery.role === "arbiter" ||
      !resolveActiveRoles(value.settings).includes(
        value.authenticationSourceForkRecovery.role,
      ) ||
      (policy.primarySessionScope === "run" && !value.lazySourceForkConsumed) ||
      typeof value.authenticationSourceForkRecovery.contextKey !== "string" ||
      !HASH_PATTERN.test(value.authenticationSourceForkRecovery.contextKey)
    ) {
      throw workflowError(
        "Plan-execution authentication source-fork recovery is invalid.",
      );
    }
  }
  const trustedValidation = normalizeTrustedValidation(value.trustedValidation);
  if (trustedValidation !== value.trustedValidation) {
    value = { ...value, trustedValidation };
  }
  if (
    value.settings !== null &&
    !isDeepStrictEqual(
      value.settings.trustedChecks,
      trustedValidation.commands.map(({ alias }) => alias),
    )
  ) {
    throw workflowError(
      "Plan-execution trusted validation selection is inconsistent.",
    );
  }
  if (
    value.preflightComplete !== (value.repositoryBaseline !== null) ||
    value.preflightComplete !== (value.backendVersions !== null) ||
    value.preflightComplete !== (value.clarificationPath !== null) ||
    value.preflightComplete !== (value.canonicalPlan !== null) ||
    (value.preflightComplete && value.settings === null)
  ) {
    throw workflowError("Plan-execution preflight state is invalid.");
  }
  if (
    value.repositoryBaseline !== null &&
    (!isRecord(value.repositoryBaseline) ||
      (Object.hasOwn(value.repositoryBaseline, "worktreeFingerprint") &&
        (value.planKind !== "commit" ||
          typeof value.repositoryBaseline.worktreeFingerprint !== "string" ||
          !HASH_PATTERN.test(value.repositoryBaseline.worktreeFingerprint))))
  ) {
    throw workflowError("Plan-execution repository baseline is invalid.");
  }
  if (value.backendVersions !== null) {
    const activeRoles = resolveActiveRoles(value.settings);
    if (
      !isRecord(value.backendVersions) ||
      Object.keys(value.backendVersions).length !== activeRoles.length ||
      !activeRoles.every((role) => Object.hasOwn(value.backendVersions, role))
    ) {
      throw workflowError("Plan-execution backend versions are invalid.");
    }
    for (const [role, version] of Object.entries(value.backendVersions)) {
      if (
        (role !== "arbiter" && typeof version !== "string") ||
        (version !== null &&
          (typeof version !== "string" || version.trim().length === 0))
      ) {
        throw workflowError(`Plan-execution ${role} version is invalid.`);
      }
    }
  }
  if (
    value.clarificationPath !== null &&
    (typeof value.clarificationPath !== "string" ||
      !isAbsolute(value.clarificationPath))
  ) {
    throw workflowError("Plan-execution clarification path is invalid.");
  }
  const pendingEdit = normalizePendingEdit(value.pendingEdit);
  if (
    pendingEdit !== null &&
    !["WAITING_FOR_USER", "FAILED"].includes(value.workflowState)
  ) {
    throw workflowError("Plan-execution pending edit is not applicable.");
  }
  if (
    (!value.proactiveClarification && !value.proactiveClarificationComplete) ||
    (!value.proactiveClarificationComplete &&
      !["CLARIFY", "WAITING_FOR_USER", "FAILED"].includes(
        value.workflowState,
      )) ||
    (pendingEdit !== null &&
      (pendingEdit.action === "proactive-clarification") !==
        (value.proactiveClarification && !value.proactiveClarificationComplete))
  ) {
    throw workflowError(
      "Plan-execution proactive clarification state is invalid.",
    );
  }
  if (
    value.canonicalPlan !== null &&
    (typeof value.canonicalPlan !== "string" ||
      value.canonicalPlan.length === 0 ||
      value.canonicalPlan.length > MAX_PLAN_LENGTH)
  ) {
    throw workflowError("Plan-execution canonical plan is invalid.");
  }
  let planSteps = null;
  if (value.canonicalPlan !== null) {
    let canonical;
    try {
      const plan = stepPolicy.parse(value.canonicalPlan);
      canonical = stepPolicy.serialize(plan);
      planSteps = plan.steps;
    } catch {
      throw workflowError("Plan-execution canonical plan is invalid.");
    }
    if (canonical !== value.canonicalPlan) {
      throw workflowError("Plan-execution canonical plan is not normalized.");
    }
  }
  try {
    assertEffectivePlanRevisions(value);
    for (const revision of value.effectivePlanRevisions.revisions) {
      for (const finding of revision.findings) {
        if (
          !isDeepStrictEqual(finding, normalizePersistedFindings([finding])[0])
        )
          throw workflowError("Invalid effective-plan finding payload.");
      }
    }
  } catch {
    throw workflowError("Invalid persisted effective-plan revisions.");
  }
  if (value.planKind === "custom") {
    if (
      value.customWritePolicy !== null &&
      (!hasExactFields(value.customWritePolicy, [
        "schemaVersion",
        "fingerprint",
        "supportedAccess",
      ]) ||
        value.customWritePolicy.schemaVersion !== 1 ||
        typeof value.customWritePolicy.fingerprint !== "string" ||
        !HASH_PATTERN.test(value.customWritePolicy.fingerprint) ||
        !isDeepStrictEqual(value.customWritePolicy.supportedAccess, [
          "workspace-write",
        ]))
    )
      throw workflowError("Invalid custom writable provider policy.");
    if (
      value.customWritePolicy === null &&
      (value.customCandidate !== null ||
        (value.customResults?.accepted?.length ?? 0) > 0)
    )
      throw workflowError(
        "Custom results require their writable provider policy.",
      );
    if (
      value.pendingCommit !== null ||
      value.workflowState === "COMMIT" ||
      value.completedCommits.length !== 0 ||
      value.stepImplementation !== null ||
      value.commitSizeAssessment.eligible ||
      value.effectivePlanRevisions.revisions.length !== 0 ||
      value.effectiveValidation.length !== 0
    )
      throw workflowError(
        "Custom execution cannot carry Git or refinement authority.",
      );
    if (value.customResults !== null)
      normalizeCustomResults(value.customResults, value.canonicalPlan);
    if (value.customCandidate !== null)
      normalizeCustomResult(
        value.customCandidate,
        planSteps?.[(value.currentStep ?? completedStepCount(value)) - 1],
      );
    if (
      value.workflowState === "ACCEPT" &&
      (value.customCandidate === null || !commitGatePassed(value))
    )
      throw workflowError("Custom acceptance requires complete current gates.");
  } else if (value.workflowState === "ACCEPT")
    throw workflowError("Commit execution cannot accept custom results.");
  const frozenStepCount = planSteps?.length;
  if (planSteps !== null) planSteps = effectivePlanAuthority(value).steps;
  const workerSummary = normalizedSummary(
    value.workerSummary,
    "Worker summary",
  );
  const reviewerSummary = normalizedSummary(
    value.reviewerSummary,
    "Reviewer summary",
  );
  const workerValidation = normalizePersistedValidation(
    value.workerValidation,
    "Worker validation evidence",
    frozenStepCount,
    value.validationScopeLegacy,
    trustedValidation.commands,
    value.planKind === "custom",
  );
  const reviewerValidation = normalizePersistedValidation(
    value.reviewerValidation,
    "Reviewer validation evidence",
    frozenStepCount,
    value.validationScopeLegacy,
    trustedValidation.commands,
    value.planKind === "custom",
  );
  const resolvedSummary = normalizedSummary(
    value.resolvedSummary,
    "resolved summary",
  );
  const disagreement = normalizeDisagreement(value.bootstrapDisagreement);
  const validationMigrationDisagreement = normalizeDisagreement(
    value.validationMigrationDisagreement,
  );
  const bootstrapCorrections = normalizeBootstrapCorrections(
    value.bootstrapCorrections,
  );
  const pendingBootstrapCorrection =
    value.pendingBootstrapCorrection === null
      ? null
      : normalizeBootstrapCorrection(value.pendingBootstrapCorrection);
  if (
    pendingBootstrapCorrection !== null &&
    !bootstrapCorrections.some((correction) =>
      isDeepStrictEqual(correction, pendingBootstrapCorrection),
    )
  ) {
    throw workflowError(
      "Plan-execution pending bootstrap correction is inconsistent.",
    );
  }
  if (
    !isRecord(value.bootstrapProgress) ||
    !hasExactFields(value.bootstrapProgress, ["worker", "reviewer"]) ||
    Object.values(value.bootstrapProgress).some(
      (progress) =>
        !isRecord(progress) ||
        !hasExactFields(progress, ["work", "subdivisions"]) ||
        (progress.work !== null && !isRecord(progress.work)) ||
        !Number.isSafeInteger(progress.subdivisions) ||
        progress.subdivisions < 0,
    )
  )
    throw workflowError("Invalid bootstrap progress.");
  const finalizationRecovery = normalizeFinalizationRecovery(
    value.finalizationRecovery,
    value,
  );
  const finalizationCorrections = normalizeFinalizationCorrections(
    value.finalizationCorrections,
    planSteps,
  );
  const pendingFinalizationCorrection =
    value.pendingFinalizationCorrection === null
      ? null
      : normalizeFinalizationCorrection(
          value.pendingFinalizationCorrection,
          planSteps,
        );
  if (
    pendingFinalizationCorrection !== null &&
    !isDeepStrictEqual(
      pendingFinalizationCorrection,
      finalizationCorrections.at(-1),
    )
  ) {
    throw workflowError(
      "Plan-execution pending finalization correction is inconsistent.",
    );
  }
  const reviewCorrection =
    value.reviewCorrection === null
      ? null
      : normalizeReviewCorrection(value.reviewCorrection, planSteps);
  const pendingReviewCorrection =
    value.pendingReviewCorrection === null
      ? null
      : normalizeReviewCorrection(value.pendingReviewCorrection, planSteps);
  if (
    pendingReviewCorrection !== null &&
    (reviewCorrection === null ||
      !sameReviewCorrectionScope(pendingReviewCorrection, reviewCorrection))
  ) {
    throw workflowError(
      "Plan-execution pending review correction is inconsistent.",
    );
  }
  const confirmationCorrection =
    value.confirmationCorrection === null
      ? null
      : normalizeConfirmationCorrection(
          value.confirmationCorrection,
          planSteps,
        );
  const pendingConfirmationCorrection =
    value.pendingConfirmationCorrection === null
      ? null
      : normalizeConfirmationCorrection(
          value.pendingConfirmationCorrection,
          planSteps,
        );
  if (
    pendingConfirmationCorrection !== null &&
    (confirmationCorrection === null ||
      !sameReviewCorrectionScope(
        pendingConfirmationCorrection,
        confirmationCorrection,
      ))
  ) {
    throw workflowError(
      "Plan-execution pending confirmation correction is inconsistent.",
    );
  }
  const lazyCorrections = normalizeLazyCorrections(
    value.lazyCorrections,
    planSteps,
  );
  const pendingLazyCorrection =
    value.pendingLazyCorrection === null
      ? null
      : normalizeLazyCorrection(value.pendingLazyCorrection, planSteps);
  if (
    pendingLazyCorrection !== null &&
    !lazyCorrections.some(
      (correction) =>
        sameLazyCorrectionScope(correction, pendingLazyCorrection) &&
        correction.fixRoundCharged === pendingLazyCorrection.fixRoundCharged,
    )
  ) {
    throw workflowError(
      "Plan-execution pending lazy correction is inconsistent.",
    );
  }
  if (
    (reviewerSummary !== null && workerSummary === null) ||
    (!value.validationMigrationPending &&
      (workerValidation !== null) !== (workerSummary !== null)) ||
    (!value.validationMigrationPending &&
      (reviewerValidation !== null) !== (reviewerSummary !== null)) ||
    (value.validationMigrationPending &&
      reviewerValidation !== null &&
      workerValidation === null) ||
    ((resolvedSummary !== null || disagreement !== null) &&
      (workerSummary === null ||
        (policy.independentBootstrap && reviewerSummary === null))) ||
    (resolvedSummary !== null && disagreement !== null)
  ) {
    throw workflowError("Plan-execution bootstrap context is inconsistent.");
  }
  if (
    value.bootstrapArbitrationUsed &&
    (disagreement !== null ||
      resolvedSummary === null ||
      typeof value.backendVersions?.arbiter !== "string")
  ) {
    throw workflowError(
      "Plan-execution bootstrap arbitration is inconsistent.",
    );
  }
  if (
    !policy.independentBootstrap &&
    (reviewerSummary !== null ||
      reviewerValidation !== null ||
      disagreement !== null ||
      value.bootstrapArbitrationUsed)
  ) {
    throw workflowError("Lazy plan-execution bootstrap state is inconsistent.");
  }
  if (
    value.validationMigrationPending &&
    (!value.preflightComplete ||
      resolvedSummary === null ||
      ["CLARIFY", "BOOTSTRAP", "DONE"].includes(value.workflowState))
  ) {
    throw workflowError("Plan-execution validation migration is inapplicable.");
  }
  if (
    validationMigrationDisagreement !== null &&
    (!value.validationMigrationPending ||
      !policy.bootstrapArbitration ||
      value.compatibilityCheckRequired ||
      value.pendingCommit?.status === "consumed" ||
      workerValidation?.capabilityRequirements == null ||
      reviewerValidation?.capabilityRequirements == null)
  ) {
    throw workflowError(
      "Plan-execution validation migration arbitration is inapplicable.",
    );
  }
  if (
    value.candidateMigrationPending &&
    (value.workflowState !== "WAITING_FOR_USER" ||
      !value.preflightComplete ||
      value.resolvedSummary === null ||
      value.currentStep === null ||
      value.pendingCommit?.status === "consumed")
  ) {
    throw workflowError("Plan-execution candidate migration is inapplicable.");
  }
  if (
    value.compatibilityCheckRequired &&
    (![
      "BOOTSTRAP",
      "IMPLEMENT",
      "WAITING_FOR_USER",
      "FAILED",
      "CANCELED",
    ].includes(value.workflowState) ||
      value.clarificationFrozen ||
      disagreement !== null ||
      (value.currentStep === null
        ? workerSummary !== null ||
          reviewerSummary !== null ||
          resolvedSummary !== null
        : resolvedSummary === null &&
          !(
            ["WAITING_FOR_USER", "FAILED", "CANCELED"].includes(
              value.workflowState,
            ) && value.currentStep === 1
          )))
  ) {
    throw workflowError("Plan-execution compatibility state is invalid.");
  }
  if (
    value.currentStep !== null &&
    (!Number.isSafeInteger(value.currentStep) || value.currentStep < 1)
  ) {
    throw workflowError("Plan-execution current step is invalid.");
  }
  if (
    value.currentStep !== null &&
    resolvedSummary === null &&
    !(
      value.preflightComplete &&
      ["WAITING_FOR_USER", "FAILED", "CANCELED"].includes(
        value.workflowState,
      ) &&
      value.currentStep === 1
    )
  ) {
    throw workflowError(
      "An unresolved bootstrap may retain only paused step one.",
    );
  }
  const finalizationCorrectionScope = finalizationCorrections[0] ?? null;
  if (
    finalizationCorrectionScope !== null &&
    (value.currentStep !== finalizationCorrectionScope.step ||
      (pendingFinalizationCorrection !== null &&
        !["FINALIZE", "WAITING_FOR_USER", "FAILED"].includes(
          value.workflowState,
        )))
  ) {
    throw workflowError(
      "Plan-execution finalization correction is inapplicable.",
    );
  }
  if (
    value.reviewerStep !== null &&
    (!Number.isSafeInteger(value.reviewerStep) ||
      value.reviewerStep < 1 ||
      value.currentStep === null ||
      value.reviewerStep > value.currentStep)
  ) {
    throw workflowError("Plan-execution Reviewer step is invalid.");
  }
  const implementationDirection = normalizeDirection(
    value.implementationDirection,
    "Plan-execution implementation direction",
    ["REWORK_IMPLEMENTATION"],
  );
  const finalizationResult = normalizePersistedFinalization(
    value.finalizationResult,
    value.planKind === "custom",
  );
  const requiredChecks =
    value.requiredChecks === null
      ? null
      : normalizeRequiredChecks(
          value.requiredChecks,
          "ERR_INVALID_PLAN_EXECUTION_STATE",
          { allowEmpty: value.planKind === "custom" },
        );
  const validationInfrastructure =
    value.validationInfrastructure === null
      ? null
      : normalizeValidationInfrastructure(
          value.validationInfrastructure,
          "ERR_INVALID_PLAN_EXECUTION_STATE",
        );
  const reviewResult = normalizePersistedReview(value.reviewResult);
  const candidateReviewResult = normalizePersistedCandidateReview(
    value.candidateReviewResult,
  );
  validateValidationSchedule(value, planSteps, [
    workerValidation,
    reviewerValidation,
  ]);
  if (
    (requiredChecks === null) !== (resolvedSummary === null) ||
    (validationInfrastructure === null) !== (resolvedSummary === null) ||
    (value.validationInfrastructureFingerprint === null) !==
      (resolvedSummary === null) ||
    (value.validationInfrastructureFingerprint !== null &&
      !HASH_PATTERN.test(value.validationInfrastructureFingerprint))
  ) {
    throw workflowError("Plan-execution validation inventory is inconsistent.");
  }
  if (
    requiredChecks !== null &&
    trustedValidation.commands.some(
      ({ command }) => !validationCatalog(value).includes(command),
    )
  ) {
    throw workflowError(
      "Plan-execution validation inventory omits a trusted command.",
    );
  }
  if (
    resolvedSummary !== null &&
    !value.validationMigrationPending &&
    value.planContextVersion !== 0 &&
    ["skill", "file"].includes(finalizationGuidance?.selection) &&
    !validationInfrastructure.includes(finalizationGuidance.skillPath)
  ) {
    throw workflowError(
      "Plan-execution validation inventory omits frozen finalization guidance.",
    );
  }
  if (finalizationResult !== null) {
    const evidenceStep = value.currentStep ?? completedStepCount(value);
    if (
      !(value.validationScopeLegacy && finalizationResult.step === null) &&
      finalizationResult.step !== evidenceStep
    ) {
      throw workflowError(
        "Finalization evidence belongs to another plan step.",
      );
    }
    if (
      reviewResult !== null &&
      !(
        value.validationScopeLegacy &&
        reviewResult.validationTupleFingerprint === null
      ) &&
      reviewResult.validationTupleFingerprint !==
        validationEvidenceFingerprint(finalizationResult)
    ) {
      throw workflowError(
        "Terminal confirmation does not bind the exact validation evidence.",
      );
    }
    const trustedCommands = new Map(
      trustedValidation.commands.map((command) => [command.command, command]),
    );
    const matchesEstablishedValidation =
      isDeepStrictEqual(finalizationResult.requiredChecks, requiredChecks) &&
      isDeepStrictEqual(
        finalizationResult.validationInfrastructure,
        validationInfrastructure,
      ) &&
      finalizationResult.validationInfrastructureFingerprint ===
        value.validationInfrastructureFingerprint;
    if (
      finalizationResult.trustedCommandFingerprint !==
        trustedValidation.commandFingerprint ||
      finalizationResult.trustedConfigurationFingerprint !==
        trustedValidation.configurationFingerprint ||
      finalizationResult.checks.some((check) => {
        const trusted = trustedCommands.get(check.command);
        return trusted === undefined
          ? check.executor !== "agent" || check.commandIdentity !== null
          : check.executor !== "runner" ||
              check.commandIdentity !== trusted.identity;
      })
    ) {
      throw workflowError(
        "Plan-execution trusted finalization evidence is inconsistent.",
      );
    }
    const reviewedChange = reviewResult?.validationChange;
    if (
      (!finalizationResult.validationChanged &&
        !matchesEstablishedValidation) ||
      (finalizationResult.validationChanged &&
        reviewResult !== null &&
        reviewedChange !== "ACCEPTED" &&
        matchesEstablishedValidation) ||
      (reviewedChange === "UNCHANGED" &&
        finalizationResult.validationChanged) ||
      (reviewedChange === "ACCEPTED" &&
        !finalizationResult.validationChanged) ||
      (reviewedChange === "ACCEPTED" && !matchesEstablishedValidation) ||
      (!value.validationScopeLegacy &&
        reviewedChange === "ACCEPTED" &&
        value.validationAmendment?.confirmationFingerprint !==
          validationEvidenceFingerprint(finalizationResult))
    ) {
      throw workflowError(
        "Plan-execution validation-change evidence is inconsistent.",
      );
    }
  }
  if (
    reviewCorrection !== null &&
    (value.currentStep !== reviewCorrection.step ||
      (value.candidateReviewedFingerprint ??
        executionContentFingerprint(value)) !==
        reviewCorrection.contentFingerprint ||
      (pendingReviewCorrection !== null &&
        !["REVIEW", "WAITING_FOR_USER", "FAILED"].includes(
          value.workflowState,
        )))
  ) {
    throw workflowError("Plan-execution review correction is inapplicable.");
  }
  if (
    reviewCorrection !== null &&
    value.workflowState === "REVIEW" &&
    pendingReviewCorrection === null &&
    (candidateReviewResult === null ||
      value.candidateReviewedFingerprint === null)
  ) {
    throw workflowError(
      "Plan-execution review correction is missing its pending marker.",
    );
  }
  if (
    confirmationCorrection !== null &&
    (value.currentStep !== confirmationCorrection.step ||
      finalizationResult?.status !== "PASS" ||
      value.finalizedFingerprint !==
        confirmationCorrection.contentFingerprint ||
      finalizationResult.validationInfrastructureFingerprint !==
        confirmationCorrection.validationInfrastructureFingerprint ||
      (pendingConfirmationCorrection !== null &&
        !["CONFIRM", "WAITING_FOR_USER", "FAILED"].includes(
          value.workflowState,
        )))
  ) {
    throw workflowError(
      "Plan-execution confirmation correction is inapplicable.",
    );
  }
  if (
    confirmationCorrection !== null &&
    value.workflowState === "CONFIRM" &&
    pendingConfirmationCorrection === null &&
    (reviewResult === null || value.reviewedFingerprint === null)
  ) {
    throw workflowError(
      "Plan-execution confirmation correction is missing its pending marker.",
    );
  }
  if (
    lazyCorrections.some(({ step }) => step !== value.currentStep) ||
    (pendingLazyCorrection !== null &&
      ![
        "FINALIZE",
        "RESOLVE_FINDINGS",
        pendingLazyCorrection.phase,
        "WAITING_FOR_USER",
        "FAILED",
      ].includes(value.workflowState))
  ) {
    throw workflowError("Plan-execution lazy correction is inapplicable.");
  }
  const findings = normalizePersistedFindings(value.findings);
  assertFindingHistory(value);
  const previousFindings = normalizePersistedFindings(
    value.previousFindings,
    "Plan-execution previous findings",
    MAX_ITEMS + MAX_FINDING_OVERRIDES,
  );
  const pendingDisputes = normalizePendingDisputes(value.pendingDisputes);
  const disputeCounts = normalizeStringCountRecord(
    value.disputeCounts,
    "Plan-execution dispute counts",
    MAX_WORKING_FINDING_DECISIONS,
  );
  normalizeDisputeHistory(value.disputeHistory);
  const findingArbitrations = normalizeFindingArbitrations(
    value.findingArbitrations,
  );
  normalizeCorrectionHistory(value.correctionHistory);
  const sameFindingRounds = normalizeStringCountRecord(
    value.sameFindingRounds,
    "Plan-execution same-finding rounds",
    MAX_CORRECTION_FINDINGS,
  );
  const stagnationDirection = normalizeDirection(
    value.stagnationDirection,
    "Plan-execution stagnation direction",
    ["CONTINUE_FIXES", "REWORK_IMPLEMENTATION", "RECONSIDER_FINDINGS"],
  );
  if (value.stagnationArbitrationUsed !== (stagnationDirection !== null)) {
    throw workflowError(
      "Plan-execution stagnation arbitration is inconsistent.",
    );
  }
  if (
    !Number.isSafeInteger(value.blockedSinceStagnation) ||
    value.blockedSinceStagnation < 0 ||
    !Number.isSafeInteger(value.additionalFixRounds) ||
    value.additionalFixRounds < 0 ||
    (value.settings !== null &&
      !Number.isSafeInteger(
        value.settings.maxFixRoundsPerStep + value.additionalFixRounds,
      ))
  ) {
    throw workflowError("Plan-execution correction progress is invalid.");
  }
  if (
    value.finalizedFingerprint !== null &&
    !HASH_PATTERN.test(value.finalizedFingerprint)
  ) {
    throw workflowError("Plan-execution finalized fingerprint is invalid.");
  }
  if (
    value.reviewedFingerprint !== null &&
    !HASH_PATTERN.test(value.reviewedFingerprint)
  ) {
    throw workflowError("Plan-execution reviewed fingerprint is invalid.");
  }
  if (
    !Array.isArray(value.reviewReconsideration) ||
    value.reviewReconsideration.length > MAX_ITEMS ||
    value.reviewReconsideration.some(
      (id) => !REVIEW_FINDING_ID_PATTERN.test(id),
    ) ||
    new Set(value.reviewReconsideration).size !==
      value.reviewReconsideration.length
  ) {
    throw workflowError("Plan-execution review reconsideration is invalid.");
  }
  const findingOverrides = normalizeFindingOverrides(value.findingOverrides, {
    allowEvidence: true,
  });
  if (previousFindings.length > MAX_ITEMS) {
    const overriddenIds = new Set(
      findingOverrides
        .filter((entry) => !isFinalizationFindingOverride(entry))
        .map(({ findingId }) => findingId),
    );
    if (
      previousFindings.slice(MAX_ITEMS).some(({ id }) => !overriddenIds.has(id))
    )
      throw workflowError(
        "Supplemental previous findings require candidate overrides.",
      );
  }
  if (reviewResult?.findingReview !== undefined && !policy.independentReview)
    throw workflowError("Scoped terminal finding evidence is inapplicable.");
  const accounting = value.replacementExecution?.findingAccounting;
  if (!Array.isArray(accounting))
    throw workflowError("Invalid replacement finding accounting.");
  for (const entry of accounting) {
    assertExactFields(
      entry,
      [
        "revision",
        "id",
        "fingerprint",
        "pendingDisputes",
        "disputeCounts",
        "disputeHistory",
        "findingArbitrations",
        "sameFindingRounds",
        "findingOverrides",
        "reviewReconsideration",
      ],
      "Replacement finding accounting",
    );
    normalizeStringCountRecord(
      entry.disputeCounts,
      "Replacement dispute counts",
    );
    normalizeStringCountRecord(
      entry.sameFindingRounds,
      "Replacement finding rounds",
    );
    normalizePendingDisputes(entry.pendingDisputes);
    normalizeDisputeHistory(entry.disputeHistory);
    normalizeFindingArbitrations(entry.findingArbitrations);
    normalizeFindingOverrides(entry.findingOverrides);
    if (
      [entry.disputeCounts, entry.sameFindingRounds].some((record) =>
        Object.keys(record).some((id) => id !== entry.id),
      ) ||
      entry.findingOverrides.some(
        ({ contentFindingFingerprint }) =>
          contentFindingFingerprint !== undefined &&
          contentFindingFingerprint !== entry.fingerprint,
      ) ||
      [
        entry.pendingDisputes,
        entry.disputeHistory,
        entry.findingArbitrations,
        entry.findingOverrides,
      ].some((records) =>
        records.some(({ findingId }) => findingId !== entry.id),
      ) ||
      !Array.isArray(entry.reviewReconsideration) ||
      entry.reviewReconsideration.length > 1 ||
      entry.reviewReconsideration.some((id) => id !== entry.id) ||
      (entry.disputeCounts[entry.id] ?? 0) >
        value.settings.maxDisputesPerFinding ||
      (!policy.independentReview &&
        [
          entry.pendingDisputes,
          entry.disputeCounts,
          entry.disputeHistory,
          entry.findingArbitrations,
          entry.findingOverrides,
          entry.reviewReconsideration,
        ].some((records) => Object.keys(records).length > 0)) ||
      entry.disputeHistory.some(
        (record, index, records) =>
          record.attempt > (entry.disputeCounts[entry.id] ?? 0) ||
          (index > 0 && record.attempt <= records[index - 1].attempt),
      )
    )
      throw workflowError("Invalid versioned replacement finding decisions.");
  }
  const pendingCommit = normalizePendingCommit(value.pendingCommit);
  const completedCommits = normalizeCompletedCommits(value.completedCommits);
  const completed = completedStepCount(value);
  const gateState = {
    ...value,
    candidateReviewResult,
    finalizationResult,
    reviewResult,
    findingOverrides,
    findings,
    previousFindings,
    pendingDisputes,
  };
  const acceptedCandidateGate = candidateGatePassed(gateState);
  if (
    (!policy.primaryConvergence &&
      (value.candidateConfirmationFingerprint !== null ||
        lazyCorrections.length !== 0 ||
        pendingLazyCorrection !== null ||
        ["CHECK_AND_FIX", "CLEAN_CONFIRM"].includes(value.workflowState))) ||
    (!policy.independentReview && value.workflowState === "REVIEW") ||
    (policy.terminalConfirmer !== "worker" &&
      value.cleanConfirmationFingerprint !== null) ||
    (policy.primarySessionScope !== "run" && value.lazySourceForkConsumed)
  ) {
    throw workflowError("Plan-execution mode state is inconsistent.");
  }
  if (
    !policy.independentReview &&
    (value.reviewerStep !== null ||
      value.reviewCorrection !== null ||
      value.pendingReviewCorrection !== null ||
      value.pendingDisputes.length !== 0 ||
      Object.keys(value.disputeCounts).length !== 0 ||
      value.disputeHistory.length !== 0 ||
      value.findingArbitrations.length !== 0 ||
      value.stagnationArbitrationUsed ||
      value.stagnationDirection !== null ||
      value.reviewReconsideration.length !== 0 ||
      value.findingOverrides.length !== 0)
  ) {
    throw workflowError("Lazy plan-execution review state is inconsistent.");
  }
  if (
    value.cleanConfirmationFingerprint !== null &&
    (policy.terminalConfirmer !== "worker" ||
      value.cleanConfirmationFingerprint !== value.finalizedFingerprint ||
      value.cleanConfirmationFingerprint !== value.reviewedFingerprint ||
      value.reviewResult?.status !== "APPROVED")
  ) {
    throw workflowError("Plan-execution clean confirmation is inconsistent.");
  }
  if (
    value.candidateConfirmationFingerprint !== null &&
    (!policy.primaryConvergence ||
      (value.candidateReviewedFingerprint !== null &&
        value.candidateConfirmationFingerprint !==
          value.candidateReviewedFingerprint) ||
      (!policy.independentReview &&
        candidateReviewResult?.status !== "APPROVED"))
  ) {
    throw workflowError(
      "Plan-execution candidate confirmation is inconsistent.",
    );
  }
  if (
    completed > (planSteps?.length ?? 0) ||
    (value.currentStep !== null &&
      completed !== value.currentStep - 1 &&
      !(
        value.planKind === "custom" &&
        ["ACCEPT", "WAITING_FOR_USER", "FAILED"].includes(
          value.workflowState,
        ) &&
        completed === value.currentStep
      )) ||
    (value.workflowState === "DONE" && completed !== planSteps?.length) ||
    (!value.preflightComplete && completedCommits.length !== 0) ||
    (completedCommits.length > 0 &&
      value.repositoryBaseline?.head !== completedCommits.at(-1))
  ) {
    throw workflowError("Plan-execution completed-commit progress is invalid.");
  }
  if (
    pendingCommit !== null &&
    (!["COMMIT", "WAITING_FOR_USER", "FAILED"].includes(value.workflowState) ||
      value.currentStep === null ||
      pendingCommit.authorization.projectPath !==
        value.repositoryBaseline?.projectPath ||
      pendingCommit.authorization.expectedHead !==
        value.repositoryBaseline?.head ||
      pendingCommit.authorization.expectedBranch !==
        value.repositoryBaseline?.branch ||
      pendingCommit.authorization.expectedRefsFingerprint !==
        value.repositoryBaseline?.refsFingerprint ||
      pendingCommit.authorization.expectedContentFingerprint !==
        value.reviewedFingerprint ||
      pendingCommit.authorization.expectedIndexFingerprint !==
        value.repositoryBaseline?.indexFingerprint ||
      pendingCommit.authorization.expectedRemoteConfigurationFingerprint !==
        value.repositoryBaseline?.remoteConfigurationFingerprint ||
      pendingCommit.authorization.expectedIdentityFingerprint !==
        value.repositoryBaseline?.identityFingerprint ||
      pendingCommit.authorization.subject !==
        planSteps?.[value.currentStep - 1]?.subject)
  ) {
    throw workflowError("Plan-execution pending commit is inconsistent.");
  }
  const currentFindingIds = new Set(findings.map(({ id }) => id));
  const effectiveRevision = value.effectivePlanRevisions.revisions.findLast(
    (revision) => revision.accepted,
  );
  // Acceptance retires content proof but retains versioned blockers outside
  // the bounded legacy batch until replacement-specific rebinding.
  const previousFindingIds = new Set([
    ...previousFindings.map(({ id }) => id),
    ...(effectiveRevision?.step === value.currentStep
      ? effectiveRevision.findings.map(({ id }) => id)
      : []),
  ]);
  const reconsiderableFindingIds = new Set([
    ...currentFindingIds,
    ...previousFindingIds,
  ]);
  const deferredDisputes =
    pendingDisputes.length > 0 &&
    findings.length === 0 &&
    pendingDisputes.every(({ findingId }) =>
      previousFindingIds.has(findingId),
    ) &&
    ([
      "IMPLEMENT",
      "CHECK_AND_FIX",
      "CLEAN_CONFIRM",
      "REVIEW",
      "FINALIZE",
      "CONFIRM",
      "WAITING_FOR_USER",
      "FAILED",
      "CANCELED",
    ].includes(value.workflowState) ||
      (value.workflowState === "RESOLVE_FINDINGS" &&
        finalizationResult?.status === "FAIL"));
  const validWorkingDisputes = workingDisputeIds(gateState);
  if (
    (pendingDisputes.some(
      ({ findingId }) => !currentFindingIds.has(findingId),
    ) &&
      !deferredDisputes) ||
    (["FINALIZE", "CONFIRM", "REVIEW"].includes(value.workflowState) &&
      pendingDisputes.length > 0 &&
      !deferredDisputes) ||
    value.reviewReconsideration.some(
      (id) => !reconsiderableFindingIds.has(id),
    ) ||
    Object.keys(disputeCounts).some((id) => !validWorkingDisputes.has(id))
  ) {
    throw workflowError("Plan-execution finding progress is inconsistent.");
  }
  if (
    finalizationResult === null &&
    (value.finalizedFingerprint !== null ||
      reviewResult !== null ||
      value.reviewedFingerprint !== null ||
      value.cleanConfirmationFingerprint !== null)
  ) {
    throw workflowError("Plan-execution validation progress is inconsistent.");
  }
  if (
    finalizationResult !== null &&
    ((finalizationResult.status === "PASS") !==
      (value.finalizedFingerprint === finalizationResult.fingerprint) ||
      (value.reviewedFingerprint !== null &&
        value.reviewedFingerprint !== value.finalizedFingerprint) ||
      (finalizationResult.status === "FAIL" &&
        (reviewResult !== null ||
          value.reviewedFingerprint !== null ||
          value.cleanConfirmationFingerprint !== null)))
  ) {
    throw workflowError(
      "Plan-execution finalization progress is inconsistent.",
    );
  }
  if (
    (candidateReviewResult === null) !==
      (value.candidateReviewedFingerprint === null) ||
    (candidateReviewResult !== null &&
      candidateReviewResult.fingerprint !== value.candidateReviewedFingerprint)
  ) {
    throw workflowError(
      "Plan-execution candidate-review evidence is inconsistent.",
    );
  }
  if (
    (reviewResult === null) !== (value.reviewedFingerprint === null) ||
    (reviewResult !== null &&
      reviewResult.fingerprint !== value.reviewedFingerprint) ||
    (reviewResult?.status === "APPROVED" && findings.length !== 0)
  ) {
    throw workflowError("Plan-execution review evidence is inconsistent.");
  }
  if (value.availabilityCorrectionCharged && !value.pendingCorrection) {
    throw workflowError(
      "Availability correction charge has no pending correction.",
    );
  }
  // A reconciled partial correction retains blockers and its one charged fix,
  // but carries no approval for the changed content.
  const pendingCorrectionEvidence =
    value.pendingCorrection &&
    (["RESOLVE_FINDINGS", "WAITING_FOR_USER", "FAILED"].includes(
      value.workflowState,
    ) ||
      (policy.primaryConvergence &&
        value.workflowState === "CHECK_AND_FIX" &&
        value.availabilityCorrectionCharged));
  if (
    (findings.length > 0 || pendingDisputes.length > 0) &&
    value.reviewedFingerprint === null &&
    value.candidateReviewedFingerprint === null &&
    (finalizationResult?.status !== "PASS" ||
      value.finalizedFingerprint === null) &&
    !(
      pendingCorrectionEvidence &&
      findings.length > 0 &&
      pendingDisputes.length === 0
    ) &&
    !deferredDisputes &&
    finalizationRecovery.feedback === null
  ) {
    throw workflowError("Plan-execution review progress is inconsistent.");
  }
  if (
    implementationDirection !== null &&
    (!["IMPLEMENT", "WAITING_FOR_USER", "FAILED"].includes(
      value.workflowState,
    ) ||
      stagnationDirection?.direction !== "REWORK_IMPLEMENTATION")
  ) {
    throw workflowError(
      "Plan-execution implementation direction is inapplicable.",
    );
  }
  if (
    value.pendingCorrection &&
    ![
      "RESOLVE_FINDINGS",
      "FINALIZE",
      "CHECK_AND_FIX",
      "CLEAN_CONFIRM",
      "REVIEW",
      "CONFIRM",
      "WAITING_FOR_USER",
      "FAILED",
    ].includes(value.workflowState)
  ) {
    throw workflowError("Plan-execution pending correction is inapplicable.");
  }
  if (
    stagnationDirection !== null &&
    ![
      "CHECK_AND_FIX",
      "CLEAN_CONFIRM",
      "IMPLEMENT",
      "FINALIZE",
      "REVIEW",
      "CONFIRM",
      "RESOLVE_FINDINGS",
      "COMMIT",
      "ACCEPT",
      "DONE",
      "WAITING_FOR_USER",
      "FAILED",
      "CANCELED",
    ].includes(value.workflowState)
  ) {
    throw workflowError("Plan-execution stagnation direction is inapplicable.");
  }
  if (
    value.reviewReconsideration.length > 0 &&
    ![
      "CHECK_AND_FIX",
      "CLEAN_CONFIRM",
      "REVIEW",
      "CONFIRM",
      "WAITING_FOR_USER",
      "FAILED",
    ].includes(value.workflowState)
  ) {
    throw workflowError(
      "Plan-execution review reconsideration is inapplicable.",
    );
  }
  if (
    !value.preflightComplete &&
    (value.clarificationFrozen ||
      pendingEdit !== null ||
      workerSummary !== null ||
      reviewerSummary !== null ||
      workerValidation !== null ||
      reviewerValidation !== null ||
      resolvedSummary !== null ||
      disagreement !== null ||
      value.bootstrapArbitrationUsed ||
      bootstrapCorrections.length !== 0 ||
      pendingBootstrapCorrection !== null ||
      finalizationCorrections.length !== 0 ||
      pendingFinalizationCorrection !== null ||
      reviewCorrection !== null ||
      pendingReviewCorrection !== null ||
      confirmationCorrection !== null ||
      pendingConfirmationCorrection !== null ||
      lazyCorrections.length !== 0 ||
      pendingLazyCorrection !== null ||
      candidateReviewResult !== null ||
      value.candidateReviewedFingerprint !== null ||
      value.candidateConfirmationFingerprint !== null ||
      value.candidateMigrationPending ||
      value.cleanConfirmationFingerprint !== null ||
      value.lazySourceForkConsumed ||
      value.compatibilityCheckRequired ||
      value.currentStep !== null ||
      value.reviewerStep !== null ||
      implementationDirection !== null ||
      finalizationResult !== null ||
      previousFindings.length !== 0 ||
      Object.keys(disputeCounts).length !== 0 ||
      value.disputeHistory.length !== 0 ||
      findingArbitrations.length !== 0 ||
      value.correctionHistory.length !== 0 ||
      Object.keys(sameFindingRounds).length !== 0 ||
      value.pendingCorrection ||
      value.blockedSinceStagnation !== 0 ||
      value.stagnationArbitrationUsed ||
      stagnationDirection !== null ||
      value.reviewReconsideration.length !== 0 ||
      value.additionalFixRounds !== 0 ||
      value.findingOverrides.length !== 0 ||
      pendingCommit !== null ||
      completedCommits.length !== 0)
  ) {
    throw workflowError("Plan-execution preflight state is inconsistent.");
  }
  if (
    ["CLARIFY", "BOOTSTRAP"].includes(value.workflowState) &&
    (value.currentStep !== null ||
      value.reviewerStep !== null ||
      implementationDirection !== null ||
      finalizationResult !== null ||
      previousFindings.length !== 0 ||
      Object.keys(disputeCounts).length !== 0 ||
      value.disputeHistory.length !== 0 ||
      findingArbitrations.length !== 0 ||
      value.correctionHistory.length !== 0 ||
      Object.keys(sameFindingRounds).length !== 0 ||
      value.pendingCorrection ||
      value.blockedSinceStagnation !== 0 ||
      value.stagnationArbitrationUsed ||
      stagnationDirection !== null ||
      value.reviewReconsideration.length !== 0 ||
      value.additionalFixRounds !== 0 ||
      value.findingOverrides.length !== 0 ||
      reviewCorrection !== null ||
      pendingReviewCorrection !== null ||
      confirmationCorrection !== null ||
      pendingConfirmationCorrection !== null ||
      lazyCorrections.length !== 0 ||
      pendingLazyCorrection !== null ||
      candidateReviewResult !== null ||
      value.candidateReviewedFingerprint !== null ||
      value.candidateConfirmationFingerprint !== null ||
      value.candidateMigrationPending ||
      value.cleanConfirmationFingerprint !== null ||
      pendingCommit !== null ||
      completedCommits.length !== 0)
  ) {
    throw workflowError("Plan-execution work progress is not applicable.");
  }
  if (
    value.workflowState === "CLARIFY" &&
    (value.clarificationFrozen ||
      workerSummary !== null ||
      reviewerSummary !== null ||
      workerValidation !== null ||
      reviewerValidation !== null ||
      resolvedSummary !== null ||
      disagreement !== null)
  ) {
    throw workflowError("Plan-execution clarification state is inconsistent.");
  }
  if (
    value.workflowState === "BOOTSTRAP" &&
    !value.clarificationFrozen &&
    !value.compatibilityCheckRequired
  ) {
    throw workflowError(
      "Plan-execution bootstrap clarification is not frozen.",
    );
  }
  if (
    value.workflowState === "IMPLEMENT" &&
    ((!value.clarificationFrozen && !value.compatibilityCheckRequired) ||
      resolvedSummary === null ||
      value.currentStep === null ||
      finalizationResult !== null ||
      findings.length !== 0 ||
      (pendingDisputes.length !== 0 && !deferredDisputes) ||
      value.reviewReconsideration.length !== 0)
  ) {
    throw workflowError("Plan-execution implementation state is inconsistent.");
  }
  if (
    [
      "FINALIZE",
      "CHECK_AND_FIX",
      "CLEAN_CONFIRM",
      "REVIEW",
      "CONFIRM",
      "RESOLVE_FINDINGS",
      "COMMIT",
      "ACCEPT",
    ].includes(value.workflowState) &&
    (!value.clarificationFrozen ||
      resolvedSummary === null ||
      value.currentStep === null ||
      value.compatibilityCheckRequired)
  ) {
    throw workflowError("Plan-execution active step state is inconsistent.");
  }
  if (
    value.workflowState === "FINALIZE" &&
    (finalizationResult !== null ||
      !acceptedCandidateGate ||
      findings.length !== 0 ||
      value.cleanConfirmationFingerprint !== null ||
      value.reviewReconsideration.length !== 0)
  ) {
    throw workflowError("Plan-execution finalization state is inconsistent.");
  }
  if (
    value.workflowState === "REVIEW" &&
    (!policy.independentReview ||
      (policy.primaryConvergence &&
        value.candidateConfirmationFingerprint !==
          executionContentFingerprint(value)) ||
      (finalizationResult !== null && finalizationResult.status !== "PASS") ||
      reviewResult !== null ||
      value.reviewedFingerprint !== null)
  ) {
    throw workflowError("Plan-execution review state is inconsistent.");
  }
  if (
    value.workflowState === "CHECK_AND_FIX" &&
    (!policy.primaryConvergence ||
      (finalizationResult !== null && finalizationResult.status !== "PASS") ||
      reviewResult !== null ||
      value.reviewedFingerprint !== null ||
      value.cleanConfirmationFingerprint !== null)
  ) {
    throw workflowError("Plan-execution check/fix state is inconsistent.");
  }
  if (
    value.workflowState === "CLEAN_CONFIRM" &&
    (!policy.primaryConvergence ||
      (finalizationResult !== null && finalizationResult.status !== "PASS") ||
      reviewResult !== null ||
      value.reviewedFingerprint !== null ||
      findings.length !== 0 ||
      value.cleanConfirmationFingerprint !== null ||
      value.candidateConfirmationFingerprint !== null)
  ) {
    throw workflowError(
      "Plan-execution clean confirmation state is inconsistent.",
    );
  }
  if (
    value.workflowState === "CONFIRM" &&
    (!finalizationGatePassed(gateState) ||
      !acceptedCandidateGate ||
      reviewResult !== null ||
      value.reviewedFingerprint !== null ||
      findings.length !== 0 ||
      value.cleanConfirmationFingerprint !== null)
  ) {
    throw workflowError("Plan-execution confirmation state is inconsistent.");
  }
  const finalizationBlocked =
    finalizationResult?.status === "FAIL" &&
    finalizationResult.issues.length > 0;
  if (
    value.workflowState === "RESOLVE_FINDINGS" &&
    !finalizationBlocked &&
    findings.length === 0 &&
    pendingDisputes.length === 0
  ) {
    throw workflowError("Plan-execution finding resolution has no blockers.");
  }
  if (value.workflowState === "COMMIT" && !commitGatePassed(gateState)) {
    throw workflowError("Plan-execution commit gate is inconsistent.");
  }
  if (
    value.workflowState === "DONE" &&
    (value.currentStep !== null ||
      pendingCommit !== null ||
      !commitGatePassed(gateState))
  ) {
    throw workflowError("Plan-execution completion state is inconsistent.");
  }
  if (
    !["CLARIFY", "WAITING_FOR_USER", "FAILED"].includes(value.workflowState) &&
    !value.preflightComplete
  ) {
    throw workflowError("Plan-execution state has not completed preflight.");
  }
  assertClarificationAppend(value);
  assertWritableResult(value, {
    validateProductDecision(decision) {
      try {
        if (isDeepStrictEqual(decision, normalizeProductDecision(decision)))
          return;
      } catch {}
      throw workflowError("Invalid writable product-decision settlement.");
    },
    validateBlockers(blockers) {
      for (const blocker of blockers) {
        const { source, ...content } = blocker;
        const normalized =
          source === "review"
            ? normalizeReviewFindings(
                [content],
                "ERR_INVALID_PLAN_EXECUTION_STATE",
              )[0]
            : source === "finalization"
              ? normalizeFinalizationIssues(
                  [content],
                  "ERR_INVALID_PLAN_EXECUTION_STATE",
                )[0]
              : null;
        if (!isDeepStrictEqual(content, normalized))
          throw workflowError("Invalid writable result blocker ownership.");
      }
      if (new Set(blockers.map(({ id }) => id)).size !== blockers.length)
        throw workflowError("Invalid writable result blocker identities.");
    },
  });
  return value;
}

// Bind recovery to the complete producing checkpoint, independent of a native session.
export function appendCheckpointFingerprint(run, workflowState) {
  return sha256(
    JSON.stringify(
      {
        state: {
          ...run.pipelineState,
          workflowState,
          pendingClarificationAppend: null,
        },
        counters: normalizedCounters(run.counters),
        hashes: run.hashes,
        lineage: run.sessionLineage,
      },
      (_key, value) =>
        isRecord(value)
          ? Object.fromEntries(
              Object.keys(value)
                .sort()
                .map((key) => [key, value[key]]),
            )
          : value,
    ),
  );
}

function assertClarificationAppend(value) {
  const append = value.pendingClarificationAppend;
  if (append === null) return;
  const invalid = () => workflowError("Invalid pending clarification append.");
  if (
    !isRecord(append) ||
    !hasExactFields(append, [
      "kind",
      "questions",
      "decision",
      "number",
      "expectedHash",
      "resultHash",
      "checkpoint",
    ]) ||
    !isRecord(append.checkpoint) ||
    !hasExactFields(append.checkpoint, [
      "workflowState",
      "suspendedState",
      "fingerprint",
      "infrastructureFingerprint",
      "preserveLineage",
      "workReport",
    ])
  )
    throw invalid();
  const checkpoint = append.checkpoint;
  let canonical = false;
  try {
    canonical =
      append.kind === "questions"
        ? append.decision === null &&
          checkpoint.workflowState === "CLARIFY" &&
          checkpoint.suspendedState === "CLARIFY" &&
          !checkpoint.preserveLineage &&
          checkpoint.workReport === null &&
          append.questions.length > 0 &&
          isDeepStrictEqual(
            append.questions,
            normalizeClarificationQuestions(append.questions),
          )
        : append.kind === "product-decision" &&
          Array.isArray(append.questions) &&
          append.questions.length === 0 &&
          isRecord(append.decision) &&
          hasExactFields(append.decision, [
            "question",
            "options",
            "whyBlocked",
            "evidence",
          ]) &&
          isDeepStrictEqual(
            append.decision,
            normalizeProductDecision(append.decision),
          ) &&
          [
            "CLARIFY",
            "BOOTSTRAP",
            "IMPLEMENT",
            "CHECK_AND_FIX",
            "CLEAN_CONFIRM",
            "REVIEW",
            "FINALIZE",
            "CONFIRM",
            "RESOLVE_FINDINGS",
          ].includes(checkpoint.workflowState) &&
          checkpoint.suspendedState ===
            (checkpoint.workflowState === "CLARIFY"
              ? "CLARIFY"
              : checkpoint.workflowState === "BOOTSTRAP" &&
                  !value.validationMigrationPending
                ? "BOOTSTRAP"
                : "IMPLEMENT");
    if (checkpoint.workReport !== null) {
      retainWorkReport(value.workReports, checkpoint.workReport);
      const report = checkpoint.workReport;
      canonical &&=
        report.step === value.currentStep &&
        (report.phase === "ARBITRATE_BOOTSTRAP"
          ? checkpoint.workflowState === "BOOTSTRAP" &&
            executionPolicy(value.settings).bootstrapArbitration &&
            report.arbitration.direction === "PRODUCT_DECISION_REQUIRED"
          : checkpoint.workflowState === "RESOLVE_FINDINGS" &&
            executionPolicy(value.settings).arbitration &&
            (report.phase === "ARBITRATE_FINDING"
              ? report.arbitration.direction === "REQUIREMENT_AMBIGUOUS" &&
                value.pendingDisputes.some(
                  ({ findingId }) => findingId === report.arbitration.findingId,
                )
              : report.phase === "ARBITRATE_STAGNATION" &&
                report.arbitration.direction === "PRODUCT_DECISION_REQUIRED"));
    }
  } catch {
    // Invalid saved payloads grant no replay authority.
    canonical = false;
  }
  if (
    !canonical ||
    !Number.isSafeInteger(append.number) ||
    append.number < 1 ||
    (append.kind === "questions" && append.number > MAX_CLARIFICATION_ROUNDS) ||
    ![append.expectedHash, append.resultHash, checkpoint.fingerprint].every(
      (hash) => typeof hash === "string" && HASH_PATTERN.test(hash),
    ) ||
    append.expectedHash === append.resultHash ||
    typeof checkpoint.preserveLineage !== "boolean" ||
    (value.validationInfrastructure === null
      ? checkpoint.infrastructureFingerprint !== null
      : typeof checkpoint.infrastructureFingerprint !== "string" ||
        !HASH_PATTERN.test(checkpoint.infrastructureFingerprint)) ||
    !value.preflightComplete ||
    !value.proactiveClarificationComplete ||
    value.pendingEdit !== null ||
    value.writableResult !== null ||
    value.pendingCommit !== null ||
    ![checkpoint.workflowState, "WAITING_FOR_USER"].includes(
      value.workflowState,
    )
  )
    throw invalid();
}

export function createPlanExecutionState({
  artifactRoot = "LOCAL_ARTIFACTS",
  clarificationRoot = null,
  artifactPath,
  planKind,
  proactiveClarification = false,
  settings = null,
  trustedValidation = EMPTY_TRUSTED_VALIDATION,
} = {}) {
  if (
    artifactPath !== undefined &&
    (clarificationRoot === null ||
      artifactPath !== join(clarificationRoot, artifactRoot))
  )
    throw workflowError("Selected clarification resources disagree.");
  if (typeof proactiveClarification !== "boolean") {
    throw workflowError("proactiveClarification must be a boolean.");
  }
  if (settings !== null) {
    assertSettings(settings);
  }
  const normalizedTrustedValidation =
    normalizeTrustedValidation(trustedValidation);
  planKind =
    planKind === undefined ? (settings?.planKind ?? "commit") : planKind;
  return Object.freeze(
    normalizePipelineState({
      workflowState: "CLARIFY",
      planKind,
      customResults: null,
      customCandidate: null,
      customWritePolicy: null,
      artifactRoot,
      clarificationRoot,
      preflightComplete: false,
      planContextVersion: 1,
      stepImplementation: null,
      writableResult: null,
      implementationEvidenceLegacy: false,
      commitSizeAssessment: createCommitSizeAssessment({
        // Null settings are adopted later, limited to this eligibility.
        eligible:
          planKind === "commit" &&
          (settings === null || settings.automaticCommitSplitting),
      }),
      effectivePlanRevisions: createEffectivePlanRevisions(),
      effectiveValidation: [],
      replacementExecution: {
        separations: [],
        corrections: [],
        findingAccounting: [],
        inputChanges: [],
      },
      settings:
        settings === null
          ? null
          : Object.freeze({
              ...settings,
              trustedChecks: Object.freeze([...settings.trustedChecks]),
            }),
      finalizationGuidance: null,
      repositoryBaseline: null,
      backendVersions: null,
      proactiveClarification,
      proactiveClarificationComplete: !proactiveClarification,
      clarificationPath: null,
      clarificationFrozen: false,
      pendingEdit: null,
      pendingClarificationAppend: null,
      canonicalPlan: null,
      workerSummary: null,
      reviewerSummary: null,
      workerValidation: null,
      reviewerValidation: null,
      resolvedSummary: null,
      bootstrapProgress: Object.freeze({
        worker: Object.freeze({ work: null, subdivisions: 0 }),
        reviewer: Object.freeze({ work: null, subdivisions: 0 }),
      }),
      bootstrapDisagreement: null,
      bootstrapArbitrationUsed: false,
      bootstrapCorrections: Object.freeze([]),
      pendingBootstrapCorrection: null,
      finalizationCorrections: Object.freeze([]),
      pendingFinalizationCorrection: null,
      finalizationRecovery: createFinalizationRecovery(),
      reviewCorrection: null,
      pendingReviewCorrection: null,
      confirmationCorrection: null,
      pendingConfirmationCorrection: null,
      lazyCorrections: Object.freeze([]),
      pendingLazyCorrection: null,
      primaryFindings: Object.freeze([]),
      workReports: Object.freeze([]),
      candidateReviewResult: null,
      candidateReviewedFingerprint: null,
      candidateConfirmationFingerprint: null,
      candidateMigrationPending: false,
      cleanConfirmationFingerprint: null,
      lazySourceForkConsumed: false,
      authenticationSourceForkRecovery: null,
      inventoryChangeCertificate: null,
      compatibilityCheckRequired: false,
      currentStep: null,
      reviewerStep: null,
      implementationDirection: null,
      finalizationResult: null,
      finalizedFingerprint: null,
      requiredChecks: null,
      validationSchedule: null,
      validationAmendment: null,
      validationScopeLegacy: false,
      validationInfrastructure: null,
      validationInfrastructureFingerprint: null,
      trustedValidation: normalizedTrustedValidation,
      validationMigrationPending: false,
      validationMigrationDisagreement: null,
      reviewResult: null,
      reviewedFingerprint: null,
      findings: Object.freeze([]),
      previousFindings: Object.freeze([]),
      pendingDisputes: Object.freeze([]),
      disputeCounts: Object.freeze({}),
      disputeHistory: Object.freeze([]),
      findingArbitrations: Object.freeze([]),
      correctionHistory: Object.freeze([]),
      sameFindingRounds: Object.freeze({}),
      pendingCorrection: false,
      availabilityCorrectionCharged: false,
      blockedSinceStagnation: 0,
      stagnationArbitrationUsed: false,
      stagnationDirection: null,
      reviewReconsideration: Object.freeze([]),
      additionalFixRounds: 0,
      findingOverrides: Object.freeze([]),
      pendingCommit: null,
      completedCommits: Object.freeze([]),
    }),
  );
}

function assertCounterRecord(counters) {
  if (
    !isRecord(counters) ||
    Object.keys(counters).some((field) => !COUNTER_FIELDS.includes(field))
  ) {
    throw workflowError("Plan-execution counters are invalid.");
  }
  for (const field of COUNTER_FIELDS) {
    const value = Object.hasOwn(counters, field) ? counters[field] : 0;
    if (!Number.isSafeInteger(value) || value < 0) {
      throw workflowError(`Plan-execution counter ${field} is invalid.`);
    }
  }
}

export function normalizedCounters(counters) {
  return Object.freeze(
    Object.fromEntries(
      COUNTER_FIELDS.map((field) => [
        field,
        Object.hasOwn(counters, field) ? counters[field] : 0,
      ]),
    ),
  );
}

function repositoryRelativePath(projectPath, path) {
  const pathFromProject = relative(projectPath, path);
  if (
    pathFromProject === "" ||
    pathFromProject === ".." ||
    pathFromProject.startsWith(`..${sep}`) ||
    isAbsolute(pathFromProject)
  ) {
    return null;
  }
  return pathFromProject.split(sep).join("/");
}

function matchesWritableResultOutputCheckpoint(state, pause) {
  const recovery = state.writableResult;
  return (
    recovery?.stage === "correcting" &&
    recovery.productDecision === null &&
    recovery.phase === pause.resumeState &&
    pause.role === "worker" &&
    recovery.attempts > 0 &&
    recovery.attempts === recovery.additionalAttempts + 1 &&
    pause.checkpoint === `writable-result:read-only:commit:${recovery.step}`
  );
}

export function matchesRefinementOutputCheckpoint(state, pause) {
  if (
    !state.commitSizeAssessment.eligible ||
    state.pendingCommit !== null ||
    ![
      "IMPLEMENT",
      "CHECK_AND_FIX",
      "CLEAN_CONFIRM",
      "REVIEW",
      "CONFIRM",
    ].includes(pause.resumeState)
  )
    return false;
  const role = executionPolicy(state.settings).independentReview
    ? "reviewer"
    : "worker";
  if (
    pause.role === role &&
    state.commitSizeAssessment.lineages.some(
      (lineage) =>
        lineage.attempts.at(-1)?.result === null &&
        pause.checkpoint ===
          `commit-size:read-only:commit-size:${lineage.originalStep}:${lineage.attempts.length}`,
    )
  )
    return true;
  const revision = state.effectivePlanRevisions.revisions.at(-1);
  if (!revision) return false;
  const inputReview = replacementInputReview(state);
  if (
    inputReview &&
    pause.role === inputReview.role &&
    pause.checkpoint === `effective-plan:read-only:${inputReview.checkpoint}`
  )
    return true;
  if (!revision.accepted) {
    const repair = revision.reports.some(({ status }) => status !== "CLEAN");
    const request = effectivePlanRevisionCheckpoint(state);
    const checkpoint = repair
      ? `effective-plan:${revision.number}:repair`
      : request?.checkpoint;
    return (
      pause.role === (repair ? "worker" : request?.role) &&
      pause.checkpoint === `effective-plan:read-only:${checkpoint}`
    );
  }
  return (
    (pause.role === "worker" ||
      (role === "reviewer" && pause.role === "reviewer")) &&
    (pause.checkpoint === "revision-validation:read-only:bootstrap" ||
      (state.validationMigrationPending &&
        pause.checkpoint ===
          "revision-validation:read-only:validation-migration"))
  );
}

// Structural shape only; the root-composed Git normalizer owns label meaning.
export function snapshotChangeLabels(value) {
  return Array.isArray(value) &&
    value.length > 0 &&
    value.length <= 8 &&
    value.every((label) => typeof label === "string") &&
    new Set(value).size === value.length
    ? Object.freeze([...value])
    : null;
}

export function snapshotChangeEvidence(value) {
  const labels = snapshotChangeLabels(value);
  return `Changed snapshot domains: ${labels === null ? "unavailable" : labels.join(", ")}.`;
}

// A settled pause retains its checkpoint until a fresh cancellation of exactly
// that quiescent state is reconciled; cancellation itself must be reconciled.
function operatorStopRequestValid(request, canceled) {
  if (request == null) return false;
  if (request.reconciledRevision !== null)
    return request.kind === (canceled ? "cancel_requested" : "pause_requested");
  return (
    !canceled &&
    request.kind === "cancel_requested" &&
    request.checkpoint.revision < request.acceptedRevision &&
    request.checkpoint.workflowState === "WAITING_FOR_USER" &&
    request.checkpoint.activeTurn === null
  );
}

export function assertRun(run) {
  assertReviewControlRefusal(run);
  if (["operator_paused", "operator_canceled"].includes(run?.pause?.reason)) {
    const checkpoint = run.pause.operatorResume;
    const canceled = run.pause.reason === "operator_canceled";
    if (
      !isRecord(checkpoint) ||
      Object.keys(checkpoint).length !== 3 ||
      Object.keys(checkpoint).some(
        (field) => !["workflowState", "pause", "activeTurn"].includes(field),
      ) ||
      !WORKFLOW_STATES.includes(checkpoint.workflowState) ||
      checkpoint.workflowState === "CANCELED" ||
      ["operator_paused", "operator_canceled"].includes(
        checkpoint.pause?.reason,
      ) ||
      run.activeTurn !== null ||
      run.pause.resumeAction !== null ||
      run.pipelineState?.workflowState !==
        (canceled ? "CANCELED" : "WAITING_FOR_USER") ||
      !operatorStopRequestValid(run.stopRequest, canceled)
    ) {
      throw workflowError("Operator stop checkpoint is invalid.");
    }
    run = {
      ...run,
      pause: checkpoint.pause,
      activeTurn: checkpoint.activeTurn,
      pipelineState: {
        ...run.pipelineState,
        workflowState: checkpoint.workflowState,
      },
    };
  } else if (run?.pipelineState?.workflowState === "CANCELED") {
    throw workflowError("Cancellation requires a reconciled operator request.");
  }
  if (
    !isRecord(run) ||
    typeof run.runId !== "string" ||
    !RUN_ID_PATTERN.test(run.runId) ||
    run.pipelineId !== "plan-execution" ||
    run.pipelineStateVersion !== PLAN_EXECUTION_STATE_VERSION ||
    typeof run.projectPath !== "string" ||
    !isAbsolute(run.projectPath) ||
    resolve(run.projectPath) !== run.projectPath ||
    typeof run.taskPath !== "string" ||
    !isAbsolute(run.taskPath) ||
    resolve(run.taskPath) !== run.taskPath ||
    !isRecord(run.roles) ||
    !isRecord(run.hashes) ||
    !isRecord(run.sessionLineage) ||
    !Array.isArray(run.sessionLineage.children)
  ) {
    throw workflowError("Plan-execution run envelope is invalid.");
  }
  const state = normalizePipelineState(run.pipelineState);
  // Applies in every workflow state, including a retained operator-stop pause.
  if (
    run.pause?.reason === "arbitration_output_invalid" &&
    !stagnationOutputPauseValid(run)
  )
    throw workflowError("Plan-execution stagnation-output pause is invalid.");
  if (state.planKind === "custom" && run.workspace?.kind !== "directory")
    throw workflowError(
      "Custom execution requires its frozen directory workspace.",
    );
  if (
    state.planKind === "custom" &&
    state.clarificationFrozen &&
    state.customResults !== null &&
    state.customResults.clarificationFingerprint !==
      validationEvidenceFingerprint(run.hashes.executionClarifications ?? null)
  )
    throw workflowError(
      "Custom evidence uses a different clarification version.",
    );
  const activeRoles = resolveActiveRoles(state.settings);
  if (
    Object.keys(run.roles).length !== activeRoles.length ||
    activeRoles.some((role) => !Object.hasOwn(run.roles, role))
  ) {
    throw workflowError("Plan-execution roles are invalid.");
  }
  for (const role of activeRoles) {
    if (
      !isRecord(run.roles[role]) ||
      Object.keys(run.roles[role]).some(
        (field) =>
          !["backend", "profile", "model", "contextSize", "effort"].includes(
            field,
          ),
      ) ||
      typeof run.roles[role].backend !== "string" ||
      run.roles[role].backend.length === 0 ||
      (run.roles[role].model !== undefined &&
        run.roles[role].model !== null &&
        (typeof run.roles[role].model !== "string" ||
          run.roles[role].model.length === 0)) ||
      (run.roles[role].effort !== undefined &&
        !["current", "low", "medium", "high", "xhigh", "max"].includes(
          run.roles[role].effort,
        )) ||
      ["profile", "contextSize"].some(
        (field) =>
          run.roles[role][field] !== undefined &&
          (typeof run.roles[role][field] !== "string" ||
            run.roles[role][field].length === 0),
      )
    ) {
      throw workflowError(`Plan-execution role ${role} is invalid.`);
    }
  }
  if (
    run.sessionLineage.source !== null &&
    (typeof run.sessionLineage.source !== "string" ||
      run.sessionLineage.source.length === 0)
  ) {
    throw workflowError("Plan-execution source session is invalid.");
  }
  if (
    run.sessionLineage.sourceProfile !== undefined &&
    run.sessionLineage.sourceProfile !== null &&
    (run.sessionLineage.source === null ||
      typeof run.sessionLineage.sourceProfile !== "string" ||
      run.sessionLineage.sourceProfile.length === 0)
  ) {
    throw workflowError("Plan-execution source profile is invalid.");
  }
  for (const child of run.sessionLineage.children) {
    if (
      !isRecord(child) ||
      !activeRoles.includes(child.role) ||
      typeof child.sessionId !== "string" ||
      child.sessionId.length === 0 ||
      child.sessionId === run.sessionLineage.source ||
      (Object.hasOwn(child, "contextKey") &&
        (typeof child.contextKey !== "string" ||
          !/^[a-f0-9]{64}$/u.test(child.contextKey)))
    ) {
      throw workflowError("Plan-execution child session is invalid.");
    }
  }
  const childSessionIds = run.sessionLineage.children.map(
    (child) => child.sessionId,
  );
  if (new Set(childSessionIds).size !== childSessionIds.length) {
    throw workflowError("Plan-execution child sessions must be unique.");
  }
  if (
    (state.lazySourceForkConsumed && run.sessionLineage.source === null) ||
    (state.authenticationSourceForkRecovery !== null &&
      run.sessionLineage.source === null) ||
    (executionPolicy(state.settings).primarySessionScope === "run" &&
      run.sessionLineage.source !== null &&
      (run.sessionLineage.children.length > 0 ||
        (run.activeTurn !== null && run.activeTurn !== undefined)) &&
      !state.lazySourceForkConsumed)
  ) {
    throw workflowError("Plan-execution source-fork lineage is invalid.");
  }
  if (state.repositoryBaseline !== null) {
    const repositoryPath = state.repositoryBaseline.projectPath;
    if (
      state.repositoryBaseline.schemaVersion !== 1 ||
      typeof repositoryPath !== "string" ||
      !isAbsolute(repositoryPath) ||
      resolve(repositoryPath) !== repositoryPath ||
      (repositoryPath !== run.projectPath &&
        repositoryRelativePath(repositoryPath, run.projectPath) === null)
    ) {
      throw workflowError("Plan-execution repository baseline is invalid.");
    }
    const expectedClarificationPath = join(
      state.clarificationRoot,
      state.artifactRoot,
      "agent-runner",
      run.runId,
      "clarifications.md",
    );
    const expectedAllowedPath = repositoryRelativePath(
      repositoryPath,
      expectedClarificationPath,
    );
    if (
      state.clarificationPath !== expectedClarificationPath ||
      !Array.isArray(state.repositoryBaseline.allowedPaths) ||
      !isDeepStrictEqual(
        state.repositoryBaseline.allowedPaths,
        state.planKind === "custom"
          ? [expectedClarificationPath]
          : expectedAllowedPath === null
            ? []
            : [expectedAllowedPath],
      )
    ) {
      throw workflowError("Plan-execution repository baseline is invalid.");
    }
    // Legacy full custom snapshots keep their checks; compact ones are closed.
    if (
      state.planKind === "custom" &&
      !Object.hasOwn(state.repositoryBaseline, "entries") &&
      !isCompactCustomBaseline(state.repositoryBaseline, run)
    )
      throw workflowError("Plan-execution repository baseline is invalid.");
  }
  if (
    state.pendingEdit !== null &&
    (state.pendingEdit.artifactRoot !== state.clarificationRoot ||
      state.pendingEdit.transcriptPath !== state.clarificationPath ||
      state.pendingEdit.preEditorHash !== run.hashes.executionClarifications)
  ) {
    throw workflowError("Plan-execution pending edit boundary is invalid.");
  }
  const pauseExpected = ["WAITING_FOR_USER", "FAILED"].includes(
    state.workflowState,
  );
  if (
    pauseExpected !== (run.pause !== null) ||
    (run.pause !== null &&
      (!isRecord(run.pause) ||
        typeof run.pause.reason !== "string" ||
        run.pause.reason.length === 0))
  ) {
    throw workflowError("Plan-execution pause state is invalid.");
  }
  const proposalRepairPause = isEffectivePlanRepairPause(run.pause);
  if (proposalRepairPause && !effectivePlanRepairPauseValid(run)) {
    throw workflowError("Invalid exhausted replacement proposal pause.");
  }
  if (
    Object.hasOwn(run.pause ?? {}, "snapshotChanges") &&
    (run.pause.reason !== "read_only_agent_mutated_repository" ||
      run.pause.code !== "ERR_READ_ONLY_REPOSITORY_CHANGED" ||
      snapshotChangeLabels(run.pause.snapshotChanges) === null ||
      !isDeepStrictEqual(
        snapshotChangeLabels(run.pause.snapshotChanges),
        run.pause.snapshotChanges,
      ))
  ) {
    throw workflowError(
      "Plan-execution snapshot change diagnostics are invalid.",
    );
  }
  if (
    state.writableResult !== null &&
    normalizedCounters(run.counters).fixRounds !==
      state.writableResult.fixRoundsBefore +
        (state.writableResult.fixCharged ? 1 : 0)
  )
    throw workflowError("Writable result correction accounting changed.");
  if (
    ["retry-ready", "inactivity-ready"].includes(state.writableResult?.stage) &&
    run.activeTurn !== null
  )
    throw workflowError(
      "A saved writable-result retry cannot already be active.",
    );
  if (state.writableResult?.restatementStartedAfter > run.revision)
    throw workflowError("Writable result invocation revision is invalid.");
  const repair = state.writableResult;
  const repairNeedsBudget =
    repair?.stage === "repair-required" &&
    !state.pendingCorrection &&
    normalizedCounters(run.counters).fixRounds >=
      state.settings.maxFixRoundsPerStep + state.additionalFixRounds;
  if (
    (run.pause?.reason === "finding_repair_required" &&
      (!hasExactFields(run.pause, ["reason", "resumeState"]) ||
        run.pause.resumeState !== "RESOLVE_FINDINGS" ||
        repair?.stage !== "repair-required" ||
        repairNeedsBudget)) ||
    (repair?.stage === "repair-required" &&
      run.pause?.reason === "fix_limit_reached" &&
      (!repairNeedsBudget ||
        !hasExactFields(run.pause, ["reason", "fixRounds", "resumeState"]) ||
        run.pause.resumeState !== "RESOLVE_FINDINGS" ||
        run.pause.fixRounds !== normalizedCounters(run.counters).fixRounds)) ||
    (repair?.stage === "repair-required" &&
      !["WAITING_FOR_USER", "FAILED", "CANCELED"].includes(
        state.workflowState,
      )) ||
    (["repair-required", "repair-authorized"].includes(repair?.stage) &&
      run.activeTurn !== null)
  )
    throw workflowError("Invalid finding repair authorization.");
  const append = state.pendingClarificationAppend;
  if (append !== null) {
    normalizePipelineState({
      ...state,
      pendingClarificationAppend: null,
      workflowState: append.checkpoint.workflowState,
    });
    if (
      append.expectedHash !== run.hashes.executionClarifications ||
      append.number !==
        normalizedCounters(run.counters)[
          append.kind === "questions"
            ? "clarificationRounds"
            : "productDecisions"
        ] +
          1 ||
      append.checkpoint.fingerprint !==
        appendCheckpointFingerprint(run, append.checkpoint.workflowState) ||
      run.activeTurn !== null ||
      state.authenticationSourceForkRecovery !== null ||
      !run.sessionLineage.children.some(({ role }) => role === "worker") ||
      (append.checkpoint.workReport !== null &&
        run.sessionLineage.children.at(-1)?.role !== "arbiter")
    )
      throw workflowError("Pending clarification append checkpoint changed.");
  }
  if (
    run.pause?.reason === "clarification_append_interrupted" &&
    (append === null ||
      !hasExactFields(run.pause, ["reason", "code"]) ||
      !["ERR_CLARIFICATION_READ", "ERR_CLARIFICATION_WRITE"].includes(
        run.pause.code,
      ))
  )
    throw workflowError(
      "Invalid clarification append interruption diagnostic.",
    );
  const pendingProductDecision = state.writableResult?.productDecision;
  if (
    pendingProductDecision != null &&
    (pendingProductDecision.number !==
      normalizedCounters(run.counters).productDecisions + 1 ||
      pendingProductDecision.expectedHash !==
        run.hashes.executionClarifications ||
      run.activeTurn !== null)
  )
    throw workflowError(
      "Writable product-decision settlement changed authority.",
    );
  const writableOutputPause =
    state.workflowState === "WAITING_FOR_USER" &&
    run.pause?.reason === "writable_output_invalid";
  if (
    writableOutputPause &&
    (!hasExactFields(run.pause, [
      "reason",
      "code",
      "resumeState",
      "diagnostic",
    ]) ||
      run.pause.code !== INVALID_OUTPUT_CODE ||
      state.writableResult?.stage !== "exhausted" ||
      run.pause.resumeState !== state.writableResult.phase ||
      !isDeepStrictEqual(run.pause.diagnostic, state.writableResult.diagnostic))
  )
    throw workflowError("Invalid writable result recovery pause.");
  const hasOwnershipDiagnostic = Object.hasOwn(
    run.pause ?? {},
    "ownershipDiagnostic",
  );
  if (
    hasOwnershipDiagnostic &&
    (state.workflowState !== "FAILED" ||
      state.planKind !== "commit" ||
      state.pendingCommit !== null ||
      run.pause.reason !== "internal_failure" ||
      !hasExactFields(run.pause, ["reason", "code", "ownershipDiagnostic"]))
  )
    throw workflowError("Plan-execution ownership diagnostic is invalid.");
  const outputFailure =
    state.workflowState === "FAILED" &&
    run.pause?.reason === "internal_failure" &&
    run.pause.code === INVALID_OUTPUT_CODE &&
    !hasOwnershipDiagnostic;
  const hasOutputDiagnostic = Object.hasOwn(run.pause ?? {}, "diagnostic");
  if (
    (hasOutputDiagnostic &&
      (!(outputFailure || writableOutputPause) ||
        (!writableOutputPause &&
          !hasExactFields(run.pause, OUTPUT_FAILURE_FIELDS)) ||
        !isOutputDiagnostic(run.pause.diagnostic))) ||
    (outputFailure &&
      !hasExactFields(
        run.pause,
        hasOutputDiagnostic
          ? OUTPUT_FAILURE_FIELDS
          : LEGACY_OUTPUT_FAILURE_FIELDS,
      ))
  ) {
    throw workflowError("Plan-execution output diagnostic is invalid.");
  }
  const hasSnapshotRace = Object.hasOwn(run.pause ?? {}, "snapshotRace");
  const configurationChanged =
    run.pause?.reason === "project_configuration_changed";
  const adapterFailure =
    state.workflowState === "FAILED" &&
    run.pause?.reason === "internal_failure" &&
    !outputFailure &&
    !hasOwnershipDiagnostic &&
    !hasSnapshotRace &&
    !Object.hasOwn(run.pause, "reviewControlRefusal");
  if (
    hasSnapshotRace &&
    (state.planKind !== "custom" ||
      run.pause.code !==
        (configurationChanged
          ? "ERR_PROJECT_CONFIGURATION_CHANGED"
          : "ERR_WORKSPACE_SNAPSHOT_RACE") ||
      !hasExactFields(run.pause, [
        "reason",
        "code",
        "snapshotRace",
        ...(run.pause.reason === "workspace_changed" &&
        Object.hasOwn(run.pause, "workspaceDriftVerified")
          ? ["workspaceDriftVerified"]
          : []),
      ]) ||
      !(
        (run.pause.reason === "internal_failure" &&
          state.workflowState === "FAILED") ||
        ((run.pause.reason === "workspace_changed" || configurationChanged) &&
          state.workflowState === "WAITING_FOR_USER")
      ))
  )
    throw workflowError("Plan-execution snapshot race diagnostic is invalid.");
  const commitRejection =
    state.workflowState === "WAITING_FOR_USER" &&
    run.pause?.reason === "commit_failed" &&
    run.pause.resumeState === "COMMIT" &&
    state.pendingCommit === null;
  const hasAdapterDiagnostic = Object.hasOwn(
    run.pause ?? {},
    "diagnosticClass",
  );
  const hasClarificationCheck = Object.hasOwn(
    run.pause ?? {},
    "clarificationCheck",
  );
  if (
    hasClarificationCheck &&
    (!adapterFailure ||
      hasAdapterDiagnostic ||
      !hasExactFields(run.pause, CLARIFICATION_FAILURE_FIELDS) ||
      !CLARIFICATION_CHECKS.includes(run.pause.clarificationCheck))
  ) {
    throw workflowError("Plan-execution clarification check is invalid.");
  }
  if (
    (hasAdapterDiagnostic &&
      (!(adapterFailure || commitRejection) ||
        !hasExactFields(
          run.pause,
          adapterFailure
            ? ADAPTER_FAILURE_FIELDS
            : COMMIT_REJECTION_DIAGNOSTIC_FIELDS,
        ) ||
        !isAdapterDiagnosticClass(run.pause.diagnosticClass))) ||
    (adapterFailure &&
      !hasExactFields(
        run.pause,
        hasAdapterDiagnostic
          ? ADAPTER_FAILURE_FIELDS
          : hasClarificationCheck
            ? CLARIFICATION_FAILURE_FIELDS
            : LEGACY_OUTPUT_FAILURE_FIELDS,
      ))
  ) {
    throw workflowError("Plan-execution adapter diagnostic is invalid.");
  }
  assertInventoryChangeCheckpoint(run, state);
  if (run.pause?.reason === "validation_policy_blocked") {
    if (
      !hasExactFields(run.pause, [
        "reason",
        "code",
        "explanation",
        "evidence",
        "checkpoint",
      ]) ||
      run.pause.code !== "ERR_VALIDATION_POLICY_BLOCKED" ||
      !["IMPLEMENT", "CHECK_AND_FIX", "RESOLVE_FINDINGS", "FINALIZE"].includes(
        run.pause.checkpoint,
      ) ||
      state.workflowState !== "WAITING_FOR_USER" ||
      state.pendingEdit !== null ||
      !state.preflightComplete ||
      run.activeTurn !== null ||
      (state.writableResult !== null &&
        state.writableResult.phase !== run.pause.checkpoint)
    )
      throw workflowError("Invalid validation-policy pause.");
    try {
      normalizeValidationPolicyBlocked({
        reason: run.pause.explanation,
        evidence: run.pause.evidence,
      });
    } catch {
      throw workflowError("Invalid validation-policy pause evidence.");
    }
  }
  assertInputPause(run, state);
  if (
    run.pause?.reason === "finalization_evidence_rejected" &&
    (!state.finalizationRecovery.required ||
      state.finalizationRecovery.pending ||
      state.finalizationRecovery.attempts !==
        MAX_SEMANTIC_FINALIZATION_RETRIES +
          state.finalizationRecovery.additionalAttempts)
  ) {
    throw workflowError(
      "Semantic finalization pause has no exhausted recovery allowance.",
    );
  }
  if (state.workflowState === "WAITING_FOR_USER") {
    const workspaceChanged =
      state.planKind === "custom" && run.pause.reason === "workspace_changed";
    if (
      configurationChanged &&
      (!hasExactFields(run.pause, [
        "reason",
        "code",
        ...(hasSnapshotRace ? ["snapshotRace"] : []),
      ]) ||
        run.pause.code !== "ERR_PROJECT_CONFIGURATION_CHANGED")
    ) {
      throw workflowError("Plan-execution configuration pause is invalid.");
    }
    if (
      workspaceChanged &&
      (run.activeTurn !== null ||
        !["ERR_WORKSPACE_DRIFT", "ERR_WORKSPACE_SNAPSHOT_RACE"].includes(
          run.pause.code,
        ) ||
        !hasExactFields(run.pause, [
          "reason",
          "code",
          ...(hasSnapshotRace ? ["snapshotRace"] : []),
          ...(Object.hasOwn(run.pause, "workspaceDriftVerified")
            ? ["workspaceDriftVerified"]
            : []),
        ]))
    ) {
      throw workflowError("Plan-execution workspace pause is invalid.");
    }
    const expectedReason = EDIT_PAUSE_REASONS[state.pendingEdit?.action];
    const hasAuthorizationId = Object.hasOwn(run.pause, "authorizationId");
    if (
      !configurationChanged &&
      !workspaceChanged &&
      ((state.pendingEdit === null &&
        (hasAuthorizationId ||
          Object.values(EDIT_PAUSE_REASONS).includes(run.pause.reason))) ||
        (state.pendingEdit !== null &&
          (run.pause.authorizationId !== state.pendingEdit.id ||
            run.pause.reason !== expectedReason)))
    ) {
      throw workflowError("Plan-execution pending edit pause is invalid.");
    }
    const hasResumeState = Object.hasOwn(run.pause, "resumeState");
    const hasLaunchRecovery = Object.hasOwn(run.pause, "launchRecovery");
    const allowedResumeStates = Object.hasOwn(
      PAUSE_RESUME_STATES,
      run.pause.reason,
    )
      ? PAUSE_RESUME_STATES[run.pause.reason]
      : undefined;
    const requiresResumeState =
      ["fix_limit_reached", "no_progress", "bootstrap_disagreement"].includes(
        run.pause.reason,
      ) ||
      (run.pause.reason === "commit_failed" && state.pendingCommit === null) ||
      (state.preflightComplete &&
        [
          "arbitration_output_invalid",
          "authentication_required",
          "output_exhausted",
          "backend_unavailable",
          "confirmation_output_invalid",
          "environment_blocked",
          "finding_repair_required",
          "finalization_transition_invalid",
          "finalization_evidence_rejected",
          "lazy_output_invalid",
          "review_output_invalid",
          "effective_plan_output_invalid",
        ].includes(run.pause.reason)) ||
      (run.pause.reason === "finalization_cannot_pass" &&
        run.pause.code !== "ERR_FINALIZATION_MODIFIED_BEFORE_VALIDATION");
    if (
      (hasResumeState &&
        ((!proposalRepairPause &&
          !allowedResumeStates?.includes(run.pause.resumeState)) ||
          !state.preflightComplete)) ||
      (requiresResumeState && !hasResumeState)
    ) {
      throw workflowError("Plan-execution pause resume state is invalid.");
    }
    if (
      run.pause.reason === "output_exhausted" &&
      (!hasExactFields(run.pause, [
        "reason",
        "code",
        "resumeState",
        "role",
        "checkpoint",
      ]) ||
        run.pause.code !== "ERR_OUTPUT_EXHAUSTED" ||
        !Object.hasOwn(run.roles, run.pause.role) ||
        typeof run.pause.checkpoint !== "string" ||
        typeof run.pause.resumeState !== "string" ||
        !/^[A-Za-z][A-Za-z0-9:._-]{0,127}$/u.test(run.pause.checkpoint) ||
        (!run.pause.checkpoint.startsWith(
          `${run.pause.resumeState.toLowerCase().replaceAll("_", "-")}:`,
        ) &&
          !run.pause.checkpoint.startsWith("plan-context:read-only:") &&
          !matchesRefinementOutputCheckpoint(state, run.pause) &&
          !matchesWritableResultOutputCheckpoint(state, run.pause) &&
          !(
            state.validationMigrationPending &&
            !state.compatibilityCheckRequired &&
            state.pendingCommit?.status !== "consumed" &&
            run.pause.checkpoint ===
              "validation-migration:read-only:validation-migration"
          )) ||
        (state.writableResult?.stage === "correcting" &&
          !matchesWritableResultOutputCheckpoint(state, run.pause)) ||
        (run.pause.resumeState === "COMMIT" &&
          (run.pause.role !== "worker" ||
            run.pause.checkpoint !== `commit:${state.currentStep}`)) ||
        (state.settings.mode === "lazy" && run.pause.role !== "worker"))
    ) {
      throw workflowError("Invalid output-exhaustion pause.");
    }
    if (
      run.pause.reason === "authentication_required" &&
      (!hasExactFields(run.pause, ["reason", "code", "resumeState"]) ||
        run.pause.code !== "ERR_AUTHENTICATION_REQUIRED")
    ) {
      throw workflowError("Plan-execution authentication pause is invalid.");
    }
    if (
      hasLaunchRecovery &&
      (run.pause.reason !== "backend_unavailable" || !hasResumeState)
    ) {
      throw workflowError("Plan-execution launch recovery pause is invalid.");
    }
    if (hasResumeState && !state.candidateMigrationPending) {
      normalizePipelineState({
        ...state,
        workflowState: run.pause.resumeState,
      });
    }
    const consumedCommitPause =
      state.pendingCommit?.status === "consumed" &&
      [
        "commit_failed",
        "commit_contract_violated",
        "output_exhausted",
      ].includes(run.pause.reason);
    const retiredCommitPause =
      state.pendingCommit === null &&
      run.pause.reason === "commit_failed" &&
      run.pause.resumeState === "COMMIT";
    const preparedCapabilityPause =
      state.pendingCommit?.status === "prepared" &&
      run.pause.reason === "environment_blocked" &&
      run.pause.resumeState === "COMMIT" &&
      [
        "ERR_TRUSTED_VALIDATION_CAPABILITY_UNAVAILABLE",
        "ERR_TRUSTED_VALIDATION_ISOLATION_UNAVAILABLE",
        "ERR_REQUIRED_CHECK_CAPABILITY_UNAVAILABLE",
      ].includes(run.pause.code);
    if (
      (state.pendingCommit !== null ||
        ["commit_failed", "commit_contract_violated"].includes(
          run.pause.reason,
        )) &&
      !consumedCommitPause &&
      !retiredCommitPause &&
      !preparedCapabilityPause
    ) {
      throw workflowError("Plan-execution pending commit pause is invalid.");
    }
  }
  if (
    state.pendingCommit?.preEffectRejection?.catalog !== undefined &&
    !Object.hasOwn(run.modelCompletionReceipts ?? {}, "worker")
  )
    throw workflowError(
      "Commit catalog proof has no matching completion receipt.",
    );
  const hashFields = [
    "task",
    "plan",
    "taskClarifications",
    "context",
    "executionClarifications",
  ];
  const hashKeys = Object.keys(run.hashes);
  if (
    (!state.preflightComplete && hashKeys.length !== 0) ||
    (state.preflightComplete &&
      (hashKeys.length !== hashFields.length ||
        hashFields.some((field) => !Object.hasOwn(run.hashes, field)) ||
        !HASH_PATTERN.test(run.hashes.task) ||
        !HASH_PATTERN.test(run.hashes.plan) ||
        (run.hashes.taskClarifications !== null &&
          !HASH_PATTERN.test(run.hashes.taskClarifications)) ||
        (run.hashes.context !== null &&
          !HASH_PATTERN.test(run.hashes.context)) ||
        !HASH_PATTERN.test(run.hashes.executionClarifications)))
  ) {
    throw workflowError("Plan-execution input hashes are invalid.");
  }
  assertCounterRecord(run.counters);
  const counters = normalizedCounters(run.counters);
  const correctionHistory = state.correctionHistory;
  const lastCorrection = correctionHistory.at(-1)?.round ?? 0;
  const lastCorrectionFindingIds = new Set(
    correctionHistory.at(-1)?.findingIds ?? [],
  );
  if (
    counters.clarificationRounds > MAX_CLARIFICATION_ROUNDS ||
    counters.correctionRounds > counters.fixRounds ||
    counters.fixRounds >
      (state.settings?.maxFixRoundsPerStep ?? 0) + state.additionalFixRounds ||
    lastCorrection !== counters.correctionRounds ||
    correctionHistory.some(
      (entry, index) =>
        index > 0 && entry.round !== correctionHistory[index - 1].round + 1,
    ) ||
    state.blockedSinceStagnation > counters.correctionRounds ||
    Object.keys(state.sameFindingRounds).some(
      (id) => !lastCorrectionFindingIds.has(id),
    ) ||
    Object.values(state.sameFindingRounds).some(
      (count) => count > counters.correctionRounds,
    )
  ) {
    throw workflowError("Plan-execution persisted progress is invalid.");
  }
  for (const [findingId, count] of Object.entries(state.disputeCounts)) {
    const recorded = state.disputeHistory.filter(
      (entry) => entry.findingId === findingId,
    );
    if (
      count > state.settings.maxDisputesPerFinding ||
      recorded.some(
        (entry, index) =>
          entry.attempt > count ||
          (index > 0 && entry.attempt <= recorded[index - 1].attempt),
      )
    ) {
      throw workflowError("Plan-execution dispute progress is invalid.");
    }
  }
  if (state.canonicalPlan !== null) {
    const stepCount = effectivePlanAuthority(state).steps.length;
    if (state.currentStep !== null && state.currentStep > stepCount) {
      throw workflowError("Plan-execution current step is outside the plan.");
    }
  }
}

export function assertSettings(settings) {
  settings = normalizeSettings(settings);
  if (
    !isRecord(settings) ||
    Object.keys(settings).length !== SETTINGS_FIELDS.length ||
    SETTINGS_FIELDS.some((field) => !Object.hasOwn(settings, field))
  ) {
    throw workflowError("Plan-execution settings are invalid.");
  }
  if (!settings || !["commit", "custom"].includes(settings.planKind))
    throw workflowError("Invalid execution plan kind setting.");
  if (!isFinalizationPolicy(settings.finalization)) {
    throw workflowError("Plan-execution setting finalization is invalid.");
  }
  if (!isTrustedCheckSelection(settings.trustedChecks)) {
    throw workflowError("Plan-execution setting trustedChecks is invalid.");
  }
  if (!["independent", "lazy", "combined"].includes(settings.mode)) {
    throw workflowError("Plan-execution setting mode is invalid.");
  }
  if (typeof settings.automaticCommitSplitting !== "boolean") {
    throw workflowError(
      "Plan-execution setting automaticCommitSplitting is invalid.",
    );
  }
  for (const field of NUMERIC_SETTINGS_FIELDS) {
    if (!Number.isSafeInteger(settings[field]) || settings[field] < 1) {
      throw workflowError(`Plan-execution setting ${field} is invalid.`);
    }
  }
  try {
    commitSizeThreshold(settings);
  } catch {
    throw workflowError("Plan-execution commit-size threshold is invalid.");
  }
}

export function isTrustedCheckSelection(value) {
  return (
    Array.isArray(value) &&
    value.length <= MAX_ITEMS &&
    new Set(value).size === value.length &&
    value.every(
      (alias) => typeof alias === "string" && TRUSTED_ALIAS_PATTERN.test(alias),
    )
  );
}

export function isFinalizationPolicy(value) {
  if (value === "auto" || value === "none") {
    return true;
  }
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 1_024 &&
    !value.includes("\\") &&
    !/^[a-zA-Z]:\//u.test(value) &&
    !posix.isAbsolute(value) &&
    posix.normalize(value) === value &&
    value !== "." &&
    value !== ".." &&
    !value.startsWith("../") &&
    value !== ".git" &&
    !value.startsWith(".git/") &&
    value.endsWith(".md") &&
    !value.split("/").includes(".git") &&
    !/[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(value)
  );
}

function normalizeSettings(settings) {
  let normalized = settings;
  if (isRecord(normalized) && !Object.hasOwn(normalized, "planKind"))
    normalized = { ...normalized, planKind: "commit" };
  if (
    isRecord(normalized) &&
    Object.keys(COMMIT_SIZE_DEFAULTS).every(
      (field) => !Object.hasOwn(normalized, field),
    )
  ) {
    normalized = Object.freeze({ ...COMMIT_SIZE_DEFAULTS, ...normalized });
  }
  if (
    isRecord(normalized) &&
    !Object.hasOwn(normalized, "finalization") &&
    ((Object.keys(normalized).length === NUMERIC_SETTINGS_FIELDS.length + 1 &&
      NUMERIC_SETTINGS_FIELDS.every((field) =>
        Object.hasOwn(normalized, field),
      )) ||
      (Object.keys(normalized).length === SETTINGS_FIELDS.length - 1 &&
        SETTINGS_FIELDS.filter((field) => field !== "finalization").every(
          (field) => Object.hasOwn(normalized, field),
        )))
  ) {
    normalized = Object.freeze({
      finalization: DEFAULT_FINALIZATION_POLICY,
      ...normalized,
    });
  }
  if (
    isRecord(normalized) &&
    !Object.hasOwn(normalized, "trustedChecks") &&
    Object.keys(normalized).length === SETTINGS_FIELDS.length - 1 &&
    SETTINGS_FIELDS.filter((field) => field !== "trustedChecks").every(
      (field) => Object.hasOwn(normalized, field),
    )
  ) {
    normalized = Object.freeze({
      ...normalized,
      trustedChecks: Object.freeze([]),
    });
  }
  return normalized;
}

export function assertRuntime(
  runtime,
  activeRoles = resolveActiveRoles(),
  planKind = "commit",
) {
  const stepPolicy = planKindPolicy(planKind);
  if (
    !isRecord(runtime) ||
    !isRecord(runtime.adapters) ||
    !isRecord(runtime.clarifications) ||
    !isRecord(stepPolicy.kind === "custom" ? runtime.workspace : runtime.git) ||
    typeof runtime.finalization?.inspectFile !== "function" ||
    !isRecord(runtime.trustedValidation) ||
    typeof runtime.trustedValidation.execute !== "function" ||
    typeof runtime.trustedValidation.preflight !== "function"
  ) {
    throw workflowError("Plan-execution runtime is invalid.");
  }
  for (const role of activeRoles) {
    if (
      typeof runtime.adapters[role]?.probe !== "function" ||
      typeof runtime.adapters[role]?.run !== "function"
    ) {
      throw workflowError(`Plan-execution ${role} adapter is invalid.`);
    }
  }
  for (const name of [
    "finishAgentTurn",
    ...stepPolicy.runtimeMethods,
    "readInputs",
    "recordChildSession",
    "startAgentTurn",
    "transition",
    "writeRunArtifact",
  ]) {
    if (typeof runtime[name] !== "function") {
      throw workflowError(`Plan-execution runtime.${name} is invalid.`);
    }
  }
  for (const name of stepPolicy.workspaceMethods) {
    if (
      typeof (stepPolicy.kind === "custom" ? runtime.workspace : runtime.git)[
        name
      ] !== "function"
    ) {
      throw workflowError(`Plan-execution Git service.${name} is invalid.`);
    }
  }
  for (const name of [
    "acceptEdit",
    "appendProductDecision",
    "appendQuestionRound",
    "ensureTranscript",
    "freezeTranscript",
    "inspectTranscript",
    "openEditor",
    "prepareEdit",
  ]) {
    if (typeof runtime.clarifications[name] !== "function") {
      throw workflowError(
        `Plan-execution clarification service.${name} is invalid.`,
      );
    }
  }
}

export function normalizeAdapterCapabilities(
  value,
  role,
  sourceSession,
  planKind = "commit",
) {
  if (
    !isRecord(value) ||
    typeof value.version !== "string" ||
    value.version.length === 0
  ) {
    throw workflowError(
      `${role} backend returned invalid capabilities.`,
      "ERR_UNSUPPORTED_PLAN_EXECUTION_BACKEND",
    );
  }
  const required = [...requiredRoleCapabilities(planKind, role)];
  if (sourceSession !== null && role !== "arbiter") {
    required.push("nativeSessionFork");
  }
  if (required.some((field) => value[field] !== true)) {
    throw workflowError(
      `${role} backend cannot enforce the required capabilities.`,
      "ERR_UNSUPPORTED_PLAN_EXECUTION_BACKEND",
    );
  }
  return Object.freeze({ version: value.version });
}

function assertInputFile(value, expectedPath, name, { optional = false } = {}) {
  if (value === null && optional) {
    return null;
  }
  if (
    !isRecord(value) ||
    value.path !== expectedPath ||
    typeof value.content !== "string" ||
    typeof value.hash !== "string" ||
    !HASH_PATTERN.test(value.hash) ||
    value.hash !== sha256(value.content)
  ) {
    throw workflowError(`${name} input snapshot is invalid.`);
  }
  if (!optional && value.content.trim().length === 0) {
    throw workflowError(
      `${name} must not be empty.`,
      INVALID_EXECUTION_INPUT_CODE,
    );
  }
  return value;
}

export function normalizeInputSnapshot(value, taskPath) {
  if (!isRecord(value)) {
    throw workflowError("Plan-execution input snapshot is invalid.");
  }
  return Object.freeze({
    task: assertInputFile(value.task, join(taskPath, "task.md"), "task.md"),
    plan: assertInputFile(value.plan, join(taskPath, "plan.md"), "plan.md"),
    taskClarifications: assertInputFile(
      value.taskClarifications,
      join(taskPath, "clarifications.md"),
      "clarifications.md",
      { optional: true },
    ),
    context: assertInputFile(
      value.context,
      join(taskPath, "context.md"),
      "context.md",
      { optional: true },
    ),
  });
}
