import { createHash } from "node:crypto";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";

import {
  assertCustomAuthoringBudget,
  canonicalAuthoringPlan,
  MAX_PLAN_LENGTH,
  normalizeAgreedCriteria,
  PLAN_SETTINGS,
} from "./plan-contract.js";

import {
  authoringPolicy,
  checkpointAllowed,
  correctionDecision,
  sameCorrectionScope,
} from "./review-policy.js";

export const PLAN_AUTHORING_STATE_VERSION = 13;
export const REVIEW_TRANSPORT_PAUSE = "review_transport_lost";
export const REVIEW_TRANSPORT_CHECKPOINT = "review:read-only:planning";
export const MAX_CLARIFICATION_ROUNDS = 3;

export const WORKFLOW_STATES = Object.freeze([
  "CANCELED",
  "CLARIFY",
  "ANALYZE",
  "DRAFT",
  "REVIEW",
  "REVISE",
  "CHECK_AND_FIX",
  "CLEAN_CONFIRM",
  "VALIDATE",
  "WRITE_PLAN",
  "WAITING_FOR_USER",
  "DONE",
  "FAILED",
]);

const PIPELINE_STATE_FIELDS = new Set([
  "workflowState",
  "agreedCriteria",
  "preflightComplete",
  "settings",
  "repositoryBaseline",
  "proactiveClarification",
  "proactiveClarificationComplete",
  "clarificationFrozen",
  "pendingEdit",
  "pendingClarificationAppend",
  "draft",
  "draftFingerprint",
  "findings",
  "validationIssues",
  "blockerKind",
  "reviewApproved",
  "cleanConfirmationFingerprint",
  "lazySourceForkConsumed",
  "authenticationSourceForkRecovery",
  "lazyCorrections",
  "pendingLazyCorrection",
  "lastCountedRevision",
  "blockedSinceArbitration",
  "arbitrationUsed",
  "arbiterDirection",
  "correctionHistory",
  "canonicalPlan",
  "planPath",
]);
const COUNTER_FIELDS = Object.freeze([
  "clarificationRounds",
  "productDecisions",
  "revisionRounds",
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
const FINDING_ID_PATTERN = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/u;
const HASH_PATTERN = /^[a-f0-9]{64}$/u;
const COMPACT_DIRECTORY_BASELINE_FIELDS = Object.freeze([
  "schemaVersion",
  "workspacePath",
  "outputPaths",
  "entryCount",
  "entriesHash",
  "contentFingerprint",
  "identityFingerprint",
  "allowedPaths",
  "projectPath",
]);
const MAX_TEXT_LENGTH = 4_000;
const MAX_ITEMS = 32;
const MAX_PRODUCT_DECISION_OPTIONS = 16;
const MAX_STRUCTURED_RESULT_BYTES = 2 * 1024 * 1024;
const INVALID_OUTPUT_CODE = "ERR_INVALID_PLAN_AUTHORING_OUTPUT";
const OUTPUT_DIAGNOSTIC_FIELDS = Object.freeze([
  "role",
  "phase",
  "contract",
  "field",
  "constraint",
]);
const OUTPUT_DIAGNOSTIC_VALUE_PATTERN = /^[a-zA-Z0-9_.[\]-]{1,128}$/u;
const LAZY_CORRECTION_FIELDS = Object.freeze([
  "attempt",
  "phase",
  "draftFingerprint",
  "diagnostics",
]);
const FAILURE_FIELDS = Object.freeze(["reason", "code"]);
const ADAPTER_FAILURE_FIELDS = Object.freeze([
  ...FAILURE_FIELDS,
  "diagnosticClass",
]);
const REVIEWER_FAILURE_FIELDS = Object.freeze([
  ...ADAPTER_FAILURE_FIELDS,
  "role",
]);
const ADAPTER_DIAGNOSTIC_CLASS_PATTERN = /^[a-z][a-z0-9_]{0,63}$/u;

// Bounds the attributed Reviewer failure class for validation and projection.
export function isPermissionDiagnosticClass(value) {
  return (
    typeof value === "string" &&
    ADAPTER_DIAGNOSTIC_CLASS_PATTERN.test(value) &&
    value.startsWith("permission_")
  );
}
const BACKEND_RESUME_STATES = Object.freeze([
  "CLARIFY",
  "DRAFT",
  "REVIEW",
  "REVISE",
  "CHECK_AND_FIX",
  "CLEAN_CONFIRM",
]);
const ROLES = Object.freeze(["planner", "reviewer", "arbiter"]);
const LAZY_ROLES = Object.freeze(["planner"]);

export const MAX_DIAGNOSTIC_ITEMS = MAX_ITEMS;
export const LAZY_OUTPUT_RETRY_EXPLANATION =
  "The bounded automatic lazy checkpoint correction remains invalid. Retry the same correction after the backend can satisfy the unchanged contract.";
export const RETRYABLE_PAUSE_REASONS = Object.freeze([
  "authentication_required",
  "output_exhausted",
  "backend_unavailable",
  "lazy_output_invalid",
  REVIEW_TRANSPORT_PAUSE,
  "review_output_invalid",
  "arbitration_output_invalid",
  "revision_output_invalid",
]);

// Reviewer, Arbiter and Planner REVISE rejections name one closed
// field/constraint identity; other Planner call sites keep their diagnostics.
const OUTPUT_FIELDS = Object.freeze({
  result: "result",
  status: "status",
  plan: "plan",
  direction: "direction",
  rationale: "rationale",
  findings: "findings",
  findingIds: "findingIds",
  id: "id",
  description: "description",
  evidence: "evidence",
  question: "question",
  options: "options",
  whyBlocked: "whyBlocked",
});
const OUTPUT_CONSTRAINTS = Object.freeze({
  stringType: "string-type",
  nonEmpty: "non-empty",
  maximumText: "maximum-4000-characters",
  plainText: "plain-text",
  arrayType: "array-type",
  itemCount: "item-count",
  objectType: "object-type",
  findingId: "finding-id",
  uniqueIds: "unique-ids",
  allowedValue: "allowed-value",
  emptyForProductDecision: "empty-for-product-decision",
  emptyForApproved: "empty-for-approved",
  emptyForStatus: "empty-for-status",
  emptyForDirection: "empty-for-direction",
  currentOpenFindings: "current-open-findings",
  maximumResult: "maximum-2-mebibytes",
  maximumPlan: `maximum-${MAX_PLAN_LENGTH}-characters`,
  semanticContract: "semantic-contract",
});
const TEXT_CONSTRAINTS = Object.freeze([
  OUTPUT_CONSTRAINTS.stringType,
  OUTPUT_CONSTRAINTS.nonEmpty,
  OUTPUT_CONSTRAINTS.maximumText,
  OUTPUT_CONSTRAINTS.plainText,
]);
const LIST_CONSTRAINTS = Object.freeze([
  OUTPUT_CONSTRAINTS.arrayType,
  OUTPUT_CONSTRAINTS.itemCount,
]);

function itemField(field, index) {
  return `${field}[${index}]`;
}

function memberField(field, member) {
  return `${field}.${member}`;
}

function indexedEntries(field, count, entries) {
  return Array.from({ length: count }, (_, index) =>
    entries(itemField(field, index)),
  ).flat();
}

const RESULT_CATALOG = Object.freeze([
  [
    OUTPUT_FIELDS.result,
    [OUTPUT_CONSTRAINTS.maximumResult, OUTPUT_CONSTRAINTS.semanticContract],
  ],
]);
const DECISION_CATALOG = Object.freeze([
  [
    OUTPUT_FIELDS.question,
    [...TEXT_CONSTRAINTS, OUTPUT_CONSTRAINTS.emptyForStatus],
  ],
  [
    OUTPUT_FIELDS.whyBlocked,
    [...TEXT_CONSTRAINTS, OUTPUT_CONSTRAINTS.emptyForStatus],
  ],
  [
    OUTPUT_FIELDS.options,
    [...LIST_CONSTRAINTS, OUTPUT_CONSTRAINTS.emptyForStatus],
  ],
  ...indexedEntries(
    OUTPUT_FIELDS.options,
    MAX_PRODUCT_DECISION_OPTIONS,
    (field) => [[field, TEXT_CONSTRAINTS]],
  ),
  [
    OUTPUT_FIELDS.evidence,
    [...LIST_CONSTRAINTS, OUTPUT_CONSTRAINTS.emptyForStatus],
  ],
  ...indexedEntries(OUTPUT_FIELDS.evidence, MAX_ITEMS, (field) => [
    [field, TEXT_CONSTRAINTS],
  ]),
]);
const REVIEWER_OUTPUT_CATALOG = Object.freeze([
  ...RESULT_CATALOG,
  [OUTPUT_FIELDS.status, [OUTPUT_CONSTRAINTS.allowedValue]],
  [
    OUTPUT_FIELDS.findings,
    [
      ...LIST_CONSTRAINTS,
      OUTPUT_CONSTRAINTS.uniqueIds,
      OUTPUT_CONSTRAINTS.emptyForProductDecision,
      OUTPUT_CONSTRAINTS.emptyForApproved,
    ],
  ],
  ...indexedEntries(OUTPUT_FIELDS.findings, MAX_ITEMS, (finding) => {
    const evidence = memberField(finding, OUTPUT_FIELDS.evidence);
    return [
      [finding, [OUTPUT_CONSTRAINTS.objectType]],
      [memberField(finding, OUTPUT_FIELDS.id), [OUTPUT_CONSTRAINTS.findingId]],
      [memberField(finding, OUTPUT_FIELDS.description), TEXT_CONSTRAINTS],
      [evidence, LIST_CONSTRAINTS],
      ...indexedEntries(evidence, MAX_ITEMS, (field) => [
        [field, TEXT_CONSTRAINTS],
      ]),
    ];
  }),
  ...DECISION_CATALOG,
]);
const ARBITER_OUTPUT_CATALOG = Object.freeze([
  ...RESULT_CATALOG,
  [OUTPUT_FIELDS.direction, [OUTPUT_CONSTRAINTS.allowedValue]],
  [OUTPUT_FIELDS.rationale, TEXT_CONSTRAINTS],
  [
    OUTPUT_FIELDS.findingIds,
    [
      ...LIST_CONSTRAINTS,
      OUTPUT_CONSTRAINTS.emptyForProductDecision,
      OUTPUT_CONSTRAINTS.uniqueIds,
      OUTPUT_CONSTRAINTS.currentOpenFindings,
      OUTPUT_CONSTRAINTS.emptyForDirection,
    ],
  ],
  ...indexedEntries(OUTPUT_FIELDS.findingIds, MAX_ITEMS, (field) => [
    [field, [...TEXT_CONSTRAINTS, OUTPUT_CONSTRAINTS.findingId]],
  ]),
  ...DECISION_CATALOG,
]);
const PLANNER_REVISION_OUTPUT_CATALOG = Object.freeze([
  ...RESULT_CATALOG,
  [OUTPUT_FIELDS.status, [OUTPUT_CONSTRAINTS.allowedValue]],
  [
    OUTPUT_FIELDS.plan,
    [
      OUTPUT_CONSTRAINTS.stringType,
      OUTPUT_CONSTRAINTS.nonEmpty,
      OUTPUT_CONSTRAINTS.maximumPlan,
      OUTPUT_CONSTRAINTS.emptyForProductDecision,
    ],
  ],
  ...DECISION_CATALOG,
]);

function diagnosticIdentity({ field, constraint }) {
  return `${field}\0${constraint}`;
}

function catalogIdentities(catalog) {
  return new Set(
    catalog.flatMap(([field, constraints]) =>
      constraints.map((constraint) =>
        diagnosticIdentity({ field, constraint }),
      ),
    ),
  );
}

export const REVIEW_OUTPUT_CONTEXTS = Object.freeze({
  reviewer: Object.freeze({
    role: "reviewer",
    phase: "review",
    contract: "review",
  }),
  arbiter: Object.freeze({
    role: "arbiter",
    phase: "arbitration",
    contract: "stagnation",
  }),
  planner: Object.freeze({
    role: "planner",
    phase: "revise",
    contract: "revise",
  }),
});
const REVIEW_OUTPUT_IDENTITIES = Object.freeze({
  reviewer: catalogIdentities(REVIEWER_OUTPUT_CATALOG),
  arbiter: catalogIdentities(ARBITER_OUTPUT_CATALOG),
  planner: catalogIdentities(PLANNER_REVISION_OUTPUT_CATALOG),
});
const REVIEW_OUTPUT_PAUSES = Object.freeze({
  review_output_invalid: Object.freeze({
    role: "reviewer",
    resumeState: "REVIEW",
  }),
  arbitration_output_invalid: Object.freeze({
    role: "arbiter",
    resumeState: "REVISE",
  }),
  revision_output_invalid: Object.freeze({
    role: "planner",
    resumeState: "REVISE",
  }),
});
const REVIEW_OUTPUT_PAUSE_FIELDS = Object.freeze([
  "reason",
  "code",
  "resumeState",
  "role",
  "diagnostics",
]);

export function resolveActiveRoles(settings) {
  return authoringPolicy(settings).independentReview ? ROLES : LAZY_ROLES;
}

export class PlanAuthoringWorkflowError extends Error {
  constructor(
    message,
    {
      cause,
      code = "ERR_PLAN_AUTHORING_WORKFLOW",
      diagnostic,
      diagnostics,
    } = {},
  ) {
    super(message, { cause });
    this.name = "PlanAuthoringWorkflowError";
    this.code = code;
    if (diagnostic !== undefined) {
      this.diagnostic = Object.freeze({ ...diagnostic });
    }
    if (diagnostics !== undefined) {
      this.diagnostics = Object.freeze(
        diagnostics.map((entry) => Object.freeze({ ...entry })),
      );
    }
  }
}

export function isRecord(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function hasExactFields(value, fields) {
  return (
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

export function workflowError(
  message,
  code = "ERR_INVALID_PLAN_AUTHORING_STATE",
  diagnostic,
) {
  return new PlanAuthoringWorkflowError(message, { code, diagnostic });
}

export function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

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

function repositoryRelativePath(projectPath, path) {
  const relativePath = relative(projectPath, path);
  if (
    relativePath === "" ||
    relativePath === ".." ||
    relativePath.startsWith(`..${sep}`) ||
    isAbsolute(relativePath)
  ) {
    return null;
  }
  return relativePath.split(sep).join("/");
}

function outputError(message, diagnostic) {
  return workflowError(message, INVALID_OUTPUT_CODE, diagnostic);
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

export function isReviewOutputDiagnostic(diagnostic, role) {
  const context = Object.hasOwn(REVIEW_OUTPUT_CONTEXTS, role)
    ? REVIEW_OUTPUT_CONTEXTS[role]
    : undefined;
  return (
    context !== undefined &&
    isOutputDiagnostic(diagnostic) &&
    diagnostic.role === context.role &&
    diagnostic.phase === context.phase &&
    diagnostic.contract === context.contract &&
    REVIEW_OUTPUT_IDENTITIES[role].has(diagnosticIdentity(diagnostic))
  );
}

// Attaches a closed diagnostic only for opted-in independent-output fields.
function roleDiagnostic(field, code, constraint) {
  return field !== undefined && code === INVALID_OUTPUT_CODE
    ? { field, constraint }
    : undefined;
}

function isFindingId(value) {
  return (
    typeof value === "string" &&
    value.length <= 64 &&
    FINDING_ID_PATTERN.test(value)
  );
}

function emptyDecision(payload) {
  return (
    payload.question === "" &&
    payload.whyBlocked === "" &&
    Array.isArray(payload.options) &&
    payload.options.length === 0 &&
    Array.isArray(payload.evidence) &&
    payload.evidence.length === 0
  );
}

// Names the first decision field that made emptyDecision fail, in its order.
function inapplicableDecisionField(payload) {
  if (payload.question !== "") return OUTPUT_FIELDS.question;
  if (payload.whyBlocked !== "") return OUTPUT_FIELDS.whyBlocked;
  if (!Array.isArray(payload.options) || payload.options.length !== 0)
    return OUTPUT_FIELDS.options;
  return OUTPUT_FIELDS.evidence;
}

// Attributes only a measured overflow; an unmeasurable result stays unknown.
function assertStructuredResultSize(payload) {
  let serialized;
  try {
    serialized = JSON.stringify(payload);
  } catch (cause) {
    throw new PlanAuthoringWorkflowError(
      "Structured role result must be serializable.",
      { cause, code: INVALID_OUTPUT_CODE },
    );
  }
  if (typeof serialized !== "string") {
    throw workflowError(
      "Structured role result must be serializable.",
      INVALID_OUTPUT_CODE,
    );
  }
  if (Buffer.byteLength(serialized) > MAX_STRUCTURED_RESULT_BYTES) {
    throw workflowError(
      "Structured role result is too large.",
      INVALID_OUTPUT_CODE,
      {
        field: OUTPUT_FIELDS.result,
        constraint: OUTPUT_CONSTRAINTS.maximumResult,
      },
    );
  }
}

function normalizeText(
  value,
  name,
  maximumLength = MAX_TEXT_LENGTH,
  code = "ERR_INVALID_PLAN_AUTHORING_STATE",
  field,
) {
  const constraint =
    typeof value !== "string"
      ? OUTPUT_CONSTRAINTS.stringType
      : value.trim().length === 0
        ? OUTPUT_CONSTRAINTS.nonEmpty
        : value.length > maximumLength
          ? OUTPUT_CONSTRAINTS.maximumText
          : /[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(value)
            ? OUTPUT_CONSTRAINTS.plainText
            : null;
  if (constraint !== null) {
    throw workflowError(
      `${name} must be concise plain text.`,
      code,
      roleDiagnostic(field, code, constraint),
    );
  }
  return value.trim().replace(/\s+/gu, " ");
}

function normalizeTextList(
  value,
  name,
  {
    allowEmpty = false,
    code = "ERR_INVALID_PLAN_AUTHORING_STATE",
    field,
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
      roleDiagnostic(
        field,
        code,
        Array.isArray(value)
          ? OUTPUT_CONSTRAINTS.itemCount
          : OUTPUT_CONSTRAINTS.arrayType,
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
        field === undefined ? undefined : itemField(field, index),
      ),
    ),
  );
}

function assertInputPause(run, pipelineState) {
  const request = run.pause?.inputRequest;
  if (
    pipelineState.workflowState !== "WAITING_FOR_USER" ||
    pipelineState.pendingEdit === null
  ) {
    if (request !== undefined || run.pause?.inputResponse !== undefined) {
      throw workflowError("Plan-authoring input pause is invalid.");
    }
    return;
  }
  if (request === undefined) {
    return;
  }
  if (!isRecord(request) || !Array.isArray(request.questions)) {
    throw workflowError("Plan-authoring input request is invalid.");
  }

  const action = pipelineState.pendingEdit.action;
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
    request.id !== pipelineState.pendingEdit.id ||
    request.kind !== (productDecision ? "product-decision" : "clarification") ||
    request.artifactPath !== pipelineState.pendingEdit.transcriptPath ||
    invalidQuestions
  ) {
    throw workflowError("Plan-authoring input request is invalid.");
  }
}

function normalizeProductDecision(payload, { diagnose = false } = {}) {
  const field = (name) => (diagnose ? OUTPUT_FIELDS[name] : undefined);
  return Object.freeze({
    question: normalizeText(
      payload.question,
      "product decision question",
      MAX_TEXT_LENGTH,
      INVALID_OUTPUT_CODE,
      field("question"),
    ),
    options: normalizeTextList(payload.options, "product decision options", {
      allowEmpty: true,
      code: INVALID_OUTPUT_CODE,
      field: field("options"),
      maximum: MAX_PRODUCT_DECISION_OPTIONS,
    }),
    whyBlocked: normalizeText(
      payload.whyBlocked,
      "product decision rationale",
      MAX_TEXT_LENGTH,
      INVALID_OUTPUT_CODE,
      field("whyBlocked"),
    ),
    evidence: normalizeTextList(payload.evidence, "product decision evidence", {
      code: INVALID_OUTPUT_CODE,
      field: field("evidence"),
    }),
  });
}

export function normalizeQuestions(payload, { custom = false } = {}) {
  if (!isRecord(payload) || !["READY", "QUESTIONS"].includes(payload.status)) {
    throw outputError("Planner returned an invalid clarification result.");
  }
  assertStructuredResultSize(payload);
  if (
    !Array.isArray(payload.questions) ||
    payload.questions.length > MAX_ITEMS
  ) {
    throw outputError("Planner returned invalid clarification questions.");
  }
  const questions = Object.freeze(
    payload.questions.map((question, index) => {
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
  if (
    (payload.status === "READY" && questions.length !== 0) ||
    (payload.status === "QUESTIONS" && questions.length === 0)
  ) {
    throw outputError("Clarification status does not match its questions.");
  }
  if (
    custom &&
    payload.status === "QUESTIONS" &&
    (!Array.isArray(payload.criteria) || payload.criteria.length !== 0)
  ) {
    throw outputError("Custom clarification questions require empty criteria.");
  }
  return Object.freeze({ status: payload.status, questions });
}

export function normalizePlannerResult(payload) {
  if (!isRecord(payload)) {
    throw outputError("Planner returned an invalid draft result.");
  }
  if (!["DRAFT", "PRODUCT_DECISION_REQUIRED"].includes(payload.status)) {
    throw outputError("Planner returned an invalid draft result.", {
      field: OUTPUT_FIELDS.status,
      constraint: OUTPUT_CONSTRAINTS.allowedValue,
    });
  }
  assertStructuredResultSize(payload);
  if (payload.status === "PRODUCT_DECISION_REQUIRED") {
    if (payload.plan !== "") {
      throw outputError("A product-decision result must not include a plan.", {
        field: OUTPUT_FIELDS.plan,
        constraint: OUTPUT_CONSTRAINTS.emptyForProductDecision,
      });
    }
    return Object.freeze({
      status: payload.status,
      decision: normalizeProductDecision(payload, { diagnose: true }),
    });
  }
  const planConstraint =
    typeof payload.plan !== "string"
      ? OUTPUT_CONSTRAINTS.stringType
      : payload.plan.trim().length === 0
        ? OUTPUT_CONSTRAINTS.nonEmpty
        : payload.plan.length > MAX_PLAN_LENGTH
          ? OUTPUT_CONSTRAINTS.maximumPlan
          : null;
  if (planConstraint !== null || !emptyDecision(payload)) {
    throw outputError(
      "Planner returned an invalid plan draft.",
      planConstraint === null
        ? {
            field: inapplicableDecisionField(payload),
            constraint: OUTPUT_CONSTRAINTS.emptyForStatus,
          }
        : { field: OUTPUT_FIELDS.plan, constraint: planConstraint },
    );
  }
  return Object.freeze({ status: payload.status, plan: payload.plan });
}

export function normalizeCheckAndFixResult(payload, currentDraft) {
  const statuses = ["CHANGED", "UNCHANGED", "PRODUCT_DECISION_REQUIRED"];
  if (!isRecord(payload) || !statuses.includes(payload.status)) {
    throw outputError("Planner returned an invalid plan check result.", {
      field: "status",
      constraint: "allowed-value",
    });
  }
  assertStructuredResultSize(payload);
  if (payload.status === "PRODUCT_DECISION_REQUIRED") {
    if (payload.plan !== "") {
      throw outputError("A product-decision result must not include a plan.", {
        field: "plan",
        constraint: "empty-for-product-decision",
      });
    }
    return Object.freeze({
      status: payload.status,
      decision: normalizeProductDecision(payload),
    });
  }
  if (!emptyDecision(payload)) {
    throw outputError("Plan check contains inapplicable decision fields.", {
      field: "question",
      constraint: "empty-decision-fields",
    });
  }
  if (payload.status === "UNCHANGED") {
    if (payload.plan !== "") {
      throw outputError("An unchanged plan check must not include a plan.", {
        field: "plan",
        constraint: "empty-for-unchanged",
      });
    }
    return Object.freeze({ status: payload.status });
  }
  if (
    typeof payload.plan !== "string" ||
    payload.plan.trim().length === 0 ||
    payload.plan.length > MAX_PLAN_LENGTH ||
    payload.plan === currentDraft
  ) {
    throw outputError("A changed plan check must include a revised plan.", {
      field: "plan",
      constraint: "complete-revised-draft",
    });
  }
  return Object.freeze({ status: payload.status, plan: payload.plan });
}

function normalizeFindings(value, code = INVALID_OUTPUT_CODE, field) {
  const member = (index, name) =>
    field === undefined
      ? undefined
      : name === undefined
        ? itemField(field, index)
        : memberField(itemField(field, index), OUTPUT_FIELDS[name]);
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_ITEMS) {
    throw workflowError(
      "Reviewer findings have an invalid number of items.",
      code,
      roleDiagnostic(
        field,
        code,
        Array.isArray(value)
          ? OUTPUT_CONSTRAINTS.itemCount
          : OUTPUT_CONSTRAINTS.arrayType,
      ),
    );
  }
  const findings = value.map((finding, index) => {
    if (!isRecord(finding) || !isFindingId(finding.id)) {
      throw workflowError(
        `Reviewer finding ${index + 1} has an invalid ID.`,
        code,
        isRecord(finding)
          ? roleDiagnostic(
              member(index, "id"),
              code,
              OUTPUT_CONSTRAINTS.findingId,
            )
          : roleDiagnostic(member(index), code, OUTPUT_CONSTRAINTS.objectType),
      );
    }
    return Object.freeze({
      id: finding.id,
      description: normalizeText(
        finding.description,
        `Reviewer finding ${finding.id}`,
        MAX_TEXT_LENGTH,
        code,
        member(index, "description"),
      ),
      evidence: normalizeTextList(
        finding.evidence,
        `Reviewer finding ${finding.id} evidence`,
        { code, field: member(index, "evidence") },
      ),
    });
  });
  if (new Set(findings.map(({ id }) => id)).size !== findings.length) {
    throw workflowError(
      "Reviewer finding IDs must be unique.",
      code,
      roleDiagnostic(field, code, OUTPUT_CONSTRAINTS.uniqueIds),
    );
  }
  return Object.freeze(findings);
}

export function normalizeReviewResult(payload) {
  const statuses = ["APPROVED", "FINDINGS", "PRODUCT_DECISION_REQUIRED"];
  if (!isRecord(payload) || !statuses.includes(payload.status)) {
    throw outputError("Reviewer returned an invalid review result.", {
      field: OUTPUT_FIELDS.status,
      constraint: OUTPUT_CONSTRAINTS.allowedValue,
    });
  }
  assertStructuredResultSize(payload);
  if (payload.status === "PRODUCT_DECISION_REQUIRED") {
    if (!Array.isArray(payload.findings) || payload.findings.length !== 0) {
      throw outputError("A product decision must not include findings.", {
        field: OUTPUT_FIELDS.findings,
        constraint: OUTPUT_CONSTRAINTS.emptyForProductDecision,
      });
    }
    return Object.freeze({
      status: payload.status,
      decision: normalizeProductDecision(payload, { diagnose: true }),
    });
  }
  if (!emptyDecision(payload)) {
    throw outputError("Review result contains inapplicable decision fields.", {
      field: inapplicableDecisionField(payload),
      constraint: OUTPUT_CONSTRAINTS.emptyForStatus,
    });
  }
  if (payload.status === "APPROVED") {
    if (!Array.isArray(payload.findings) || payload.findings.length !== 0) {
      throw outputError("An approved review must not include findings.", {
        field: OUTPUT_FIELDS.findings,
        constraint: OUTPUT_CONSTRAINTS.emptyForApproved,
      });
    }
    return Object.freeze({
      status: payload.status,
      findings: Object.freeze([]),
    });
  }
  return Object.freeze({
    status: payload.status,
    findings: normalizeFindings(
      payload.findings,
      INVALID_OUTPUT_CODE,
      OUTPUT_FIELDS.findings,
    ),
  });
}

export function normalizeCleanConfirmationResult(payload) {
  const statuses = ["CLEAN", "FINDINGS", "PRODUCT_DECISION_REQUIRED"];
  if (!isRecord(payload) || !statuses.includes(payload.status)) {
    throw outputError("Planner returned an invalid clean confirmation.", {
      field: "status",
      constraint: "allowed-value",
    });
  }
  assertStructuredResultSize(payload);
  if (payload.status === "PRODUCT_DECISION_REQUIRED") {
    if (!Array.isArray(payload.findings) || payload.findings.length !== 0) {
      throw outputError("A product decision must not include findings.", {
        field: "findings",
        constraint: "empty-for-product-decision",
      });
    }
    return Object.freeze({
      status: payload.status,
      decision: normalizeProductDecision(payload),
    });
  }
  if (!emptyDecision(payload)) {
    throw outputError(
      "Clean confirmation contains inapplicable decision fields.",
      { field: "question", constraint: "empty-decision-fields" },
    );
  }
  if (payload.status === "CLEAN") {
    if (!Array.isArray(payload.findings) || payload.findings.length !== 0) {
      throw outputError("A clean confirmation must not include findings.", {
        field: "findings",
        constraint: "empty-for-clean",
      });
    }
    return Object.freeze({
      status: payload.status,
      findings: Object.freeze([]),
    });
  }
  return Object.freeze({
    status: payload.status,
    findings: normalizeFindings(payload.findings),
  });
}

export function normalizeArbiterResult(payload, pipelineState) {
  const directions = [
    "CONTINUE_REVISION",
    "RESTRUCTURE_PLAN",
    "RECONSIDER_FINDINGS",
    "PRODUCT_DECISION_REQUIRED",
  ];
  if (!isRecord(payload) || !directions.includes(payload.direction)) {
    throw outputError("Arbiter returned an invalid direction.", {
      field: OUTPUT_FIELDS.direction,
      constraint: OUTPUT_CONSTRAINTS.allowedValue,
    });
  }
  assertStructuredResultSize(payload);
  const rationale = normalizeText(
    payload.rationale,
    "Arbiter rationale",
    MAX_TEXT_LENGTH,
    INVALID_OUTPUT_CODE,
    OUTPUT_FIELDS.rationale,
  );
  if (payload.direction === "PRODUCT_DECISION_REQUIRED") {
    if (!Array.isArray(payload.findingIds) || payload.findingIds.length !== 0) {
      throw outputError("Product-decision arbitration cannot name findings.", {
        field: OUTPUT_FIELDS.findingIds,
        constraint: OUTPUT_CONSTRAINTS.emptyForProductDecision,
      });
    }
    return Object.freeze({
      direction: payload.direction,
      rationale,
      decision: normalizeProductDecision(payload, { diagnose: true }),
    });
  }
  if (!emptyDecision(payload)) {
    throw outputError("Arbiter result contains inapplicable decision fields.", {
      field: inapplicableDecisionField(payload),
      constraint: OUTPUT_CONSTRAINTS.emptyForStatus,
    });
  }
  const findingIds = normalizeTextList(
    payload.findingIds,
    "Arbiter finding IDs",
    {
      allowEmpty: true,
      code: INVALID_OUTPUT_CODE,
      field: OUTPUT_FIELDS.findingIds,
    },
  );
  const invalidIdIndex = findingIds.findIndex((id) => !isFindingId(id));
  if (invalidIdIndex !== -1 || new Set(findingIds).size !== findingIds.length) {
    throw outputError(
      "Arbiter returned an invalid finding ID.",
      invalidIdIndex === -1
        ? {
            field: OUTPUT_FIELDS.findingIds,
            constraint: OUTPUT_CONSTRAINTS.uniqueIds,
          }
        : {
            field: itemField(OUTPUT_FIELDS.findingIds, invalidIdIndex),
            constraint: OUTPUT_CONSTRAINTS.findingId,
          },
    );
  }
  if (payload.direction === "RECONSIDER_FINDINGS") {
    const currentIds = pipelineState.findings.map(({ id }) => id).sort();
    const requestedIds = [...new Set(findingIds)].sort();
    if (
      pipelineState.blockerKind !== "findings" ||
      currentIds.length !== requestedIds.length ||
      currentIds.some((id, index) => id !== requestedIds[index])
    ) {
      throw outputError("Finding reconsideration is not applicable.", {
        field: OUTPUT_FIELDS.findingIds,
        constraint: OUTPUT_CONSTRAINTS.currentOpenFindings,
      });
    }
  } else if (findingIds.length !== 0) {
    throw outputError("This Arbiter direction cannot name findings.", {
      field: OUTPUT_FIELDS.findingIds,
      constraint: OUTPUT_CONSTRAINTS.emptyForDirection,
    });
  }
  return Object.freeze({
    direction: payload.direction,
    rationale,
    findingIds,
  });
}

function normalizeLazyCorrection(value) {
  if (
    !isRecord(value) ||
    !hasExactFields(value, LAZY_CORRECTION_FIELDS) ||
    value.attempt !== 1 ||
    !["CHECK_AND_FIX", "CLEAN_CONFIRM"].includes(value.phase) ||
    !HASH_PATTERN.test(value.draftFingerprint) ||
    !Array.isArray(value.diagnostics) ||
    value.diagnostics.length === 0 ||
    value.diagnostics.length > MAX_DIAGNOSTIC_ITEMS
  ) {
    throw workflowError("Plan-authoring lazy correction is invalid.");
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
      diagnostic.role !== "planner" ||
      diagnostic.phase !== expectedPhase ||
      diagnostic.contract !== expectedContract
    ) {
      throw workflowError("Plan-authoring lazy correction is invalid.");
    }
    const identity = `${diagnostic.field}\0${diagnostic.constraint}`;
    if (identities.has(identity)) {
      throw workflowError("Plan-authoring lazy correction is invalid.");
    }
    identities.add(identity);
  }
  return value;
}

function normalizeLazyCorrections(value) {
  if (!Array.isArray(value) || value.length > MAX_DIAGNOSTIC_ITEMS) {
    throw workflowError("Plan-authoring lazy corrections are invalid.");
  }
  const scopes = new Set();
  for (const correction of value) {
    normalizeLazyCorrection(correction);
    const scope = `${correction.phase}\0${correction.draftFingerprint}`;
    if (scopes.has(scope)) {
      throw workflowError("Plan-authoring lazy corrections must be unique.");
    }
    scopes.add(scope);
  }
  return value;
}

export function normalizePipelineState(value) {
  if (!isRecord(value)) {
    throw workflowError("Plan-authoring state must be an object.");
  }
  const unknown = Object.keys(value).find(
    (field) => !PIPELINE_STATE_FIELDS.has(field),
  );
  if (
    unknown !== undefined ||
    Object.keys(value).length !== PIPELINE_STATE_FIELDS.size ||
    !WORKFLOW_STATES.includes(value.workflowState)
  ) {
    throw workflowError("Plan-authoring state is invalid.");
  }
  try {
    const criteria = normalizeAgreedCriteria(value.agreedCriteria, {
      allowEmpty:
        !value.clarificationFrozen || value.settings?.planKind !== "custom",
    });
    if (
      criteria.some(
        ({ condition }, index) =>
          condition !== value.agreedCriteria[index].condition,
      )
    )
      throw workflowError("Plan-authoring agreed criteria are not canonical.");
    if (value.clarificationFrozen && value.settings?.planKind === "custom")
      assertCustomAuthoringBudget(criteria, value.settings);
  } catch {
    throw workflowError("Plan-authoring agreed criteria are invalid.");
  }
  if (
    value.settings?.planKind !== "custom" &&
    value.agreedCriteria.length !== 0
  )
    throw workflowError(
      "Commit authoring cannot acquire custom criteria authority.",
    );
  for (const field of [
    "preflightComplete",
    "proactiveClarification",
    "proactiveClarificationComplete",
    "clarificationFrozen",
    "reviewApproved",
    "arbitrationUsed",
    "lazySourceForkConsumed",
  ]) {
    if (typeof value[field] !== "boolean") {
      throw workflowError(`Plan-authoring state field ${field} is invalid.`);
    }
  }
  if (value.settings !== null) {
    assertSettings(value.settings);
  }
  if (
    (value.preflightComplete && value.settings === null) ||
    (value.repositoryBaseline !== null &&
      !isRecord(value.repositoryBaseline)) ||
    value.preflightComplete !== (value.repositoryBaseline !== null)
  ) {
    throw workflowError("Plan-authoring preflight state is invalid.");
  }
  for (const field of ["lastCountedRevision", "blockedSinceArbitration"]) {
    if (!Number.isSafeInteger(value[field]) || value[field] < 0) {
      throw workflowError(`Plan-authoring state field ${field} is invalid.`);
    }
  }
  for (const field of ["findings", "validationIssues", "correctionHistory"]) {
    if (!Array.isArray(value[field])) {
      throw workflowError(`Plan-authoring state field ${field} is invalid.`);
    }
  }
  if (value.pendingEdit !== null) {
    const pendingEdit = value.pendingEdit;
    if (!isRecord(pendingEdit)) {
      throw workflowError("Plan-authoring pending edit is invalid.");
    }
    const expectedState = {
      "clarification-answers": "CLARIFY",
      "product-decision": "ANALYZE",
      "proactive-clarification": "CLARIFY",
    }[pendingEdit.action];
    if (
      Object.keys(pendingEdit).length !== PENDING_EDIT_FIELDS.size ||
      Object.keys(pendingEdit).some(
        (field) => !PENDING_EDIT_FIELDS.has(field),
      ) ||
      pendingEdit.schemaVersion !== 1 ||
      typeof pendingEdit.id !== "string" ||
      pendingEdit.id.trim().length === 0 ||
      pendingEdit.id !== pendingEdit.id.trim() ||
      pendingEdit.id.length > 256 ||
      /[\0\p{Cc}\p{Zl}\p{Zp}]/u.test(pendingEdit.id) ||
      typeof pendingEdit.artifactRoot !== "string" ||
      !isAbsolute(pendingEdit.artifactRoot) ||
      typeof pendingEdit.transcriptPath !== "string" ||
      !isAbsolute(pendingEdit.transcriptPath) ||
      expectedState === undefined ||
      pendingEdit.suspendedState !== expectedState ||
      typeof pendingEdit.preEditorHash !== "string" ||
      !HASH_PATTERN.test(pendingEdit.preEditorHash)
    ) {
      throw workflowError("Plan-authoring pending edit is invalid.");
    }
  }
  if (value.pendingClarificationAppend !== null) {
    const append = value.pendingClarificationAppend;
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
        "fingerprint",
        "arbitrationUsed",
      ])
    )
      throw workflowError(
        "Plan-authoring pending clarification append is invalid.",
      );
    let canonical = false;
    try {
      canonical =
        append.kind === "questions"
          ? append.decision === null &&
            append.checkpoint.workflowState === "CLARIFY" &&
            isDeepStrictEqual(
              append.questions,
              normalizeQuestions({
                status: "QUESTIONS",
                questions: append.questions,
              }).questions,
            )
          : append.kind === "product-decision" &&
            append.questions.length === 0 &&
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
              "DRAFT",
              "REVISE",
              "CHECK_AND_FIX",
              "CLEAN_CONFIRM",
              "REVIEW",
            ].includes(append.checkpoint.workflowState);
    } catch {
      /* Invalid persisted payloads never acquire append authority. */
    }
    if (
      !canonical ||
      !Array.isArray(append.questions) ||
      !Number.isSafeInteger(append.number) ||
      append.number < 1 ||
      (append.kind === "questions" &&
        append.number > MAX_CLARIFICATION_ROUNDS) ||
      typeof append.expectedHash !== "string" ||
      !HASH_PATTERN.test(append.expectedHash) ||
      typeof append.resultHash !== "string" ||
      !HASH_PATTERN.test(append.resultHash) ||
      append.expectedHash === append.resultHash ||
      typeof append.checkpoint.fingerprint !== "string" ||
      !HASH_PATTERN.test(append.checkpoint.fingerprint) ||
      typeof append.checkpoint.arbitrationUsed !== "boolean" ||
      (append.checkpoint.arbitrationUsed &&
        !value.arbitrationUsed &&
        (append.kind !== "product-decision" ||
          append.checkpoint.workflowState !== "REVISE" ||
          !authoringPolicy(value.settings).arbitration)) ||
      (value.arbitrationUsed && !append.checkpoint.arbitrationUsed) ||
      !value.preflightComplete ||
      !value.proactiveClarificationComplete ||
      value.pendingEdit !== null ||
      ![append.checkpoint.workflowState, "WAITING_FOR_USER"].includes(
        value.workflowState,
      )
    )
      throw workflowError(
        "Plan-authoring pending clarification append is inconsistent.",
      );
  }
  if (
    value.pendingEdit !== null &&
    !["WAITING_FOR_USER", "FAILED"].includes(value.workflowState)
  ) {
    throw workflowError("Plan-authoring pending edit is not applicable.");
  }
  if (
    (!value.proactiveClarification && !value.proactiveClarificationComplete) ||
    (!value.proactiveClarificationComplete &&
      !["CLARIFY", "WAITING_FOR_USER", "FAILED"].includes(
        value.workflowState,
      )) ||
    (value.pendingEdit !== null &&
      (value.pendingEdit.action === "proactive-clarification") !==
        (value.proactiveClarification && !value.proactiveClarificationComplete))
  ) {
    throw workflowError(
      "Plan-authoring proactive clarification state is invalid.",
    );
  }
  for (const field of ["draft", "canonicalPlan"]) {
    if (
      value[field] !== null &&
      (typeof value[field] !== "string" ||
        value[field].length === 0 ||
        value[field].length > MAX_PLAN_LENGTH)
    ) {
      throw workflowError(`Plan-authoring state field ${field} is invalid.`);
    }
  }
  if (
    value.draftFingerprint !== null &&
    (typeof value.draftFingerprint !== "string" ||
      !HASH_PATTERN.test(value.draftFingerprint))
  ) {
    throw workflowError("Plan-authoring draft fingerprint is invalid.");
  }
  if (
    (value.draft === null) !== (value.draftFingerprint === null) ||
    (value.draft !== null && value.draftFingerprint !== sha256(value.draft))
  ) {
    throw workflowError("Plan-authoring draft fingerprint does not match.");
  }
  if (
    value.cleanConfirmationFingerprint !== null &&
    (typeof value.cleanConfirmationFingerprint !== "string" ||
      !HASH_PATTERN.test(value.cleanConfirmationFingerprint))
  ) {
    throw workflowError(
      "Plan-authoring clean confirmation fingerprint is invalid.",
    );
  }
  if (
    value.cleanConfirmationFingerprint !== null &&
    (!authoringPolicy(value.settings).primaryConvergence ||
      value.cleanConfirmationFingerprint !== value.draftFingerprint ||
      (!value.reviewApproved &&
        !authoringPolicy(value.settings).independentReview))
  ) {
    throw workflowError(
      "Plan-authoring clean confirmation fingerprint is not applicable.",
    );
  }
  const lazyCorrections = normalizeLazyCorrections(value.lazyCorrections);
  const pendingLazyCorrection =
    value.pendingLazyCorrection === null
      ? null
      : normalizeLazyCorrection(value.pendingLazyCorrection);
  if (
    pendingLazyCorrection !== null &&
    (!lazyCorrections.some((correction) =>
      sameCorrectionScope(correction, pendingLazyCorrection),
    ) ||
      !authoringPolicy(value.settings).primaryConvergence ||
      value.draftFingerprint !== pendingLazyCorrection.draftFingerprint ||
      ![pendingLazyCorrection.phase, "WAITING_FOR_USER", "FAILED"].includes(
        value.workflowState,
      ))
  ) {
    throw workflowError(
      "Plan-authoring pending lazy correction is inconsistent.",
    );
  }
  if (
    lazyCorrections.length !== 0 &&
    !authoringPolicy(value.settings).primaryConvergence
  ) {
    throw workflowError("Plan-authoring lazy corrections are not applicable.");
  }
  if (value.canonicalPlan !== null) {
    let expectedCanonicalPlan;
    try {
      expectedCanonicalPlan = canonicalAuthoringPlan(
        value.draft,
        value.settings,
        value.agreedCriteria,
      );
    } catch {
      throw workflowError("Canonical plan does not match the reviewed draft.");
    }
    if (value.canonicalPlan !== expectedCanonicalPlan) {
      throw workflowError("Canonical plan does not match the reviewed draft.");
    }
  }
  if (![null, "findings", "validation"].includes(value.blockerKind)) {
    throw workflowError("Plan-authoring blocker kind is invalid.");
  }
  if (value.blockerKind === "findings") {
    normalizeFindings(value.findings, "ERR_INVALID_PLAN_AUTHORING_STATE");
  } else if (value.findings.length !== 0) {
    throw workflowError(
      "Plan-authoring findings do not match the blocker kind.",
    );
  }
  const validationIssues = normalizeTextList(
    value.validationIssues,
    "Plan-authoring validation issues",
    { allowEmpty: value.blockerKind !== "validation" },
  );
  if (value.blockerKind !== "validation" && validationIssues.length !== 0) {
    throw workflowError(
      "Plan-authoring validation issues do not match the blocker kind.",
    );
  }
  if (value.arbiterDirection !== null) {
    if (
      !isRecord(value.arbiterDirection) ||
      Object.keys(value.arbiterDirection).length !== 2 ||
      !["direction", "rationale"].every((field) =>
        Object.hasOwn(value.arbiterDirection, field),
      ) ||
      ![
        "CONTINUE_REVISION",
        "RESTRUCTURE_PLAN",
        "RECONSIDER_FINDINGS",
      ].includes(value.arbiterDirection.direction)
    ) {
      throw workflowError("Plan-authoring Arbiter direction is invalid.");
    }
    normalizeText(value.arbiterDirection.rationale, "Arbiter rationale");
  }
  if (
    value.correctionHistory.length > MAX_DIAGNOSTIC_ITEMS ||
    value.correctionHistory.some((entry) => !isRecord(entry))
  ) {
    throw workflowError("Plan-authoring correction history is invalid.");
  }
  let previousRound = 0;
  for (const entry of value.correctionHistory) {
    if (
      Object.keys(entry).length !== 4 ||
      !["round", "draftFingerprint", "findingIds", "validationIssues"].every(
        (field) => Object.hasOwn(entry, field),
      ) ||
      !Number.isSafeInteger(entry.round) ||
      entry.round < 1 ||
      typeof entry.draftFingerprint !== "string" ||
      !HASH_PATTERN.test(entry.draftFingerprint)
    ) {
      throw workflowError("Plan-authoring correction history is invalid.");
    }
    if (entry.round <= previousRound) {
      throw workflowError("Plan-authoring correction history is not ordered.");
    }
    previousRound = entry.round;
    const findingIds = normalizeTextList(
      entry.findingIds,
      "Plan-authoring correction finding IDs",
      { allowEmpty: true },
    );
    if (
      findingIds.some((id) => !isFindingId(id)) ||
      new Set(findingIds).size !== findingIds.length
    ) {
      throw workflowError("Plan-authoring correction finding IDs are invalid.");
    }
    const validationIssues = normalizeTextList(
      entry.validationIssues,
      "Plan-authoring correction validation issues",
      { allowEmpty: true },
    );
    if ((findingIds.length === 0) === (validationIssues.length === 0)) {
      throw workflowError("Plan-authoring correction evidence is invalid.");
    }
  }
  if (
    value.planPath !== null &&
    (typeof value.planPath !== "string" || !isAbsolute(value.planPath))
  ) {
    throw workflowError("Plan-authoring plan path is invalid.");
  }
  if (value.planPath !== null && value.workflowState !== "DONE") {
    throw workflowError("Plan-authoring plan path is not applicable.");
  }
  if (value.arbiterDirection !== null && !value.arbitrationUsed) {
    throw workflowError("Plan-authoring Arbiter direction is not applicable.");
  }
  if (
    value.arbiterDirection?.direction === "RECONSIDER_FINDINGS" &&
    value.blockerKind !== "findings"
  ) {
    throw workflowError("Plan-authoring finding reconsideration is invalid.");
  }

  const emptyPlanState =
    value.draft === null &&
    value.blockerKind === null &&
    !value.reviewApproved &&
    value.cleanConfirmationFingerprint === null &&
    value.canonicalPlan === null &&
    value.planPath === null;
  if (
    ["CLARIFY", "ANALYZE", "DRAFT"].includes(value.workflowState) &&
    !emptyPlanState
  ) {
    throw workflowError("Plan-authoring planning state is inconsistent.");
  }
  if (
    value.workflowState === "REVIEW" &&
    (value.draft === null ||
      value.reviewApproved ||
      value.canonicalPlan !== null ||
      (value.blockerKind !== null &&
        value.arbiterDirection?.direction !== "RECONSIDER_FINDINGS"))
  ) {
    throw workflowError("Plan-authoring review state is inconsistent.");
  }
  if (
    value.workflowState === "REVISE" &&
    (value.draft === null ||
      value.blockerKind === null ||
      value.reviewApproved ||
      value.canonicalPlan !== null)
  ) {
    throw workflowError("Plan-authoring revision state is inconsistent.");
  }
  if (
    authoringPolicy(value.settings).primaryConvergence &&
    authoringPolicy(value.settings).independentReview &&
    ["REVIEW", "REVISE"].includes(value.workflowState) &&
    (value.cleanConfirmationFingerprint !== value.draftFingerprint ||
      (value.workflowState === "REVISE" && value.blockerKind !== "findings"))
  ) {
    throw workflowError(
      "Combined review requires primary confirmation of the draft.",
    );
  }
  if (
    value.workflowState === "CHECK_AND_FIX" &&
    (value.draft === null ||
      value.reviewApproved ||
      value.cleanConfirmationFingerprint !== null ||
      value.canonicalPlan !== null)
  ) {
    throw workflowError("Plan-authoring check/fix state is inconsistent.");
  }
  if (
    value.workflowState === "CLEAN_CONFIRM" &&
    (value.draft === null ||
      value.blockerKind !== null ||
      value.reviewApproved ||
      value.cleanConfirmationFingerprint !== null ||
      value.canonicalPlan !== null)
  ) {
    throw workflowError(
      "Plan-authoring clean confirmation state is inconsistent.",
    );
  }
  if (
    value.workflowState === "VALIDATE" &&
    (value.draft === null ||
      value.blockerKind !== null ||
      !value.reviewApproved ||
      value.canonicalPlan !== null ||
      (authoringPolicy(value.settings).primaryConvergence
        ? value.cleanConfirmationFingerprint !== value.draftFingerprint
        : value.cleanConfirmationFingerprint !== null))
  ) {
    throw workflowError("Plan-authoring validation state is inconsistent.");
  }
  if (
    ["WRITE_PLAN", "DONE"].includes(value.workflowState) &&
    (value.draft === null ||
      value.blockerKind !== null ||
      !value.reviewApproved ||
      value.canonicalPlan === null ||
      (authoringPolicy(value.settings).primaryConvergence
        ? value.cleanConfirmationFingerprint !== value.draftFingerprint
        : value.cleanConfirmationFingerprint !== null) ||
      (value.workflowState === "DONE") !== (value.planPath !== null))
  ) {
    throw workflowError("Plan-authoring completion state is inconsistent.");
  }
  if (
    !["CLARIFY", "WAITING_FOR_USER", "FAILED"].includes(value.workflowState) &&
    !value.preflightComplete
  ) {
    throw workflowError("Plan-authoring state has not completed preflight.");
  }
  if (
    (value.workflowState === "CLARIFY" && value.clarificationFrozen) ||
    ([
      "DRAFT",
      "REVIEW",
      "REVISE",
      "CHECK_AND_FIX",
      "CLEAN_CONFIRM",
      "VALIDATE",
      "WRITE_PLAN",
      "DONE",
    ].includes(value.workflowState) &&
      !value.clarificationFrozen)
  ) {
    throw workflowError("Plan-authoring clarification state is inconsistent.");
  }
  if (
    value.settings !== null &&
    !checkpointAllowed(value.settings, value.workflowState)
  ) {
    throw workflowError("Plan-authoring mode state is inconsistent.");
  }
  if (
    !authoringPolicy(value.settings).arbitration &&
    (value.arbitrationUsed || value.arbiterDirection !== null)
  ) {
    throw workflowError(
      "Lazy plan authoring cannot contain arbitration state.",
    );
  }
  if (
    value.lazySourceForkConsumed &&
    authoringPolicy(value.settings).primarySessionScope !== "run"
  ) {
    throw workflowError("Plan-authoring source-fork state is not applicable.");
  }
  if (
    value.authenticationSourceForkRecovery !== null &&
    (!value.preflightComplete ||
      !isRecord(value.authenticationSourceForkRecovery) ||
      !hasExactFields(value.authenticationSourceForkRecovery, [
        "role",
        "contextKey",
      ]) ||
      value.authenticationSourceForkRecovery.role === "arbiter" ||
      !resolveActiveRoles(value.settings).includes(
        value.authenticationSourceForkRecovery.role,
      ) ||
      (authoringPolicy(value.settings).primarySessionScope === "run" &&
        !value.lazySourceForkConsumed) ||
      typeof value.authenticationSourceForkRecovery.contextKey !== "string" ||
      !HASH_PATTERN.test(value.authenticationSourceForkRecovery.contextKey))
  ) {
    throw workflowError(
      "Plan-authoring authentication source-fork recovery is invalid.",
    );
  }
  if (
    value.arbiterDirection !== null &&
    !["WAITING_FOR_USER", "FAILED"].includes(value.workflowState)
  ) {
    const expectedState =
      value.arbiterDirection.direction === "RECONSIDER_FINDINGS"
        ? "REVIEW"
        : "REVISE";
    if (value.workflowState !== expectedState) {
      throw workflowError("Plan-authoring Arbiter state is inconsistent.");
    }
  }
  return value;
}

export function createPlanAuthoringState({
  proactiveClarification = false,
  settings = null,
} = {}) {
  if (typeof proactiveClarification !== "boolean") {
    throw workflowError("proactiveClarification must be a boolean.");
  }
  if (settings !== null) {
    assertSettings(settings);
  }
  return Object.freeze({
    workflowState: "CLARIFY",
    agreedCriteria: Object.freeze([]),
    preflightComplete: false,
    settings: settings === null ? null : Object.freeze({ ...settings }),
    repositoryBaseline: null,
    proactiveClarification,
    proactiveClarificationComplete: !proactiveClarification,
    clarificationFrozen: false,
    pendingEdit: null,
    pendingClarificationAppend: null,
    draft: null,
    draftFingerprint: null,
    findings: Object.freeze([]),
    validationIssues: Object.freeze([]),
    blockerKind: null,
    reviewApproved: false,
    cleanConfirmationFingerprint: null,
    lazySourceForkConsumed: false,
    authenticationSourceForkRecovery: null,
    lazyCorrections: Object.freeze([]),
    pendingLazyCorrection: null,
    lastCountedRevision: 0,
    blockedSinceArbitration: 0,
    arbitrationUsed: false,
    arbiterDirection: null,
    correctionHistory: Object.freeze([]),
    canonicalPlan: null,
    planPath: null,
  });
}

function assertCounterRecord(counters) {
  if (
    !isRecord(counters) ||
    Object.keys(counters).some((field) => !COUNTER_FIELDS.includes(field))
  ) {
    throw workflowError("Plan-authoring counters are invalid.");
  }
  for (const field of COUNTER_FIELDS) {
    const value = Object.hasOwn(counters, field) ? counters[field] : 0;
    if (!Number.isSafeInteger(value) || value < 0) {
      throw workflowError(`Plan-authoring counter ${field} is invalid.`);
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

// A first catalog pause must retire the invocation whose own failed attempt
// recorded the no-effect read-only rejection at the same checkpoint.
export function assertCatalogTransition(
  previous,
  next,
  _activity,
  retryCode,
  turnStart,
  commitRejection,
  attempt,
) {
  const pause = next.pause?.operatorResume?.pause ?? next.pause;
  const prior = previous.pause?.operatorResume?.pause ?? previous.pause;
  if (
    commitRejection === undefined &&
    (pause?.code !== retryCode ||
      previous.modelCatalogResume != null ||
      prior?.code === retryCode)
  )
    return;
  const state = previous.pipelineState;
  const phase = state.workflowState.toLowerCase().replaceAll("_", "-");
  const arbitration = phase === "revise" && pause?.role === "arbiter";
  const role = arbitration
    ? "arbiter"
    : phase === "review"
      ? "reviewer"
      : "planner";
  const correcting =
    ["check-and-fix", "clean-confirm"].includes(phase) &&
    state.pendingLazyCorrection != null;
  const checkpoint = arbitration
    ? "arbitration"
    : phase === "clarify"
      ? "clarification"
      : correcting
        ? `lazy-correction:${phase}`
        : "planning";
  if (
    commitRejection !== undefined ||
    ![
      "CLARIFY",
      "DRAFT",
      "CHECK_AND_FIX",
      "CLEAN_CONFIRM",
      "REVIEW",
      "REVISE",
    ].includes(state.workflowState) ||
    !checkpointAllowed(state.settings, state.workflowState) ||
    pause.role !== role ||
    pause.checkpoint !== `${phase}:read-only:${checkpoint}` ||
    previous.activeTurn?.role !== pause.role ||
    previous.activeTurn.phase !== phase ||
    attempt?.role !== pause.role ||
    attempt.checkpoint !== pause.checkpoint ||
    (turnStart?.catalogCheckpoint !== undefined &&
      turnStart.catalogCheckpoint !== pause.checkpoint) ||
    !matchesCatalogReservation(previous, next, pause)
  )
    throw workflowError("Catalog pause has no failed-attempt proof.");
  return true;
}

export function matchesCatalogReservation(previous, next, binding) {
  const { workflowState } = next.pipelineState;
  return (
    (next.activeTurn === null || workflowState === binding.resumeState) &&
    isDeepStrictEqual(next.pipelineState, {
      ...previous.pipelineState,
      workflowState,
    }) &&
    isDeepStrictEqual(previous.counters, next.counters)
  );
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

// Saved-state validation and resume admission share this check: the rejected
// turn is retired and resume restores a valid read-only checkpoint unchanged.
export function reviewOutputPauseValid(run) {
  const pause = run?.pause;
  const expected =
    isRecord(pause) && Object.hasOwn(REVIEW_OUTPUT_PAUSES, pause.reason)
      ? REVIEW_OUTPUT_PAUSES[pause.reason]
      : undefined;
  if (
    expected === undefined ||
    !hasExactFields(pause, REVIEW_OUTPUT_PAUSE_FIELDS) ||
    pause.code !== INVALID_OUTPUT_CODE ||
    pause.role !== expected.role ||
    pause.resumeState !== expected.resumeState ||
    !Array.isArray(pause.diagnostics) ||
    pause.diagnostics.length === 0 ||
    pause.diagnostics.length > MAX_DIAGNOSTIC_ITEMS ||
    pause.diagnostics.some(
      (diagnostic) => !isReviewOutputDiagnostic(diagnostic, expected.role),
    ) ||
    new Set(pause.diagnostics.map(diagnosticIdentity)).size !==
      pause.diagnostics.length ||
    run.activeTurn !== null ||
    run.pipelineState?.workflowState !== "WAITING_FOR_USER"
  )
    return false;
  try {
    const state = normalizePipelineState(run.pipelineState);
    if (
      state.pendingEdit !== null ||
      state.pendingClarificationAppend !== null ||
      state.pendingLazyCorrection !== null ||
      state.authenticationSourceForkRecovery !== null ||
      !authoringPolicy(state.settings).independentReview
    )
      return false;
    const restored = normalizePipelineState({
      ...state,
      workflowState: expected.resumeState,
    });
    if (expected.role === "planner")
      return (
        restored.blockerKind !== null &&
        correctionDecision(restored, normalizedCounters(run.counters)) ===
          "continue"
      );
    return (
      expected.resumeState === "REVIEW" ||
      (!restored.arbitrationUsed &&
        restored.arbiterDirection === null &&
        correctionDecision(restored, normalizedCounters(run.counters)) ===
          "arbitrate")
    );
  } catch {
    return false;
  }
}

export function effectiveReviewCheckpoint(run) {
  const checkpoint = run.pause?.operatorResume;
  return checkpoint === undefined
    ? run
    : {
        ...run,
        pause: checkpoint.pause,
        activeTurn: checkpoint.activeTurn,
        pipelineState: {
          ...run.pipelineState,
          workflowState: checkpoint.workflowState,
        },
      };
}

export function reviewTransportCheckpoint(run) {
  const state = run.pipelineState;
  return (
    run.pipelineStateVersion >= PLAN_AUTHORING_STATE_VERSION &&
    state.settings?.mode === "independent" &&
    state.clarificationFrozen === true &&
    state.preflightComplete === true &&
    state.draft !== null &&
    state.reviewApproved === false &&
    state.pendingEdit === null &&
    state.pendingClarificationAppend === null &&
    state.pendingLazyCorrection === null &&
    state.authenticationSourceForkRecovery === null &&
    run.availabilityRetry === null &&
    run.inactivityRecovery === null &&
    run.modelCatalogResume === null
  );
}

export function reviewTransportPauseValid(run, matchesDiagnostic) {
  run = effectiveReviewCheckpoint(run);
  const { pause, pipelineState: state } = run;
  if (
    !isRecord(pause) ||
    Reflect.ownKeys(pause).length !== 6 ||
    !hasExactFields(pause, [
      "reason",
      "code",
      "diagnosticClass",
      "resumeState",
      "role",
      "draftFingerprint",
    ]) ||
    pause.reason !== REVIEW_TRANSPORT_PAUSE ||
    pause.role !== "reviewer" ||
    pause.resumeState !== "REVIEW" ||
    typeof pause.code !== "string" ||
    !/^[A-Z0-9_]{1,64}$/u.test(pause.code) ||
    typeof pause.diagnosticClass !== "string" ||
    !ADAPTER_DIAGNOSTIC_CLASS_PATTERN.test(pause.diagnosticClass) ||
    (matchesDiagnostic !== undefined &&
      !matchesDiagnostic(
        run.roles.reviewer?.backend,
        pause.code,
        pause.diagnosticClass,
      )) ||
    !reviewTransportCheckpoint(run) ||
    pause.draftFingerprint !== state.draftFingerprint ||
    state.workflowState !== "WAITING_FOR_USER" ||
    run.activeTurn !== null ||
    run.preparation !== null ||
    run.workspacePreparation != null ||
    run.executionProcess !== null ||
    run.executionResource !== null ||
    run.observations?.attempts.at(-1)?.status === "active"
  )
    return false;
  try {
    normalizePipelineState({ ...state, workflowState: "REVIEW" });
    return true;
  } catch {
    return false;
  }
}

// The attributed Reviewer failure settles only from the exact REVIEW
// checkpoint after custody and the turn's own observation have retired.
function reviewerFailureValid(run, pipelineState) {
  if (
    run.pause.role !== "reviewer" ||
    !isPermissionDiagnosticClass(run.pause.diagnosticClass) ||
    run.activeTurn !== null ||
    run.preparation !== null ||
    run.executionProcess !== null ||
    run.executionResource !== null ||
    (run.observations != null &&
      run.observations.attempts.at(-1)?.status === "active") ||
    pipelineState.pendingEdit !== null ||
    pipelineState.pendingClarificationAppend !== null ||
    pipelineState.pendingLazyCorrection !== null ||
    pipelineState.settings === null ||
    !checkpointAllowed(pipelineState.settings, "REVIEW")
  )
    return false;
  try {
    normalizePipelineState({ ...pipelineState, workflowState: "REVIEW" });
    return true;
  } catch {
    return false;
  }
}

export function assertRun(run) {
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
    run.pipelineId !== "plan-authoring" ||
    run.pipelineStateVersion !== PLAN_AUTHORING_STATE_VERSION ||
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
    throw workflowError("Plan-authoring run envelope is invalid.");
  }
  const pipelineState = normalizePipelineState(run.pipelineState);
  if (
    Object.hasOwn(REVIEW_OUTPUT_PAUSES, run.pause?.reason ?? "") &&
    !reviewOutputPauseValid(run)
  )
    throw workflowError("Plan-authoring review output pause is invalid.");
  if (
    run.pause?.reason === REVIEW_TRANSPORT_PAUSE &&
    !reviewTransportPauseValid(run)
  )
    throw workflowError("Plan-authoring review transport pause is invalid.");
  const activeRoles = resolveActiveRoles(pipelineState.settings);
  if (
    Object.keys(run.roles).length !== activeRoles.length ||
    activeRoles.some((role) => !Object.hasOwn(run.roles, role))
  ) {
    throw workflowError("Plan-authoring roles are invalid.");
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
      throw workflowError(`Plan-authoring role ${role} is invalid.`);
    }
  }
  if (
    run.sessionLineage.source !== null &&
    (typeof run.sessionLineage.source !== "string" ||
      run.sessionLineage.source.length === 0)
  ) {
    throw workflowError("Plan-authoring source session is invalid.");
  }
  if (
    run.sessionLineage.sourceProfile !== undefined &&
    run.sessionLineage.sourceProfile !== null &&
    (run.sessionLineage.source === null ||
      typeof run.sessionLineage.sourceProfile !== "string" ||
      run.sessionLineage.sourceProfile.length === 0)
  ) {
    throw workflowError("Plan-authoring source profile is invalid.");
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
      throw workflowError("Plan-authoring child session is invalid.");
    }
  }
  const childSessionIds = run.sessionLineage.children.map(
    (child) => child.sessionId,
  );
  if (new Set(childSessionIds).size !== childSessionIds.length) {
    throw workflowError("Plan-authoring child sessions must be unique.");
  }
  if (
    (pipelineState.lazySourceForkConsumed &&
      run.sessionLineage.source === null) ||
    (pipelineState.authenticationSourceForkRecovery !== null &&
      run.sessionLineage.source === null) ||
    (authoringPolicy(pipelineState.settings).primarySessionScope === "run" &&
      run.sessionLineage.source !== null &&
      (run.sessionLineage.children.length > 0 ||
        (run.activeTurn !== null && run.activeTurn !== undefined)) &&
      !pipelineState.lazySourceForkConsumed)
  ) {
    throw workflowError("Plan-authoring source-fork lineage is invalid.");
  }
  const custom = pipelineState.settings?.planKind === "custom";
  if (
    custom &&
    (run.workspace?.kind !== "directory" || run.workspace.lease !== "exclusive")
  )
    throw workflowError(
      "Custom authoring requires a frozen directory workspace.",
    );
  if (!custom && run.workspace?.kind === "directory")
    throw workflowError("Commit authoring requires Git workspace semantics.");
  if (pipelineState.repositoryBaseline !== null && custom) {
    const baseline = pipelineState.repositoryBaseline;
    // Legacy full snapshots keep their checks; compact baselines are closed.
    if (
      Object.hasOwn(baseline, "entries")
        ? baseline.schemaVersion !== 1 ||
          baseline.workspacePath !== run.projectPath ||
          !Array.isArray(baseline.entries)
        : !hasExactFields(baseline, COMPACT_DIRECTORY_BASELINE_FIELDS) ||
          baseline.schemaVersion !== 1 ||
          baseline.workspacePath !== run.projectPath ||
          baseline.projectPath !== run.projectPath ||
          !Array.isArray(baseline.outputPaths) ||
          baseline.outputPaths.length !== 0 ||
          !Number.isSafeInteger(baseline.entryCount) ||
          baseline.entryCount < 0 ||
          [
            baseline.entriesHash,
            baseline.contentFingerprint,
            baseline.identityFingerprint,
          ].some(
            (value) => typeof value !== "string" || !HASH_PATTERN.test(value),
          ) ||
          !Array.isArray(baseline.allowedPaths) ||
          baseline.allowedPaths.length !== 2 ||
          baseline.allowedPaths[0] !==
            join(run.taskPath, "clarifications.md") ||
          baseline.allowedPaths[1] !== join(run.taskPath, "plan.md")
    )
      throw workflowError("Plan-authoring directory baseline is invalid.");
  }
  if (pipelineState.repositoryBaseline !== null && !custom) {
    const baselineProjectPath = pipelineState.repositoryBaseline.projectPath;
    if (
      pipelineState.repositoryBaseline.schemaVersion !== 1 ||
      typeof baselineProjectPath !== "string" ||
      !isAbsolute(baselineProjectPath) ||
      resolve(baselineProjectPath) !== baselineProjectPath ||
      (baselineProjectPath !== run.projectPath &&
        repositoryRelativePath(baselineProjectPath, run.projectPath) === null)
    ) {
      throw workflowError("Plan-authoring repository baseline is invalid.");
    }
    const expectedAllowedPaths = [
      join(run.taskPath, "clarifications.md"),
      join(run.taskPath, "plan.md"),
    ]
      .map((path) => repositoryRelativePath(baselineProjectPath, path))
      .filter((path) => path !== null)
      .sort();
    if (
      !Array.isArray(pipelineState.repositoryBaseline.allowedPaths) ||
      pipelineState.repositoryBaseline.allowedPaths.length !==
        expectedAllowedPaths.length ||
      pipelineState.repositoryBaseline.allowedPaths.some(
        (path, index) => path !== expectedAllowedPaths[index],
      )
    ) {
      throw workflowError("Plan-authoring repository baseline is invalid.");
    }
  }
  if (
    pipelineState.pendingEdit !== null &&
    (pipelineState.pendingEdit.artifactRoot !== run.taskPath ||
      pipelineState.pendingEdit.transcriptPath !==
        join(run.taskPath, "clarifications.md"))
  ) {
    throw workflowError("Plan-authoring pending edit path is invalid.");
  }
  if (
    pipelineState.pendingEdit !== null &&
    pipelineState.pendingEdit.preEditorHash !== run.hashes.clarifications
  ) {
    throw workflowError("Plan-authoring pending edit hash is invalid.");
  }
  const pauseExpected = ["WAITING_FOR_USER", "FAILED"].includes(
    pipelineState.workflowState,
  );
  if (
    pauseExpected !== (run.pause !== null) ||
    (run.pause !== null &&
      (!isRecord(run.pause) ||
        typeof run.pause.reason !== "string" ||
        run.pause.reason.length === 0))
  ) {
    throw workflowError("Plan-authoring pause state is invalid.");
  }
  if (pipelineState.workflowState === "FAILED") {
    const hasAdapterDiagnostic = Object.hasOwn(run.pause, "diagnosticClass");
    const attributed = Object.hasOwn(run.pause, "role");
    const fields = attributed
      ? REVIEWER_FAILURE_FIELDS
      : hasAdapterDiagnostic
        ? ADAPTER_FAILURE_FIELDS
        : FAILURE_FIELDS;
    if (attributed && !reviewerFailureValid(run, pipelineState))
      throw workflowError("Plan-authoring Reviewer failure is invalid.");
    if (
      run.pause.reason !== "internal_failure" ||
      !hasExactFields(run.pause, fields) ||
      typeof run.pause.code !== "string" ||
      !/^[A-Z0-9_]{1,64}$/u.test(run.pause.code) ||
      (hasAdapterDiagnostic &&
        (typeof run.pause.diagnosticClass !== "string" ||
          !ADAPTER_DIAGNOSTIC_CLASS_PATTERN.test(run.pause.diagnosticClass)))
    ) {
      throw workflowError("Plan-authoring adapter diagnostic is invalid.");
    }
  }
  assertInputPause(run, pipelineState);
  if (pipelineState.workflowState === "WAITING_FOR_USER") {
    if (
      run.pause.reason === "clarification_append_interrupted" &&
      (pipelineState.pendingClarificationAppend === null ||
        !hasExactFields(run.pause, ["reason", "code"]) ||
        !["ERR_CLARIFICATION_READ", "ERR_CLARIFICATION_WRITE"].includes(
          run.pause.code,
        ))
    )
      throw workflowError("Plan-authoring append recovery pause is invalid.");
    const configurationChanged =
      run.pause.reason === "project_configuration_changed";
    const workspaceChanged = run.pause.reason === "workspace_changed";
    if (
      configurationChanged &&
      (!hasExactFields(run.pause, ["reason", "code"]) ||
        run.pause.code !== "ERR_PROJECT_CONFIGURATION_CHANGED")
    ) {
      throw workflowError("Plan-authoring configuration pause is invalid.");
    }
    if (
      workspaceChanged &&
      (!hasExactFields(run.pause, ["reason", "code"]) ||
        run.pause.code !== "ERR_WORKSPACE_DRIFT")
    )
      throw workflowError("Plan-authoring workspace pause is invalid.");
    const expectedReason = {
      "clarification-answers": "clarification_answers_required",
      "product-decision": "product_decision_required",
      "proactive-clarification": "proactive_clarification",
    }[pipelineState.pendingEdit?.action];
    const hasAuthorizationId = Object.hasOwn(run.pause, "authorizationId");
    if (
      !configurationChanged &&
      !workspaceChanged &&
      ((pipelineState.pendingEdit === null && hasAuthorizationId) ||
        (pipelineState.pendingEdit !== null &&
          (run.pause.authorizationId !== pipelineState.pendingEdit.id ||
            run.pause.reason !== expectedReason)))
    ) {
      throw workflowError("Plan-authoring pending edit pause is invalid.");
    }
    const hasResumeState = Object.hasOwn(run.pause, "resumeState");
    const hasLaunchRecovery = Object.hasOwn(run.pause, "launchRecovery");
    if (run.pause.reason === "lazy_output_invalid") {
      const expectedEvidence =
        pipelineState.pendingLazyCorrection?.diagnostics.map(
          ({ field, constraint }) =>
            `Planner field ${field} violated ${constraint}.`,
        ) ?? [];
      if (
        !hasExactFields(run.pause, [
          "reason",
          "code",
          "explanation",
          "evidence",
          "resumeState",
        ]) ||
        run.pause.code !== "ERR_INVALID_PLAN_AUTHORING_OUTPUT" ||
        run.pause.explanation !== LAZY_OUTPUT_RETRY_EXPLANATION ||
        !Array.isArray(run.pause.evidence) ||
        run.pause.evidence.length !== expectedEvidence.length ||
        run.pause.evidence.some(
          (entry, index) => entry !== expectedEvidence[index],
        )
      ) {
        throw workflowError("Plan-authoring lazy output pause is invalid.");
      }
    }
    const resumeStateMatchesMode =
      !hasResumeState ||
      checkpointAllowed(pipelineState.settings, run.pause.resumeState);
    const resumableRetry = RETRYABLE_PAUSE_REASONS.includes(run.pause.reason);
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
        !run.pause.checkpoint.startsWith(
          `${run.pause.resumeState.toLowerCase().replaceAll("_", "-")}:read-only:`,
        ) ||
        (pipelineState.settings.mode === "lazy" &&
          run.pause.role !== "planner"))
    ) {
      throw workflowError("Invalid output-exhaustion pause.");
    }
    if (
      run.pause.reason === "authentication_required" &&
      (!hasExactFields(run.pause, ["reason", "code", "resumeState"]) ||
        run.pause.code !== "ERR_AUTHENTICATION_REQUIRED")
    ) {
      throw workflowError("Plan-authoring authentication pause is invalid.");
    }
    if (
      resumableRetry !== hasResumeState ||
      (hasResumeState &&
        (!pipelineState.preflightComplete ||
          !BACKEND_RESUME_STATES.includes(run.pause.resumeState))) ||
      !resumeStateMatchesMode ||
      (run.pause.reason === "lazy_output_invalid" &&
        (pipelineState.pendingLazyCorrection === null ||
          run.pause.resumeState !== pipelineState.pendingLazyCorrection.phase))
    ) {
      throw workflowError("Plan-authoring pause resume state is invalid.");
    }
    if (
      hasLaunchRecovery &&
      (run.pause.reason !== "backend_unavailable" || !hasResumeState)
    ) {
      throw workflowError("Plan-authoring launch recovery pause is invalid.");
    }
  }
  const hashFields = ["task", "context", "clarifications"];
  const declaredHashFields = ["criteria", "declaredInputs"];
  const hashKeys = Object.keys(run.hashes);
  const invalidDeclaredHashes = declaredHashFields.some(
    (field) =>
      run.hashes[field] != null && !HASH_PATTERN.test(run.hashes[field]),
  );
  const missingCriteriaBinding =
    pipelineState.settings?.criteriaPath != null &&
    (!HASH_PATTERN.test(run.hashes.criteria ?? "") ||
      !HASH_PATTERN.test(run.hashes.declaredInputs ?? ""));
  if (
    (!pipelineState.preflightComplete && hashKeys.length !== 0) ||
    (pipelineState.preflightComplete &&
      (hashKeys.some(
        (field) => ![...hashFields, ...declaredHashFields].includes(field),
      ) ||
        hashFields.some((field) => !Object.hasOwn(run.hashes, field)) ||
        !HASH_PATTERN.test(run.hashes.task) ||
        (run.hashes.context !== null &&
          !HASH_PATTERN.test(run.hashes.context)) ||
        !HASH_PATTERN.test(run.hashes.clarifications) ||
        invalidDeclaredHashes ||
        missingCriteriaBinding))
  ) {
    throw workflowError("Plan-authoring input hashes are invalid.");
  }
  assertCounterRecord(run.counters);
  const counters = normalizedCounters(run.counters);
  const append = pipelineState.pendingClarificationAppend;
  if (append !== null)
    normalizePipelineState({
      ...pipelineState,
      pendingClarificationAppend: null,
      workflowState: append.checkpoint.workflowState,
    });
  if (
    append !== null &&
    (append.expectedHash !== run.hashes.clarifications ||
      append.number !==
        counters[
          append.kind === "questions"
            ? "clarificationRounds"
            : "productDecisions"
        ] +
          1 ||
      append.checkpoint.fingerprint !==
        appendCheckpointFingerprint(run, append.checkpoint.workflowState) ||
      run.activeTurn !== null ||
      pipelineState.authenticationSourceForkRecovery !== null ||
      (append.checkpoint.arbitrationUsed &&
        !pipelineState.arbitrationUsed &&
        run.sessionLineage.children.at(-1)?.role !== "arbiter") ||
      !run.sessionLineage.children.some(({ role }) => role === "planner"))
  )
    throw workflowError(
      "Plan-authoring pending clarification append checkpoint changed.",
    );
  if (
    counters.clarificationRounds > MAX_CLARIFICATION_ROUNDS ||
    counters.correctionRounds > counters.revisionRounds ||
    counters.correctionRounds > pipelineState.lastCountedRevision ||
    pipelineState.lastCountedRevision > counters.revisionRounds ||
    pipelineState.blockedSinceArbitration > counters.correctionRounds ||
    (pipelineState.correctionHistory.length > 0 &&
      pipelineState.correctionHistory.at(-1).round !==
        counters.correctionRounds) ||
    (pipelineState.settings !== null &&
      (counters.revisionRounds > pipelineState.settings.maxRevisionRounds ||
        pipelineState.blockedSinceArbitration >
          pipelineState.settings.stagnationWindowRounds ||
        (pipelineState.arbitrationUsed &&
          counters.correctionRounds <
            pipelineState.settings.stagnationWindowRounds))) ||
    (pipelineState.planPath !== null &&
      pipelineState.planPath !== join(run.taskPath, "plan.md"))
  ) {
    throw workflowError("Plan-authoring persisted progress is invalid.");
  }
}

export function assertSettings(settings) {
  const fields = [
    "maxRevisionRounds",
    "mode",
    "preferredCommitLineLimit",
    "stagnationWindowRounds",
    ...Object.keys(PLAN_SETTINGS),
  ];
  if (
    !isRecord(settings) ||
    Object.keys(settings).length !== fields.length ||
    fields.some((field) => !Object.hasOwn(settings, field))
  ) {
    throw workflowError("Plan-authoring settings are invalid.");
  }
  for (const [name, definition] of Object.entries(PLAN_SETTINGS)) {
    if (!definition.validate(settings[name]))
      throw workflowError(`Plan-authoring setting ${name} is invalid.`);
  }
  if (!["independent", "lazy", "combined"].includes(settings.mode)) {
    throw workflowError("Plan-authoring setting mode is invalid.");
  }
  for (const field of fields.filter(
    (field) => field !== "mode" && !Object.hasOwn(PLAN_SETTINGS, field),
  )) {
    if (!Number.isSafeInteger(settings[field]) || settings[field] < 1) {
      throw workflowError(`Plan-authoring setting ${field} is invalid.`);
    }
  }
}

export function assertRuntime(runtime, activeRoles = ROLES, directory = false) {
  if (
    !isRecord(runtime) ||
    !isRecord(runtime.adapters) ||
    !isRecord(runtime.clarifications) ||
    !isRecord(directory ? runtime.workspace : runtime.git)
  ) {
    throw workflowError("Plan-authoring runtime is invalid.");
  }
  for (const role of activeRoles) {
    if (typeof runtime.adapters[role]?.run !== "function") {
      throw workflowError(`Plan-authoring ${role} adapter is invalid.`);
    }
  }
  for (const name of [
    "finishAgentTurn",
    "readInputs",
    "recordChildSession",
    "startAgentTurn",
    "transition",
    "writePlan",
  ]) {
    if (typeof runtime[name] !== "function") {
      throw workflowError(`Plan-authoring runtime.${name} is invalid.`);
    }
  }
  for (const name of directory
    ? ["assertUnchanged", "baseline", "snapshot"]
    : ["assertUnchanged", "preflight", "snapshot"]) {
    if (
      typeof (directory ? runtime.workspace : runtime.git)[name] !== "function"
    ) {
      throw workflowError(`Plan-authoring Git service.${name} is invalid.`);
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
        `Plan-authoring clarification service.${name} is invalid.`,
      );
    }
  }
}

function assertInputFile(
  value,
  expectedPath,
  name,
  { optional = false, allowEmpty = false } = {},
) {
  if (value === null && optional) {
    return null;
  }
  if (
    !isRecord(value) ||
    value.path !== expectedPath ||
    typeof value.content !== "string" ||
    (!optional && !allowEmpty && value.content.trim().length === 0) ||
    typeof value.hash !== "string" ||
    !HASH_PATTERN.test(value.hash) ||
    value.hash !== sha256(value.content)
  ) {
    throw workflowError(`${name} input snapshot is invalid.`);
  }
  return value;
}

export function normalizeInputSnapshot(value, taskPath, criteriaPath = null) {
  if (
    !isRecord(value) ||
    (value.declaredInputsHash != null &&
      (typeof value.declaredInputsHash !== "string" ||
        !HASH_PATTERN.test(value.declaredInputsHash)))
  ) {
    throw workflowError("Plan-authoring input snapshot is invalid.");
  }
  return Object.freeze({
    declaredInputsHash: value.declaredInputsHash ?? null,
    criteria:
      criteriaPath === null
        ? null
        : assertInputFile(value.criteria, criteriaPath, "criteria", {
            allowEmpty: true,
          }),
    task: assertInputFile(value.task, join(taskPath, "task.md"), "task.md"),
    context: assertInputFile(
      value.context,
      join(taskPath, "context.md"),
      "context.md",
      { optional: true },
    ),
  });
}
