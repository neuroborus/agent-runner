import {
  CAPABILITY_REQUIREMENTS,
  ENVIRONMENT_BLOCKERS,
} from "./capability-requirements.js";
import {
  MAX_BOOTSTRAP_ITEMS,
  MAX_ITEMS,
  MAX_OPTIONS,
  MAX_SUMMARY_LENGTH,
  MAX_TEXT_LENGTH,
  MAX_VALIDATION_ITEMS,
} from "./workflow-contract.js";

function deepFreeze(value) {
  if (value === null || typeof value !== "object" || Object.isFrozen(value)) {
    return value;
  }
  Object.freeze(value);
  for (const child of Object.values(value)) {
    deepFreeze(child);
  }
  return value;
}

const TEXT = { type: "string", maxLength: MAX_TEXT_LENGTH };
const NONEMPTY_PLAIN_TEXT = {
  ...TEXT,
  minLength: 1,
  pattern: "^[^\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029]+$",
};
const SUMMARY = { type: "string", maxLength: MAX_SUMMARY_LENGTH };
// Initial POLISH and bootstrap reconciliation patterns use only portable
// anchored negated classes. Trim, length and status-dependent rules stay with
// the deterministic normalizers.
const POLISH_SUMMARY = { ...SUMMARY, pattern: "^[^\\u0000\\u2028\\u2029]*$" };
const PLAIN_TEXT_OR_EMPTY = {
  ...TEXT,
  pattern: "^[^\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029]*$",
};
const POLISH_ITEM = {
  ...TEXT,
  pattern: "^[^\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029]+$",
};
const TEXT_LIST = { type: "array", maxItems: MAX_ITEMS, items: TEXT };
const REQUIRED_CHECK = {
  type: "object",
  properties: {
    id: { type: "string", pattern: "^C[1-9][0-9]{0,8}$" },
    command: TEXT,
  },
  required: ["id", "command"],
  additionalProperties: false,
};
const REQUIRED_CHECKS = {
  type: "array",
  maxItems: MAX_VALIDATION_ITEMS,
  items: REQUIRED_CHECK,
};
const BOOTSTRAP_REQUIRED_CHECKS = {
  ...REQUIRED_CHECKS,
  maxItems: MAX_BOOTSTRAP_ITEMS,
};
const VALIDATION_INFRASTRUCTURE = {
  type: "array",
  maxItems: MAX_VALIDATION_ITEMS,
  items: TEXT,
};
const BOOTSTRAP_VALIDATION_INFRASTRUCTURE = {
  ...VALIDATION_INFRASTRUCTURE,
  maxItems: MAX_BOOTSTRAP_ITEMS,
};
const CHECK_RESULT = {
  type: "object",
  properties: {
    checkId: { type: "string", pattern: "^C[1-9][0-9]{0,8}$" },
    command: TEXT,
    status: { type: "string", enum: ["PASS", "FAIL", "BLOCKED", "NOT_RUN"] },
    evidence: TEXT_LIST,
  },
  required: ["checkId", "command", "status", "evidence"],
  additionalProperties: false,
};
const OPTION_LIST = { type: "array", maxItems: MAX_OPTIONS, items: TEXT };
const QUESTION = {
  type: "object",
  properties: {
    question: TEXT,
    whyItMatters: TEXT,
  },
  required: ["question", "whyItMatters"],
  additionalProperties: false,
};
const DECISION_PROPERTIES = {
  question: TEXT,
  options: OPTION_LIST,
  whyBlocked: TEXT,
  evidence: TEXT_LIST,
};
const FINALIZATION_ISSUE = {
  type: "object",
  properties: {
    id: { type: "string", pattern: "^F[1-9][0-9]{0,8}$" },
    command: TEXT,
    problem: TEXT,
    evidence: TEXT_LIST,
  },
  required: ["id", "command", "problem", "evidence"],
  additionalProperties: false,
};
const REVIEW_FINDING = {
  type: "object",
  properties: {
    id: { type: "string", pattern: "^R[1-9][0-9]{0,8}$" },
    file: TEXT,
    problem: TEXT,
    reason: TEXT,
    suggestedAction: TEXT,
  },
  required: ["id", "file", "problem", "reason", "suggestedAction"],
  additionalProperties: false,
};

export const CLARIFICATION_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    status: {
      type: "string",
      enum: ["READY", "QUESTIONS", "PRODUCT_DECISION_REQUIRED"],
    },
    questions: { type: "array", maxItems: MAX_ITEMS, items: QUESTION },
    reason: TEXT,
    ...DECISION_PROPERTIES,
  },
  required: [
    "status",
    "questions",
    "reason",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ],
  additionalProperties: false,
});

export const BOOTSTRAP_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    status: {
      type: "string",
      enum: ["READY", "CAPACITY_EXHAUSTED", "PRODUCT_DECISION_REQUIRED"],
    },
    summary: SUMMARY,
    capabilityRequirements: CAPABILITY_REQUIREMENTS,
    environmentBlockers: ENVIRONMENT_BLOCKERS,
    requiredChecks: BOOTSTRAP_REQUIRED_CHECKS,
    validationInfrastructure: BOOTSTRAP_VALIDATION_INFRASTRUCTURE,
    capacityField: {
      type: "string",
      enum: ["", "requiredChecks", "validationInfrastructure"],
    },
    capacityLimit: {
      type: "integer",
      enum: [0, MAX_BOOTSTRAP_ITEMS],
    },
    reason: TEXT,
    ...DECISION_PROPERTIES,
  },
  required: [
    "status",
    "summary",
    "capabilityRequirements",
    "environmentBlockers",
    "requiredChecks",
    "validationInfrastructure",
    "capacityField",
    "capacityLimit",
    "reason",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ],
  additionalProperties: false,
});

export const BOOTSTRAP_RECONCILIATION_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    status: {
      type: "string",
      enum: ["RESOLVED", "DISAGREEMENT", "PRODUCT_DECISION_REQUIRED"],
    },
    summary: SUMMARY,
    disagreement: PLAIN_TEXT_OR_EMPTY,
    reason: TEXT,
    ...DECISION_PROPERTIES,
  },
  required: [
    "status",
    "summary",
    "disagreement",
    "reason",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ],
  additionalProperties: false,
});

export const BOOTSTRAP_ARBITRATION_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    direction: {
      type: "string",
      enum: [
        "USE_WORKER",
        "USE_REVIEWER",
        "SYNTHESIZE",
        "PRODUCT_DECISION_REQUIRED",
      ],
    },
    summary: SUMMARY,
    rationale: TEXT,
    reason: TEXT,
    ...DECISION_PROPERTIES,
  },
  required: [
    "direction",
    "summary",
    "rationale",
    "reason",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ],
  additionalProperties: false,
});

export const POLISH_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    status: {
      type: "string",
      enum: [
        "COMPLETED",
        "BLOCKED",
        "VALIDATION_POLICY_BLOCKED",
        "PRODUCT_DECISION_REQUIRED",
      ],
    },
    summary: POLISH_SUMMARY,
    reason: PLAIN_TEXT_OR_EMPTY,
    question: PLAIN_TEXT_OR_EMPTY,
    options: { ...OPTION_LIST, items: POLISH_ITEM },
    whyBlocked: PLAIN_TEXT_OR_EMPTY,
    evidence: { ...TEXT_LIST, items: POLISH_ITEM },
  },
  required: [
    "status",
    "summary",
    "reason",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ],
  additionalProperties: false,
});

export const FINALIZATION_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    status: {
      type: "string",
      enum: [
        "PASS",
        "FAIL",
        "SKILL_MISSING",
        "SKILL_INVALID",
        "BLOCKED",
        "VALIDATION_POLICY_BLOCKED",
        "PRODUCT_DECISION_REQUIRED",
      ],
    },
    skillPath: TEXT,
    summary: SUMMARY,
    issues: { type: "array", maxItems: MAX_ITEMS, items: FINALIZATION_ISSUE },
    requiredChecks: REQUIRED_CHECKS,
    validationInfrastructure: VALIDATION_INFRASTRUCTURE,
    checks: {
      type: "array",
      maxItems: MAX_VALIDATION_ITEMS,
      items: CHECK_RESULT,
    },
    reason: TEXT,
    ...DECISION_PROPERTIES,
  },
  required: [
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
  ],
  additionalProperties: false,
});

export const REVIEW_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    status: {
      type: "string",
      enum: ["APPROVED", "FINDINGS", "PRODUCT_DECISION_REQUIRED"],
    },
    findings: { type: "array", maxItems: MAX_ITEMS, items: REVIEW_FINDING },
    validationChange: {
      type: "string",
      enum: ["UNCHANGED", "ACCEPTED", "REJECTED"],
    },
    validationEvidence: TEXT_LIST,
    finalizationFindingIds: {
      type: "array",
      maxItems: MAX_ITEMS,
      items: { type: "string", pattern: "^R[1-9][0-9]{0,8}$" },
    },
    ...DECISION_PROPERTIES,
  },
  required: [
    "status",
    "findings",
    "validationChange",
    "validationEvidence",
    "finalizationFindingIds",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ],
  additionalProperties: false,
});

export const CANDIDATE_REVIEW_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    status: {
      type: "string",
      enum: ["APPROVED", "FINDINGS", "PRODUCT_DECISION_REQUIRED"],
    },
    findings: { type: "array", maxItems: MAX_ITEMS, items: REVIEW_FINDING },
    ...DECISION_PROPERTIES,
  },
  required: [
    "status",
    "findings",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ],
  additionalProperties: false,
});

export const CHECK_AND_FIX_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    status: {
      type: "string",
      enum: [
        "CHANGED",
        "UNCHANGED",
        "BLOCKED",
        "VALIDATION_POLICY_BLOCKED",
        "PRODUCT_DECISION_REQUIRED",
      ],
    },
    summary: SUMMARY,
    reason: TEXT,
    ...DECISION_PROPERTIES,
  },
  required: [
    "status",
    "summary",
    "reason",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ],
  additionalProperties: false,
});

export const CLEAN_CONFIRM_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    status: {
      type: "string",
      enum: ["CLEAN", "FINDINGS", "PRODUCT_DECISION_REQUIRED"],
    },
    findings: { type: "array", maxItems: MAX_ITEMS, items: REVIEW_FINDING },
    validationChange: {
      type: "string",
      enum: ["UNCHANGED", "ACCEPTED", "REJECTED"],
    },
    validationEvidence: TEXT_LIST,
    finalizationFindingIds: {
      type: "array",
      maxItems: MAX_ITEMS,
      items: { type: "string", pattern: "^R[1-9][0-9]{0,8}$" },
    },
    ...DECISION_PROPERTIES,
  },
  required: [
    "status",
    "findings",
    "validationChange",
    "validationEvidence",
    "finalizationFindingIds",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ],
  additionalProperties: false,
});

export const CANDIDATE_CLEAN_CONFIRM_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    status: {
      type: "string",
      enum: ["CLEAN", "FINDINGS", "PRODUCT_DECISION_REQUIRED"],
    },
    findings: { type: "array", maxItems: MAX_ITEMS, items: REVIEW_FINDING },
    ...DECISION_PROPERTIES,
  },
  required: [
    "status",
    "findings",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ],
  additionalProperties: false,
});

export const FINDING_RESOLUTION_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    status: {
      type: "string",
      enum: [
        "RESOLVED",
        "BLOCKED",
        "VALIDATION_POLICY_BLOCKED",
        "PRODUCT_DECISION_REQUIRED",
      ],
    },
    decisions: {
      type: "array",
      maxItems: MAX_ITEMS,
      items: {
        type: "object",
        properties: {
          id: { type: "string", pattern: "^[FR][1-9][0-9]{0,8}$" },
          decision: { type: "string", enum: ["FIX", "DISPUTE"] },
          reason: NONEMPTY_PLAIN_TEXT,
          evidence: TEXT_LIST,
        },
        required: ["id", "decision", "reason", "evidence"],
        additionalProperties: false,
      },
    },
    reason: TEXT,
    ...DECISION_PROPERTIES,
  },
  required: [
    "status",
    "decisions",
    "reason",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ],
  additionalProperties: false,
});

// Only retired-turn inspection may establish current unfinished repair need.
export const FINDING_RECOVERY_SCHEMA = deepFreeze({
  ...FINDING_RESOLUTION_SCHEMA,
  properties: {
    ...FINDING_RESOLUTION_SCHEMA.properties,
    status: {
      type: "string",
      enum: [...FINDING_RESOLUTION_SCHEMA.properties.status.enum, "UNFINISHED"],
    },
  },
});

export const DISPUTE_RECONSIDERATION_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    status: {
      type: "string",
      enum: ["RESOLVED", "PRODUCT_DECISION_REQUIRED"],
    },
    decisions: {
      type: "array",
      maxItems: MAX_ITEMS,
      items: {
        type: "object",
        properties: {
          id: { type: "string", pattern: "^R[1-9][0-9]{0,8}$" },
          direction: { type: "string", enum: ["WITHDRAW", "UPHOLD"] },
          reason: TEXT,
          evidence: TEXT_LIST,
        },
        required: ["id", "direction", "reason", "evidence"],
        additionalProperties: false,
      },
    },
    ...DECISION_PROPERTIES,
  },
  required: [
    "status",
    "decisions",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ],
  additionalProperties: false,
});

export const FINDING_ARBITRATION_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    direction: {
      type: "string",
      enum: ["WORKER_CORRECT", "REVIEWER_CORRECT", "REQUIREMENT_AMBIGUOUS"],
    },
    rationale: TEXT,
    ...DECISION_PROPERTIES,
  },
  required: [
    "direction",
    "rationale",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ],
  additionalProperties: false,
});

export const STAGNATION_SCHEMA = deepFreeze({
  type: "object",
  properties: {
    direction: {
      type: "string",
      enum: [
        "CONTINUE_FIXES",
        "REWORK_IMPLEMENTATION",
        "RECONSIDER_FINDINGS",
        "PRODUCT_DECISION_REQUIRED",
      ],
    },
    rationale: NONEMPTY_PLAIN_TEXT,
    findingIds: {
      type: "array",
      maxItems: MAX_ITEMS,
      items: { type: "string", pattern: "^R[1-9][0-9]{0,8}$" },
    },
    ...DECISION_PROPERTIES,
  },
  required: [
    "direction",
    "rationale",
    "findingIds",
    "question",
    "options",
    "whyBlocked",
    "evidence",
  ],
  additionalProperties: false,
});
