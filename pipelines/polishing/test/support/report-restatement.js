import { polishingCompleted } from "./runtime.js";

export const REJECTED_POLISH_REPORT_DIAGNOSTIC = Object.freeze({
  field: "evidence",
  constraint: "empty-array",
});
export const REJECTED_POLISH_REPORT_CONTEXT = Object.freeze({
  role: "worker",
  phase: "polishing",
  contract: "polishing",
  ...REJECTED_POLISH_REPORT_DIAGNOSTIC,
});
export const REJECTED_POLISH_REPORT_FAILURE = Object.freeze({
  reason: "internal_failure",
  code: "ERR_INVALID_POLISHING_OUTPUT",
  diagnostic: REJECTED_POLISH_REPORT_CONTEXT,
});
export const CONFIGURATION_REFUSAL_MARKER = Object.freeze({
  actor: "runner",
  phase: "configuration",
  kind: "refused-during-custody",
  message:
    "Project configuration changed while execution custody was unresolved.",
});

export const invalidPolishCompletion = () => ({
  ...polishingCompleted(),
  evidence: ["Completion detail placed in the wrong field."],
});
export const unconfirmedReportReceipt = () =>
  Object.assign(new Error("Receipt unconfirmed."), {
    code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
  });
