import { join } from "node:path";
import { initCorrectiveFeedback } from "./rejection.js";
import {
  assertInspectionFailure,
  inspectionFailureExplanation,
} from "./inspection-failure.js";

const RESUMABLE = [
  "operator_paused",
  "provider_interrupted",
  "invalid_result",
  "authentication_required",
  "output_exhausted",
  "init_inspection_failed",
];
const INPUT_CHECKPOINTS = [
  "clarification_required",
  "placement_conflict",
  "product_decision_required",
];
const EXPLANATIONS = Object.freeze({
  setup_blocked: "Setup cannot proceed with the inspected requirements.",
  revision_limit:
    "The setup revision budget is exhausted; unresolved findings remain.",
  clarification_limit: "The bounded setup clarification limit was reached.",
  clarification_required: "Material setup clarification answers are required.",
  placement_conflict:
    "Competing setups require an explicit placement or configuration selector.",
  product_decision_required:
    "An unresolved material product decision prevents setup from continuing.",
  proactive_clarification:
    "Optional setup context may be supplied before work begins.",
  provider_interrupted:
    "The provider was interrupted; resume the saved setup checkpoint.",
  invalid_result: "The provider returned invalid structured setup content.",
  authentication_required: "Authenticate the selected provider, then resume.",
  output_exhausted:
    "The provider exhausted its response output; resume the saved checkpoint.",
  operator_paused: "The operator paused setup at its saved checkpoint.",
  operator_canceled:
    "The operator canceled setup; prepared resources are preserved.",
  workspace_changed:
    "Frozen setup inputs or workspace controls changed; preserve the setup and start a new run.",
  project_configuration_changed:
    "The active run configuration changed; preserve the setup and start a new run.",
  internal_failure:
    "The provider turn failed. Preserve this failed init and any prepared resources; review the supported diagnosis and resolve established prerequisites before a separately authorized new init run. Missing failure classification remains unknown.",
});
const UNATTRIBUTED_RULE =
  "Outside an answer slot, use the Context section before the question rounds. A new value counts only when every eligible selector line of that kind agrees on it and, if the lines before the window were mixed or already used that value, there are more of them than before. A configuration path must be canonical and absolute.";
const SELECTOR_GUIDANCE = Object.freeze({
  "clarification-answers": `A placement or configuration selector was not attributable to operator input in its authorized window, or names a non-canonical configuration path, so the selection was retained. Write the exact selector line in the fresh answer slot, then close the window. ${UNATTRIBUTED_RULE}`,
  "proactive-clarification": `A placement or configuration selector was not attributable to operator input in its authorized window, or names a non-canonical configuration path, so the selection was retained. This window has no answer slot. ${UNATTRIBUTED_RULE} Then close the window.`,
  explicit_conflict:
    "A placement or configuration selector conflicts with the explicit CLI/MCP placement or configuration input, so the selection was retained. Remove or match the conflicting selector line, then close the window.",
});

// Fixed correction guidance for the window that the operator can still use.
export function initSelectorGuidance(correction) {
  return correction.reason === "explicit_conflict"
    ? SELECTOR_GUIDANCE.explicit_conflict
    : SELECTOR_GUIDANCE[correction.action];
}
export const INIT_SHORTENING_GUIDANCE =
  "The clarification transcript cannot fit the next question presentation. Shorten text outside the latest round in the authorized editor window, keep the file valid, then resume; structured responses are unavailable until it fits.";
const CLARIFICATION_DRIFT =
  "The clarification transcript differs from the submitted response; the response and authorization are preserved. Preserve the setup and start a new run.";

// Structured responses require verified fresh slots. Unbound legacy answer
// windows and shortening windows accept only an authorized editor close.
export function initStructuredInput(run) {
  const state = run.pipelineState;
  const edit = state.pendingEdit;
  if (edit === null || edit.action === "transcript-shortening") return null;
  if (edit.action !== "clarification-answers") return { answerRound: null };
  return state.answerRound === null
    ? null
    : { answerRound: { ...state.answerRound, questions: state.questions } };
}

export function validateResumeAction(run, action) {
  if (
    run.pause?.reason === "init_inspection_failed" &&
    assertInspectionFailure(run.pause, run.pipelineState).constraint !==
      "inspection_unavailable"
  )
    throw new Error(
      "Preserve existing work, correct the prerequisite outside this run, then start a fresh init run.",
    );
  // Legacy placement exhaustion kept its input reason beneath this root blocker.
  if (
    [
      "workspace_changed",
      "project_configuration_changed",
      "clarification_limit",
    ].includes(run.pause?.reason) ||
    action !== null ||
    run.pipelineState.workflowState !== "WAITING_FOR_USER" ||
    (!run.pipelineState.pendingEdit &&
      !INPUT_CHECKPOINTS.includes(run.pipelineState.pauseReason) &&
      (run.pipelineState.selectorCorrection ?? null) === null &&
      !RESUMABLE.includes(run.pause?.reason))
  )
    throw new Error(
      "This init checkpoint cannot resume; preserve the setup and inspect its blocker.",
    );
}
const findings = (state) =>
  state.findings.slice(0, 256).map((summary, index) => ({
    id: `init-${index + 1}`,
    summary: summary.slice(0, 4_000),
  }));
export const initProjections = Object.freeze({
  clarification: (run) => ({
    path: join(run.taskPath, "clarifications.md"),
    hash: run.pipelineState.transcriptHash,
  }),
  pause(run) {
    if (!run.pause) return null;
    let resumable = false;
    try {
      validateResumeAction(run, null);
      resumable = true;
    } catch {}
    const state = run.pipelineState;
    const feedback =
      run.pause.reason === "invalid_result"
        ? initCorrectiveFeedback(state)
        : null;
    return {
      reason: run.pause.reason,
      code:
        feedback?.code ??
        (/^[A-Z0-9_]{1,64}$/u.test(run.pause.code ?? "")
          ? run.pause.code
          : null),
      ...(feedback === null ? {} : { correctiveFeedback: feedback }),
      ...(run.pause.reason === "init_inspection_failed"
        ? { inspectionFailure: { ...assertInspectionFailure(run.pause) } }
        : {}),
      explanation:
        feedback?.explanation ??
        (run.pause.reason === "init_inspection_failed"
          ? inspectionFailureExplanation(run.pause)
          : run.pause.reason === "workspace_changed" &&
              run.pause.code === "ERR_CLARIFICATIONS_CHANGED"
            ? CLARIFICATION_DRIFT
            : state.pendingEdit?.action === "transcript-shortening"
              ? INIT_SHORTENING_GUIDANCE
              : run.pause.reason === "selector_correction"
                ? state.selectorCorrection === null
                  ? undefined
                  : initSelectorGuidance(state.selectorCorrection)
                : EXPLANATIONS[run.pause.reason]) ??
        "Init is paused at its saved setup checkpoint.",
      evidence:
        run.pause.reason === "internal_failure"
          ? run.pause.diagnosticClass === undefined
            ? []
            : [`Adapter diagnostic: ${run.pause.diagnosticClass}.`]
          : run.pause.reason === "init_inspection_failed"
            ? []
            : (state.productDecision?.evidence ??
              findings(state).map(({ summary }) => summary)),
      resumeState: resumable ? (run.pause.resumeState ?? null) : null,
      nextActions:
        !resumable ||
        (run.pause.inputResponse !== undefined &&
          run.pause.reason !== "init_inspection_failed")
          ? []
          : run.pause.reason === "init_inspection_failed"
            ? [{ type: "resume", action: null }]
            : state.pendingEdit &&
                run.pause.inputRequest?.id === state.pendingEdit.id &&
                initStructuredInput(run) !== null
              ? [{ type: "respond", requestId: state.pendingEdit.id }]
              : [{ type: "resume", action: null }],
    };
  },
  status(run) {
    return {
      currentStep: null,
      planPath: null,
      findings: findings(run.pipelineState),
      completedCommits: [],
      stagnationDirection: null,
      finalizedFingerprint: null,
      reviewedFingerprint: null,
      setup: run.pipelineState.completion,
    };
  },
});
