import { join } from "node:path";

import { CORRECTION_STATES } from "./correction-feedback.js";
import {
  auditDiagnostic,
  diagnosticIssues,
  MAX_AUDIT_DIAGNOSTICS,
} from "./diagnostics.js";
import { projectAuditReport, REPORT_FILENAME } from "./publication-contract.js";
import {
  AUDIT_IDENTITY_CONFLICT,
  AUDIT_SNAPSHOT_RACE_CODE,
  isAuditIdentityConflict,
  isAuditRaceStop,
} from "./verification-contract.js";

const RESUMABLE = Object.freeze([
  "clarification_append_interrupted",
  "audit_scope_blocked",
  "discovery_interrupted",
  "invalid_discovery",
  "discovery_incomplete",
  "invalid_recheck",
  "recheck_incomplete",
  "authentication_required",
  "output_exhausted",
  "backend_unavailable",
]);
const EXPLANATIONS = Object.freeze({
  clarification_append_interrupted:
    "Clarification append was interrupted; resume verifies the saved intent before publishing the question request.",
  audit_scope_blocked: "Audit scope cannot yet be resolved.",
  discovery_interrupted:
    "Discovery was interrupted; resume preserves its charged pass.",
  invalid_discovery: "Discovery returned invalid structured content.",
  discovery_incomplete: "Discovery is incomplete.",
  invalid_recheck: "Finding verification returned invalid structured content.",
  recheck_incomplete: "Finding verification is incomplete.",
  authentication_required: "Authenticate the selected provider, then resume.",
  output_exhausted:
    "The provider exhausted its response output. Explicit resume reconstructs the same audit checkpoint in fresh native context, preserving finding verification and consumed budgets.",
  backend_unavailable: "The selected provider is temporarily unavailable.",
  clarification_answers_required:
    "Material clarification answers are required.",
  proactive_clarification:
    "Optional clarification input may be supplied before agent work begins.",
  clarification_limit_reached:
    "The bounded clarification question limit was reached.",
  discovery_limit_reached: "The run-wide discovery pass limit was reached.",
  finding_recheck_limit_reached:
    "The run-wide finding recheck limit was reached.",
  audit_reviewer_required:
    "This legacy run has no frozen finding Reviewer; start a new independent audit.",
  audit_report_changed:
    "The published audit report changed; preserve it and start a new audit.",
  audit_report_rendering_changed:
    "The current runtime cannot reproduce the saved audit report rendering; preserve audit.md and any remaining .audit.md.tmp, then start a new audit.",
  audit_report_temporary_conflict:
    "Audit report temporary custody cannot be verified; preserve audit.md and any remaining .audit.md.tmp, then start a new audit.",
  audit_report_binding_required:
    "This legacy run has no frozen report artifact bindings; start a new audit.",
  [AUDIT_IDENTITY_CONFLICT]:
    "A saved discovery hypothesis shares a finding ID after the combined discovery gate closed. Preserve the original report and start a fresh audit in a separate task directory.",
  input_changed:
    "Frozen task or clarification content changed; start a new audit.",
  workspace_changed:
    "Frozen workspace content or controls changed; start a new audit.",
  project_configuration_changed:
    "Frozen project configuration changed; start a new audit.",
  operator_paused: "The operator paused this audit.",
  operator_canceled: "The operator canceled this audit.",
  internal_failure: "Audit failed.",
});

const RACE_REFUSAL =
  "A workspace snapshot race prevented a valid snapshot; this audit cannot resume.";
const RACE_OUTCOMES = Object.freeze({
  "adapter-before-invocation":
    "The pre-invocation capture failed, so no turn result exists.",
  "audit-pre-turn-baseline":
    "The pre-turn baseline check failed, so a new invocation was blocked.",
  "audit-post-turn-baseline":
    "The post-turn baseline check failed, so nothing was accepted.",
});
const TURN_OUTCOMES = Object.freeze({
  completed:
    "The post-turn capture failed, so the completed response was discarded and not accepted.",
  failed:
    "The post-turn capture failed, and the turn ended without an accepted response.",
});

function retainedPause(run) {
  return ["operator_paused", "operator_canceled"].includes(run.pause?.reason)
    ? (run.pause.operatorResume?.pause ?? null)
    : run.pause;
}

// Static text only; every diagnostic value is shown or marked unavailable.
function raceDiagnosis(run, pause) {
  const race = pause.auditSnapshotRace;
  if (race === undefined)
    return {
      explanation:
        "A workspace snapshot race prevented a valid snapshot. Its cause is unknown.",
      evidence: [],
    };
  const outcome =
    race.checkpoint === "adapter-after-read-only"
      ? (TURN_OUTCOMES[race.turnResult] ??
        "The post-turn capture failed, and no response was accepted.")
      : RACE_OUTCOMES[race.checkpoint];
  const retention =
    run.pipelineState.publication?.published == null
      ? ""
      : " The published audit report, its receipt and bindings are retained.";
  return {
    explanation: `A workspace snapshot race prevented a valid snapshot. ${outcome}${retention} This audit cannot resume.`,
    evidence: [
      `Snapshot guard ${race.guard}. Checkpoint ${race.checkpoint}.`,
      `Workspace guard ${race.workspaceGuard ?? "unavailable"}. Scope ${race.scopes?.join(",") ?? "unavailable"}.`,
      ...(race.checkpoint === "adapter-after-read-only"
        ? [`Turn result ${race.turnResult ?? "unavailable"}.`]
        : []),
    ],
  };
}

export function validateResumeAction(run, action) {
  if (run.pause?.reason === "audit_report_rendering_changed")
    throw new Error(
      "The saved audit report rendering cannot be reproduced; this audit cannot resume.",
    );
  if (run.pause?.reason === "audit_report_temporary_conflict")
    throw new Error(
      "Audit report temporary custody cannot be verified; this audit cannot resume.",
    );
  if (isAuditRaceStop(retainedPause(run))) throw new Error(RACE_REFUSAL);
  if (isAuditIdentityConflict(retainedPause(run)))
    throw new Error(EXPLANATIONS[AUDIT_IDENTITY_CONFLICT]);
  if (
    [
      "input_changed",
      "workspace_changed",
      "project_configuration_changed",
      "audit_report_changed",
      "audit_report_binding_required",
    ].includes(run.pause?.reason)
  )
    throw new Error("Changed frozen audit inputs cannot resume.");
  if (
    action !== null ||
    run.pipelineState.workflowState !== "WAITING_FOR_USER" ||
    (!run.pipelineState.pendingEdit &&
      !RESUMABLE.includes(run.pause?.reason) &&
      run.pause?.reason !== "operator_paused")
  )
    throw new Error("Resume action is not valid for this paused audit.");
}

export const auditProjections = Object.freeze({
  clarification: (run) =>
    Object.freeze({
      path: join(run.taskPath, "clarifications.md"),
      hash: run.hashes?.clarifications ?? null,
    }),
  pause(run) {
    if (!run.pause) return null;
    const known = Object.hasOwn(EXPLANATIONS, run.pause.reason);
    let resumable = false;
    try {
      validateResumeAction(run, null);
      resumable = true;
    } catch {}
    const pendingRequest =
      run.pipelineState.workflowState === "WAITING_FOR_USER" &&
      run.pause.inputRequest !== undefined &&
      run.pause.inputResponse === undefined;
    const feedback = run.pipelineState.correctionFeedback;
    const correcting =
      ["invalid_discovery", "invalid_recheck"].includes(run.pause.reason) &&
      feedback != null &&
      CORRECTION_STATES[feedback.phase] === run.pause.resumeState;
    const blocker = retainedPause(run);
    if (isAuditIdentityConflict(blocker))
      return Object.freeze({
        reason: run.pause.reason,
        code: null,
        explanation: EXPLANATIONS[run.pause.reason],
        evidence: Object.freeze(
          blocker === run.pause
            ? []
            : [`Retained blocker: ${EXPLANATIONS[AUDIT_IDENTITY_CONFLICT]}`],
        ),
        resumeState: null,
        nextActions: Object.freeze([
          Object.freeze({
            type: "start-new-run",
            requirement: "separate-task-directory",
          }),
        ]),
      });
    const racePause = isAuditRaceStop(blocker)
      ? blocker
      : run.pipelineState.workflowState === "FAILED" &&
          run.pause.reason === "internal_failure" &&
          run.pause.code === AUDIT_SNAPSHOT_RACE_CODE
        ? run.pause
        : null;
    const race = racePause === null ? null : raceDiagnosis(run, racePause);
    const retained = racePause !== null && racePause !== run.pause;
    const diagnosticClass =
      run.pipelineState.workflowState === "FAILED" &&
      run.pause.reason === "internal_failure" &&
      typeof run.pause.diagnosticClass === "string" &&
      /^[a-z][a-z0-9_]{0,63}$/u.test(run.pause.diagnosticClass)
        ? run.pause.diagnosticClass
        : null;
    return Object.freeze({
      reason: known ? run.pause.reason : "unknown_pause",
      code:
        known && /^[A-Z0-9_]{1,64}$/u.test(run.pause.code ?? "")
          ? run.pause.code
          : null,
      explanation: correcting
        ? "Audit structured content was rejected. Resume requests a complete corrected result within the remaining pass budget."
        : race !== null && !retained
          ? race.explanation
          : diagnosticClass === "isolation_workspace_policy"
            ? "The provider could not enforce the declared workspace policy. Preserve this failed audit and resolve provider/workspace compatibility before a separately authorized new audit."
            : (EXPLANATIONS[run.pause.reason] ??
              "No public diagnostic is available."),
      evidence: Object.freeze(
        race !== null
          ? retained
            ? [`Retained blocker: ${race.explanation}`, ...race.evidence]
            : race.evidence
          : correcting
            ? feedback.diagnostics
                .slice(0, MAX_AUDIT_DIAGNOSTICS)
                .map((entry) => {
                  const diagnostic = auditDiagnostic(entry.field, entry.code);
                  return `${CORRECTION_STATES[feedback.phase]}: [${diagnostic.code}] ${diagnosticIssues(diagnostic)[0]}`;
                })
            : diagnosticClass === null
              ? []
              : [`Adapter diagnostic: ${diagnosticClass}.`],
      ),
      resumeState: resumable ? (run.pause.resumeState ?? null) : null,
      nextActions: Object.freeze(
        pendingRequest
          ? [
              Object.freeze({
                type: "respond",
                requestId: run.pause.inputRequest.id,
              }),
            ]
          : resumable && run.pause.inputResponse === undefined
            ? [Object.freeze({ type: "resume", action: null })]
            : [],
      ),
    });
  },
  status(run) {
    const state = run.pipelineState;
    const projected = state.report === null ? null : projectAuditReport(state);
    return Object.freeze({
      currentStep: null,
      planPath: null,
      findings: Object.freeze([]),
      completedCommits: Object.freeze([]),
      stagnationDirection: null,
      finalizedFingerprint: null,
      reviewedFingerprint: null,
      auditSource: Object.freeze({
        sourceScope: state.settings.sourceScope ?? "directory",
        excludePaths: Object.freeze([...(state.settings.excludePaths ?? [])]),
        selectionFingerprint:
          (run.workspacePreparation ?? run.workspace)?.sourceSelection
            ?.fingerprint ?? null,
      }),
      auditReport: Object.freeze({
        path: join(run.taskPath, REPORT_FILENAME),
        status:
          state.publication.published === null
            ? "unpublished"
            : state.workflowState === "DONE"
              ? "complete"
              : "in-progress",
        contentHash: state.publication.published?.contentHash ?? null,
        confirmedFindings: projected?.report.findings.length ?? 0,
        pendingCandidates: projected?.pending.length ?? 0,
        discoveryPasses: state.history.length,
        findingRecheckPasses: state.recheckHistory.length,
      }),
    });
  },
});
