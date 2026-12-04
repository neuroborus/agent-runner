import { completedStepCount } from "./step-policy.js";
import { executionPolicy } from "./mode-policy.js";
import {
  findingOverrideApplies,
  hasContentFindingOverride,
} from "./replacement-findings.js";
import { validationEvidenceFingerprint } from "./validation-schedule.js";

// These predicates consume normalized state, not provider output. Candidate
// evidence names the inspected content; finalization may format that content
// before the separate terminal confirmation approves the resulting fingerprint.
function hasFingerprint(value) {
  return typeof value === "string" && /^[a-f0-9]{64}$/u.test(value);
}

function candidateEvidenceBound(
  state,
  fingerprint = state.candidateReviewedFingerprint,
) {
  return (
    hasFingerprint(fingerprint) &&
    state.candidateReviewedFingerprint === fingerprint &&
    state.candidateReviewResult?.fingerprint === fingerprint
  );
}

function primaryCleanGatePassed(
  state,
  fingerprint = state.candidateReviewedFingerprint,
) {
  return (
    hasFingerprint(fingerprint) &&
    state.candidateConfirmationFingerprint === fingerprint &&
    (executionPolicy(state.settings).independentReview ||
      state.candidateReviewResult?.status === "APPROVED")
  );
}

function independentCandidateGatePassed(
  state,
  fingerprint = state.candidateReviewedFingerprint,
) {
  if (!candidateEvidenceBound(state, fingerprint)) return false;
  const result = state.candidateReviewResult;
  return (
    result.status === "APPROVED" ||
    (result.status === "FINDINGS" &&
      result.findingIds.length > 0 &&
      result.findingIds.every((id, index) =>
        result.findingFingerprints === undefined
          ? result.legacyOverrideFindingIds?.includes(id)
          : hasContentFindingOverride(
              state,
              id,
              fingerprint,
              result.findingFingerprints[index],
            ),
      ))
  );
}

export function candidateGatePassed(
  state,
  fingerprint = state.candidateReviewedFingerprint,
) {
  const policy = executionPolicy(state.settings);
  return (
    candidateEvidenceBound(state, fingerprint) &&
    (!policy.primaryConvergence ||
      primaryCleanGatePassed(state, fingerprint)) &&
    (!policy.independentReview ||
      independentCandidateGatePassed(state, fingerprint))
  );
}

export function finalizationGatePassed(
  state,
  fingerprint = state.finalizedFingerprint,
) {
  return (
    hasFingerprint(fingerprint) &&
    state.finalizationResult?.status === "PASS" &&
    (state.validationScopeLegacy ||
      state.finalizationResult.step ===
        (state.currentStep ?? completedStepCount(state))) &&
    state.finalizedFingerprint === fingerprint &&
    state.finalizationResult.fingerprint === fingerprint
  );
}

function terminalConfirmationGatePassed(
  state,
  fingerprint = state.finalizedFingerprint,
) {
  if (
    !finalizationGatePassed(state, fingerprint) ||
    state.reviewedFingerprint !== fingerprint ||
    state.reviewResult?.fingerprint !== fingerprint ||
    (!state.validationScopeLegacy &&
      state.reviewResult?.validationTupleFingerprint !==
        validationEvidenceFingerprint(state.finalizationResult)) ||
    state.findings.length !== 0
  )
    return false;
  if (
    executionPolicy(state.settings).terminalConfirmer === "worker" &&
    (state.cleanConfirmationFingerprint !== fingerprint ||
      state.reviewResult.status !== "APPROVED")
  )
    return false;
  const { findingReview } = state.reviewResult;
  if (findingReview == null)
    return (
      state.reviewResult.status === "APPROVED" &&
      state.reviewResult.validationChange !== "REJECTED"
    );
  if (findingReview.legacy === true) {
    if (state.reviewResult.validationChange !== "REJECTED") return true;
    // Replay preserves this accepted predecessor result under its ID-based
    // contract, including any grants subsequently scoped during migration.
    return (
      state.previousFindings.length > 0 &&
      state.previousFindings.every(({ id }) =>
        state.findingOverrides.some(
          (entry) =>
            entry.findingId === id && entry.fingerprint === fingerprint,
        ),
      )
    );
  }
  return (
    findingReview.findings.length > 0 &&
    findingReview.findings.every((finding) =>
      findingOverrideApplies(
        state,
        finding,
        fingerprint,
        findingReview.finalizationFindingIds.includes(finding.id),
      ),
    )
  );
}

export function stepGatePassed(
  state,
  fingerprint = state.finalizedFingerprint,
) {
  return (
    candidateGatePassed(state) &&
    terminalConfirmationGatePassed(state, fingerprint) &&
    state.pendingDisputes.length === 0 &&
    state.reviewReconsideration.length === 0
  );
}

export const commitGatePassed = stepGatePassed;

export function clearedConfirmationGate() {
  return {
    confirmationCorrection: null,
    pendingConfirmationCorrection: null,
    cleanConfirmationFingerprint: null,
    reviewResult: null,
    reviewedFingerprint: null,
  };
}

export function clearedTerminalGate() {
  return {
    ...clearedConfirmationGate(),
    finalizationResult: null,
    finalizedFingerprint: null,
  };
}

function clearedCandidateGate() {
  return {
    reviewCorrection: null,
    pendingReviewCorrection: null,
    candidateReviewResult: null,
    candidateReviewedFingerprint: null,
    candidateConfirmationFingerprint: null,
    candidateMigrationPending: false,
    primaryFindings: [],
  };
}

export function clearedCandidateAndTerminalGate() {
  return {
    ...clearedCandidateGate(),
    ...clearedTerminalGate(),
    lazyCorrections: [],
    pendingLazyCorrection: null,
  };
}

export function clearedCandidateAndConfirmationGate(current) {
  const retainFinalization = finalizationGatePassed(current);
  // Unchanged resolutions must reconverge, but may reuse passing finalization
  // after the live content and infrastructure fingerprints are checked again.
  // Keep the lazy correction ledger: no new mutation resets its bounded scope.
  return {
    ...clearedCandidateGate(),
    ...clearedConfirmationGate(),
    finalizationResult: retainFinalization ? current.finalizationResult : null,
    finalizedFingerprint: retainFinalization
      ? current.finalizedFingerprint
      : null,
  };
}

export function clearedGateAfterResolvedFindings(current) {
  return finalizationGatePassed(current)
    ? clearedCandidateAndConfirmationGate(current)
    : clearedCandidateAndTerminalGate();
}
