import { isDeepStrictEqual } from "node:util";

import {
  createContentFindingOverride,
  createFinalizationFindingOverride,
  findingPayloadFingerprint,
  isScopedFindingOverride,
} from "./replacement-findings.js";
import { executionPolicy } from "./mode-policy.js";
import { normalizeReviewFindings } from "./workflow-contract.js";

const sameOverride = (left, right) =>
  left.findingId === right.findingId && left.fingerprint === right.fingerprint;
const acceptedRevision = (state) =>
  state.effectivePlanRevisions?.revisions.findLast(({ accepted }) => accepted);

function carryAccountingProof(before, after, grant, retained, mayCopy) {
  const priorAccounting = before.replacementExecution?.findingAccounting ?? [];
  return (after.replacementExecution?.findingAccounting ?? [])
    .filter(
      (entry) =>
        entry.id === grant.findingId &&
        entry.findingOverrides.some((override) =>
          sameOverride(grant, override),
        ) &&
        (retained.includes(entry.fingerprint) ||
          (mayCopy &&
            !priorAccounting.some(
              (prior) =>
                prior.id === entry.id &&
                prior.fingerprint === entry.fingerprint &&
                prior.findingOverrides.some((override) =>
                  sameOverride(grant, override),
                ),
            ))),
    )
    .map(({ fingerprint }) => fingerprint);
}

function restoresAccountingGrant(state, revision, receipt, accounting) {
  if (accounting.length === 0) return false;
  // Match the predecessor's payload precedence when it projected the ledger.
  const finding =
    state.findings.find(({ id }) => id === receipt.findingId) ??
    state.primaryFindings.find(({ id }) => id === receipt.findingId) ??
    state.previousFindings.find(({ id }) => id === receipt.findingId);
  if (finding === undefined) return false;
  const findingFingerprint = findingPayloadFingerprint(finding);
  return (
    accounting.includes(findingFingerprint) &&
    (receipt.contentFindingFingerprint === undefined ||
      receipt.contentFindingFingerprint === findingFingerprint) &&
    revision?.findingOwners.some(
      ({ id, fingerprint, steps }) =>
        id === finding.id &&
        fingerprint === findingFingerprint &&
        steps.includes(state.currentStep),
    )
  );
}

// Old checkpoints stored both kinds of overrides as ID and content pairs.
// The journaled disposition identifies the removed payload and its scope.
// Track both the live grant and copies in finding accounting.
export function certifyLegacyFindingOverrides(previous, next, activity, proof) {
  const before = previous.pipelineState;
  const after = next.pipelineState;
  if (next.pipelineStateVersion >= 50) return null;

  const revision = acceptedRevision(after);
  const sameScope =
    before.currentStep === after.currentStep &&
    acceptedRevision(before)?.fingerprint === revision?.fingerprint;
  const overrides = after.findingOverrides ?? [];
  const priorOverrides = before.findingOverrides ?? [];
  const grantsOverride =
    activity?.actor === "runner" && activity.kind === "finding-overridden";
  const retained = (proof ?? [])
    .map(({ receipt, accounting, working }) => {
      const saved = carryAccountingProof(
        before,
        after,
        receipt,
        accounting,
        working,
      );
      const restored =
        !grantsOverride &&
        (!sameScope ||
          !priorOverrides.some((entry) => sameOverride(receipt, entry))) &&
        restoresAccountingGrant(after, revision, receipt, saved);
      return {
        receipt,
        working:
          ((working && sameScope) || restored) &&
          overrides.some((override) => sameOverride(receipt, override)),
        accounting: saved,
      };
    })
    .filter(({ working, accounting }) => working || accounting.length > 0);
  const existing = retained.length === 0 ? null : retained;
  const reason = previous.pause?.reason;
  if (
    !sameScope ||
    !grantsOverride ||
    activity.phase !==
      (reason === "finalization_evidence_rejected"
        ? "finalization"
        : "resolution") ||
    before.workflowState !== "WAITING_FOR_USER" ||
    before.currentStep == null ||
    previous.activeTurn !== null ||
    next.activeTurn !== null ||
    before.pendingEdit !== null ||
    !executionPolicy(before.settings).independentReview ||
    ![
      "fix_limit_reached",
      "no_progress",
      "dispute_limit_reached",
      "finalization_evidence_rejected",
    ].includes(reason)
  )
    return existing;

  const added = overrides.filter(
    (entry) => !priorOverrides.some((prior) => sameOverride(entry, prior)),
  );
  const [grant] = added;
  if (added.length !== 1 || isScopedFindingOverride(grant)) return existing;
  const feedback = before.finalizationRecovery?.feedback;
  const content =
    reason === "finalization_evidence_rejected"
      ? undefined
      : before.findings.find(({ id }) => id === grant.findingId);
  let finding;
  let createReceipt;
  if (content !== undefined) {
    const fingerprint =
      feedback?.contentFingerprint ??
      before.reviewedFingerprint ??
      before.candidateReviewedFingerprint ??
      (before.finalizationResult?.status === "PASS"
        ? before.finalizedFingerprint
        : null);
    if (
      grant.fingerprint !== fingerprint ||
      !isDeepStrictEqual(
        after.findings,
        before.findings.filter(({ id }) => id !== content.id),
      ) ||
      !isDeepStrictEqual(
        after.pendingDisputes ?? [],
        (before.pendingDisputes ?? []).filter(
          ({ findingId }) => findingId !== content.id,
        ),
      )
    )
      return existing;
    finding = content;
    createReceipt = createContentFindingOverride;
  } else {
    finding = feedback?.findings.find(({ id }) => id === grant.findingId);
    if (
      finding === undefined ||
      !before.finalizationRecovery.required ||
      !feedback.finalizationFindingIds.includes(finding.id) ||
      before.findings.some(({ id }) => id === finding.id) ||
      grant.fingerprint !== feedback.contentFingerprint ||
      !isDeepStrictEqual(after.finalizationRecovery?.feedback, {
        ...feedback,
        findings: feedback.findings.filter(({ id }) => id !== finding.id),
        finalizationFindingIds: feedback.finalizationFindingIds.filter(
          (id) => id !== finding.id,
        ),
      })
    )
      return existing;
    createReceipt = createFinalizationFindingOverride;
  }

  const [normalized] = normalizeReviewFindings([finding]);
  if (!isDeepStrictEqual(normalized, finding)) return existing;

  return [
    ...retained,
    {
      receipt: createReceipt(normalized, grant.fingerprint),
      working: true,
      accounting: carryAccountingProof(before, after, grant, [], true),
    },
  ];
}

export function bindLegacyFindingOverrides(previous, migrated, version, proof) {
  if (previous.pipelineStateVersion >= 50 || version < 50 || proof == null)
    return migrated;

  const findingOverrides = migrated.findingOverrides.map((entry) => {
    const accepted = proof.find(
      ({ receipt, working }) => working && sameOverride(receipt, entry),
    );
    if (!accepted || isScopedFindingOverride(entry)) return entry;
    return accepted.receipt;
  });
  return {
    ...migrated,
    findingOverrides,
    replacementExecution: {
      ...migrated.replacementExecution,
      findingAccounting: migrated.replacementExecution.findingAccounting.map(
        (entry) => ({
          ...entry,
          findingOverrides: entry.findingOverrides.flatMap((override) => {
            const accepted = proof.find(
              ({ receipt, accounting }) =>
                sameOverride(receipt, override) &&
                accounting.includes(entry.fingerprint),
            );
            if (!accepted) return [override];
            // The predecessor could copy its ID-only grant to a different
            // same-ID payload. Carry it only under the journal-proven version.
            return accepted.receipt.contentFindingFingerprint ===
              entry.fingerprint
              ? [accepted.receipt]
              : [];
          }),
        }),
      ),
    },
  };
}

export function migrateLegacyFindingReviews(state) {
  const { candidateReviewResult: candidate, reviewResult } = state;
  const legacyOverrideFindingIds =
    candidate?.status === "FINDINGS"
      ? candidate.findingIds.filter((findingId) =>
          state.findingOverrides.some(
            (grant) =>
              grant.findingId === findingId &&
              grant.fingerprint === candidate.fingerprint,
          ),
        )
      : [];
  const legacyTerminal = reviewResult?.status === "FINDINGS";
  if (!legacyTerminal && legacyOverrideFindingIds.length === 0) return state;
  return {
    ...state,
    ...(legacyOverrideFindingIds.length > 0
      ? { candidateReviewResult: { ...candidate, legacyOverrideFindingIds } }
      : {}),
    ...(legacyTerminal
      ? { reviewResult: { ...reviewResult, findingReview: { legacy: true } } }
      : {}),
  };
}
