import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";

import { completedStepCount } from "./step-policy.js";

export const findingPayloadFingerprint = (finding) =>
  createHash("sha256").update(JSON.stringify(finding)).digest("hex");
const key = (id, fingerprint) => `${id}:${fingerprint}`;
const overrideKey = ({ findingId, fingerprint, contentFindingFingerprint }) =>
  `${key(findingId, fingerprint)}:${contentFindingFingerprint ?? ""}`;
const findingId = (entry) =>
  typeof entry === "string" ? entry : entry.findingId;
export const isFinalizationFindingOverride = (entry) =>
  Object.hasOwn(entry, "findingFingerprint");
export const isScopedFindingOverride = (entry) =>
  isFinalizationFindingOverride(entry) ||
  Object.hasOwn(entry, "contentFindingFingerprint");
export const MAX_FINDING_OVERRIDES = 32;
export const MAX_WORKING_FINDING_DECISIONS = 32;
// Candidate and terminal review can each report a full batch on the same content.
export const MAX_RETAINED_FINDING_OVERRIDES = 2 * MAX_FINDING_OVERRIDES;
const belongsToFinding = (field, entry, id, fingerprint) =>
  findingId(entry) === id &&
  (field !== "findingOverrides" ||
    (!isFinalizationFindingOverride(entry) &&
      (fingerprint === undefined ||
        entry.contentFindingFingerprint === undefined ||
        entry.contentFindingFingerprint === fingerprint)));
const requestFields = ["pendingDisputes", "reviewReconsideration"];
const shouldSuspendRequests = (state) =>
  state.workflowState === "IMPLEMENT" || state.compatibilityCheckRequired;
const isPrimaryConvergence = (state) =>
  ["CHECK_AND_FIX", "CLEAN_CONFIRM"].includes(state.workflowState);
const canRestoreReconsideration = (state) =>
  state.workflowState === "REVIEW" || isPrimaryConvergence(state);
const fields = [
  "pendingDisputes",
  "disputeCounts",
  "disputeHistory",
  "findingArbitrations",
  "sameFindingRounds",
  "findingOverrides",
  "reviewReconsideration",
];
const localDecisionFields = [
  "disputeCounts",
  "disputeHistory",
  "findingArbitrations",
  "sameFindingRounds",
];
const findingStep = (state) => state.currentStep ?? completedStepCount(state);
const revisionFingerprint = (state) =>
  state.effectivePlanRevisions.revisions.findLast(({ accepted }) => accepted)
    ?.fingerprint ?? null;

export function findingHistoryScope(state) {
  return {
    step: findingStep(state),
    revisionFingerprint: revisionFingerprint(state),
  };
}

function findingHistory(state) {
  const history = state.findingHistory;
  return history &&
    history.step === findingStep(state) &&
    history.revisionFingerprint === revisionFingerprint(state)
    ? history
    : null;
}

function retainContentGrants(
  state,
  history,
  proposed,
  gateKeys,
  contentFingerprint,
) {
  const working = new Set(state.findingOverrides.map(overrideKey));
  const active = new Set([
    contentFingerprint,
    state.candidateReviewedFingerprint,
    state.finalizedFingerprint,
  ]);
  const grants = new Map(
    [...(history?.overrides ?? []), ...proposed]
      .filter(
        (entry) =>
          entry.contentFindingFingerprint &&
          active.has(entry.fingerprint) &&
          !working.has(overrideKey(entry)),
      )
      .map((entry) => [overrideKey(entry), entry]),
  );
  const ordered = [...grants.values()].reverse();
  const preferred = new Set([
    ...ordered.filter((entry) => gateKeys.has(overrideKey(entry))),
    ...ordered,
  ]);
  const retained = new Set(
    [...preferred].slice(0, MAX_RETAINED_FINDING_OVERRIDES),
  );
  return [...grants.values()].filter((entry) => retained.has(entry));
}

function ownedVersion(state, id, fingerprint, step = state.currentStep) {
  const revision = state.effectivePlanRevisions.revisions.findLast(
    (entry) => entry.accepted,
  );
  return revision?.findingOwners.some(
    (owner) =>
      owner.id === id &&
      owner.fingerprint === fingerprint &&
      owner.steps.includes(step),
  )
    ? { revision: revision.number, id, fingerprint }
    : null;
}

function reviewFindings(state) {
  return [
    ...new Map(
      [...state.previousFindings, ...state.findings].map((finding) => [
        finding.id,
        finding,
      ]),
    ).values(),
  ];
}

function latestReviewedDispute(working, saved) {
  return (working?.attempt ?? 0) > (saved?.attempt ?? 0) ? working : saved;
}

export function historicalFindingDecisionsMatch(previous, next, reset = false) {
  const state = next.pipelineState;
  const decisions = state.findingHistory?.decisions ?? [];
  if (!previous || reset) return decisions.length === 0;
  const prior = previous.pipelineState;
  const priorDecisions = prior.findingHistory?.decisions ?? [];
  if (isDeepStrictEqual(decisions, priorDecisions)) return true;
  const proposed = new Map(
    decisions.map((entry) => [key(entry.id, entry.fingerprint), entry]),
  );
  for (const entry of priorDecisions) {
    const updated = proposed.get(key(entry.id, entry.fingerprint));
    if (!updated) return false;
    const review = entry.disputeHistory.at(-1);
    const nextReview = updated.disputeHistory.at(-1);
    if (
      (review &&
        !isDeepStrictEqual(review, nextReview) &&
        !(nextReview?.attempt > review.attempt)) ||
      entry.findingArbitrations.some(
        (arbitration) =>
          !updated.findingArbitrations.some((candidate) =>
            isDeepStrictEqual(candidate, arbitration),
          ),
      )
    )
      return false;
  }
  const saved = new Map(
    priorDecisions.map((entry) => [key(entry.id, entry.fingerprint), entry]),
  );
  const fingerprints = (checkpoint) =>
    new Map(
      reviewFindings(checkpoint).map((finding) => [
        finding.id,
        findingPayloadFingerprint(finding),
      ]),
    );
  const before = fingerprints(prior);
  const after = fingerprints(state);
  const correction = state.correctionHistory.at(-1);
  const correctionRounds = next.counters.correctionRounds ?? 0;
  const chargedCorrection =
    prior.pendingCorrection &&
    correction?.round === correctionRounds &&
    correctionRounds === (previous.counters.correctionRounds ?? 0) + 1;
  const reports = state.workReports.filter(
    ({ step }) => step === prior.currentStep,
  );
  const includes = (entries, value) =>
    entries?.some((entry) => isDeepStrictEqual(entry, value));

  return decisions.every((decision) => {
    const { id, fingerprint } = decision;
    const retained = saved.get(key(id, fingerprint));
    if (isDeepStrictEqual(decision, retained)) return true;

    const wasCurrent = before.get(id) === fingerprint;
    const isCurrent = after.get(id) === fingerprint;
    if (!wasCurrent && !isCurrent) return false;
    const sameFindingRounds = decision.sameFindingRounds[id] ?? 0;
    const previousRounds = retained?.sameFindingRounds[id] ?? 0;
    const workingRounds =
      wasCurrent && !prior.primaryFindings.some((finding) => finding.id === id)
        ? (prior.sameFindingRounds[id] ?? 0)
        : 0;
    const newRound =
      isCurrent &&
      chargedCorrection &&
      correction.findingIds.includes(id) &&
      state.sameFindingRounds[id] === sameFindingRounds;
    const disputeCount = decision.disputeCounts[id] ?? 0;
    const previousDisputes = retained?.disputeCounts[id] ?? 0;
    const workingDisputes = wasCurrent ? (prior.disputeCounts[id] ?? 0) : 0;
    const disputed =
      wasCurrent &&
      isCurrent &&
      prior.writableResult?.phase === "RESOLVE_FINDINGS" &&
      prior.writableResult.blockers.some(
        ({ source, ...finding }) =>
          source === "review" &&
          finding.id === id &&
          findingPayloadFingerprint(finding) === fingerprint,
      ) &&
      !prior.writableResult.restrictedIds.includes(id) &&
      state.writableResult === null &&
      state.disputeCounts[id] === disputeCount &&
      state.pendingDisputes.some(
        ({ findingId, reason, evidence }) =>
          findingId === id &&
          reports.some(
            (report) =>
              report.phase === "RESOLVE_FINDINGS" &&
              includes(report.decisions, {
                id,
                decision: "DISPUTE",
                reason,
                evidence,
              }),
          ),
      );
    if (
      sameFindingRounds < previousRounds ||
      sameFindingRounds >
        Math.max(previousRounds, workingRounds) + Number(newRound) ||
      disputeCount < previousDisputes ||
      disputeCount >
        Math.max(previousDisputes, workingDisputes) + Number(disputed)
    )
      return false;

    const pending = wasCurrent
      ? prior.pendingDisputes.find(({ findingId }) => findingId === id)
      : undefined;
    const previousReview = pending
      ? latestReviewedDispute(
          prior.disputeHistory.findLast(({ findingId }) => findingId === id),
          retained?.disputeHistory.at(-1),
        )
      : undefined;
    const spentDisputes = Math.max(workingDisputes, previousDisputes);
    // Reports are deduplicated. A matching report needs the current request
    // and its corresponding change in the working state to establish a disposition.
    return (
      decision.disputeHistory.every(
        (entry) =>
          includes(retained?.disputeHistory, entry) ||
          (wasCurrent && includes(prior.disputeHistory, entry)) ||
          (pending !== undefined &&
            entry.attempt === spentDisputes &&
            entry.attempt > (previousReview?.attempt ?? 0) &&
            entry.workerReason === pending.reason &&
            isDeepStrictEqual(entry.workerEvidence, pending.evidence) &&
            includes(state.disputeHistory, entry) &&
            reports.some(
              (report) =>
                report.phase === "RECONSIDER_DISPUTES" &&
                includes(report.decisions, {
                  findingId: id,
                  direction: entry.direction,
                  reason: entry.reviewerReason,
                  evidence: entry.reviewerEvidence,
                }),
            )),
      ) &&
      decision.findingArbitrations.every(
        (entry) =>
          includes(retained?.findingArbitrations, entry) ||
          (wasCurrent && includes(prior.findingArbitrations, entry)) ||
          (previousReview?.direction === "UPHOLD" &&
            previousReview.attempt === spentDisputes &&
            spentDisputes >= prior.settings.maxDisputesPerFinding &&
            !state.pendingDisputes.some(({ findingId }) => findingId === id) &&
            includes(state.findingArbitrations, entry) &&
            reports.some(
              (report) =>
                report.phase === "ARBITRATE_FINDING" &&
                isDeepStrictEqual(report.arbitration, entry),
            )),
      )
    );
  });
}

function ownsId(state, id) {
  return state.effectivePlanRevisions.revisions
    .findLast((entry) => entry.accepted)
    ?.findingOwners.some(
      (owner) => owner.id === id && owner.steps.includes(state.currentStep),
    );
}

export function tracksReplacementFindingVersions(state) {
  return (
    state.replacementExecution.inputChanges.length > 0 ||
    state.effectivePlanRevisions.revisions.some(({ accepted }) => accepted)
  );
}

function gateOverrideKeys(state) {
  const candidate = state.candidateReviewResult;
  const terminal = state.reviewResult?.findingReview;
  return new Set([
    ...(candidate?.findingFingerprints ?? []).map((payload, index) =>
      overrideKey({
        findingId: candidate.findingIds[index],
        fingerprint: candidate.fingerprint,
        contentFindingFingerprint: payload,
      }),
    ),
    ...(terminal?.findings ?? [])
      .filter(({ id }) => !terminal.finalizationFindingIds.includes(id))
      .map((finding) =>
        overrideKey(
          createContentFindingOverride(finding, state.reviewResult.fingerprint),
        ),
      ),
  ]);
}

function boundedWorkingOverrides(
  before,
  proposed,
  projected,
  gateKeys,
  accounting,
) {
  if (projected.findingOverrides.length <= MAX_FINDING_OVERRIDES)
    return projected.findingOverrides;
  const content = projected.findingOverrides.filter(
    (entry) => !isFinalizationFindingOverride(entry),
  );
  const evidence = projected.findingOverrides.filter(
    isFinalizationFindingOverride,
  );
  if (
    content.length <= MAX_FINDING_OVERRIDES &&
    evidence.length <= MAX_FINDING_OVERRIDES
  )
    return projected.findingOverrides;

  const projectedContent = new Map(
    content.map((entry) => [overrideKey(entry), entry]),
  );
  const prior = new Set(
    before.findingOverrides
      .filter((entry) => !isFinalizationFindingOverride(entry))
      .map(overrideKey),
  );
  const incoming = proposed.findingOverrides
    .filter((entry) => !isFinalizationFindingOverride(entry))
    .map((entry) => projectedContent.get(overrideKey(entry)))
    .filter(Boolean)
    .reverse();
  const approved = content.filter((entry) => gateKeys.has(overrideKey(entry)));
  // Keep gate grants without a ledger fallback ahead of restorable grants.
  const preferred = new Set([
    ...incoming.filter((entry) => !prior.has(overrideKey(entry))),
    ...approved.filter(
      (entry) => !hasLedgerOverride(projected, entry, accounting),
    ),
    ...approved,
    ...incoming,
    ...content,
  ]);
  const retained = new Set([
    ...[...preferred].slice(0, MAX_FINDING_OVERRIDES),
    ...evidence.slice(-MAX_FINDING_OVERRIDES),
  ]);
  return projected.findingOverrides.filter((entry) => retained.has(entry));
}

// Each exact finding keeps only a bounded set of content grants. The journal
// retains the original dispositions even after a grant leaves this projection.
function boundedOwnedOverrides(previous, current, state) {
  const grants = new Map(previous.map((entry) => [entry.fingerprint, entry]));
  for (const entry of current)
    if (entry.contentFindingFingerprint || !grants.has(entry.fingerprint))
      grants.set(entry.fingerprint, entry);
  const merged = [...grants.values()];
  if (merged.length <= MAX_FINDING_OVERRIDES) return merged;
  const active = new Set([
    state.repositoryBaseline?.contentFingerprint,
    state.candidateReviewedFingerprint,
    state.finalizedFingerprint,
  ]);
  const preferred = new Set([
    ...merged.filter(({ fingerprint }) => active.has(fingerprint)),
    ...merged.toReversed(),
  ]);
  const retained = new Set([...preferred].slice(0, MAX_FINDING_OVERRIDES));
  return merged.filter((entry) => retained.has(entry));
}

export function workingDisputeIds(state) {
  return new Set([
    ...state.findings.map(({ id }) => id),
    ...state.pendingDisputes.map(({ findingId }) => findingId),
    ...state.disputeHistory.map(({ findingId }) => findingId),
    ...state.findingOverrides
      .filter((entry) => !isFinalizationFindingOverride(entry))
      .map(({ findingId }) => findingId),
  ]);
}

function boundedDecisionRecords(entries, priority) {
  if (entries.length <= MAX_WORKING_FINDING_DECISIONS) return entries;
  const latest = new Map(entries.map((entry) => [entry.findingId, entry]));
  const preferred = new Set([
    ...[...priority].map((id) => latest.get(id)).filter(Boolean),
    ...entries.toReversed(),
  ]);
  const retained = new Set(
    [...preferred].slice(0, MAX_WORKING_FINDING_DECISIONS),
  );
  return entries.filter((entry) => retained.has(entry));
}

const activeDecisionIds = (state) =>
  new Set([
    ...state.pendingDisputes.map(({ findingId }) => findingId),
    ...state.findings.map(({ id }) => id),
  ]);

function boundWorkingFindingDecisions(state) {
  const priority = activeDecisionIds(state);
  const eligible = workingDisputeIds(state);
  const counts = state.disputeCounts;
  const countIds = new Set([
    ...priority,
    ...state.disputeHistory.toReversed().map(({ findingId }) => findingId),
    ...Object.keys(counts),
  ]);
  const retainedCounts = new Set(
    [...countIds]
      .filter((id) => eligible.has(id) && Object.hasOwn(counts, id))
      .slice(0, MAX_WORKING_FINDING_DECISIONS),
  );
  state.disputeHistory = boundedDecisionRecords(
    state.disputeHistory.filter(
      ({ findingId }) =>
        !Object.hasOwn(counts, findingId) || retainedCounts.has(findingId),
    ),
    priority,
  );
  state.findingArbitrations = boundedDecisionRecords(
    state.findingArbitrations,
    priority,
  );
  const projected = workingDisputeIds(state);
  state.disputeCounts = Object.fromEntries(
    Object.entries(counts).filter(
      ([id]) => retainedCounts.has(id) && projected.has(id),
    ),
  );
}

// ID-only working records remain local to one replacement. Only exact versions
// with reviewed ownership can regain their consumed decisions in a sibling.
export function retainReplacementFindingAccounting(
  before,
  after,
  findingLimit,
  {
    resetLocalDecisions = false,
    inspectedFingerprint = after.repositoryBaseline?.contentFingerprint,
  } = {},
) {
  let history = findingHistory(after);
  const { findingHistory: _history, ...checkpoint } = after;
  after = checkpoint;
  const scope = findingHistoryScope(after);
  const gateKeys = gateOverrideKeys(after);
  const supportsSavedReview = (entry) => gateKeys.has(overrideKey(entry));
  const contentFingerprint = after.repositoryBaseline?.contentFingerprint;
  if (
    findingLimit !== undefined &&
    before.currentStep === after.currentStep &&
    contentFingerprint === before.repositoryBaseline?.contentFingerprint &&
    tracksReplacementFindingVersions(after)
  ) {
    // Resolution can replace its working list while an unchanged candidate
    // still needs the exact payload behind each applicable override.
    const activeIds = new Set(reviewFindings(after).map(({ id }) => id));
    const retained = reviewFindings(before).filter(
      ({ id }) =>
        !activeIds.has(id) &&
        after.findingOverrides.some(
          (entry) =>
            belongsToFinding("findingOverrides", entry, id) &&
            entry.fingerprint === contentFingerprint,
        ),
    );
    if (retained.length > 0) {
      after = {
        ...after,
        previousFindings: [...after.previousFindings, ...retained],
      };
    }
  }
  if (
    before.workflowState === "CHECK_AND_FIX" &&
    after.workflowState === "CHECK_AND_FIX" &&
    before.currentStep === after.currentStep &&
    before.primaryFindings.length > 0 &&
    after.primaryFindings.length === 0 &&
    tracksReplacementFindingVersions(after)
  ) {
    // Repair clears gate proof while retaining the payload behind each count.
    after = { ...after, primaryFindings: before.primaryFindings };
  }
  const priorReviewFindings = reviewFindings(before);
  const nextReviewFindings = reviewFindings(after);
  const primaryIds = new Set(after.primaryFindings.map(({ id }) => id));
  const reviewerIds = new Set(
    [...priorReviewFindings, ...nextReviewFindings].map(({ id }) => id),
  );
  const tracksVersions = tracksReplacementFindingVersions(before);
  const retiredPrimaryIds = new Set(
    before.primaryFindings
      .map(({ id }) => id)
      .filter(
        (id) => !primaryIds.has(id) && (tracksVersions || reviewerIds.has(id)),
      ),
  );
  // Retire overlapping working counts with their Worker payloads before
  // retaining Reviewer decisions.
  if (retiredPrimaryIds.size > 0) {
    after = {
      ...after,
      sameFindingRounds: Object.fromEntries(
        Object.entries(after.sameFindingRounds).filter(
          ([id]) => !retiredPrimaryIds.has(id),
        ),
      ),
    };
  }
  const records = new Map(
    after.replacementExecution.findingAccounting.map((entry) => [
      key(entry.id, entry.fingerprint),
      entry,
    ]),
  );
  const localRecords = new Map(
    (resetLocalDecisions ? [] : (history?.decisions ?? [])).map((entry) => [
      key(entry.id, entry.fingerprint),
      entry,
    ]),
  );
  function location(state, finding) {
    const fingerprint = findingPayloadFingerprint(finding);
    const owned = ownedVersion(
      after,
      finding.id,
      fingerprint,
      state.currentStep,
    );
    if (owned) return { reference: owned, ledger: records, local: false };
    if (
      !resetLocalDecisions &&
      state.currentStep !== null &&
      state.currentStep === scope.step &&
      revisionFingerprint(state) === scope.revisionFingerprint
    )
      return {
        reference: { id: finding.id, fingerprint },
        ledger: localRecords,
        local: true,
      };
    return null;
  }
  function retain(
    state,
    excluded = new Set(),
    findings = reviewFindings(state),
    primaryFindings = state.primaryFindings,
  ) {
    const primaryIds = new Set(state.primaryFindings.map(({ id }) => id));
    const scopes = [
      ...findings.map((finding) => ({ finding, primary: false })),
      ...primaryFindings.map((finding) => ({ finding, primary: true })),
    ];
    for (const { finding, primary } of scopes) {
      if (!primary && excluded.has(finding.id)) continue;
      const target = location(state, finding);
      if (!target || (target.local && primary)) continue;
      const { reference, ledger, local } = target;
      // The combined Worker's finding can own semantic consumption only.
      const trackedFields = (local ? localDecisionFields : fields).filter(
        (field) =>
          field === "sameFindingRounds"
            ? primary === primaryIds.has(finding.id)
            : !primary,
      );
      const scoped = Object.fromEntries(
        trackedFields.map((field) => [
          field,
          Array.isArray(state[field])
            ? state[field].filter((entry) =>
                belongsToFinding(
                  field,
                  entry,
                  finding.id,
                  reference.fingerprint,
                ),
              )
            : Object.fromEntries(
                Object.entries(state[field]).filter(
                  ([id]) => id === finding.id,
                ),
              ),
        ]),
      );
      if (
        trackedFields.every((field) => Object.keys(scoped[field]).length === 0)
      )
        continue;
      const identity = key(reference.id, reference.fingerprint);
      const previous = ledger.get(identity);
      if (local) {
        // The latest reviewed dispute is sufficient for routing. Full reports
        // and all previous attempts remain in the journal and work reports.
        const reviewed = scoped.disputeHistory.at(-1);
        const retainedReview = previous?.disputeHistory.at(-1);
        const latest =
          reviewed?.attempt > (retainedReview?.attempt ?? 0)
            ? reviewed
            : retainedReview;
        const { id } = finding;
        const disputeCount = Math.max(
          previous?.disputeCounts[id] ?? 0,
          scoped.disputeCounts[id] ?? 0,
        );
        const correctionCount = Math.max(
          previous?.sameFindingRounds[id] ?? 0,
          scoped.sameFindingRounds?.[id] ?? 0,
        );
        localRecords.set(identity, {
          ...reference,
          disputeCounts: disputeCount > 0 ? { [id]: disputeCount } : {},
          disputeHistory: latest === undefined ? [] : [latest],
          findingArbitrations:
            previous?.findingArbitrations.length > 0
              ? previous.findingArbitrations
              : scoped.findingArbitrations,
          sameFindingRounds:
            correctionCount > 0 ? { [id]: correctionCount } : {},
        });
        continue;
      }
      for (const field of fields) {
        scoped[field] ??=
          previous?.[field] ?? (Array.isArray(state[field]) ? [] : {});
      }
      if (previous) {
        if (shouldSuspendRequests(state) || shouldSuspendRequests(before))
          scoped.pendingDisputes = previous.pendingDisputes;
        // A suspended request can be absent from working state for several
        // transitions. The disposition below retires the saved request.
        if (scoped.reviewReconsideration.length === 0)
          scoped.reviewReconsideration = previous.reviewReconsideration;
      }
      records.set(identity, {
        ...reference,
        ...scoped,
        findingOverrides: boundedOwnedOverrides(
          previous?.findingOverrides ?? [],
          scoped.findingOverrides,
          after,
        ),
        ...(previous
          ? {
              revision: previous.revision,
              disputeCounts: Object.fromEntries(
                [finding.id].flatMap((id) => {
                  const count = Math.max(
                    previous.disputeCounts[id] ?? 0,
                    scoped.disputeCounts[id] ?? 0,
                  );
                  return count ? [[id, count]] : [];
                }),
              ),
              sameFindingRounds: Object.fromEntries(
                [finding.id].flatMap((id) => {
                  const count = Math.max(
                    previous.sameFindingRounds[id] ?? 0,
                    scoped.sameFindingRounds[id] ?? 0,
                  );
                  return count ? [[id, count]] : [];
                }),
              ),
              disputeHistory: [
                ...new Map(
                  [...previous.disputeHistory, ...scoped.disputeHistory].map(
                    (entry) => [entry.attempt, entry],
                  ),
                ).values(),
              ].sort((a, b) => a.attempt - b.attempt),
              findingArbitrations: scoped.findingArbitrations.length
                ? scoped.findingArbitrations
                : previous.findingArbitrations,
            }
          : {}),
      });
    }
  }
  retain(before);
  // A disposition may remove its payload while adding the final history entry.
  // Bind that entry to the departing version before its working records retire.
  retain(
    {
      ...after,
      currentStep: before.currentStep,
      effectivePlanRevisions: before.effectivePlanRevisions,
    },
    new Set(nextReviewFindings.map(({ id }) => id)),
    priorReviewFindings,
    [],
  );
  // Completion can remove the last active payload in the same transition.
  // Retire its requests before losing that version binding.
  for (const finding of priorReviewFindings) {
    const reference = ownedVersion(
      { ...after, currentStep: before.currentStep },
      finding.id,
      findingPayloadFingerprint(finding),
    );
    const identity = reference && key(reference.id, reference.fingerprint);
    let saved = identity && records.get(identity);
    if (!saved) continue;
    for (const field of requestFields) {
      if (shouldSuspendRequests(after)) continue;
      // Primary repairs can clear the working projection before the Reviewer
      // has seen the request. Only an independent disposition can settle it.
      if (field === "reviewReconsideration" && isPrimaryConvergence(before))
        continue;
      if (
        before[field].some((entry) => findingId(entry) === finding.id) &&
        !after[field].some((entry) => findingId(entry) === finding.id)
      )
        saved = { ...saved, [field]: [] };
    }
    records.set(identity, saved);
  }
  const next = { ...after };
  if (shouldSuspendRequests(next)) {
    const ownedIds = new Set(
      reviewFindings(next)
        .filter((finding) =>
          ownedVersion(next, finding.id, findingPayloadFingerprint(finding)),
        )
        .map(({ id }) => id),
    );
    const suspendedDisputes = new Set(
      next.pendingDisputes
        .filter(({ findingId }) => ownedIds.has(findingId))
        .map(({ findingId }) => findingId),
    );
    for (const field of requestFields)
      next[field] = next[field].filter(
        (entry) => !ownedIds.has(findingId(entry)),
      );
    next.disputeCounts = Object.fromEntries(
      Object.entries(next.disputeCounts).filter(
        ([id]) => !suspendedDisputes.has(id),
      ),
    );
  }
  const previous = new Map(
    priorReviewFindings.map((finding) => [finding.id, finding]),
  );
  const changed = new Set();
  const replacement = tracksReplacementFindingVersions(after);
  const savedLocalIds = new Set([...localRecords.values()].map(({ id }) => id));
  for (const finding of nextReviewFindings) {
    const prior = previous.get(finding.id);
    const fingerprint = findingPayloadFingerprint(finding);
    if (prior && findingPayloadFingerprint(prior) === fingerprint) continue;
    if (
      !ownsId(before, finding.id) &&
      !ownsId(after, finding.id) &&
      prior === undefined &&
      !savedLocalIds.has(finding.id) &&
      !localDecisionFields.some((field) =>
        Array.isArray(before[field])
          ? before[field].some((entry) => entry.findingId === finding.id)
          : Object.hasOwn(before[field], finding.id),
      )
    ) {
      if (replacement)
        next.findingOverrides = next.findingOverrides.filter(
          (entry) =>
            !belongsToFinding("findingOverrides", entry, finding.id) ||
            entry.contentFindingFingerprint === fingerprint ||
            supportsSavedReview(entry),
        );
      continue;
    }
    changed.add(finding.id);
    // A new payload cannot relabel the old version's ID-only working records.
    // Keep only consumption newly charged by this transition; lineage totals
    // and the original version's saved records remain unchanged.
    for (const field of fields) {
      if (field === "sameFindingRounds" && primaryIds.has(finding.id)) continue;
      if (
        field === "pendingDisputes" &&
        !before.pendingDisputes.some(
          ({ findingId }) => findingId === finding.id,
        )
      )
        continue;
      next[field] = Array.isArray(next[field])
        ? next[field].filter(
            (entry) =>
              !belongsToFinding(field, entry, finding.id) ||
              (field === "findingOverrides" &&
                (entry.contentFindingFingerprint === fingerprint ||
                  (!replacement &&
                    entry.contentFindingFingerprint !== undefined) ||
                  supportsSavedReview(entry))),
          )
        : Object.fromEntries(
            Object.entries(next[field]).filter(([id]) => id !== finding.id),
          );
    }
    const target = location(after, finding);
    const saved = target?.ledger.get(key(finding.id, fingerprint));
    const increment =
      primaryIds.has(finding.id) || retiredPrimaryIds.has(finding.id)
        ? 0
        : Math.max(
            0,
            (after.sameFindingRounds[finding.id] ?? 0) -
              replacementSameFindingRounds(before, prior, finding.id),
          );
    if (increment > 0)
      next.sameFindingRounds[finding.id] =
        (saved?.sameFindingRounds[finding.id] ?? 0) + increment;
  }
  retain(next, changed, reviewFindings(next), []);
  const active = activeDecisionIds(next);
  const formerlyActive = activeDecisionIds(before);
  for (const finding of reviewFindings(next)) {
    const target = location(next, finding);
    const reactivated =
      active.has(finding.id) && !formerlyActive.has(finding.id);
    if (!target || (target.local && !changed.has(finding.id) && !reactivated))
      continue;
    const saved = target.ledger.get(
      key(finding.id, target.reference.fingerprint),
    );
    if (!saved) continue;
    for (const field of (target.local ? localDecisionFields : fields).filter(
      (name) => name !== "sameFindingRounds",
    )) {
      if (
        (requestFields.includes(field) ||
          (field === "disputeCounts" && saved.pendingDisputes?.length > 0)) &&
        shouldSuspendRequests(next)
      )
        continue;
      if (field === "reviewReconsideration" && !canRestoreReconsideration(next))
        continue;
      if (field === "findingOverrides") {
        const restoredKeys = new Set(saved.findingOverrides.map(overrideKey));
        next.findingOverrides = [
          ...saved.findingOverrides,
          ...next.findingOverrides.filter(
            (entry) =>
              !belongsToFinding(field, entry, finding.id) ||
              (supportsSavedReview(entry) &&
                !restoredKeys.has(overrideKey(entry))),
          ),
        ];
        continue;
      }
      next[field] = Array.isArray(next[field])
        ? [
            ...saved[field],
            ...next[field].filter(
              (entry) => !belongsToFinding(field, entry, finding.id),
            ),
          ]
        : { ...next[field], ...saved[field] };
    }
  }
  retain(next);
  const findingAccounting = [...records.values()];
  next.findingOverrides = boundedWorkingOverrides(
    before,
    after,
    next,
    gateKeys,
    findingAccounting,
  );
  const sameScope =
    before.currentStep === scope.step &&
    revisionFingerprint(before) === scope.revisionFingerprint;
  const overrides = retainContentGrants(
    next,
    history,
    sameScope ? after.findingOverrides : [],
    gateKeys,
    inspectedFingerprint,
  );
  const decisions = [...localRecords.values()];
  history =
    overrides.length > 0 || decisions.length > 0
      ? { ...scope, overrides, decisions }
      : null;
  // Capture exact decisions above before the bounded working view retires any.
  boundWorkingFindingDecisions(next);
  if (
    findingLimit !== undefined &&
    next.previousFindings.length > findingLimit
  ) {
    const overriddenIds = new Set(
      next.findingOverrides
        .filter((entry) => !isFinalizationFindingOverride(entry))
        .map(({ findingId }) => findingId),
    );
    next.previousFindings = next.previousFindings.filter(
      ({ id }, index) => index < findingLimit || overriddenIds.has(id),
    );
  }
  return {
    ...next,
    ...(history === null ? {} : { findingHistory: history }),
    replacementExecution: {
      ...next.replacementExecution,
      findingAccounting,
    },
  };
}

export function createFinalizationFindingOverride(finding, fingerprint) {
  return {
    findingId: finding.id,
    fingerprint,
    findingFingerprint: findingPayloadFingerprint(finding),
  };
}

export function createContentFindingOverride(finding, fingerprint) {
  return {
    findingId: finding.id,
    fingerprint,
    contentFindingFingerprint: findingPayloadFingerprint(finding),
  };
}

function hasLedgerOverride(state, grant, accounting) {
  const step =
    state.workflowState === "DONE" && state.currentStep === null
      ? completedStepCount(state)
      : state.currentStep;
  const reference = ownedVersion(
    state,
    grant.findingId,
    grant.contentFindingFingerprint,
    step,
  );
  return (
    reference !== null &&
    accounting.some(
      (entry) =>
        entry.id === reference.id &&
        entry.fingerprint === reference.fingerprint &&
        entry.findingOverrides.some(
          (override) =>
            override.findingId === grant.findingId &&
            override.fingerprint === grant.fingerprint &&
            override.contentFindingFingerprint ===
              grant.contentFindingFingerprint,
        ),
    )
  );
}

export function hasContentFindingOverride(state, id, fingerprint, payload) {
  if (typeof payload !== "string") return false;
  const grant = {
    findingId: id,
    fingerprint,
    contentFindingFingerprint: payload,
  };
  const identity = overrideKey(grant);
  return (
    state.findingOverrides.some(
      (entry) =>
        !isFinalizationFindingOverride(entry) &&
        overrideKey(entry) === identity,
    ) ||
    (findingHistory(state)?.overrides.some(
      (entry) => overrideKey(entry) === identity,
    ) ??
      false) ||
    hasLedgerOverride(
      state,
      grant,
      state.replacementExecution.findingAccounting,
    )
  );
}

export function findingOverrideApplies(
  state,
  finding,
  fingerprint,
  finalizationEvidence = false,
) {
  const payload = findingPayloadFingerprint(finding);
  return finalizationEvidence
    ? state.findingOverrides.some(
        (entry) =>
          entry.findingId === finding.id &&
          entry.fingerprint === fingerprint &&
          entry.findingFingerprint === payload,
      )
    : hasContentFindingOverride(state, finding.id, fingerprint, payload);
}

function savedFindingDecision(state, finding, includeLocal = true) {
  if (!finding) return undefined;
  const fingerprint = findingPayloadFingerprint(finding);
  const reference = ownedVersion(state, finding.id, fingerprint);
  const records = reference
    ? state.replacementExecution.findingAccounting
    : includeLocal
      ? findingHistory(state)?.decisions
      : undefined;
  return records?.find(
    (entry) => entry.id === finding.id && entry.fingerprint === fingerprint,
  );
}

export function findingDisputeState(state, finding) {
  if (!finding) return undefined;
  const saved = savedFindingDecision(state, finding);
  const current = reviewFindings(state).find(({ id }) => id === finding.id);
  if (
    !current ||
    findingPayloadFingerprint(current) !== findingPayloadFingerprint(finding)
  )
    return saved;
  if (!saved) return state;
  const { id } = finding;
  const reviewed = state.disputeHistory.findLast(
    ({ findingId }) => findingId === id,
  );
  const latest = latestReviewedDispute(reviewed, saved.disputeHistory.at(-1));
  return {
    disputeCounts: {
      [id]: Math.max(
        state.disputeCounts[id] ?? 0,
        saved.disputeCounts[id] ?? 0,
      ),
    },
    disputeHistory: latest ? [latest] : [],
    findingArbitrations:
      saved.findingArbitrations.length > 0
        ? saved.findingArbitrations
        : state.findingArbitrations.filter(({ findingId }) => findingId === id),
  };
}

export function replacementSameFindingRounds(
  state,
  finding,
  id = finding?.id,
  { includeWorking = true, includeLocal = true } = {},
) {
  const saved = savedFindingDecision(state, finding, includeLocal);
  return Math.max(
    includeWorking ? (state.sameFindingRounds[id] ?? 0) : 0,
    saved?.sameFindingRounds[finding.id] ?? 0,
  );
}
