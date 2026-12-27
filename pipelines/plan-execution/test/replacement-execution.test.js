import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  planExecutionPipeline,
  createPlanExecutionState,
} from "../src/index.js";
import { normalizeExecutionState } from "../src/bootstrap-progress.js";
import {
  resolveStopBoundary,
  verifiedCommitCheckpoint,
} from "../src/commit-checkpoint.js";
import { implementationEvidence } from "../src/implementation-evidence.js";
import {
  retainReplacementCorrections,
  replacementCorrectionConsumed,
  createReplacementCoordinator,
} from "../src/replacement-execution.js";
import {
  createContentFindingOverride,
  findingDisputeState,
  findingOverrideApplies,
  MAX_FINDING_OVERRIDES,
  retainReplacementFindingAccounting,
  replacementSameFindingRounds,
} from "../src/replacement-findings.js";
import {
  createFinalizationGuidanceDecision,
  normalizeResolutionResult,
} from "../src/workflow-contract.js";
import { COMMIT_SIZE_ASSESSMENT_SCHEMA } from "../src/commit-size-assessment.js";
import { EFFECTIVE_PLAN_REVIEW_SCHEMA } from "../src/effective-plan.js";
import { effectivePlanAuthority } from "../src/plan-position.js";
import {
  candidateCheckpoint,
  selectResolutionRoute,
} from "../src/mode-policy.js";
import { canonicalExecutionPlan } from "../src/step-policy.js";
import {
  deriveValidationSchedule,
  scheduledChecks,
} from "../src/validation-schedule.js";
import {
  bootstrapReady,
  checkAndFix,
  createFixture,
  createReplacementWorkflowFixture as fixture,
  finalizationPassed,
  hash,
  implementationCompleted,
  reconciliationResolved,
  replacementPlan,
  resolution,
  reviewFindings,
  SETTINGS,
} from "./support/index.js";

test("an earlier refinement does not consume corrections for a later unsplit step", () => {
  const later = "feat(next): add the next feature";
  const state = {
    ...createPlanExecutionState({ settings: SETTINGS }),
    canonicalPlan: `## Commit 1: feat(test): add behavior\n\nImplement the behavior.\n\n## Commit 2: ${later}\n\nImplement the next feature.\n`,
    currentStep: 3,
    reviewCorrection: { attempt: 1 },
    lazyCorrections: [{ phase: "CHECK_AND_FIX" }],
    effectivePlanRevisions: {
      revisions: [
        {
          number: 1,
          originalStep: 1,
          accepted: true,
          plan: `${replacementPlan}\n## Commit 3: ${later}\n\nImplement the next feature.\n`,
          mapping: [
            { step: 1, originalStep: 1, replacement: 1 },
            { step: 2, originalStep: 1, replacement: 2 },
            { step: 3, originalStep: 2, replacement: 1 },
          ],
          binding: { consumedCorrections: { review: true } },
        },
      ],
    },
  };
  const retained = retainReplacementCorrections(state);
  assert.deepEqual(retained.replacementExecution, state.replacementExecution);
  assert.equal(replacementCorrectionConsumed(retained, "review"), false);
  assert.equal(replacementCorrectionConsumed(retained, "check"), false);
});

test("large cumulative captures supply bounded verified references instead of file bytes", async () => {
  const content = Buffer.alloc(13 * 1024 * 1024, "x").toString("base64");
  const sources = Array.from({ length: 3 }, (_, index) => ({
    manifestPath: `/state/saved-${index}/manifest.json`,
    manifestHash: hash(`manifest-${index}`),
    blobDirectory: `/state/saved-${index}`,
  }));
  const current = {
    ...createPlanExecutionState({ settings: SETTINGS }),
    canonicalPlan: replacementPlan,
    currentStep: 1,
    effectivePlanRevisions: {
      revisions: sources.map((_, index) => ({
        number: index + 1,
        originalStep: 1,
        accepted: true,
        plan: replacementPlan,
        mapping: [
          { step: 1, originalStep: 1, replacement: 1 },
          { step: 2, originalStep: 1, replacement: 2 },
        ],
      })),
    },
    replacementExecution: {
      separations: sources.map((_, index) => ({
        revision: index + 1,
        preservationId: index,
      })),
      corrections: [],
      findingAccounting: [],
      inputChanges: [],
    },
  };
  const coordinator = createReplacementCoordinator({
    state: () => current,
    runtime: {
      preservation: {
        async read(index) {
          return {
            source: sources[index],
            changes: [{ before: { content }, after: { content } }],
          };
        },
      },
    },
  });
  const context = await coordinator.preservedContext();
  assert.ok(Buffer.byteLength(context) < 4096);
  assert.equal(context.includes(content), false);
  for (const source of sources)
    assert.ok(context.includes(source.manifestHash));
  // Each individual reference fits, but their aggregate exceeds admission.
  for (const source of sources) source.manifestPath = "x".repeat(24 * 1024);
  await assert.rejects(coordinator.preservedContext(), {
    code: "ERR_REPLACEMENT_CONTEXT_CAPACITY_EXHAUSTED",
  });
});

test("sibling findings reuse IDs without inheriting unrelated versioned decisions", () => {
  const finding = reviewFindings("R1").findings[0];
  const current = {
    ...createPlanExecutionState({ settings: SETTINGS }),
    canonicalPlan: replacementPlan,
    currentStep: 1,
    findings: [finding],
    previousFindings: [finding],
    disputeCounts: { R1: 2 },
    findingArbitrations: [
      {
        findingId: "R1",
        direction: "REVIEWER_CORRECT",
        rationale: "The original finding is valid.",
      },
    ],
    sameFindingRounds: { R1: 3 },
    findingOverrides: [
      { findingId: "R1", fingerprint: hash("first candidate") },
    ],
    additionalFixRounds: 4,
    effectivePlanRevisions: {
      revisions: [
        {
          number: 1,
          accepted: true,
          originalStep: 1,
          plan: replacementPlan,
          mapping: [
            { step: 1, originalStep: 1, replacement: 1 },
            { step: 2, originalStep: 1, replacement: 2 },
          ],
          findingOwners: [
            {
              id: "R1",
              fingerprint: hash(JSON.stringify(finding)),
              steps: [1, 2],
            },
          ],
        },
      ],
    },
  };
  const child = verifiedCommitCheckpoint({
    current,
    counters: { fixRounds: 3, correctionRounds: 3 },
    hashes: {},
    pause: null,
    verified: { head: "a".repeat(40) },
    nextRepositoryBaseline: {},
    configurationChanged: false,
  }).patch;
  assert.deepEqual(child.counters, { fixRounds: 3, correctionRounds: 3 });
  assert.equal(child.pipelineState.additionalFixRounds, 4);
  assert.deepEqual(child.pipelineState.disputeCounts, {});
  assert.deepEqual(child.pipelineState.findingArbitrations, []);
  assert.deepEqual(child.pipelineState.findingOverrides, []);
  assert.equal(
    child.pipelineState.replacementExecution.findingAccounting.length,
    1,
  );
  const unrelated = { ...finding, problem: "A separate sibling defect." };
  const next = retainReplacementFindingAccounting(child.pipelineState, {
    ...child.pipelineState,
    findings: [unrelated],
    previousFindings: [unrelated],
  });
  assert.equal(replacementSameFindingRounds(next, unrelated), 0);
  assert.doesNotThrow(() =>
    normalizeResolutionResult(
      resolution({ id: "R1", decision: "DISPUTE" }),
      next.findings,
      new Set(next.findingArbitrations.map(({ findingId }) => findingId)),
    ),
  );
  const inherited = retainReplacementFindingAccounting(child.pipelineState, {
    ...child.pipelineState,
    findings: [finding],
    previousFindings: [finding],
  });
  assert.deepEqual(inherited.disputeCounts, current.disputeCounts);
  assert.deepEqual(inherited.findingArbitrations, current.findingArbitrations);
  assert.deepEqual(inherited.findingOverrides, current.findingOverrides);
  assert.equal(replacementSameFindingRounds(inherited, finding), 3);
  const unowned = structuredClone(child.pipelineState);
  unowned.effectivePlanRevisions.revisions[0].findingOwners[0].steps = [1];
  assert.deepEqual(
    retainReplacementFindingAccounting(unowned, {
      ...unowned,
      findings: [finding],
      previousFindings: [finding],
    }).findingArbitrations,
    [],
  );
});

test("restored finding overrides cannot displace a new grant or candidate approval", () => {
  const [owned, approved, newlyOverridden] = reviewFindings(
    "R1",
    "R2",
    "R3",
  ).findings;
  const fingerprint = hash("current candidate");
  const oldGrant = createContentFindingOverride(owned, fingerprint);
  const approvedGrant = createContentFindingOverride(approved, fingerprint);
  const newGrant = createContentFindingOverride(newlyOverridden, fingerprint);
  const current = {
    ...createPlanExecutionState({ settings: SETTINGS }),
    workflowState: "RESOLVE_FINDINGS",
    currentStep: 1,
    previousFindings: [owned, approved, newlyOverridden],
    disputeCounts: { [owned.id]: 1 },
    candidateReviewResult: {
      status: "FINDINGS",
      fingerprint,
      findingIds: [approved.id],
      findingFingerprints: [approvedGrant.contentFindingFingerprint],
    },
    findingOverrides: [
      oldGrant,
      approvedGrant,
      ...Array.from({ length: MAX_FINDING_OVERRIDES - 2 }, (_, index) => ({
        findingId: `R${index + 4}`,
        fingerprint: hash("earlier candidate"),
      })),
    ],
    effectivePlanRevisions: {
      revisions: [
        {
          number: 1,
          accepted: true,
          findingOwners: [
            {
              id: owned.id,
              fingerprint: hash(JSON.stringify(owned)),
              steps: [1],
            },
          ],
        },
      ],
    },
  };
  const before = retainReplacementFindingAccounting(current, current);
  const after = retainReplacementFindingAccounting(before, {
    ...before,
    findingOverrides: [
      ...before.findingOverrides.filter((entry) => entry !== oldGrant),
      newGrant,
    ],
  });
  assert.equal(after.findingOverrides.length, MAX_FINDING_OVERRIDES);
  assert.ok(!after.findingOverrides.includes(oldGrant));
  assert.ok(after.findingOverrides.includes(approvedGrant));
  assert.ok(after.findingOverrides.includes(newGrant));
  assert.deepEqual(
    after.replacementExecution.findingAccounting[0].findingOverrides,
    [oldGrant],
  );
  assert.deepEqual(after.disputeCounts, {});
  assert.deepEqual(
    after.replacementExecution.findingAccounting[0].disputeCounts,
    { [owned.id]: 1 },
  );
  assert.equal(findingOverrideApplies(after, owned, fingerprint), true);
});

test("repeated grants for one owned finding keep both override projections bounded", () => {
  const [finding] = reviewFindings("R1").findings;
  const activeFingerprint = hash("approved candidate");
  const approved = createContentFindingOverride(finding, activeFingerprint);
  let state = {
    ...createPlanExecutionState({ settings: SETTINGS }),
    workflowState: "RESOLVE_FINDINGS",
    currentStep: 1,
    previousFindings: [finding],
    candidateReviewedFingerprint: activeFingerprint,
    candidateReviewResult: {
      status: "FINDINGS",
      fingerprint: activeFingerprint,
      findingIds: [finding.id],
      findingFingerprints: [approved.contentFindingFingerprint],
    },
    findingOverrides: [approved],
    effectivePlanRevisions: {
      revisions: [
        {
          number: 1,
          accepted: true,
          findingOwners: [
            {
              id: finding.id,
              fingerprint: approved.contentFindingFingerprint,
              steps: [1],
            },
          ],
        },
      ],
    },
  };
  for (let index = 1; index <= MAX_FINDING_OVERRIDES; index++) {
    const fingerprint = hash(`content ${index}`);
    const grant = createContentFindingOverride(finding, fingerprint);
    state = retainReplacementFindingAccounting(state, {
      ...state,
      repositoryBaseline: { contentFingerprint: fingerprint },
      findingOverrides: [...state.findingOverrides, grant],
    });
    const [accounting] = state.replacementExecution.findingAccounting;
    assert.equal(
      accounting.findingOverrides.length,
      Math.min(index + 1, MAX_FINDING_OVERRIDES),
    );
    assert.deepEqual(state.findingOverrides, accounting.findingOverrides);
    assert.ok(accounting.findingOverrides.includes(grant));
    assert.ok(accounting.findingOverrides.includes(approved));
  }
  assert.equal(
    findingOverrideApplies(state, finding, hash("content 1")),
    false,
  );
  assert.equal(findingOverrideApplies(state, finding, hash("content 2")), true);
});

test("switching owned versions with the same ID cannot relabel decisions or renew consumption", () => {
  const first = reviewFindings("R1").findings[0];
  const second = {
    ...first,
    file: "other.js",
    problem: "A distinct reviewed defect.",
  };
  for (const pending of [false, true]) {
    const current = {
      ...createPlanExecutionState({ settings: SETTINGS }),
      workflowState: "REVIEW",
      currentStep: 1,
      findings: [first],
      previousFindings: [first],
      pendingDisputes: pending
        ? [
            {
              findingId: "R1",
              reason: "The first version is disputed.",
              evidence: ["Original inspected source."],
            },
          ]
        : [],
      disputeCounts: { R1: 1 },
      findingArbitrations: pending
        ? []
        : [
            {
              findingId: "R1",
              direction: "REVIEWER_CORRECT",
              rationale: "Only the first version was upheld.",
            },
          ],
      sameFindingRounds: { R1: 3 },
      reviewReconsideration: ["R1"],
      additionalFixRounds: 4,
      effectivePlanRevisions: {
        revisions: [
          {
            number: 1,
            accepted: true,
            findingOwners: [first, second].map((finding) => ({
              id: finding.id,
              fingerprint: hash(JSON.stringify(finding)),
              steps: [1],
            })),
          },
        ],
      },
    };
    const bound = retainReplacementFindingAccounting(current, current);
    const corrections = [
      {
        round: 4,
        fingerprint: hash("next candidate"),
        findingIds: ["R1"],
        finalizationIssueIds: [],
      },
    ];
    const next = retainReplacementFindingAccounting(bound, {
      ...bound,
      findings: [second],
      previousFindings: [second],
      sameFindingRounds: { R1: 4 },
      correctionHistory: corrections,
    });
    assert.deepEqual(next.findingArbitrations, []);
    assert.deepEqual(next.pendingDisputes, []);
    assert.deepEqual(next.disputeCounts, {});
    assert.deepEqual(next.reviewReconsideration, []);
    assert.equal(replacementSameFindingRounds(next, second), 1);
    assert.equal(next.additionalFixRounds, 4);
    assert.equal(next.correctionHistory, corrections);
    const restored = retainReplacementFindingAccounting(next, {
      ...next,
      findings: [first],
      previousFindings: [first],
      sameFindingRounds: {},
    });
    assert.deepEqual(restored.findingArbitrations, current.findingArbitrations);
    assert.deepEqual(restored.pendingDisputes, current.pendingDisputes);
    assert.deepEqual(restored.disputeCounts, current.disputeCounts);
    assert.deepEqual(
      restored.reviewReconsideration,
      current.reviewReconsideration,
    );
    assert.equal(replacementSameFindingRounds(restored, first), 3);
    const closed = retainReplacementFindingAccounting(bound, {
      ...bound,
      findings: [],
      previousFindings: [],
      pendingDisputes: [],
      reviewReconsideration: [],
    });
    const returned = retainReplacementFindingAccounting(closed, {
      ...closed,
      findings: [first],
      previousFindings: [first],
    });
    assert.deepEqual(returned.pendingDisputes, []);
    assert.deepEqual(returned.reviewReconsideration, []);
    assert.deepEqual(returned.disputeCounts, current.disputeCounts);
    assert.equal(replacementSameFindingRounds(returned, first), 3);

    if (pending) {
      const unowned = { ...second, problem: "A new sibling-local defect." };
      const waiting = {
        ...bound,
        workflowState: "WAITING_FOR_USER",
        findings: [],
        previousFindings: [unowned],
        pendingDisputes: [
          {
            findingId: unowned.id,
            reason: "The sibling-local defect is disputed.",
            evidence: ["Inspected the sibling implementation."],
          },
        ],
      };
      const compatibility = retainReplacementFindingAccounting(waiting, {
        ...waiting,
        workflowState: "IMPLEMENT",
        compatibilityCheckRequired: true,
        reviewReconsideration: [],
      });
      assert.deepEqual(compatibility.pendingDisputes, waiting.pendingDisputes);
      assert.deepEqual(compatibility.disputeCounts, waiting.disputeCounts);
      assert.deepEqual(compatibility.reviewReconsideration, []);
      assert.deepEqual(
        compatibility.replacementExecution.findingAccounting,
        bound.replacementExecution.findingAccounting,
      );
    }

    const later = { ...bound, currentStep: 3 };
    const ordinary = retainReplacementFindingAccounting(later, {
      ...later,
      findings: [second],
      previousFindings: [second],
      sameFindingRounds: { R1: 4 },
    });
    assert.deepEqual(ordinary.findingArbitrations, []);
    assert.equal(replacementSameFindingRounds(ordinary, second), 1);
  }
});

test("step-local findings that share an ID keep separate correction and dispute decisions", () => {
  const [candidate] = reviewFindings("R1").findings;
  const terminal = { ...candidate, problem: "A distinct terminal issue." };
  const original = {
    ...createPlanExecutionState({
      settings: { ...SETTINGS, maxSameFindingRounds: 3 },
    }),
    workflowState: "CONFIRM",
    currentStep: 1,
    previousFindings: [candidate],
    sameFindingRounds: { R1: 3 },
    findingArbitrations: [
      {
        findingId: candidate.id,
        direction: "REVIEWER_CORRECT",
        rationale: "Only the candidate finding was upheld.",
      },
    ],
    disputeCounts: { R1: 1 },
  };
  const next = retainReplacementFindingAccounting(original, {
    ...original,
    workflowState: "RESOLVE_FINDINGS",
    findings: [terminal],
    previousFindings: [terminal],
    sameFindingRounds: { R1: 4 },
  });
  assert.equal(replacementSameFindingRounds(next, terminal), 1);
  assert.deepEqual(selectResolutionRoute(next), { kind: "finding-resolution" });
  assert.deepEqual(next.findingArbitrations, []);
  assert.deepEqual(next.disputeCounts, {});
  const reloaded = JSON.parse(JSON.stringify(next));
  assert.deepEqual(
    findingDisputeState(reloaded, candidate).findingArbitrations,
    original.findingArbitrations,
  );
  const returned = retainReplacementFindingAccounting(reloaded, {
    ...reloaded,
    findings: [candidate],
    previousFindings: [candidate],
    sameFindingRounds: {},
  });
  assert.equal(replacementSameFindingRounds(returned, candidate), 3);
  assert.deepEqual(selectResolutionRoute(returned), {
    kind: "stable-findings",
    findingIds: [candidate.id],
  });
  assert.deepEqual(returned.findingArbitrations, original.findingArbitrations);
  assert.deepEqual(returned.disputeCounts, original.disputeCounts);
});

// The slow replacement-restoration suite owns the lazy and combined rows.
for (const mode of ["independent"]) {
  test(`${mode} executes preserved replacements through separate complete gates and retains frozen inputs`, async (t) => {
    const { f, turns, captured, commits } = await fixture(t, {
      mode,
      amendment: mode === "combined",
    });
    const originalPlan = await readFile(join(f.taskPath, "plan.md"), "utf8");
    const result = await f.run();
    assert.equal(
      result.pipelineState.workflowState,
      "DONE",
      JSON.stringify(result.pause),
    );
    assert.equal(commits(), 2);
    assert.equal(captured.size, 1);
    assert.equal(
      await readFile(join(f.taskPath, "plan.md"), "utf8"),
      originalPlan,
    );
    assert.equal(result.pipelineState.completedCommits.length, 2);
    assert.equal(result.pipelineState.commitSizeAssessment.eligible, true);
    assert.equal(
      result.pipelineState.commitSizeAssessment.lineages[0].attempts.length,
      1,
    );
    assert.equal(
      result.pipelineState.replacementExecution.separations[0].phase,
      "ready",
    );
    assert.equal(
      result.pipelineState.canonicalPlan.includes("feat(test): add behavior"),
      true,
    );
    assert.deepEqual(
      effectivePlanAuthority(result.pipelineState).steps.map(
        ({ subject }) => subject,
      ),
      ["feat(reader): add the reader", "feat(runtime): use the reader"],
    );
    const assessment = turns.find(([, phase]) => phase === "commit-size");
    assert.equal(assessment[0], mode === "lazy" ? "worker" : "reviewer");
    assert.equal(
      turns.filter(([, phase]) => phase === "effective-plan").length,
      mode === "combined" ? 3 : mode === "lazy" ? 2 : 1,
    );
    assert.equal(turns.filter(([, phase]) => phase === "finalize").length, 2);
    assert.equal(turns.filter(([, phase]) => phase === "confirm").length, 2);
    assert.equal(
      turns.filter(([, phase]) => phase === "review").length,
      mode === "lazy" ? 0 : 2,
    );
    assert.equal(
      await readFile(join(f.projectPath, "future.txt"), "utf8"),
      "retained future work\n",
    );
    const checkpoints = f.transitions.filter(
      ({ patch }) =>
        patch?.pipelineState?.currentStep === 1 &&
        patch.pipelineState.effectivePlanRevisions.revisions.at(-1)?.accepted,
    );
    const target = resolveStopBoundary({
      pipelineState: checkpoints[0].patch.pipelineState,
    });
    const second = f.transitions.find(
      ({ patch }) => patch?.pipelineState?.currentStep === 2,
    ).patch.pipelineState;
    assert.deepEqual(resolveStopBoundary({ pipelineState: second }), target);
    const authorized = f.transitions.find(
      ({ patch }) =>
        patch?.pipelineState?.currentStep === 1 &&
        patch.pipelineState.pendingCommit?.status === "consumed",
    ).patch.pipelineState;
    const charged = retainReplacementCorrections({
      ...authorized,
      reviewCorrection: { attempt: 1 },
      additionalFixRounds: 4,
    });
    const settled = verifiedCommitCheckpoint({
      current: charged,
      counters: { fixRounds: 3, correctionRounds: 2 },
      hashes: result.hashes,
      pause: null,
      verified: { head: second.repositoryBaseline.head },
      nextRepositoryBaseline: second.repositoryBaseline,
      configurationChanged: false,
    });
    assert.deepEqual(settled.patch.counters, {
      fixRounds: 3,
      correctionRounds: 2,
    });
    assert.equal(settled.patch.pipelineState.additionalFixRounds, 4);
    assert.equal(settled.patch.pipelineState.stepImplementation, null);
    assert.equal(
      settled.patch.pipelineState.candidateReviewedFingerprint,
      null,
    );
    assert.equal(
      replacementCorrectionConsumed(settled.patch.pipelineState, "review"),
      true,
    );

    assert.doesNotThrow(() =>
      normalizeExecutionState(JSON.parse(JSON.stringify(result.pipelineState))),
    );
    if (mode === "combined") {
      const state = result.pipelineState;
      assert.equal(
        state.effectiveValidation[0].amendment.confirmationFingerprint,
        hash("accepted amendment"),
      );
      assert.equal(state.bootstrapProgress.worker.work, null);
      assert.equal(state.bootstrapProgress.reviewer.work, null);
      assert.equal(state.inventoryChangeCertificate, null);
      assert.ok(
        f.transitions.every(
          ({ options }) => options?.kind !== "inventory-change-certified",
        ),
      );

      // Every saved enabled checkpoint migrates with unchanged authority.
      for (const { patch } of f.transitions) {
        if (!patch?.pipelineState?.settings) continue;
        const { automaticCommitSplitting, ...saved } =
          patch.pipelineState.settings;
        assert.equal(automaticCommitSplitting, true);
        const migrated = planExecutionPipeline.migrations[38]({
          pipelineState: { ...patch.pipelineState, settings: saved },
        });
        assert.deepEqual(migrated, patch.pipelineState);
      }
      const unprepared = structuredClone(result.pipelineState);
      unprepared.replacementExecution.separations = [];
      assert.throws(
        () => normalizeExecutionState(unprepared),
        /prepared revision authority/u,
      );
      for (const patch of [
        { captureRevision: 0 },
        { revision: 999 },
        { phase: "unknown" },
        {
          operationId:
            result.pipelineState.replacementExecution.separations[0]
              .preservationId,
        },
      ]) {
        const forged = structuredClone(result.pipelineState);
        Object.assign(forged.replacementExecution.separations[0], patch);
        assert.throws(() => normalizeExecutionState(forged));
      }
    }
  });
}

for (const phase of ["commit-size", "effective-plan", "revision-validation"]) {
  test(`read-only mutation in ${phase} pauses the contaminated run before preservation or commit`, async (t) => {
    const { f, captured, commits } = await fixture(t, { mutatePhase: phase });
    const paused = await f.run();
    assert.equal(paused.pause.reason, "read_only_agent_mutated_repository");
    assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(commits(), 0);
    assert.equal(captured.size, 0);
    assert.throws(() =>
      planExecutionPipeline.validateResumeAction(paused, null),
    );
  });
}

async function createReplacementGuardFixture(t, settings) {
  const { mode, finalization: policy } = settings;
  const finalization = finalizationPassed();
  const f = await createFixture(t, {
    mode,
    worker: [],
    reviewer: [],
    workWorker: [implementationCompleted(), checkAndFix(), finalization],
  });
  const { clarificationPath, projectPath, runtime } = f;
  const transcript = {
    artifactRoot: projectPath,
    transcriptPath: clarificationPath,
  };
  const initial = await runtime.clarifications.ensureTranscript(transcript);
  const frozen = await runtime.clarifications.freezeTranscript({
    ...transcript,
    expectedHash: initial.hash,
  });
  const { task, plan, taskClarifications, context } =
    await runtime.readInputs();
  const {
    summary: workerSummary,
    requiredChecks,
    validationInfrastructure,
    capabilityRequirements,
    environmentBlockers,
  } = bootstrapReady("Worker");
  const workerValidation = {
    requiredChecks,
    validationInfrastructure,
    capabilityRequirements,
    environmentBlockers,
  };
  const reviewerValidation = mode === "lazy" ? null : workerValidation;
  const validationSchedule = deriveValidationSchedule(
    [workerValidation, reviewerValidation],
    1,
  );
  const { skillPath } = finalization;
  const guidance = await runtime.finalization.inspectFile({
    path: skillPath,
    policy,
  });
  const infrastructure = await runtime.git.validationInfrastructureFingerprint({
    paths: validationInfrastructure.filter((path) => path !== skillPath),
  });
  const backendVersions = {
    worker: (await runtime.adapters.worker.probe()).version,
  };
  if (mode !== "lazy") {
    backendVersions.reviewer = (
      await runtime.adapters.reviewer.probe()
    ).version;
    backendVersions.arbiter = null;
  }
  const repositoryBaseline = await runtime.git.snapshot({
    allowedPaths: [clarificationPath],
  });
  const checkpoint = await runtime.transition(
    {
      hashes: {
        task: task.hash,
        plan: plan.hash,
        taskClarifications: taskClarifications?.hash ?? null,
        context: context?.hash ?? null,
        executionClarifications: frozen.hash,
      },
      pipelineState: {
        ...createPlanExecutionState({ settings }),
        workflowState: "IMPLEMENT",
        currentStep: 1,
        preflightComplete: true,
        repositoryBaseline,
        backendVersions,
        clarificationRoot: projectPath,
        clarificationPath,
        clarificationFrozen: true,
        canonicalPlan: canonicalExecutionPlan(plan.content),
        workerSummary,
        reviewerSummary:
          mode === "lazy" ? null : bootstrapReady("Reviewer").summary,
        resolvedSummary:
          mode === "lazy" ? workerSummary : reconciliationResolved().summary,
        workerValidation,
        reviewerValidation,
        finalizationGuidance: createFinalizationGuidanceDecision({
          configuredPolicy: policy,
          skillPath,
          selectedFileFingerprint: guidance.fingerprint,
          selection: "file",
        }),
        requiredChecks: scheduledChecks({ validationSchedule }, 1),
        validationSchedule,
        validationInfrastructure,
        validationInfrastructureFingerprint: hash(
          JSON.stringify({
            infrastructure,
            finalizationFile: guidance.fingerprint,
          }),
        ),
      },
    },
    {},
  );
  planExecutionPipeline.workflow.validateRun(checkpoint);
  runtime.preservation = {
    async capture() {
      assert.fail("Unsplit candidate attempted preservation capture.");
    },
  };
  return f;
}

async function assertUnsplitCommit(f, result, expectedTurns) {
  const state = result.pipelineState;
  assert.equal(state.workflowState, "DONE", JSON.stringify(result.pause));
  const { head, subject } = await f.runtime.git.inspectHead();
  assert.equal(subject, "feat(test): add behavior");
  assert.deepEqual(state.completedCommits, [head]);
  assert.deepEqual(state.effectivePlanRevisions.revisions, []);
  assert.deepEqual(
    effectivePlanAuthority(state).steps.map(({ subject }) => subject),
    [subject],
  );
  assert.deepEqual(state.replacementExecution.separations, []);
  for (const { schema } of Object.values(f.calls).flat()) {
    assert.notEqual(schema, COMMIT_SIZE_ASSESSMENT_SCHEMA);
    assert.notEqual(schema, EFFECTIVE_PLAN_REVIEW_SCHEMA);
  }
  assert.deepEqual(
    f.transitions
      .filter(({ kind }) => kind === "turn-started")
      .map(({ activeTurn: { role, phase } }) => [role, phase]),
    expectedTurns,
  );
}

test("the exact threshold does not assess, separate or grant revision authority", async (t) => {
  const f = await createReplacementGuardFixture(t, {
    ...SETTINGS,
    mode: "combined",
  });
  const start = f.currentRun.pipelineState;
  const candidatePath = "implementation-1.txt";
  await writeFile(join(f.projectPath, candidatePath), "implemented step 1\n");
  const candidate = await f.runtime.git.snapshot({
    allowedPaths: start.repositoryBaseline.allowedPaths,
  });
  f.persistPipelineState({
    ...start,
    workflowState: candidateCheckpoint(start.settings),
    repositoryBaseline: candidate,
    stepImplementation: { ...implementationEvidence(start), accepted: true },
    workReports: [
      {
        step: 1,
        phase: "IMPLEMENT",
        summary: implementationCompleted().summary,
      },
    ],
  });
  let measured = false;
  f.runtime.git.measureChanges = async ({
    baseHead,
    expectedContentFingerprint,
  }) => {
    assert.equal(baseHead, start.repositoryBaseline.head);
    assert.equal(expectedContentFingerprint, candidate.contentFingerprint);
    measured = true;
    return {
      baseHead,
      contentFingerprint: expectedContentFingerprint,
      changedLines: 2700,
      changedPaths: [candidatePath],
      additions: 2700,
      deletions: 0,
      binaryPaths: [],
      gitlinkPaths: [],
    };
  };
  const result = await f.run({ mode: "combined" });
  await assertUnsplitCommit(f, result, [
    ["worker", "check-and-fix"],
    ["worker", "clean-confirm"],
    ["reviewer", "review"],
    ["worker", "finalize"],
    ["reviewer", "confirm"],
    ["worker", "commit"],
  ]);
  assert.equal(measured, true);
  assert.deepEqual(result.pipelineState.commitSizeAssessment, {
    eligible: true,
    lineages: [],
  });
  assert.equal(
    result.pipelineState.finalizedFingerprint,
    candidate.contentFingerprint,
  );
  assert.equal(
    result.pipelineState.reviewedFingerprint,
    candidate.contentFingerprint,
  );
});

test("lazy frozen-disabled splitting executes the predefined commit through ordinary gates", async (t) => {
  const f = await createReplacementGuardFixture(t, {
    ...SETTINGS,
    mode: "lazy",
    automaticCommitSplitting: false,
  });
  f.runtime.git.measureChanges = async () => {
    assert.fail("Disabled splitting measured changes.");
  };
  // A changed runtime setting cannot enable the frozen disabled run.
  const result = await f.run({ mode: "lazy", automaticCommitSplitting: true });
  await assertUnsplitCommit(f, result, [
    ["worker", "implement"],
    ["worker", "check-and-fix"],
    ["worker", "clean-confirm"],
    ["worker", "finalize"],
    ["worker", "confirm"],
    ["worker", "commit"],
  ]);
  assert.equal(result.pipelineState.settings.automaticCommitSplitting, false);
  assert.deepEqual(result.pipelineState.commitSizeAssessment, {
    eligible: false,
    lineages: [],
  });
});

const defaultExecutionSettings = Object.fromEntries(
  Object.entries(planExecutionPipeline.settings).map(([name, definition]) => [
    name,
    definition.defaultValue,
  ]),
);

test("new commit-plan runs are eligible for splitting by default", () => {
  const current = createPlanExecutionState({
    settings: { ...defaultExecutionSettings, mode: "combined" },
  });
  assert.equal(current.planKind, "commit");
  assert.equal(current.commitSizeAssessment.eligible, true);
});

test("version-31 migration keeps legacy eligibility disabled without resetting effects or accounting", () => {
  const current = createPlanExecutionState({
    settings: { ...SETTINGS, mode: "combined" },
  });
  const legacy = {
    ...current,
    commitSizeAssessment: { eligible: false, lineages: [] },
  };
  delete legacy.replacementExecution;
  const migrated = planExecutionPipeline.migrations[31]({
    pipelineState: legacy,
  });
  assert.equal(migrated.commitSizeAssessment.eligible, false);
  assert.deepEqual(migrated.replacementExecution, {
    separations: [],
    corrections: [],
    findingAccounting: [],
    inputChanges: [],
  });
  for (const field of Object.keys(legacy))
    assert.deepEqual(migrated[field], legacy[field]);
  const frozen = planExecutionPipeline.migrations[38]({
    pipelineState: migrated,
  });
  assert.equal(frozen.settings.automaticCommitSplitting, false);
  assert.doesNotThrow(() => normalizeExecutionState(frozen));
});
