import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { main } from "../../../src/cli.js";
import { inspectFinalizationFile } from "../../../src/config/index.js";
import { createMcpControlPlane } from "../../../src/mcp/index.js";
import { preparePipelineMigration } from "../../../src/runner/migration.js";

import {
  attachOutputExhaustion,
  outputExhaustion,
} from "../../../test/support/output-exhaustion.js";

import {
  planExecutionPipeline,
  createPlanExecutionState,
  runPlanExecution,
} from "../src/index.js";
import { normalizeExecutionState } from "../src/bootstrap-progress.js";
import {
  APPLICABILITY_BATCH_SCHEMA,
  REPOSITORY_DISCOVERY_SCHEMA,
} from "../src/bootstrap-unit-schemas.js";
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
import {
  COMMIT_SIZE_ASSESSMENT_SCHEMA,
  recordCommitSizeDecision,
} from "../src/commit-size-assessment.js";
import {
  currentSplitExceedsEffectivePlan,
  EFFECTIVE_PLAN_REVIEW_SCHEMA,
} from "../src/effective-plan.js";
import { effectivePlanAuthority } from "../src/plan-position.js";
import { commitGatePassed } from "../src/gate-evidence.js";
import {
  candidateCheckpoint,
  selectResolutionRoute,
} from "../src/mode-policy.js";
import { canonicalExecutionPlan } from "../src/step-policy.js";
import {
  deriveValidationSchedule,
  scheduledChecks,
  validationEvidenceFingerprint,
} from "../src/validation-schedule.js";
import {
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  DISPUTE_RECONSIDERATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  IMPLEMENTATION_SCHEMA,
  PLAN_COMPATIBILITY_SCHEMA,
  REVIEW_SCHEMA,
} from "../src/schemas.js";
import {
  atRepairVersions,
  bootstrapReady,
  bootstrapCapacityExhausted,
  bootstrapProductDecision,
  checkAndFix,
  createExhaustedReplacementReviewCheckpoint,
  createFindingOverrideBatch,
  createFindingOverrideCheckpoint,
  createFixture,
  createLegacyFindingReviewCheckpoint,
  createPrimaryFindingAnswerCheckpoints,
  createReplacementWorkflowFixture as fixture,
  createSiblingDisputeAnswerCheckpoints,
  finalizationPassed,
  hash,
  implementationCompleted,
  overflowingReplacementPlan,
  reconciliationResolved,
  reconsideration,
  replacementPlan,
  resolution,
  reviewFindings,
  reviewProductDecision,
  SETTINGS,
  sizeAssessmentPlan,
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

test("restore admission rejects oversized and inaccessible sources at one restore intent", async (t) => {
  const binary = Buffer.from([0, 255, 128, 13, 10]);
  const { f, captured, restored, commits } = await fixture(t, {
    futureContent: binary,
  });
  const requests = [];
  f.runtime.adapters.worker.canReadFiles = async (request) => {
    requests.push(request);
    return false;
  };
  const read = f.runtime.preservation.read;
  f.runtime.preservation.read = async (id) => {
    const saved = await read(id);
    return {
      ...saved,
      source: { ...saved.source, manifestPath: "x".repeat(64 * 1024) },
    };
  };
  let intent;
  let authority;
  // Every stop keeps the same recorded intent and leaves the candidate intact.
  const assertRestoreStop = async (paused, code) => {
    assert.equal(paused.pause.reason, "environment_blocked");
    assert.equal(paused.pause.code, code);
    assert.deepEqual(
      paused.pipelineState.replacementExecution.separations[0],
      intent,
    );
    assert.deepEqual(effectivePlanAuthority(paused.pipelineState), authority);
    for (const { after } of captured.get(intent.preservationId).changes)
      assert.equal(
        hash(await readFile(join(f.projectPath, after.path))),
        after.hash,
      );
    assert.deepEqual(await readFile(join(f.projectPath, "future.txt")), binary);
    assert.equal(captured.size, 1);
    assert.equal(restored.size, 0);
    assert.equal(commits(), 0);
  };
  const capacity = await f.run();
  const separation = capacity.pipelineState.replacementExecution.separations[0];
  assert.equal(separation.phase, "restore");
  intent = structuredClone(separation);
  authority = structuredClone(effectivePlanAuthority(capacity.pipelineState));
  const capacityCode = "ERR_REPLACEMENT_CONTEXT_CAPACITY_EXHAUSTED";
  await assertRestoreStop(capacity, capacityCode);
  // Capacity is checked before any exact-file admission request.
  assert.equal(requests.length, 0);
  await assertRestoreStop(await f.run(), capacityCode);
  f.runtime.preservation.read = read;
  const unavailable = "ERR_REPLACEMENT_SOURCE_UNAVAILABLE";
  await assertRestoreStop(await f.run(), unavailable);
  const saved = await read(intent.preservationId);
  assert.equal(saved.changes[0].after.hash, hash(binary));
  const request = {
    access: "workspace-write",
    paths: [
      saved.source.manifestPath,
      ...saved.changes.map(({ after }) =>
        join(saved.source.blobDirectory, after.hash),
      ),
    ],
  };
  assert.deepEqual(requests, [request]);
  await assertRestoreStop(await f.run(), unavailable);
  assert.deepEqual(requests, [request, request]);
  // An adapter without exact-file admission cannot authorize separation.
  delete f.runtime.adapters.worker.canReadFiles;
  await assertRestoreStop(await f.run(), unavailable);
  f.runtime.adapters.worker.canReadFiles = async () => true;
  assert.equal((await f.run()).pipelineState.workflowState, "DONE");
  assert.equal(captured.size, 1);
  assert.deepEqual([...restored.keys()], [intent.operationId]);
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

test("versioned finding decisions survive replacement execution and strict reload without activating in a sibling", async (t) => {
  const finding = reviewFindings("R1").findings[0];
  const { f } = await fixture(t, {
    ownedFinding: finding,
    reconsiderOwnedFinding: true,
    decisionRole: "worker",
    crash: "restore",
  });
  const decision = await f.run();
  assert.equal(decision.pause.reason, "product_decision_required");
  const [owned] = decision.pipelineState.replacementExecution.findingAccounting;
  assert.equal(owned.fingerprint, hash(JSON.stringify(finding)));
  assert.deepEqual(owned.reviewReconsideration, [finding.id]);

  attachOutputExhaustion(f);
  let compatibilityTurns = 0;
  let repaired = false;
  let reviewed = false;
  const runWorker = f.runtime.adapters.worker.run;
  f.runtime.adapters.worker.run = async (request) => {
    if (request.schema === PLAN_COMPATIBILITY_SCHEMA) {
      assert.equal(request.access, "read-only");
      const state = f.currentRun.pipelineState;
      assert.equal(state.workflowState, "IMPLEMENT");
      assert.equal(state.clarificationFrozen, false);
      assert.equal(state.pendingEdit, null);
      assert.deepEqual(state.effectiveValidation, []);
      assert.deepEqual(
        state.replacementExecution.inputChanges.at(-1).reports,
        [],
      );
      assert.deepEqual(state.reviewReconsideration, []);
      assert.deepEqual(state.replacementExecution.findingAccounting[0], owned);
      if (++compatibilityTurns === 1)
        throw outputExhaustion({ effect: "none" });
    }
    if (request.schema === CHECK_AND_FIX_SCHEMA && !repaired) {
      assert.equal(compatibilityTurns, 2);
      repaired = true;
      const response = await runWorker(request);
      await writeFile(join(request.cwd, "repair.txt"), "Candidate repair.\n");
      return { ...response, structured: checkAndFix("CHANGED") };
    }
    return runWorker(request);
  };
  const runReviewer = f.runtime.adapters.reviewer.run;
  f.runtime.adapters.reviewer.run = async (request) => {
    if (request.schema === CANDIDATE_REVIEW_SCHEMA) {
      if (f.currentRun.pipelineState.currentStep === 1) {
        assert.ok(repaired);
        assert.match(request.prompt, /as requested by the Arbiter:\nR1/u);
        reviewed = true;
      } else {
        assert.doesNotMatch(request.prompt, /as requested by the Arbiter/u);
      }
    }
    return runReviewer(request);
  };
  f.writeClarification(`${f.readClarification()}Behavior A.\n`);

  const interrupted = await f.run();
  const reloaded = JSON.parse(JSON.stringify(interrupted));
  planExecutionPipeline.workflow.validateRun(reloaded);
  assert.equal(reloaded.pause.reason, "output_exhausted");
  assert.equal(reloaded.pause.resumeState, "IMPLEMENT");
  assert.equal(reloaded.pipelineState.compatibilityCheckRequired, true);
  assert.deepEqual(reloaded.pipelineState.reviewReconsideration, []);
  assert.deepEqual(
    reloaded.pipelineState.replacementExecution.findingAccounting,
    [owned],
  );
  await assert.rejects(
    runPlanExecution({ run: reloaded, runtime: f.runtime, settings: SETTINGS }),
    /Interrupted restoration/u,
  );
  const result = await f.run();
  assert.equal(compatibilityTurns, 2);
  assert.ok(reviewed);
  assert.equal(
    result.pipelineState.workflowState,
    "DONE",
    JSON.stringify(result.pause),
  );
  const saved = result.pipelineState.replacementExecution.findingAccounting[0];
  assert.equal(saved.fingerprint, hash(JSON.stringify(finding)));
  assert.equal(saved.disputeCounts.R1, 1);
  assert.equal(saved.findingArbitrations[0].direction, "REVIEWER_CORRECT");
  assert.deepEqual(saved.reviewReconsideration, []);
  const ready = f.transitions.find(
    ({ patch }) =>
      patch?.pipelineState?.replacementExecution.separations[0]?.phase ===
      "ready",
  ).patch.pipelineState;
  assert.deepEqual(ready.reviewReconsideration, []);
  assert.deepEqual(
    ready.replacementExecution.findingAccounting[0].reviewReconsideration,
    [finding.id],
  );
  const candidate = f.transitions.find(
    ({ patch }) =>
      patch?.pipelineState?.replacementExecution.separations[0]?.phase ===
        "ready" &&
      patch.pipelineState.stepImplementation?.accepted &&
      patch.pipelineState.workflowState === "CHECK_AND_FIX",
  ).patch.pipelineState;
  assert.deepEqual(candidate.reviewReconsideration, [finding.id]);
  assert.deepEqual(result.pipelineState.disputeCounts, {});
  assert.deepEqual(result.pipelineState.findingArbitrations, []);
  assert.doesNotThrow(() =>
    normalizeExecutionState(structuredClone(result.pipelineState)),
  );
  for (const change of [
    { revision: 999 },
    { fingerprint: hash("unowned version") },
    { disputeCounts: { R2: 1 } },
  ]) {
    const forged = structuredClone(result.pipelineState);
    Object.assign(forged.replacementExecution.findingAccounting[0], change);
    assert.throws(() => normalizeExecutionState(forged));
  }
});

test("operator grants for distinct same-ID findings survive replacement reconvergence", async (t) => {
  const { completed, candidate, terminal, fingerprint, commitCount } =
    await createFindingOverrideBatch(t, { fullBatch: false });
  const state = completed.pipelineState;
  assert.equal(state.workflowState, "DONE", JSON.stringify(completed.pause));
  assert.equal(commitCount, 2);
  assert.equal(state.findingOverrides.length <= MAX_FINDING_OVERRIDES, true);
  assert.equal(state.findingHistory.overrides.length > 0, true);
  assert.ok(
    [...candidate, terminal].every((finding) =>
      findingOverrideApplies(state, finding, fingerprint),
    ),
  );
  assert.equal(commitGatePassed(state), true);
});

test("answer recovery keeps a sibling-local dispute through combined primary convergence", async (t) => {
  const { f, owned, local, disputes, resume } =
    await createSiblingDisputeAnswerCheckpoints(t);

  const { result, reportedPrimary, conflictReviews } = await resume();
  assert.equal(
    result.pause?.reason,
    "output_exhausted",
    JSON.stringify(result.pause),
  );
  assert.equal(result.pause.resumeState, "RESOLVE_FINDINGS");
  assert.ok(reportedPrimary);
  assert.equal(conflictReviews, 2);
  assert.deepEqual(result.pipelineState.findings, [owned]);
  assert.deepEqual(result.pipelineState.pendingDisputes, []);
  const withdrawal = result.pipelineState.workReports.find(
    ({ phase }) => phase === "RECONSIDER_DISPUTES",
  );
  assert.equal(withdrawal.decisions[0].direction, "WITHDRAW");
  const confirmation = f.transitions.find(({ patch }) =>
    patch?.pipelineState?.primaryFindings.some(
      ({ problem }) => problem === owned.problem,
    ),
  ).patch.pipelineState;
  assert.deepEqual(confirmation.pendingDisputes, disputes);
  assert.deepEqual(confirmation.disputeCounts, { R1: 1 });
  assert.deepEqual(confirmation.reviewReconsideration, []);
  assert.deepEqual(confirmation.previousFindings, [local]);
  assert.deepEqual(confirmation.sameFindingRounds, { R1: 1 });
  const [record] = confirmation.replacementExecution.findingAccounting;
  assert.deepEqual(record.pendingDisputes, []);
  assert.deepEqual(record.sameFindingRounds, { R1: 1 });
});

async function assertFullBatchDispute(t, direction) {
  const { f } = await fixture(t, { mode: "independent" });
  const full = reviewFindings(
    "R2",
    ...Array.from({ length: 31 }, (_, index) => `R${index + 4}`),
  );
  const reports = [
    reviewFindings("R2", "R3"),
    reviewFindings("R2", "R3"),
    full,
    reviewFindings("R2"),
  ];
  let reviewCount = 0;
  let resolutions = 0;
  const runReviewer = f.runtime.adapters.reviewer.run;
  f.runtime.adapters.reviewer.run = async (request) => {
    if (f.currentRun.pipelineState.currentStep === 2) {
      if (request.schema === CANDIDATE_REVIEW_SCHEMA) {
        assert.ok(reviewCount < 4);
        const { findings } = reports[reviewCount++];
        return {
          sessionId: request.session?.id ?? "sibling-review",
          structured: {
            status: "FINDINGS",
            findings,
            question: "",
            options: [],
            whyBlocked: "",
            evidence: [],
          },
        };
      }
      if (request.schema === DISPUTE_RECONSIDERATION_SCHEMA) {
        const { pipelineState, counters } = f.currentRun;
        assert.deepEqual(pipelineState.findings, [reports[1].findings.at(-1)]);
        assert.deepEqual(pipelineState.previousFindings, full.findings);
        assert.equal(pipelineState.sameFindingRounds.R2, 2);
        assert.equal(pipelineState.sameFindingRounds.R3, 2);
        assert.equal(Object.keys(pipelineState.sameFindingRounds).length, 33);
        assert.throws(
          () =>
            planExecutionPipeline.validateCheckpoint(
              atRepairVersions(f.currentRun, 33, 49),
            ),
          /Scoped finding evidence requires execution state 50/u,
        );
        assert.equal(counters.correctionRounds, 2);
        return {
          sessionId: request.session.id,
          structured: reconsideration(direction, "R3"),
        };
      }
    }
    return runReviewer(request);
  };
  const runWorker = f.runtime.adapters.worker.run;
  f.runtime.adapters.worker.run = async (request) => {
    if (request.schema === FINDING_RESOLUTION_SCHEMA) {
      assert.ok(++resolutions <= 2);
      return {
        sessionId: request.session?.id ?? "sibling-resolution",
        structured: {
          result: resolution(
            { id: "R2", decision: "FIX" },
            { id: "R3", decision: resolutions === 2 ? "DISPUTE" : "FIX" },
          ),
        },
      };
    }
    return runWorker(request);
  };

  const run = await f.run({ maxSameFindingRounds: 2 });
  assert.equal(run.pause?.reason, "no_progress", JSON.stringify(run.pause));
  const upheld = direction === "UPHOLD";
  assert.deepEqual(run.pause.findingIds, [upheld ? "R3" : "R2"]);
  assert.equal(reviewCount, upheld ? 3 : 4);
  assert.equal(run.counters.correctionRounds, 2);
  assert.equal(run.pipelineState.sameFindingRounds.R2, 2);
  if (upheld) {
    assert.deepEqual(run.pipelineState.findings, [reports[1].findings[1]]);
    assert.equal(run.pipelineState.sameFindingRounds.R3, 2);
  }
  assert.deepEqual(run.pipelineState.pendingDisputes, []);
}

for (const direction of ["UPHOLD", "WITHDRAW"]) {
  test(`a full batch preserves spent rounds when a deferred dispute returns ${direction}`, (t) =>
    assertFullBatchDispute(t, direction));
}

for (const atomicAssessment of [false, true]) {
  test(`primary repairs retain the stable count across a compatible answer on ${atomicAssessment ? "an atomic" : "a replacement"} lineage`, async (t) => {
    const { paused, interrupted, local, resume } =
      await createPrimaryFindingAnswerCheckpoints(t, { atomicAssessment });
    const predecessor = atRepairVersions(structuredClone(paused), 33, 49);
    delete predecessor.pipelineState.findingHistory;
    const migrated = preparePipelineMigration(
      predecessor,
      planExecutionPipeline,
    );
    assert.equal(
      migrated.pipelineStateVersion,
      planExecutionPipeline.stateVersion,
    );
    assert.deepEqual(migrated.pipelineState, predecessor.pipelineState);
    assert.deepEqual(migrated.pause, paused.pause);
    assert.equal(interrupted.pause?.reason, "output_exhausted");
    assert.equal(
      interrupted.pipelineStateVersion,
      planExecutionPipeline.stateVersion,
    );
    assert.equal(interrupted.pipelineState.compatibilityCheckRequired, true);
    planExecutionPipeline.workflow.validateRun(interrupted);
    assert.throws(
      () =>
        planExecutionPipeline.validateCheckpoint(
          atRepairVersions(interrupted, 33, 49),
        ),
      /Scoped finding evidence requires execution state 50/u,
    );
    const { result, repairs, confirmations } = await resume();
    assert.equal(
      result.pause?.reason,
      "no_progress",
      JSON.stringify(result.pause),
    );
    assert.equal(result.pause.resumeState, "CHECK_AND_FIX");
    assert.deepEqual(result.pause.findingIds, [local.id]);
    assert.equal(repairs, 3);
    assert.equal(confirmations, 3);
    assert.deepEqual(result.pipelineState.primaryFindings, [local]);
    assert.deepEqual(result.pipelineState.sameFindingRounds, { R1: 3 });
    if (atomicAssessment) {
      assert.deepEqual(
        result.pipelineState.effectivePlanRevisions.revisions,
        [],
      );
    } else {
      assert.deepEqual(
        result.pipelineState.replacementExecution.findingAccounting[0]
          .sameFindingRounds,
        {},
      );
    }
  });
}

for (const [checkpoint, atomicAssessment, evidenceOnly, unchangedRepair] of [
  ["REVIEW", false, false],
  ["CONFIRM", false, false],
  ["REVIEW", true, false],
  ["REVIEW", true, false, true],
  ["CONFIRM", false, "retry"],
  ["CONFIRM", false, "override"],
  ["CONFIRM", true, "mixed"],
  ["CONFIRM", true, "bounded"],
]) {
  const behavior =
    evidenceOnly === "override"
      ? "terminal evidence can be overridden after exhaustion without replacing the candidate override"
      : evidenceOnly === "mixed"
        ? "mixed evidence rejection preserves the exact candidate override through repair on an atomic lineage"
        : evidenceOnly === "bounded"
          ? "mixed fix and dispute retains its deferred payload with 32 candidate overrides"
          : evidenceOnly
            ? "evidence-only rejection retains exact candidate approval"
            : unchangedRepair
              ? "an unchanged repair after a compatible answer retains the exact candidate override"
              : `a same-ID finding after a compatible answer needs its own override at ${checkpoint}${atomicAssessment ? " on an atomic lineage" : ""}`;
  test(behavior, async (t) => {
    const evidence = await createFindingOverrideCheckpoint(t, {
      checkpoint,
      atomicAssessment,
      evidenceOnly,
      unchangedRepair,
      reuseFinalizationReceipt: true,
    });
    const {
      f,
      commits,
      owned,
      replacement,
      content,
      disputed,
      candidateFindings,
      fingerprint,
      action,
      result,
      evidenceRejections,
      evidenceFinalizations,
      unchangedRepairs,
    } = evidence;
    const bounded = evidenceOnly === "bounded";
    const mixed = evidenceOnly === "mixed" || bounded;
    if (unchangedRepair) {
      assert.equal(result.pipelineState.workflowState, "DONE");
      assert.equal(unchangedRepairs, 1);
      assert.equal(commits(), 1);
      assert.deepEqual(result.pipelineState.findingOverrides, [
        createContentFindingOverride(owned, fingerprint),
      ]);
      return;
    }
    if (bounded) {
      assert.equal(result.pause?.reason, "output_exhausted");
      assert.equal(result.pause.resumeState, "REVIEW");
      const saved = JSON.parse(JSON.stringify(result));
      planExecutionPipeline.workflow.validateRun(saved);
      const state = saved.pipelineState;
      assert.deepEqual(
        state.pendingDisputes.map(({ findingId }) => findingId),
        [disputed.id],
      );
      assert.deepEqual(state.previousFindings, [
        content,
        disputed,
        ...candidateFindings,
      ]);
      assert.equal(state.findingOverrides.length, 32);
      assert.ok(
        candidateFindings.every((finding) =>
          findingOverrideApplies(state, finding, fingerprint),
        ),
      );
      assert.throws(
        () =>
          normalizeExecutionState({
            ...state,
            findingOverrides: state.findingOverrides.slice(0, -1),
          }),
        /Supplemental previous findings require candidate overrides/u,
      );
      assert.throws(
        () =>
          planExecutionPipeline.validateCheckpoint(
            atRepairVersions(saved, 33, 49),
          ),
        /Scoped finding evidence requires execution state 50/u,
      );
      assert.equal(commits(), 0);
      return;
    }
    if (mixed) {
      assert.equal(result.pipelineState.workflowState, "DONE");
      assert.equal(commits(), 1);
      assert.equal(evidenceFinalizations, 2);
      assert.deepEqual(
        result.pipelineState.effectivePlanRevisions.revisions,
        [],
      );
      assert.deepEqual(result.pipelineState.candidateReviewResult.findingIds, [
        owned.id,
      ]);
      assert.deepEqual(result.pipelineState.findingOverrides, [
        createContentFindingOverride(owned, fingerprint),
      ]);
      const { patch } = f.transitions.find(
        ({ options }) => options.activity?.kind === "evidence-rejected",
      );
      assert.deepEqual(patch.pipelineState.previousFindings, [content, owned]);
      assert.deepEqual(patch.pipelineState.findings, [content]);
      assert.deepEqual(
        patch.pipelineState.finalizationRecovery.feedback.findings,
        [replacement, content],
      );
      assert.equal(commitGatePassed(result.pipelineState), true);
      return;
    }
    if (evidenceOnly) {
      assert.ok(evidenceRejections > 0);
      const { patch } = f.transitions.find(
        ({ options }) => options.activity?.kind === "evidence-rejected",
      );
      const recovery = patch.pipelineState;
      assert.equal(recovery.workflowState, "FINALIZE");
      assert.deepEqual(recovery.previousFindings, [owned]);
      assert.deepEqual(recovery.findingOverrides, [
        createContentFindingOverride(owned, fingerprint),
      ]);
      assert.deepEqual(recovery.finalizationRecovery.feedback.findings, [
        replacement,
      ]);
      assert.equal(recovery.candidateReviewedFingerprint, fingerprint);
      let completed = result;
      if (evidenceOnly === "override") {
        assert.equal(result.pause?.reason, "finalization_evidence_rejected");
        assert.equal(evidenceFinalizations, 3);
        assert.equal(commits(), 1);
        const predecessor = atRepairVersions(
          JSON.parse(JSON.stringify(result)),
          33,
          49,
        );
        delete predecessor.pipelineState.candidateReviewResult
          .findingFingerprints;
        predecessor.pipelineState.findingOverrides =
          predecessor.pipelineState.findingOverrides.map(
            ({ findingId, fingerprint }) => ({ findingId, fingerprint }),
          );
        for (const entry of predecessor.pipelineState.replacementExecution
          .findingAccounting)
          entry.findingOverrides = entry.findingOverrides.map(
            ({ findingId, fingerprint }) => ({ findingId, fingerprint }),
          );
        const saved = preparePipelineMigration(
          predecessor,
          planExecutionPipeline,
        );
        assert.deepEqual(saved.pipelineState, {
          ...predecessor.pipelineState,
          candidateReviewResult: {
            ...predecessor.pipelineState.candidateReviewResult,
            legacyOverrideFindingIds: [owned.id],
          },
        });
        assert.deepEqual(saved.pause, result.pause);
        planExecutionPipeline.workflow.validateRun(saved);
        planExecutionPipeline.validateResumeAction(saved, action);
        assert.ok(
          planExecutionPipeline.projections
            .pause(saved)
            .nextActions.some(
              ({ action }) =>
                action?.type === "override-finding" &&
                action.findingId === owned.id,
            ),
        );
        const terminal = await createLegacyFindingReviewCheckpoint(evidence);
        completed = terminal.completed;
        assert.equal(terminal.evidenceFinalizations, 4);
        assert.equal(terminal.evidenceRejections, 4);
        assert.equal(
          completed.pipelineState.reviewResult.validationChange,
          "REJECTED",
        );
        assert.deepEqual(completed.pipelineState.previousFindings, [owned]);
        assert.deepEqual(completed.pipelineState.reviewResult.findingReview, {
          findings: [replacement],
          finalizationFindingIds: [owned.id],
        });
        assert.deepEqual(completed.pipelineState.findingOverrides, [
          createContentFindingOverride(owned, fingerprint),
          {
            findingId: owned.id,
            fingerprint,
            findingFingerprint: hash(JSON.stringify(replacement)),
          },
        ]);
        assert.throws(
          () =>
            planExecutionPipeline.validateCheckpoint(
              atRepairVersions(completed, 33, 49),
            ),
          /Scoped finding evidence requires execution state 50/u,
        );
        const missingTerminalOverride = structuredClone(completed);
        missingTerminalOverride.pipelineState.findingOverrides.pop();
        assert.throws(() =>
          planExecutionPipeline.workflow.validateRun(missingTerminalOverride),
        );
        const missingCandidateOverride = structuredClone(completed);
        missingCandidateOverride.pipelineState.findingOverrides.shift();
        for (const entry of missingCandidateOverride.pipelineState
          .replacementExecution.findingAccounting)
          entry.findingOverrides = entry.findingOverrides.filter(
            (grant) =>
              grant.contentFindingFingerprint !== hash(JSON.stringify(owned)),
          );
        assert.throws(() =>
          planExecutionPipeline.workflow.validateRun(missingCandidateOverride),
        );
        const missingTerminalFindings = structuredClone(completed);
        delete missingTerminalFindings.pipelineState.reviewResult.findingReview;
        missingTerminalFindings.pipelineState.findingOverrides.pop();
        assert.equal(
          commitGatePassed(missingTerminalFindings.pipelineState),
          false,
        );
        assert.throws(() =>
          planExecutionPipeline.workflow.validateRun(missingTerminalFindings),
        );
        assert.throws(
          () =>
            planExecutionPipeline.validateCheckpoint(missingTerminalFindings),
          /Rejected terminal review requires finding evidence/u,
        );

        const { legacy } = terminal;
        const migrated = preparePipelineMigration(
          legacy,
          planExecutionPipeline,
        );
        assert.deepEqual(migrated.pipelineState.reviewResult.findingReview, {
          legacy: true,
        });
        assert.deepEqual(
          migrated.pipelineState.pendingCommit,
          legacy.pipelineState.pendingCommit,
        );
        assert.equal(commitGatePassed(migrated.pipelineState), true);
      }
      assert.equal(completed.pipelineState.workflowState, "DONE");
      assert.equal(commits(), 2);
      return;
    }
    assert.equal(
      result.pause?.reason,
      "output_exhausted",
      JSON.stringify(result.pause),
    );
    assert.equal(result.pause.resumeState, "RESOLVE_FINDINGS");
    assert.equal(
      result.pipelineState.repositoryBaseline.contentFingerprint,
      fingerprint,
    );
    assert.deepEqual(result.pipelineState.findings, [replacement]);
    assert.deepEqual(result.pipelineState.findingOverrides, []);
    if (atomicAssessment) {
      assert.deepEqual(
        result.pipelineState.effectivePlanRevisions.revisions,
        [],
      );
      assert.equal(
        result.pipelineState.replacementExecution.inputChanges[0].revision,
        0,
      );
      assert.equal(commits(), 0);
    } else {
      assert.deepEqual(
        result.pipelineState.replacementExecution.findingAccounting[0]
          .findingOverrides,
        [createContentFindingOverride(owned, fingerprint)],
      );
      assert.equal(commits(), 1);
    }
  });
}

test("a sibling cannot rename an unchanged owned finding to bypass its prior decisions", async (t) => {
  const { f, commits } = await fixture(t, {
    ownedFinding: reviewFindings("R1").findings[0],
    renamedSiblingFinding: true,
  });
  const result = await f.run();
  assert.equal(result.pause?.reason, "review_output_invalid");
  assert.equal(commits(), 1);
  const saved = result.pipelineState.replacementExecution.findingAccounting[0];
  assert.equal(saved.id, "R1");
  assert.equal(saved.disputeCounts.R1, 1);
  assert.equal(saved.findingArbitrations[0].direction, "REVIEWER_CORRECT");
  assert.equal(
    result.pipelineState.findings.some(({ id }) => id === "R2"),
    false,
  );
});

for (const mode of ["independent", "combined"]) {
  test(`${mode} retains a mixed fix/dispute through interrupted replacement reconstruction until reconsideration`, async (t) => {
    const { f, commits } = await fixture(t, {
      mode,
      boundaryLines: 2700,
      mixedDispute: true,
      crash: "restore",
    });
    await assert.rejects(f.run(), /Interrupted restoration/u);
    const dispute = structuredClone(f.currentRun.pipelineState.pendingDisputes);
    assert.equal(dispute[0].findingId, "R2");
    const result = await f.run();
    assert.equal(
      result.pipelineState.workflowState,
      "DONE",
      JSON.stringify(result.pause),
    );
    assert.equal(commits(), 2);
    const ready = f.transitions.find(
      ({ patch }) =>
        patch?.pipelineState?.replacementExecution.separations[0]?.phase ===
        "ready",
    ).patch.pipelineState;
    const accounting = (state) =>
      state.replacementExecution.findingAccounting.find(
        ({ id }) => id === "R2",
      );
    assert.deepEqual(ready.pendingDisputes, []);
    assert.deepEqual(accounting(ready).pendingDisputes, dispute);
    const candidate = f.transitions.find(
      ({ patch }) =>
        patch?.pipelineState?.stepImplementation?.accepted &&
        patch.pipelineState.replacementExecution.separations[0]?.phase ===
          "ready" &&
        patch.pipelineState.currentStep === 1 &&
        patch.pipelineState.workflowState ===
          (mode === "combined" ? "CHECK_AND_FIX" : "REVIEW"),
    ).patch.pipelineState;
    assert.deepEqual(candidate.pendingDisputes, dispute);
    const saved = accounting(result.pipelineState);
    assert.deepEqual(saved.pendingDisputes, []);
    assert.equal(saved.disputeCounts.R2, 1);
    assert.equal(saved.disputeHistory.length, 1);
    assert.equal(saved.disputeHistory[0].direction, "WITHDRAW");
    assert.equal(saved.disputeHistory[0].workerReason, dispute[0].reason);
    assert.doesNotThrow(() =>
      normalizeExecutionState(structuredClone(result.pipelineState)),
    );
  });
}

async function prepareReplacementAfterAnswer(
  { f, captured, commits },
  paused,
  checkpoint,
) {
  const before = structuredClone(paused.pipelineState);
  const [revision] = before.effectivePlanRevisions.revisions;
  const suspended = {
    before: revision.binding.assessment.inputFingerprint,
    checkpoint,
    revision: revision.number,
  };
  assert.equal(revision.accepted, true);
  assert.deepEqual(before.replacementExecution.inputChanges, [
    { ...suspended, after: null, validation: null, reports: [] },
  ]);
  assert.equal(before.pendingEdit.suspendedState, "IMPLEMENT");
  assert.equal(captured.size, 0);

  const contracts = new Map([
    [PLAN_COMPATIBILITY_SCHEMA, "compatibility"],
    [REPOSITORY_DISCOVERY_SCHEMA, "discovery"],
    [APPLICABILITY_BATCH_SCHEMA, "applicability"],
  ]);
  const turns = [];
  for (const [role, adapter] of Object.entries(f.runtime.adapters)) {
    const run = adapter.run;
    adapter.run = (request) => {
      const { schema, prompt, access } = request;
      const phase =
        schema === EFFECTIVE_PLAN_REVIEW_SCHEMA
          ? /^Phase: ([A-Z_]+)$/mu.exec(prompt)?.[1]
          : (contracts.get(schema) ?? f.currentRun.activeTurn.phase);
      turns.push([role, phase, access]);
      return run(request);
    };
  }
  const transitionOffset = f.transitions.length;
  const answer = `${f.readClarification()}Behavior A.\n`;
  f.writeClarification(answer);
  await assert.rejects(f.run(), /Interrupted prepared replacement/u);

  const transitions = f.transitions.slice(transitionOffset);
  const readyReceipt = transitions.find(
    ({ patch }) =>
      patch?.pipelineState?.replacementExecution.separations[0]?.phase ===
      "ready",
  ).patch;
  const ready = readyReceipt.pipelineState;
  assert.deepEqual(f.currentRun.pipelineState, ready);
  assert.equal(ready.workflowState, "IMPLEMENT");
  assert.equal(ready.currentStep, paused.pipelineState.currentStep);
  assert.equal(ready.clarificationFrozen, true);
  assert.equal(ready.compatibilityCheckRequired, false);
  assert.equal(ready.pendingEdit, null);
  assert.equal(ready.stepImplementation, null);
  assert.equal(ready.pendingCommit, null);
  assert.deepEqual(ready.completedCommits, []);
  assert.equal(commits(), 0);
  assert.deepEqual(ready.effectivePlanRevisions, before.effectivePlanRevisions);

  const hashes = { ...paused.hashes, executionClarifications: hash(answer) };
  assert.deepEqual(readyReceipt.hashes, hashes);
  const inputFingerprint = validationEvidenceFingerprint(hashes);
  const approvalFingerprint = validationEvidenceFingerprint([
    revision.fingerprint,
    inputFingerprint,
  ]);
  assert.notEqual(suspended.before, inputFingerprint);
  const { mode } = ready.settings;
  const discoveryRoles = mode === "lazy" ? ["worker"] : ["worker", "reviewer"];
  const approvals = [
    ...(mode === "independent" ? [] : ["CHECK_AND_FIX", "CLEAN_CONFIRM"]),
    ...(mode === "lazy" ? [] : ["REVIEW"]),
  ];
  assert.deepEqual(turns, [
    ["worker", "compatibility", "read-only"],
    ["worker", "plan-context", "read-only"],
    ...approvals.map((phase) => [
      phase === "REVIEW" ? "reviewer" : "worker",
      phase,
      "read-only",
    ]),
    ...discoveryRoles.flatMap((role) => [
      [role, "discovery", "read-only"],
      [role, "plan-context", "read-only"],
      [role, "applicability", "read-only"],
    ]),
  ]);
  assert.equal(ready.replacementExecution.inputChanges.length, 1);
  const [{ reports, ...binding }] = ready.replacementExecution.inputChanges;
  assert.deepEqual(binding, {
    ...suspended,
    after: inputFingerprint,
    validation: before.effectiveValidation[0] ?? null,
  });
  assert.deepEqual(
    reports.map(({ status, fingerprint }) => [status, fingerprint]),
    approvals.map(() => ["CLEAN", approvalFingerprint]),
  );

  const [rebound] = ready.effectiveValidation;
  assert.equal(ready.effectiveValidation.length, 1);
  assert.equal(rebound.revision, revision.number);
  for (const role of discoveryRoles)
    assert.equal(rebound[role].binding.inputFingerprint, inputFingerprint);
  if (mode === "lazy") assert.equal(rebound.reviewer, null);
  assert.deepEqual(ready.validationSchedule, rebound.schedule);
  assert.deepEqual(ready.requiredChecks, scheduledChecks(ready));
  assert.deepEqual(ready.requiredChecks, before.requiredChecks);
  assert.deepEqual(scheduledChecks(ready, 2), before.requiredChecks);
  const [separation] = ready.replacementExecution.separations;
  const capture = transitions.find(
    ({ patch }) =>
      patch?.pipelineState?.replacementExecution.separations[0]?.phase ===
      "capture",
  ).patch.pipelineState;
  assert.equal(captured.size, 1);
  assert.ok(captured.has(separation.preservationId));
  assert.deepEqual(capture.effectiveValidation, ready.effectiveValidation);
  assert.deepEqual(capture.validationSchedule, ready.validationSchedule);
  assert.deepEqual(
    capture.replacementExecution.inputChanges,
    ready.replacementExecution.inputChanges,
  );
  assert.doesNotThrow(() => normalizeExecutionState(structuredClone(ready)));
  return ready;
}

for (const [mode, decisionRole] of [
  ["lazy", "worker"],
  ["independent", "reviewer"],
  ["combined", "worker"],
  ["combined", "reviewer"],
]) {
  test(`${mode} resumes a compatible revision-discovery answer after ${decisionRole} requests it`, async (t) => {
    const workflow = await fixture(t, {
      mode,
      decisionRole,
      reuseFinalizationReceipt: true,
      stopAfterPreparation: true,
    });
    const { f } = workflow;
    const paused = await f.run();
    assert.equal(paused.pause?.reason, "product_decision_required");
    const assessment = structuredClone(
      paused.pipelineState.commitSizeAssessment,
    );
    const ready = await prepareReplacementAfterAnswer(
      workflow,
      paused,
      "IMPLEMENT",
    );
    const [change] = ready.replacementExecution.inputChanges;
    assert.equal(
      Boolean(change.validation?.worker),
      decisionRole === "reviewer",
    );
    assert.deepEqual(ready.commitSizeAssessment, assessment);
  });
}

for (const checkpoint of ["discovery", "review"]) {
  test(`interrupted ${checkpoint} decision preserves the producing replacement checkpoint`, async (t) => {
    const workflow = await fixture(
      t,
      checkpoint === "discovery"
        ? { decisionRole: "worker", stopAfterPreparation: true }
        : { lateDecisionStep: 1 },
    );
    const { f, commits } = workflow;
    const service = f.runtime.clarifications;
    const appends = [];
    f.runtime.clarifications = {
      ...service,
      async appendProductDecision(options) {
        const { number, expectedHash, resultHash } = options;
        appends.push({ number, expectedHash, resultHash });
        const result = await service.appendProductDecision(options);
        if (appends.length === 1) {
          throw Object.assign(new Error("Interrupted append readback"), {
            code: "ERR_CLARIFICATION_READ",
          });
        }
        return result;
      },
    };
    const pending = await f.run();
    assert.equal(pending.pause.reason, "clarification_append_interrupted");
    const intent = structuredClone(
      pending.pipelineState.pendingClarificationAppend,
    );
    const transcript = f.readClarification();
    const recoveryOffset = f.transitions.length;
    const paused = await f.run();
    assert.equal(paused.pause.reason, "product_decision_required");
    assert.equal(paused.pipelineState.pendingClarificationAppend, null);
    assert.equal(paused.counters.productDecisions, 1);
    assert.deepEqual(paused.sessionLineage, pending.sessionLineage);
    const recovery = f.transitions.slice(recoveryOffset);
    assert.deepEqual(
      recovery.filter(({ kind }) => kind === "turn-started"),
      [],
    );
    assert.equal(
      recovery.filter(({ patch }) => patch?.pipelineState?.pendingEdit).length,
      1,
    );
    const { number, expectedHash, resultHash } = intent;
    assert.deepEqual(appends, [
      { number, expectedHash, resultHash: undefined },
      { number, expectedHash, resultHash },
    ]);
    assert.equal(f.readClarification(), transcript);
    assert.equal(hash(transcript), resultHash);
    assert.equal(paused.pipelineState.pendingEdit.preEditorHash, resultHash);
    assert.equal(
      intent.checkpoint.workflowState,
      checkpoint === "discovery" ? "IMPLEMENT" : "REVIEW",
    );
    assert.equal(
      paused.pipelineState.replacementExecution.inputChanges[0].checkpoint,
      intent.checkpoint.workflowState,
    );
    if (checkpoint === "discovery") {
      await prepareReplacementAfterAnswer(
        workflow,
        paused,
        intent.checkpoint.workflowState,
      );
      assert.equal(f.currentRun.counters.productDecisions, 1);
      assert.equal(appends.length, 2);
      return;
    }

    const answerOffset = f.transitions.length;
    f.writeClarification(`${f.readClarification()}Behavior A.\n`);
    const result = await f.run();
    assert.equal(
      result.pipelineState.workflowState,
      "DONE",
      JSON.stringify(result.pause),
    );
    assert.equal(commits(), 2);
    assert.equal(result.counters.productDecisions, 1);
    const reboundGate = f.transitions
      .slice(answerOffset)
      .find(
        ({ patch }) =>
          patch?.pipelineState?.pendingCommit?.status === "consumed",
      ).patch.pipelineState;
    assert.equal(commitGatePassed(reboundGate), true);
    assert.doesNotThrow(() =>
      normalizeExecutionState(structuredClone(reboundGate)),
    );
    const stale = structuredClone(reboundGate);
    stale.replacementExecution.inputChanges[0].reports = [];
    assert.throws(
      () => normalizeExecutionState(stale),
      /Replacement approval requires current clarification evidence/u,
    );
  });
}

for (const change of ["frozen input", "read-only content"]) {
  test(`${change} drift after receipt archival persists the safety pause and historical inventories`, async (t) => {
    const { f, captured, commits } = await fixture(t, {
      decisionRole: "reviewer",
      crash: "input-acceptance",
    });
    assert.equal((await f.run()).pause?.reason, "product_decision_required");
    f.writeClarification(`${f.readClarification()}Behavior A.\n`);
    await assert.rejects(f.run(), /Interrupted input acceptance/u);
    const before = structuredClone(f.currentRun.pipelineState);
    assert.deepEqual(before.effectiveValidation, []);
    assert.ok(before.replacementExecution.inputChanges.at(-1).validation);
    if (change === "frozen input")
      await writeFile(join(f.taskPath, "task.md"), "Changed frozen task.\n");
    else {
      const original = f.runtime.adapters.worker.run;
      f.runtime.adapters.worker.run = async (request) => {
        assert.equal(request.access, "read-only");
        await writeFile(join(f.projectPath, "source.js"), "Unexpected edit.\n");
        return original(request);
      };
    }
    const result = await f.run();
    assert.equal(
      result.pause?.reason,
      change === "frozen input"
        ? "task_input_changed"
        : "read_only_agent_mutated_repository",
    );
    for (const field of [
      "workerValidation",
      "reviewerValidation",
      "replacementExecution",
    ])
      assert.deepEqual(result.pipelineState[field], before[field]);
    assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(result.pipelineState.resolvedSummary, null);
    assert.equal(result.pipelineState.currentStep, null);
    assert.equal(result.pipelineState.validationSchedule, null);
    assert.equal(result.pipelineState.stepImplementation, null);
    assert.equal(result.pipelineState.candidateReviewedFingerprint, null);
    assert.equal(result.pipelineState.finalizedFingerprint, null);
    assert.doesNotThrow(() => normalizeExecutionState(result.pipelineState));
    assert.throws(() =>
      planExecutionPipeline.validateResumeAction(result, null),
    );
    assert.equal(captured.size, 0);
    assert.equal(commits(), 0);
  });
}

test("an interrupted clarification-bound plan rejection resumes without discovery or workspace effects", async (t) => {
  const { f, turns, captured, restored, commits } = await fixture(t, {
    decisionRole: "worker",
    rejectInputReview: true,
    crash: "input-review",
  });
  assert.equal((await f.run()).pause?.reason, "product_decision_required");
  f.writeClarification(`${f.readClarification()}Behavior A.\n`);
  await assert.rejects(f.run(), /Interrupted input-review publication/u);
  const rejected = structuredClone(f.currentRun.pipelineState);
  const turnCount = turns.length;
  const result = await f.run();
  assert.equal(result.pause?.reason, "plan_revision_required");
  assert.deepEqual(result.pause.evidence, [
    "The answer invalidates the replacement boundaries.",
  ]);
  assert.deepEqual(
    result.pipelineState.replacementExecution,
    rejected.replacementExecution,
  );
  assert.deepEqual(
    result.pipelineState.commitSizeAssessment,
    rejected.commitSizeAssessment,
  );
  assert.deepEqual(
    result.pipelineState.effectivePlanRevisions,
    rejected.effectivePlanRevisions,
  );
  assert.equal(turns.length, turnCount);
  assert.equal(captured.size, 0);
  assert.equal(restored.size, 0);
  assert.equal(commits(), 0);
});

test("a compatible answer on an amended sibling refreshes selected revision evidence without restoring committed work", async (t) => {
  const { f, captured, restored, commits } = await fixture(t, {
    lateDecisionStep: 2,
    amendment: 2,
  });
  const paused = await f.run();
  assert.equal(paused.pause?.reason, "product_decision_required");
  assert.equal(commits(), 1);
  f.writeClarification(`${f.readClarification()}Behavior A.\n`);
  const result = await f.run();
  assert.equal(
    result.pipelineState.workflowState,
    "DONE",
    JSON.stringify(result.pause),
  );
  assert.equal(commits(), 2);
  assert.equal(captured.size, 1);
  assert.equal(restored.size, 1);
  assert.equal(
    result.pipelineState.effectiveValidation[0].worker.binding.step,
    2,
  );
  assert.doesNotThrow(() =>
    normalizeExecutionState(structuredClone(result.pipelineState)),
  );
});

test("combined reconstructs a correction-grown split after interrupted restoration without renewing accounting", async (t) => {
  const { f, restored, commits } = await fixture(t, {
    mode: "combined",
    boundaryLines: 2700,
    repairGrowth: true,
    crash: "restore",
    reuseFinalizationReceipt: true,
  });
  await assert.rejects(f.run(), /Interrupted restoration/u);
  const before = structuredClone(f.currentRun);
  assert.equal(before.pipelineState.pendingCorrection, true);
  assert.equal(before.counters.fixRounds, 1);
  const result = await f.run();
  assert.equal(
    result.pipelineState.workflowState,
    "DONE",
    JSON.stringify(result.pause),
  );
  assert.equal(commits(), 2);
  assert.equal(restored.size, 1);
  const ready = f.transitions.find(
    ({ patch }) =>
      patch?.pipelineState?.replacementExecution.separations[0]?.phase ===
      "ready",
  );
  assert.equal(ready.patch.pipelineState.pendingCorrection, false);
  assert.equal(ready.patch.counters.fixRounds, before.counters.fixRounds);
  assert.deepEqual(
    ready.patch.pipelineState.effectivePlanRevisions,
    before.pipelineState.effectivePlanRevisions,
  );
  assert.doesNotThrow(() =>
    normalizeExecutionState(structuredClone(result.pipelineState)),
  );
});

for (const mode of ["independent", "combined"]) {
  test(`${mode} resumes revision-discovery questions after a correction-grown split`, async (t) => {
    const workflow = await fixture(t, {
      mode,
      boundaryLines: 2700,
      repairGrowth: true,
      decisionRole: "worker",
      reuseFinalizationReceipt: true,
      stopAfterPreparation: true,
    });
    const { f } = workflow;
    const paused = await f.run();
    assert.equal(paused.pause?.reason, "product_decision_required");
    assert.equal(paused.pipelineState.pendingCorrection, true);
    assert.equal(paused.counters.fixRounds, 1);
    const offset = f.transitions.length;
    await prepareReplacementAfterAnswer(
      workflow,
      paused,
      mode === "independent" ? "REVIEW" : "CHECK_AND_FIX",
    );
    const compatible = f.transitions
      .slice(offset)
      .find(({ patch }) => patch?.pipelineState?.compatibilityCheckRequired);
    assert.equal(compatible.patch.pipelineState.pendingCorrection, false);
    assert.equal(
      compatible.patch.counters.fixRounds,
      paused.counters.fixRounds,
    );
    assert.deepEqual(
      compatible.patch.pipelineState.correctionHistory,
      paused.pipelineState.correctionHistory,
    );
  });
}

for (const result of [
  bootstrapCapacityExhausted("requiredChecks"),
  bootstrapProductDecision(),
]) {
  test(`revision discovery preserves the ${result.status} outcome and suspended authority`, async (t) => {
    const { f, captured, commits } = await fixture(t, {
      revisionDiscovery: result,
    });
    const run = f.runtime.adapters.worker.run;
    let charged = false;
    const direction = {
      direction: "CONTINUE_FIXES",
      rationale: "Retain the consumed lineage decision.",
    };
    f.runtime.adapters.worker.run = async (request) => {
      if (!charged && f.currentRun.activeTurn.phase === "revision-validation") {
        charged = true;
        f.persistPipelineState({
          ...f.currentRun.pipelineState,
          additionalFixRounds: 4,
          stagnationArbitrationUsed: true,
          stagnationDirection: direction,
        });
      }
      return run(request);
    };
    const paused = await f.run();
    assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(
      paused.pipelineState.effectivePlanRevisions.revisions[0].accepted,
      true,
    );
    assert.equal(captured.size, 0);
    assert.equal(commits(), 0);
    assert.equal(paused.pipelineState.additionalFixRounds, 4);
    assert.equal(paused.pipelineState.stagnationArbitrationUsed, true);
    assert.deepEqual(paused.pipelineState.stagnationDirection, direction);
    if (result.status === "CAPACITY_EXHAUSTED") {
      assert.equal(
        paused.pause.reason,
        "bootstrap_inventory_capacity_exhausted",
      );
      assert.ok(
        paused.pause.explanation.includes(`${result.capacityLimit} items`),
      );
      assert.ok(paused.pause.explanation.includes(result.capacityField));
      assert.ok(paused.pause.evidence.some((item) => item.includes("worker")));
    } else {
      assert.equal(paused.pause.reason, "product_decision_required");
      assert.equal(
        paused.pipelineState.pendingEdit.suspendedState,
        "IMPLEMENT",
      );
      assert.deepEqual(
        paused.pause.inputRequest.questions[0].options,
        result.options,
      );
      assert.equal(
        paused.pause.inputRequest.questions[0].question,
        result.question,
      );
      assert.equal(paused.pause.inputRequest.rationale, result.whyBlocked);
    }
  });
}

test("a rejected replacement discovery after a spent correction pauses for an explicit retry", async (t) => {
  const { f, captured, restored, commits } = await fixture(t, {
    mode: "independent",
  });
  const { git, adapters } = f.runtime;
  const dispatches = [];
  let spentInitial = false;
  let saved = null;
  let before = null;
  for (const [role, adapter] of Object.entries(adapters)) {
    if (role === "arbiter") continue;
    const run = adapter.run;
    t.mock.method(adapter, "run", async (request) => {
      const { phase } = f.currentRun.activeTurn;
      dispatches.push([role, request.schema, phase]);
      if (role !== "reviewer" || request.schema !== REPOSITORY_DISCOVERY_SCHEMA)
        return run(request);
      if (!spentInitial) {
        // Spend the Reviewer's only bootstrap correction without the queue.
        spentInitial = true;
        return {
          sessionId: request.session?.id ?? "reviewer-synthetic",
          structured: { result: { syntheticField: "synthetic" } },
        };
      }
      if (phase !== "revision-validation") return run(request);
      if (saved !== null) return structuredClone(saved);
      const state = structuredClone(f.currentRun.pipelineState);
      before = {
        run: structuredClone(f.currentRun),
        state,
        snapshot: await git.snapshot({ allowedPaths: [] }),
        dispatches: dispatches.length - 1,
      };
      const response = await run(request);
      saved = structuredClone(response);
      // Neutral synthetic catalog that drops the single inherited check.
      response.structured.result.requiredChecks =
        response.structured.result.requiredChecks.map((check) =>
          check.command === "npm test"
            ? { ...check, command: "node synthetic-check.js" }
            : check,
        );
      return response;
    });
  }

  const transitionOffset = f.transitions.length;
  const paused = await f.run();
  assert.ok(before !== null);
  const initialCorrections = before.state.bootstrapCorrections.filter(
    ({ diagnostics }) => diagnostics[0].role === "reviewer",
  );
  assert.equal(initialCorrections.length, 1);
  assert.equal(before.state.pendingBootstrapCorrection, null);

  const projected = planExecutionPipeline.projections.pause(paused);
  assert.equal(projected.reason, "effective_plan_output_invalid");
  assert.equal(projected.resumeState, before.state.workflowState);
  assert.deepEqual(projected.evidence, [
    "Replacement reviewer discovery field discovery violated preserve-prior-revision-requirements.",
  ]);
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);
  assert.equal(paused.activeTurn, null);
  const state = paused.pipelineState;
  for (const field of [
    "effectivePlanRevisions",
    "effectiveValidation",
    "stepImplementation",
    "repositoryBaseline",
    "commitSizeAssessment",
    "replacementExecution",
    "bootstrapProgress",
    "bootstrapCorrections",
    "pendingBootstrapCorrection",
  ])
    assert.deepEqual(state[field], before.state[field], field);
  assert.deepEqual(paused.counters, before.run.counters);
  assert.ok(state.effectivePlanRevisions.revisions.at(-1).accepted);
  assert.ok(state.effectiveValidation.at(-1).worker);
  assert.deepEqual(dispatches.slice(before.dispatches), [
    ["reviewer", REPOSITORY_DISCOVERY_SCHEMA, "revision-validation"],
  ]);
  await git.assertUnchanged(before.snapshot);
  assert.equal(captured.size, 0);
  assert.equal(restored.size, 0);
  assert.equal(commits(), 0);
  assert.doesNotMatch(
    JSON.stringify([
      paused.pause,
      planExecutionPipeline.projections.status(paused),
      f.transitions.slice(transitionOffset),
    ]),
    /synthetic-check/u,
  );

  const resumeOffset = dispatches.length;
  const resumed = await f.run({}, null);
  assert.deepEqual(dispatches[resumeOffset], [
    "reviewer",
    REPOSITORY_DISCOVERY_SCHEMA,
    "revision-validation",
  ]);
  assert.ok(
    !dispatches
      .slice(resumeOffset)
      .some(
        ([role, schema]) =>
          role === "worker" && schema === REPOSITORY_DISCOVERY_SCHEMA,
      ),
  );
  assert.equal(
    resumed.pipelineState.workflowState,
    "DONE",
    JSON.stringify(resumed.pause),
  );
  const [validation] = resumed.pipelineState.effectiveValidation;
  assert.deepEqual(
    validation.worker,
    before.state.effectiveValidation.at(-1).worker,
  );
  assert.ok(validation.reviewer);
  assert.deepEqual(
    resumed.pipelineState.bootstrapCorrections,
    before.state.bootstrapCorrections,
  );
  assert.equal(commits(), 2);
});

for (const mode of ["lazy", "independent", "combined"]) {
  test(`${mode} executes preserved replacements through separate complete gates and retains frozen inputs`, async (t) => {
    const { f, turns, captured, commits } = await fixture(t, { mode });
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

test("reconstruction after ordered interruptions retains saved work and does not replay commits", async (t) => {
  const { f, captured, restored, commits } = await fixture(t, {
    crash: ["assessment", "acceptance", "restore", "commit"],
    reuseFinalizationReceipt: true,
  });
  const assertNoEffects = () => {
    assert.equal(captured.size, 0);
    assert.equal(restored.size, 0);
    assert.equal(commits(), 0);
  };

  await assert.rejects(f.run(), /Interrupted assessment publication/u);
  let state = f.currentRun.pipelineState;
  const [lineage] = state.commitSizeAssessment.lineages;
  assert.equal(lineage.attempts.length, 1);
  assert.equal(lineage.attempts[0].result.decision, "SPLIT");
  assert.deepEqual(state.effectivePlanRevisions.revisions, []);
  assertNoEffects();
  const attempts = structuredClone(lineage.attempts);

  await assert.rejects(f.run(), /Interrupted acceptance publication/u);
  state = f.currentRun.pipelineState;
  assert.deepEqual(state.commitSizeAssessment.lineages[0].attempts, attempts);
  assert.ok(state.effectivePlanRevisions.revisions.at(-1).accepted);
  assertNoEffects();
  const accepted = structuredClone(state.effectivePlanRevisions);

  await assert.rejects(f.run(), /Interrupted restoration publication/u);
  state = f.currentRun.pipelineState;
  assert.deepEqual(state.effectivePlanRevisions, accepted);
  assert.deepEqual(state.commitSizeAssessment.lineages[0].attempts, attempts);
  const separation = structuredClone(state.replacementExecution.separations[0]);
  assert.equal(separation.phase, "restore");
  const capture = captured.get(separation.preservationId);
  const receipt = restored.get(separation.operationId);
  assert.ok(capture);
  assert.ok(receipt);
  assert.equal(captured.size, 1);
  assert.equal(restored.size, 1);
  assert.equal(commits(), 0);

  const stopped = await f.run();
  assert.equal(stopped.pause.reason, "commit_failed");
  assert.equal(stopped.pause.code, "ERR_TEST_INTERRUPTED_VERIFICATION");
  assert.equal(stopped.pipelineState.pendingCommit.status, "consumed");
  assert.equal(commits(), 1);
  assert.deepEqual(stopped.pipelineState.effectivePlanRevisions, accepted);
  assert.deepEqual(
    stopped.pipelineState.commitSizeAssessment.lineages[0].attempts,
    attempts,
  );
  const ready = f.transitions.find(
    ({ patch }) =>
      patch?.pipelineState?.replacementExecution.separations[0]?.phase ===
      "ready",
  ).patch.pipelineState;
  assert.deepEqual(ready.replacementExecution.separations[0], {
    ...separation,
    phase: "ready",
  });
  assert.equal(captured.get(separation.preservationId), capture);
  assert.equal(restored.get(separation.operationId), receipt);
  assert.equal(captured.size, 1);
  assert.equal(restored.size, 1);

  const result = await f.run();
  assert.equal(
    result.pipelineState.workflowState,
    "DONE",
    JSON.stringify(result.pause),
  );
  assert.equal(commits(), 2);
  assert.equal(captured.size, 1);
  assert.equal(restored.size, 1);
  assert.equal(result.pipelineState.completedCommits.length, 2);
  assert.deepEqual(
    result.pipelineState.commitSizeAssessment.lineages[0].attempts,
    attempts,
  );
  assert.deepEqual(
    result.pipelineState.effectivePlanRevisions.revisions,
    accepted.revisions,
  );
  assert.equal(captured.get(separation.preservationId), capture);
  assert.equal(restored.get(separation.operationId), receipt);
});

const candidatePackageJson = ' {"scripts":{"test":"node --test"}}\n';

test("ready binds restored validation before reconstruction and confirmation detects later edits", async (t) => {
  const { f, commits } = await fixture(t, {
    crash: "restore",
    candidatePackageJson,
  });
  await assert.rejects(f.run(), /Interrupted restoration/u);
  const before = f.currentRun.pipelineState;
  const bootstrap = f.transitions.find(
    ({ patch }) => patch?.pipelineState?.validationInfrastructureFingerprint,
  ).patch.pipelineState;
  const { validationInfrastructureFingerprint: restoredFingerprint } =
    bootstrap;
  assert.deepEqual(
    bootstrap.validationInfrastructure,
    before.validationInfrastructure,
  );
  assert.notEqual(
    before.validationInfrastructureFingerprint,
    restoredFingerprint,
  );
  const restoredBaseline = await f.runtime.git.snapshot({
    allowedPaths: before.repositoryBaseline.allowedPaths,
  });
  assert.equal(restoredBaseline.clean, true);
  assert.equal(
    restoredBaseline.head,
    before.replacementExecution.separations[0].snapshot.head,
  );

  const worker = f.runtime.adapters.worker;
  const run = worker.run;
  worker.run = async (request) => {
    if (request.schema === IMPLEMENTATION_SCHEMA) {
      const ready = f.transitions.find(
        ({ patch }) =>
          patch?.pipelineState?.replacementExecution.separations[0]?.phase ===
          "ready",
      ).patch.pipelineState;
      assert.deepEqual(ready.repositoryBaseline, restoredBaseline);
      assert.equal(
        ready.validationInfrastructureFingerprint,
        restoredFingerprint,
      );
      for (const field of [
        "validationInfrastructure",
        "validationSchedule",
        "requiredChecks",
        "effectiveValidation",
        "commitSizeAssessment",
      ])
        assert.deepEqual(ready[field], before[field]);
      await writeFile(join(request.cwd, "package.json"), candidatePackageJson);
    }
    return run(request);
  };

  const result = await f.run();
  assert.equal(result.pipelineState.finalizationResult.validationChanged, true);
  assert.equal(
    result.pipelineState.finalizationResult.validationInfrastructureFingerprint,
    before.validationInfrastructureFingerprint,
  );
  assert.equal(result.pause.reason, "confirmation_output_invalid");
  assert.deepEqual(result.pause.evidence, [
    "Reviewer field validationChange violated matches-finalization-change.",
  ]);
  assert.equal(commits(), 0);
});

for (const failure of ["receipt", "fingerprint read", "snapshot recheck"]) {
  test(`failed ${failure} leaves the prior validation binding at restore`, async (t) => {
    const { f, commits } = await fixture(t, {
      crash: "restore",
      candidatePackageJson,
    });
    await assert.rejects(f.run(), /Interrupted restoration/u);
    const before = f.currentRun.pipelineState;
    const packagePath = join(f.projectPath, "package.json");
    if (failure === "receipt")
      await writeFile(packagePath, candidatePackageJson);

    const git = f.runtime.git;
    const fingerprint = git.validationInfrastructureFingerprint;
    let reads = 0;
    git.validationInfrastructureFingerprint = async (options) => {
      reads++;
      if (failure === "fingerprint read")
        throw new Error("Interrupted validation fingerprint read");
      const digest = await fingerprint(options);
      await writeFile(packagePath, candidatePackageJson);
      return digest;
    };

    if (failure === "fingerprint read") {
      await assert.rejects(f.run(), /Interrupted validation fingerprint read/u);
    } else {
      const paused = await f.run();
      assert.equal(paused.pause.reason, "unsafe_git_state");
      assert.equal(paused.pause.code, "ERR_READ_ONLY_REPOSITORY_CHANGED");
    }
    const after = f.currentRun.pipelineState;
    assert.equal(reads, failure === "receipt" ? 0 : 1);
    assert.equal(after.replacementExecution.separations[0].phase, "restore");
    assert.deepEqual(after.repositoryBaseline, before.repositoryBaseline);
    assert.equal(
      after.validationInfrastructureFingerprint,
      before.validationInfrastructureFingerprint,
    );
    assert.equal(commits(), 0);
  });
}

async function restoreWithGuidanceDrift(t, guidanceProblem) {
  const infrastructureRoot = await mkdtemp(join(tmpdir(), "finalization-"));
  t.after(() => rm(infrastructureRoot, { recursive: true, force: true }));
  const finalization = "finalization.md";
  const guidancePath = join(infrastructureRoot, finalization);
  await writeFile(guidancePath, "# Finalization\n");
  const { f, captured, restored, turns } = await fixture(t, {
    crash: "restore",
    modeSettings: { finalization },
    candidatePackageJson,
  });
  f.runtime.finalization.inspectFile = ({ path }) =>
    inspectFinalizationFile({
      path,
      projectPath: f.projectPath,
      infrastructureRoot,
    });
  await assert.rejects(f.run(), /Interrupted restoration/u);
  const before = f.currentRun;
  assert.ok(
    before.pipelineState.validationInfrastructure.includes(
      `finalization://${finalization}`,
    ),
  );
  const { operationId, preservationId, phase } =
    before.pipelineState.replacementExecution.separations[0];
  assert.equal(phase, "restore");
  const saved = structuredClone(captured.get(preservationId));
  const receipt = restored.get(operationId);
  assert.notEqual(
    before.pipelineState.repositoryBaseline.contentFingerprint,
    receipt.result.contentFingerprint,
  );
  const turnCount = turns.length;
  await rm(guidancePath);
  if (guidanceProblem === "invalid") await mkdir(guidancePath);
  return {
    f,
    before,
    async assertRestorationRetained() {
      assert.equal(turns.length, turnCount);
      assert.deepEqual(captured.get(preservationId), saved);
      assert.equal(restored.get(operationId), receipt);
      await f.runtime.git.assertUnchanged(receipt.result);
    },
  };
}

test("operator stop reconciles verified restoration with missing external finalization guidance", async (t) => {
  const { f, before, assertRestorationRetained } =
    await restoreWithGuidanceDrift(t, "missing");

  const reconciled = await runPlanExecution({
    run: before,
    runtime: f.runtime,
    settings: SETTINGS,
    operatorStop: true,
  });

  assert.deepEqual(reconciled.pipelineState, before.pipelineState);
  assert.equal(reconciled.pause, before.pause);
  assert.equal(reconciled.activeTurn, null);
  await assertRestorationRetained();
});

for (const [guidanceProblem, code] of [
  ["missing", "ERR_FINALIZATION_GUIDANCE_MISSING"],
  ["invalid", "ERR_FINALIZATION_FILE_INVALID"],
]) {
  test(`ordinary resume pauses at verified restoration with ${guidanceProblem} external finalization guidance`, async (t) => {
    const { f, before, assertRestorationRetained } =
      await restoreWithGuidanceDrift(t, guidanceProblem);

    const result = await f.run();

    assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(result.pause.reason, `finalization_skill_${guidanceProblem}`);
    assert.equal(result.pause.code, code);
    assert.equal(
      result.pause.skillPath,
      before.pipelineState.finalizationGuidance.skillPath,
    );
    assert.match(result.pause.explanation, /start a new run/u);
    assert.throws(() =>
      planExecutionPipeline.validateResumeAction(result, null),
    );
    assert.deepEqual(result.pipelineState, {
      ...before.pipelineState,
      workflowState: "WAITING_FOR_USER",
    });
    assert.equal(result.activeTurn, null);
    await assertRestorationRetained();
  });
}

for (const [change, checkpoint] of [
  ["frozen input", "ready"],
  ["frozen input", "restore"],
  ["frozen clarification", "restore"],
  ["read-only content", "ready"],
]) {
  test(`${change} drift at replacement ${checkpoint} persists a blocking outcome and historical inventories`, async (t) => {
    const { f, captured, commits } = await fixture(t, {
      stopAfterPreparation: checkpoint === "ready",
      crash: checkpoint === "restore" ? "restore" : undefined,
    });
    await assert.rejects(
      f.run(),
      /Interrupted (prepared replacement|restoration)/u,
    );
    const before = structuredClone(f.currentRun.pipelineState);
    const original = f.runtime.adapters.worker.run;
    if (change === "frozen input")
      await writeFile(join(f.taskPath, "task.md"), "Changed frozen task.\n");
    else if (change === "frozen clarification")
      f.writeClarification("Changed frozen clarification.\n");
    else
      f.runtime.adapters.worker.run = async (request) => {
        if (request.access === "read-only")
          await writeFile(
            join(f.projectPath, "source.js"),
            "Unexpected edit.\n",
          );
        return original(request);
      };
    const result = await f.run();
    assert.equal(
      result.pause.reason,
      change === "frozen input"
        ? "task_input_changed"
        : change === "frozen clarification"
          ? "clarifications_changed"
          : "read_only_agent_mutated_repository",
    );
    assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
    for (const field of [
      "workerValidation",
      "reviewerValidation",
      "effectiveValidation",
    ])
      assert.deepEqual(result.pipelineState[field], before[field]);
    assert.equal(result.pipelineState.resolvedSummary, null);
    assert.equal(result.pipelineState.currentStep, null);
    assert.equal(result.pipelineState.validationSchedule, null);
    assert.equal(result.pipelineState.stepImplementation, null);
    assert.equal(result.pipelineState.candidateReviewedFingerprint, null);
    assert.equal(result.pipelineState.finalizedFingerprint, null);
    assert.doesNotThrow(() => normalizeExecutionState(result.pipelineState));
    assert.throws(() =>
      planExecutionPipeline.validateResumeAction(result, null),
    );
    assert.equal(captured.size, 1);
    assert.equal(commits(), 0);
    if (change === "frozen clarification") {
      const stopped = await runPlanExecution({
        run: result,
        runtime: f.runtime,
        settings: SETTINGS,
        operatorStop: true,
      });
      assert.equal(
        stopped.pause.reason,
        result.pause.reason,
        JSON.stringify(stopped.pause),
      );
      assert.equal(stopped.pipelineState.resolvedSummary, null);
      assert.equal(stopped.pipelineState.validationInfrastructure, null);
      assert.equal(
        stopped.pipelineState.validationInfrastructureFingerprint,
        null,
      );
      assert.equal(stopped.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(
        stopped.pipelineState.replacementExecution.separations[0].phase,
        "ready",
      );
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

test("output exhaustion preserves each refinement checkpoint for fresh reconstruction", async (t) => {
  const pauses = [
    { role: "reviewer", checkpoint: "commit-size:read-only:commit-size:1:1" },
    {
      role: "worker",
      checkpoint: "effective-plan:read-only:effective-plan:1:CHECK_AND_FIX",
    },
    { role: "worker", checkpoint: "revision-validation:read-only:bootstrap" },
  ];
  const { f, captured, commits } = await fixture(t, {
    exhaustPhase: ["commit-size", "effective-plan", "revision-validation"],
  });
  attachOutputExhaustion(f);
  // Each pause is reconstructed by a fresh continuation in real workflow order.
  for (const expected of pauses) {
    const paused = await f.run();
    assert.equal(paused.pause.reason, "output_exhausted");
    assert.deepEqual(
      { role: paused.pause.role, checkpoint: paused.pause.checkpoint },
      expected,
    );
    assert.equal(paused.activeTurn, null);
    assert.equal(commits(), 0);
    assert.equal(captured.size, 0);
    for (const patch of [
      { role: "arbiter" },
      { checkpoint: `${paused.pause.checkpoint}:unknown` },
    ])
      assert.throws(
        () =>
          planExecutionPipeline.workflow.validateRun({
            ...paused,
            pause: { ...paused.pause, ...patch },
          }),
        /Invalid output-exhaustion pause/u,
      );
  }
  const resumed = await f.run();
  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(commits(), 2);
  assert.equal(captured.size, 1);
  assert.equal(
    resumed.pipelineState.commitSizeAssessment.lineages[0].attempts.length,
    1,
  );
});

// Rejects the first size-assessment turn after its reservation is published and
// records the durable authority that the rejection must leave untouched.
function rejectFirstSizeAssessment(f, reject) {
  const observed = { calls: 0, before: null };
  for (const adapter of Object.values(f.runtime.adapters)) {
    const run = adapter.run;
    adapter.run = async (request) => {
      if (request.schema !== COMMIT_SIZE_ASSESSMENT_SCHEMA) return run(request);
      observed.calls++;
      if (observed.calls > 1) return run(request);
      observed.before = structuredClone(f.currentRun);
      return reject(await run(request));
    };
  }
  return observed;
}

function assertSizeOutputPause(paused, observed, resumeState, evidence) {
  const before = observed.before.pipelineState;
  assert.equal(paused.pause.reason, "effective_plan_output_invalid");
  assert.equal(paused.pause.code, "ERR_INVALID_PLAN_EXECUTION_OUTPUT");
  assert.equal(paused.pause.resumeState, resumeState);
  assert.deepEqual(paused.pause.evidence, evidence);
  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.activeTurn, null);
  const [lineage] = paused.pipelineState.commitSizeAssessment.lineages;
  assert.equal(lineage.attempts.length, 1);
  assert.equal(lineage.attempts[0].result, null);
  assert.deepEqual(
    paused.pipelineState.commitSizeAssessment,
    before.commitSizeAssessment,
  );
  assert.deepEqual(paused.pipelineState.effectivePlanRevisions.revisions, []);
  assert.deepEqual(
    paused.pipelineState.replacementExecution,
    before.replacementExecution,
  );
  assert.deepEqual(paused.counters, observed.before.counters);
  assert.deepEqual(paused.pipelineState.findings, before.findings);
  assert.deepEqual(
    paused.pipelineState.repositoryBaseline,
    before.repositoryBaseline,
  );
  assert.doesNotThrow(() =>
    planExecutionPipeline.validateResumeAction(paused, null),
  );
}

for (const [mode, resumeState] of [
  ["lazy", "CHECK_AND_FIX"],
  ["independent", "REVIEW"],
  ["combined", "CHECK_AND_FIX"],
]) {
  test(`${mode} pauses a semantically invalid size assessment at its exact reservation`, async (t) => {
    const { f, captured, commits } = await fixture(t, {
      mode,
      atomicAssessment: mode === "lazy",
    });
    const observed = rejectFirstSizeAssessment(f, (response) => ({
      ...response,
      structured: {
        ...response.structured,
        bindingFingerprint: "f".repeat(64),
      },
    }));
    const paused = await f.run();
    assertSizeOutputPause(paused, observed, resumeState, [
      "Commit-size assessment field bindingFingerprint violated matches-binding.",
    ]);
    assert.equal(commits(), 0);
    assert.equal(captured.size, 0);
    if (mode === "combined") return;
    const resumed = await f.run();
    assert.equal(
      resumed.pipelineState.workflowState,
      "DONE",
      JSON.stringify(resumed.pause),
    );
    assert.equal(observed.calls, 2);
    const [lineage] = resumed.pipelineState.commitSizeAssessment.lineages;
    assert.equal(lineage.attempts.length, 1);
    assert.deepEqual(
      lineage.attempts[0].binding,
      paused.pipelineState.commitSizeAssessment.lineages[0].attempts[0].binding,
    );
    assert.equal(
      lineage.attempts[0].result.decision,
      mode === "lazy" ? "ATOMIC" : "SPLIT",
    );
    assert.equal(commits(), mode === "lazy" ? 1 : 2);
    assert.equal(captured.size, mode === "lazy" ? 0 : 1);
  });
}

test("a classified provider size-assessment failure pauses with redacted public status", async (t) => {
  const marker = "DO_NOT_PERSIST_SIZE_PROVIDER_OUTPUT";
  const { f, captured, commits } = await fixture(t, { mode: "independent" });
  const observed = rejectFirstSizeAssessment(f, () => {
    throw Object.assign(
      new Error(`Structured output retries ran out: ${marker}`),
      {
        code: "ERR_CLAUDE_STRUCTURED_OUTPUT",
        failureClass: "structured-output",
        providerOutput: marker,
      },
    );
  });
  const paused = await f.run();
  const evidence = [
    "Commit-size assessment field result violated provider-structured-output.",
  ];
  assertSizeOutputPause(paused, observed, "REVIEW", evidence);
  assert.equal(commits(), 0);
  assert.equal(captured.size, 0);
  for (const value of [paused, f.transitions])
    assert.doesNotMatch(JSON.stringify(value), new RegExp(marker, "u"));
  const control = createMcpControlPlane({
    runner: {
      status: async () => ({ run: paused, directoryPath: f.taskPath }),
    },
    runStore: { inspectRunLeaseOwner: async () => ({ status: "none" }) },
  });
  const status = await control.runStatus({ runId: paused.runId });
  assert.doesNotMatch(JSON.stringify(status), new RegExp(marker, "u"));
  assert.equal(status.status, "WAITING_FOR_USER");
  assert.equal(status.pause.reason, "effective_plan_output_invalid");
  assert.equal(status.pause.explanation, paused.pause.explanation);
  assert.deepEqual(status.pause.evidence, evidence);
  assert.deepEqual(status.pause.nextActions, [
    { type: "resume", action: null },
  ]);
  const resumed = await f.run();
  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(observed.calls, 2);
  assert.equal(
    resumed.pipelineState.commitSizeAssessment.lineages[0].attempts.length,
    1,
  );
});

test("a spent proposal allowance settles a changed-scope replacement unsplit without another assessment", async (t) => {
  const { f, turns, captured, commits } = await fixture(t, {
    mode: "independent",
    rejectedProposals: 3,
    postCaptureLines: 2701,
  });
  const result = await f.run({ maxFixRoundsPerStep: 1 });
  const state = result.pipelineState;
  assert.equal(state.workflowState, "DONE", JSON.stringify(result.pause));
  assert.equal(state.settings.maxFixRoundsPerStep, 1);
  // The fourth proposal spends the lineage allowance of 1 + 0 + 3.
  const acceptance = f.transitions.find(
    ({ patch }) =>
      patch?.pipelineState?.effectivePlanRevisions.revisions.at(-1)?.accepted,
  ).patch.pipelineState;
  const { revisions } = state.effectivePlanRevisions;
  assert.deepEqual(
    revisions.map(({ accepted }) => accepted),
    [false, false, false, true],
  );
  assert.equal(
    new Set(revisions.map((entry) => entry.replacementPlan)).size,
    4,
  );
  assert.deepEqual(revisions, acceptance.effectivePlanRevisions.revisions);
  assert.deepEqual(state.commitSizeAssessment, acceptance.commitSizeAssessment);
  assert.equal(state.commitSizeAssessment.lineages[0].attempts.length, 1);
  assert.ok(
    f.transitions.every(
      ({ patch }) =>
        (patch?.pipelineState?.commitSizeAssessment?.lineages[0]?.attempts
          .length ?? 0) <= 1,
    ),
  );
  assert.equal(turns.filter(([, phase]) => phase === "commit-size").length, 1);
  assert.deepEqual(state.findings, []);
  assert.deepEqual(result.counters, {
    clarificationRounds: 0,
    productDecisions: 0,
    fixRounds: 0,
    correctionRounds: 0,
  });
  assert.equal(captured.size, 1);
  assert.equal(commits(), 2);
  assert.equal(state.completedCommits.length, 2);
  assert.deepEqual(
    effectivePlanAuthority(state).steps.map(({ subject }) => subject),
    ["feat(reader): add the reader", "feat(runtime): use the reader"],
  );
  const { head, subject } = await f.runtime.git.inspectHead();
  assert.equal(subject, "feat(runtime): use the reader");
  assert.equal(state.completedCommits[1], head);
  assert.equal(turns.filter(([, phase]) => phase === "review").length, 2);
  assert.equal(turns.filter(([, phase]) => phase === "confirm").length, 2);
});

// Captures the exact run that advance() measures for the first accepted
// replacement after its lineage spent every proposal (1 + 0 + 3).
async function spentAllowanceCheckpoint(t) {
  const { f, captured } = await fixture(t, {
    mode: "independent",
    rejectedProposals: 3,
    postCaptureLines: 2701,
  });
  const measure = f.runtime.git.measureChanges;
  let checkpoint;
  f.runtime.git.measureChanges = async (request) => {
    if (captured.size > 0) checkpoint ??= structuredClone(f.currentRun);
    return measure(request);
  };
  await f.run({ maxFixRoundsPerStep: 1 });
  assert.equal(checkpoint.pipelineState.workflowState, "REVIEW");
  assert.equal(checkpoint.pipelineState.currentStep, 1);
  assert.equal(
    checkpoint.pipelineState.effectivePlanRevisions.revisions.length,
    4,
  );
  return { measureChanges: measure, checkpoint };
}

function sizeCoordinator(
  measureChanges,
  initial,
  respond,
  { canPause = false } = {},
) {
  let current = initial;
  const published = [];
  const checkpoints = [];
  const coordinator = createReplacementCoordinator({
    state: () => current.pipelineState,
    run: () => current,
    async transition(pipelineState) {
      const next = {
        ...current,
        pipelineState,
        revision: current.revision + 1,
      };
      planExecutionPipeline.workflow.validateRun(next);
      published.push(pipelineState);
      current = next;
    },
    async pause(reason, details) {
      assert.equal(canPause, true, "A settled size assessment paused.");
      const next = {
        ...current,
        pipelineState: {
          ...current.pipelineState,
          workflowState: "WAITING_FOR_USER",
        },
        revision: current.revision + 1,
        pause: { ...details, reason },
      };
      planExecutionPipeline.workflow.validateRun(next);
      current = next;
    },
    runtime: { git: { measureChanges } },
    async runRole(_role, schema, prompt, options) {
      assert.equal(schema, COMMIT_SIZE_ASSESSMENT_SCHEMA);
      checkpoints.push(options.checkpoint);
      const [, data] = /Assessment binding \(data\):\n([^\n]+)/u.exec(
        prompt(""),
      );
      return respond(JSON.parse(data));
    },
  });
  return { coordinator, published, checkpoints, current: () => current };
}

test("an overflowing split retries a pending reservation and keeps a journaled receipt unsplit", async (t) => {
  const f = await createFixture(t, { plan: sizeAssessmentPlan });
  f.runtime.git.measureChanges = async () => {
    throw new Error("Interrupted before size measurement");
  };
  await assert.rejects(f.run(), /Interrupted before size measurement/u);
  const checkpoint = f.currentRun;
  const measureChanges = async ({ baseHead, expectedContentFingerprint }) => ({
    baseHead,
    contentFingerprint: expectedContentFingerprint,
    changedPaths: ["source.js"],
    changedLines: 2701,
    binaryPaths: [],
    gitlinkPaths: [],
  });
  const split = (bindingFingerprint, replacementPlan) => ({
    bindingFingerprint,
    decision: "SPLIT",
    reason: "Introduce the reader before switching its caller.",
    replacementPlan,
  });
  let overflow;
  const initial = sizeCoordinator(
    measureChanges,
    checkpoint,
    ({ bindingFingerprint }) => {
      overflow = split(bindingFingerprint, overflowingReplacementPlan);
      return overflow;
    },
    { canPause: true },
  );
  assert.equal(await initial.coordinator.advance(), "stop");
  assert.deepEqual(initial.checkpoints, ["commit-size:1:1"]);
  const [reservation] = initial.published;
  assert.equal(initial.published.length, 1);
  const [attempt] = reservation.commitSizeAssessment.lineages[0].attempts;
  assert.equal(attempt.result, null);
  assert.deepEqual(reservation.effectivePlanRevisions.revisions, []);
  const paused = initial.current();
  assert.equal(paused.pause.reason, "effective_plan_output_invalid");
  assert.equal(
    paused.pause.resumeState,
    checkpoint.pipelineState.workflowState,
  );
  assert.deepEqual(paused.pause.evidence, [
    "Commit-size assessment field replacementPlan violated fits-effective-plan.",
  ]);
  assert.deepEqual(paused.pipelineState, {
    ...reservation,
    workflowState: "WAITING_FOR_USER",
  });
  planExecutionPipeline.validateResumeAction(paused, null);

  const resumed = { ...paused, pipelineState: reservation, pause: null };
  const retry = sizeCoordinator(measureChanges, resumed, (data) => {
    assert.deepEqual(data.binding, attempt.binding);
    return split(data.bindingFingerprint, replacementPlan);
  });
  assert.equal(await retry.coordinator.advance(), "again");
  assert.deepEqual(retry.checkpoints, initial.checkpoints);
  const [decision, proposal] = retry.published;
  assert.equal(retry.published.length, 2);
  assert.deepEqual(decision.commitSizeAssessment.lineages[0].attempts, [
    {
      binding: attempt.binding,
      result: split(overflow.bindingFingerprint, replacementPlan),
    },
  ]);
  assert.deepEqual(decision.effectivePlanRevisions.revisions, []);
  assert.equal(
    proposal.effectivePlanRevisions.revisions[0].replacementPlan,
    replacementPlan,
  );

  const journaled = {
    ...resumed,
    pipelineState: {
      ...reservation,
      commitSizeAssessment: recordCommitSizeDecision(
        reservation.commitSizeAssessment,
        attempt.binding,
        overflow,
        reservation.settings,
      ),
    },
  };
  planExecutionPipeline.workflow.validateRun(journaled);
  const bytes = JSON.stringify(journaled.pipelineState);
  const fresh = sizeCoordinator(measureChanges, journaled, () =>
    assert.fail("A journaled receipt invoked a role."),
  );
  assert.equal(await fresh.coordinator.advance(), "continue");
  assert.deepEqual(fresh.checkpoints, []);
  assert.deepEqual(fresh.published, []);
  assert.equal(JSON.stringify(fresh.current().pipelineState), bytes);
  const { refinementProgress } = planExecutionPipeline.projections.status(
    fresh.current(),
  );
  const [entry] = refinementProgress.originalSteps;
  assert.equal(entry.reasonWithheld, true);
  assert.equal(entry.reason, null);
  assert.deepEqual(entry.proposedReplacements, []);
});

// A reservation journaled before the allowance rule existed: reserve under a
// temporarily raised allowance, then restore the spent lineage.
async function pendingUnderSpentAllowance(measureChanges, checkpoint) {
  const { pipelineState } = checkpoint;
  const raised = sizeCoordinator(
    measureChanges,
    {
      ...checkpoint,
      pipelineState: { ...pipelineState, additionalFixRounds: 1 },
    },
    () => {
      throw Object.assign(new Error("Interrupted after reservation"), {
        code: "TEST_INTERRUPTED",
      });
    },
  );
  await assert.rejects(raised.coordinator.advance(), {
    code: "TEST_INTERRUPTED",
  });
  assert.deepEqual(raised.checkpoints, ["commit-size:1:2"]);
  const pending = {
    ...checkpoint,
    pipelineState: {
      ...pipelineState,
      commitSizeAssessment: raised.current().pipelineState.commitSizeAssessment,
    },
  };
  planExecutionPipeline.workflow.validateRun(pending);
  const { attempts } = pending.pipelineState.commitSizeAssessment.lineages[0];
  assert.equal(attempts.length, 2);
  assert.equal(attempts[1].result, null);
  return pending;
}

const withheldReason = "WITHHELD_SIZE_REASON separates the hidden parser.";

test("a pending size reservation under a spent allowance records its truthful decision without a proposal", async (t) => {
  const { measureChanges, checkpoint } = await spentAllowanceCheckpoint(t);
  const pending = await pendingUnderSpentAllowance(measureChanges, checkpoint);
  assert.equal(
    currentSplitExceedsEffectivePlan(
      pending.pipelineState,
      overflowingReplacementPlan,
    ),
    true,
  );
  const [first, reserved] =
    pending.pipelineState.commitSizeAssessment.lineages[0].attempts;
  for (const [decision, reason, replacementPlan, outcome] of [
    ["SPLIT", withheldReason, overflowingReplacementPlan, "continue"],
    ["ATOMIC", "The replacement keeps one indivisible behavior.", "", "again"],
  ]) {
    const settled = sizeCoordinator(measureChanges, pending, (data) => ({
      bindingFingerprint: data.bindingFingerprint,
      decision,
      reason,
      replacementPlan,
    }));
    assert.equal(await settled.coordinator.advance(), outcome);
    assert.deepEqual(settled.checkpoints, ["commit-size:1:2"]);
    assert.equal(settled.published.length, 1);
    const state = settled.current().pipelineState;
    const { attempts } = state.commitSizeAssessment.lineages[0];
    assert.deepEqual(attempts, [
      first,
      {
        binding: reserved.binding,
        result: {
          bindingFingerprint: attempts[1].result.bindingFingerprint,
          decision,
          reason,
          replacementPlan,
        },
      },
    ]);
    assert.deepEqual(state, {
      ...pending.pipelineState,
      commitSizeAssessment: state.commitSizeAssessment,
    });
    assert.equal(await settled.coordinator.advance(), "continue");
    assert.equal(settled.published.length, 1);
  }
});

test("a journaled split under a spent allowance continues unsplit and stays withheld from status", async (t) => {
  const { measureChanges, checkpoint } = await spentAllowanceCheckpoint(t);
  const pending = await pendingUnderSpentAllowance(measureChanges, checkpoint);
  const settled = sizeCoordinator(measureChanges, pending, (data) => ({
    bindingFingerprint: data.bindingFingerprint,
    decision: "SPLIT",
    reason: withheldReason,
    replacementPlan: overflowingReplacementPlan,
  }));
  assert.equal(await settled.coordinator.advance(), "continue");
  const journaled = settled.current();
  const bytes = JSON.stringify(journaled.pipelineState);
  const fresh = sizeCoordinator(measureChanges, journaled, () =>
    assert.fail("A journaled receipt invoked a role."),
  );
  assert.equal(await fresh.coordinator.advance(), "continue");
  assert.deepEqual(fresh.checkpoints, []);
  assert.deepEqual(fresh.published, []);
  assert.equal(JSON.stringify(fresh.current().pipelineState), bytes);

  const hidden = [withheldReason, "hidden parser"];
  const accepted = [
    "feat(reader): add the reader",
    "feat(runtime): use the reader",
  ];
  const withheldLine =
    "Reason withheld until its replacement proposal is published.";
  const control = createMcpControlPlane({
    runner: {
      status: async () => ({ run: journaled, directoryPath: "/state/run" }),
    },
    runStore: { inspectRunLeaseOwner: async () => ({ status: "none" }) },
  });
  const status = await control.runStatus({ runId: journaled.runId });
  const [entry] = status.refinementProgress.originalSteps;
  assert.equal(entry.decision, "SPLIT");
  assert.equal(entry.reasonWithheld, true);
  assert.equal(entry.reason, null);
  assert.equal(entry.refinement, "executing");
  assert.deepEqual(entry.proposedReplacements, []);
  assert.deepEqual(
    entry.replacements.map(({ subject }) => subject),
    accepted,
  );
  let output = "";
  assert.equal(
    await main(["status", "--run", journaled.runId], {
      runner: {
        status: async () => ({ run: journaled, directoryPath: "/state/run" }),
      },
      runtimeAdmission: { withAdmission: (_kind, operation) => operation() },
      stdout: { write: (chunk) => (output += chunk) },
      stderr: { write: (chunk) => assert.fail(chunk) },
    }),
    0,
  );
  const { content } = planExecutionPipeline.projections.planProgress(journaled);
  for (const rendered of [output, content]) {
    assert.ok(rendered.includes(withheldLine), rendered);
    for (const subject of accepted) assert.ok(rendered.includes(subject));
  }
  for (const text of hidden)
    for (const rendered of [JSON.stringify(status), output, content])
      assert.equal(rendered.includes(text), false, text);
});

test("unchanged and invalid repair drafts preserve the rejected proposal until a valid retry", async (t) => {
  const { f, turns, captured, restored, commits } = await fixture(t, {
    unchangedPlanRepair: true,
  });
  const paused = await f.run();
  assert.equal(paused.pause.reason, "effective_plan_output_invalid");
  assert.doesNotThrow(() =>
    planExecutionPipeline.validateResumeAction(paused, null),
  );
  assert.deepEqual(
    planExecutionPipeline.projections.pause(paused).nextActions,
    [{ type: "resume", action: null }],
  );
  assert.equal(commits(), 0);
  assert.equal(captured.size, 0);
  assert.equal(paused.pipelineState.effectivePlanRevisions.revisions.length, 1);
  const proposal = paused.pipelineState.effectivePlanRevisions.revisions[0];
  assert.equal(proposal.accepted, false);
  assert.equal(proposal.reports[0].status, "FINDINGS");

  const { git, adapters } = f.runtime;
  const snapshot = await git.snapshot({ allowedPaths: [] });
  const turnOffset = turns.length;
  const transitionOffset = f.transitions.length;
  const runWorker = adapters.worker.run;
  t.mock.method(
    adapters.worker,
    "run",
    async (request) => {
      assert.equal(request.access, "read-only");
      const response = await runWorker(request);
      return {
        ...response,
        structured: {
          replacementPlan:
            "## Commit 1: feat(reader): add a redaction witness\n\nKeep this draft private.\n",
        },
      };
    },
    { times: 1 },
  );

  const rejected = await f.run({}, null);
  const projected = planExecutionPipeline.projections.pause(rejected);
  assert.equal(projected.reason, "effective_plan_output_invalid");
  assert.equal(projected.resumeState, paused.pause.resumeState);
  assert.deepEqual(projected.evidence, [
    "Replacement-plan repair field replacementPlan violated two-to-sixteen-scoped-commits.",
  ]);
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);
  assert.equal(rejected.activeTurn, null);
  assert.deepEqual(rejected.pipelineState, paused.pipelineState);
  assert.deepEqual(rejected.counters, paused.counters);
  assert.deepEqual(turns.slice(turnOffset), [
    ["worker", "effective-plan", "read-only"],
  ]);
  const rejectionTransitions = f.transitions.slice(transitionOffset);
  for (const { patch } of rejectionTransitions) {
    if (patch?.pipelineState)
      assert.deepEqual(
        patch.pipelineState.effectivePlanRevisions,
        paused.pipelineState.effectivePlanRevisions,
      );
  }
  assert.doesNotMatch(
    JSON.stringify([
      rejected.pause,
      planExecutionPipeline.projections.status(rejected),
      rejectionTransitions,
    ]),
    /redaction witness|Keep this draft private|Invalid (?:commit|effective) plan/u,
  );
  await git.assertUnchanged(snapshot);
  assert.equal(captured.size, 0);
  assert.equal(restored.size, 0);
  assert.equal(commits(), 0);

  const retryTurnOffset = turns.length;
  const resumed = await f.run({}, null);
  assert.deepEqual(turns.slice(retryTurnOffset, retryTurnOffset + 4), [
    ["worker", "effective-plan", "read-only"],
    ["worker", "effective-plan", "read-only"],
    ["worker", "effective-plan", "read-only"],
    ["reviewer", "effective-plan", "read-only"],
  ]);
  assert.equal(
    resumed.pipelineState.workflowState,
    "DONE",
    JSON.stringify(resumed.pause),
  );
  assert.equal(commits(), 2);
  assert.equal(captured.size, 1);
  assert.deepEqual(
    resumed.pipelineState.effectivePlanRevisions.revisions[0],
    proposal,
  );
  assert.equal(
    resumed.pipelineState.effectivePlanRevisions.revisions[1].reports.length,
    3,
  );
  assert.equal(
    resumed.pipelineState.commitSizeAssessment.lineages[0].attempts.length,
    1,
  );
});

test("an exhausted REVIEW proposal repair requires an explicit grant and preserves spent rounds", async (t) => {
  const {
    f,
    turns,
    captured,
    restored,
    commits,
    settings,
    paused,
    saved,
    grant,
  } = await createExhaustedReplacementReviewCheckpoint(t);
  const state = saved.pipelineState;
  const { revisions } = state.effectivePlanRevisions;

  const override = { type: "override-finding", findingId: "R1" };
  const ordinaryFixPause = {
    ...saved,
    pause: {
      reason: "fix_limit_reached",
      resumeState: "RESOLVE_FINDINGS",
      fixRounds: 1,
    },
  };
  planExecutionPipeline.workflow.validateRun(ordinaryFixPause);
  planExecutionPipeline.validateResumeAction(ordinaryFixPause, override);

  const projected = planExecutionPipeline.projections.pause(saved);
  assert.equal(projected.resumeState, "REVIEW");
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: grant }]);
  planExecutionPipeline.validateResumeAction(saved, grant);
  const before = turns.length;
  for (const action of [
    null,
    override,
    { ...grant, amount: 0 },
    { ...grant, amount: Number.MAX_SAFE_INTEGER },
    { ...grant, amount: Number.MAX_SAFE_INTEGER - 1 },
  ]) {
    assert.throws(
      () => planExecutionPipeline.validateResumeAction(saved, action),
      /extra-fix-rounds/u,
    );
    await assert.rejects(
      f.run(settings, action),
      /extra-fix-rounds|resume action is invalid/u,
    );
  }
  assert.equal(f.currentRun, paused);
  assert.equal(turns.length, before);
  for (const invalid of [
    {
      ...saved,
      pause: { ...saved.pause, proposalFingerprint: revisions[0].fingerprint },
    },
    { ...saved, pipelineState: { ...state, additionalFixRounds: 1 } },
  ]) {
    assert.throws(
      () => planExecutionPipeline.workflow.validateRun(invalid),
      /Invalid exhausted replacement proposal pause/u,
    );
    assert.deepEqual(
      planExecutionPipeline.projections.pause(invalid).nextActions,
      [],
    );
  }

  const { git } = f.runtime;
  const snapshot = await git.snapshot({ allowedPaths: [] });
  const unchanged = await f.run(settings, grant);
  assert.equal(unchanged.pause?.reason, "effective_plan_output_invalid");
  assert.equal(unchanged.pause.resumeState, "REVIEW");
  assert.deepEqual(unchanged.pipelineState, {
    ...state,
    additionalFixRounds: 1,
  });
  assert.deepEqual(unchanged.counters, saved.counters);
  assert.deepEqual(turns.slice(before), [
    ["worker", "effective-plan", "read-only"],
  ]);
  await git.assertUnchanged(snapshot);
  assert.equal(captured.size, 0);
  assert.equal(restored.size, 0);
  assert.equal(commits(), 0);
});

test("selecting complete revision validation retains amendment proof while retiring its work units", async (t) => {
  const { f } = await fixture(t, { amendment: true });
  const result = await f.run();
  assert.equal(
    result.pipelineState.workflowState,
    "DONE",
    JSON.stringify(result.pause),
  );
  assert.equal(
    result.pipelineState.effectiveValidation[0].amendment
      .confirmationFingerprint,
    hash("accepted amendment"),
  );
  assert.equal(result.pipelineState.bootstrapProgress.worker.work, null);
  assert.equal(result.pipelineState.bootstrapProgress.reviewer.work, null);
});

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
