import assert from "node:assert/strict";
import { readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { outputExhaustion } from "../../../../test/support/output-exhaustion.js";
import { COMMIT_SIZE_ASSESSMENT_SCHEMA } from "../../src/commit-size-assessment.js";
import { EFFECTIVE_PLAN_REVIEW_SCHEMA } from "../../src/effective-plan.js";
import { planExecutionPipeline } from "../../src/index.js";
import {
  createContentFindingOverride,
  findingOverrideApplies,
  findingPayloadFingerprint,
  MAX_FINDING_OVERRIDES,
} from "../../src/replacement-findings.js";
import {
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  IMPLEMENTATION_SCHEMA,
  REVIEW_SCHEMA,
} from "../../src/schemas.js";
import {
  bootstrapProductDecision,
  bootstrapReady,
  checkAndFix,
  compatibilityReady,
  createFixture,
  finalizationPassed,
  hash,
  implementationCompleted,
  PLAN,
  reconsideration,
  resolution,
  reviewFindings,
  reviewProductDecision,
  SETTINGS,
} from "./runtime.js";

export const replacementPlan = `## Commit 1: feat(reader): add the reader

Implement the reader.

## Commit 2: feat(runtime): use the reader

Integrate the reader and retained future work.
`;

export const sizeAssessmentPlan = `${PLAN}

## Commit 2: feat(output): add reporting

Report the results.
`;

export const overflowingReplacementPlan = `## Commit 1: feat(parser): add the hidden parser

${"x".repeat(99_850)}

## Commit 2: feat(parser): adopt the hidden parser

Switch callers to the parser.
`;

// Workspace effects are controlled here; state/Git preservation suites own real
// storage, path confinement and interrupted atomic filesystem operations.
export async function createReplacementWorkflowFixture(
  t,
  {
    mode = "combined",
    modeSettings,
    atomicAssessment = false,
    crash,
    boundaryLines = 2701,
    amendment = false,
    exhaustPhase,
    mutatePhase,
    unchangedPlanRepair = false,
    exhaustPlanRepairs = false,
    reuseFinalizationReceipt,
    runId,
    stopAfterPreparation = false,
    revisionDiscovery,
    decisionRole,
    rejectInputReview = false,
    lateDecisionStep,
    renamedSiblingFinding = false,
    ownedFinding,
    repairGrowth = false,
    mixedDispute = false,
    reconsiderOwnedFinding = false,
    futureContent = "retained future work\n",
    candidatePackageJson,
    rejectedProposals = 0,
    postCaptureLines = 1,
  } = {},
) {
  const crashes = [crash].flat();
  const pendingExhaustion = [exhaustPhase ?? []].flat();
  let interruptions = 0;
  const interrupts = (kind) => crashes[interruptions] === kind;
  let failed = false;
  let amended = false;
  let rejectedPlan = false;
  let planRepairs = 0;
  let boundFinding = false;
  let commits = 0;
  let decided = false;
  let grew = false;
  let requestedRepair = false;
  const turns = [];
  const captured = new Map();
  const restored = new Map();
  const worker = Array.from(
    { length: lateDecisionStep || mixedDispute ? 4 : 3 },
    () => [implementationCompleted(), checkAndFix(), finalizationPassed()],
  ).flat();
  worker.push(
    revisionDiscovery ??
      (decisionRole === "worker"
        ? bootstrapProductDecision()
        : bootstrapReady("Worker", [1, 2])),
    compatibilityReady(),
    bootstrapReady("Worker", [1, 2]),
  );
  const f = await createFixture(t, {
    mode,
    modeSettings,
    reuseFinalizationReceipt,
    runId,
    workWorker: worker,
    workReviewer: [
      decisionRole === "reviewer"
        ? bootstrapProductDecision()
        : bootstrapReady("Reviewer", [1, 2]),
      bootstrapReady("Reviewer", [1, 2]),
      ...(mixedDispute ? [reconsideration("WITHDRAW", "R2")] : []),
    ],
    async onRoleRun(role, request) {
      turns.push([role, f.currentRun.activeTurn.phase, request.access]);
      if (
        request.schema === IMPLEMENTATION_SCHEMA &&
        !f.currentRun.pipelineState.effectivePlanRevisions.revisions.length
      ) {
        await writeFile(join(request.cwd, "future.txt"), futureContent);
        if (candidatePackageJson !== undefined)
          await writeFile(
            join(request.cwd, "package.json"),
            candidatePackageJson,
          );
      }
      if (
        request.schema === IMPLEMENTATION_SCHEMA &&
        f.currentRun.pipelineState.currentStep === 2
      ) {
        assert.match(request.prompt, /Preserved unfinished work/u);
        assert.equal(
          await readFile(join(request.cwd, "implementation-1.txt"), "utf8"),
          "implemented step 1\n",
        );
        await writeFile(join(request.cwd, "future.txt"), futureContent);
      }
      if (request.access === "local-commit") commits++;
    },
    onCommitVerify() {
      if (interrupts("commit")) {
        failed = true;
        interruptions++;
        throw Object.assign(new Error("Interrupted verification"), {
          code: "ERR_TEST_INTERRUPTED_VERIFICATION",
        });
      }
    },
    onTransition(run) {
      const state = run.pipelineState;
      if (
        exhaustPlanRepairs &&
        state.workflowState === "REVIEW" &&
        state.pendingCorrection &&
        state.effectivePlanRevisions.revisions.length === 0
      ) {
        const fingerprint = state.repositoryBaseline.contentFingerprint;
        const { findings } = reviewFindings("R1");
        f.persistPipelineState({
          ...state,
          findings,
          candidateReviewedFingerprint: fingerprint,
          candidateReviewResult: {
            status: "FINDINGS",
            findingIds: ["R1"],
            findingFingerprints: findings.map(findingPayloadFingerprint),
            fingerprint,
          },
        });
      }
      if (
        ownedFinding &&
        !boundFinding &&
        run.pipelineState.stepImplementation?.accepted &&
        run.pipelineState.effectivePlanRevisions.revisions.length === 0
      ) {
        boundFinding = true;
        f.persistPipelineState({
          ...run.pipelineState,
          previousFindings: [ownedFinding],
          ...(reconsiderOwnedFinding
            ? { reviewReconsideration: [ownedFinding.id] }
            : {}),
          disputeCounts: { [ownedFinding.id]: 1 },
          disputeHistory: [
            {
              findingId: ownedFinding.id,
              attempt: 1,
              direction: "UPHOLD",
              workerReason: "The original finding was disputed.",
              workerEvidence: ["Original inspected source."],
              reviewerReason: "The finding remains applicable.",
              reviewerEvidence: ["Original source still exhibits the defect."],
            },
          ],
          findingArbitrations: [
            {
              findingId: ownedFinding.id,
              direction: "REVIEWER_CORRECT",
              rationale: "The original version must be fixed.",
            },
          ],
        });
      }
      if (
        amendment &&
        !amended &&
        run.pipelineState.stepImplementation?.accepted &&
        (amendment === true
          ? run.pipelineState.effectivePlanRevisions.revisions.length === 0
          : run.pipelineState.currentStep === amendment &&
            run.pipelineState.effectivePlanRevisions.revisions.length > 0)
      ) {
        amended = true;
        f.persistPipelineState({
          ...run.pipelineState,
          validationAmendment: {
            step: run.pipelineState.currentStep,
            requiredChecks: run.pipelineState.requiredChecks,
            confirmationFingerprint: hash("accepted amendment"),
          },
        });
      }
      if (
        interrupts("assessment") &&
        run.pipelineState.commitSizeAssessment.lineages[0]?.attempts[0]?.result
          ?.decision === "SPLIT" &&
        run.pipelineState.effectivePlanRevisions.revisions.length === 0
      ) {
        failed = true;
        interruptions++;
        throw new Error("Interrupted assessment publication");
      }
      if (
        interrupts("acceptance") &&
        run.pipelineState.effectivePlanRevisions.revisions.at(-1)?.accepted
      ) {
        failed = true;
        interruptions++;
        throw new Error("Interrupted acceptance publication");
      }
      if (
        interrupts("input-acceptance") &&
        run.pipelineState.replacementExecution.inputChanges.at(-1)
          ?.validation &&
        run.pipelineState.replacementExecution.inputChanges.at(-1).reports
          .length
      ) {
        failed = true;
        interruptions++;
        throw new Error("Interrupted input acceptance");
      }
      if (
        interrupts("input-review") &&
        run.pipelineState.replacementExecution.inputChanges
          .at(-1)
          ?.reports.some(({ status }) => status === "FINDINGS")
      ) {
        failed = true;
        interruptions++;
        throw new Error("Interrupted input-review publication");
      }
      if (
        stopAfterPreparation &&
        !failed &&
        run.pipelineState.replacementExecution.separations.at(-1)?.phase ===
          "ready"
      ) {
        failed = true;
        throw new Error("Interrupted prepared replacement");
      }
    },
  });
  const baselinePackageJson =
    candidatePackageJson === undefined
      ? null
      : await readFile(join(f.projectPath, "package.json"));
  const candidatePaths = ["future.txt", "implementation-1.txt"];
  if (baselinePackageJson !== null) candidatePaths.push("package.json");
  f.runtime.git.measureChanges = async ({
    baseHead,
    expectedContentFingerprint,
  }) => ({
    baseHead,
    contentFingerprint: expectedContentFingerprint,
    changedLines: captured.size ? postCaptureLines : boundaryLines,
    changedPaths: candidatePaths,
    additions: boundaryLines,
    deletions: 0,
    binaryPaths: [],
    gitlinkPaths: [],
  });
  for (const [role, adapter] of Object.entries(f.runtime.adapters)) {
    const original = adapter.run;
    adapter.run = async (request) => {
      if ((repairGrowth || mixedDispute) && !grew) {
        if (
          (mode === "independent" || mixedDispute) &&
          request.schema === CANDIDATE_REVIEW_SCHEMA
        ) {
          requestedRepair = true;
          const {
            validationChange,
            validationEvidence,
            finalizationFindingIds,
            ...structured
          } = reviewFindings(...(mixedDispute ? ["R1", "R2"] : ["R1"]));
          turns.push([role, f.currentRun.activeTurn.phase, request.access]);
          return { sessionId: `${role}-${turns.length}`, structured };
        }
        if (
          (!mixedDispute && request.schema === CHECK_AND_FIX_SCHEMA) ||
          (requestedRepair && request.schema === FINDING_RESOLUTION_SCHEMA)
        ) {
          grew = true;
          boundaryLines = 2701;
          await writeFile(
            join(request.cwd, "future.txt"),
            "retained future work after repair\n",
          );
          if (mode === "independent" || mixedDispute) {
            turns.push([role, f.currentRun.activeTurn.phase, request.access]);
            return {
              sessionId: `${role}-${turns.length}`,
              structured: {
                result: resolution(
                  { id: "R1", decision: "FIX" },
                  ...(mixedDispute ? [{ id: "R2", decision: "DISPUTE" }] : []),
                ),
              },
            };
          }
          const result = await original(request);
          return { ...result, structured: checkAndFix("CHANGED") };
        }
      }
      if (
        !decided &&
        lateDecisionStep &&
        request.schema === CANDIDATE_REVIEW_SCHEMA &&
        f.currentRun.pipelineState.currentStep === lateDecisionStep
      ) {
        decided = true;
        turns.push([role, f.currentRun.activeTurn.phase, request.access]);
        const {
          validationChange,
          validationEvidence,
          finalizationFindingIds,
          ...structured
        } = reviewProductDecision();
        return { sessionId: `${role}-${turns.length}`, structured };
      }
      if (
        renamedSiblingFinding &&
        request.schema === CANDIDATE_REVIEW_SCHEMA &&
        f.currentRun.pipelineState.currentStep === 2
      ) {
        turns.push([role, f.currentRun.activeTurn.phase, request.access]);
        const {
          validationChange,
          validationEvidence,
          finalizationFindingIds,
          ...structured
        } = reviewFindings("R2");
        structured.findings = [{ ...ownedFinding, id: "R2" }];
        return {
          sessionId: `${role}-${turns.length}`,
          structured,
        };
      }
      if (!failed && f.currentRun.activeTurn.phase === pendingExhaustion[0]) {
        pendingExhaustion.shift();
        failed = pendingExhaustion.length === 0;
        throw outputExhaustion();
      }
      if (!failed && f.currentRun.activeTurn.phase === mutatePhase) {
        failed = true;
        await writeFile(join(request.cwd, "source.js"), "Unexpected edit.\n");
      }
      if (
        (unchangedPlanRepair || exhaustPlanRepairs || rejectedProposals) &&
        request.schema?.properties?.replacementPlan &&
        !request.schema.properties.bindingFingerprint
      ) {
        turns.push([role, f.currentRun.activeTurn.phase, request.access]);
        planRepairs++;
        const unchanged =
          !rejectedProposals && planRepairs === (exhaustPlanRepairs ? 4 : 1);
        const repair =
          exhaustPlanRepairs || rejectedProposals
            ? `Implement the reader with dependency detail ${planRepairs}.`
            : "Implement the reader while preserving dependencies.";
        const latest =
          f.currentRun.pipelineState.effectivePlanRevisions.revisions.at(-1);
        return {
          sessionId: `${role}-${turns.length}`,
          structured: {
            replacementPlan: unchanged
              ? latest.replacementPlan
              : replacementPlan.replace("Implement the reader.", repair),
          },
        };
      }
      if (
        request.schema === COMMIT_SIZE_ASSESSMENT_SCHEMA ||
        request.schema === EFFECTIVE_PLAN_REVIEW_SCHEMA
      ) {
        const phase = f.currentRun.activeTurn.phase;
        turns.push([role, phase, request.access]);
        assert.equal(request.access, "read-only");
        let structured;
        if (request.schema === COMMIT_SIZE_ASSESSMENT_SCHEMA) {
          const data = JSON.parse(
            /Assessment binding \(data\):\n([^\n]+)/u.exec(request.prompt)[1],
          );
          structured = {
            bindingFingerprint: data.bindingFingerprint,
            decision: atomicAssessment ? "ATOMIC" : "SPLIT",
            reason: atomicAssessment
              ? "The declarations implement one behavior."
              : "Separate reader introduction from integration.",
            replacementPlan: atomicAssessment ? "" : replacementPlan,
          };
        } else {
          const data = JSON.parse(
            /Proposed authority \(data\):\n([^\n]+)/u.exec(request.prompt)[1],
          );
          const { revisions } =
            f.currentRun.pipelineState.effectivePlanRevisions;
          structured = {
            fingerprint: data.fingerprint,
            status: "CLEAN",
            reason: "All requirements and checks survive.",
            preserves: {
              requirements: true,
              dependencies: true,
              laterSteps: true,
              checks: true,
              findings: true,
            },
          };
          if (
            exhaustPlanRepairs ||
            (unchangedPlanRepair && !rejectedPlan) ||
            revisions.length <= rejectedProposals
          ) {
            rejectedPlan = true;
            structured.status = "FINDINGS";
            structured.reason = "State the dependency-preservation obligation.";
            structured.preserves.dependencies = false;
          }
          if (
            rejectInputReview &&
            f.currentRun.pipelineState.replacementExecution.inputChanges.at(-1)
              ?.after
          ) {
            structured.status = "FINDINGS";
            structured.reason =
              "The answer invalidates the replacement boundaries.";
            structured.preserves.requirements = false;
          }
        }
        return { structured, sessionId: `${role}-${turns.length}` };
      }
      return original(request);
    };
  }
  f.runtime.adapters.worker.canReadFiles = async () => true;
  f.runtime.preservation = {
    reconcile: (request) => f.runtime.preservation.restore(request),
    async capture({
      preservationId,
      expectedRevision = f.currentRun.revision,
      expectedSnapshot,
    }) {
      assert.equal(f.currentRun.activeTurn, null);
      assert.equal(f.currentRun.revision, expectedRevision);
      assert.ok(f.currentRun.pipelineState.effectiveValidation.at(-1).schedule);
      assert.equal(
        f.currentRun.pipelineState.effectiveValidation.at(-1).reviewer !== null,
        mode !== "lazy",
      );
      if (!captured.has(preservationId)) {
        const changes = [];
        for (const path of candidatePaths) {
          const content = await readFile(join(f.projectPath, path));
          const before = path === "package.json" ? baselinePackageJson : null;
          changes.push({
            before: {
              path,
              kind: before === null ? "deleted" : "file",
              hash: before === null ? null : hash(before),
              mode: before === null ? null : "100644",
              size: before?.length ?? 0,
            },
            after: {
              path,
              kind: "file",
              hash: hash(content),
              mode: "100644",
              size: content.length,
            },
          });
        }
        captured.set(preservationId, {
          record: {
            binding: { revision: expectedRevision, snapshot: expectedSnapshot },
          },
          changes,
        });
      }
      return f.runtime.transition({}, {});
    },
    async read(id) {
      const saved = structuredClone(captured.get(id));
      return {
        ...saved,
        source: {
          manifestPath: join(f.taskPath, `${id}.json`),
          manifestHash: hash(JSON.stringify(saved.changes)),
          blobDirectory: f.taskPath,
        },
      };
    },
    async restore({ preservationId, operationId, paths, target }) {
      assert.equal(target, "before");
      assert.deepEqual(
        paths,
        captured.get(preservationId).changes.map(({ before }) => before.path),
      );
      if (!restored.has(operationId)) {
        for (const path of paths) {
          if (path === "package.json")
            await writeFile(join(f.projectPath, path), baselinePackageJson);
          else await rm(join(f.projectPath, path));
        }
        restored.set(operationId, {
          complete: true,
          result: await f.runtime.git.snapshot({ allowedPaths: [] }),
        });
      }
      if (interrupts("restore")) {
        failed = true;
        interruptions++;
        throw new Error("Interrupted restoration publication");
      }
      return { run: f.currentRun, receipt: restored.get(operationId) };
    },
  };
  return { f, turns, captured, restored, commits: () => commits };
}

export async function createExhaustedReplacementReviewCheckpoint(t) {
  const fixture = await createReplacementWorkflowFixture(t, {
    mode: "independent",
    exhaustPlanRepairs: true,
    runId: "11111111-1111-4111-8111-111111111111",
    boundaryLines: 2700,
    repairGrowth: true,
  });
  const settings = { ...SETTINGS, maxFixRoundsPerStep: 1 };
  const paused = await fixture.f.run(settings);
  const saved = JSON.parse(JSON.stringify(paused));
  planExecutionPipeline.workflow.validateRun(saved);
  const state = saved.pipelineState;
  assert.equal(saved.pause?.reason, "fix_limit_reached");
  assert.equal(state.pendingCorrection, true);
  assert.equal(saved.counters.fixRounds, 1);
  const { revisions } = state.effectivePlanRevisions;
  assert.equal(revisions.length, 4);
  assert.equal(
    new Set(revisions.map(({ replacementPlan }) => replacementPlan)).size,
    4,
  );
  assert.ok(
    revisions.every(
      ({ accepted, reports }) => !accepted && reports[0]?.status === "FINDINGS",
    ),
  );

  const grant = { type: "extra-fix-rounds", amount: 1 };
  return { ...fixture, settings, paused, saved, grant };
}

// Capture the terminal grant's exact patch and activity for strict store replay.
export async function createFindingOverrideBatch(t, { fullBatch }) {
  const ids = Array.from(
    { length: fullBatch ? MAX_FINDING_OVERRIDES : 1 },
    (_, index) => `R${index + 1}`,
  );
  const { findings: candidate } = reviewFindings(...ids);
  const terminalReview = reviewFindings(fullBatch ? "R33" : "R1");
  const terminal = {
    ...terminalReview.findings[0],
    problem: "A distinct issue in the finalized content.",
  };
  const { f, commits } = await createReplacementWorkflowFixture(t, {
    mode: "independent",
    runId: "11111111-1111-4111-8111-111111111111",
  });
  let seededCandidate = false;
  const review = f.runtime.adapters.reviewer.run;
  f.runtime.adapters.reviewer.run = async (request) => {
    const response = await review(request);
    const state = f.currentRun.pipelineState;
    if (state.currentStep !== 2) return response;
    if (request.schema === CANDIDATE_REVIEW_SCHEMA) {
      if (fullBatch && !seededCandidate) {
        seededCandidate = true;
        f.persistPipelineState({
          ...state,
          previousFindings: candidate.slice(0, -1),
          findingOverrides: candidate
            .slice(0, -1)
            .map((finding) =>
              createContentFindingOverride(
                finding,
                state.repositoryBaseline.contentFingerprint,
              ),
            ),
        });
      }
      return {
        ...response,
        structured: {
          ...response.structured,
          status: "FINDINGS",
          findings: candidate,
        },
      };
    }
    if (request.schema === REVIEW_SCHEMA)
      return {
        ...response,
        structured: {
          ...terminalReview,
          findings: [terminal],
          inventoryChangeRequest: [],
        },
      };
    return response;
  };
  const work = f.runtime.adapters.worker.run;
  f.runtime.adapters.worker.run = (request) =>
    request.schema === FINDING_RESOLUTION_SCHEMA
      ? {
          sessionId: request.session?.id ?? "resolution-worker",
          structured: {
            result: resolution(
              ...f.currentRun.pipelineState.findings.map(({ id }) => ({
                id,
                decision: "FIX",
              })),
            ),
          },
        }
      : request.schema === FINALIZATION_SCHEMA
        ? {
            sessionId: request.session?.id ?? "finalization-worker",
            structured: finalizationPassed(),
          }
        : work(request);

  let paused = await f.run({
    maxFixRoundsPerStep: 1,
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 10,
  });
  const override = (findingId) =>
    f.run({}, { type: "override-finding", findingId });
  assert.equal(paused.pause?.reason, "fix_limit_reached");
  assert.deepEqual(paused.pipelineState.findings, candidate.slice(-1));
  paused = await override(ids.at(-1));
  assert.equal(paused.pause?.reason, "fix_limit_reached");
  assert.deepEqual(paused.pipelineState.findings, [terminal]);
  assert.equal(commits(), 1);
  const fingerprint = paused.pipelineState.finalizedFingerprint;
  assert.ok(
    candidate.every((finding) =>
      findingOverrideApplies(paused.pipelineState, finding, fingerprint),
    ),
  );
  const transitionOffset = f.transitions.length;
  const completed = await override(terminal.id);
  const overrideTransition = f.transitions
    .slice(transitionOffset)
    .find(({ options }) => options.activity?.kind === "finding-overridden");
  return {
    paused,
    completed,
    candidate,
    terminal,
    fingerprint,
    commitCount: commits(),
    overrideTransition,
  };
}
