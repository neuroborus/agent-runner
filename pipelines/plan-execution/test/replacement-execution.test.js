import assert from "node:assert/strict";
import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { inspectFinalizationFile } from "../../../src/config/index.js";
import {
  createRunStore as createRegistryRunStore,
  migratePipelineState,
} from "../../../src/pipeline-registry.js";
import { preparePipelineMigration } from "../../../src/runner/migration.js";
import {
  restoreOperatorPause,
  stopSettlement,
} from "../../../src/runner/stops.js";
import {
  createRunStore,
  RUN_STATE_SCHEMA_VERSION,
  runRuntimeCompatibility,
} from "../../../src/state/index.js";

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
  findingPayloadFingerprint,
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
import { commitGatePassed } from "../src/gate-evidence.js";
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
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  DISPUTE_RECONSIDERATION_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  IMPLEMENTATION_SCHEMA,
  PLAN_COMPATIBILITY_SCHEMA,
  REVIEW_SCHEMA,
} from "../src/schemas.js";
import {
  bootstrapReady,
  bootstrapCapacityExhausted,
  bootstrapProductDecision,
  checkAndFix,
  compatibilityReady,
  createFixture,
  finalizationPassed,
  findingArbitration,
  hash,
  implementationBlocked,
  implementationCompleted,
  reconciliationResolved,
  reconsideration,
  reconsiderationProductDecision,
  resolution,
  reviewFindings,
  reviewProductDecision,
  reviewRejected,
  SETTINGS,
} from "./support/index.js";

const replacementPlan = `## Commit 1: feat(reader): add the reader

Implement the reader.

## Commit 2: feat(runtime): use the reader

Integrate the reader and retained future work.
`;

// Workspace effects are controlled here; state/Git preservation suites own real
// storage, path confinement and interrupted atomic filesystem operations.
async function fixture(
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
  } = {},
) {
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
      if (crash === "commit" && !failed) {
        failed = true;
        throw new Error("Interrupted verification");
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
        crash === "assessment" &&
        !failed &&
        run.pipelineState.commitSizeAssessment.lineages[0]?.attempts[0]?.result
          ?.decision === "SPLIT" &&
        run.pipelineState.effectivePlanRevisions.revisions.length === 0
      ) {
        failed = true;
        throw new Error("Interrupted assessment publication");
      }
      if (
        crash === "acceptance" &&
        !failed &&
        run.pipelineState.effectivePlanRevisions.revisions.at(-1)?.accepted
      ) {
        failed = true;
        throw new Error("Interrupted acceptance publication");
      }
      if (
        crash === "input-acceptance" &&
        !failed &&
        run.pipelineState.replacementExecution.inputChanges.at(-1)
          ?.validation &&
        run.pipelineState.replacementExecution.inputChanges.at(-1).reports
          .length
      ) {
        failed = true;
        throw new Error("Interrupted input acceptance");
      }
      if (
        crash === "input-review" &&
        !failed &&
        run.pipelineState.replacementExecution.inputChanges
          .at(-1)
          ?.reports.some(({ status }) => status === "FINDINGS")
      ) {
        failed = true;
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
    changedLines: captured.size ? 1 : boundaryLines,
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
      if (!failed && f.currentRun.activeTurn.phase === exhaustPhase) {
        failed = true;
        throw outputExhaustion();
      }
      if (!failed && f.currentRun.activeTurn.phase === mutatePhase) {
        failed = true;
        await writeFile(join(request.cwd, "source.js"), "Unexpected edit.\n");
      }
      if (
        (unchangedPlanRepair || exhaustPlanRepairs) &&
        request.schema?.properties?.replacementPlan &&
        !request.schema.properties.bindingFingerprint
      ) {
        turns.push([role, f.currentRun.activeTurn.phase, request.access]);
        planRepairs++;
        const unchanged = planRepairs === (exhaustPlanRepairs ? 4 : 1);
        const repair = exhaustPlanRepairs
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
          if (exhaustPlanRepairs || (unchangedPlanRepair && !rejectedPlan)) {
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
      if (crash === "restore" && !failed) {
        failed = true;
        throw new Error("Interrupted restoration publication");
      }
      return { run: f.currentRun, receipt: restored.get(operationId) };
    },
  };
  return { f, turns, captured, restored, commits: () => commits };
}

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

test("cold pending size assessment continues its durable reservation through the strict store", async (t) => {
  let pending;
  const f = await createFixture(t, {
    mode: "combined",
    onTransition(run) {
      if (
        run.pipelineState.commitSizeAssessment.lineages[0]?.attempts[0]
          ?.result === null
      ) {
        pending = structuredClone(run);
        throw new Error("Interrupted before assessment invocation");
      }
    },
  });
  const measurement = {
    changedPaths: ["source.js"],
    changedLines: 2701,
    binaryPaths: [],
    gitlinkPaths: [],
  };
  f.runtime.git.measureChanges = async ({
    baseHead,
    expectedContentFingerprint,
  }) => ({
    ...measurement,
    baseHead,
    contentFingerprint: expectedContentFingerprint,
  });
  await assert.rejects(f.run(), /Interrupted before assessment invocation/u);
  const stateRoot = await mkdtemp(join(tmpdir(), "assessment-store-"));
  let lease;
  t.after(async () => {
    await lease?.release();
    await rm(stateRoot, { recursive: true, force: true });
  });
  const initial = createRunStore({ stateRoot });
  const created = await initial.createRun({
    pipelineId: "plan-execution",
    pipelineStateVersion: planExecutionPipeline.stateVersion,
    projectPath: f.projectPath,
    taskPath: f.taskPath,
    roles: pending.roles,
    hashes: pending.hashes,
    counters: pending.counters,
    pipelineState: pending.pipelineState,
  });
  lease = created.lease;
  await lease.release();
  const store = createRunStore({ stateRoot });
  let saved = await store.loadRun(created.state.runId);
  lease = await store.acquireRunLease(saved.runId);
  const reservation = structuredClone(saved.pipelineState.commitSizeAssessment);
  const [attempt] = reservation.lineages[0].attempts;
  assert.equal(attempt.result, null);
  // This is the actual guard that rejected the original caller before invocation.
  await assert.rejects(
    store.transitionRun(lease, { pipelineState: saved.pipelineState }),
    { code: "ERR_EMPTY_RUN_TRANSITION" },
  );
  let invocations = 0;
  let publications = 0;
  const coordinator = createReplacementCoordinator({
    state: () => saved.pipelineState,
    run: () => saved,
    async transition(pipelineState) {
      publications++;
      saved = await store.transitionRun(lease, { pipelineState });
    },
    runtime: { git: { measureChanges: f.runtime.git.measureChanges } },
    async runRole(role, schema, prompt, options) {
      invocations++;
      assert.equal(role, "reviewer");
      assert.equal(schema, COMMIT_SIZE_ASSESSMENT_SCHEMA);
      assert.equal(options.checkpoint, "commit-size:1:1");
      const data = JSON.parse(
        /Assessment binding \(data\):\n([^\n]+)/u.exec(prompt(""))[1],
      );
      assert.deepEqual(data.binding, attempt.binding);
      assert.deepEqual(saved.pipelineState.commitSizeAssessment, reservation);
      assert.equal(publications, 0);
      return {
        bindingFingerprint: data.bindingFingerprint,
        decision: "ATOMIC",
        reason: "The reader and writer share one indivisible format change.",
        replacementPlan: "",
      };
    },
  });
  assert.equal(await coordinator.advance(), "again");
  assert.equal(invocations, 1);
  assert.equal(publications, 1);
  const settled = await store.loadRun(saved.runId);
  const ledger = settled.pipelineState.commitSizeAssessment;
  assert.equal(ledger.lineages.length, 1);
  assert.equal(ledger.lineages[0].attempts.length, 1);
  assert.deepEqual(ledger.lineages[0].attempts[0].binding, attempt.binding);
  assert.equal(
    ledger.lineages[0].attempts[0].result.reason,
    "The reader and writer share one indivisible format change.",
  );
  assert.equal(ledger.lineages[0].attempts[0].result.decision, "ATOMIC");
  assert.equal((await store.loadRunHistory(saved.runId)).events.length, 2);
  assert.deepEqual(settled, saved);
  assert.deepEqual(settled.roles, created.state.roles);
  assert.deepEqual(settled.hashes, created.state.hashes);
  assert.deepEqual(settled.counters, created.state.counters);
  assert.deepEqual(settled.pipelineState, {
    ...created.state.pipelineState,
    commitSizeAssessment: ledger,
  });
  assert.equal(settled.pipelineState.pendingCommit, null);
  assert.deepEqual(settled.pipelineState.replacementExecution.separations, []);
  assert.deepEqual(settled.pipelineState.effectivePlanRevisions.revisions, []);
  assert.equal(await coordinator.advance(), "continue");
  assert.equal(invocations, 1);
  assert.equal(publications, 1);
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

test("reconstruction capacity is checked before any restoration removes the candidate", async (t) => {
  const { f, captured, restored, commits } = await fixture(t);
  const read = f.runtime.preservation.read;
  f.runtime.preservation.read = async (id) => {
    const saved = await read(id);
    return {
      ...saved,
      source: { ...saved.source, manifestPath: "x".repeat(64 * 1024) },
    };
  };
  const paused = await f.run();
  assert.equal(paused.pause.code, "ERR_REPLACEMENT_CONTEXT_CAPACITY_EXHAUSTED");
  assert.equal(captured.size, 1);
  assert.equal(restored.size, 0);
  assert.equal(commits(), 0);
  assert.equal(
    await readFile(join(f.projectPath, "future.txt"), "utf8"),
    "retained future work\n",
  );
  assert.equal(
    paused.pipelineState.replacementExecution.separations[0].phase,
    "restore",
  );
  assert.equal((await f.run()).pause.code, paused.pause.code);
  assert.equal(restored.size, 0);
  f.runtime.preservation.read = read;
  assert.equal((await f.run()).pipelineState.workflowState, "DONE");
  assert.equal(captured.size, 1);
});

test("inaccessible preserved binary sources pause before restoration and are rechecked on resume", async (t) => {
  const binary = Buffer.from([0, 255, 128, 13, 10]);
  const { f, captured, restored, commits } = await fixture(t, {
    futureContent: binary,
  });
  const requests = [];
  f.runtime.adapters.worker.canReadFiles = async (request) => {
    requests.push(request);
    return false;
  };
  const paused = await f.run();
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pause.code, "ERR_REPLACEMENT_SOURCE_UNAVAILABLE");
  const separation = paused.pipelineState.replacementExecution.separations[0];
  assert.equal(separation.phase, "restore");
  const saved = await f.runtime.preservation.read(separation.preservationId);
  assert.equal(saved.changes[0].after.hash, hash(binary));
  assert.deepEqual(requests, [
    {
      access: "workspace-write",
      paths: [
        saved.source.manifestPath,
        ...saved.changes.map(({ after }) =>
          join(saved.source.blobDirectory, after.hash),
        ),
      ],
    },
  ]);
  assert.deepEqual(await readFile(join(f.projectPath, "future.txt")), binary);
  assert.equal(captured.size, 1);
  assert.equal(restored.size, 0);
  assert.equal(commits(), 0);
  assert.equal((await f.run()).pause.code, paused.pause.code);
  assert.equal(requests.length, 2);
  // An adapter without exact-file admission cannot authorize separation.
  delete f.runtime.adapters.worker.canReadFiles;
  assert.equal((await f.run()).pause.code, paused.pause.code);
  assert.equal(restored.size, 0);
  f.runtime.adapters.worker.canReadFiles = async () => true;
  assert.equal((await f.run()).pipelineState.workflowState, "DONE");
  assert.equal(captured.size, 1);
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

test("append and cold replay protect historical finding decisions", async (t) => {
  const findings = reviewFindings("R1");
  const fix = resolution({ id: "R1", decision: "FIX" });
  const f = await createFixture(t, {
    runId: "11111111-1111-4111-8111-111111111111",
    arbiter: [findingArbitration("REVIEWER_CORRECT")],
    workReviewer: [findings, findings, reconsideration("UPHOLD", "R1")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      fix,
      resolution({ id: "R1", decision: "DISPUTE" }),
      fix,
    ],
  });
  const transition = f.runtime.transition.bind(f.runtime);
  f.runtime.transition = (patch, options) => {
    const before = f.currentRun;
    planExecutionPipeline.assertProposedTransition(
      before,
      { ...before, ...patch },
      options.activity,
    );
    return transition(patch, options);
  };
  const paused = await f.run({
    maxFixRoundsPerStep: 1,
    maxDisputesPerFinding: 1,
  });
  assert.equal(paused.pause?.reason, "fix_limit_reached");
  const pipelineState = paused.pipelineState;
  const [recorded] = pipelineState.findingHistory.decisions;
  assert.deepEqual(recorded.sameFindingRounds, { R1: 1 });
  assert.deepEqual(recorded.disputeCounts, { R1: 1 });
  assert.equal(recorded.disputeHistory[0].direction, "UPHOLD");
  assert.equal(recorded.findingArbitrations[0].direction, "REVIEWER_CORRECT");

  await t.test(
    "a returning finding restores its decisions at working capacity",
    async (t) => {
      const { findings: batch } = reviewFindings(
        ...Array.from({ length: 32 }, (_, index) => `R${index + 2}`),
      );
      const [pending] = batch;
      const [returning] = pipelineState.findings;
      const { store, open, lease, state } = await repairPauseStore(
        t,
        { ...paused, pipelineState: withoutFindingHistory(pipelineState) },
        planExecutionPipeline.stateVersion,
      );
      await store.transitionRun(lease, { pipelineState, pause: paused.pause });
      const full = {
        ...pipelineState,
        findings: [pending],
        previousFindings: batch,
        pendingDisputes: [
          {
            findingId: pending.id,
            reason: "The active dispute remains open.",
            evidence: ["Inspected the relevant source."],
          },
        ],
        disputeCounts: Object.fromEntries(batch.map(({ id }) => [id, 1])),
        disputeHistory: batch.map(({ id }) => ({
          ...recorded.disputeHistory[0],
          findingId: id,
        })),
        findingArbitrations: batch.map(({ id }) => ({
          ...recorded.findingArbitrations[0],
          findingId: id,
        })),
      };
      const before = await store.transitionRun(lease, { pipelineState: full });
      const projected = retainReplacementFindingAccounting(
        before.pipelineState,
        {
          ...before.pipelineState,
          findings: [returning, pending],
          previousFindings: [returning, pending],
        },
      );
      for (const entries of [
        Object.keys(projected.disputeCounts),
        projected.disputeHistory.map(({ findingId }) => findingId),
        projected.findingArbitrations.map(({ findingId }) => findingId),
      ]) {
        assert.equal(entries.length, 32);
        assert.ok(entries.includes(returning.id));
        assert.ok(entries.includes(pending.id));
      }
      const displaced = batch.find(
        ({ id }) => !Object.hasOwn(projected.disputeCounts, id),
      );
      assert.ok(displaced);
      assert.equal(
        findingDisputeState(projected, displaced).disputeCounts[displaced.id],
        1,
      );
      assert.deepEqual(projected.pendingDisputes, full.pendingDisputes);
      const accepted = await store.transitionRun(lease, {
        pipelineState: projected,
      });
      planExecutionPipeline.workflow.validateRun(accepted);
      await lease.release();
      assert.deepEqual(await open().loadRun(state.runId), accepted);
    },
  );

  const { store, open, lease, eventsPath, readBytes } = await repairPauseStore(
    t,
    { ...paused, pipelineState: withoutFindingHistory(pipelineState) },
    50,
  );
  const saved = await store.transitionRun(lease, {
    pipelineState,
    pause: paused.pause,
  });
  const invalid =
    /Historical finding decisions require matching recorded dispositions/u;
  const unsupported = [
    {
      ...recorded,
      id: "R2",
      sameFindingRounds: { R2: 1 },
      disputeCounts: {},
      disputeHistory: [],
      findingArbitrations: [],
    },
    { ...recorded, fingerprint: hash("another finding payload") },
    { ...recorded, sameFindingRounds: { R1: 2 } },
    {
      ...recorded,
      disputeHistory: [
        { ...recorded.disputeHistory[0], direction: "WITHDRAW" },
      ],
    },
    {
      ...recorded,
      findingArbitrations: [
        {
          findingId: "R1",
          direction: "REVIEWER_CORRECT",
          rationale: "Unrecorded arbitration.",
        },
      ],
    },
    { ...recorded, sameFindingRounds: {} },
    { ...recorded, disputeHistory: [] },
    { ...recorded, findingArbitrations: [] },
  ].map((decision) => ({
    ...pipelineState,
    findingHistory: { ...pipelineState.findingHistory, decisions: [decision] },
  }));
  unsupported.push(withoutFindingHistory(pipelineState));
  const before = await readBytes();
  for (const proposed of unsupported) {
    await assert.rejects(
      store.transitionRun(lease, { pipelineState: proposed }),
      invalid,
    );
    assert.deepEqual(await readBytes(), before);
  }
  await lease.release();
  assert.deepEqual(await open().loadRun(saved.runId), saved);

  const last = JSON.parse(before[1].trimEnd().split("\n").at(-1));
  const recordedAt = new Date(Date.parse(last.recordedAt) + 1).toISOString();
  for (const proposed of unsupported) {
    const revision = saved.revision + 1;
    const event = {
      ...last,
      recordedAt,
      revision,
      state: {
        ...saved,
        pipelineState: proposed,
        updatedAt: recordedAt,
        revision,
      },
    };
    await writeFile(eventsPath, `${before[1]}${JSON.stringify(event)}\n`);
    await assert.rejects(
      open().loadRun(saved.runId),
      (error) =>
        error.code === "ERR_INVALID_EVENT_LOG" &&
        invalid.test(error.cause?.message),
    );
  }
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

for (const fullBatch of [false, true]) {
  test(
    fullBatch
      ? "a full candidate override batch survives a separate terminal grant"
      : "operator grants for distinct same-ID findings survive replacement reconvergence",
    async (t) => {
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
      const { f, commits } = await fixture(t, {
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
            structured: { ...terminalReview, findings: [terminal] },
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
      const state = completed.pipelineState;
      assert.equal(
        state.workflowState,
        "DONE",
        JSON.stringify(completed.pause),
      );
      assert.equal(commits(), 2);
      assert.equal(
        state.findingOverrides.length <= MAX_FINDING_OVERRIDES,
        true,
      );
      assert.equal(state.findingHistory.overrides.length > 0, true);
      assert.ok(
        [...candidate, terminal].every((finding) =>
          findingOverrideApplies(state, finding, fingerprint),
        ),
      );
      assert.equal(commitGatePassed(state), true);

      if (fullBatch) {
        const {
          store,
          open,
          lease,
          state: before,
        } = await repairPauseStore(
          t,
          {
            ...paused,
            pipelineState: withoutFindingHistory(paused.pipelineState),
          },
          50,
        );
        await store.transitionRun(lease, {
          pipelineState: paused.pipelineState,
          pause: paused.pause,
        });
        const { patch, options } = f.transitions
          .slice(transitionOffset)
          .find(
            ({ options }) => options.activity?.kind === "finding-overridden",
          );
        const forged = structuredClone(patch);
        forged.pipelineState.findingHistory.overrides[0].fingerprint =
          hash("unreviewed content");
        await assert.rejects(
          store.transitionRun(lease, forged, options),
          /Retained finding grants require saved dispositions/u,
        );
        const appended = await store.transitionRun(lease, patch, options);
        await lease.release();
        assert.deepEqual(await open().loadRun(before.runId), appended);
      }
    },
  );
}

test("separate same-ID grants survive replacement confirmation and cold final commit verification", async (t) => {
  const {
    findings: [terminal],
  } = reviewFindings("R1");
  const candidate = { ...terminal, problem: "A distinct candidate finding." };
  const { f, commits } = await fixture(t, {
    mode: "independent",
    ownedFinding: terminal,
    runId: "11111111-1111-4111-8111-111111111111",
  });
  let candidateGrant;
  let terminalGrant;
  const review = f.runtime.adapters.reviewer.run;
  f.runtime.adapters.reviewer.run = async (request) => {
    const response = await review(request);
    const state = f.currentRun.pipelineState;
    if (state.currentStep !== 2) return response;
    if (request.schema === CANDIDATE_REVIEW_SCHEMA) {
      const fingerprint = state.repositoryBaseline.contentFingerprint;
      candidateGrant = createContentFindingOverride(candidate, fingerprint);
      terminalGrant = createContentFindingOverride(terminal, fingerprint);
      f.persistPipelineState({
        ...state,
        previousFindings: [candidate],
        findingOverrides: [candidateGrant, terminalGrant],
      });
      return {
        ...response,
        structured: {
          ...response.structured,
          status: "FINDINGS",
          findings: [candidate],
        },
      };
    }
    if (request.schema === REVIEW_SCHEMA) {
      const fingerprint = state.finalizedFingerprint;
      assert.equal(findingOverrideApplies(state, candidate, fingerprint), true);
      assert.equal(findingOverrideApplies(state, terminal, fingerprint), true);
      return {
        ...response,
        structured: { ...reviewFindings(terminal.id), findings: [terminal] },
      };
    }
    return response;
  };
  const verify = f.runtime.git.verifyCommit.bind(f.runtime.git);
  let finalVerifications = 0;
  f.runtime.git.verifyCommit = async (authorization) => {
    if (
      f.currentRun.pipelineState.currentStep === 2 &&
      ++finalVerifications === 1
    )
      throw new Error("Interrupted after the final commit effect.");
    return verify(authorization);
  };
  const paused = await f.run();
  assert.equal(paused.pause?.reason, "commit_failed");
  assert.equal(paused.pipelineState.pendingCommit.status, "consumed");
  assert.equal(commits(), 2);
  assert.deepEqual(paused.pipelineState.previousFindings, [terminal]);
  assert.ok(
    paused.pipelineState.findingOverrides.some(
      (entry) =>
        entry.contentFindingFingerprint ===
        candidateGrant.contentFindingFingerprint,
    ),
  );
  assert.ok(
    paused.pipelineState.replacementExecution.findingAccounting.some(
      ({ fingerprint, findingOverrides }) =>
        fingerprint === terminalGrant.contentFindingFingerprint &&
        findingOverrides.some(
          (entry) => entry.fingerprint === terminalGrant.fingerprint,
        ),
    ),
  );

  // Reload the consumed effect with terminal authority present only in its
  // exact-owned ledger, as it can be after the working override list is capped.
  const pending = {
    ...paused.pipelineState,
    previousFindings: [],
    findingOverrides: [candidateGrant],
  };
  const { store, open, lease, state } = await repairPauseStore(
    t,
    { ...paused, pipelineState: pending },
    50,
  );
  const saved = await store.transitionRun(lease, {
    pipelineState: pending,
    pause: paused.pause,
  });
  await lease.release();
  const cold = await open().loadRun(state.runId);
  assert.deepEqual(cold, saved);
  f.persistPipelineState(cold.pipelineState, { pause: cold.pause });
  const completed = await f.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.currentStep, null);
  assert.deepEqual(completed.pipelineState.findingOverrides, [candidateGrant]);
  assert.equal(commitGatePassed(completed.pipelineState), true);
  const siblingOnly = structuredClone(completed.pipelineState);
  const owner = siblingOnly.effectivePlanRevisions.revisions
    .at(-1)
    .findingOwners.find(
      ({ fingerprint }) =>
        fingerprint === terminalGrant.contentFindingFingerprint,
    );
  owner.steps = [1];
  assert.equal(commitGatePassed(siblingOnly), false);
  assert.equal(commits(), 2);
  assert.equal(finalVerifications, 2);

  await t.test(
    "migration retains the predecessor's unchanged terminal receipt",
    async (t) => {
      const predecessor = structuredClone(completed);
      const prior = predecessor.pipelineState;
      delete prior.candidateReviewResult.findingFingerprints;
      delete prior.reviewResult.findingReview;
      prior.findingOverrides = [
        { findingId: candidate.id, fingerprint: candidateGrant.fingerprint },
      ];
      for (const entry of prior.replacementExecution.findingAccounting)
        entry.findingOverrides = entry.findingOverrides.map(
          ({ findingId, fingerprint }) => ({ findingId, fingerprint }),
        );
      const { store, open, lease, state } = await repairPauseStore(
        t,
        predecessor,
        49,
      );
      const migrated = await store.migrateRun(
        lease,
        preparePipelineMigration(state, planExecutionPipeline),
        {
          activity: {
            actor: "runner",
            phase: "runtime",
            kind: "migrated",
            message: "Preserved legacy finding receipts.",
          },
        },
      );
      assert.deepEqual(migrated.pipelineState.candidateReviewResult, {
        ...prior.candidateReviewResult,
        legacyOverrideFindingIds: [candidate.id],
      });
      assert.deepEqual(migrated.pipelineState.reviewResult, {
        ...prior.reviewResult,
        findingReview: { legacy: true },
      });
      assert.equal(commitGatePassed(migrated.pipelineState), true);
      const retained = await store.transitionRun(
        lease,
        { pipelineState: migrated.pipelineState },
        {
          activity: {
            actor: "runner",
            phase: "runtime",
            kind: "checkpoint-retained",
            message: "Retained the migrated checkpoint.",
          },
        },
      );
      await lease.release();
      assert.deepEqual(await open().loadRun(state.runId), retained);
    },
  );

  await t.test(
    "append and cold replay refuse a downgrade to legacy receipts",
    async (t) => {
      const { store, open, lease, state, eventsPath, readBytes } =
        await repairPauseStore(t, completed, 50);
      function withoutCandidateScope() {
        const { findingFingerprints, ...receipt } =
          state.pipelineState.candidateReviewResult;
        return { ...state.pipelineState, candidateReviewResult: receipt };
      }
      function withoutTerminalScope(validationChange) {
        const { findingReview, ...receipt } = state.pipelineState.reviewResult;
        return {
          ...state.pipelineState,
          reviewResult: {
            ...receipt,
            validationChange,
            validationEvidence:
              validationChange === "ACCEPTED"
                ? ["The plan authorizes the inventory change."]
                : [],
          },
        };
      }
      const downgrades = [
        [
          withoutCandidateScope(),
          /Legacy candidate approval requires its saved predecessor/u,
        ],
        [
          withoutTerminalScope("UNCHANGED"),
          /Legacy terminal finding evidence requires its saved predecessor/u,
        ],
        [
          withoutTerminalScope("ACCEPTED"),
          /Legacy terminal finding evidence requires its saved predecessor/u,
        ],
      ];
      const before = await readBytes();
      for (const [pipelineState, diagnostic] of downgrades) {
        await assert.rejects(
          store.transitionRun(lease, { pipelineState }),
          diagnostic,
        );
        assert.deepEqual(await readBytes(), before);
      }
      await lease.release();
      const initial = JSON.parse(before[1]);
      const updatedAt = new Date(Date.parse(state.updatedAt) + 1).toISOString();
      for (const [pipelineState, diagnostic] of downgrades) {
        const event = {
          ...initial,
          revision: state.revision + 1,
          recordedAt: updatedAt,
          state: {
            ...state,
            revision: state.revision + 1,
            updatedAt,
            pipelineState,
          },
          activity: null,
        };
        await writeFile(eventsPath, `${before[1]}${JSON.stringify(event)}\n`);
        await assert.rejects(
          open().loadRun(state.runId),
          (error) =>
            error.code === "ERR_INVALID_EVENT_LOG" &&
            diagnostic.test(error.cause?.message),
        );
      }
    },
  );
});

test("answer recovery keeps a sibling-local dispute through combined primary convergence", async (t) => {
  const owned = reviewFindings("R1").findings[0];
  const local = {
    ...owned,
    file: "future.txt",
    problem: "A different issue in the sibling.",
  };
  const { f } = await fixture(t, {
    runId: "11111111-1111-4111-8111-111111111111",
    ownedFinding: owned,
    modeSettings: { maxFixRoundsPerStep: 8 },
  });
  attachOutputExhaustion(f);
  let requested = false;
  let repaired = false;
  let reportedPrimary = false;
  let compatibilityInterrupted = false;
  let implementationPaused = false;
  let workerTurns = 0;
  const runWorker = f.runtime.adapters.worker.run;
  f.runtime.adapters.worker.run = async (request) => {
    const sessionId = request.session?.id ?? `sibling-worker-${++workerTurns}`;
    if (
      requested &&
      request.schema === PLAN_COMPATIBILITY_SCHEMA &&
      !compatibilityInterrupted
    ) {
      compatibilityInterrupted = true;
      throw outputExhaustion({ effect: "none" });
    }
    if (requested && request.schema === IMPLEMENTATION_SCHEMA) {
      if (!implementationPaused) {
        implementationPaused = true;
        return { structured: { result: implementationBlocked() }, sessionId };
      }
      return { structured: { result: implementationCompleted() }, sessionId };
    }
    if (requested && request.schema === CHECK_AND_FIX_SCHEMA) {
      if (repaired) return { structured: checkAndFix(), sessionId };
      repaired = true;
      await writeFile(join(request.cwd, "repair.txt"), "Candidate repair.\n");
      return { structured: checkAndFix("CHANGED"), sessionId };
    }
    if (request.schema === FINDING_RESOLUTION_SCHEMA) {
      if (requested) throw outputExhaustion({ effect: "none" });
      return {
        structured: {
          result: resolution({ id: local.id, decision: "DISPUTE" }),
        },
        sessionId,
      };
    }
    const response = await runWorker(request);
    if (
      request.schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA &&
      requested &&
      !reportedPrimary
    ) {
      assert.equal(f.currentRun.pipelineState.clarificationFrozen, true);
      assert.deepEqual(f.currentRun.pipelineState.pendingDisputes, disputes);
      assert.deepEqual(f.currentRun.pipelineState.disputeCounts, { R1: 1 });
      reportedPrimary = true;
      return {
        ...response,
        structured: {
          ...response.structured,
          status: "FINDINGS",
          findings: [owned],
        },
      };
    }
    return response;
  };
  const runReviewer = f.runtime.adapters.reviewer.run;
  let reportedLocal = false;
  let conflictReviews = 0;
  f.runtime.adapters.reviewer.run = async (request) => {
    if (request.schema === DISPUTE_RECONSIDERATION_SCHEMA) {
      const currentFindings =
        /Current findings:\n([\s\S]+?)\n\nWorker disputes:/u.exec(
          request.prompt,
        );
      assert.deepEqual(JSON.parse(currentFindings[1]), [local]);
      const structured = requested
        ? reconsideration("WITHDRAW", local.id)
        : reconsiderationProductDecision();
      if (requested) {
        assert.equal(conflictReviews, 1);
        assert.deepEqual(f.currentRun.pipelineState.pendingDisputes, disputes);
        assert.deepEqual(f.currentRun.pipelineState.disputeCounts, { R1: 1 });
      }
      requested = true;
      return {
        structured,
        sessionId: request.session?.id ?? "sibling-reconsideration",
      };
    }
    const response = await runReviewer(request);
    if (
      request.schema === CANDIDATE_REVIEW_SCHEMA &&
      f.currentRun.pipelineState.currentStep === 2 &&
      (!reportedLocal || requested)
    ) {
      const finding = reportedLocal ? owned : local;
      if (reportedLocal) conflictReviews++;
      reportedLocal = true;
      return {
        ...response,
        structured: {
          ...response.structured,
          status: "FINDINGS",
          findings: [finding],
        },
      };
    }
    return response;
  };

  const paused = await f.run();
  assert.equal(paused.pause?.reason, "product_decision_required");
  const disputes = paused.pipelineState.pendingDisputes;
  assert.equal(disputes[0].findingId, local.id);
  assert.deepEqual(paused.pipelineState.disputeCounts, { R1: 1 });
  f.writeClarification(`${f.readClarification()}Behavior A.\n`);

  for (const compatibilityCheckRequired of [true, false]) {
    const saved = await f.run();
    assert.equal(
      saved.pause?.reason,
      compatibilityCheckRequired ? "output_exhausted" : "environment_blocked",
    );
    assert.equal(saved.pause.resumeState, "IMPLEMENT");
    assert.equal(
      saved.pipelineState.compatibilityCheckRequired,
      compatibilityCheckRequired,
    );
    assert.equal(
      saved.pipelineState.clarificationFrozen,
      !compatibilityCheckRequired,
    );
    assert.deepEqual(saved.pipelineState.pendingDisputes, disputes);
    assert.deepEqual(saved.pipelineState.primaryFindings, []);
    await assertAnswerCancellation(t, saved, { predecessorEnvelopes: [33] });
  }

  const result = await f.run();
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
    const owned = reviewFindings("R1").findings[0];
    const local = { ...owned, problem: "A different issue in the sibling." };
    const { f } = await fixture(t, {
      runId: "11111111-1111-4111-8111-111111111111",
      ownedFinding: owned,
      atomicAssessment,
      modeSettings: { maxSameFindingRounds: 3, maxFixRoundsPerStep: 8 },
    });
    attachOutputExhaustion(f);
    let repairs = 0;
    let confirmations = 0;
    let workerTurns = 0;
    let asked = false;
    let implementationPaused = false;
    let compatibilityTurns = 0;
    const { question, options, whyBlocked, evidence } = reviewProductDecision();
    const runWorker = f.runtime.adapters.worker.run;
    f.runtime.adapters.worker.run = async (request) => {
      const state = f.currentRun.pipelineState;
      const ready = atomicAssessment
        ? state.commitSizeAssessment.lineages.length > 0
        : state.replacementExecution.separations[0]?.phase === "ready";
      const sessionId =
        request.session?.id ?? `primary-repair-${++workerTurns}`;
      if (asked && request.schema === PLAN_COMPATIBILITY_SCHEMA) {
        assert.deepEqual(state.primaryFindings, [local]);
        assert.deepEqual(state.sameFindingRounds, { R1: 1 });
        assert.equal(state.clarificationFrozen, false);
        assert.throws(
          () => normalizeExecutionState({ ...state, primaryFindings: [owned] }),
          /primary findings are inapplicable/u,
        );
        if (++compatibilityTurns === 1)
          throw outputExhaustion({ effect: "none" });
      }
      if (asked && request.schema === IMPLEMENTATION_SCHEMA) {
        assert.ok(compatibilityTurns >= 2);
        assert.equal(state.clarificationFrozen, true);
        if (!atomicAssessment && !implementationPaused) {
          implementationPaused = true;
          return { structured: { result: implementationBlocked() }, sessionId };
        }
        await writeFile(
          join(request.cwd, "answer.txt"),
          "Compatible answer.\n",
        );
        return { structured: { result: implementationCompleted() }, sessionId };
      }
      if (ready && request.schema === CHECK_AND_FIX_SCHEMA) {
        if (confirmations === 1 && !asked) {
          asked = true;
          return {
            sessionId,
            structured: {
              status: "PRODUCT_DECISION_REQUIRED",
              summary: "",
              reason: "",
              question,
              options,
              whyBlocked,
              evidence,
            },
          };
        }
        if (repairs === confirmations) {
          await writeFile(
            join(request.cwd, "repair.txt"),
            `Repair ${++repairs}\n`,
          );
          return {
            structured: checkAndFix("CHANGED"),
            sessionId,
          };
        }
        return {
          structured: checkAndFix(),
          sessionId,
        };
      }
      const response = await runWorker(request);
      if (ready && request.schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA) {
        confirmations++;
        return {
          ...response,
          structured: {
            ...response.structured,
            status: "FINDINGS",
            findings: [local],
          },
        };
      }
      return response;
    };

    const paused = await f.run();
    assert.equal(paused.pause?.reason, "product_decision_required");
    assert.deepEqual(paused.pipelineState.primaryFindings, [local]);
    assert.deepEqual(paused.pipelineState.sameFindingRounds, { R1: 1 });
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
    f.writeClarification(`${f.readClarification()}Behavior A.\n`);

    const interrupted = JSON.parse(JSON.stringify(await f.run()));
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
    if (!atomicAssessment) {
      const saved = await f.run();
      assert.equal(saved.pause?.reason, "environment_blocked");
      assert.equal(saved.pause.resumeState, "IMPLEMENT");
      assert.equal(saved.pipelineState.compatibilityCheckRequired, false);
      assert.deepEqual(saved.pipelineState.primaryFindings, [local]);
      await assertImplementationPauseVersion(t, saved);
      await assertAnswerCancellation(t, saved);
    }
    const result = await f.run();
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
      await assertAnswerCancellation(
        t,
        {
          ...result,
          pause: null,
          pipelineState: {
            ...result.pipelineState,
            workflowState: "CHECK_AND_FIX",
          },
        },
        { predecessorEnvelopes: [33, 34] },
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
    const owned = reviewFindings("R1").findings[0];
    const replacement = {
      ...owned,
      problem: "A different issue in the sibling.",
    };
    const bounded = evidenceOnly === "bounded";
    const mixed = evidenceOnly === "mixed" || bounded;
    const content = reviewFindings("R2").findings[0];
    const disputed = reviewFindings("R34").findings[0];
    const candidateFindings = bounded
      ? [
          owned,
          ...reviewFindings(
            ...Array.from({ length: 31 }, (_, index) => `R${index + 3}`),
          ).findings,
        ]
      : [owned];
    const { f, commits } = await fixture(t, {
      mode: "independent",
      ownedFinding: owned,
      atomicAssessment,
      ...(evidenceOnly === "override" && {
        runId: "11111111-1111-4111-8111-111111111111",
      }),
    });
    attachOutputExhaustion(f);
    let reviews = 0;
    let answerAccepted = false;
    let evidenceRejections = 0;
    let evidenceFinalizations = 0;
    let unchangedRepairs = 0;
    let workerTurns = 0;
    let consumed;
    const verifyCommit = f.runtime.git.verifyCommit;
    f.runtime.git.verifyCommit = (authorization) => {
      if (f.currentRun.pipelineState.reviewResult?.findingReview !== undefined)
        consumed = structuredClone(f.currentRun);
      return verifyCommit(authorization);
    };
    const runWorker = f.runtime.adapters.worker.run;
    f.runtime.adapters.worker.run = async (request) => {
      const sessionId =
        request.session?.id ?? `override-worker-${++workerTurns}`;
      if (answerAccepted && request.schema === IMPLEMENTATION_SCHEMA)
        return { structured: { result: implementationCompleted() }, sessionId };
      if (
        answerAccepted &&
        (evidenceOnly || unchangedRepair) &&
        request.schema === FINALIZATION_SCHEMA
      ) {
        evidenceFinalizations++;
        return { structured: finalizationPassed(), sessionId };
      }
      if (request.schema === FINDING_RESOLUTION_SCHEMA) {
        if (answerAccepted && unchangedRepair) {
          unchangedRepairs++;
          assert.deepEqual(f.currentRun.pipelineState.findings, [content]);
          return {
            structured: {
              result: resolution({ id: content.id, decision: "FIX" }),
            },
            sessionId,
          };
        }
        if (answerAccepted && mixed)
          return {
            structured: {
              result: resolution(
                { id: content.id, decision: "FIX" },
                ...(bounded ? [{ id: disputed.id, decision: "DISPUTE" }] : []),
              ),
            },
            sessionId,
          };
        if (answerAccepted) throw outputExhaustion({ effect: "none" });
        return {
          structured: { result: resolution({ id: owned.id, decision: "FIX" }) },
          sessionId,
        };
      }
      return runWorker(request);
    };
    const runReviewer = f.runtime.adapters.reviewer.run;
    f.runtime.adapters.reviewer.run = async (request) => {
      if (
        bounded &&
        request.schema === CANDIDATE_REVIEW_SCHEMA &&
        f.currentRun.pipelineState.pendingDisputes.some(
          ({ findingId }) => findingId === disputed.id,
        )
      )
        throw outputExhaustion({ effect: "none" });
      const response = await runReviewer(request);
      if (f.currentRun.pipelineState.currentStep !== (atomicAssessment ? 1 : 2))
        return response;
      if (request.schema === CANDIDATE_REVIEW_SCHEMA) {
        if (++reviews === 3) {
          const {
            finalizationFindingIds: _,
            validationChange: __,
            validationEvidence: ___,
            ...structured
          } = reviewProductDecision();
          return { ...response, structured };
        }
        if (answerAccepted && unchangedRepair) {
          const current = f.currentRun.pipelineState;
          const fingerprint = current.repositoryBaseline.contentFingerprint;
          assert.equal(
            findingOverrideApplies(current, owned, fingerprint),
            true,
          );
          assert.equal(
            findingOverrideApplies(current, replacement, fingerprint),
            false,
          );
          return {
            ...response,
            structured: {
              ...response.structured,
              status: "FINDINGS",
              findings: unchangedRepairs === 0 ? [owned, content] : [owned],
            },
          };
        }
        return {
          ...response,
          structured: {
            ...response.structured,
            status: "FINDINGS",
            findings: !answerAccepted
              ? [owned]
              : checkpoint === "REVIEW"
                ? [replacement]
                : candidateFindings,
          },
        };
      }
      if (answerAccepted && request.schema === REVIEW_SCHEMA) {
        if (unchangedRepair) return response;
        assert.equal(checkpoint, "CONFIRM");
        if (evidenceOnly) {
          if ((evidenceOnly === "retry" || mixed) && evidenceRejections > 0)
            return response;
          evidenceRejections++;
          return {
            ...response,
            structured: {
              ...reviewRejected(owned.id),
              findings: mixed
                ? [replacement, content, ...(bounded ? [disputed] : [])]
                : [replacement],
              finalizationFindingIds: [owned.id],
            },
          };
        }
        return {
          ...response,
          structured: { ...reviewFindings(owned.id), findings: [replacement] },
        };
      }
      return response;
    };

    const settings = { maxSameFindingRounds: 1 };
    const blocked = await f.run(settings);
    assert.equal(blocked.pause?.reason, "no_progress");
    const fingerprint = blocked.pipelineState.candidateReviewedFingerprint;
    const action = { type: "override-finding", findingId: owned.id };
    const paused = await f.run(settings, action);
    assert.equal(paused.pause?.reason, "product_decision_required");
    assert.deepEqual(paused.pipelineState.findingOverrides, [
      createContentFindingOverride(owned, fingerprint),
    ]);
    if (bounded)
      f.persistPipelineState({
        ...paused.pipelineState,
        previousFindings: candidateFindings,
        findingOverrides: candidateFindings.map((finding) =>
          createContentFindingOverride(finding, fingerprint),
        ),
      });
    f.writeClarification(`${f.readClarification()}Behavior A.\n`);
    answerAccepted = true;

    const result = await f.run(settings);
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
        await assertEvictedLegacyEvidenceOverrideMigration(
          t,
          result,
          owned,
          fingerprint,
        );
        completed = await f.run(settings, action);
        assert.equal(evidenceFinalizations, 4);
        assert.equal(evidenceRejections, 4);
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

        // A saved predecessor used its ordinary override for the terminal result.
        const legacy = atRepairVersions(structuredClone(consumed), 33, 49);
        assert.equal(legacy.pipelineState.pendingCommit.status, "consumed");
        delete legacy.pipelineState.reviewResult.findingReview;
        delete legacy.pipelineState.candidateReviewResult.findingFingerprints;
        legacy.pipelineState.findingOverrides.pop();
        legacy.pipelineState.findingOverrides = [
          { findingId: owned.id, fingerprint },
        ];
        for (const entry of legacy.pipelineState.replacementExecution
          .findingAccounting)
          entry.findingOverrides = entry.findingOverrides.map(
            ({ findingId, fingerprint }) => ({ findingId, fingerprint }),
          );
        legacy.pipelineState.previousFindings = [replacement];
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
        await assertLegacyFindingReviewMigration(
          t,
          legacy,
          migrated.pipelineState,
        );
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

for (const [mode, decisionRole] of [
  ["lazy", "worker"],
  ["independent", "reviewer"],
  ["combined", "worker"],
  ["combined", "reviewer"],
]) {
  test(`${mode} resumes a compatible revision-discovery answer after ${decisionRole} requests it`, async (t) => {
    const { f, commits } = await fixture(t, { mode, decisionRole });
    const paused = await f.run();
    assert.equal(paused.pause?.reason, "product_decision_required");
    const assessment = structuredClone(
      paused.pipelineState.commitSizeAssessment,
    );
    const revision = structuredClone(
      paused.pipelineState.effectivePlanRevisions,
    );
    const workerReceipt =
      paused.pipelineState.effectiveValidation.at(-1)?.worker;
    assert.equal(Boolean(workerReceipt), decisionRole === "reviewer");
    f.writeClarification(`${f.readClarification()}Behavior A.\n`);
    const result = await f.run();
    assert.equal(
      result.pipelineState.workflowState,
      "DONE",
      JSON.stringify(result.pause),
    );
    assert.equal(commits(), 2);
    assert.deepEqual(result.pipelineState.commitSizeAssessment, assessment);
    assert.deepEqual(result.pipelineState.effectivePlanRevisions, revision);
    const change = result.pipelineState.replacementExecution.inputChanges[0];
    assert.deepEqual(change.validation?.worker, workerReceipt);
    assert.equal(
      change.reports.length,
      mode === "lazy" ? 2 : mode === "combined" ? 3 : 1,
    );
    assert.notEqual(change.before, change.after);
    assert.equal(
      result.pipelineState.effectiveValidation[0].worker.binding
        .inputFingerprint,
      change.after,
    );
    assert.doesNotThrow(() =>
      normalizeExecutionState(structuredClone(result.pipelineState)),
    );
    const stale = structuredClone(result.pipelineState);
    stale.replacementExecution.inputChanges[0].reports = [];
    assert.throws(() => normalizeExecutionState(stale));
  });
}

for (const checkpoint of ["discovery", "review"]) {
  test(`interrupted ${checkpoint} decision preserves the producing replacement checkpoint`, async (t) => {
    const { f, commits } = await fixture(
      t,
      checkpoint === "discovery"
        ? { decisionRole: "worker" }
        : { lateDecisionStep: 1 },
    );
    const service = f.runtime.clarifications;
    let interrupted = false;
    f.runtime.clarifications = {
      ...service,
      async appendProductDecision(options) {
        const result = await service.appendProductDecision(options);
        if (!interrupted) {
          interrupted = true;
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
    const turns = pending.sessionLineage.children.length;
    const paused = await f.run();
    assert.equal(paused.pause.reason, "product_decision_required");
    assert.equal(paused.pipelineState.pendingClarificationAppend, null);
    assert.equal(paused.counters.productDecisions, 1);
    assert.equal(paused.sessionLineage.children.length, turns);
    assert.equal(
      paused.pipelineState.replacementExecution.inputChanges[0].checkpoint,
      intent.checkpoint.workflowState,
    );
    f.writeClarification(`${f.readClarification()}Behavior A.\n`);
    const result = await f.run();
    assert.equal(
      result.pipelineState.workflowState,
      "DONE",
      JSON.stringify(result.pause),
    );
    assert.equal(commits(), 2);
    assert.equal(result.counters.productDecisions, 1);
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

for (const mode of ["lazy", "independent", "combined"]) {
  test(`${mode} reconstructs a correction-grown split after interrupted restoration without renewing accounting`, async (t) => {
    const { f, restored, commits } = await fixture(t, {
      mode,
      boundaryLines: 2700,
      repairGrowth: true,
      crash: "restore",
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

  test(`${mode} resumes revision-discovery questions after a correction-grown split`, async (t) => {
    const { f, commits } = await fixture(t, {
      mode,
      boundaryLines: 2700,
      repairGrowth: true,
      decisionRole: "worker",
    });
    const paused = await f.run();
    assert.equal(paused.pause?.reason, "product_decision_required");
    assert.equal(paused.pipelineState.pendingEdit.suspendedState, "IMPLEMENT");
    assert.equal(
      paused.pipelineState.replacementExecution.inputChanges[0].checkpoint,
      mode === "independent" ? "REVIEW" : "CHECK_AND_FIX",
    );
    assert.equal(paused.counters.fixRounds, 1);
    const revision = structuredClone(
      paused.pipelineState.effectivePlanRevisions,
    );
    f.writeClarification(`${f.readClarification()}Behavior A.\n`);
    const result = await f.run();
    assert.equal(
      result.pipelineState.workflowState,
      "DONE",
      JSON.stringify(result.pause),
    );
    assert.equal(commits(), 2);
    assert.deepEqual(result.pipelineState.effectivePlanRevisions, revision);
    const compatible = f.transitions.find(
      ({ patch }) => patch?.pipelineState?.compatibilityCheckRequired,
    );
    assert.equal(compatible.patch.pipelineState.pendingCorrection, false);
    assert.equal(
      compatible.patch.counters.fixRounds,
      paused.counters.fixRounds,
    );
    assert.deepEqual(
      compatible.patch.pipelineState.correctionHistory,
      paused.pipelineState.correctionHistory,
    );
    assert.doesNotThrow(() =>
      normalizeExecutionState(structuredClone(result.pipelineState)),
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
    if (mode === "combined") {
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

for (const crash of ["assessment", "acceptance", "restore", "commit"]) {
  test(`reconstruction after interrupted ${crash} retains saved work and does not replay commits`, async (t) => {
    const { f, captured, restored, commits } = await fixture(t, { crash });
    if (crash === "commit") {
      const stopped = await f.run();
      assert.equal(stopped.pause.reason, "commit_failed");
      assert.equal(stopped.pipelineState.pendingCommit.status, "consumed");
      assert.equal(commits(), 1);
    } else {
      await assert.rejects(f.run(), /Interrupted/u);
    }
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
    assert.equal(
      result.pipelineState.commitSizeAssessment.lineages[0].attempts.length,
      1,
    );
  });
}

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

  test(`output exhaustion preserves the ${phase} checkpoint for reconstruction`, async (t) => {
    const { f, captured, commits } = await fixture(t, {
      exhaustPhase: phase,
    });
    attachOutputExhaustion(f);
    const paused = await f.run();
    assert.equal(paused.pause.reason, "output_exhausted");
    assert.ok(paused.pause.checkpoint.startsWith(`${phase}:read-only:`));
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
    const resumed = await f.run();
    assert.equal(resumed.pipelineState.workflowState, "DONE");
    assert.equal(commits(), 2);
    assert.equal(captured.size, 1);
    assert.equal(
      resumed.pipelineState.commitSizeAssessment.lineages[0].attempts.length,
      1,
    );
  });
}

test("an unchanged rejected plan repair pauses without losing findings or accepting authority", async (t) => {
  const { f, captured, commits } = await fixture(t, {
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
  const resumed = await f.run();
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

function atRepairVersions(run, schemaVersion, pipelineStateVersion) {
  return {
    ...run,
    schemaVersion,
    pipelineStateVersion,
    runtimeCompatibility: {
      ...runRuntimeCompatibility({ ...run, pipelineStateVersion }),
      runStateVersion: schemaVersion,
    },
  };
}

function withoutFindingHistory({ findingHistory: _history, ...state }) {
  return state;
}

function withoutCandidateFindingScope(pipelineState) {
  const { findingFingerprints: _scope, ...candidateReviewResult } =
    pipelineState.candidateReviewResult;
  return { ...pipelineState, candidateReviewResult };
}

async function repairPauseStore(t, saved, pipelineStateVersion) {
  const stateRoot = await mkdtemp(join(tmpdir(), "repair-pause-store-"));
  t.after(() => rm(stateRoot, { recursive: true, force: true }));
  const open = () => createRegistryRunStore({ stateRoot });
  const store = open();
  const { directoryPath, lease, state } = await store.createRun({
    runId: saved.runId,
    pipelineId: saved.pipelineId,
    pipelineStateVersion,
    projectPath: saved.projectPath,
    taskPath: saved.taskPath,
    roles: saved.roles,
    hashes: saved.hashes,
    counters: saved.counters,
    childSessions: saved.sessionLineage.children,
    pipelineState: {
      ...saved.pipelineState,
      workflowState:
        saved.pause?.resumeState ?? saved.pipelineState.workflowState,
    },
  });
  t.after(() => lease.release().catch(() => {}));
  const statePath = join(directoryPath, "state.json");
  const eventsPath = join(directoryPath, "events.jsonl");
  const readBytes = () =>
    Promise.all([readFile(statePath, "utf8"), readFile(eventsPath, "utf8")]);
  return {
    store,
    open,
    lease,
    state,
    stateRoot,
    statePath,
    eventsPath,
    readBytes,
  };
}

function invalidRepairPause(message) {
  return (error) =>
    (error.code === "ERR_INVALID_RUN_STATE" ||
      (error.code === "ERR_INVALID_EVENT_LOG" &&
        error.cause?.code === "ERR_INVALID_RUN_STATE")) &&
    (error.cause?.message ?? error.message).includes(message);
}

test("a journaled legacy content grant migrates with only its original payload", async (t) => {
  const review = reviewFindings("R1");
  const fix = resolution({ id: "R1", decision: "FIX" });
  const f = await createFixture(t, {
    runId: "11111111-1111-4111-8111-111111111111",
    workReviewer: [review, review],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      fix,
      finalizationPassed(),
      fix,
    ],
  });
  const paused = await f.run({ maxFixRoundsPerStep: 1 });
  assert.equal(paused.pause?.reason, "fix_limit_reached");
  const [finding] = paused.pipelineState.findings;
  const fingerprint = paused.pipelineState.candidateReviewedFingerprint;
  await f.run({}, { type: "override-finding", findingId: finding.id });
  const disposition = f.transitions.find(
    ({ options }) => options.activity?.kind === "finding-overridden",
  );
  const predecessor = structuredClone(paused);
  delete predecessor.pipelineState.findingHistory;
  delete predecessor.pipelineState.candidateReviewResult.findingFingerprints;
  const { store, open, lease, state } = await repairPauseStore(
    t,
    predecessor,
    49,
  );
  await store.transitionRun(lease, {
    pipelineState: predecessor.pipelineState,
    pause: predecessor.pause,
  });
  const saved = await store.transitionRun(
    lease,
    {
      ...disposition.patch,
      pipelineState: {
        ...withoutFindingHistory(disposition.patch.pipelineState),
        findingOverrides: [{ findingId: finding.id, fingerprint }],
      },
    },
    { activity: disposition.options.activity },
  );
  const migrated = await store.migrateRun(
    lease,
    preparePipelineMigration(saved, planExecutionPipeline),
    {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Upgrade content finding evidence.",
      },
    },
  );
  await lease.release();
  const reloaded = await open().loadRun(state.runId);
  assert.deepEqual(reloaded, migrated);
  assert.deepEqual(reloaded.pipelineState.findingOverrides, [
    createContentFindingOverride(finding, fingerprint),
  ]);
  assert.equal(
    findingOverrideApplies(reloaded.pipelineState, finding, fingerprint),
    true,
  );
  assert.equal(
    findingOverrideApplies(
      reloaded.pipelineState,
      { ...finding, problem: "A distinct finding with the same ID." },
      fingerprint,
    ),
    false,
  );
});

async function assertImplementationPauseVersion(t, saved) {
  const { store, open, lease, state, statePath, eventsPath, readBytes } =
    await repairPauseStore(t, saved, planExecutionPipeline.stateVersion);
  const { runId } = state;
  const patch = { pipelineState: saved.pipelineState, pause: saved.pause };
  const direct = await store.transitionRun(lease, patch);
  const request = await store.requestOperatorStop({
    runId,
    expectedRevision: direct.revision,
    kind: "pause_requested",
    idempotencyKey: "retain-implementation-pause",
  });
  const pending = await store.loadRun(runId);
  const retained = await store.completeOperatorStop(lease, {
    requestId: request.requestId,
    patch: stopSettlement(pending, patch, null).patch,
  });
  await lease.release();
  assert.deepEqual(await open().loadRun(runId), retained);

  const [, journal] = await readBytes();
  const events = journal
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  const refused = invalidRepairPause(
    "Scoped finding evidence requires execution state 50.",
  );
  for (const checkpoint of [direct, retained]) {
    const predecessor = (event, last) => ({
      ...event,
      schemaVersion: 33,
      state: atRepairVersions(
        {
          ...event.state,
          pipelineState: {
            ...withoutFindingHistory(event.state.pipelineState),
            // Present the scoped payload only at the checkpoint under test.
            primaryFindings: last ? saved.pipelineState.primaryFindings : [],
          },
        },
        33,
        49,
      ),
    });
    const prefix = events
      .slice(0, checkpoint.revision - 1)
      .map((event) => predecessor(event, false));
    const last = predecessor(events[checkpoint.revision - 1], true);
    const encode = (values) =>
      `${values.map((entry) => JSON.stringify(entry)).join("\n")}\n`;
    await writeFile(eventsPath, encode(prefix));
    await writeFile(statePath, JSON.stringify(prefix.at(-1).state));
    assert.deepEqual(await open().loadRun(runId), prefix.at(-1).state);
    await writeFile(eventsPath, encode([...prefix, last]));
    await assert.rejects(open().loadRun(runId), refused);
    await writeFile(statePath, JSON.stringify(last.state));
    await assert.rejects(open().loadRun(runId), refused);
  }
}

async function assertAnswerCancellation(
  t,
  saved,
  { predecessorEnvelopes = [] } = {},
) {
  const { store, open, lease, state, statePath, eventsPath, readBytes } =
    await repairPauseStore(
      t,
      { ...saved, pipelineState: withoutFindingHistory(saved.pipelineState) },
      planExecutionPipeline.stateVersion,
    );
  const patch = { pipelineState: saved.pipelineState, pause: saved.pause };
  const checkpoint =
    saved.pause === null && saved.pipelineState.findingHistory === undefined
      ? state
      : await store.transitionRun(lease, patch);
  await store.requestOperatorStop({
    runId: state.runId,
    expectedRevision: checkpoint.revision,
    kind: "cancel_requested",
    idempotencyKey: "cancel-after-compatible-answer",
  });
  const canceled = await store.settleCheckpoint(
    lease,
    (pending) => stopSettlement(pending, patch, null),
    { validate: planExecutionPipeline.workflow.validateRun },
  );
  await lease.release();
  const reloaded = await open().loadRun(state.runId);
  assert.deepEqual(reloaded, canceled);
  assert.equal(reloaded.pipelineState.workflowState, "CANCELED");
  assert.equal(reloaded.pause.reason, "operator_canceled");
  assert.equal(
    reloaded.pause.operatorResume.workflowState,
    saved.pipelineState.workflowState,
  );
  assert.deepEqual(reloaded.pause.operatorResume.pause, saved.pause);
  assert.deepEqual(reloaded.hashes, saved.hashes);
  planExecutionPipeline.workflow.validateRun(reloaded);
  const history = normalizeExecutionState(reloaded.pipelineState);
  assert.deepEqual(history, {
    ...saved.pipelineState,
    workflowState: "CANCELED",
  });
  if (history.primaryFindings.length > 0)
    assert.throws(
      () => normalizeExecutionState({ ...history, workReports: [] }),
      /primary findings are inapplicable/u,
    );

  for (const envelope of predecessorEnvelopes) {
    const [, journal] = await readBytes();
    const events = journal
      .trimEnd()
      .split("\n")
      .map((line) => {
        const event = JSON.parse(line);
        return {
          ...event,
          schemaVersion: envelope,
          state: atRepairVersions(
            {
              ...event.state,
              pipelineState: withoutFindingHistory(event.state.pipelineState),
            },
            envelope,
            49,
          ),
        };
      });
    const prefix = events.slice(0, -1);
    const encode = (records) => records.map(JSON.stringify).join("\n") + "\n";
    await writeFile(eventsPath, encode(prefix));
    await writeFile(statePath, JSON.stringify(prefix.at(-1).state));
    assert.deepEqual(await open().loadRun(state.runId), prefix.at(-1).state);
    await writeFile(eventsPath, encode(events));
    const predecessor = events.at(-1).state;
    const cold = open();
    assert.deepEqual(
      await cold.loadRun(state.runId, { observe: true }),
      predecessor,
    );
    await writeFile(statePath, JSON.stringify(predecessor));
    const compatible = preparePipelineMigration(
      predecessor,
      planExecutionPipeline,
    );
    const migrationLease = await cold.acquireRunLease(state.runId);
    try {
      const migrated = await cold.migrateRun(migrationLease, compatible, {
        activity: {
          actor: "runner",
          phase: "runtime",
          kind: "migrated",
          message: "Migrated the canceled checkpoint.",
        },
      });
      assert.equal(
        migrated.pipelineStateVersion,
        planExecutionPipeline.stateVersion,
      );
      assert.deepEqual(migrated.pipelineState, predecessor.pipelineState);
      assert.deepEqual(migrated.pause, predecessor.pause);
      assert.deepEqual(migrated.counters, predecessor.counters);
      assert.deepEqual(await open().loadRun(state.runId), migrated);
    } finally {
      await migrationLease.release();
      await writeFile(eventsPath, journal);
      await writeFile(statePath, JSON.stringify(canceled));
    }
  }
}

async function assertEvictedLegacyEvidenceOverrideMigration(
  t,
  saved,
  finding,
  fingerprint,
) {
  const { pipelineState } = saved;
  const grant = { findingId: finding.id, fingerprint };
  const feedback = {
    ...pipelineState.finalizationRecovery.feedback,
    findings: [finding],
  };
  const predecessor = {
    ...pipelineState,
    findingOverrides: [],
    candidateReviewResult: {
      status: "APPROVED",
      findingIds: [],
      fingerprint: pipelineState.candidateReviewResult.fingerprint,
    },
    finalizationRecovery: { ...pipelineState.finalizationRecovery, feedback },
    replacementExecution: {
      ...pipelineState.replacementExecution,
      findingAccounting:
        pipelineState.replacementExecution.findingAccounting.map((entry) => ({
          ...entry,
          findingOverrides: [],
        })),
    },
  };
  const { store, open, lease, state, statePath, eventsPath, readBytes } =
    await repairPauseStore(t, { ...saved, pipelineState: predecessor }, 49);
  const [, journal] = await readBytes();
  const initial = atRepairVersions(state, 33, 49);
  await writeFile(statePath, JSON.stringify(initial));
  const first = { ...JSON.parse(journal), schemaVersion: 33, state: initial };
  await writeFile(eventsPath, `${JSON.stringify(first)}\n`);

  await store.transitionRun(lease, {
    pipelineState: predecessor,
    pause: saved.pause,
  });
  const accounting = predecessor.replacementExecution.findingAccounting;
  assert.ok(accounting.some(({ id }) => id === finding.id));
  const overridden = {
    ...predecessor,
    workflowState: "FINALIZE",
    findingOverrides: [grant],
    finalizationRecovery: {
      ...predecessor.finalizationRecovery,
      feedback: { ...feedback, findings: [], finalizationFindingIds: [] },
    },
    replacementExecution: {
      ...predecessor.replacementExecution,
      findingAccounting: accounting.map((entry) =>
        entry.id === finding.id
          ? { ...entry, findingOverrides: [grant] }
          : entry,
      ),
    },
  };
  await store.transitionRun(
    lease,
    { pipelineState: overridden, pause: null },
    {
      activity: {
        actor: "runner",
        phase: "finalization",
        kind: "finding-overridden",
        message: "Terminal evidence finding explicitly overridden.",
      },
    },
  );
  const subsequentOverrides = Array.from({ length: 32 }, (_, index) => ({
    findingId: `R${index + 2}`,
    fingerprint,
  }));
  await store.transitionRun(lease, {
    pipelineState: { ...overridden, findingOverrides: subsequentOverrides },
  });
  await lease.release();

  const cold = open();
  const evicted = await cold.loadRun(state.runId);
  assert.deepEqual(
    evicted.pipelineState.replacementExecution.findingAccounting.find(
      ({ id }) => id === finding.id,
    ).findingOverrides,
    [grant],
  );
  const coldLease = await cold.acquireRunLease(state.runId);
  try {
    await cold.migrateRun(
      coldLease,
      preparePipelineMigration(evicted, planExecutionPipeline),
      {
        activity: {
          actor: "runner",
          phase: "runtime",
          kind: "migrated",
          message: "Upgrade terminal finding evidence.",
        },
      },
    );
  } finally {
    await coldLease.release();
  }
  const reloaded = await open().loadRun(state.runId);
  assert.equal(reloaded.schemaVersion, 34);
  assert.deepEqual(
    reloaded.pipelineState.findingOverrides,
    subsequentOverrides,
  );
  assert.deepEqual(
    reloaded.pipelineState.replacementExecution.findingAccounting,
    accounting,
  );
  assert.equal(
    findingOverrideApplies(reloaded.pipelineState, finding, fingerprint),
    false,
  );
  const { events } = await cold.loadRunHistory(state.runId, {
    includeMigrationProof: true,
  });
  assert.ok(
    events.some(({ activity }) => activity?.kind === "finding-overridden"),
  );

  // Replay the alternative predecessor continuation where the ledger projects
  // its saved grant into working state again before migration.
  const restored = { ...evicted, pipelineState: overridden };
  const proof = planExecutionPipeline.assertProposedTransition(
    evicted,
    restored,
    null,
    events.at(-1).migrationProof,
  );
  const migrated = migratePipelineState(restored, 50, proof);
  assert.equal(findingOverrideApplies(migrated, finding, fingerprint), false);
  assert.equal(
    findingOverrideApplies(migrated, finding, fingerprint, true),
    true,
  );

  const [, migratedJournal] = await readBytes();
  const unprovenJournal = migratedJournal
    .trimEnd()
    .split("\n")
    .map((line) => {
      const event = JSON.parse(line);
      return event.activity?.kind === "finding-overridden"
        ? JSON.stringify({ ...event, activity: null })
        : line;
    })
    .join("\n");
  await writeFile(eventsPath, `${unprovenJournal}\n`);
  await assert.rejects(
    open().loadRun(state.runId),
    (error) =>
      error.cause?.message ===
      "Migrated finding authority must match the predecessor and its journaled dispositions.",
  );
  await writeFile(eventsPath, migratedJournal);
}

async function assertLegacyFindingReviewMigration(t, legacy, pipelineState) {
  const { store, open, lease, state, statePath, eventsPath, readBytes } =
    await repairPauseStore(
      t,
      { ...legacy, pause: { resumeState: "COMMIT" } },
      49,
    );
  const predecessor = atRepairVersions(state, 33, 49);
  const [, journal] = await readBytes();
  const event = {
    ...JSON.parse(journal),
    schemaVersion: 33,
    state: predecessor,
  };
  await writeFile(eventsPath, `${JSON.stringify(event)}\n`);
  await writeFile(statePath, JSON.stringify(predecessor));

  const migrated = await store.migrateRun(
    lease,
    {
      pipelineStateVersion: planExecutionPipeline.stateVersion,
      pipelineState,
    },
    {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Upgrade terminal finding evidence.",
      },
    },
  );
  assert.equal(migrated.schemaVersion, 34);
  const before = await readBytes();
  await assert.rejects(
    store.transitionRun(lease, {
      pipelineState: { ...pipelineState, previousFindings: [] },
    }),
    /requires its saved predecessor/u,
  );
  assert.deepEqual(await readBytes(), before);
  await lease.release();
  assert.deepEqual(await open().loadRun(state.runId), migrated);
}

async function roundTripRepairPause(t, saved) {
  const f = await repairPauseStore(
    t,
    saved,
    planExecutionPipeline.stateVersion,
  );
  const { store, lease, stateRoot, statePath, eventsPath, readBytes } = f;
  const { runId } = f.state;
  const patch = { pipelineState: saved.pipelineState, pause: saved.pause };
  const { proposalFingerprint, ...unbound } = saved.pause;
  const invalidPauses = [
    { ...unbound, proposalFingerprint: "0".repeat(proposalFingerprint.length) },
    unbound,
  ];
  const invalid = invalidRepairPause(
    "Invalid exhausted replacement proposal pause.",
  );
  const before = await readBytes();
  for (const pause of invalidPauses) {
    await assert.rejects(
      store.transitionRun(lease, { ...patch, pause }),
      invalid,
    );
    assert.deepEqual(await readBytes(), before);
  }
  const direct = await store.transitionRun(lease, patch);
  assert.equal(direct.schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.equal(direct.pipelineStateVersion, planExecutionPipeline.stateVersion);
  const request = await store.requestOperatorStop({
    runId,
    expectedRevision: direct.revision,
    kind: "pause_requested",
    idempotencyKey: "retain-repair-pause",
  });
  const pending = await store.loadRun(runId);
  const { patch: settled } = stopSettlement(pending, patch, null);
  const pendingBytes = await readBytes();
  const misplacedFingerprint = invalidRepairPause(
    "An operator pause cannot carry a proposal fingerprint.",
  );
  const invalidRetained = invalidPauses.map((pause) => [
    {
      ...settled.pause,
      operatorResume: { ...settled.pause.operatorResume, pause },
    },
    invalid,
  ]);
  invalidRetained.push([
    { ...settled.pause, proposalFingerprint },
    misplacedFingerprint,
  ]);
  for (const [pause, refused] of invalidRetained) {
    await assert.rejects(
      store.completeOperatorStop(lease, {
        requestId: request.requestId,
        patch: { ...settled, pause },
      }),
      refused,
    );
    assert.deepEqual(await readBytes(), pendingBytes);
  }
  const retained = await store.completeOperatorStop(lease, {
    requestId: request.requestId,
    patch: settled,
  });
  await lease.release();
  const cold = f.open();
  assert.deepEqual(await cold.loadRun(runId), retained);
  assert.deepEqual(retained.pause.operatorResume.pause, saved.pause);
  const restorationLease = await cold.acquireRunLease(runId);
  let restored;
  try {
    restored = await cold.transitionRun(
      restorationLease,
      restoreOperatorPause(retained),
    );
  } finally {
    await restorationLease.release();
  }
  assert.deepEqual(restored.pause, direct.pause);
  assert.deepEqual(restored.pipelineState, direct.pipelineState);
  assert.deepEqual(restored.counters, direct.counters);

  const [, exactEvents] = await readBytes();
  const events = exactEvents.trimEnd().split("\n");
  const actionsPath = join(stateRoot, "actions");
  const existingActions = await readdir(actionsPath);
  const floor = invalidRepairPause(
    "requires envelope 33 and execution state 49",
  );
  const belowMinimum = [
    [31, 49],
    [33, 47],
  ];
  const first = JSON.parse(events[0]);
  for (const [envelope, execution] of belowMinimum) {
    const predecessor = atRepairVersions(
      {
        ...first.state,
        pipelineState: withoutCandidateFindingScope(first.state.pipelineState),
      },
      envelope,
      execution,
    );
    const stateBytes = JSON.stringify(predecessor);
    const eventBytes = `${JSON.stringify({
      ...first,
      schemaVersion: envelope,
      state: predecessor,
    })}\n`;
    await writeFile(statePath, stateBytes);
    await writeFile(eventsPath, eventBytes);
    const writer = f.open();
    const lease = await writer.acquireRunLease(runId);
    try {
      for (const pause of [direct.pause, retained.pause]) {
        await assert.rejects(
          writer.transitionRun(lease, {
            pipelineState: withoutCandidateFindingScope(patch.pipelineState),
            pause,
          }),
          floor,
        );
        assert.deepEqual(await readBytes(), [stateBytes, eventBytes]);
      }
    } finally {
      await lease.release();
    }
  }

  for (const checkpoint of [direct, retained]) {
    const index = checkpoint.revision - 1;
    const event = JSON.parse(events[index]);
    const invalidCheckpoints =
      checkpoint === direct
        ? invalidPauses.map((pause) => [pause, invalid])
        : invalidRetained;
    for (const [bad, refused] of [
      ...belowMinimum.map(([envelope, execution]) => [
        atRepairVersions(
          {
            ...checkpoint,
            pipelineState: withoutCandidateFindingScope(
              checkpoint.pipelineState,
            ),
          },
          envelope,
          execution,
        ),
        floor,
      ]),
      ...invalidCheckpoints.map(([pause, refused]) => [
        { ...checkpoint, pause },
        refused,
      ]),
    ]) {
      const eventBytes = [
        ...events.slice(0, index),
        JSON.stringify({
          ...event,
          schemaVersion: bad.schemaVersion,
          state: bad,
        }),
        "",
      ].join("\n");
      await writeFile(eventsPath, eventBytes);
      for (const stateBytes of [
        JSON.stringify(bad),
        JSON.stringify(JSON.parse(events[index - 1]).state),
      ]) {
        await writeFile(statePath, stateBytes);
        const reader = f.open();
        await assert.rejects(
          reader.requestOperatorStop({
            runId,
            expectedRevision: checkpoint.revision,
            kind: "cancel_requested",
            idempotencyKey: "refuse-invalid-repair-pause",
          }),
          refused,
        );
        assert.deepEqual(await readBytes(), [stateBytes, eventBytes]);
        assert.deepEqual(await readdir(actionsPath), existingActions);
      }
    }
  }
  return restored;
}

async function assertRepairPausePhaseBinding(t, saved) {
  const { store, open, lease, state, statePath, eventsPath, readBytes } =
    await repairPauseStore(t, saved, planExecutionPipeline.stateVersion);
  assert.equal(saved.pause.resumeState, "REVIEW");
  const pause = { ...saved.pause, resumeState: "IMPLEMENT" };
  const unbound = { ...pause };
  delete unbound.proposalFingerprint;
  const ordinary = { reason: "fix_limit_reached", resumeState: "IMPLEMENT" };
  // Both phases are valid for this state in isolation. Only the journal can
  // distinguish the phase that was suspended.
  for (const candidate of [pause, unbound, ordinary])
    planExecutionPipeline.workflow.validateRun({ ...saved, pause: candidate });
  const refused = (error) =>
    (error.cause ?? error).code === "ERR_INVALID_PLAN_EXECUTION_STATE" &&
    (error.cause ?? error).message ===
      "Replacement proposal repair pause changed its suspended checkpoint.";
  const patch = { pipelineState: saved.pipelineState, pause: saved.pause };
  const before = await readBytes();
  for (const candidate of [pause, unbound]) {
    await assert.rejects(
      store.transitionRun(lease, { ...patch, pause: candidate }),
      refused,
    );
    assert.deepEqual(await readBytes(), before);
  }
  const direct = await store.transitionRun(lease, patch);
  const request = await store.requestOperatorStop({
    runId: state.runId,
    expectedRevision: direct.revision,
    kind: "pause_requested",
    idempotencyKey: "retain-suspended-phase",
  });
  const pending = await store.loadRun(state.runId);
  const { patch: settled } = stopSettlement(pending, patch, null);
  const wrap = (candidate) => ({
    ...settled.pause,
    operatorResume: { ...settled.pause.operatorResume, pause: candidate },
  });
  const pendingBytes = await readBytes();
  for (const candidate of [pause, ordinary]) {
    await assert.rejects(
      store.completeOperatorStop(lease, {
        requestId: request.requestId,
        patch: { ...settled, pause: wrap(candidate) },
      }),
      refused,
    );
    assert.deepEqual(await readBytes(), pendingBytes);
  }
  const retained = await store.completeOperatorStop(lease, {
    requestId: request.requestId,
    patch: settled,
  });
  const restore = restoreOperatorPause(retained);
  const retainedBytes = await readBytes();
  for (const candidate of [pause, ordinary]) {
    await assert.rejects(
      store.transitionRun(lease, { ...restore, pause: candidate }),
      refused,
    );
    assert.deepEqual(await readBytes(), retainedBytes);
  }
  const restored = await store.transitionRun(lease, restore);

  await store.requestOperatorStop({
    runId: state.runId,
    expectedRevision: restored.revision,
    kind: "cancel_requested",
    idempotencyKey: "cancel-during-configuration-drift",
  });
  const canceled = await store.settleCheckpoint(
    lease,
    (current) =>
      stopSettlement(current, patch, null, {
        code: "ERR_PROJECT_CONFIGURATION_CHANGED",
      }),
    { validate: planExecutionPipeline.workflow.validateRun },
  );
  await lease.release();
  assert.deepEqual(await open().loadRun(state.runId), canceled);
  assert.deepEqual(canceled.pause.operatorResume.pause, {
    reason: "project_configuration_changed",
    code: "ERR_PROJECT_CONFIGURATION_CHANGED",
  });

  const [, journal] = await readBytes();
  const events = journal.trimEnd().split("\n");
  for (const [checkpoint, wrongPause] of [
    [direct, pause],
    [direct, unbound],
    [retained, wrap(pause)],
    [retained, wrap(ordinary)],
    [restored, pause],
    [restored, ordinary],
  ]) {
    const index = checkpoint.revision - 1;
    const event = JSON.parse(events[index]);
    const bad = JSON.stringify({
      ...event,
      state: { ...checkpoint, pause: wrongPause },
    });
    const journalBytes = `${[...events.slice(0, index), bad].join("\n")}\n`;
    const stateBytes = JSON.stringify(JSON.parse(events[index - 1]).state);
    await writeFile(eventsPath, journalBytes);
    await writeFile(statePath, stateBytes);
    await assert.rejects(open().loadRun(state.runId), refused);
    assert.deepEqual(await readBytes(), [stateBytes, journalBytes]);
  }
}

async function migrateCumulativeRepairPause(t, saved, envelope) {
  const pipelineState = withoutCandidateFindingScope(saved.pipelineState);
  const { store, open, lease, statePath, eventsPath, readBytes } =
    await repairPauseStore(t, { ...saved, pipelineState }, 49);
  const direct = await store.transitionRun(lease, {
    pipelineState,
    pause: saved.pause,
  });
  await lease.release();
  const [, journal] = await readBytes();
  const prefix = journal.replace(/[^\n]+/gu, (line) => {
    const event = JSON.parse(line);
    return JSON.stringify({
      ...event,
      schemaVersion: envelope,
      state: atRepairVersions(event.state, envelope, 49),
    });
  });
  const predecessor = atRepairVersions(direct, envelope, 49);
  const snapshot = JSON.stringify(predecessor);
  const { runId } = predecessor;
  await writeFile(eventsPath, prefix);
  await writeFile(statePath, snapshot);

  const cold = open();
  assert.deepEqual(await cold.loadRun(runId), predecessor);
  assert.deepEqual(await readBytes(), [snapshot, prefix]);
  const request = await cold.requestOperatorStop({
    runId,
    expectedRevision: predecessor.revision,
    kind: "pause_requested",
    idempotencyKey: "pause-before-scoped-finding-evidence",
  });
  const pending = await open().loadRun(runId);
  assert.equal(pending.schemaVersion, envelope);
  assert.equal(pending.pipelineStateVersion, 49);
  assert.equal(pending.revision, request.revision);
  assert.deepEqual(await cold.loadStopCheckpoint(runId), predecessor);
  const [, stopPrefix] = await readBytes();
  assert.ok(stopPrefix.startsWith(prefix));

  const migrationLease = await cold.acquireRunLease(runId);
  let retained;
  try {
    const migrated = await cold.migrateRun(
      migrationLease,
      preparePipelineMigration(pending, planExecutionPipeline),
      {
        activity: {
          actor: "runner",
          phase: "runtime",
          kind: "migrated",
          message: "Migrated the repair pause.",
        },
      },
    );
    assert.deepEqual(migrated, {
      ...atRepairVersions(
        pending,
        RUN_STATE_SCHEMA_VERSION,
        planExecutionPipeline.stateVersion,
      ),
      revision: pending.revision + 1,
      updatedAt: migrated.updatedAt,
    });
    const { patch } = stopSettlement(
      migrated,
      { pipelineState: migrated.pipelineState, pause: migrated.pause },
      null,
    );
    retained = await cold.completeOperatorStop(migrationLease, {
      requestId: request.requestId,
      patch,
    });
  } finally {
    await migrationLease.release();
  }
  assert.deepEqual(retained.pause.operatorResume.pause, predecessor.pause);
  assert.ok((await readFile(eventsPath, "utf8")).startsWith(stopPrefix));
  await writeFile(statePath, snapshot);
  assert.deepEqual(await open().loadRun(runId), retained);
}

async function migrateLegacyRepairPause(t, saved, grant, envelope) {
  const f = await repairPauseStore(t, saved, 47);
  const { store, lease, statePath, eventsPath, readBytes } = f;
  const legacyPause = { ...saved.pause, resumeState: "IMPLEMENT" };
  delete legacyPause.proposalFingerprint;
  const written = await store.transitionRun(lease, {
    pipelineState: saved.pipelineState,
    pause: legacyPause,
  });
  await lease.release();
  const [, journal] = await readBytes();
  const prefix = journal.replace(/[^\n]+/gu, (line) => {
    const event = JSON.parse(line);
    return JSON.stringify({
      ...event,
      schemaVersion: envelope,
      state: atRepairVersions(event.state, envelope, 47),
    });
  });
  const predecessor = atRepairVersions(written, envelope, 47);
  const snapshot = JSON.stringify(predecessor);
  await writeFile(eventsPath, prefix);
  await writeFile(statePath, snapshot);

  const cold = f.open();
  const { runId } = predecessor;
  assert.deepEqual(await cold.loadRun(runId), predecessor);
  assert.deepEqual(await readBytes(), [snapshot, prefix]);
  const compatible = preparePipelineMigration(
    predecessor,
    planExecutionPipeline,
  );
  assert.deepEqual(compatible.pipelineState, predecessor.pipelineState);
  assert.deepEqual(
    planExecutionPipeline.projections.pause(compatible).nextActions,
    [{ type: "resume", action: grant }],
  );
  assert.throws(
    () => planExecutionPipeline.validateResumeAction(compatible, null),
    /extra-fix-rounds/u,
  );
  planExecutionPipeline.validateResumeAction(compatible, grant);
  const stopInput = {
    runId,
    expectedRevision: predecessor.revision,
    kind: "pause_requested",
    idempotencyKey: "pause-before-repair-migration",
  };
  const request = await cold.requestOperatorStop(stopInput);
  const pending = await f.open().loadRun(runId);
  assert.deepEqual(pending, {
    ...predecessor,
    revision: request.revision,
    updatedAt: pending.updatedAt,
    stopRequest: pending.stopRequest,
  });
  assert.deepEqual(await cold.loadStopCheckpoint(runId), predecessor);
  const [, stopPrefix] = await readBytes();
  assert.ok(stopPrefix.startsWith(prefix));
  const migrationLease = await cold.acquireRunLease(runId);
  let migrated;
  try {
    migrated = await cold.migrateRun(migrationLease, compatible, {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Migrated the repair pause.",
      },
    });
    assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
    assert.equal(
      migrated.pipelineStateVersion,
      planExecutionPipeline.stateVersion,
    );
    assert.equal(migrated.revision, request.revision + 1);
    assert.deepEqual(migrated.stopRequest, pending.stopRequest);
    const { patch } = stopSettlement(
      migrated,
      { pipelineState: migrated.pipelineState, pause: migrated.pause },
      null,
    );
    const settled = await cold.completeOperatorStop(migrationLease, {
      requestId: request.requestId,
      patch,
    });
    assert.deepEqual(settled.pause.operatorResume.pause, legacyPause);
    migrated = await cold.transitionRun(
      migrationLease,
      restoreOperatorPause(settled),
    );
  } finally {
    await migrationLease.release();
  }
  assert.deepEqual(migrated.pause, legacyPause);
  assert.deepEqual(migrated.pipelineState, predecessor.pipelineState);
  assert.deepEqual(migrated.counters, predecessor.counters);
  assert.ok((await readFile(eventsPath, "utf8")).startsWith(stopPrefix));
  await writeFile(statePath, snapshot);
  const replay = f.open();
  assert.deepEqual(await replay.loadRun(runId), migrated);
  assert.deepEqual(await replay.requestOperatorStop(stopInput), request);
  planExecutionPipeline.validateResumeAction(migrated, grant);
  return migrated;
}

const exhaustedRepairOptions = {
  mode: "independent",
  exhaustPlanRepairs: true,
  runId: "11111111-1111-4111-8111-111111111111",
};

test("the released fingerprint-free IMPLEMENT repair pause migrates without renewing allowances", async (t) => {
  const { f, turns, commits } = await fixture(t, exhaustedRepairOptions);
  const settings = { ...SETTINGS, maxFixRoundsPerStep: 1 };
  const paused = await f.run(settings);
  assert.equal(paused.pause.reason, "fix_limit_reached");
  await t.test(
    "current repair pauses retain their journal binding",
    async (t) => {
      await assertRepairPausePhaseBinding(t, paused);
    },
  );
  const grant = { type: "extra-fix-rounds", amount: 1 };
  await t.test("envelope 30 before stop admission", async (t) => {
    await migrateLegacyRepairPause(t, paused, grant, 30);
  });
  const migrated = await migrateLegacyRepairPause(t, paused, grant, 31);
  const before = turns.length;
  const resumed = await runPlanExecution({
    action: grant,
    run: migrated,
    runtime: f.runtime,
    settings,
  });
  assert.equal(resumed.pause.reason, "effective_plan_output_invalid");
  assert.equal(resumed.pause.resumeState, "IMPLEMENT");
  assert.deepEqual(resumed.pipelineState, {
    ...paused.pipelineState,
    additionalFixRounds: 1,
  });
  assert.deepEqual(resumed.counters, paused.counters);
  assert.deepEqual(turns.slice(before), [
    ["worker", "effective-plan", "read-only"],
  ]);
  assert.equal(commits(), 0);
});

test("an exhausted replacement repair reloads at REVIEW and a grant retries only the read-only proposal", async (t) => {
  const { f, turns, captured, restored, commits } = await fixture(t, {
    ...exhaustedRepairOptions,
    boundaryLines: 2700,
    repairGrowth: true,
  });
  const settings = { ...SETTINGS, maxFixRoundsPerStep: 1 };
  const paused = await f.run(settings);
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
  for (const envelope of [33, 34]) {
    await t.test(
      `envelope ${envelope} preserves the repair through stop, migration and cold replay`,
      (t) => migrateCumulativeRepairPause(t, saved, envelope),
    );
  }
  const restoredCheckpoint = await roundTripRepairPause(t, saved);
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

  const projected = planExecutionPipeline.projections.pause(restoredCheckpoint);
  assert.equal(projected.resumeState, "REVIEW");
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: grant }]);
  planExecutionPipeline.validateResumeAction(restoredCheckpoint, grant);
  const run = (action) =>
    runPlanExecution({
      action,
      run: restoredCheckpoint,
      runtime: f.runtime,
      settings,
    });
  const before = turns.length;
  for (const action of [
    null,
    override,
    { ...grant, amount: 0 },
    { ...grant, amount: Number.MAX_SAFE_INTEGER },
    { ...grant, amount: Number.MAX_SAFE_INTEGER - 1 },
  ]) {
    assert.throws(
      () =>
        planExecutionPipeline.validateResumeAction(restoredCheckpoint, action),
      /extra-fix-rounds/u,
    );
    await assert.rejects(
      run(action),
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

  const snapshot = await f.runtime.git.snapshot({ allowedPaths: [] });
  const firstResumeTransition = f.transitions.length;
  const unchanged = await run(grant);
  const grantTransition = f.transitions
    .slice(firstResumeTransition)
    .find(({ patch }) => patch.pipelineState?.additionalFixRounds === 1);
  assert.equal(grantTransition.patch.pause, null);
  assert.deepEqual(grantTransition.patch.pipelineState, {
    ...state,
    workflowState: "REVIEW",
    additionalFixRounds: 1,
  });
  planExecutionPipeline.workflow.validateRun(unchanged);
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

  const beforeRetry = turns.length;
  const resumed = await f.run();
  planExecutionPipeline.workflow.validateRun(resumed);
  assert.equal(resumed.pause?.reason, "fix_limit_reached");
  assert.equal(resumed.pause.resumeState, "REVIEW");
  const after = resumed.pipelineState;
  assert.equal(after.additionalFixRounds, 1);
  assert.equal(after.pendingCorrection, true);
  assert.deepEqual(after.findings, state.findings);
  assert.deepEqual(resumed.counters, saved.counters);
  assert.deepEqual(after.commitSizeAssessment, state.commitSizeAssessment);
  assert.deepEqual(
    after.effectivePlanRevisions.revisions.slice(0, -1),
    revisions,
  );
  const retry = after.effectivePlanRevisions.revisions.at(-1);
  assert.equal(retry.number, 5);
  assert.equal(retry.accepted, false);
  assert.equal(retry.reports[0].status, "FINDINGS");
  assert.deepEqual(turns.slice(beforeRetry), [
    ["worker", "effective-plan", "read-only"],
    ["reviewer", "effective-plan", "read-only"],
  ]);
  await f.runtime.git.assertUnchanged(snapshot);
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

for (const mode of ["lazy", "independent", "combined"]) {
  test(`${mode} frozen-disabled splitting executes the predefined commit through ordinary gates`, async (t) => {
    const f = await createReplacementGuardFixture(t, {
      ...SETTINGS,
      mode,
      automaticCommitSplitting: false,
    });
    f.runtime.git.measureChanges = async () => {
      assert.fail("Disabled splitting measured changes.");
    };
    // A changed runtime setting cannot enable the frozen disabled run.
    const result = await f.run({ mode, automaticCommitSplitting: true });
    await assertUnsplitCommit(f, result, [
      ["worker", "implement"],
      ...(mode === "independent"
        ? []
        : [
            ["worker", "check-and-fix"],
            ["worker", "clean-confirm"],
          ]),
      ...(mode === "lazy" ? [] : [["reviewer", "review"]]),
      ["worker", "finalize"],
      [mode === "lazy" ? "worker" : "reviewer", "confirm"],
      ["worker", "commit"],
    ]);
    assert.equal(result.pipelineState.settings.automaticCommitSplitting, false);
    assert.deepEqual(result.pipelineState.commitSizeAssessment, {
      eligible: false,
      lineages: [],
    });
  });
}

test("version-31 migration keeps legacy eligibility disabled without resetting effects or accounting", () => {
  const current = createPlanExecutionState({ settings: SETTINGS });
  assert.equal(current.commitSizeAssessment.eligible, true);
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
