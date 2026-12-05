import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import test from "node:test";

import { preparePipelineMigration } from "../../../src/runner/migration.js";
import { commitGatePassed } from "../src/gate-evidence.js";
import { planExecutionPipeline } from "../src/index.js";
import {
  createContentFindingOverride,
  findingDisputeState,
  findingOverrideApplies,
  retainReplacementFindingAccounting,
} from "../src/replacement-findings.js";
import { CANDIDATE_REVIEW_SCHEMA, REVIEW_SCHEMA } from "../src/schemas.js";
import {
  createFindingOverrideBatch,
  createFixture,
  createReplacementWorkflowFixture,
  finalizationPassed,
  findingArbitration,
  hash,
  implementationCompleted,
  reconsideration,
  repairPauseStore,
  resolution,
  reviewFindings,
  withoutFindingHistory,
} from "./support/index.js";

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

test("a full candidate override batch survives strict append and cold replay of a separate terminal grant", async (t) => {
  const {
    paused,
    overrideTransition: { patch, options },
  } = await createFindingOverrideBatch(t, { fullBatch: true });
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
});

test("separate same-ID grants survive replacement confirmation and cold final commit verification", async (t) => {
  const {
    findings: [terminal],
  } = reviewFindings("R1");
  const candidate = { ...terminal, problem: "A distinct candidate finding." };
  const { f, commits, turns } = await createReplacementWorkflowFixture(t, {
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
  const finalVerifications = [];
  f.runtime.git.verifyCommit = async (authorization) => {
    if (f.currentRun.pipelineState.currentStep === 2) {
      finalVerifications.push(authorization);
      if (finalVerifications.length === 1)
        throw new Error("Interrupted after the final commit effect.");
    }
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
  const { authorization } = cold.pipelineState.pendingCommit;
  f.persistPipelineState(cold.pipelineState, { pause: cold.pause });
  const prepareCommit = t.mock.method(f.runtime.git, "prepareCommit");
  const consumeCommit = t.mock.method(f.runtime.git, "consumeCommit");
  const turnCount = turns.length;
  const completed = await f.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.currentStep, null);
  assert.equal(completed.pipelineState.pendingCommit, null);
  assert.equal(prepareCommit.mock.callCount(), 0);
  assert.equal(consumeCommit.mock.callCount(), 0);
  assert.equal(turns.length, turnCount);
  assert.deepEqual(finalVerifications, [authorization, authorization]);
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
