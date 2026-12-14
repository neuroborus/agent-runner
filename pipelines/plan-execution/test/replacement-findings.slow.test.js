import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import test from "node:test";

import { RUN_STATE_SCHEMA_VERSION } from "../../../src/state/index.js";
import { migratePipelineState } from "../../../src/pipeline-registry.js";
import { preparePipelineMigration } from "../../../src/runner/migration.js";
import { commitGatePassed } from "../src/gate-evidence.js";
import { planExecutionPipeline } from "../src/index.js";
import {
  createContentFindingOverride,
  findingDisputeState,
  findingOverrideApplies,
  MAX_FINDING_OVERRIDES,
  retainReplacementFindingAccounting,
} from "../src/replacement-findings.js";
import { CANDIDATE_REVIEW_SCHEMA, REVIEW_SCHEMA } from "../src/schemas.js";
import {
  atRepairVersions,
  createFindingOverrideBatch,
  createFindingOverrideCheckpoint,
  createFixture,
  createLegacyFindingReviewCheckpoint,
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
    candidate,
    terminal,
    fingerprint,
    completed,
    commitCount,
    paused,
    overrideTransition: { patch, options },
  } = await createFindingOverrideBatch(t, { fullBatch: true });
  const state = completed.pipelineState;
  assert.equal(state.workflowState, "DONE", JSON.stringify(completed.pause));
  assert.equal(commitCount, 2);
  assert.ok(state.findingOverrides.length <= MAX_FINDING_OVERRIDES);
  assert.ok(state.findingHistory.overrides.length > 0);
  assert.ok(
    [...candidate, terminal].every((finding) =>
      findingOverrideApplies(state, finding, fingerprint),
    ),
  );
  assert.equal(commitGatePassed(state, fingerprint), true);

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
        structured: {
          ...reviewFindings(terminal.id),
          findings: [terminal],
          inventoryChangeRequest: [],
        },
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

test("an evicted legacy evidence override migrates only with its recorded disposition", async (t) => {
  const {
    result: saved,
    owned: finding,
    fingerprint,
  } = await createFindingOverrideCheckpoint(t, {
    checkpoint: "CONFIRM",
    evidenceOnly: "override",
  });
  assert.equal(saved.pause?.reason, "finalization_evidence_rejected");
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
  assert.equal(reloaded.schemaVersion, RUN_STATE_SCHEMA_VERSION);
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
});

test("a consumed commit retains its saved legacy terminal finding review", async (t) => {
  const checkpoint = await createFindingOverrideCheckpoint(t, {
    checkpoint: "CONFIRM",
    evidenceOnly: "override",
    reuseFinalizationReceipt: true,
  });
  const {
    f,
    commits,
    owned,
    replacement,
    fingerprint,
    action,
    result,
    evidenceRejections,
    evidenceFinalizations,
  } = checkpoint;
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
  assert.equal(result.pause?.reason, "finalization_evidence_rejected");
  assert.equal(evidenceFinalizations, 3);
  assert.equal(commits(), 1);
  const pausedPredecessor = atRepairVersions(
    JSON.parse(JSON.stringify(result)),
    33,
    49,
  );
  delete pausedPredecessor.pipelineState.candidateReviewResult
    .findingFingerprints;
  pausedPredecessor.pipelineState.findingOverrides =
    pausedPredecessor.pipelineState.findingOverrides.map(
      ({ findingId, fingerprint }) => ({ findingId, fingerprint }),
    );
  for (const entry of pausedPredecessor.pipelineState.replacementExecution
    .findingAccounting)
    entry.findingOverrides = entry.findingOverrides.map(
      ({ findingId, fingerprint }) => ({ findingId, fingerprint }),
    );
  const saved = preparePipelineMigration(
    pausedPredecessor,
    planExecutionPipeline,
  );
  assert.deepEqual(saved.pipelineState, {
    ...pausedPredecessor.pipelineState,
    candidateReviewResult: {
      ...pausedPredecessor.pipelineState.candidateReviewResult,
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
          action?.type === "override-finding" && action.findingId === owned.id,
      ),
  );

  const terminal = await createLegacyFindingReviewCheckpoint(checkpoint);
  const { completed, legacy } = terminal;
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
  assert.equal(commitGatePassed(missingTerminalFindings.pipelineState), false);
  assert.throws(() =>
    planExecutionPipeline.workflow.validateRun(missingTerminalFindings),
  );
  assert.throws(
    () => planExecutionPipeline.validateCheckpoint(missingTerminalFindings),
    /Rejected terminal review requires finding evidence/u,
  );
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(commits(), 2);

  const { pipelineState } = preparePipelineMigration(
    legacy,
    planExecutionPipeline,
  );
  assert.deepEqual(pipelineState.reviewResult.findingReview, { legacy: true });
  assert.deepEqual(
    pipelineState.pendingCommit,
    legacy.pipelineState.pendingCommit,
  );
  assert.equal(commitGatePassed(pipelineState), true);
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
  assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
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
});
