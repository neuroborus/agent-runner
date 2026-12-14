import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { preparePipelineMigration } from "../../../src/runner/migration.js";
import { stopSettlement } from "../../../src/runner/stops.js";
import { normalizeExecutionState } from "../src/bootstrap-progress.js";
import {
  APPLICABILITY_BATCH_SCHEMA,
  REPOSITORY_DISCOVERY_SCHEMA,
} from "../src/bootstrap-unit-schemas.js";
import { EFFECTIVE_PLAN_REVIEW_SCHEMA } from "../src/effective-plan.js";
import { commitGatePassed } from "../src/gate-evidence.js";
import { planExecutionPipeline } from "../src/index.js";
import { PLAN_COMPATIBILITY_SCHEMA } from "../src/schemas.js";
import {
  scheduledChecks,
  validationEvidenceFingerprint,
} from "../src/validation-schedule.js";
import {
  atRepairVersions,
  createPrimaryFindingAnswerCheckpoints,
  createReplacementWorkflowFixture as fixture,
  createSiblingDisputeAnswerCheckpoints,
  hash,
  invalidRepairPause,
  repairPauseStore,
  withoutFindingHistory,
} from "./support/index.js";

test("cancellation retains sibling disputes before and after the compatibility receipt", async (t) => {
  const {
    f,
    owned,
    local,
    disputes,
    compatibilityPending,
    compatibilityCompleted,
    resume,
  } = await createSiblingDisputeAnswerCheckpoints(t);
  for (const saved of [compatibilityPending, compatibilityCompleted]) {
    await assertAnswerCancellation(t, saved, { predecessorEnvelopes: [33] });
  }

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

test("primary-finding answer checkpoints preserve pause versions and cancellation history", async (t) => {
  const { paused, interrupted, blocked, local, resume } =
    await createPrimaryFindingAnswerCheckpoints(t);
  const predecessor = atRepairVersions(structuredClone(paused), 33, 49);
  delete predecessor.pipelineState.findingHistory;
  const migrated = preparePipelineMigration(predecessor, planExecutionPipeline);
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
  await assertImplementationPauseVersion(t, blocked);
  await assertAnswerCancellation(t, blocked);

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
