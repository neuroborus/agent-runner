import assert from "node:assert/strict";
import { appendFile, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { createPlanExecutionState } from "@agent-runner/plan-execution";

import { createRunStore, getPipeline } from "../src/index.js";
import { restoreOperatorPause, stopSettlement } from "../src/runner/stops.js";
import { createFixture, runInput } from "./state/persistence-support.js";

const turn = { role: "reviewer", phase: "review" };
const activity = {
  actor: "runner",
  phase: "plan-execution",
  kind: "failed",
  message: "Recorded terminal failure.",
};

async function completedReview(t, storeOptions) {
  const fixture = await createFixture(t, {
    makeStore: createRunStore,
    storeOptions,
    makeInput: (projectPath, taskPath) => ({
      ...runInput(projectPath, taskPath),
      pipelineStateVersion: getPipeline("plan-execution").stateVersion,
      pipelineState: {
        ...createPlanExecutionState(),
        workflowState: "REVIEW",
        currentStep: 1,
      },
    }),
  });
  const { created, store } = fixture;
  const { lease, state } = created;
  await store.startAgentTurn(lease, turn, {
    activity: {
      actor: turn.role,
      phase: turn.phase,
      kind: "turn-started",
      message: "Reviewer turn started.",
    },
  });
  const checkpoint = "review:read-only:commit:1";
  const started = await store.startObservationAttempt(lease, {
    role: turn.role,
    checkpoint,
  });
  const { id } = started.observations.attempts.at(-1);
  await store.recordObservationBatch(
    lease,
    { id, role: turn.role, checkpoint },
    [],
    { status: "completed" },
  );
  const failed = {
    pipelineState: { ...state.pipelineState, workflowState: "FAILED" },
    activeTurn: null,
    pause: {
      reason: "internal_failure",
      code: "ERR_WORKSPACE_SNAPSHOT_RACE",
      reviewControlRefusal: {
        checkpoint: "review-post-turn",
        guard: "control-directory",
        comparison: "resolved_path_mismatch",
        scopes: ["external", "workspace"],
      },
    },
  };
  return { ...fixture, failed };
}

test("Reviewer control refusal requires a completed and retired turn", async (t) => {
  const { created, failed, store, stateRoot } = await completedReview(t);
  const { lease, state } = created;
  let failure;
  try {
    await assert.rejects(
      store.transitionRun(lease, failed, { activity }),
      /Reviewer control refusal lacks its retired candidate turn/u,
    );
    await store.finishAgentTurn(lease, turn);
    await assert.rejects(
      store.transitionRun(
        lease,
        {
          ...failed,
          pause: {
            ...failed.pause,
            reviewControlRefusal: {
              ...failed.pause.reviewControlRefusal,
              scopes: ["workspace", "external"],
            },
          },
        },
        { activity },
      ),
      (error) =>
        error.code === "ERR_INVALID_RUN_STATE" &&
        /Reviewer control refusal is invalid/u.test(error.cause?.message),
    );
    failure = await store.transitionRun(lease, failed, { activity });
  } finally {
    await lease.release();
  }
  assert.deepEqual(
    await createRunStore({ stateRoot }).loadRun(state.runId),
    failure,
  );
});

test("an operator wrapper for a Reviewer control refusal requires an admitted stop", async (t) => {
  const { created, failed, store, stateRoot } = await completedReview(t);
  const { lease, directoryPath, state } = created;
  const { runId } = state;
  const stop = {
    actor: "runner",
    phase: "stop",
    kind: "reconciled",
    message: "Operator pause reconciled.",
  };
  const wrapped = {
    pipelineState: {
      ...failed.pipelineState,
      workflowState: "WAITING_FOR_USER",
    },
    pause: {
      reason: "operator_paused",
      resumeAction: null,
      operatorResume: {
        workflowState: "FAILED",
        pause: failed.pause,
        activeTurn: null,
      },
    },
  };
  const invalidRefusal = (error) =>
    error.code === "ERR_INVALID_RUN_STATE" &&
    /Reviewer control refusal is invalid/u.test(error.cause?.message);
  let failure;
  try {
    await store.finishAgentTurn(lease, turn);
    failure = await store.transitionRun(lease, failed, { activity });
    assert.equal(failure.stopRequest, null);
    await assert.rejects(
      store.settleCheckpoint(lease, () => ({ patch: wrapped, activity: stop })),
      invalidRefusal,
    );
  } finally {
    await lease.release();
  }

  const { events } = await store.loadRunHistory(runId);
  const revision = failure.revision + 1;
  const forged = {
    ...events.at(-1),
    revision,
    activity: stop,
    state: { ...failure, ...wrapped, revision },
  };
  await appendFile(
    join(directoryPath, "events.jsonl"),
    JSON.stringify(forged) + "\n",
  );
  await assert.rejects(
    createRunStore({ stateRoot }).loadRun(runId),
    invalidRefusal,
  );
});

test("Reviewer control refusal cannot publish approval through failure or operator stop", async (t) => {
  const storeOptions = {
    resolveStopBoundary: () => ({
      capability: "verified-commit-v1",
      step: 1,
      completedCommits: 0,
      baselineHead: null,
    }),
  };
  const { created, failed, store, stateRoot } = await completedReview(
    t,
    storeOptions,
  );
  const { lease, state, directoryPath } = created;
  const runId = state.runId;
  const fingerprint = "a".repeat(64);
  const approve = (checkpoint) => ({
    ...checkpoint,
    pipelineState: {
      ...checkpoint.pipelineState,
      candidateReviewResult: {
        status: "APPROVED",
        findingIds: [],
        fingerprint,
      },
      candidateReviewedFingerprint: fingerprint,
    },
  });

  const retired = await store.finishAgentTurn(lease, turn);
  await store.requestOperatorStop({
    runId,
    expectedRevision: retired.revision,
    idempotencyKey: "pause-after-refused-review",
    kind: "pause_requested",
    timing: "after-current-commit",
  });
  const admitted = await store.loadRun(runId);
  const changedFailure = /Reviewer control refusal changed its checkpoint/u;
  await assert.rejects(
    store.transitionRun(lease, approve(failed), { activity }),
    changedFailure,
  );
  const failure = await store.transitionRun(lease, failed, { activity });

  const journalPath = join(directoryPath, "events.jsonl");
  const statePath = join(directoryPath, "state.json");
  const journal = await readFile(journalPath, "utf8");
  const lines = journal.trimEnd().split("\n");
  const terminal = JSON.parse(lines.at(-1));
  lines[lines.length - 1] = JSON.stringify({
    ...terminal,
    state: approve(terminal.state),
  });
  const cold = createRunStore({ stateRoot, ...storeOptions });
  try {
    await writeFile(statePath, JSON.stringify(admitted) + "\n");
    await writeFile(journalPath, lines.join("\n") + "\n");
    await assert.rejects(
      cold.loadRun(runId),
      (error) =>
        error.code === "ERR_INVALID_EVENT_LOG" &&
        changedFailure.test(error.cause?.message),
    );
  } finally {
    await writeFile(journalPath, journal);
    await writeFile(statePath, JSON.stringify(failure) + "\n");
  }

  const retained = /Retained Reviewer control refusal changed/u;
  await assert.rejects(
    store.settleCheckpoint(lease, (latest) =>
      stopSettlement(latest, approve(failed), null),
    ),
    retained,
  );
  const wrapped = await store.settleCheckpoint(lease, (latest) =>
    stopSettlement(latest, failed, null),
  );
  const resume = {
    actor: "runner",
    phase: "stop",
    kind: "resumed",
    message: "Restored the refused review checkpoint.",
  };
  const missingStop =
    /Reviewer control refusal requires an operator stop settlement or resume/u;
  await assert.rejects(
    store.settleCheckpoint(lease, (latest) => ({
      patch: restoreOperatorPause(latest),
      activity: null,
    })),
    missingStop,
  );
  await assert.rejects(
    store.settleCheckpoint(lease, (latest) => ({
      patch: approve(restoreOperatorPause(latest)),
      activity: resume,
    })),
    retained,
  );
  const restored = await store.settleCheckpoint(lease, (latest) => ({
    patch: restoreOperatorPause(latest),
    activity: resume,
  }));
  assert.deepEqual(restored.pipelineState, failure.pipelineState);
  assert.deepEqual(restored.pause, failure.pause);
  await assert.rejects(
    store.settleCheckpoint(lease, () => ({
      patch: { pipelineState: wrapped.pipelineState, pause: wrapped.pause },
      activity: { ...resume, kind: "reconciled" },
    })),
    missingStop,
  );
  assert.deepEqual(await cold.loadRun(runId), restored);
  await lease.release();
});
