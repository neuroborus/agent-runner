import assert from "node:assert/strict";
import {
  appendFile,
  mkdir,
  mkdtemp,
  open,
  readFile,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { createOwnershipDiagnostic } from "../../src/platform/index.js";
import {
  createRunStore,
  RUN_STATE_SCHEMA_VERSION,
  projectObservations,
} from "../../src/state/index.js";
import { isRecoveryPreparation } from "../../src/state/dispatch.js";
import { normalizeRunState } from "../../src/state/validation.js";
import {
  activeTurnAttempt,
  assertObservationContinuity,
  beginObservationAttempt,
  normalizeObservationState,
  recordObservations,
} from "../../src/state/observations.js";
import { runObservedAttempt } from "../../src/runner/observations.js";
import { createRunner } from "../../src/runner/index.js";
import { createMcpControlPlane } from "../../src/mcp/index.js";
import { main } from "../../src/index.js";
import {
  createPlanExecutionState,
  planExecutionPipeline,
} from "@agent-runner/plan-execution";
import { normalizeFinalizationResult } from "../../pipelines/plan-execution/src/workflow-contract.js";
import {
  largeFinalizationResult,
  STRUCTURED_RESULT_BYTES,
} from "../support/index.js";

const selected = { role: "worker", checkpoint: "implement:workspace-write:1" };
const observation = {
  attempt: 1,
  turn: 1,
  kind: "primary",
  outcome: "failed",
  accounting: "incomplete",
  last: null,
  cumulative: {
    inputTokens: 100,
    cachedInputTokens: 40,
    cacheWriteInputTokens: null,
    outputTokens: 20,
    reasoningOutputTokens: 10,
    totalTokens: null,
  },
  cumulativeScope: "thread",
  inputIncludesCached: true,
  outputIncludesReasoning: true,
  contextCapacity: null,
  commandCompletions: 1,
  compactions: 0,
  factsIncomplete: false,
};
const identity = (state) => {
  const { id, role, checkpoint } = state.observations.attempts.at(-1);
  return { id, role, checkpoint };
};

test("an accepted two-mebibyte result survives interrupted durable publication without truncation", async (t) => {
  let armed = false;
  const f = await fixture(t, {
    onTransitionBoundary: async (point) => {
      if (armed && point === "event-appended") {
        armed = false;
        throw new Error("Interrupted result publication.");
      }
    },
  });
  const result = largeFinalizationResult("é");
  assert.equal(
    Buffer.byteLength(JSON.stringify(result)),
    STRUCTURED_RESULT_BYTES,
  );
  const accepted = await runObservedAttempt({
    runStore: f.store,
    lease: f.lease,
    ...selected,
    request: { prompt: "Inspect synthetic validation evidence." },
    operation: async () => ({ structured: result }),
  });
  const finalization = normalizeFinalizationResult(accepted.structured);
  armed = true;
  await assert.rejects(
    f.store.transitionRun(f.lease, {
      pipelineState: {
        workflowState: "CONFIRM",
        finalization,
      },
    }),
    /Interrupted result publication/u,
  );
  const reader = createRunStore({ stateRoot: f.stateRoot });
  const reloaded = await reader.loadRun(f.state.runId);
  assert.deepEqual(reloaded.pipelineState.finalization, finalization);
  assert.equal(reloaded.observations.attempts.at(-1).status, "completed");
  assert.equal(
    reloaded.observations.attempts.at(-1).measurements.structuredResultBytes,
    STRUCTURED_RESULT_BYTES,
  );
  const recovered = await f.store.recoverRun(f.lease);
  const history = await reader.loadRunHistory(f.state.runId);
  assert.deepEqual(history.events.at(-1).state, recovered);
  assert.deepEqual(recovered.pipelineState.finalization, finalization);
  assert.deepEqual(
    JSON.parse(await readFile(join(f.directoryPath, "state.json"), "utf8")),
    recovered,
  );
});

test("measured attempts survive durable failure and expose only allowlisted evidence and activity", async (t) => {
  const f = await fixture(t);
  const diagnostic = createOwnershipDiagnostic("parent-session-signal", {
    startRequested: true,
    terminationRequested: true,
    ownershipHandedOff: false,
  });
  const failure = Object.assign(new Error("private arbitrary provider error"), {
    ownershipDiagnostic: diagnostic,
  });
  const published = [];
  await assert.rejects(
    runObservedAttempt({
      runStore: f.store,
      lease: f.lease,
      ...selected,
      request: {
        prompt: "private prompt secret",
        recoveryPrompt: "private reconstruction secret",
        schema: { type: "object" },
        session: { id: "private-native-id", mode: "continue" },
      },
      publish: async (activity) => published.push(activity),
      operation: async ({ onObservation }) => {
        onObservation(observation);
        onObservation({
          ...observation,
          turn: 2,
          transcript: "private transcript",
          reasoning: "private reasoning",
          toolOutput: "private tool output",
        });
        throw failure;
      },
    }),
    (cause) => cause === failure,
  );
  const reader = createRunStore({ stateRoot: f.stateRoot });
  const run = await reader.loadRun(f.state.runId);
  const projected = projectObservations({
    ...run,
    providerMessage: "private message",
  });
  const attempt = projected.attempts[0];
  assert.equal(attempt.role, selected.role);
  assert.equal(attempt.checkpoint, selected.checkpoint);
  assert.equal(attempt.status, "failed");
  assert.deepEqual(attempt.ownershipDiagnostic, diagnostic);
  assert.equal(attempt.accounting, "incomplete");
  assert.equal(attempt.incomplete, true);
  assert.deepEqual(attempt.observations, [observation]);
  assert.deepEqual(attempt.measurements, {
    promptBytes: 21,
    recoveryPromptBytes: 29,
    schemaBytes: 17,
    resultBytes: null,
    structuredResultBytes: null,
    referencedFileCount: null,
    referencedFileBytes: null,
  });
  const page = await reader.readPublicActivity(run.runId, {
    afterRevision: 0,
    limit: 100,
  });
  assert.deepEqual(
    page.activities
      .filter(({ phase }) => phase === "observations")
      .map(({ message }) => message),
    published.map(({ message }) => message),
  );
  assert.match(
    page.activities.at(-1).message,
    /failed; accounting incomplete/u,
  );
  const response = {
    output: "private result ✓",
    structured: { summary: "private result" },
    sessionId: "private-native-id",
  };
  const successActivity = [];
  let otherTransitions = 0;
  await runObservedAttempt({
    runStore: f.store,
    lease: f.lease,
    ...selected,
    request: {
      prompt: "private reconstruction",
      onFreshSession: async () => {
        await f.store.transitionRun(f.lease, {
          counters: { fixRounds: ++otherTransitions },
        });
        return true;
      },
    },
    publish: async (activity) => successActivity.push(activity),
    operation: async ({ onObservation, onFreshSession }) => {
      onObservation(observation);
      onObservation({
        ...observation,
        turn: 2,
        kind: "compaction",
        compactions: 1,
      });
      assert.equal(await onFreshSession(), true);
      assert.equal(await onFreshSession(), true);
      onObservation({
        ...observation,
        attempt: 2,
        kind: "recovery",
        outcome: "completed",
        accounting: "reported",
      });
      return response;
    },
  });
  const succeeded = projectObservations(
    await reader.loadRun(run.runId),
  ).attempts.at(-1);
  assert.equal(succeeded.status, "completed");
  assert.equal(succeeded.accounting, "incomplete");
  assert.deepEqual(
    successActivity.map(({ kind }) => kind),
    ["active", "active", "completed"],
  );
  assert.equal(
    succeeded.measurements.resultBytes,
    Buffer.byteLength(response.output),
  );
  assert.equal(
    succeeded.measurements.structuredResultBytes,
    Buffer.byteLength(JSON.stringify(response.structured)),
  );
  assert.deepEqual(
    succeeded.observations.map(({ attempt, turn, kind }) => [
      attempt,
      turn,
      kind,
    ]),
    [
      [1, 1, "primary"],
      [1, 2, "compaction"],
      [2, 1, "recovery"],
    ],
  );
  assert.doesNotMatch(
    JSON.stringify([
      projected,
      published,
      page,
      await reader.loadRunHistory(run.runId),
    ]),
    /private|transcript|reasoning"|toolOutput|sessionId/u,
  );
});

test("a true-command summary reaches only the terminal activity and its single live publication", async (t) => {
  const f = await fixture(t, {
    pipelineStateVersion: planExecutionPipeline.stateVersion,
    roles: Object.fromEntries(
      planExecutionPipeline.roles.map((role) => [role, { backend: "codex" }]),
    ),
    pipelineState: createPlanExecutionState(),
  });
  const published = [];
  await runObservedAttempt({
    runStore: f.store,
    lease: f.lease,
    ...selected,
    request: { prompt: "Run the synthetic check." },
    publish: async (activity, run) => published.push({ activity, run }),
    operation: async ({ onObservation }) => {
      onObservation(observation, {
        trueCommandReceipt: {
          result: "exit_125",
          stages: ["token_absent", "child_status_125"],
          otherOutput: true,
        },
      });
      return { output: "done" };
    },
  });
  const reader = createRunStore({ stateRoot: f.stateRoot });
  const run = await reader.loadRun(f.state.runId);
  const page = await reader.readPublicActivity(run.runId, {
    afterRevision: 0,
    limit: 100,
  });
  const activities = page.activities.filter(
    ({ phase }) => phase === "observations",
  );
  const suffix =
    "; true command exit_125 stages token_absent,child_status_125 other output.";
  assert.deepEqual(
    activities.map(({ kind, message }) => [kind, message.endsWith(suffix)]),
    [
      ["active", false],
      ["completed", true],
    ],
  );
  assert.doesNotMatch(activities[0].message, /true command/u);
  const terminal = activities.at(-1);
  const live = published.filter(({ activity }) =>
    activity.message.includes("true command"),
  );
  assert.equal(live.length, 1);
  assert.deepEqual(live[0].activity, {
    actor: terminal.actor,
    phase: terminal.phase,
    kind: terminal.kind,
    message: terminal.message,
  });
  assert.equal(live[0].run.revision, terminal.revision);
  assert.equal(live[0].run.updatedAt, terminal.recordedAt);
  // Activity surfaces keep the identical message; status surfaces omit it.
  const runner = createRunner({ runStore: reader });
  const control = createMcpControlPlane({ runner, runStore: reader });
  const notifications = [];
  const status = await control.runStatus({ runId: run.runId });
  const waited = await control.runWait(
    { runId: run.runId, cursor: 0, timeoutMs: 0, progress: true },
    {
      progressToken: "receipt",
      notify: async (notification) => notifications.push(notification),
    },
  );
  const activityPage = await control.runActivity({
    runId: run.runId,
    cursor: 0,
    limit: 100,
  });
  let output = "";
  assert.equal(
    await main(["status", "--run", run.runId], {
      runner,
      stdout: { write: (chunk) => (output += chunk) },
      stderr: { write: (chunk) => assert.fail(chunk) },
    }),
    0,
  );
  assert.deepEqual(
    activityPage.activities
      .filter(({ message }) => message.includes("true command"))
      .map(({ kind, message }) => [kind, message]),
    [["completed", terminal.message]],
  );
  assert.deepEqual(
    notifications
      .map(({ params }) => params.message)
      .filter((message) => message.includes("true command")),
    [`[${terminal.actor}/${terminal.phase}] ${terminal.message}`],
  );
  const history = await reader.loadRunHistory(run.runId);
  assert.doesNotMatch(
    JSON.stringify([
      run,
      projectObservations(run),
      history.events.map(({ state }) => state),
      status,
      waited,
      output,
    ]),
    /true command|trueCommand|exit_125/u,
  );
});

test("true-command summaries are closed, terminal-only and bounded, and native records reject the receipt", async (t) => {
  const f = await fixture(t);
  const checkpoint = `finalize:workspace-write:${"w".repeat(103)}`;
  assert.equal([...checkpoint].length, 128);
  const max = Number.MAX_SAFE_INTEGER;
  const started = await f.store.startObservationAttempt(
    f.lease,
    { role: "worker", checkpoint },
    {
      promptBytes: max,
      recoveryPromptBytes: max,
      schemaBytes: max,
      resultBytes: null,
      structuredResultBytes: null,
      referencedFileCount: null,
      referencedFileBytes: null,
    },
  );
  const withReceipt = {
    ...observation,
    trueCommandReceipt: { result: "succeeded", stages: [], otherOutput: false },
  };
  await assert.rejects(
    f.store.recordObservationBatch(f.lease, identity(started), [withReceipt], {
      status: "completed",
    }),
    TypeError,
  );
  for (const [status, trueCommand] of [
    ["active", "none"],
    ["completed", "succeeded other output"],
    ["completed", "exit_125 stages unknown_stage"],
    ["completed", `exit_125 stages ${Array(5).fill("cleanup").join(",")}`],
    ["completed", "none "],
    ["completed", 125],
  ])
    await assert.rejects(
      f.store.recordObservationBatch(f.lease, identity(started), [], {
        status,
        trueCommand,
      }),
      TypeError,
    );
  // A stale identity for the open attempt leaves it unchanged and captures
  // nothing, even when its batch carries a summary.
  const stale = [];
  assert.deepEqual(
    await f.store.recordObservationBatch(
      f.lease,
      { ...identity(started), checkpoint: selected.checkpoint },
      [],
      {
        status: "completed",
        trueCommand: "none",
        onActivityAppended: (value) => stale.push(value),
      },
    ),
    started,
  );
  assert.deepEqual(stale, []);
  const records = [1, 2, 3].flatMap((attempt) =>
    [1, 2, 3].map((turn) => ({ ...observation, attempt, turn })),
  );
  const summary = `exit_125 stages ${Array(4).fill("bubblewrap_status_missing").join(",")} other output`;
  const appended = [];
  const completed = await f.store.recordObservationBatch(
    f.lease,
    identity(started),
    records,
    {
      status: "completed",
      resultBytes: max,
      structuredResultBytes: max,
      trueCommand: summary,
      onActivityAppended: (value) => appended.push(value),
    },
  );
  const page = await f.store.readPublicActivity(started.runId, {
    afterRevision: started.revision,
    limit: 100,
  });
  const [terminal] = page.activities;
  assert.ok(terminal.message.endsWith(`; true command ${summary}.`));
  assert.ok([...terminal.message].length <= 500);
  assert.deepEqual(appended, [
    {
      activity: {
        actor: terminal.actor,
        phase: terminal.phase,
        kind: "completed",
        message: terminal.message,
      },
      revision: completed.revision,
      recordedAt: completed.updatedAt,
    },
  ]);
  // Journal replay applies the same closed native-record contract. Only the
  // final event changes, so the valid snapshot reaches event decoding.
  const eventsPath = join(f.directoryPath, "events.jsonl");
  const events = await readFile(eventsPath, "utf8");
  const lines = events.trimEnd().split("\n");
  const forged = JSON.parse(lines.at(-1));
  forged.state.observations.attempts.at(-1).observations[0] = withReceipt;
  try {
    await writeFile(
      eventsPath,
      `${[...lines.slice(0, -1), JSON.stringify(forged)].join("\n")}\n`,
    );
    await assert.rejects(
      createRunStore({ stateRoot: f.stateRoot }).loadRunHistory(started.runId),
      { code: "ERR_INVALID_EVENT_LOG" },
    );
  } finally {
    await writeFile(eventsPath, events);
  }
  const reloaded = await createRunStore({ stateRoot: f.stateRoot }).loadRun(
    started.runId,
  );
  assert.deepEqual(reloaded.observations, completed.observations);
  assert.equal(
    projectObservations(reloaded).attempts.at(-1).observations.length,
    9,
  );
});

test("a summary appended before a later publication failure stays journaled exactly once", async (t) => {
  let armed = false;
  const f = await fixture(t, {
    onTransitionBoundary: async (point) => {
      if (armed && point === "state-replaced") {
        armed = false;
        throw new Error("injected publication failure");
      }
    },
  });
  const started = await f.store.startObservationAttempt(f.lease, selected);
  const appended = [];
  armed = true;
  await assert.rejects(
    f.store.recordObservationBatch(f.lease, identity(started), [], {
      status: "failed",
      trueCommand: "none",
      onActivityAppended: (value) => appended.push(value),
    }),
    /injected publication failure/u,
  );
  assert.equal(appended.length, 1);
  const page = await createRunStore({
    stateRoot: f.stateRoot,
  }).readPublicActivity(started.runId, { afterRevision: 0, limit: 100 });
  const summaries = page.activities.filter(({ message }) =>
    message.includes("; true command none."),
  );
  assert.equal(summaries.length, 1);
  assert.equal(summaries[0].kind, "failed");
  assert.equal(summaries[0].revision, appended[0].revision);
  assert.equal(summaries[0].message, appended[0].activity.message);
});

test("measurement extensions preserve legacy absence and immutable source and terminal measurements", () => {
  const state = {
    schemaVersion: RUN_STATE_SCHEMA_VERSION,
    revision: 10,
    roles: { worker: {} },
    activeTurn: { role: "worker" },
    observations: null,
  };
  const legacy = {
    ...state,
    revision: 11,
    observations: beginObservationAttempt(state, selected),
  };
  assert.equal(projectObservations(legacy).attempts[0].measurements, null);
  const measurements = {
    promptBytes: 4,
    recoveryPromptBytes: 8,
    schemaBytes: 0,
    resultBytes: null,
    structuredResultBytes: null,
    referencedFileCount: null,
    referencedFileBytes: null,
  };
  const started = {
    ...legacy,
    revision: 12,
    observations: beginObservationAttempt(legacy, selected, measurements),
  };
  assertObservationContinuity(legacy, started);
  const completed = {
    ...started,
    revision: 13,
    observations: recordObservations(
      started,
      identity(started),
      [],
      "completed",
      false,
      { resultBytes: 6, structuredResultBytes: 2 },
    ),
  };
  assertObservationContinuity(started, completed);
  assert.deepEqual(
    normalizeObservationState(completed),
    completed.observations,
  );
  for (const patch of [
    { promptBytes: 99 },
    { prompt: "private" },
    { schemaBytes: -1 },
    { referencedFileBytes: 1 },
  ]) {
    const changed = structuredClone(completed);
    Object.assign(changed.observations.attempts.at(-1).measurements, patch);
    assert.throws(() => {
      normalizeObservationState(changed);
      assertObservationContinuity(started, changed);
    });
  }
  const rewritten = structuredClone(completed);
  rewritten.observations.attempts.at(-1).measurements.resultBytes = 9;
  assert.throws(() => assertObservationContinuity(completed, rewritten));
});

// The bare store binds a native loss only with affirmative authorization.
const workerLoss = Object.freeze({
  allowsWritableTurnLoss: (_run, { role }) => role === "worker",
});

async function fixture(
  t,
  {
    writableLossCheckpoint,
    pipelineStateVersion = 1,
    roles = { worker: { backend: "codex" } },
    pipelineState = { workflowState: "IMPLEMENT" },
    ...options
  } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "observations-"));
  let lease;
  t.after(async () => {
    await lease?.release();
    await rm(root, { recursive: true, force: true });
  });
  const projectPath = join(root, "project"),
    taskPath = join(root, "task");
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  const stateRoot = join(root, "state");
  const store = createRunStore({ stateRoot, ...options });
  const created = await store.createRun({
    pipelineId: "plan-execution",
    pipelineStateVersion,
    projectPath,
    taskPath,
    roles,
    pipelineState,
  });
  lease = created.lease;
  const turnStart = await store.startAgentTurn(
    created.lease,
    { role: "worker", phase: "implement" },
    {
      writableLossCheckpoint,
      activity: {
        actor: "worker",
        phase: "implement",
        kind: "turn-started",
        message: "Worker started.",
      },
    },
  );
  return { store, stateRoot, turnStart, ...created };
}

test("writable-loss turn starts require affirmative authorization", async (t) => {
  for (const options of [{}, { allowsWritableTurnLoss: () => false }]) {
    await assert.rejects(
      fixture(t, { writableLossCheckpoint: selected.checkpoint, ...options }),
      { code: "ERR_INVALID_EVENT_LOG" },
    );
  }
});

test("writable-loss evidence is closed, bound, immutable, and version-gated even during a stop", async (t) => {
  const f = await fixture(t, {
    writableLossCheckpoint: selected.checkpoint,
    ...workerLoss,
  });
  const { runId } = f.state;
  assert.equal((await f.store.loadRunHistory(runId)).writableTurnLoss, null);
  const opened = await f.store.startObservationAttempt(f.lease, selected);
  const attempt = identity(opened);
  const proof = {
    turnStartRevision: f.turnStart.revision,
    attemptId: attempt.id,
    ...selected,
    access: "workspace-write",
    failure: {
      failureClass: "app_server_unexpected_close",
      checkpoint: "turn",
      outcome: "ambiguous",
      effect: "possible",
      retry: "terminal",
    },
  };
  const record = (
    writableTurnLoss,
    { status = "failed", selectedAttempt = attempt } = {},
  ) =>
    f.store.recordObservationBatch(f.lease, selectedAttempt, [], {
      status,
      writableTurnLoss,
    });
  for (const invalid of [
    { turnStartRevision: proof.turnStartRevision - 1 },
    { attemptId: attempt.id - 1 },
    { role: "reviewer" },
    { checkpoint: "implement:workspace-write:2" },
    { access: "read-only" },
    { unknown: true },
    { failure: { ...proof.failure, effect: "started" } },
    { failure: { ...proof.failure, failureClass: "operation_remote_write" } },
    { failure: { ...proof.failure, processOutcome: { exitCode: 23 } } },
  ]) {
    await assert.rejects(
      record({ ...proof, ...invalid }),
      /observations are invalid/u,
    );
  }
  await assert.rejects(
    record(proof, { status: "completed" }),
    /observations are invalid/u,
  );
  await assert.rejects(
    record(proof, { selectedAttempt: { ...attempt, id: attempt.id - 1 } }),
    /observations are invalid/u,
  );

  await f.store.requestOperatorStop({
    runId,
    expectedRevision: opened.revision,
    kind: "pause_requested",
    idempotencyKey: "writable-loss-stop",
  });
  const recorded = await record(proof, { status: "interrupted" });
  const cold = createRunStore({ stateRoot: f.stateRoot, ...workerLoss });
  await assert.rejects(
    createRunStore({ stateRoot: f.stateRoot }).loadRunHistory(runId),
    { code: "ERR_INVALID_EVENT_LOG" },
  );
  assert.deepEqual((await cold.loadRunHistory(runId)).writableTurnLoss, proof);
  assert.deepEqual(
    recorded.observations.attempts.at(-1).writableTurnLoss,
    proof,
  );
  assert.equal(
    projectObservations(recorded).attempts.at(-1).writableTurnLoss,
    undefined,
  );
  await assert.rejects(
    f.store.startObservationAttempt(f.lease, selected),
    /observations are invalid/u,
  );
  await assert.rejects(
    record({
      ...proof,
      failure: { ...proof.failure, failureClass: "app_server_stdout_fault" },
    }),
    /observations are invalid/u,
  );
  assert.throws(
    () => normalizeObservationState({ ...recorded, schemaVersion: 29 }),
    /observations are invalid/u,
  );
  const forged = structuredClone(recorded);
  forged.observations.attempts.at(-1).writableTurnLoss.failure.failureClass =
    "app_server_stdout_fault";
  assert.throws(
    () => assertObservationContinuity(recorded, forged),
    /observations are invalid/u,
  );

  const settleStop = (workflowState, pause) =>
    f.store.settleCheckpoint(f.lease, (current) => ({
      patch: {
        activeTurn: null,
        pipelineState: {
          ...current.pipelineState,
          workflowState: "WAITING_FOR_USER",
        },
        pause: {
          reason: "operator_paused",
          resumeAction: null,
          operatorResume: {
            workflowState,
            pause,
            activeTurn: null,
          },
        },
      },
      activity: {
        actor: "runner",
        phase: "stop",
        kind: "reconciled",
        message: "Test pause reconciled.",
      },
    }));
  const eventsPath = join(f.directoryPath, "events.jsonl");
  const prefix = await readFile(eventsPath, "utf8");
  await assert.rejects(settleStop("IMPLEMENT", null), {
    code: "ERR_INVALID_EVENT_LOG",
  });
  assert.equal(await readFile(eventsPath, "utf8"), prefix);
  const stopped = await settleStop("WAITING_FOR_USER", {
    reason: "workspace_changed",
    code: "ERR_WORKSPACE_DRIFT",
  });
  assert.equal(stopped.activeTurn, null);
  assert.equal(stopped.pause.operatorResume.pause.reason, "workspace_changed");

  const original = await readFile(eventsPath, "utf8");
  const forgedEvent = JSON.parse(original.slice(prefix.length));
  forgedEvent.state.pause.operatorResume.workflowState = "IMPLEMENT";
  forgedEvent.state.pause.operatorResume.pause = null;
  await writeFile(eventsPath, `${prefix}${JSON.stringify(forgedEvent)}\n`);
  const statePath = join(f.directoryPath, "state.json");
  await writeFile(statePath, JSON.stringify(forgedEvent.state));
  try {
    await assert.rejects(
      createRunStore({ stateRoot: f.stateRoot, ...workerLoss }).loadRun(runId),
      { code: "ERR_INVALID_EVENT_LOG" },
    );
  } finally {
    await writeFile(eventsPath, original);
    await writeFile(statePath, JSON.stringify(stopped));
  }
});

test("runner identities reject stale callbacks and retain failed and interrupted evidence across replacement", async (t) => {
  const f = await fixture(t);
  const start = await f.store.startObservationAttempt(f.lease, selected);
  const first = identity(start);
  const accepted = await f.store.recordObservationBatch(f.lease, first, [
    observation,
  ]);
  const duplicate = await f.store.recordObservationBatch(f.lease, first, [
    { ...observation, commandCompletions: 99 },
  ]);
  assert.deepEqual(duplicate, accepted);
  const reconstructed = await f.store.startObservationAttempt(
    f.lease,
    selected,
  );
  assert.equal(reconstructed.observations.attempts[0].status, "interrupted");
  assert.deepEqual(reconstructed.observations.attempts[0].observations, [
    observation,
  ]);
  for (const stale of [
    first,
    { ...identity(reconstructed), role: "reviewer" },
    { ...identity(reconstructed), checkpoint: "implement:workspace-write:2" },
  ]) {
    assert.deepEqual(
      await f.store.recordObservationBatch(f.lease, stale, [observation]),
      reconstructed,
    );
  }
  const failed = await f.store.recordObservationBatch(
    f.lease,
    identity(reconstructed),
    [observation],
    { status: "failed" },
  );
  assert.equal(failed.observations.attempts.at(-1).accounting, "incomplete");
  assert.deepEqual(
    await f.store.recordObservationBatch(
      f.lease,
      identity(failed),
      [observation],
      { status: "completed" },
    ),
    failed,
  );
  const next = await f.store.startObservationAttempt(f.lease, selected);
  const unobserved = await f.store.recordObservationBatch(
    f.lease,
    identity(next),
    [],
    { status: "completed" },
  );
  assert.equal(
    unobserved.observations.attempts.at(-1).accounting,
    "incomplete",
  );
  assert.equal(unobserved.observations.attempts[1].status, "failed");
  assert.deepEqual(unobserved.counters, start.counters);
  assert.deepEqual(unobserved.pipelineState, start.pipelineState);
});

test("observation publication recovers at every write-ahead boundary and retires interrupted accounting", async (t) => {
  for (const boundary of [
    "event-appended",
    "state-replaced",
    "progress-replaced",
  ]) {
    let armed = false;
    const f = await fixture(t, {
      onTransitionBoundary: async (point) => {
        if (armed && point === boundary) {
          armed = false;
          throw new Error("interrupted publication");
        }
      },
    });
    const started = await f.store.startObservationAttempt(f.lease, selected);
    armed = true;
    await assert.rejects(
      f.store.recordObservationBatch(f.lease, identity(started), [observation]),
    );
    const reader = createRunStore({ stateRoot: f.stateRoot });
    const inspected = await reader.loadRun(started.runId);
    assert.deepEqual(inspected.observations.attempts[0].observations, [
      observation,
    ]);
    const recovered = await f.store.recoverRun(f.lease);
    assert.equal(recovered.observations.attempts[0].status, "interrupted");
    assert.equal(recovered.observations.attempts[0].accounting, "incomplete");
    const history = await reader.loadRunHistory(started.runId);
    assert.ok(isRecoveryPreparation(inspected, history.events.at(-1)));
    assert.equal(
      isRecoveryPreparation(inspected, {
        ...history.events.at(-1),
        state: { ...recovered, counters: { fixRounds: 1 } },
      }),
      false,
    );
    assert.deepEqual(
      JSON.parse(await readFile(join(f.directoryPath, "state.json"), "utf8")),
      recovered,
    );
    assert.deepEqual(await f.store.recoverRun(f.lease), recovered);
  }
});

test("one leased recovery hands repaired history directly to interrupted observation retirement", async (t) => {
  const f = await fixture(t);
  const started = await f.store.startObservationAttempt(f.lease, selected);
  const active = await f.store.recordObservationBatch(
    f.lease,
    identity(started),
    [observation],
  );
  const eventsPath = join(f.directoryPath, "events.jsonl");
  const statePath = join(f.directoryPath, "state.json");
  const prefix = await readFile(eventsPath, "utf8");
  await appendFile(eventsPath, '{"partial":');
  const eventsInode = (await stat(eventsPath)).ino;
  const stateInode = (await stat(statePath)).ino;
  const handle = await open(eventsPath, "r");
  const prototype = Object.getPrototypeOf(handle);
  await handle.close();
  const nativeStat = prototype.stat;
  const nativeTruncate = prototype.truncate;
  const nativeReadFile = prototype.readFile;
  const nativeWriteFile = prototype.writeFile;
  let truncations = 0;
  let repaired = false;
  let appended = false;
  const truncateMock = t.mock.method(
    prototype,
    "truncate",
    async function (...args) {
      if ((await nativeStat.call(this)).ino === eventsInode) {
        // Controlled equivalent of the later strict-verification interaction.
        // ERR_INVALID_EVENT_LOG was reproduced only in the unaccepted candidate;
        // the accepted base instead attempts this redundant truncation.
        assert.equal(
          ++truncations,
          1,
          "retirement must consume the repaired value",
        );
        await nativeTruncate.apply(this, args);
        repaired = true;
        return;
      }
      return nativeTruncate.apply(this, args);
    },
  );
  const readMock = t.mock.method(
    prototype,
    "readFile",
    async function (...args) {
      if (
        repaired &&
        !appended &&
        (await nativeStat.call(this)).ino === stateInode
      )
        assert.fail(
          "recovery must not reload canonical state before retirement append",
        );
      return nativeReadFile.apply(this, args);
    },
  );
  const writeMock = t.mock.method(
    prototype,
    "writeFile",
    async function (...args) {
      if ((await nativeStat.call(this)).ino === eventsInode) {
        assert.equal(repaired, true);
        assert.equal(
          JSON.parse(args[0]).activity.kind,
          "observations-interrupted",
        );
        appended = true;
      }
      return nativeWriteFile.apply(this, args);
    },
  );
  let recovered;
  try {
    recovered = await f.store.recoverRun(f.lease);
    assert.equal(truncations, 1);
    assert.equal(appended, true);
    const events = await readFile(eventsPath, "utf8");
    assert.equal(events.slice(0, prefix.length), prefix);
    const retirement = JSON.parse(events.slice(prefix.length));
    assert.equal(recovered.revision, active.revision + 1);
    assert.deepEqual(retirement.state, recovered);
    assert.equal(recovered.observations.attempts[0].status, "interrupted");
    assert.equal(recovered.observations.attempts[0].accounting, "incomplete");
    assert.equal(
      recovered.observations.attempts[0].incomplete,
      active.observations.attempts[0].incomplete,
    );
    assert.deepEqual(recovered.observations.attempts[0].observations, [
      observation,
    ]);
    assert.deepEqual(recovered.activeTurn, active.activeTurn);
    assert.deepEqual(recovered.pipelineState, active.pipelineState);
    assert.deepEqual(recovered.counters, active.counters);
    assert.deepEqual(JSON.parse(await readFile(statePath, "utf8")), recovered);
    const progress = await readFile(
      join(f.directoryPath, "progress.md"),
      "utf8",
    );
    assert.ok(progress.includes(`Revision: ${recovered.revision}\n`));
    assert.match(progress, /observations-interrupted/u);
    assert.deepEqual(await f.store.recoverRun(f.lease), recovered);
    assert.equal(truncations, 1);
    assert.equal(await readFile(eventsPath, "utf8"), events);
    assert.equal(
      await readFile(join(f.directoryPath, "progress.md"), "utf8"),
      progress,
    );
  } finally {
    truncateMock.mock.restore();
    readMock.mock.restore();
    writeMock.mock.restore();
  }
  assert.deepEqual(
    await createRunStore({ stateRoot: f.stateRoot }).loadRun(active.runId),
    recovered,
  );
});

test("repair and sync failures cannot retire an interrupted observation", async (t) => {
  for (const phase of ["truncate", "sync"]) {
    await t.test(phase, async (t) => {
      const f = await fixture(t);
      const active = await f.store.startObservationAttempt(f.lease, selected);
      const eventsPath = join(f.directoryPath, "events.jsonl");
      const prefix = await readFile(eventsPath, "utf8");
      const progressPath = join(f.directoryPath, "progress.md");
      const progress = await readFile(progressPath, "utf8");
      await appendFile(eventsPath, '{"partial":');
      const inode = (await stat(eventsPath)).ino;
      const handle = await open(eventsPath, "r");
      const prototype = Object.getPrototypeOf(handle);
      await handle.close();
      const nativeStat = prototype.stat;
      const failure = new Error(`Interrupted tail ${phase}.`);
      const nativeOperation = prototype[phase];
      const operation = t.mock.method(
        prototype,
        phase,
        async function (...args) {
          if ((await nativeStat.call(this)).ino === inode) throw failure;
          return nativeOperation.apply(this, args);
        },
      );
      try {
        await assert.rejects(
          f.store.recoverRun(f.lease),
          (cause) => cause === failure,
        );
      } finally {
        operation.mock.restore();
      }
      assert.equal(
        await readFile(eventsPath, "utf8"),
        prefix + (phase === "truncate" ? '{"partial":' : ""),
      );
      assert.equal(await readFile(progressPath, "utf8"), progress);
      assert.deepEqual(
        JSON.parse(await readFile(join(f.directoryPath, "state.json"), "utf8")),
        active,
      );
      assert.deepEqual(
        await createRunStore({ stateRoot: f.stateRoot }).loadRun(active.runId),
        active,
      );
    });
  }
});

test("recovery defers observation retirement until process and resource ownership are settled", async (t) => {
  const processIdentity = (pid) => ({
    bootId: "11111111-1111-4111-8111-111111111111",
    startTicks: String(pid),
  });
  const f = await fixture(t, { processIdentity });
  const started = await f.store.startObservationAttempt(f.lease, selected);
  await f.store.recordObservationBatch(f.lease, identity(started), [
    observation,
  ]);
  const owned = await f.store.recordExecutionProcess(f.lease, 300, {
    processIdentity: processIdentity(300),
  });
  assert.deepEqual(await f.store.recoverRun(f.lease), owned);
  assert.deepEqual(await f.store.loadRun(owned.runId), owned);

  await f.store.recordExecutionProcess(f.lease, null);
  const allocated = await f.store.recordExecutionResource(f.lease, {
    id: "22222222-2222-4222-8222-222222222222",
    hostname: "fixture-host",
    commandIdentity: "a".repeat(64),
    phase: "allocating",
    root: { path: f.stateRoot, device: "1", inode: "1" },
    directory: null,
  });
  assert.deepEqual(await f.store.recoverRun(f.lease), allocated);
  const retired = await f.store.recordExecutionResource(f.lease, null);
  const recovered = await f.store.recoverRun(f.lease);
  assert.equal(recovered.revision, retired.revision + 1);
  assert.equal(recovered.observations.attempts[0].status, "interrupted");
  assert.deepEqual(recovered.observations.attempts[0].observations, [
    observation,
  ]);
  assert.deepEqual(recovered.activeTurn, owned.activeTurn);
  assert.deepEqual(recovered.pipelineState, owned.pipelineState);
});

test("only a guarded settlement retires the cleared turn's own settled attempt", async (t) => {
  const clear = (f, options) =>
    f.store.transitionRun(
      f.lease,
      { activeTurn: null },
      {
        activity: {
          actor: "runner",
          phase: "implement",
          kind: "failed",
          message: "Settled.",
        },
      },
      options,
    );
  const settledEvent = async (f) => {
    const event = (
      await createRunStore({ stateRoot: f.stateRoot }).loadRunHistory(
        f.state.runId,
      )
    ).events.at(-1);
    assert.equal(event.state.activeTurn, null);
    return event;
  };
  const retire = { retireTurnObservation: true };

  const settled = await fixture(t);
  const open = await settled.store.startObservationAttempt(
    settled.lease,
    selected,
  );
  await clear(settled, retire);
  const retired = (await settledEvent(settled)).state;
  assert.deepEqual(retired.observations.attempts, [
    {
      ...open.observations.attempts[0],
      status: "interrupted",
      accounting: "incomplete",
    },
  ]);

  const replaced = await fixture(t);
  const earlier = await replaced.store.startObservationAttempt(
    replaced.lease,
    selected,
  );
  await replaced.store.startAgentTurn(
    replaced.lease,
    { role: "worker", phase: "implement" },
    {
      activity: {
        actor: "worker",
        phase: "implement",
        kind: "turn-started",
        message: "Worker restarted.",
      },
    },
  );
  await clear(replaced, retire);
  assert.deepEqual(
    (await settledEvent(replaced)).state.observations,
    earlier.observations,
  );

  const retained = await fixture(t);
  const resourceAttempt = await retained.store.startObservationAttempt(
    retained.lease,
    selected,
  );
  await retained.store.recordExecutionResource(retained.lease, {
    id: "22222222-2222-4222-8222-222222222222",
    hostname: "fixture-host",
    commandIdentity: "a".repeat(64),
    phase: "allocating",
    root: { path: retained.stateRoot, device: "1", inode: "1" },
    directory: null,
  });
  await clear(retained, retire);
  assert.deepEqual(
    (await settledEvent(retained)).state.observations,
    resourceAttempt.observations,
  );
  await retained.store.recordExecutionResource(retained.lease, null);

  const unguarded = await fixture(t);
  const pending = await unguarded.store.startObservationAttempt(
    unguarded.lease,
    selected,
  );
  await clear(unguarded);
  assert.deepEqual(
    (await settledEvent(unguarded)).state.observations,
    pending.observations,
  );
  await assert.rejects(clear(unguarded, retire), {
    code: "ERR_INVALID_AGENT_TURN",
  });

  const mismatched = await fixture(t);
  const workerAttempt = await mismatched.store.startObservationAttempt(
    mismatched.lease,
    selected,
  );
  await assert.rejects(
    mismatched.store.transitionRun(
      mismatched.lease,
      { pipelineState: { workflowState: "CONFIRM" } },
      {},
      retire,
    ),
    { code: "ERR_INVALID_AGENT_TURN" },
  );
  const reviewing = await mismatched.store.startAgentTurn(
    mismatched.lease,
    { role: "reviewer", phase: "review" },
    {
      activity: {
        actor: "reviewer",
        phase: "review",
        kind: "turn-started",
        message: "Reviewer started.",
      },
    },
  );
  await clear(mismatched, retire);
  assert.deepEqual(
    (await settledEvent(mismatched)).state.observations,
    workerAttempt.observations,
  );
  // The public API cannot open an attempt under another role's turn, so the
  // role binding alone is also checked on a synthetic leased state.
  const ownStart = { previousRevision: mismatched.state.revision };
  assert.deepEqual(
    activeTurnAttempt(
      { ...reviewing, activeTurn: { role: "worker", phase: "implement" } },
      ownStart,
    ),
    workerAttempt.observations.attempts[0],
  );
  assert.equal(activeTurnAttempt(reviewing, ownStart), null);
});

test("a pre-append validator sees an immutable leased predecessor and appends nothing on rejection", async (t) => {
  const f = await fixture(t);
  const leased = await f.store.startObservationAttempt(f.lease, selected);
  const reader = () => createRunStore({ stateRoot: f.stateRoot });
  const eventCount = async () =>
    (await reader().loadRunHistory(f.state.runId)).events.length;
  const before = await eventCount();
  const patch = { pipelineState: { workflowState: "CONFIRM" } };
  let observed;
  await assert.rejects(
    f.store.transitionRun(
      f.lease,
      patch,
      {},
      {
        validate(next, previous) {
          observed = previous;
          previous.activeTurn.role = "reviewer";
        },
      },
    ),
    TypeError,
  );
  assert.ok(Object.isFrozen(observed.observations.attempts[0]));
  assert.deepEqual(observed, leased);
  const failure = new Error("Rejected settlement.");
  await assert.rejects(
    f.store.transitionRun(
      f.lease,
      patch,
      {},
      {
        validate() {
          throw failure;
        },
      },
    ),
    (cause) => cause === failure,
  );
  assert.equal(await eventCount(), before);
  assert.deepEqual(await reader().loadRun(f.state.runId), leased);
});

test("legacy absence migrates without inventing observations or rewriting historical events", async (t) => {
  const f = await fixture(t);
  const eventsPath = join(f.directoryPath, "events.jsonl"),
    statePath = join(f.directoryPath, "state.json");
  const events = (await readFile(eventsPath, "utf8"))
    .trim()
    .split("\n")
    .map(JSON.parse);
  for (const event of events) {
    event.schemaVersion = event.state.schemaVersion = 17;
    event.state.runtimeCompatibility.runStateVersion = 17;
    delete event.state.observations;
  }
  const source = events.map(JSON.stringify).join("\n") + "\n";
  await writeFile(eventsPath, source);
  await writeFile(statePath, JSON.stringify(events.at(-1).state));
  const legacy = await f.store.loadRun(f.state.runId);
  assert.equal(legacy.observations, null);
  assert.equal(await readFile(eventsPath, "utf8"), source);
  const migrated = await f.store.migrateRun(
    f.lease,
    {
      pipelineState: legacy.pipelineState,
      pipelineStateVersion: legacy.pipelineStateVersion,
    },
    {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Migrated run envelope.",
      },
    },
  );
  assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.equal(migrated.observations, null);
  assert.ok((await readFile(eventsPath, "utf8")).startsWith(source));
  assert.deepEqual(migrated.pipelineState, legacy.pipelineState);
  assert.throws(() =>
    normalizeRunState({ ...migrated, observations: undefined }),
  );
});

test("version-18 observations require migration before measurements and preserve accepted history", async (t) => {
  const f = await fixture(t);
  const started = await f.store.startObservationAttempt(f.lease, selected);
  await f.store.recordObservationBatch(
    f.lease,
    identity(started),
    [observation],
    {
      status: "failed",
    },
  );
  const eventsPath = join(f.directoryPath, "events.jsonl");
  const events = (await readFile(eventsPath, "utf8"))
    .trim()
    .split("\n")
    .map(JSON.parse);
  for (const event of events) {
    event.schemaVersion = event.state.schemaVersion = 18;
    event.state.runtimeCompatibility.runStateVersion = 18;
    if (event.state.observations !== null)
      event.state.observations.schemaVersion = 1;
  }
  const source = events.map(JSON.stringify).join("\n") + "\n";
  await writeFile(eventsPath, source);
  await writeFile(
    join(f.directoryPath, "state.json"),
    JSON.stringify(events.at(-1).state),
  );
  const legacy = await f.store.loadRun(f.state.runId);
  const measurements = {
    promptBytes: 4,
    recoveryPromptBytes: 4,
    schemaBytes: null,
    resultBytes: null,
    structuredResultBytes: null,
    referencedFileCount: null,
    referencedFileBytes: null,
  };
  const invalid = structuredClone(legacy);
  invalid.observations.attempts[0].measurements = measurements;
  assert.throws(() => normalizeRunState(invalid));
  await assert.rejects(
    f.store.startObservationAttempt(f.lease, selected, measurements),
  );
  assert.equal(await readFile(eventsPath, "utf8"), source);
  const migrated = await f.store.migrateRun(
    f.lease,
    {
      pipelineState: legacy.pipelineState,
      pipelineStateVersion: legacy.pipelineStateVersion,
    },
    {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Migrated measurement support.",
      },
    },
  );
  assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
  assert.deepEqual(migrated.observations, legacy.observations);
  const measured = await f.store.startObservationAttempt(
    f.lease,
    selected,
    measurements,
  );
  await f.store.recordObservationBatch(f.lease, identity(measured), [], {
    status: "completed",
    resultBytes: 2,
  });
  const reader = createRunStore({ stateRoot: f.stateRoot });
  const projected = projectObservations(await reader.loadRun(legacy.runId));
  assert.equal(projected.attempts[0].measurements, null);
  assert.deepEqual(projected.attempts[0].observations, [observation]);
  assert.equal(projected.attempts[1].measurements.resultBytes, 2);
  assert.ok((await readFile(eventsPath, "utf8")).startsWith(source));
});

test("bounded retention and closed numeric contracts preserve nullable counters and native scopes", () => {
  let state = {
    schemaVersion: RUN_STATE_SCHEMA_VERSION,
    revision: 1,
    roles: { worker: {} },
    activeTurn: { role: "worker" },
    observations: null,
  };
  for (let index = 0; index < 40; index++) {
    const before = state;
    state = {
      ...state,
      revision: state.revision + 1,
      observations: beginObservationAttempt(state, selected),
    };
    assertObservationContinuity(before, state);
    state.observations = recordObservations(
      state,
      identity(state),
      [observation],
      "failed",
      false,
    );
  }
  const normalized = normalizeObservationState(state);
  assert.equal(normalized.attempts.length, 32);
  assert.equal(normalized.omittedAttempts, 8);
  assert.equal(normalized.attempts[0].id, 10);
  assert.equal(
    normalized.attempts.at(-1).observations[0].cumulative.totalTokens,
    null,
  );
  assert.equal(
    normalized.attempts.at(-1).observations[0].cumulativeScope,
    "thread",
  );
  const value = structuredClone(normalized);
  for (const patch of [
    { schemaVersion: 3 },
    { raw: "private payload" },
    { omittedAttempts: Infinity },
    { attempts: [...value.attempts, value.attempts.at(-1)] },
  ]) {
    assert.throws(() =>
      normalizeObservationState({
        ...state,
        observations: { ...value, ...patch },
      }),
    );
  }
  for (const patch of [
    { raw: "private payload" },
    { id: 0 },
    { checkpoint: "private\ntext" },
    { observations: [{ ...observation, nativeId: "private" }] },
    { observations: [{ ...observation, contextCapacity: -1 }] },
    { observations: [observation, observation] },
  ]) {
    const invalid = structuredClone(value);
    Object.assign(invalid.attempts[0], patch);
    assert.throws(() =>
      normalizeObservationState({ ...state, observations: invalid }),
    );
  }
  const rewritten = structuredClone(state);
  rewritten.observations.attempts[0].observations[0].commandCompletions++;
  assert.throws(() => assertObservationContinuity(state, rewritten));

  state = {
    ...state,
    revision: state.revision + 1,
    observations: beginObservationAttempt(state, selected),
  };
  const reported = {
    ...observation,
    outcome: "completed",
    accounting: "reported",
    cumulativeScope: "attempt",
    inputIncludesCached: false,
  };
  state.observations = recordObservations(
    state,
    identity(state),
    [reported],
    "completed",
    false,
  );
  const terminal = normalizeObservationState(state).attempts.at(-1);
  assert.equal(terminal.accounting, "reported");
  assert.deepEqual(terminal.observations, [reported]);
  assert.equal(terminal.observations[0].cumulative.totalTokens, null);
});

test("terminal ownership diagnostics survive cold journal reconstruction and cannot rewrite a terminal attempt", async (t) => {
  let armed = false;
  const f = await fixture(t, {
    onTransitionBoundary: async (point) => {
      if (armed && point === "event-appended") {
        armed = false;
        throw new Error("interrupted terminal publication");
      }
    },
  });
  const started = await f.store.startObservationAttempt(f.lease, selected);
  const diagnostic = createOwnershipDiagnostic("parent-containment-relay", {
    branch: "terminate-signal",
    startRequested: true,
    terminationRequested: true,
    ownershipHandedOff: false,
    inspection: {
      work: 12,
      elapsedMs: 312,
      maxWork: 65_536,
      maxElapsedMs: 250,
      maxAttempts: 3,
    },
  });
  armed = true;
  await assert.rejects(
    f.store.recordObservationBatch(f.lease, identity(started), [], {
      status: "failed",
      ownershipDiagnostic: diagnostic,
    }),
  );
  const cold = createRunStore({ stateRoot: f.stateRoot });
  const run = await cold.loadRun(started.runId);
  assert.deepEqual(
    projectObservations(run).attempts[0].ownershipDiagnostic,
    diagnostic,
  );
  const recovered = await f.store.recoverRun(f.lease);
  assert.deepEqual(recovered.observations, run.observations);
  assert.deepEqual(recovered.counters, started.counters);
  assert.deepEqual(recovered.pipelineState, started.pipelineState);
  assert.deepEqual(
    await f.store.recordObservationBatch(f.lease, identity(started), [], {
      status: "failed",
      ownershipDiagnostic: createOwnershipDiagnostic("registration"),
    }),
    recovered,
  );
  const invalid = structuredClone(recovered);
  invalid.observations.attempts[0].ownershipDiagnostic = {
    ...diagnostic,
    raw: "discarded",
  };
  assert.throws(() => normalizeRunState(invalid));
  const legacy = {
    ...recovered,
    schemaVersion: 26,
    runtimeCompatibility: {
      ...recovered.runtimeCompatibility,
      runStateVersion: 26,
    },
  };
  assert.throws(() => normalizeRunState(legacy));
  legacy.observations = {
    ...legacy.observations,
    schemaVersion: 1,
    attempts: legacy.observations.attempts.map(
      ({ ownershipDiagnostic: _diagnostic, ...attempt }) => attempt,
    ),
  };
  assert.equal(
    projectObservations(normalizeRunState(legacy)).attempts[0]
      .ownershipDiagnostic,
    null,
  );
});

test("only an execution-52 read-only reply keeps a private turn-bound response binding", async (t) => {
  const digest = "b".repeat(64);
  const attempt = async (
    f,
    { checkpoint = "confirm:read-only:1", shift = 0 } = {},
  ) => {
    let binding;
    const response = await runObservedAttempt({
      runStore: f.store,
      lease: f.lease,
      role: "worker",
      checkpoint,
      request: { prompt: "Confirm the synthetic evidence." },
      operation: async () => ({ structured: { status: "APPROVED" } }),
      bindResponse: async (_started, reply, attemptId) => {
        assert.deepEqual(reply.structured, { status: "APPROVED" });
        binding = {
          turnStartRevision: f.turnStart.revision + shift,
          attemptId,
          digest,
        };
        return binding;
      },
    }).catch((cause) => cause);
    return { response, binding };
  };

  const current = await fixture(t, { pipelineStateVersion: 52 });
  const { response, binding } = await attempt(current);
  assert.deepEqual(response.responseBinding, binding);
  for (const store of [
    current.store,
    createRunStore({ stateRoot: current.stateRoot }),
  ]) {
    const run = await store.loadRun(current.state.runId);
    const recorded = run.observations.attempts.at(-1);
    assert.equal(recorded.status, "completed");
    assert.deepEqual(recorded.responseBinding, binding);
    assert.doesNotMatch(JSON.stringify(projectObservations(run)), /b{64}/u);
  }

  for (const [options, version] of [
    [{}, 51],
    [{ shift: 1 }, 52],
    [{ checkpoint: selected.checkpoint }, 52],
  ]) {
    const f = await fixture(t, { pipelineStateVersion: version });
    const { response: refused } = await attempt(f, options);
    assert.equal(refused.code, "ERR_EXECUTION_RECEIPT_UNPUBLISHED");
    const run = await f.store.loadRun(f.state.runId);
    assert.equal(
      Object.hasOwn(run.observations.attempts.at(-1), "responseBinding"),
      false,
    );
  }
});

test("a completion callback cannot recover a bound reply from changed journal bytes", async (t) => {
  const f = await fixture(t, { pipelineStateVersion: 52 });
  const path = join(f.directoryPath, "events.jsonl");
  await assert.rejects(
    runObservedAttempt({
      runStore: f.store,
      lease: f.lease,
      role: "worker",
      checkpoint: "confirm:read-only:1",
      request: { prompt: "Confirm the synthetic evidence." },
      operation: async () => ({ structured: { status: "APPROVED" } }),
      bindResponse: (_started, _reply, attemptId) => ({
        turnStartRevision: f.turnStart.revision,
        attemptId,
        digest: "b".repeat(64),
      }),
      async publish(activity) {
        if (activity.kind !== "completed") return;
        const lines = (await readFile(path, "utf8")).split("\n");
        lines[0] += " ";
        await writeFile(path, lines.join("\n"));
        throw new Error("Observation notification interrupted.");
      },
    }),
    { code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED" },
  );
  const run = await f.store.loadRun(f.state.runId);
  assert.deepEqual(run.activeTurn, f.turnStart.activeTurn);
  assert.equal(run.observations.attempts.at(-1).status, "completed");
});
