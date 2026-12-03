import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { isRecoveryPreparation } from "../../src/state/dispatch.js";
import {
  CONFIGURATION_REFUSAL_ACTIVITY,
  createRunStore,
} from "../../src/state/index.js";

const BOOT_ID = "11111111-1111-4111-8111-111111111111";
const TURN = Object.freeze({ role: "worker", phase: "polish" });

async function fixture(t) {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-refusal-"));
  const projectPath = join(workspace, "project");
  const taskPath = join(workspace, "task");
  const stateRoot = join(workspace, "state");
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  const options = {
    stateRoot,
    hostName: "refusal-host",
    processId: 101,
    processIsAlive: () => true,
    processIdentity: (pid) => ({ bootId: BOOT_ID, startTicks: String(pid) }),
  };
  const store = createRunStore(options);
  const created = await store.createRun({
    pipelineId: "plan-authoring",
    pipelineStateVersion: 1,
    projectPath,
    taskPath,
    roles: { worker: { backend: "codex", model: null } },
    pipelineState: { workflowState: "POLISH" },
  });
  t.after(async () => {
    await created.lease.release().catch(() => {});
    await rm(workspace, { recursive: true, force: true });
  });
  const runId = created.state.runId;
  const started = await store.startAgentTurn(created.lease, TURN, {
    activity: {
      actor: TURN.role,
      phase: TURN.phase,
      kind: "turn-started",
      message: "worker polish turn started.",
    },
  });
  return {
    ...created,
    options,
    runId,
    started,
    store,
    eventsPath: join(created.directoryPath, "events.jsonl"),
  };
}

async function readEvents(path) {
  return (await readFile(path, "utf8"))
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
}

const omitRevision = ({
  revision: _revision,
  updatedAt: _updatedAt,
  ...state
}) => state;

test("records state-preserving refusal evidence for the certified active turn", async (t) => {
  const f = await fixture(t);
  assert.equal(
    await f.store.inspectActiveTurnStart(f.runId),
    f.started.revision,
  );
  const recorded = await f.store.recordConfigurationRefusal(f.lease, {
    activeTurn: TURN,
    startRevision: f.started.revision,
  });
  assert.ok(Object.isFrozen(recorded));
  assert.equal(recorded.revision, f.started.revision + 1);
  assert.deepEqual(omitRevision(recorded), omitRevision(f.started));
  const repeated = await f.store.recordConfigurationRefusal(f.lease, {
    activeTurn: TURN,
    startRevision: f.started.revision,
  });
  const events = await readEvents(f.eventsPath);
  assert.deepEqual(
    events.slice(-2).map(({ activity }) => activity),
    [CONFIGURATION_REFUSAL_ACTIVITY, CONFIGURATION_REFUSAL_ACTIVITY],
  );
  assert.deepEqual(
    await createRunStore({ stateRoot: f.options.stateRoot }).loadRun(f.runId),
    repeated,
  );
  // The certified start survives the evidence-only events.
  assert.equal(
    await f.store.inspectActiveTurnStart(f.runId),
    f.started.revision,
  );
});

test("refusal evidence is recorded beside retained process, resource and pending stop custody", async (t) => {
  for (const custody of ["execution", "stop"]) {
    const f = await fixture(t);
    if (custody === "execution") {
      await f.store.recordExecutionResource(f.lease, {
        id: "55555555-5555-4555-8555-555555555555",
        hostname: "refusal-host",
        commandIdentity: "a".repeat(64),
        phase: "allocating",
        root: { path: f.options.stateRoot, device: "1", inode: "2" },
        directory: null,
      });
      await f.store.recordExecutionProcess(f.lease, 202);
    } else
      await f.store.requestOperatorStop({
        runId: f.runId,
        kind: "pause_requested",
        expectedRevision: f.started.revision,
        idempotencyKey: "refusal-stop",
      });
    const retained = await f.store.loadRun(f.runId);
    const recorded = await f.store.recordConfigurationRefusal(f.lease, {
      activeTurn: TURN,
      startRevision: f.started.revision,
    });
    assert.deepEqual(omitRevision(recorded), omitRevision(retained));
    assert.equal(
      custody === "execution"
        ? recorded.executionProcess !== null &&
            recorded.executionResource !== null
        : recorded.stopRequest?.kind === "pause_requested",
      true,
    );
  }
});

test("refusal evidence requires the exact current turn and start", async (t) => {
  const f = await fixture(t);
  for (const request of [
    {
      activeTurn: { role: "worker", phase: "review" },
      startRevision: f.started.revision,
    },
    { activeTurn: TURN, startRevision: f.started.revision - 1 },
    { activeTurn: TURN, startRevision: f.started.revision + 1 },
  ])
    await assert.rejects(f.store.recordConfigurationRefusal(f.lease, request), {
      code: "ERR_INVALID_AGENT_TURN",
    });
  const retired = await f.store.finishAgentTurn(f.lease, TURN);
  assert.equal(await f.store.inspectActiveTurnStart(f.runId), null);
  await assert.rejects(
    f.store.recordConfigurationRefusal(f.lease, {
      activeTurn: TURN,
      startRevision: f.started.revision,
    }),
    { code: "ERR_INVALID_AGENT_TURN" },
  );
  assert.deepEqual(await f.store.loadRun(f.runId), retired);
});

test("pending refusal intent blocks turn retirement until the marker is published", async (t) => {
  const f = await fixture(t);
  const binding = await f.store.prepareConfigurationRefusal(f.lease, TURN);
  assert.deepEqual(binding, {
    activeTurn: TURN,
    startRevision: f.started.revision,
  });
  assert.deepEqual(await f.store.loadRun(f.runId), f.started);
  await assert.rejects(f.store.finishAgentTurn(f.lease, TURN), {
    code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
  });
  const recorded = await f.store.recoverConfigurationRefusal(f.lease);
  assert.equal(recorded.revision, f.started.revision + 1);
  assert.deepEqual(omitRevision(recorded), omitRevision(f.started));
  assert.equal(await f.store.recoverConfigurationRefusal(f.lease), null);
  assert.equal((await f.store.finishAgentTurn(f.lease, TURN)).activeTurn, null);
});

test("callers cannot forge the reserved refusal activity", async (t) => {
  const f = await fixture(t);
  const before = await f.store.loadRun(f.runId);
  await assert.rejects(
    f.store.transitionRun(
      f.lease,
      {},
      { activity: CONFIGURATION_REFUSAL_ACTIVITY },
    ),
    { code: "ERR_INVALID_PUBLIC_ACTIVITY" },
  );
  await assert.rejects(
    f.store.recordChildSession(
      f.lease,
      {
        role: "worker",
        sessionId: "child-session",
        contextKey: "a".repeat(64),
      },
      { activity: { ...CONFIGURATION_REFUSAL_ACTIVITY, actor: "worker" } },
    ),
    { code: "ERR_INVALID_PUBLIC_ACTIVITY" },
  );
  assert.deepEqual(await f.store.loadRun(f.runId), before);
});

test("replay certifies refusal evidence only for a state-preserving active turn", async (t) => {
  const f = await fixture(t);
  await f.store.recordConfigurationRefusal(f.lease, {
    activeTurn: TURN,
    startRevision: f.started.revision,
  });
  const statePath = join(f.directoryPath, "state.json");
  const [originalEvents, originalState] = await Promise.all([
    readFile(f.eventsPath, "utf8"),
    readFile(statePath, "utf8"),
  ]);
  const events = await readEvents(f.eventsPath);
  const changed = structuredClone(events);
  changed.at(-1).state.pipelineState.refusalTamper = true;
  const initial = structuredClone(events.slice(0, 1));
  initial[0].activity = CONFIGURATION_REFUSAL_ACTIVITY;
  // Only the exact state-owned marker is evidence.
  const altered = [
    { actor: "worker" },
    { message: "Configuration changed." },
    { message: `${CONFIGURATION_REFUSAL_ACTIVITY.message} ` },
  ].map((patch) => {
    const tampered = structuredClone(events);
    Object.assign(tampered.at(-1).activity, patch);
    return tampered;
  });
  try {
    for (const tampered of [changed, initial, ...altered]) {
      await writeFile(
        f.eventsPath,
        tampered.map((item) => JSON.stringify(item)).join("\n") + "\n",
      );
      await rm(statePath, { force: true });
      await assert.rejects(
        createRunStore({ stateRoot: f.options.stateRoot }).loadRun(f.runId),
        { code: "ERR_INVALID_EVENT_LOG" },
      );
    }
  } finally {
    await writeFile(f.eventsPath, originalEvents);
    await writeFile(statePath, originalState);
  }
});

test("refusal evidence keeps a detached dispatch retryable before readiness", async (t) => {
  const f = await fixture(t);
  const dispatch = { id: randomUUID(), expectedRevision: f.started.revision };
  await f.store.recordRecoveryDispatch(f.lease, dispatch);
  await f.store.recordConfigurationRefusal(f.lease, {
    activeTurn: TURN,
    startRevision: f.started.revision,
  });
  assert.deepEqual(await f.store.inspectRecoveryDispatch(f.runId, dispatch), {
    started: true,
    ready: false,
    retryable: true,
  });
  const [previous, marker] = (await readEvents(f.eventsPath)).slice(-2);
  for (const field of ["actor", "message"])
    assert.equal(
      isRecoveryPreparation(previous.state, {
        ...marker,
        activity: { ...marker.activity, [field]: "altered" },
      }),
      false,
    );
  // Any other state change after admission consumes the dispatch authority.
  await f.store.finishAgentTurn(f.lease, TURN);
  assert.equal(
    (await f.store.inspectRecoveryDispatch(f.runId, dispatch)).retryable,
    false,
  );
});
