import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
  link,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  realpath,
  rename,
  rm,
  truncate,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { createOwnershipDiagnostic } from "../../src/platform/index.js";
import { certifiedDispatchActivity } from "../../src/state/dispatch.js";
import {
  createRunStore,
  recoveryFailureDetails,
  RunStoreError,
} from "../../src/state/index.js";
import { publishDuringStreams } from "./journal-checkpoint-support.js";

const BOOT_ID = "11111111-1111-4111-8111-111111111111";
const owner = {
  pid: 202,
  hostname: "test-host",
  processIdentity: { bootId: BOOT_ID, startTicks: "2020" },
};

async function fixture(t) {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-recovery-"));
  let created;
  let action;
  t.after(async () => {
    try {
      await action?.release();
      await created?.lease.release();
    } finally {
      await rm(workspace, { recursive: true, force: true });
    }
  });
  const projectPath = join(workspace, "project");
  const taskPath = join(workspace, "task");
  const stateRoot = join(workspace, "state");
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  const options = {
    stateRoot,
    hostName: owner.hostname,
    processIsAlive: () => true,
    processIdentity: (pid) => ({
      bootId: BOOT_ID,
      startTicks: String(pid * 10),
    }),
  };
  const store = createRunStore({ ...options, processId: 101 });
  created = await store.createRun({
    pipelineId: "plan-authoring",
    pipelineStateVersion: 1,
    projectPath,
    taskPath,
    roles: { planner: { backend: "codex", model: null } },
  });
  const runId = created.state.runId;
  const dispatch = {
    id: randomUUID(),
    expectedRevision: created.state.revision,
  };
  const actionInput = {
    key: "recovery-request",
    tool: "run_resume",
    arguments: {
      runId,
      expectedRevision: dispatch.expectedRevision,
      action: null,
    },
  };
  action = await store.beginAction({
    ...actionInput,
    context: { runId, dispatch: { ...dispatch, owner } },
  });
  const childOptions = { ...options, processId: owner.pid };
  return {
    store,
    child: createRunStore(childOptions),
    childOptions,
    created,
    runId,
    dispatch,
    action,
    actionInput,
    failurePath: (id = dispatch.id) =>
      join(created.directoryPath, `.recovery-failure-${id}.json`),
  };
}

const failure = (code = "ERR_EXECUTION_PROCESS_UNVERIFIABLE") => ({
  stage: "process-recovery",
  error: new RunStoreError("Discarded private error text.", {
    code,
    cause: new Error("Discarded private cause."),
  }),
});

test("retains a pre-acknowledgement cause despite execution-lease acquisition failure", async (t) => {
  const f = await fixture(t);
  const paths = ["state.json", "events.jsonl", ".lease"].map((name) =>
    join(f.created.directoryPath, name),
  );
  const before = await Promise.all(paths.map((path) => readFile(path, "utf8")));
  let error;
  try {
    await f.child.acquireRunLease(f.runId);
    assert.fail("The live execution lease must exclude this child.");
  } catch (cause) {
    assert.equal(cause.code, "ERR_RUN_LEASED");
    error = cause;
  }
  const diagnostic = await f.child.recordRecoveryFailure(f.runId, f.dispatch, {
    stage: "execution-lease",
    error,
  });
  const restarted = createRunStore(f.childOptions);
  const recorded = (await f.store.readAction(f.actionInput)).context.dispatch;
  assert.deepEqual(
    await restarted.readRecoveryFailure(f.runId, recorded),
    diagnostic,
  );
  assert.equal(diagnostic.code, "ERR_RUN_LEASED");
  assert.equal(diagnostic.stage, "execution-lease");
  assert.equal(
    diagnostic.explanation,
    "Execution ownership could not be acquired.",
  );
  assert.deepEqual(diagnostic.owner, owner);
  assert.deepEqual(diagnostic.dispatch, f.dispatch);
  assert.ok(Object.isFrozen(diagnostic.owner.processIdentity));
  assert.deepEqual(await f.store.inspectRecoveryDispatch(f.runId, f.dispatch), {
    started: false,
    ready: false,
    retryable: false,
  });
  assert.deepEqual(await f.store.loadRun(f.runId), f.created.state);
  assert.deepEqual(
    await Promise.all(paths.map((path) => readFile(path, "utf8"))),
    before,
  );
  assert.equal(await f.store.runLeaseOwnerIsLive(f.runId), true);
  assert.equal(f.action.record.status, "intent");
  assert.equal(f.action.record.result, null);
});

test("keeps a failure separate from admission, readiness, and workflow state", async (t) => {
  const f = await fixture(t);
  const admitted = await f.store.recordRecoveryDispatch(
    f.created.lease,
    f.dispatch,
  );
  const diagnostic = await f.child.recordRecoveryFailure(
    f.runId,
    f.dispatch,
    failure(),
  );
  assert.equal(diagnostic.code, "ERR_EXECUTION_PROCESS_UNVERIFIABLE");
  assert.equal(
    diagnostic.explanation,
    "Execution process ownership could not be verified.",
  );
  assert.deepEqual(await f.store.loadRun(f.runId), admitted);
  assert.deepEqual(await f.store.inspectRecoveryDispatch(f.runId, f.dispatch), {
    started: true,
    ready: false,
    retryable: true,
  });
  assert.equal(f.action.record.status, "intent");
  assert.deepEqual(
    await f.store.readRecoveryFailure(
      f.runId,
      f.action.record.context.dispatch,
    ),
    diagnostic,
  );
});

test("requires exact dispatch and recorded child correlation without inferring historical causes", async (t) => {
  const f = await fixture(t);
  const binding = f.action.record.context.dispatch;
  assert.equal(await f.store.readRecoveryFailure(f.runId, binding), null);
  const diagnostic = await f.child.recordRecoveryFailure(
    f.runId,
    f.dispatch,
    failure(),
  );
  for (const mismatch of [
    { ...binding, id: randomUUID() },
    { ...binding, expectedRevision: binding.expectedRevision + 1 },
    { ...binding, owner: null },
    { ...binding, owner: { ...owner, pid: 303 } },
    { ...binding, owner: { ...owner, hostname: "other-host" } },
    {
      ...binding,
      owner: {
        ...owner,
        processIdentity: { ...owner.processIdentity, startTicks: "999" },
      },
    },
    {
      ...binding,
      owner: {
        ...owner,
        processIdentity: { ...owner.processIdentity, bootId: randomUUID() },
      },
    },
  ]) {
    assert.equal(await f.store.readRecoveryFailure(f.runId, mismatch), null);
  }
  for (const substituted of [
    { ...diagnostic, runId: randomUUID() },
    { ...diagnostic, dispatch: { ...f.dispatch, id: randomUUID() } },
  ]) {
    await writeFile(f.failurePath(), JSON.stringify(substituted));
    assert.equal(await f.store.readRecoveryFailure(f.runId, binding), null);
  }
  await writeFile(f.failurePath(), JSON.stringify(diagnostic));
  const next = { ...f.dispatch, id: randomUUID() };
  const later = await f.child.recordRecoveryFailure(
    f.runId,
    next,
    failure("ERR_WORKTREE_LEASED"),
  );
  assert.deepEqual(
    await f.child.recordRecoveryFailure(f.runId, f.dispatch, failure()),
    diagnostic,
  );
  await assert.rejects(
    f.child.recordRecoveryFailure(
      f.runId,
      f.dispatch,
      failure("ERR_RUN_LEASED"),
    ),
    { code: "ERR_RECOVERY_FAILURE_CONFLICT" },
  );
  assert.deepEqual(
    await f.store.readRecoveryFailure(f.runId, { ...next, owner }),
    later,
  );
});

test("interrupted publication leaves no partial diagnostic and retries publish one immutable cause", async (t) => {
  const f = await fixture(t);
  for (const phase of ["prepared", "published"]) {
    const dispatch = { ...f.dispatch, id: randomUUID() };
    const interrupted = createRunStore({
      ...f.childOptions,
      onRecoveryFailurePublicationBoundary(boundary) {
        if (boundary.phase === phase)
          throw new Error("Interrupted publication.");
      },
    });
    await assert.rejects(
      interrupted.recordRecoveryFailure(f.runId, dispatch, failure()),
      /Interrupted publication/u,
    );
    assert.equal(
      await f.store.readRecoveryFailure(f.runId, { ...dispatch, owner }),
      null,
    );
    assert.equal(
      (await readdir(f.created.directoryPath)).some((name) =>
        name.includes(dispatch.id),
      ),
      false,
    );
    const complete = await f.child.recordRecoveryFailure(
      f.runId,
      dispatch,
      failure(),
    );
    assert.deepEqual(
      await f.store.readRecoveryFailure(f.runId, { ...dispatch, owner }),
      complete,
    );
  }
  // Reproduce process loss after the exclusive link, before temporary cleanup.
  const dispatch = { ...f.dispatch, id: randomUUID() };
  const complete = await f.child.recordRecoveryFailure(
    f.runId,
    dispatch,
    failure(),
  );
  const path = f.failurePath(dispatch.id);
  const temporary = join(
    f.created.directoryPath,
    `..recovery-failure-${dispatch.id}.json.publish.202.${randomUUID()}.tmp`,
  );
  await rename(path, temporary);
  await link(temporary, path);
  assert.equal((await lstat(path)).nlink, 2);
  assert.deepEqual(
    await f.store.readRecoveryFailure(f.runId, { ...dispatch, owner }),
    complete,
  );
  assert.equal((await lstat(path)).nlink, 1);
  await assert.rejects(lstat(temporary), { code: "ENOENT" });
  assert.equal(f.action.record.status, "intent");
  assert.deepEqual(await f.store.loadRun(f.runId), f.created.state);
});

test("stores only bounded allowlisted facts and rejects altered diagnostic shapes", async (t) => {
  const f = await fixture(t);
  const diagnostic = await f.child.recordRecoveryFailure(f.runId, f.dispatch, {
    stage: "state-recovery",
    error: {
      code: "ERR_PRIVATE_UNRECOGNIZED",
      message: "Discarded message.",
      stderr: "Discarded output.",
      // Capability diagnostics belong only to saved pauses, never sidecars.
      capabilityDiagnostic: { schemaVersion: 1 },
    },
  });
  assert.equal(diagnostic.code, null);
  assert.equal(diagnostic.explanation, "The recovery cause is unavailable.");
  const source = await readFile(f.failurePath(), "utf8");
  assert.ok(Buffer.byteLength(source) <= 4_096);
  assert.doesNotMatch(
    source,
    /Discarded|PRIVATE_UNRECOGNIZED|"(?:message|stderr|stack|cause|capabilityDiagnostic)":/u,
  );
  for (const invalid of [
    { ...failure(), stage: "arbitrary text" },
    { ...failure(), exitCode: 1 },
    { ...failure(), signal: "SIGTERM" },
    { ...failure(), explanation: "arbitrary text" },
  ]) {
    await assert.rejects(
      f.child.recordRecoveryFailure(
        f.runId,
        { ...f.dispatch, id: randomUUID() },
        invalid,
      ),
      { code: "ERR_INVALID_RECOVERY_FAILURE" },
    );
  }
  for (const altered of [
    "{",
    "x".repeat(4_097),
    JSON.stringify({ ...diagnostic, explanation: "Discarded text." }),
    JSON.stringify({ ...diagnostic, code: "ERR_PRIVATE_UNRECOGNIZED" }),
    JSON.stringify({ ...diagnostic, stderr: "Discarded output." }),
  ]) {
    await writeFile(f.failurePath(), altered);
    await assert.rejects(
      f.store.readRecoveryFailure(f.runId, { ...f.dispatch, owner }),
      { code: "ERR_INVALID_RECOVERY_FAILURE" },
    );
  }
  // A sparse oversized sidecar must be rejected before whole-file allocation.
  await truncate(f.failurePath(), 2 ** 32);
  await assert.rejects(
    f.store.readRecoveryFailure(f.runId, { ...f.dispatch, owner }),
    { code: "ERR_INVALID_RECOVERY_FAILURE" },
  );
  await assert.rejects(
    f.child.recordRecoveryFailure(f.runId, f.dispatch, {
      stage: "state-recovery",
      error: null,
    }),
    { code: "ERR_INVALID_RECOVERY_FAILURE" },
  );
  await assert.rejects(
    f.store.writeRunArtifact(
      f.created.lease,
      `.recovery-failure-${randomUUID()}.json`,
      source,
    ),
    { code: "ERR_UNSAFE_RUN_ARTIFACT_PATH" },
  );
});

test("correlated recovery sidecars retain validated ownership evidence, strict versions and legacy absence", async (t) => {
  const f = await fixture(t);
  const diagnostic = createOwnershipDiagnostic("adapter-resource-custody");
  const code = "ERR_EXECUTION_RESOURCE_UNVERIFIABLE";
  const stage = "resource-recovery";
  const input = { ...failure(code), stage };
  input.error.ownershipDiagnostic = diagnostic;
  const recorded = await f.child.recordRecoveryFailure(
    f.runId,
    f.dispatch,
    input,
  );
  assert.equal(recorded.schemaVersion, 2);
  const reader = createRunStore(f.childOptions);
  assert.deepEqual(
    (await reader.readRecoveryFailure(f.runId, { ...f.dispatch, owner }))
      .ownershipDiagnostic,
    diagnostic,
  );
  const source = await readFile(f.failurePath(), "utf8");
  assert.ok(Buffer.byteLength(source) <= 4_096);
  assert.deepEqual(
    await f.child.recordRecoveryFailure(f.runId, f.dispatch, input),
    recorded,
  );
  assert.equal(
    await reader.readRecoveryFailure(f.runId, {
      ...f.dispatch,
      owner: { ...owner, pid: 303 },
    }),
    null,
  );
  for (const patch of [
    { schemaVersion: 3 },
    { ownershipDiagnostic: { ...diagnostic, raw: "discarded" } },
    { ownershipDiagnostic: undefined },
  ]) {
    await writeFile(f.failurePath(), JSON.stringify({ ...recorded, ...patch }));
    await assert.rejects(
      reader.readRecoveryFailure(f.runId, { ...f.dispatch, owner }),
      { code: "ERR_INVALID_RECOVERY_FAILURE" },
    );
  }
  const { ownershipDiagnostic: _diagnostic, ...legacy } = recorded;
  legacy.schemaVersion = 1;
  await writeFile(f.failurePath(), JSON.stringify(legacy));
  const historical = await reader.readRecoveryFailure(f.runId, {
    ...f.dispatch,
    owner,
  });
  assert.deepEqual(historical, legacy);
  const generic = "Execution resource ownership could not be verified.";
  assert.equal(legacy.explanation, generic);
  assert.equal(recorded.explanation, generic);
  assert.equal(
    recoveryFailureDetails(historical.stage, historical).explanation,
    generic,
  );
  await f.child.recordRecoveryFailure(f.runId, f.dispatch, {
    ...failure(code),
    stage,
  });
  assert.deepEqual(JSON.parse(await readFile(f.failurePath(), "utf8")), legacy);

  const cold = createOwnershipDiagnostic("codex-cold-scratch-custody");
  const specialized =
    "Codex writable-attempt scratch remains held because live custody is unavailable.";
  const cases = [
    { stage, code, ownershipDiagnostic: cold, explanation: specialized },
    {
      stage: "process-recovery",
      code,
      ownershipDiagnostic: cold,
      explanation: generic,
    },
    {
      stage,
      code: "ERR_EXECUTION_PROCESS_ACTIVE",
      ownershipDiagnostic: cold,
      explanation: "An execution process remains active.",
    },
    { stage, code, ownershipDiagnostic: diagnostic, explanation: generic },
    {
      stage,
      code,
      ownershipDiagnostic: { ...cold, raw: "private" },
      explanation: generic,
    },
  ];
  for (const { stage, code, ownershipDiagnostic, explanation } of cases) {
    const projected = recoveryFailureDetails(stage, {
      code,
      ownershipDiagnostic,
    });
    assert.equal(projected.explanation, explanation);
    await writeFile(
      f.failurePath(),
      JSON.stringify({
        ...recorded,
        ...projected,
        explanation: explanation === specialized ? generic : specialized,
      }),
    );
    await assert.rejects(
      reader.readRecoveryFailure(f.runId, { ...f.dispatch, owner }),
      { code: "ERR_INVALID_RECOVERY_FAILURE" },
    );
  }
});

test("only the admitted dispatch can acknowledge certified settlement", async (t) => {
  const f = await fixture(t);
  const hooks = {
    hasPendingCertificate: (state) => state.pipelineState?.marker === "pending",
  };
  const store = createRunStore({ ...f.childOptions, processId: 101, ...hooks });
  const { state, lease } = await store.createRun({
    pipelineId: "plan-authoring",
    pipelineStateVersion: 1,
    projectPath: f.created.state.projectPath,
    taskPath: f.created.state.taskPath,
    roles: { planner: { backend: "codex", model: null } },
  });
  t.after(() => lease.release().catch(() => {}));
  const runId = state.runId;
  const activity = {
    actor: "runner",
    phase: "runtime",
    kind: "synthetic",
    message: "Synthetic checkpoint.",
  };
  const pending = await store.transitionRun(
    lease,
    { pipelineState: { marker: "pending" } },
    { activity },
  );
  const scenario = async (dispatch, steps) => {
    await store.recordRecoveryDispatch(lease, dispatch);
    for (const step of steps) await step(dispatch);
    return store.inspectRecoveryDispatch(runId, dispatch);
  };
  const settle = (dispatch = null) =>
    store.settleCheckpoint(
      lease,
      () => ({ patch: { pipelineState: { marker: "settled" } }, activity }),
      { dispatch },
    );

  const first = { id: randomUUID(), expectedRevision: pending.revision };
  assert.deepEqual(await scenario(first, []), {
    started: true,
    ready: false,
    retryable: true,
  });
  // Settlement by an unrelated owner never proves this dispatch's readiness.
  const independentlySettled = await settle();
  assert.deepEqual(await store.inspectRecoveryDispatch(runId, first), {
    started: true,
    ready: false,
    retryable: false,
  });

  // Only the admitted owner's publication proves readiness.
  const restored = await store.transitionRun(
    lease,
    { pipelineState: { marker: "pending" } },
    { activity },
  );
  const second = { id: randomUUID(), expectedRevision: restored.revision };
  const readied = await scenario(second, [
    async (dispatch) => {
      await assert.rejects(
        store.recordRecoveryDispatch(lease, dispatch, true),
        {
          code: "ERR_RUN_REVISION_CHANGED",
        },
      );
      await assert.rejects(
        store.transitionRun(
          lease,
          { pipelineState: { marker: "settled" } },
          { activity: certifiedDispatchActivity(dispatch) },
        ),
        { code: "ERR_INVALID_PUBLIC_ACTIVITY" },
      );
      await settle(dispatch);
    },
  ]);
  assert.deepEqual(readied, { started: true, ready: true, retryable: false });
  const before = await store.loadRun(runId);
  assert.deepEqual(
    await store.recordRecoveryDispatch(lease, second, true),
    before,
  );
  assert.equal(before.pipelineState.marker, "settled");
  assert.deepEqual(await store.inspectRecoveryDispatch(runId, second), readied);

  // An unrelated transition is not recovery preparation.
  const again = await store.transitionRun(
    lease,
    { pipelineState: { marker: "pending" } },
    { activity },
  );
  const third = { id: randomUUID(), expectedRevision: again.revision };
  assert.deepEqual(
    await scenario(third, [
      () =>
        store.transitionRun(
          lease,
          { pipelineState: { marker: "pending", extra: true } },
          { activity },
        ),
    ]),
    { started: true, ready: false, retryable: false },
  );

  // The replacement credits the first dispatch for a CLI settlement while
  // preserving every event state captured by the receipt reader.
  const path = join(await store.getRunDirectory(runId), "events.jsonl");
  const journal = await readFile(path, "utf8");
  const lines = journal.split("\n");
  const index = independentlySettled.revision - 1;
  const event = JSON.parse(lines[index]);
  lines[index] = JSON.stringify({
    ...event,
    activity: certifiedDispatchActivity(first),
  });
  let modified = false;
  await publishDuringStreams(t, path, [3], async () => {
    modified = true;
    await writeFile(path, lines.join("\n"));
  });
  try {
    await assert.rejects(store.inspectRecoveryDispatch(runId, first), {
      code: "ERR_INVALID_EVENT_LOG",
    });
    assert.equal(modified, true);
  } finally {
    await writeFile(path, journal);
  }
});

test("certified publication readback retains predecessor and published bytes", async (t) => {
  const f = await fixture(t);
  for (const changedLine of [null, 0, 2]) {
    let path;
    let interrupt = false;
    const lost = new Error("Publication acknowledgement lost.");
    const store = createRunStore({
      ...f.childOptions,
      processId: 101,
      hasPendingCertificate: (run) => run.pipelineState?.pending === true,
      async onTransitionBoundary(boundary) {
        if (!interrupt || boundary !== "event-appended") return;
        if (changedLine !== null) {
          const lines = (await readFile(path, "utf8")).split("\n");
          lines[changedLine] += " ";
          await writeFile(path, lines.join("\n"));
        }
        throw lost;
      },
    });
    const { directoryPath, lease } = await store.createRun({
      pipelineId: "plan-authoring",
      pipelineStateVersion: 1,
      projectPath: f.created.state.projectPath,
      taskPath: f.created.state.taskPath,
      roles: { planner: { backend: "codex", model: null } },
    });
    path = join(directoryPath, "events.jsonl");
    try {
      await store.transitionRun(lease, { pipelineState: { pending: true } });
      interrupt = true;
      const settlement = store.settleCheckpoint(lease, () => ({
        patch: { pipelineState: { pending: false } },
        activity: {
          actor: "runner",
          phase: "runtime",
          kind: "settled",
          message: "Settled.",
        },
      }));
      if (changedLine === null) {
        assert.equal((await settlement).pipelineState.pending, false);
      } else {
        await assert.rejects(settlement, { code: "ERR_INVALID_EVENT_LOG" });
      }
    } finally {
      await lease.release();
    }
  }
});

test("readable certified settlement requires journal file and directory synchronization", async (t) => {
  const f = await fixture(t);
  const store = createRunStore({
    ...f.childOptions,
    processId: 101,
    hasPendingCertificate: (run) => run.pipelineState?.pending === true,
  });
  for (const failDirectory of [false, true]) {
    const { state, directoryPath, lease } = await store.createRun({
      pipelineId: "plan-authoring",
      pipelineStateVersion: 1,
      projectPath: f.created.state.projectPath,
      taskPath: f.created.state.taskPath,
      roles: { planner: { backend: "codex", model: null } },
    });
    const path = join(directoryPath, "events.jsonl");
    const handle = await open(path, "r");
    const prototype = Object.getPrototypeOf(handle);
    const sync = prototype.sync;
    await handle.close();
    const failure = Object.assign(new Error("Journal sync failed."), {
      code: "EIO",
    });
    try {
      const pending = await store.transitionRun(lease, {
        pipelineState: { pending: true },
      });
      const dispatch = { id: randomUUID(), expectedRevision: pending.revision };
      await store.recordRecoveryDispatch(lease, dispatch);
      const mocked = t.mock.method(prototype, "sync", async function () {
        if (
          (await realpath(`/proc/self/fd/${this.fd}`)) ===
            (failDirectory ? directoryPath : path) &&
          (await readFile(path, "utf8")).includes(
            certifiedDispatchActivity(dispatch).message,
          )
        )
          throw failure;
        return sync.call(this);
      });
      try {
        await assert.rejects(
          store.settleCheckpoint(
            lease,
            () => ({ patch: { pipelineState: { pending: false } } }),
            { dispatch },
          ),
          (error) => error === failure,
        );
        assert.ok(
          (await readFile(path, "utf8")).includes(
            certifiedDispatchActivity(dispatch).message,
          ),
        );
        await assert.rejects(
          store.inspectRecoveryDispatch(state.runId, dispatch),
          (error) => error === failure,
        );
      } finally {
        mocked.mock.restore();
      }
      assert.equal(
        (await store.inspectRecoveryDispatch(state.runId, dispatch)).ready,
        true,
      );
    } finally {
      await lease.release();
    }
  }
});

test("cold certified settlement synchronizes its predecessor before journal rollover", async (t) => {
  const f = await fixture(t);
  const options = {
    ...f.childOptions,
    processId: 101,
    hasPendingCertificate: (run) => run.pipelineState?.pending === true,
  };
  const store = createRunStore(options);
  const { state, directoryPath, lease } = await store.createRun({
    pipelineId: "plan-authoring",
    pipelineStateVersion: 1,
    projectPath: f.created.state.projectPath,
    taskPath: f.created.state.taskPath,
    roles: { planner: { backend: "codex", model: null } },
  });
  const previous = join(directoryPath, "events.jsonl");
  const rotated = join(directoryPath, "events-000001.jsonl");
  const handle = await open(previous, "r");
  const prototype = Object.getPrototypeOf(handle);
  const sync = prototype.sync;
  await handle.close();
  const failure = Object.assign(new Error("Predecessor sync failed."), {
    code: "EIO",
  });
  const certification = {
    actor: "runner",
    phase: "runtime",
    kind: "certified",
    message: "Synthetic certification.",
  };
  let allowSync = false;
  let predecessorSynced = false;
  const fault = t.mock.method(prototype, "sync", async function () {
    const path = await realpath(`/proc/self/fd/${this.fd}`);
    if (
      path === previous &&
      (await readFile(previous, "utf8")).includes(certification.message)
    ) {
      if (!allowSync) throw failure;
      await sync.call(this);
      predecessorSynced = true;
      return;
    }
    if (path.startsWith(join(directoryPath, ".events-000001.jsonl.")))
      assert.equal(predecessorSynced, true);
    await sync.call(this);
  });
  let coldLease;
  try {
    await store.startAgentTurn(
      lease,
      { role: "planner", phase: "confirm" },
      {
        activity: {
          actor: "planner",
          phase: "confirm",
          kind: "turn-started",
          message: "Synthetic confirmation started.",
        },
      },
    );
    await assert.rejects(
      store.recordInventoryChangeCertificate(
        lease,
        () => ({ pipelineState: { pending: true } }),
        { activity: certification, validate() {} },
      ),
      (error) => error === failure,
    );
    await lease.release();
    const cold = createRunStore(options);
    coldLease = await cold.acquireRunLease(state.runId);
    const pending = await cold.loadRun(state.runId);
    assert.equal(pending.pipelineState.pending, true);
    const byteLength = Buffer.byteLength;
    // Force the production rollover branch without a 64 MiB history fixture.
    const rollover = t.mock.method(Buffer, "byteLength", (value, ...args) =>
      typeof value === "string" &&
      value.startsWith('{"schemaVersion":') &&
      value.includes('"message":"Synthetic settlement."')
        ? 64 * 1024 * 1024 - 1
        : byteLength(value, ...args),
    );
    const settle = () =>
      cold.settleCheckpoint(coldLease, () => ({
        patch: { pipelineState: { pending: false } },
        activity: {
          ...certification,
          kind: "settled",
          message: "Synthetic settlement.",
        },
      }));
    try {
      await assert.rejects(settle(), (error) => error === failure);
      await assert.rejects(lstat(rotated), { code: "ENOENT" });
      assert.deepEqual(await cold.loadRun(state.runId), pending);

      allowSync = true;
      const settled = await settle();
      assert.equal(predecessorSynced, true);
      assert.equal(
        JSON.parse(await readFile(rotated, "utf8")).revision,
        settled.revision,
      );
      assert.deepEqual(
        await createRunStore(options).loadRun(state.runId),
        settled,
      );
    } finally {
      rollover.mock.restore();
    }
  } finally {
    fault.mock.restore();
    await coldLease?.release();
    await lease.release();
  }
});
