import assert from "node:assert/strict";
import test from "node:test";

import { planExecutionPipeline } from "@agent-runner/plan-execution";

import {
  ADAPTER_FAILURE_CLASS,
  AgentBoundaryError,
  PROVIDER_REGISTRY,
} from "../src/agents/index.js";
import { createOwnershipDiagnostic } from "../src/platform/index.js";
import { runObservedAttempt } from "../src/runner/observations.js";
import { createInactivityCoordinator } from "../src/runner/inactivity.js";
import { roleAdapters } from "../src/runner/roles.js";
import { createStopMonitor } from "../src/runner/stops.js";
import { observationActivity, RunStoreError } from "../src/state/index.js";
import {
  createFixture as createClaudeFixture,
  PROJECT_PATH,
  turnCalls,
} from "./agents/claude-fixture.js";

const missing = {
  attempt: 1,
  turn: 1,
  kind: "primary",
  outcome: "incomplete",
  accounting: "missing",
  last: null,
  cumulative: null,
  cumulativeScope: "thread",
  inputIncludesCached: true,
  outputIncludesReasoning: true,
  contextCapacity: null,
  commandCompletions: 0,
  compactions: 0,
  factsIncomplete: false,
};
function fixture() {
  const writes = [];
  const starts = [];
  return {
    writes,
    starts,
    lease: {},
    role: "worker",
    checkpoint: "implement:workspace-write:1",
    runStore: {
      async startObservationAttempt(lease, selected, measurements) {
        starts.push(measurements);
        return {
          revision: 3,
          roles: { worker: { backend: "codex" } },
          observations: {
            attempts: [
              {
                id: 3,
                ...selected,
                status: "active",
                accounting: "incomplete",
                incomplete: false,
                observations: [],
                measurements,
              },
            ],
          },
        };
      },
      async recordObservationBatch(lease, identity, records, options) {
        writes.push({ identity, records, options });
      },
    },
  };
}

test("records a native loss only for an opted-in actual writable request", async () => {
  const failure = {
    failureClass: "app_server_stdin_fault",
    checkpoint: "turn",
    outcome: "ambiguous",
    effect: "possible",
    retry: "terminal",
  };
  for (const [access, optedIn, record, expected] of [
    ["workspace-write", true, failure, true],
    ["workspace-write", false, failure, false],
    ["read-only", true, failure, false],
    ["workspace-write", true, { ...failure, outcome: "rejected" }, false],
    ["workspace-write", true, { ...failure, checkpoint: "commit" }, false],
    [
      "workspace-write",
      true,
      { ...failure, failureClass: "operation_remote_write" },
      false,
    ],
  ]) {
    const f = fixture();
    const cause = new AgentBoundaryError(
      { code: "ERR_CODEX_TURN_INTERRUPTED" },
      { ...record, processOutcome: { exitCode: 23 } },
    );
    const held = [];
    await assert.rejects(
      runObservedAttempt({
        ...f,
        request: { access },
        operation() {
          throw cause;
        },
        ...(optedIn
          ? {
              writableLoss: {
                checkpoint: f.checkpoint,
                turnStartRevision: 2,
                hold: (...args) => held.push(args),
              },
            }
          : {}),
      }),
      (error) => error === cause,
    );
    const { status, writableTurnLoss } = f.writes[0].options;
    assert.equal(status, "failed");
    if (expected) {
      assert.deepEqual(writableTurnLoss, {
        attemptId: 3,
        turnStartRevision: 2,
        role: f.role,
        access,
        checkpoint: f.checkpoint,
        failure,
      });
      assert.deepEqual(held, [[cause, writableTurnLoss]]);
    } else {
      assert.equal(writableTurnLoss, undefined);
      assert.deepEqual(held, []);
    }
  }
});

test("a retired native attempt makes its bound proof available before scratch settlement", async () => {
  const f = fixture();
  const cause = new AgentBoundaryError(
    { code: "ERR_CODEX_TURN_INTERRUPTED" },
    {
      failureClass: "app_server_stdin_fault",
      checkpoint: "turn",
      outcome: "ambiguous",
      effect: "possible",
      retry: "terminal",
    },
  );
  let held;
  let disarmed = false;
  await assert.rejects(
    runObservedAttempt({
      ...f,
      request: {
        access: "workspace-write",
        onNativeAttemptSettled(ordinal) {
          assert.equal(ordinal, 1);
          disarmed = true;
        },
      },
      writableLoss: {
        checkpoint: f.checkpoint,
        turnStartRevision: 2,
        hold(_cause, proof) {
          held = proof;
        },
      },
      async operation(request) {
        await request.onNativeAttemptSettled(1, cause);
        assert.equal(disarmed, true);
        assert.equal(f.writes.length, 0);
        assert.deepEqual(held, {
          attemptId: 3,
          turnStartRevision: 2,
          role: f.role,
          access: "workspace-write",
          checkpoint: f.checkpoint,
          failure: cause.failure,
        });
        throw cause;
      },
    }),
    (failure) => failure === cause,
  );
  assert.deepEqual(f.writes[0].options.writableTurnLoss, held);
});

test("observations coalesce until fallback and terminal boundaries, reject payloads, and ignore late callbacks", async () => {
  const f = fixture();
  let stale;
  let fallback = 0;
  const result = await runObservedAttempt({
    ...f,
    request: {
      onFreshSession: async () => {
        fallback++;
        return true;
      },
    },
    operation: async ({ onObservation, onFreshSession }) => {
      stale = onObservation;
      for (let index = 0; index < 100; index++) onObservation(missing);
      onObservation({ ...missing, raw: "private payload" });
      assert.equal(f.writes.length, 0);
      assert.equal(await onFreshSession(), true);
      assert.equal(f.writes.length, 1);
      onObservation({ ...missing, attempt: 2, kind: "recovery" });
      return "response";
    },
  });
  assert.equal(result, "response");
  assert.equal(fallback, 1);
  assert.equal(f.writes.length, 2);
  assert.deepEqual(f.writes[1].identity, {
    id: 3,
    role: f.role,
    checkpoint: f.checkpoint,
  });
  assert.equal(f.writes[0].records.length, 1);
  assert.equal(f.writes[1].records.length, 2);
  assert.deepEqual(f.writes[1].options, {
    status: "completed",
    incomplete: true,
    resultBytes: null,
    structuredResultBytes: null,
  });
  stale({ ...missing, turn: 2 });
  assert.equal(f.writes.length, 2);
  assert.ok(!JSON.stringify(f.writes).includes("private payload"));
});

test("runner measures supplied UTF-8 payloads without retaining content or inventing referenced-file reads", async () => {
  const f = fixture();
  const schema = { type: "object", description: "Résumé" };
  const structured = { summary: "✓" };
  await runObservedAttempt({
    ...f,
    request: {
      prompt: "Résumé; inspect a referenced file.",
      recoveryPrompt: "Full supplied context ✓",
      schema,
      session: { id: "private-native-id", mode: "continue" },
    },
    operation: async ({ onObservation, onFreshSession }) => {
      onObservation({ ...missing, outcome: "failed" });
      await onFreshSession();
      onObservation({ ...missing, turn: 2, kind: "compaction" });
      onObservation({ ...missing, attempt: 2, kind: "recovery" });
      return { output: "✓ output", structured, sessionId: "private-native-id" };
    },
  });
  assert.deepEqual(f.starts, [
    {
      promptBytes: Buffer.byteLength("Résumé; inspect a referenced file."),
      recoveryPromptBytes: Buffer.byteLength("Full supplied context ✓"),
      schemaBytes: Buffer.byteLength(JSON.stringify(schema)),
      resultBytes: null,
      structuredResultBytes: null,
      referencedFileCount: null,
      referencedFileBytes: null,
    },
  ]);
  assert.equal(f.writes[1].options.resultBytes, Buffer.byteLength("✓ output"));
  assert.equal(
    f.writes[1].options.structuredResultBytes,
    Buffer.byteLength(JSON.stringify(structured)),
  );
  assert.deepEqual(
    f.writes[1].records.map(({ attempt, turn, kind }) => [attempt, turn, kind]),
    [
      [1, 1, "primary"],
      [1, 2, "compaction"],
      [2, 1, "recovery"],
    ],
  );
  assert.doesNotMatch(
    JSON.stringify([f.starts, f.writes]),
    /Résumé|supplied context|native-id|✓ output/u,
  );
});

test("terminal evidence flushes on failure and interruption while persistence errors preserve failure precedence", async () => {
  for (const aborted of [false, true]) {
    const f = fixture(),
      controller = new AbortController();
    const failure = Object.assign(new Error("established safety failure"), {
      code: "ERR_EXECUTION_OWNERSHIP",
      ownershipDiagnostic: createOwnershipDiagnostic(
        "parent-completion-inspection",
        {
          startRequested: true,
          terminationRequested: true,
          ownershipHandedOff: true,
        },
      ),
      effectStarted: true,
    });
    await assert.rejects(
      runObservedAttempt({
        ...f,
        request: { signal: controller.signal },
        operation: async ({ onObservation }) => {
          onObservation(missing);
          if (aborted) controller.abort(failure);
          throw failure;
        },
      }),
      (cause) => cause === failure,
    );
    assert.equal(
      f.writes[0].options.status,
      aborted ? "interrupted" : "failed",
    );
    assert.deepEqual(f.writes[0].records, [missing]);
    assert.deepEqual(
      f.writes[0].options.ownershipDiagnostic,
      failure.ownershipDiagnostic,
    );
    f.runStore.recordObservationBatch = async () => {
      throw new Error("private storage diagnostic");
    };
    if (aborted) {
      await assert.rejects(
        runObservedAttempt({
          ...f,
          request: { signal: controller.signal },
          operation: async () => "late response",
        }),
        (cause) => cause === failure,
      );
    }
    await assert.rejects(
      runObservedAttempt({
        ...f,
        request: {},
        operation: async () => {
          throw failure;
        },
      }),
      (cause) => cause === failure,
    );
    await assert.rejects(
      runObservedAttempt({
        ...f,
        request: {},
        operation: async () => "response",
      }),
      {
        code: "ERR_OBSERVATION_PERSISTENCE",
        message: "Attempt observations could not be persisted.",
      },
    );
  }
});

const exit125 = Object.freeze({
  result: "exit_125",
  stages: ["mount_tmp_open"],
  otherOutput: true,
});

// A store that certifies each batch append, as the journal does, before an
// optional later failure.
function observe(operation, { store = {}, ...options } = {}) {
  const f = fixture();
  const { fail, readback, retired = false } = store;
  const appended = [];
  f.runStore.recordObservationBatch = async (...args) => {
    const [, identity, records, opts] = args;
    f.writes.push({ identity, records, options: opts });
    const revision = 3 + f.writes.length;
    const run = {
      revision: retired ? 3 : revision,
      updatedAt: new Date(revision * 1000).toISOString(),
      observations: {
        attempts: [
          {
            id: 3,
            role: f.role,
            checkpoint: f.checkpoint,
            status: retired ? "interrupted" : opts.status,
            accounting: "incomplete",
            incomplete: false,
            observations: [],
            ...(opts.responseBinding === undefined
              ? {}
              : { responseBinding: opts.responseBinding }),
          },
        ],
      },
    };
    if (retired) return run;
    if (opts.trueCommand !== undefined) {
      const value = {
        activity: observationActivity(
          run.observations.attempts[0],
          opts.trueCommand,
        ),
        revision: run.revision,
        recordedAt: run.updatedAt,
      };
      appended.push(value);
      opts.onActivityAppended(value);
    }
    opts.onBoundCompletion?.(async () => readback?.(run) ?? run);
    if (fail !== undefined) throw fail;
    return run;
  };
  const published = [];
  const events = [];
  const result = runObservedAttempt({
    ...f,
    request: {},
    async persist(write) {
      const value = await write();
      events.push("persisted");
      return value;
    },
    async publish(activity, run) {
      events.push("published");
      published.push({ activity, run });
    },
    operation,
    ...options,
  });
  const summaries = () =>
    published.filter(({ activity }) =>
      activity.message.includes("true command"),
    );
  return { f, appended, published, events, summaries, result };
}

test("true-command receipts bind first-record-wins and summarize only terminal flushes", async () => {
  const succeeded = { result: "succeeded", stages: [], otherOutput: false };
  for (const [label, report, expected] of [
    ["no sidecar", (on) => on(missing), undefined],
    ["null receipt", (on) => on(missing, { trueCommandReceipt: null }), "none"],
    [
      "duplicate supplies a receipt",
      (on) => {
        on(missing);
        on(missing, { trueCommandReceipt: exit125 });
      },
      undefined,
    ],
    [
      "rejected record",
      (on) =>
        on({ ...missing, raw: "private" }, { trueCommandReceipt: exit125 }),
      undefined,
    ],
    [
      "invalid sidecar",
      (on) => on(missing, { trueCommandReceipt: exit125, extra: true }),
      "inconclusive",
    ],
    [
      "sparse stages",
      (on) =>
        on(missing, {
          trueCommandReceipt: { ...exit125, stages: new Array(1) },
        }),
      "inconclusive",
    ],
    [
      "one receipt",
      (on) => {
        on(missing, { trueCommandReceipt: exit125 });
        on({ ...missing, turn: 2 }, { trueCommandReceipt: null });
      },
      "exit_125 stages mount_tmp_open other output",
    ],
    [
      "two receipts",
      (on) => {
        on(missing, { trueCommandReceipt: exit125 });
        on(
          { ...missing, attempt: 2, kind: "recovery" },
          { trueCommandReceipt: succeeded },
        );
      },
      "inconclusive",
    ],
  ]) {
    const { f, published, result } = observe(
      async ({ onObservation, onFreshSession }) => {
        report(onObservation);
        await onFreshSession();
        return "response";
      },
    );
    assert.equal(await result, "response", label);
    const [active, terminal] = f.writes;
    assert.equal("trueCommand" in active.options, false, label);
    assert.equal(
      "trueCommand" in terminal.options,
      expected !== undefined,
      label,
    );
    assert.equal(terminal.options.trueCommand, expected, label);
    assert.doesNotMatch(
      JSON.stringify(f.writes.map(({ records }) => records)),
      /trueCommandReceipt|exit_125|private/u,
      label,
    );
    assert.deepEqual(
      published.map(({ activity }) =>
        activity.message.includes("true command"),
      ),
      [false, false, expected !== undefined],
      label,
    );
  }
});

test("the certified summary publishes once after persistence and a consumer failure cannot rewrite it", async () => {
  const observed = observe(async ({ onObservation }) => {
    onObservation(missing, { trueCommandReceipt: exit125 });
    return "response";
  });
  assert.equal(await observed.result, "response");
  assert.deepEqual(observed.events, [
    "persisted",
    "published",
    "persisted",
    "published",
  ]);
  const [summary] = observed.summaries();
  assert.equal(observed.summaries().length, 1);
  assert.equal(summary.activity, observed.appended[0].activity);
  assert.equal(summary.activity.kind, "completed");
  assert.equal(summary.run.revision, observed.appended[0].revision);
  assert.equal(summary.run.updatedAt, observed.appended[0].recordedAt);

  const failing = observe(
    async ({ onObservation }) => {
      onObservation(missing, { trueCommandReceipt: null });
      return "response";
    },
    {
      async publish(activity) {
        if (activity.kind === "completed")
          throw new Error("private consumer failure");
      },
    },
  );
  await assert.rejects(failing.result, {
    code: "ERR_OBSERVATION_PERSISTENCE",
  });
  assert.equal(failing.f.writes.length, 1);
  assert.equal(failing.appended.length, 1);
});

test("an attempt already retired elsewhere appends and publishes no summary", async () => {
  const { f, appended, summaries, result } = observe(
    async ({ onObservation }) => {
      onObservation(missing, { trueCommandReceipt: exit125 });
      return "response";
    },
    { store: { retired: true } },
  );
  assert.equal(await result, "response");
  assert.equal(f.writes.length, 1);
  assert.deepEqual(appended, []);
  assert.deepEqual(summaries(), []);
});

test("a failure after the summary append keeps failure precedence and publishes no summary", async () => {
  const established = new Error("established provider failure");
  for (const [outcome, expected] of [
    [async () => "response", { code: "ERR_OBSERVATION_PERSISTENCE" }],
    [
      async () => {
        throw established;
      },
      (cause) => cause === established,
    ],
  ]) {
    const { appended, summaries, result } = observe(
      async ({ onObservation }) => {
        onObservation(missing, { trueCommandReceipt: exit125 });
        return outcome();
      },
      { store: { fail: new Error("private storage failure") } },
    );
    await assert.rejects(result, expected);
    assert.equal(appended.length, 1);
    assert.deepEqual(summaries(), []);
  }
});

test("a bound-response recovery publishes the captured summary only for its certified snapshot", async () => {
  const binding = {
    turnStartRevision: 2,
    attemptId: 3,
    digest: "a".repeat(64),
  };
  for (const shift of [0, 1]) {
    const { appended, summaries, result } = observe(
      async ({ onObservation }) => {
        onObservation(missing, { trueCommandReceipt: null });
        return { output: "done" };
      },
      {
        store: {
          fail: new Error("private storage failure"),
          readback: (run) => ({ ...run, revision: run.revision + shift }),
        },
        bindResponse: async () => binding,
      },
    );
    assert.deepEqual((await result).responseBinding, binding);
    assert.equal(appended.length, 1);
    const published = summaries();
    if (shift === 0) {
      assert.equal(published.length, 1);
      assert.equal(published[0].activity, appended[0].activity);
      assert.equal(published[0].run.revision, appended[0].revision);
      assert.equal(published[0].run.updatedAt, appended[0].recordedAt);
    } else {
      assert.deepEqual(published, []);
    }
  }
});

test("observation persistence serializes with operator stops under the same execution owner", async () => {
  const f = fixture();
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const changed = Promise.withResolvers();
  const aborted = Promise.withResolvers();
  const events = [];
  let current = {
    revision: 1,
    activeTurn: { role: f.role },
    inactivityRecovery: null,
    stopRequest: null,
    providerInactivityTimeoutMs: 1_800_000,
  };
  const start = f.runStore.startObservationAttempt;
  Object.assign(f.runStore, {
    async loadRun() {
      return current;
    },
    async waitForRunChange() {
      return changed.promise;
    },
    async recordStopActivity() {
      events.push("stop");
      return current;
    },
    async startObservationAttempt(...args) {
      entered.resolve();
      await release.promise;
      events.push("started");
      return start(...args);
    },
    async recordObservationBatch(lease, identity, records, options) {
      events.push(options.status);
    },
  });
  const monitor = createStopMonitor({
    ...f,
    runId: "run",
    publish: async () => {},
  });
  const coordinator = createInactivityCoordinator({
    ...f,
    runId: "run",
    monitor,
  });
  await coordinator.before({ role: f.role, checkpoint: f.checkpoint });
  const execution = monitor.invoke((request) => {
    request.signal.addEventListener("abort", () => aborted.resolve(), {
      once: true,
    });
    return coordinator.invoke(
      f.role,
      async ({ signal }) => signal.throwIfAborted(),
      request,
    );
  }, {});
  await entered.promise;
  current = {
    ...current,
    revision: 2,
    stopRequest: { effectiveTiming: "immediate", reconciledRevision: null },
  };
  changed.resolve(current);
  await aborted.promise;
  release.resolve();
  await assert.rejects(execution, { code: "ERR_OPERATOR_STOP_BEFORE_COMMIT" });
  await monitor.close();
  assert.deepEqual(events, ["started", "stop", "interrupted"]);
});

test("a Claude Git preflight refusal settles with its own Runner evidence", async () => {
  // The owned launcher returns the identical refusal even after an accepted
  // expiry stop; settlement publishes only the refusal's own evidence.
  const refusal = new RunStoreError(
    "Execution identity changed before registration.",
    {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
      ownershipDiagnostic: createOwnershipDiagnostic("state-registration"),
    },
  );
  const proof = {
    processIdentity: { bootId: "boot", startTicks: "44" },
    namespaceId: "pid:[1]",
  };
  for (const access of ["read-only", "workspace-write"]) {
    const claude = createClaudeFixture({
      ownedCapacity: null,
      async handle({ call }) {
        if (call.options.ownershipMode !== "claude-git-metadata") return;
        await call.options.onProcess(44, proof, { canRelease: () => true });
        assert.fail("The refused registration must not release the query.");
      },
    });
    const worker = roleAdapters(
      {
        runId: "11111111-1111-4111-8111-111111111111",
        projectPath: PROJECT_PATH,
        pipelineId: planExecutionPipeline.id,
        roles: {
          worker: {
            backend: "claude",
            contextSize: "current",
            effort: "current",
            model: "current",
            profile: "current",
          },
        },
        sessionLineage: { source: null },
      },
      planExecutionPipeline,
      { claude: claude.adapter },
      PROVIDER_REGISTRY,
    ).worker;
    const f = fixture();
    const settled = runObservedAttempt({
      ...f,
      request: {
        access,
        cwd: PROJECT_PATH,
        prompt: "Inspect the repository.",
        async onProcess() {
          throw refusal;
        },
      },
      operation: (request) => worker.run(request),
    });
    if (access === "read-only") {
      await assert.rejects(settled, (cause) => cause === refusal);
    } else {
      await assert.rejects(settled, (cause) => {
        assert.ok(cause instanceof AgentBoundaryError);
        assert.equal(cause.code, "ERR_EXECUTION_PROCESS_UNVERIFIABLE");
        assert.deepEqual(
          cause.ownershipDiagnostic,
          refusal.ownershipDiagnostic,
        );
        assert.deepEqual(cause.failure, {
          failureClass: ADAPTER_FAILURE_CLASS,
          checkpoint: "turn",
          outcome: "rejected",
          effect: "possible",
          retry: "terminal",
        });
        assert.equal(cause.recoverable, false);
        assert.equal(cause.effectStarted, undefined);
        assert.equal(cause.launchRecovery, undefined);
        return true;
      });
    }
    assert.equal(f.writes.length, 1);
    assert.equal(f.writes[0].options.status, "failed");
    assert.deepEqual(
      f.writes[0].options.ownershipDiagnostic,
      refusal.ownershipDiagnostic,
    );
    assert.equal(turnCalls(claude).length, 0);
  }
});
