import assert from "node:assert/strict";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { hostname } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { isDeepStrictEqual } from "node:util";

import {
  createClarificationService,
  createGitService,
  createMcpControlPlane,
  createRunStore,
  createWorkspaceService,
  main,
} from "../../src/index.js";
import {
  CODEX_STORAGE_IDENTITY,
  CodexAdapterError,
  normalizeAdapterFailure,
  STRUCTURED_OUTPUT_FAILURE_CLASS,
} from "../../src/agents/index.js";
import {
  CHECK_AND_FIX_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  IMPLEMENTATION_SCHEMA,
} from "../../pipelines/plan-execution/src/schemas.js";
import {
  appendReadFailure,
  clarificationAppendFixture,
  createExecutionAdapter,
  customExecutionFixture,
  RUNNER_CONFIGURATION,
  runnerFor,
  transcriptHash,
} from "../support/index.js";
import {
  createBackend,
  fixture,
  gitOutput,
  ONE_STEP_PLAN,
  runtime,
} from "./support/index.js";

const nativeLoss = (diagnosticClass = "app_server_unexpected_close") =>
  new CodexAdapterError("Private synthetic provider frame.", {
    code: "ERR_CODEX_TURN_INTERRUPTED",
    diagnosticClass,
    ambiguous: true,
  });

const retainedOverload = () =>
  new CodexAdapterError("Private overload detail.", {
    code: "ERR_CODEX_TURN_FAILED",
    diagnosticClass: "turn_server_overloaded",
    availabilityReason: "temporarily_overloaded",
    recoverable: true,
  });

async function retainedScratchCli(runner, args, expectedExit, expectedError) {
  let output = "";
  let errors = "";
  assert.equal(
    await main(args, {
      runner,
      stdout: {
        write(chunk) {
          output += chunk;
        },
      },
      stderr: {
        write(chunk) {
          errors += chunk;
        },
      },
    }),
    expectedExit,
    errors,
  );
  if (expectedError === undefined) assert.equal(errors, "");
  else assert.match(errors, expectedError);
  return output;
}

async function retainScratch(request, failure) {
  const id = "11111111-1111-4111-8111-111111111111";
  const parent = "/tmp/agent-runner-codex-1000";
  const intent = await request.onResource(
    {
      id,
      hostname: hostname(),
      commandIdentity: CODEX_STORAGE_IDENTITY,
      phase: "allocating",
      path: join(parent, `agent-runner-codex-workspace-${id}`),
      root: { path: parent, device: "1", inode: "2" },
      directory: null,
      children: null,
    },
    { kind: "intent", cleanup: assert.fail },
  );
  await request.onResource(intent, {
    kind: "mkdir",
    canIssue: () => true,
    verify() {},
    initiate() {},
  });
  const resource = await request.onResource(intent, {
    kind: "allocated",
    verify() {},
    directory: { device: "1", inode: "3" },
    children: {
      tmp: { device: "1", inode: "4" },
      cache: { device: "1", inode: "5" },
      runtime: { device: "1", inode: "6" },
    },
  });
  await request.onResource(resource, {
    kind: "clear",
    possibleWriteFailure: failure,
    settle: () => ({
      kind: "retained-without-removal",
      reason: "helper-unavailable",
    }),
  });
}

async function retainedScratchCheckpoint(t, pauseVia) {
  const paths = await fixture(t, { plan: null });
  const content = join(paths.projectPath, "candidate.js");
  await writeFile(content, "export const value = 1;\n");
  const head = await gitOutput(paths.projectPath, ["rev-parse", "HEAD"]);
  const store = createRunStore({ stateRoot: paths.stateRoot });
  const delegate = createBackend("codex");
  const overload = retainedOverload();
  const { code, failure } = normalizeAdapterFailure("codex", overload);
  let writes = 0;
  let retrySchedules = 0;
  let failedPublications = 0;
  let runId;
  let pauseRequest;
  let pauseReceipt;
  async function requestPause() {
    const saved = await store.loadRun(runId);
    assert.equal(saved.executionResource, null);
    assert.deepEqual(await store.loadRetainedScratchFailure(runId), {
      code,
      failure,
    });
    pauseRequest = {
      runId,
      expectedRevision: saved.revision,
      kind: "pause_requested",
      idempotencyKey: "pause-retained-failure",
    };
    pauseReceipt = await store.requestOperatorStop(pauseRequest);
  }
  const warm = runnerFor(
    paths,
    {
      codex: {
        ...delegate,
        async run(request) {
          if (request.access !== "workspace-write")
            return delegate.run(request);
          assert.equal(++writes, 1);
          await writeFile(content, "export const value = 2;\n");
          await retainScratch(request, { code, failure });
          if (pauseVia === "run") {
            [runId] = await readdir(join(paths.stateRoot, "runs"));
            await requestPause();
          }
          throw overload;
        },
      },
    },
    {
      runStore: {
        ...store,
        scheduleAvailabilityRetry() {
          retrySchedules++;
          assert.fail(
            "A possible write cannot schedule an availability retry.",
          );
        },
        transitionRun(lease, patch, options, guard) {
          if (
            pauseVia !== "run" &&
            patch.pipelineState?.workflowState === "FAILED"
          ) {
            failedPublications++;
            throw new Error("Synthetic loss before terminal publication.");
          }
          return store.transitionRun(lease, patch, options, guard);
        },
      },
    },
  );
  let foregroundOutput;
  if (pauseVia === "run") {
    foregroundOutput = await retainedScratchCli(
      warm,
      [
        "run",
        "polishing",
        "--project",
        paths.projectPath,
        "--task",
        paths.taskPath,
      ],
      2,
    );
  } else {
    ({
      run: { runId },
    } = await warm.create({
      pipelineId: "polishing",
      projectPath: paths.projectPath,
      taskPath: paths.taskPath,
    }));
    await assert.rejects(warm.resume({ runId }), {
      code,
      diagnosticClass: failure.failureClass,
      recoverable: false,
    });
    assert.equal(failedPublications, 1);
  }
  assert.equal(retrySchedules, 0);

  const replacement = createRunStore({ stateRoot: paths.stateRoot });
  assert.deepEqual(await replacement.loadRetainedScratchFailure(runId), {
    code,
    failure,
  });
  const before = await replacement.loadRun(runId);
  assert.equal(before.executionResource, null);
  assert.equal(before.availabilityRetry, null);
  const cold = runnerFor(
    paths,
    { codex: { probe: assert.fail, run: assert.fail } },
    { runStore: replacement },
  );
  const blocked = "ERR_RETAINED_SCRATCH_RETRY_BLOCKED";
  const control = createMcpControlPlane({
    runner: cold,
    runStore: replacement,
    launchRun: assert.fail,
  });
  if (pauseVia === "resume") {
    await requestPause();
    const pending = await control.runStatus({ runId });
    assert.equal(pending.stop.state, "applicable");
    assert.equal(pending.retainedScratchFailure.nextAction, "resume-stop");
    foregroundOutput = await retainedScratchCli(
      cold,
      ["resume", "--run", runId],
      2,
    );
  } else if (pauseVia === null) {
    await assert.rejects(cold.resume({ runId }), { code: blocked });
  }
  const status = await control.runStatus({ runId });
  const diagnosis = {
    providerCode: code,
    diagnosticClass: failure.failureClass,
    nextAction: "cancel",
  };
  assert.deepEqual(status.retainedScratchFailure, diagnosis);
  const waited = await control.runWait({
    runId,
    cursor: status.revision,
    timeoutMs: 0,
  });
  assert.equal(waited.timedOut, false);
  assert.equal(waited.revision, status.revision);
  assert.deepEqual(waited.retainedScratchFailure, diagnosis);
  const cancellation = `Cancel the open checkpoint at revision ${status.revision}.`;
  const statusOutput = await retainedScratchCli(
    cold,
    ["status", "--run", runId],
    0,
  );
  assert.ok(statusOutput.includes(cancellation));
  if (pauseVia !== null) {
    for (const output of [foregroundOutput, statusOutput]) {
      assert.match(output, /Pause: operator_paused/u);
      assert.match(output, /Stop settlement: quiescent/u);
      assert.ok(output.includes(`(${code}, ${diagnosis.diagnosticClass})`));
      assert.ok(output.includes(cancellation));
      assert.doesNotMatch(output, /\bresume\b|Private overload detail/iu);
    }
    for (const projection of [status, waited]) {
      assert.equal(projection.status, "WAITING_FOR_USER");
      assert.equal(projection.stop.state, "settled");
      assert.equal(projection.stop.settlement.kind, "quiescent");
      assert.equal(projection.pause.reason, "operator_paused");
      assert.deepEqual(projection.pause.nextActions, []);
      assert.ok(projection.pause.explanation.includes(cancellation));
      assert.doesNotMatch(
        JSON.stringify(projection.pause),
        /\bresume\b|Private overload detail/iu,
      );
    }
    assert.deepEqual(
      await store.requestOperatorStop(pauseRequest),
      pauseReceipt,
    );
    const { pause } = await replacement.loadRun(runId);
    await retainedScratchCli(
      cold,
      [
        "resume",
        "--run",
        runId,
        "--expected-revision",
        String(status.revision),
      ],
      1,
      /ERR_RETAINED_SCRATCH_RETRY_BLOCKED/u,
    );
    const rejected = await replacement.loadRun(runId);
    assert.equal(rejected.revision, status.revision);
    assert.deepEqual(rejected.pause, pause);
  }
  const resume = {
    runId,
    action: null,
    expectedRevision: status.revision,
    idempotencyKey: "resume-retained-failure",
  };
  for (let attempt = 0; attempt < 2; attempt++) {
    await assert.rejects(control.runResume(resume), {
      code: blocked,
      retainedScratchFailure: diagnosis,
    });
  }
  const { idempotencyKey, ...args } = resume;
  const intent = await replacement.readAction({
    key: idempotencyKey,
    tool: "run_resume",
    arguments: args,
  });
  assert.equal(intent.status, "intent");
  assert.equal(intent.context.dispatch, undefined);
  assert.equal((await replacement.loadRun(runId)).revision, status.revision);
  const git = createGitService();
  const workspace = { projectPath: paths.projectPath };
  const fingerprint = await git.contentFingerprint(workspace);
  const stop = detached(cold);
  const stopControl = createMcpControlPlane({
    runner: cold,
    runStore: replacement,
    launchRun: stop.launchRun,
  });
  const cancel = {
    runId,
    expectedRevision: status.revision,
    idempotencyKey: "cancel-retained-failure",
  };
  // Observe durable admission before the detached owner can settle it.
  const accepted =
    pauseVia === "resume"
      ? await replacement.requestOperatorStop({
          ...cancel,
          kind: "cancel_requested",
        })
      : null;
  if (accepted !== null) {
    const pending = await control.runStatus({ runId });
    const pendingWait = await control.runWait({
      runId,
      cursor: pending.revision,
      timeoutMs: 0,
    });
    const reconciliation = `Resume without an action at revision ${pending.revision} to reconcile the pending stop.`;
    assert.equal(pending.revision, accepted.revision);
    assert.equal(pendingWait.timedOut, false);
    for (const projection of [pending, pendingWait]) {
      assert.equal(projection.status, "WAITING_FOR_USER");
      assert.equal(projection.stop.kind, "cancel_requested");
      assert.equal(projection.stop.state, "applicable");
      assert.equal(projection.pause.reason, "operator_paused");
      assert.deepEqual(projection.pause.nextActions, []);
      assert.ok(projection.pause.explanation.includes(reconciliation));
      assert.deepEqual(projection.retainedScratchFailure, {
        ...diagnosis,
        nextAction: "resume-stop",
      });
    }
    const pendingOutput = await retainedScratchCli(
      cold,
      ["status", "--run", runId],
      0,
    );
    assert.ok(pendingOutput.includes(reconciliation));
    assert.doesNotMatch(
      pendingOutput,
      /Retry with: agent-run resume|Cancel the open checkpoint/u,
    );
  }
  let cancelReceipt;
  try {
    cancelReceipt = await stopControl.runCancel(cancel);
  } finally {
    await stop.settle();
  }
  if (accepted !== null) assert.deepEqual(cancelReceipt, accepted);
  assert.deepEqual(await stopControl.runCancel(cancel), cancelReceipt);
  const canceled = await stopControl.runStatus({ runId });
  const canceledWait = await stopControl.runWait({
    runId,
    cursor: canceled.revision,
    timeoutMs: 0,
  });
  assert.equal(canceledWait.timedOut, false);
  for (const projection of [canceled, canceledWait]) {
    assert.equal(projection.status, "CANCELED");
    assert.equal(projection.stop.state, "settled");
    assert.deepEqual(projection.pause.nextActions, []);
    assert.equal(projection.retainedScratchFailure, undefined);
  }
  const canceledOutput = await retainedScratchCli(
    cold,
    ["status", "--run", runId],
    0,
  );
  assert.match(canceledOutput, /Pause: operator_canceled/u);
  assert.doesNotMatch(canceledOutput, /Cancel the open checkpoint/u);
  assert.deepEqual(await replacement.loadRetainedScratchFailure(runId), {
    code,
    failure,
  });
  assert.equal(writes, 1);
  assert.equal(await gitOutput(paths.projectPath, ["rev-parse", "HEAD"]), head);
  assert.equal(await git.contentFingerprint(workspace), fingerprint);
  assert.equal(await readFile(content, "utf8"), "export const value = 2;\n");
}

for (const [pauseVia, checkpoint] of [
  [null, "after restart"],
  ["resume", "after action-free CLI stop recovery"],
  ["run", "during a foreground CLI pause"],
]) {
  test(`polishing preserves a retained post-start overload without a writable retry ${checkpoint}`, (t) =>
    retainedScratchCheckpoint(t, pauseVia));
}

test("terminal plan execution with retained scratch offers no cancellation", async (t) => {
  const paths = await fixture(t);
  const store = createRunStore({ stateRoot: paths.stateRoot });
  const delegate = createExecutionAdapter();
  const overload = retainedOverload();
  const { code, failure } = normalizeAdapterFailure("codex", overload);
  const warm = runnerFor(
    paths,
    {
      codex: {
        ...delegate,
        async run(request) {
          assert.notEqual(request.access, "local-commit");
          if (request.schema !== FINALIZATION_SCHEMA)
            return delegate.run(request);
          assert.equal(request.access, "workspace-write");
          await retainScratch(request, { code, failure });
          throw overload;
        },
      },
    },
    { runStore: store },
  );
  const {
    run: { runId },
  } = await warm.create({
    pipelineId: "plan-execution",
    projectPath: paths.projectPath,
    taskPath: paths.taskPath,
  });
  await assert.rejects(warm.resume({ runId }), {
    code,
    diagnosticClass: failure.failureClass,
    recoverable: false,
  });

  const replacement = createRunStore({ stateRoot: paths.stateRoot });
  const cold = runnerFor(
    paths,
    { codex: { probe: assert.fail, run: assert.fail } },
    { runStore: replacement },
  );
  assert.deepEqual(await replacement.loadRetainedScratchFailure(runId), {
    code,
    failure,
  });
  const control = createMcpControlPlane({
    runner: cold,
    runStore: replacement,
    launchRun: assert.fail,
  });
  const status = await control.runStatus({ runId });
  assert.equal(status.status, "FAILED");
  await assert.rejects(
    control.runCancel({
      runId,
      expectedRevision: status.revision,
      idempotencyKey: "cancel-terminal-retained-failure",
    }),
    { code: "ERR_RUN_TERMINAL" },
  );
  const waited = await control.runWait({
    runId,
    cursor: status.revision,
    timeoutMs: 0,
  });
  assert.equal(waited.timedOut, false);
  assert.equal(waited.revision, status.revision);
  assert.equal(waited.status, "FAILED");
  assert.equal(status.retainedScratchFailure, undefined);
  assert.equal(waited.retainedScratchFailure, undefined);
  const output = await retainedScratchCli(cold, ["status", "--run", runId], 0);
  assert.match(output, /State: FAILED/u);
  assert.doesNotMatch(
    output,
    /Cancel the open checkpoint|Private overload detail/u,
  );
});

test("plan execution restates a retained malformed result read-only after restart", async (t) => {
  const paths = await fixture(t, { plan: ONE_STEP_PLAN });
  const store = createRunStore({ stateRoot: paths.stateRoot });
  const delegate = createExecutionAdapter();
  const malformed = new CodexAdapterError("Malformed synthetic output.", {
    code: "ERR_CODEX_STRUCTURED_OUTPUT",
    failureClass: STRUCTURED_OUTPUT_FAILURE_CLASS,
  });
  const { code, failure } = normalizeAdapterFailure("codex", malformed);
  const lost = new Error("Synthetic loss before restatement reservation.");
  const review = Object.assign(new Error("Fixture ends at candidate review."), {
    code: "ERR_FIXTURE_REVIEW_BOUNDARY",
  });
  let writers = 0;
  let restatements = 0;
  let diagnostics = 0;
  const adapters = {
    codex: {
      ...delegate,
      async run(request) {
        if (
          request.prompt.startsWith(
            "Restate the result of the retired Worker turn",
          )
        ) {
          assert.equal(request.access, "read-only");
          restatements++;
          return {
            sessionId: request.session?.id ?? "restated",
            structured: {
              result: {
                status: "COMPLETED",
                summary: "Retained implementation restated.",
                reason: "",
                question: "",
                options: [],
                whyBlocked: "",
                evidence: [],
              },
            },
          };
        }
        if (restatements !== 0) throw review;
        if (request.access !== "workspace-write") return delegate.run(request);
        assert.equal(++writers, 1);
        await writeFile(
          join(paths.projectPath, "retained.js"),
          "export const value = 2;\n",
        );
        await retainScratch(request, { code, failure });
        throw malformed;
      },
    },
  };
  const warm = runnerFor(paths, adapters, {
    runStore: {
      ...store,
      transitionRun(lease, patch, options, guard) {
        if (
          patch.pipelineState?.writableResult?.diagnostic?.constraint ===
          "provider-structured-output"
        ) {
          diagnostics++;
          throw lost;
        }
        if (writers !== 0 && patch.pipelineState?.workflowState === "FAILED")
          throw lost;
        return store.transitionRun(lease, patch, options, guard);
      },
    },
  });
  const {
    run: { runId },
  } = await warm.create({
    pipelineId: "plan-execution",
    projectPath: paths.projectPath,
    taskPath: paths.taskPath,
  });
  await assert.rejects(warm.resume({ runId }), (cause) => cause === lost);
  assert.equal(diagnostics, 1);
  const replacement = createRunStore({ stateRoot: paths.stateRoot });
  const before = await replacement.loadRun(runId);
  const retained = await replacement.loadRetainedScratchFailure(runId);
  assert.equal(
    retained.restatement,
    before.pipelineState.writableResult.factsFingerprint,
  );
  const lease = await replacement.acquireRunLease(runId);
  try {
    await assert.rejects(
      replacement.startAgentTurn(
        lease,
        { role: "worker", phase: "implement" },
        {
          activity: {
            actor: "worker",
            phase: "implement",
            kind: "turn-started",
            message: "Worker implementation resumed.",
          },
        },
      ),
      { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
    );
  } finally {
    await lease.release();
  }
  const cold = runnerFor(paths, adapters, { runStore: replacement });
  await assert.rejects(cold.resume({ runId }), { code: review.code });
  const after = await replacement.loadRun(runId);
  assert.equal(
    after.pipelineState.workReports.at(-1)?.summary,
    "Retained implementation restated.",
    JSON.stringify(after.pause),
  );
  assert.equal(await replacement.loadRetainedScratchFailure(runId), null);
  assert.equal(restatements, 1);
  assert.equal(writers, 1);
});

test("post-turn safety blockers retire the exact native-loss attempt without replay", async (t) => {
  for (const [kind, blocker] of [
    ["configuration", "project_configuration_changed"],
    ["workspace", "workspace_changed"],
  ]) {
    for (const rejectObservation of [false, true]) {
      await t.test(
        `${kind}, rejected observation: ${rejectObservation}`,
        async (t) => {
          let writes = 0;
          const f = await customExecutionFixture(t, "lazy", {
            durable: true,
            projectConfiguration: { schemaVersion: 1 },
            async beforeTurn({ saved, request }) {
              if (request.access !== "workspace-write") return;
              assert.equal(saved.activeTurn.phase, "implement");
              if (kind === "configuration") {
                await writeFile(
                  saved.projectConfigurationProtection.path,
                  '{"schemaVersion":1,"defaultModel":"changed"}\n',
                );
              } else {
                await writeFile(
                  join(request.cwd, "source.md"),
                  "Changed frozen evidence.\n",
                );
              }
              throw nativeLoss();
            },
            wrapRunStore: (store) => ({
              ...store,
              recordObservationBatch(lease, identity, records, options) {
                if (options.writableTurnLoss !== undefined) {
                  writes++;
                  if (rejectObservation && writes === 1)
                    throw new Error("Initial observation append rejected.");
                }
                return store.recordObservationBatch(
                  lease,
                  identity,
                  records,
                  options,
                );
              },
            }),
          });
          const { run } = await f.run();
          assert.equal(run.pipelineState.workflowState, "WAITING_FOR_USER");
          assert.equal(run.pause.reason, blocker);
          assert.equal(run.activeTurn, null);
          assert.equal(run.pipelineState.writableResult.stage, "invoking");
          assert.equal(writes, rejectObservation ? 2 : 1);
          const { events } = await f.store.loadRunHistory(f.runId);
          const attempt = run.observations.attempts.at(-1);
          const proof = attempt.writableTurnLoss;
          assert.equal(proof.attemptId, attempt.id);
          assert.equal(
            attempt.status,
            rejectObservation ? "interrupted" : "failed",
          );
          assert.equal(
            proof.failure.failureClass,
            "app_server_unexpected_close",
          );
          assert.equal(
            events.find(({ revision }) => revision === proof.turnStartRevision)
              .state.activeTurn.phase,
            "implement",
          );
          assert.deepEqual((await f.run({ cold: true })).run, run);
          assert.equal(
            f.calls.filter(
              ({ request }) => request.access === "workspace-write",
            ).length,
            1,
          );
        },
      );
    }
  }
});

test("directory drift during native-loss reconciliation preserves the attempt and checkpoint", async (t) => {
  for (const stopping of [false, true]) {
    await t.test(stopping ? "operator pause" : "warm failure", async (t) => {
      const workspace = createWorkspaceService();
      let before;
      let checkedAfterTurn = false;
      let reconcilingStop = false;
      let checkedForStop = false;
      let drifted = false;
      let proofWrites = 0;
      const f = await customExecutionFixture(t, "lazy", {
        durable: true,
        async beforeTurn({ saved, request }) {
          if (request.access !== "workspace-write") return;
          assert.equal(before, undefined);
          before = saved;
          if (stopping)
            await f.runner.requestOperatorStop({
              runId: f.runId,
              expectedRevision: saved.revision,
              kind: "pause_requested",
              idempotencyKey: "pause-during-native-loss",
            });
          throw nativeLoss();
        },
        workspace: {
          ...workspace,
          assertUnchanged(request) {
            workspace.assertUnchanged(request);
            if (before !== undefined && request.allowOutputs)
              checkedAfterTurn = true;
          },
          async snapshot(request) {
            if ((stopping ? checkedForStop : checkedAfterTurn) && !drifted) {
              drifted = true;
              await writeFile(
                join(request.inspection.workspacePath, "source.md"),
                "Changed frozen evidence during reconciliation.\n",
              );
            }
            const snapshot = await workspace.snapshot(request);
            if (reconcilingStop) checkedForStop = true;
            return snapshot;
          },
        },
        wrapRunStore: (store) => ({
          ...store,
          async recordStopActivity(lease, activity) {
            const run = await store.recordStopActivity(lease, activity);
            if (activity.kind === "reconciling") reconcilingStop = true;
            return run;
          },
          recordObservationBatch(lease, identity, records, options) {
            if (options.writableTurnLoss !== undefined && ++proofWrites === 1)
              throw new Error("Initial observation append rejected.");
            return store.recordObservationBatch(
              lease,
              identity,
              records,
              options,
            );
          },
        }),
      });

      const { run } = await f.run();
      assert.equal(drifted, true);
      assert.equal(proofWrites, 2);
      assert.equal(run.pipelineState.workflowState, "WAITING_FOR_USER");
      if (stopping) assert.equal(run.pause.reason, "operator_paused");
      const pause = stopping ? run.pause.operatorResume.pause : run.pause;
      assert.equal(pause.reason, "plan_revision_required");
      assert.equal(pause.code, "ERR_WORKSPACE_DRIFT");
      assert.equal(pause.resumeState, undefined);
      assert.equal(run.activeTurn, null);
      assert.deepEqual(
        run.pipelineState.writableResult,
        before.pipelineState.writableResult,
      );
      assert.deepEqual(
        run.pipelineState.repositoryBaseline,
        before.pipelineState.repositoryBaseline,
      );
      assert.deepEqual(run.counters, before.counters);

      const coldStore = createRunStore({ stateRoot: f.store.rootPath });
      const { run: reloaded, events } = await coldStore.loadRunHistory(f.runId);
      assert.deepEqual(reloaded, run);
      const attempt = reloaded.observations.attempts.at(-1);
      assert.equal(attempt.status, "interrupted");
      assert.equal(attempt.writableTurnLoss.attemptId, attempt.id);
      assert.equal(
        attempt.writableTurnLoss.failure.failureClass,
        "app_server_unexpected_close",
      );
      const proofEvent = events.find(
        ({ state }) =>
          state.observations?.attempts.at(-1)?.writableTurnLoss !== undefined,
      );
      assert.deepEqual(proofEvent.state.activeTurn, before.activeTurn);
      assert.ok(proofEvent.revision < run.revision);
    });
  }
});

function deferred() {
  let resolvePromise;
  const promise = new Promise((resolve) => {
    resolvePromise = resolve;
  });
  return { promise, resolve: resolvePromise };
}

async function within(promise, milliseconds, message) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(message)), milliseconds);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function detached(runner) {
  const failures = [];
  const pending = new Set();
  return {
    launchRun(runId, action = null, options = {}) {
      const execution = runner
        .resume({
          runId,
          action,
          dispatch: options.dispatch,
          expectedRuntimeCompatibility: options.expectedRuntimeCompatibility,
          ...(options.stopCheckpointRevision == null
            ? {}
            : { stopCheckpointRevision: options.stopCheckpointRevision }),
        })
        .then(({ run }) =>
          options.onExit?.(
            run.pipelineState.workflowState === "WAITING_FOR_USER" ? 2 : 0,
          ),
        )
        .catch((error) => {
          failures.push(error);
          options.onExit?.(1);
        })
        .finally(() => pending.delete(execution));
      pending.add(execution);
    },
    async settle() {
      while (pending.size > 0) {
        await Promise.all([...pending]);
      }
      if (failures.length > 0) {
        throw failures[0];
      }
    },
  };
}

test("cold clarification append MCP reconstructs and answers one polishing product decision", async (t) => {
  const cleanups = [];
  let pipelineProcess;
  t.after(async () => {
    try {
      await pipelineProcess?.settle();
    } finally {
      for (const cleanup of cleanups) await cleanup();
    }
  });
  const f = await clarificationAppendFixture(
    { after: (cleanup) => cleanups.push(cleanup) },
    "polishing",
    { kind: "product-decision", mode: "independent" },
  );
  const service = createClarificationService({ interactive: false });
  const initial = f.open({
    clarifications: {
      ...service,
      appendProductDecision(options) {
        return service.appendProductDecision({
          ...options,
          async persistAppend(proof) {
            await options.persistAppend(proof);
            throw appendReadFailure();
          },
        });
      },
    },
  });
  const runId = (await initial.runner.create(f.input)).run.runId;
  const interrupted = (await initial.runner.resume({ runId })).run;
  assert.equal(interrupted.pause.reason, "clarification_append_interrupted");
  const intent = interrupted.pipelineState.pendingClarificationAppend;
  const cold = f.open();
  pipelineProcess = detached(cold.runner);
  const control = createMcpControlPlane({
    runner: cold.runner,
    runStore: cold.store,
    launchRun: pipelineProcess.launchRun,
  });
  const resume = {
    runId,
    expectedRevision: interrupted.revision,
    action: null,
    idempotencyKey: "recover-product-decision",
  };
  await control.runResume(resume);
  await pipelineProcess.settle();
  const status = await control.runStatus({ runId });
  assert.equal(status.pendingInput.kind, "product-decision");
  assert.equal(status.pendingInput.questions.length, 1);
  assert.equal(
    status.pendingInput.questions[0].question,
    intent.decision.question,
  );
  const waiting = await cold.store.loadRun(runId);
  assert.equal(waiting.counters.productDecisions, 1);
  assert.equal(waiting.pipelineState.resolutionCorrection, null);
  assert.equal(waiting.pipelineState.pendingClarificationAppend, null);
  assert.equal(transcriptHash(await f.transcript(waiting)), intent.resultHash);
  assert.equal(f.calls.length, 2);

  // Submission and dispatch are real. A controlled unavailable backend stops
  // the next checkpoint after the answer, without another append-producing reply.
  let launches = 0;
  const respond = () => {
    const reopened = f.open({
      adapters: {
        codex: {
          ...createExecutionAdapter(),
          run() {
            throw new CodexAdapterError("Controlled backend unavailability.", {
              code: "ERR_CODEX_UNAVAILABLE",
              recoverable: true,
            });
          },
        },
      },
    });
    return createMcpControlPlane({
      runner: reopened.runner,
      runStore: reopened.store,
      async launchRun(id, action, options) {
        launches++;
        await reopened.runner.resume({
          runId: id,
          action,
          dispatch: options.dispatch,
          expectedRuntimeCompatibility: options.expectedRuntimeCompatibility,
        });
      },
    });
  };
  const answer = {
    runId,
    expectedRevision: status.revision,
    requestId: status.pendingInput.id,
    answers: [
      { questionId: status.pendingInput.questions[0].id, answer: "Behavior A" },
    ],
    idempotencyKey: "answer-product-decision",
  };
  const receipt = await respond().runRespond(answer);
  const answeredBytes = await f.transcript(waiting);
  assert.match(answeredBytes, /Behavior A/u);
  assert.deepEqual(await respond().runRespond(answer), receipt);
  assert.equal(await f.transcript(waiting), answeredBytes);
  assert.equal(launches, 1);
  assert.equal(f.calls.length, 2);
  const submitted = await f.open().store.loadRun(runId);
  assert.equal(submitted.counters.productDecisions, 1);
  assert.equal(submitted.pipelineState.pendingEdit, null);
  assert.equal(submitted.pause.reason, "backend_unavailable");
});

test("continues one detached MCP execution after client replacement", async (t) => {
  const paths = await fixture(t, {
    autoCleanup: false,
    plan: ONE_STEP_PLAN,
  });
  const implementationGate = {
    entered: deferred(),
    release: deferred(),
  };
  const codex = createBackend("codex", {
    failExecutionClarification: true,
    implementationGate,
  });
  const { runner, runStore } = runtime(
    paths,
    { codex },
    { schemaVersion: 1, defaultBackend: "codex" },
  );
  const pipelineProcess = detached(runner);
  t.after(async () => {
    implementationGate.release.resolve();
    try {
      await pipelineProcess.settle();
    } finally {
      await paths.cleanup();
    }
  });

  const control = createMcpControlPlane({
    launchRun: pipelineProcess.launchRun,
    runner,
    runStore,
  });
  const execution = await control.runStart({
    idempotencyKey: "execution-start",
    pipelineId: "plan-execution",
    projectPath: paths.projectPath,
    taskPath: paths.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  await pipelineProcess.settle();
  const paused = await control.runStatus({ runId: execution.runId });
  assert.equal(paused.status, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.resumeState, "CLARIFY");

  const reconnected = createMcpControlPlane({
    launchRun: pipelineProcess.launchRun,
    runner,
    runStore,
  });
  await reconnected.runResume({
    idempotencyKey: "execution-resume",
    runId: execution.runId,
    expectedRevision: paused.revision,
    action: null,
  });
  await within(
    implementationGate.entered.promise,
    30_000,
    "Execution did not reach implementation.",
  );

  const running = await reconnected.runStatus({ runId: execution.runId });
  assert.equal(running.execution.state, "running");
  const bootstrapped = await runStore.loadRun(execution.runId);
  assert.deepEqual(bootstrapped.pipelineState.bootstrapCorrections, []);
  assert.deepEqual(bootstrapped.pipelineState.validationSchedule, {
    commands: ["git diff --check HEAD"],
    steps: [{ step: 1, commandIndexes: [0] }],
  });
  await reconnected.runCancel({
    idempotencyKey: "execution-cancel",
    runId: execution.runId,
    expectedRevision: running.revision,
  });
  implementationGate.release.resolve();
  await pipelineProcess.settle();
  const canceled = await reconnected.runStatus({ runId: execution.runId });
  assert.equal(canceled.status, "CANCELED");
  assert.equal(canceled.completedCommits.length, 0);
});

test("cold MCP projects a terminal read-only authoring loss without a retry", async (t) => {
  const paths = await fixture(t, { plan: null });
  const delegate = createBackend("codex");
  let taskBefore;
  let draftCalls = 0;
  const taskFiles = async () => {
    const files = await readdir(paths.taskPath);
    return Promise.all(
      files
        .sort()
        .map(async (name) => [
          name,
          await readFile(join(paths.taskPath, name), "utf8"),
        ]),
    );
  };
  const adapters = {
    codex: {
      ...delegate,
      async run(request) {
        if (!request.prompt.includes("Write a concise commit-by-commit plan"))
          return delegate.run(request);
        assert.equal(request.access, "read-only");
        draftCalls++;
        taskBefore = await taskFiles();
        throw nativeLoss();
      },
    },
  };
  const configuration = { schemaVersion: 1, defaultBackend: "codex" };
  const initial = runtime(paths, adapters, configuration);
  const {
    run: { runId },
  } = await initial.runner.create({
    pipelineId: "plan-authoring",
    projectPath: paths.projectPath,
    taskPath: paths.taskPath,
  });
  await assert.rejects(initial.runner.resume({ runId, action: null }), {
    code: "ERR_CODEX_TURN_INTERRUPTED",
  });
  const { runner, runStore } = runtime(paths, adapters, configuration);
  const control = createMcpControlPlane({
    runner,
    runStore,
    launchRun: assert.fail,
  });
  const status = await control.runStatus({ runId });
  assert.equal(status.status, "FAILED");
  assert.match(status.pause.explanation, /app_server_unexpected_close/u);
  assert.deepEqual(status.pause.nextActions, []);
  const activity = await control.runActivity({ runId, cursor: 0, limit: 100 });
  assert.ok(
    activity.activities.some(({ message }) =>
      message.includes("app_server_unexpected_close"),
    ),
  );
  assert.doesNotMatch(
    JSON.stringify({ status, activity }),
    /Private synthetic provider frame/u,
  );
  await assert.rejects(
    control.runResume({
      runId,
      action: null,
      idempotencyKey: "retry-draft-loss",
      expectedRevision: status.revision,
    }),
    /resume/iu,
  );
  assert.equal(status.observations.attempts.at(-1).status, "failed");
  assert.equal(draftCalls, 1);
  assert.equal(
    await gitOutput(paths.projectPath, ["status", "--porcelain"]),
    "",
  );
  assert.deepEqual(await taskFiles(), taskBefore);
});

const LOSS_TRUSTED_CONFIGURATION = {
  ...RUNNER_CONFIGURATION,
  trustedCommands: {
    hygiene: {
      command: "git diff --check HEAD",
      executable: "git",
      arguments: ["diff", "--check", "HEAD"],
    },
  },
  pipelines: { "plan-execution": { trustedChecks: ["hygiene"] } },
};

async function writableLossFixture(
  t,
  { phase, fault, unavailable = false, safetyBlocker, protectConfiguration },
) {
  const paths = await fixture(t, { plan: ONE_STEP_PLAN });
  const losesOwner = fault === "reject-both";
  const ownerPid = 41001;
  let ownerAlive = true;
  const ownerFacts = losesOwner
    ? {
        processIdentity: (pid) => ({
          bootId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
          startTicks: String(pid),
        }),
        processIsAlive: (pid) => pid !== ownerPid || ownerAlive,
      }
    : {};
  const store = createRunStore({
    stateRoot: paths.stateRoot,
    ...ownerFacts,
    ...(losesOwner ? { processId: ownerPid } : {}),
  });
  const git = createGitService();
  let projectConfigurationPath;
  if (protectConfiguration) {
    const root = join(paths.projectPath, "LOCAL_ARTIFACTS");
    await mkdir(root, { recursive: true });
    projectConfigurationPath = join(root, "fixture-config.json");
    await writeFile(projectConfigurationPath, '{"schemaVersion":1}\n');
  }
  const delegate = createExecutionAdapter();
  const schemas = {
    implement: IMPLEMENTATION_SCHEMA,
    finalize: FINALIZATION_SCHEMA,
    "check-and-fix": CHECK_AND_FIX_SCHEMA,
    "resolve-findings": FINDING_RESOLUTION_SCHEMA,
  };
  let calls = 0;
  let restatements = 0;
  let observations = 0;
  let rejectedConfirmations = 0;
  let settlements = 0;
  let lostObservationAcks = 0;
  let lostFailedAcks = 0;
  let failedAfterLostAck;
  const activities = [];
  let activitiesAtSettlement;
  let before;
  let postTurnReadFails = false;
  let postTurnReadFailures = 0;
  const interruptedRead = fault === "reject-post-observation-history";
  const interrupted = new Error("Synthetic owner interruption.");
  const losesAcks = fault === "lose-observation-and-failed-acks";
  const adapters = {
    codex: {
      ...delegate,
      async run(request) {
        if (
          phase === "resolve-findings" &&
          request.schema === FINALIZATION_SCHEMA
        ) {
          const response = await delegate.run(request);
          const result = response.structured.result ?? response.structured;
          result.status = "FAIL";
          result.summary = "The fixture check failed.";
          result.checks[0].status = "FAIL";
          result.checks[0].evidence = [
            "The fixture check found a blocking error.",
          ];
          result.issues = [
            {
              id: "F1",
              command: result.checks[0].command,
              problem: "The fixture requires a correction.",
              evidence: result.checks[0].evidence,
            },
          ];
          return response;
        }
        if (
          request.prompt.startsWith(
            "Restate the result of the retired Worker turn",
          )
        ) {
          restatements++;
          assert.equal(request.access, "read-only");
          throw Object.assign(
            new Error("Fixture stops during ordinary restatement."),
            { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
          );
        }
        if (
          request.schema !== schemas[phase] ||
          request.access !== "workspace-write"
        )
          return delegate.run(request);
        calls++;
        assert.equal(calls, 1);
        before = await store.loadRun(runId);
        await writeFile(
          join(paths.projectPath, "retained.js"),
          "export const retained = true;\n",
        );
        if (safetyBlocker === "task_input_changed")
          await writeFile(join(paths.taskPath, "task.md"), "Changed task.\n");
        throw nativeLoss(
          phase === "implement"
            ? "app_server_unexpected_close"
            : "app_server_stdout_fault",
        );
      },
    },
  };
  const warmStore = {
    ...store,
    async loadRun(runId) {
      if (postTurnReadFails) {
        postTurnReadFails = false;
        postTurnReadFailures++;
        throw new Error("Synthetic post-observation state read failure.");
      }
      return store.loadRun(runId);
    },
    async loadRunHistory(runId, options) {
      if (interruptedRead && postTurnReadFailures === 1 && settlements === 0)
        throw interrupted;
      return store.loadRunHistory(runId, options);
    },
    async recordObservationBatch(lease, identity, records, options) {
      if (options.writableTurnLoss === undefined)
        return store.recordObservationBatch(lease, identity, records, options);
      if (losesOwner && options.confirmHeldLoss) {
        rejectedConfirmations++;
        throw interrupted;
      }
      observations++;
      if (losesOwner || (fault === "reject-observation" && observations === 1))
        throw interrupted;
      const next = await store.recordObservationBatch(
        lease,
        identity,
        records,
        options,
      );
      if (fault === "reject-post-observation-read" || interruptedRead)
        postTurnReadFails = true;
      if (losesAcks) {
        lostObservationAcks++;
        throw interrupted;
      }
      return next;
    },
    async transitionRun(lease, patch, options, guard) {
      if (patch.pause?.code !== "ERR_NATIVE_WRITABLE_TURN_LOST")
        return store.transitionRun(lease, patch, options, guard);
      settlements++;
      activitiesAtSettlement ??= activities.length;
      assert.equal(guard.retireTurnObservation, true);
      assert.ok(Number.isSafeInteger(options.expectedRevision));
      if (fault === "interrupt-before-failed" || fault === "reject-both")
        throw interrupted;
      const state = await store.transitionRun(lease, patch, options, guard);
      if (losesAcks) {
        lostFailedAcks++;
        failedAfterLostAck = state;
        throw interrupted;
      }
      return state;
    },
  };
  const trusted = {
    async preflight() {},
    async inspectRequirements() {
      return { status: "READY", blockers: [] };
    },
    execute() {
      assert.fail("This fixture stops before trusted command execution.");
    },
  };
  const configuration = unavailable
    ? LOSS_TRUSTED_CONFIGURATION
    : RUNNER_CONFIGURATION;
  const warm = runnerFor(paths, adapters, {
    activities,
    runStore: warmStore,
    configuration,
    ...(safetyBlocker
      ? {
          git: {
            ...git,
            async inspectHead(options) {
              const head = await git.inspectHead(options);
              return safetyBlocker === "plan_revision_required" && calls > 0
                ? { ...head, head: "a".repeat(40) }
                : head;
            },
            reconcileInterrupted(...args) {
              if (safetyBlocker === "unexpected_remote_configuration_change")
                throw Object.assign(
                  new Error("Fixture remote control drift."),
                  {
                    code: "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED",
                    changes: ["remote-configuration"],
                  },
                );
              return git.reconcileInterrupted(...args);
            },
          },
        }
      : {}),
    ...(unavailable ? { trustedValidation: trusted } : {}),
  });
  const {
    run: { runId },
  } = await warm.create({
    pipelineId: "plan-execution",
    projectPath: paths.projectPath,
    taskPath: paths.taskPath,
    ...(projectConfigurationPath === undefined
      ? {}
      : { projectConfigurationPath }),
    ...(phase === "check-and-fix"
      ? { settingOverrides: { mode: "lazy" } }
      : {}),
  });
  const head = await gitOutput(paths.projectPath, ["rev-parse", "HEAD"]);
  const index = await gitOutput(paths.projectPath, ["ls-files", "--stage"]);
  const execution = warm.resume({ runId, action: null });
  const ownerInterrupted =
    fault === "interrupt-before-failed" || losesOwner || interruptedRead;
  if (ownerInterrupted)
    await assert.rejects(execution, (cause) => cause === interrupted);
  else if (safetyBlocker)
    assert.equal((await execution).run.pause.reason, safetyBlocker);
  else {
    const { run } = await execution;
    assert.equal(run.pipelineState.workflowState, "FAILED");
    if (losesAcks) assert.deepEqual(run, failedAfterLostAck);
  }
  assert.equal(observations, safetyBlocker ? 2 : 1);
  assert.equal(
    postTurnReadFailures,
    Number(fault === "reject-post-observation-read" || interruptedRead),
  );
  assert.equal(
    settlements,
    interruptedRead || safetyBlocker ? 0 : ownerInterrupted ? 2 : 1,
  );
  assert.equal(lostObservationAcks, Number(losesAcks));
  assert.equal(lostFailedAcks, Number(losesAcks));
  const coldStore = createRunStore({
    stateRoot: paths.stateRoot,
    ...ownerFacts,
    ...(losesOwner ? { processId: 41002 } : {}),
  });
  if (losesOwner) {
    assert.ok(rejectedConfirmations > 0);
    await assert.rejects(coldStore.acquireRunLease(runId), {
      code: "ERR_RUN_LEASED",
    });
    assert.equal(
      await coldStore.worktreeIsLeased(paths.projectPath, runId),
      true,
    );
    ownerAlive = false;
  }
  const coldAdapters =
    ownerInterrupted && fault !== "reject-both"
      ? {
          codex: {
            ...adapters.codex,
            probe() {
              assert.fail("Cold recovery of a bound loss cannot probe Codex.");
            },
          },
        }
      : adapters;
  const cold = runnerFor(paths, coldAdapters, {
    runStore: coldStore,
    configuration,
    ...(protectConfiguration
      ? {
          git: {
            ...git,
            reconcileInterrupted() {
              assert.fail(
                "Configuration drift must precede loss reconciliation.",
              );
            },
          },
        }
      : {}),
    ...(unavailable
      ? {
          trustedValidation: {
            ...trusted,
            preflight() {
              throw Object.assign(
                new Error("Fixture trusted execution is unavailable."),
                {
                  code: "ERR_TRUSTED_VALIDATION_ISOLATION_UNAVAILABLE",
                },
              );
            },
          },
        }
      : {}),
  });
  return {
    paths,
    coldStore,
    cold,
    runId,
    head,
    index,
    before,
    projectConfigurationPath,
    activities,
    activitiesAtSettlement,
    lostFailedAcks,
    calls: () => calls,
    restatements: () => restatements,
  };
}

test("input and Git blockers retain the unpublished proof before retiring the lost turn", async (t) => {
  for (const safetyBlocker of [
    "task_input_changed",
    "plan_revision_required",
    "unexpected_remote_configuration_change",
  ]) {
    await t.test(safetyBlocker, async (t) => {
      const { cold, coldStore, runId, calls } = await writableLossFixture(t, {
        phase: "implement",
        fault: "reject-observation",
        safetyBlocker,
      });
      const { run } = await cold.status(runId);
      assert.equal(run.pause.reason, safetyBlocker);
      assert.equal(run.activeTurn, null);
      assert.equal(run.pause.resumeState, undefined);
      const attempt = run.observations.attempts.at(-1);
      assert.equal(attempt.status, "interrupted");
      assert.equal(attempt.writableTurnLoss.attemptId, attempt.id);
      assert.equal(
        attempt.writableTurnLoss.failure.failureClass,
        "app_server_unexpected_close",
      );
      const { events } = await coldStore.loadRunHistory(runId);
      const proofEvent = events.find(
        ({ state }) =>
          state.observations?.attempts.at(-1)?.writableTurnLoss !== undefined,
      );
      assert.equal(proofEvent.state.activeTurn.phase, "implement");
      assert.equal(
        proofEvent.state.pipelineState.writableResult.stage,
        "invoking",
      );
      assert.equal(calls(), 1);
    });
  }
});

test("cold configuration drift takes precedence over a proven loss with or without a pending stop", async (t) => {
  for (const stopping of [false, true]) {
    await t.test(stopping ? "operator pause" : "ordinary resume", async (t) => {
      const { cold, coldStore, runId, projectConfigurationPath, calls } =
        await writableLossFixture(t, {
          phase: "implement",
          fault: "interrupt-before-failed",
          protectConfiguration: true,
        });
      const { run: before, writableTurnLoss } =
        await coldStore.loadRunHistory(runId);
      assert.ok(writableTurnLoss);
      await writeFile(
        projectConfigurationPath,
        '{"schemaVersion":1,"defaultModel":"changed"}\n',
      );
      if (stopping) {
        await coldStore.requestOperatorStop({
          runId,
          expectedRevision: before.revision,
          kind: "pause_requested",
          idempotencyKey: "pause-with-configuration-drift",
        });
      }
      const { run } = await cold.resume({ runId, action: null });
      const pause = stopping ? run.pause.operatorResume.pause : run.pause;
      assert.equal(
        run.pause.reason,
        stopping ? "operator_paused" : "project_configuration_changed",
      );
      assert.equal(pause.code, "ERR_PROJECT_CONFIGURATION_CHANGED");
      assert.equal(run.activeTurn, null);
      assert.equal(run.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.deepEqual(
        run.pipelineState.repositoryBaseline,
        before.pipelineState.repositoryBaseline,
      );
      assert.deepEqual(
        run.pipelineState.writableResult,
        before.pipelineState.writableResult,
      );
      assert.deepEqual(run.counters, before.counters);
      assert.deepEqual(run.observations, before.observations);
      const { events } = await coldStore.loadRunHistory(runId);
      assert.ok(
        events.every(
          ({ state }) => state.pipelineState.workflowState !== "FAILED",
        ),
      );
      assert.equal(calls(), 1);
    });
  }
});

test("configuration drift after settlement retains the native loss checkpoint", async (t) => {
  for (const ending of ["resume", "pause", "cancel"]) {
    await t.test(ending, async (t) => {
      const stopping = ending !== "resume";
      const { paths, coldStore, runId, projectConfigurationPath, calls } =
        await writableLossFixture(t, {
          phase: "implement",
          fault: "interrupt-before-failed",
          protectConfiguration: true,
        });
      const adapters = {
        codex: {
          ...createExecutionAdapter(),
          probe() {
            assert.fail("A settled loss cannot probe Codex.");
          },
          run() {
            assert.fail("A settled loss cannot dispatch Codex.");
          },
        },
      };
      const requestStop = async (kind) => {
        const { run } = await coldStore.loadRunHistory(runId);
        await coldStore.requestOperatorStop({
          runId,
          expectedRevision: run.revision,
          kind,
          idempotencyKey: `${kind}-around-configuration-drift`,
        });
      };
      const resume = async () =>
        (
          await runnerFor(paths, adapters, { runStore: coldStore }).resume({
            runId,
            action: null,
          })
        ).run;
      if (stopping) await requestStop("pause_requested");
      const settled = await resume();
      const checkpoint = stopping
        ? settled.pause.operatorResume
        : { workflowState: settled.pipelineState.workflowState, ...settled };
      assert.equal(
        settled.pause.reason,
        stopping ? "operator_paused" : "internal_failure",
      );
      assert.equal(checkpoint.workflowState, "FAILED");
      const failure = checkpoint.pause;
      assert.equal(failure.code, "ERR_NATIVE_WRITABLE_TURN_LOST");
      await writeFile(
        projectConfigurationPath,
        '{"schemaVersion":1,"defaultModel":"changed"}\n',
      );
      if (ending === "cancel") await requestStop("cancel_requested");
      const run = await resume();
      if (ending === "cancel") {
        assert.equal(run.pipelineState.workflowState, "CANCELED");
        assert.equal(run.pause.reason, "operator_canceled");
        assert.deepEqual(run.pause.operatorResume, {
          workflowState: "FAILED",
          pause: failure,
          activeTurn: null,
        });
      } else {
        assert.equal(run.pipelineState.workflowState, "FAILED");
        assert.deepEqual(run.pause, failure);
      }
      assert.equal(run.activeTurn, null);
      assert.deepEqual(run.counters, settled.counters);
      assert.deepEqual(run.observations, settled.observations);
      const { events } = await coldStore.loadRunHistory(runId);
      assert.ok(
        events.every(
          ({ state }) =>
            (state.pause?.operatorResume?.pause ?? state.pause)?.reason !==
            "project_configuration_changed",
        ),
      );
      assert.equal(calls(), 1);
    });
  }
});

test("MCP native writable loss settles both turn timings without restatement", async (t) => {
  for (const [phase, fault] of [
    ["implement", "reject-observation"],
    ["implement", "reject-post-observation-read"],
    ["implement", "interrupt-before-failed"],
    ["finalize", "lose-observation-and-failed-acks"],
    ["finalize", "reject-post-observation-history"],
    ["finalize", "unavailable-trusted-execution"],
  ])
    await t.test(`${phase} with ${fault}`, async (t) => {
      const unavailable = fault === "unavailable-trusted-execution";
      const scenario = await writableLossFixture(t, {
        phase,
        fault: unavailable ? "interrupt-before-failed" : fault,
        unavailable,
      });
      const { paths, coldStore, cold, runId, head, index, before } = scenario;
      if (phase === "finalize")
        assert.ok(before.pipelineState.candidateReviewedFingerprint);
      const { run: interruptedRun, writableTurnLoss } =
        await coldStore.loadRunHistory(runId);
      const pipelineProcess = detached(cold);
      t.after(() => pipelineProcess.settle());
      const control = createMcpControlPlane({
        runner: cold,
        runStore: coldStore,
        launchRun: pipelineProcess.launchRun,
      });
      if (interruptedRun.activeTurn !== null) {
        assert.equal(interruptedRun.activeTurn.phase, phase);
        assert.ok(writableTurnLoss);
        await control.runResume({
          runId,
          action: null,
          expectedRevision: interruptedRun.revision,
          idempotencyKey: "settle-proven-loss",
        });
        await pipelineProcess.settle();
      }
      const status = await control.runStatus({ runId });
      assert.equal(status.status, "FAILED");
      assert.equal(status.pause.code, "ERR_NATIVE_WRITABLE_TURN_LOST");
      assert.equal(status.pause.resumeState, null);
      assert.deepEqual(status.pause.nextActions, []);
      await assert.rejects(
        control.runResume({
          runId,
          action: null,
          expectedRevision: status.revision,
          idempotencyKey: "reject-terminal-retry",
        }),
        /Only a persisted paused run/u,
      );
      const { run: failed, events } = await coldStore.loadRunHistory(runId);
      const last = failed.observations.attempts.at(-1);
      assert.equal(
        last.status,
        fault === "reject-observation" ? "interrupted" : "failed",
      );
      const failureEvent = events.find(
        ({ state }) => state.pipelineState.workflowState === "FAILED",
      );
      if (fault === "lose-observation-and-failed-acks") {
        const proves = (event) =>
          isDeepStrictEqual(
            event?.state.observations?.attempts.at(-1)?.writableTurnLoss,
            last.writableTurnLoss,
          );
        const failedIn = (event) =>
          event?.state.pipelineState.workflowState === "FAILED";
        const proofEvents = events.filter(
          (event, i) => proves(event) && !proves(events[i - 1]),
        );
        const failureEvents = events.filter(
          (event, i) => failedIn(event) && !failedIn(events[i - 1]),
        );
        assert.equal(proofEvents.length, 1);
        assert.deepEqual(failureEvents, [failureEvent]);
        assert.ok(proofEvents[0].revision < failureEvent.revision);
        const published = scenario.activities.flatMap((activity, i) =>
          activity.phase === "observations" &&
          activity.kind === "failed" &&
          activity.message.startsWith(`Attempt ${last.id} `)
            ? [{ activity, i }]
            : [],
        );
        assert.equal(published.length, 1);
        assert.equal(published[0].activity.revision, proofEvents[0].revision);
        assert.ok(published[0].i < scenario.activitiesAtSettlement);
        assert.equal(scenario.lostFailedAcks, 1);
      }
      assert.equal(failureEvent.state.activeTurn, null);
      assert.equal(failureEvent.state.pipelineState.writableResult, null);
      assert.equal(failed.pipelineState.candidateReviewedFingerprint, null);
      assert.equal(failed.pipelineState.candidateConfirmationFingerprint, null);
      assert.equal(failed.pipelineState.reviewedFingerprint, null);
      assert.equal(failed.pipelineState.finalizedFingerprint, null);
      assert.equal(failed.pipelineState.finalizationResult, null);
      assert.deepEqual(failed.pipelineState.completedCommits, []);
      assert.deepEqual(
        failed.pipelineState.stepImplementation,
        before.pipelineState.stepImplementation,
      );
      assert.equal(failed.counters.fixRounds, 0);
      assert.notEqual(
        failed.pipelineState.repositoryBaseline.contentFingerprint,
        before.pipelineState.repositoryBaseline.contentFingerprint,
      );
      assert.equal(
        failed.pipelineState.repositoryBaseline.indexFingerprint,
        before.pipelineState.repositoryBaseline.indexFingerprint,
      );
      for (const { state } of events.filter(
        ({ revision }) =>
          revision >= last.writableTurnLoss.turnStartRevision &&
          revision < failureEvent.revision,
      )) {
        assert.equal(
          state.pipelineState.writableResult?.stage,
          phase === "implement" ? "invoking" : undefined,
        );
        assert.equal(state.activeTurn.phase, phase);
      }
      assert.equal(
        await readFile(join(paths.projectPath, "retained.js"), "utf8"),
        "export const retained = true;\n",
      );
      assert.equal(
        await gitOutput(paths.projectPath, ["rev-parse", "HEAD"]),
        head,
      );
      assert.equal(
        await gitOutput(paths.projectPath, ["ls-files", "--stage"]),
        index,
      );
      assert.equal(scenario.calls(), 1);
      assert.equal(scenario.restatements(), 0);
    });
});

test("cold CHECK_AND_FIX loss charges retained correction work once", async (t) => {
  const f = await writableLossFixture(t, {
    phase: "check-and-fix",
    fault: "interrupt-before-failed",
  });
  assert.equal(f.before.counters.fixRounds, 0);
  const { run } = await f.cold.resume({ runId: f.runId, action: null });
  assert.equal(run.pipelineState.workflowState, "FAILED");
  assert.equal(run.counters.fixRounds, 1);
  const reopened = createRunStore({ stateRoot: f.paths.stateRoot });
  assert.equal((await reopened.loadRun(f.runId)).counters.fixRounds, 1);
  assert.equal(f.calls(), 1);
});

test("reservation-backed finding loss retains failed-check evidence while retiring approvals", async (t) => {
  const f = await writableLossFixture(t, {
    phase: "resolve-findings",
    fault: "interrupt-before-failed",
  });
  const before = f.before.pipelineState;
  assert.equal(before.finalizationResult.status, "FAIL");
  assert.ok(before.candidateReviewedFingerprint);
  const { run } = await f.cold.resume({ runId: f.runId, action: null });
  assert.equal(run.pipelineState.workflowState, "FAILED");
  assert.equal(run.pipelineState.writableResult, null);
  assert.equal(run.pipelineState.candidateReviewedFingerprint, null);
  assert.deepEqual(
    run.pipelineState.finalizationResult,
    before.finalizationResult,
  );
  assert.equal(
    run.pipelineState.finalizedFingerprint,
    before.finalizedFingerprint,
  );
  assert.equal(run.counters.fixRounds, 1);
  assert.equal(f.calls(), 1);
});

test("a loss without either durable write recovers as an ordinary interruption", async (t) => {
  const f = await writableLossFixture(t, {
    phase: "implement",
    fault: "reject-both",
  });
  const { run, writableTurnLoss } = await f.coldStore.loadRunHistory(f.runId);
  const { id } = run.observations.attempts.at(-1);
  assert.equal(writableTurnLoss, null);
  assert.equal(run.observations.attempts.at(-1).status, "active");
  await assert.rejects(f.cold.resume({ runId: f.runId, action: null }), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
  const recovered = await f.coldStore.loadRun(f.runId);
  const attempt = recovered.observations.attempts.find(
    (entry) => entry.id === id,
  );
  assert.equal(attempt.status, "interrupted");
  assert.equal(attempt.writableTurnLoss, undefined);
  assert.equal(f.calls(), 1);
  assert.equal(f.restatements(), 1);
});
