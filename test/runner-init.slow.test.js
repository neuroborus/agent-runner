import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { initPipeline } from "@agent-runner/init";
import { parseRunnerConfiguration } from "../src/config/index.js";
import {
  AgentBoundaryError,
  CodexAdapterError,
  normalizeFailureRecord,
} from "../src/agents/index.js";
import { main } from "../src/index.js";
import { createMcpControlPlane } from "../src/mcp/index.js";
import { createRunStore } from "../src/state/index.js";
import { createGuidanceService } from "../src/guidance/index.js";
import { hash, initFixture as fixture } from "./support/runner-init.js";

test("init completes both placements, projects selectors and repeats without duplicate guidance", async (t) => {
  for (const placement of ["integrated", "external"])
    await t.test(placement, async (t) => {
      const f = await fixture(t, placement, "independent");
      const context = "Preserve the existing project validation policy.\n";
      const clarifications = "# Clarifications\n\nUse the project root.\n";
      await fs.writeFile(join(f.taskPath, "context.md"), context);
      await fs.writeFile(join(f.taskPath, "clarifications.md"), clarifications);
      const result = await f.start();
      assert.equal(
        result.run.pipelineState.workflowState,
        "DONE",
        JSON.stringify(result.run.pause),
      );
      const state = result.run.pipelineState;
      assert.equal(result.run.pipelineStateVersion, initPipeline.stateVersion);
      assert.equal(state.inspection.schemaVersion, 2);
      assert.equal(state.publication.baseline.schemaVersion, 2);
      assert.deepEqual(
        (await f.runStore.loadRun(result.run.runId)).pipelineState.publication,
        state.publication,
      );
      assert.equal(state.completion.placement, placement);
      assert.equal(state.terminal.status, "CLEAN");
      assert.equal(f.calls.length, 4);
      for (const request of f.calls)
        for (const prompt of [request.prompt, request.recoveryPrompt]) {
          const inputs = prompt
            .split("\n")
            .filter((line) => line.startsWith("{"))
            .map((line) => JSON.parse(line))
            .find((value) => Object.hasOwn(value, "task"));
          assert.deepEqual(inputs, {
            task: "Prepare reviewed infrastructure.\n",
            context,
            clarifications,
          });
        }
      assert.ok(
        result.run.sessionLineage.children.some(
          ({ role }) => role === "reviewer",
        ),
      );
      const path = state.guidanceIntent.path;
      const guide = await fs.readFile(path, "utf8");
      assert.equal(guide.split("## Runner setup").length, 2);
      assert.ok(guide.includes("Preserve useful local instructions."));
      assert.ok(
        guide.includes(
          `Finalization: ${state.proposal.resources.find(({ kind }) => kind === "finalization").path}\n`,
        ),
      );
      if (placement === "external")
        assert.deepEqual(await fs.readdir(f.projectPath), ["AGENTS.md"]);
      const control = createMcpControlPlane({
        runner: f.runner,
        runStore: f.runStore,
      });
      const status = await control.runStatus({ runId: result.run.runId });
      assert.equal(
        status.setup.configurationPath,
        state.selection.configurationPath,
      );
      let output = "";
      assert.equal(
        await main(["status", "--run", result.run.runId], {
          runner: f.runner,
          stdout: {
            write: (text) => {
              output += text;
            },
          },
          stderr: { write: assert.fail },
        }),
        0,
      );
      assert.ok(output.includes(state.selection.configurationPath));
      // An explicit external selector reuses its bound root. Integrated reruns
      // retain conventional discovery and their existing selected procedure.
      // Publication replay and downstream consumption run once per placement.
      const repeated = await f.start({
        ...(placement === "external"
          ? { projectConfigurationPath: state.selection.configurationPath }
          : {}),
      });
      assert.equal(repeated.run.pipelineState.workflowState, "DONE");
      assert.equal(await fs.readFile(path, "utf8"), guide);
      assert.equal(
        repeated.run.pipelineState.guidanceReceipt.receipt.updated,
        false,
      );
      assert.ok(
        repeated.run.pipelineState.completion.resources.every(
          ({ status }) => status === "reused",
        ),
      );
      const guidance = await createGuidanceService({
        runStore: f.runStore,
        loadConfiguration: async () =>
          parseRunnerConfiguration('{"schemaVersion":1}'),
      }).read({
        projectPath: f.projectPath,
        projectConfigurationPath: state.selection.configurationPath,
      });
      assert.equal(guidance.localContent, guide);
      const consumer = await f.runner.create({
        pipelineId: "audit",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
        projectConfigurationPath: state.selection.configurationPath,
      });
      assert.equal(
        consumer.run.projectConfigurationProtection.path,
        state.selection.configurationPath,
      );
    });
});

test("init publishes terminal adapter failures with exact retained bindings and no retry authority", async (t) => {
  for (const [placement, mode, phase, unknown, repaired] of [
    ["external", "independent", "clarify"],
    ["integrated", "lazy", "propose", true],
    ["external", "combined", "check-and-fix"],
    ["external", "lazy", "clean-confirm"],
    ["external", "independent", "review"],
    ["external", "combined", "propose", false, true],
    ["integrated", "independent", "confirm"],
  ]) {
    await t.test(`${placement}/${mode}/${phase}`, async (t) => {
      let before;
      let probeBlocked = false;
      const f = await fixture(t, placement, mode, {
        terminalFinding: repaired,
        probeVersion() {
          assert.equal(
            probeBlocked,
            false,
            "Terminal runs cannot probe a provider.",
          );
          return "fixture";
        },
        async beforeRun(request) {
          const current = await f.runStore.loadRun(runId);
          if (
            current.activeTurn.phase !== phase ||
            (repaired && current.pipelineState.createdFinalizationPath === null)
          )
            return false;
          if (phase === "clean-confirm") {
            assert.equal(await request.onFreshSession(), true);
            assert.equal(await request.onFreshSession(), false);
          }
          await request.onSessionCreated("failed-child");
          before = await f.runStore.loadRun(runId);
          throw unknown
            ? Object.assign(new Error("Private provider content"), {
                code: "private rejected code",
                diagnosticClass: "private_unregistered_class",
                payload: "Private provider content",
              })
            : new CodexAdapterError("Private provider content", {
                code: "ERR_CODEX_TURN_FAILED",
                diagnosticClass: "turn_bad_request",
              });
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
        sourceSession: { backend: "codex", id: "source-session" },
      });
      const runId = run.runId;
      const result = await f.runner.resume({ runId });
      const saved = await createRunStore({
        stateRoot: join(f.root, "state"),
      }).loadRun(runId);
      initPipeline.workflow.validateRun(saved);
      assert.deepEqual(saved.pipelineState, {
        ...before.pipelineState,
        workflowState: "FAILED",
        pendingTurn: null,
      });
      assert.deepEqual(saved.sessionLineage, before.sessionLineage);
      assert.deepEqual(saved.inactivityRecovery, before.inactivityRecovery);
      assert.equal(saved.pipelineState.revisionRounds, repaired ? 1 : 0);
      assert.deepEqual(saved.pipelineState, result.run.pipelineState);
      assert.equal(saved.activeTurn, null);
      assert.equal(saved.executionProcess, null);
      assert.equal(saved.executionResource, null);
      assert.equal(saved.preparation, null);
      assert.equal(await f.runStore.runLeaseOwnerIsLive(runId), false);
      assert.equal(
        await f.runStore.worktreeLeaseOwner(saved.workspace.leasePath, runId),
        null,
      );
      assert.equal(saved.pipelineState.completion, null);
      if (phase === "confirm") {
        assert.equal(saved.pipelineState.publication.prepared, true);
        assert.equal(saved.pipelineState.terminal.status, "PENDING");
        const guide = saved.pipelineState.guidanceIntent;
        assert.equal(
          hash(await fs.readFile(guide.path, "utf8")),
          guide.localContentHash,
        );
      } else assert.equal(saved.pipelineState.publication, null);
      if (repaired) assert.ok(saved.pipelineState.setupBaseline);
      const control = createMcpControlPlane({
        runner: f.runner,
        runStore: f.runStore,
      });
      const status = await control.runStatus({ runId });
      const waited = await control.runWait({
        runId,
        cursor: saved.revision,
        timeoutMs: 0,
      });
      assert.equal(status.status, "FAILED");
      assert.equal(waited.timedOut, false);
      assert.deepEqual(waited.pause, status.pause);
      assert.deepEqual(status.pause.nextActions, []);
      assert.equal(status.pause.resumeState, null);
      assert.deepEqual(
        status.pause.evidence,
        unknown ? [] : ["Adapter diagnostic: turn_bad_request."],
      );
      const activity = await control.runActivity({
        runId,
        cursor: before.revision,
        limit: 100,
      });
      assert.ok(activity.activities.some(({ kind }) => kind === "failed"));
      assert.doesNotMatch(
        JSON.stringify([saved, status, waited, activity]),
        /Private provider content|private_unregistered_class|private rejected code/u,
      );
      assert.equal((await f.runStore.loadRun(runId)).revision, saved.revision);
      const calls = f.calls.length;
      probeBlocked = true;
      assert.deepEqual(
        (await f.runner.resume({ runId })).run.pipelineState,
        saved.pipelineState,
      );
      assert.equal(f.calls.length, calls);
      // Reload validation owns registry membership and rejects misplaced fields.
      const lease = await f.runStore.acquireRunLease(runId);
      try {
        await assert.rejects(
          f.runStore.transitionRun(lease, {
            pause: { ...saved.pause, diagnosticClass: "unregistered_class" },
          }),
          /diagnosticClass/u,
        );
      } finally {
        await lease.release();
      }
    });
  }
});

async function observeInitDiagnosis(t, semantic) {
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const waiting = Promise.withResolvers();
  let runId;
  const f = await fixture(t, "external", "independent", {
    onActivity(activity) {
      if (activity.kind === "created") runId = activity.runId;
    },
    async beforeRun() {
      entered.resolve();
      await release.promise;
      if (semantic) return false;
      throw new CodexAdapterError("Private provider content", {
        code: "ERR_CODEX_TURN_FAILED",
        diagnosticClass: "turn_bad_request",
      });
    },
    transformResult(result) {
      return semantic ? null : result;
    },
  });
  let output = "";
  const foreground = main(
    ["run", "init", "--project", f.projectPath, "--task", f.taskPath],
    {
      runner: f.runner,
      stdout: {
        write(text) {
          output += text;
        },
      },
      stderr: { write: assert.fail },
    },
  );
  const abort = new AbortController();
  let held;
  try {
    await Promise.race([
      entered.promise,
      foreground.then(() => assert.fail("Provider was not invoked.")),
    ]);
    assert.ok(runId);
    const run = await f.runStore.loadRun(runId);
    const control = createMcpControlPlane({
      runner: f.runner,
      runStore: {
        ...f.runStore,
        waitForRunChange(...args) {
          waiting.resolve();
          return f.runStore.waitForRunChange(...args);
        },
      },
      launchRun: assert.fail,
    });
    held = control.runWait(
      { runId, cursor: run.revision, timeoutMs: 60_000 },
      { signal: abort.signal },
    );
    await Promise.race([
      waiting.promise,
      held.then(() => assert.fail("Wait ended before provider failure.")),
    ]);
    release.resolve();
    assert.equal(await foreground, semantic ? 2 : 1);
    const status = await control.runStatus({ runId });
    const observed = await held;
    const fresh = await control.runWait({
      runId,
      cursor: status.revision,
      timeoutMs: 0,
    });
    for (const value of [observed, fresh]) {
      assert.equal(value.status, semantic ? "WAITING_FOR_USER" : "FAILED");
      assert.equal(value.timedOut, false);
      assert.deepEqual(value.pause, status.pause);
    }
    assert.ok(output.includes(status.pause.explanation));
    if (semantic) {
      assert.equal(status.pause.correctiveFeedback.constraint, "result_shape");
      assert.equal(status.pause.code, "ERR_INIT_PROPOSAL");
    } else {
      assert.match(output, /ERR_CODEX_TURN_FAILED/u);
      assert.match(output, /Adapter diagnostic: turn_bad_request/u);
    }
    assert.doesNotMatch(output, /Private provider content/u);
    assert.equal(await f.runStore.runLeaseOwnerIsLive(runId), false);
  } finally {
    release.resolve();
    abort.abort();
    await Promise.allSettled([foreground, held]);
  }
}

test("foreground failure and already-held MCP wait observe the same durable init diagnosis", async (t) => {
  for (const semantic of [false, true])
    await t.test(semantic ? "semantic" : "provider", (t) =>
      observeInitDiagnosis(t, semantic),
    );
});

test("init keeps output, authentication and structured-result dispositions ahead of terminal failure", async (t) => {
  for (const reason of [
    "output_exhausted",
    "authentication_required",
    "invalid_result",
  ])
    await t.test(reason, async (t) => {
      let rejected = false;
      const f = await fixture(t, "external", "lazy", {
        beforeRun() {
          if (rejected) return false;
          rejected = true;
          if (reason === "invalid_result")
            throw new CodexAdapterError("Private provider content", {
              code: "ERR_CODEX_STRUCTURED_OUTPUT",
              failureClass: "structured-output",
            });
          throw new AgentBoundaryError(
            {},
            normalizeFailureRecord({
              failureClass: "adapter_failure",
              checkpoint: "turn",
              outcome: "rejected",
              effect: "none",
              retry: "terminal",
              disposition: reason,
            }),
          );
        },
      });
      const paused = (
        await f.start({
          sourceSession: { backend: "codex", id: "source-session" },
        })
      ).run;
      assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(paused.pause.reason, reason);
      assert.equal(paused.pipelineState.correctiveFeedback, null);
      assert.equal(paused.pipelineState.publication, null);
      assert.equal(paused.pipelineState.sequence, 1);
      assert.equal(paused.pipelineState.revisionRounds, 0);
      assert.equal(
        paused.pipelineState.sourceForks.length,
        reason === "invalid_result" ? 1 : 0,
      );
      assert.equal(
        (await f.runner.resume({ runId: paused.runId })).run.pipelineState
          .workflowState,
        "DONE",
      );
    });
});

test("init never acknowledges terminal settlement when retirement or persistence fails", async (t) => {
  for (const failure of [
    "callback",
    "retirement",
    "persistence",
    "publication",
  ])
    await t.test(failure, async (t) => {
      const privateFailure = Object.assign(
        new Error("Owned operation failed"),
        { code: "ERR_INIT_PROPOSAL" },
      );
      const f = await fixture(t, "external", "independent", {
        async beforeRun(request) {
          if (failure === "callback") {
            try {
              await request.onSessionCreated("failed-child");
            } catch {
              throw new CodexAdapterError("Private wrapped callback failure");
            }
          }
          throw new CodexAdapterError("Private provider content", {
            code: "ERR_CODEX_TURN_FAILED",
            diagnosticClass: "turn_bad_request",
          });
        },
        beforeFinish() {
          if (failure === "retirement") throw privateFailure;
        },
        beforeTransition(patch) {
          if (
            failure === "persistence" &&
            patch.pipelineState?.workflowState === "FAILED"
          )
            throw privateFailure;
        },
        beforeChild() {
          if (failure === "callback") throw privateFailure;
        },
        onActivity(activity) {
          if (failure === "publication" && activity.kind === "failed")
            throw privateFailure;
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
      });
      await assert.rejects(
        f.runner.resume({ runId: run.runId }),
        (error) => error === privateFailure,
      );
      const saved = await f.runStore.loadRun(run.runId);
      assert.equal(
        saved.pipelineState.workflowState,
        failure === "publication" ? "FAILED" : "CLARIFY",
      );
      assert.equal(
        saved.pause?.reason ?? null,
        failure === "publication" ? "internal_failure" : null,
      );
      if (failure !== "publication")
        assert.equal(saved.pipelineState.pendingTurn.phase, "CLARIFY");
    });
});

test("terminal refusal after availability backoff preserves accounting without another retry", async (t) => {
  let now = Date.now();
  let attempts = 0;
  let waits = 0;
  const f = await fixture(t, "external", "lazy", {
    availabilityClock: () => now,
    availabilityWait: async (duration) => {
      now += duration;
      waits++;
    },
    beforeRun() {
      attempts++;
      throw new CodexAdapterError(
        "Private provider content",
        attempts === 1
          ? {
              code: "ERR_CODEX_TURN_FAILED",
              diagnosticClass: "turn_server_overloaded",
              availabilityReason: "temporarily_overloaded",
              recoverable: true,
            }
          : {
              code: "ERR_CODEX_TURN_FAILED",
              diagnosticClass: "turn_bad_request",
            },
      );
    },
  });
  const run = (
    await f.start({
      sourceSession: { backend: "codex", id: "source-session" },
    })
  ).run;
  assert.equal(run.pipelineState.workflowState, "FAILED");
  assert.equal(run.pause.reason, "internal_failure");
  assert.equal(run.pause.diagnosticClass, "turn_bad_request");
  assert.equal(run.pipelineState.sourceForks.length, 1);
  assert.equal(run.pipelineState.sequence, 1);
  assert.equal(run.availabilityRetry.attempt, 1);
  assert.equal(attempts, 2);
  assert.equal(waits, 1);
  assert.deepEqual(initPipeline.projections.pause(run).nextActions, []);
});

function inactivityClock() {
  let fire;
  return {
    setTimeout(callback) {
      fire = callback;
      return callback;
    },
    clearTimeout(callback) {
      if (fire === callback) fire = undefined;
    },
    expire(request) {
      const result = new Promise((resolve, reject) => {
        request.signal.addEventListener(
          "abort",
          () => reject(request.signal.reason),
          { once: true },
        );
      });
      assert.equal(typeof fire, "function");
      fire();
      return result;
    },
  };
}

test("init settles successful reconstruction during proposal and terminal confirmation without reforking", async (t) => {
  for (const [phase, trigger] of [
    ["proposal", "fresh-session"],
    ["terminal", "inactivity"],
  ])
    await t.test(`${phase}/${trigger}`, async (t) => {
      const timers = inactivityClock();
      let f;
      let interrupted = false;
      let recovery;
      f = await fixture(t, "external", "combined", {
        inactivityTimers: timers,
        async beforeRun(request) {
          const selected =
            phase === "proposal"
              ? request.schema.properties.resources
              : request.prompt.includes("Distinct terminal confirmation:");
          if (!selected || recovery) return false;
          if (!interrupted) {
            interrupted = true;
            if (trigger === "inactivity") return timers.expire(request);
            assert.equal(await request.onFreshSession(), true);
            assert.equal(await request.onFreshSession(), false);
          } else assert.equal(request.session, undefined);
          recovery = (await f.runStore.loadRun(runId)).inactivityRecovery;
          return trigger === "fresh-session";
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
        sourceSession: { backend: "codex", id: "source-session" },
      });
      const runId = run.runId;
      const result = await f.runner.resume({ runId });
      assert.equal(result.run.pipelineState.workflowState, "DONE");
      assert.equal(recovery.attempt, 2);
      assert.equal(recovery.status, "reconstructing");
      assert.equal(result.run.inactivityRecovery, null);
      assert.equal(result.run.activeTurn, null);
      assert.equal(result.run.pipelineState.revisionRounds, 0);
      assert.equal(result.run.pipelineState.sourceForks.length, 6);
      assert.equal(
        f.calls.filter(({ session }) => session?.mode === "fork").length,
        6,
      );
      assert.equal(f.calls.length, trigger === "inactivity" ? 7 : 6);
    });
});

test("init persists reconstruction exhaustion after interruption and exposes a resumable CLI/MCP pause", async (t) => {
  const timers = inactivityClock();
  let attempts = 0;
  let retirementInterrupted = false;
  const f = await fixture(t, "external", "lazy", {
    inactivityTimers: timers,
    beforeFinish(active) {
      if (
        active.phase === "propose" &&
        attempts === 2 &&
        !retirementInterrupted
      ) {
        retirementInterrupted = true;
        throw new Error("Interrupted reconstructed retirement");
      }
    },
    async beforeRun(request) {
      if (!request.schema.properties.resources || attempts > 1) return false;
      attempts++;
      if (attempts === 1) return timers.expire(request);
      throw new Error("Interrupted reconstructed proposal");
    },
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
    sourceSession: { backend: "codex", id: "source-session" },
  });
  await assert.rejects(
    f.runner.resume({ runId: run.runId }),
    /Interrupted reconstructed retirement/u,
  );
  const saved = (await f.runner.status(run.runId)).run;
  assert.equal(saved.pause, null);
  assert.equal(saved.inactivityRecovery.attempt, 2);
  const calls = f.calls.length;
  const paused = (await f.runner.resume({ runId: run.runId })).run;
  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "provider_interrupted");
  assert.equal(paused.pause.resumeState, "PROPOSE");
  assert.deepEqual(paused.inactivityRecovery, saved.inactivityRecovery);
  assert.equal(paused.pipelineState.revisionRounds, 0);
  assert.deepEqual(
    paused.pipelineState.sourceForks,
    saved.pipelineState.sourceForks,
  );
  assert.equal(f.calls.length, calls);
  const control = createMcpControlPlane({
    runner: f.runner,
    runStore: f.runStore,
  });
  const status = await control.runStatus({ runId: run.runId });
  assert.deepEqual(status.pause.nextActions, [
    { type: "resume", action: null },
  ]);
  assert.equal(status.pause.resumeState, "PROPOSE");
  assert.equal(status.inactivityRecovery.attempt, 2);
  let output = "";
  assert.equal(
    await main(["status", "--run", run.runId], {
      runner: f.runner,
      stdout: {
        write: (text) => {
          output += text;
        },
      },
      stderr: { write: assert.fail },
    }),
    0,
  );
  assert.match(output, /provider_interrupted/u);
  assert.match(output, /attempt 2 of 2/u);
  const result = await f.runner.resume({ runId: run.runId });
  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.equal(
    result.run.sessionLineage.children.filter(({ role }) => role === "reviewer")
      .length,
    0,
  );
  assert.equal(result.run.inactivityRecovery, null);
  assert.equal(result.run.pipelineState.revisionRounds, 0);
  assert.equal(
    f.calls.filter(({ session }) => session?.mode === "fork").length,
    1,
  );
});
