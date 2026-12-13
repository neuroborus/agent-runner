import assert from "node:assert/strict";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  directoryFixture as fixture,
  turn,
} from "./support/runner-directory.js";

test("directory lifecycle reconstructs interrupted output work without Git or configuration reload", async (t) => {
  const f = await fixture(t);
  await mkdir(join(f.projectPath, "out"));
  const output = join(f.projectPath, "out", "report.txt");
  f.adapter.run = async (request) => {
    f.calls.push(request);
    assert.equal(request.workspacePolicy.kind, "directory");
    assert.deepEqual(request.workspacePolicy.outputPaths, [
      join(f.projectPath, "out"),
    ]);
    if (request.access === "workspace-write") {
      await writeFile(output, "accepted partial result\n");
    }
    return { structured: {}, sessionId: "opaque-child" };
  };
  let runId;
  await assert.rejects(
    f
      .runner(async ({ run, runtime }) => {
        runId = run.runId;
        assert.equal(runtime.git, undefined);
        assert.equal(runtime.preservation, undefined);
        const inputs = await runtime.readInputs({ taskPath: run.taskPath });
        assert.equal(inputs.task.content, "Produce the agreed report.\n");
        assert.equal(inputs.context, null);
        assert.equal(
          (await runtime.adapters.planner.probe()).nativeSessionContinuation,
          true,
        );
        await runtime.clarifications.ensureTranscript({
          artifactRoot: f.taskPath,
          transcriptPath: join(f.taskPath, "clarifications.md"),
        });
        await turn(runtime, run, "read-only", "clarify");
        const repository = await runtime.workspace.snapshot();
        await runtime.inactivity.before({
          role: "planner",
          checkpoint: "implement",
          repository,
        });
        await runtime.startAgentTurn({ role: "planner", phase: "implement" });
        await runtime.adapters.planner.run({
          cwd: run.projectPath,
          access: "workspace-write",
          prompt: "Produce the report.",
          schema: { type: "object" },
        });
        throw new Error("interrupted after response");
      })
      .run(f.input),
    /interrupted after response/u,
  );
  const before = await f.store.loadRun(runId);
  assert.equal(before.activeTurn.phase, "implement");
  assert.deepEqual(before.workspace.retrievalPermissions, []);
  assert.deepEqual(before.providerPolicies.planner.supportedAccess, [
    "read-only",
    "workspace-write",
  ]);
  const resumed = await f
    .runner(
      async ({ run, runtime }) => {
        assert.equal(
          await readFile(output, "utf8"),
          "accepted partial result\n",
        );
        await runtime.finishAgentTurn(run.activeTurn);
        await turn(runtime, run, "read-only", "confirm");
        return runtime.transition({
          pipelineState: { ...run.pipelineState, workflowState: "COMPLETED" },
        });
      },
      {
        selection() {
          throw new Error("Resume must use the frozen selection.");
        },
        loadConfiguration() {
          throw new Error("Resume must use frozen configuration.");
        },
      },
    )
    .resume({ runId });
  assert.equal(resumed.run.pipelineState.workflowState, "COMPLETED");
  assert.deepEqual(resumed.run.workspace, before.workspace);
  assert.equal(
    f.calls.filter(({ access }) => access === "workspace-write").length,
    1,
  );
  assert.deepEqual(
    f.probes.map(({ access }) => access),
    [
      "read-only",
      "workspace-write",
      "read-only",
      "workspace-write",
      "read-only",
      "workspace-write",
    ],
  );
});

test("directory workspace inside a repository contends on the Git workflow's canonical lease", async (t) => {
  const f = await fixture(t, { contained: true });
  // A filesystem marker is sufficient; Git itself remains unavailable to the runner.
  await mkdir(join(f.repository, ".git"));
  await mkdir(join(f.repository, ".git", "objects"));
  await mkdir(join(f.repository, ".git", "refs"));
  await writeFile(join(f.repository, ".git", "HEAD"), "ref: refs/heads/main\n");
  const otherRunId = "11111111-1111-4111-8111-111111111111";
  const runner = f.runner(async ({ run, runtime }) =>
    runtime.transition({
      pipelineState: { ...run.pipelineState, workflowState: "COMPLETED" },
    }),
  );
  const held = await f.store.acquireWorktreeLease(f.repository, otherRunId);
  let run;
  try {
    ({ run } = await runner.create(f.input));
    assert.equal(run.projectPath, f.projectPath);
    assert.equal(run.workspace.leasePath, f.repository);
    await assert.rejects(runner.resume({ runId: run.runId }), {
      code: "ERR_WORKTREE_LEASED",
    });
  } finally {
    await held.release();
  }
  assert.equal(
    (await runner.resume({ runId: run.runId })).run.pipelineState.workflowState,
    "COMPLETED",
  );
});

test("directory stop reconciliation preserves the checkpoint and resumes or cancels without Git", async (t) => {
  for (const cancel of [false, true]) {
    const f = await fixture(t);
    const reconciled = [];
    const runner = f.runner(async ({ run, runtime, operatorStop }) => {
      if (operatorStop) {
        reconciled.push(run.pipelineState.workflowState);
        return run;
      }
      return runtime.transition({
        pipelineState: { ...run.pipelineState, workflowState: "COMPLETED" },
      });
    });
    const { run } = await runner.create(f.input);
    await f.store.requestOperatorStop({
      runId: run.runId,
      kind: "pause_requested",
      expectedRevision: run.revision,
      idempotencyKey: "pause-directory",
    });
    const paused = (await runner.resume({ runId: run.runId })).run;
    assert.equal(paused.pause.reason, "operator_paused");
    assert.deepEqual(reconciled, ["CLARIFY"]);
    if (!cancel) {
      assert.equal(
        (await runner.resume({ runId: run.runId })).run.pipelineState
          .workflowState,
        "COMPLETED",
      );
      continue;
    }
    const probes = f.probes.length;
    await f.store.requestOperatorStop({
      runId: run.runId,
      kind: "cancel_requested",
      expectedRevision: paused.revision,
      idempotencyKey: "cancel-directory",
    });
    const canceled = (await runner.resume({ runId: run.runId })).run;
    assert.equal(canceled.pipelineState.workflowState, "CANCELED");
    assert.deepEqual(
      canceled.pause.operatorResume,
      paused.pause.operatorResume,
    );
    assert.deepEqual(canceled.workspace, paused.workspace);
    assert.deepEqual(reconciled, ["CLARIFY", "CLARIFY"]);
    assert.equal(f.calls.length, 0);
    assert.equal(f.probes.length, probes);
    assert.deepEqual(await readdir(f.projectPath), ["input.txt"]);
    assert.equal(
      await readFile(join(f.projectPath, "input.txt"), "utf8"),
      "frozen input\n",
    );
  }
});
