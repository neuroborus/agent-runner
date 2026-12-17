import assert from "node:assert/strict";
import { mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  createProviderRegistry,
  PROVIDER_REGISTRY,
} from "../src/agents/index.js";
import {
  digest,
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

test("paused directory runs recheck current output shapes before a cached writable turn", async (t) => {
  const f = await fixture(t);
  const path = join(f.projectPath, "out");
  await mkdir(path);
  const runner = f.runner(
    async ({ run, runtime, operatorStop }) => {
      if (operatorStop) return run;
      const writable = await runtime.adapters.planner.probe({
        access: "workspace-write",
      });
      assert.equal(writable.workspaceWrite, true);
      // Substitution after the cached probe must not reach the fake native adapter.
      await rm(path, { recursive: true });
      await writeFile(path, "Retain output\n");
      await turn(runtime, run, "workspace-write", "implement");
      assert.fail("Unsupported output cannot reach implementation.");
    },
    { initialRoleAccess: () => ["read-only"] },
  );
  const { run } = await runner.create(f.input);
  await f.store.requestOperatorStop({
    runId: run.runId,
    kind: "pause_requested",
    expectedRevision: run.revision,
    idempotencyKey: "pause-before-write",
  });
  const paused = (await runner.resume({ runId: run.runId })).run;
  assert.equal(paused.pause.reason, "operator_paused");
  await assert.rejects(runner.resume({ runId: run.runId }), {
    code: "ERR_PROVIDER_POLICY_CHANGED",
  });
  const saved = await f.store.loadRun(run.runId);
  assert.deepEqual(saved.workspace, paused.workspace);
  assert.deepEqual(saved.providerPolicies, paused.providerPolicies);
  assert.deepEqual(saved.roles, paused.roles);
  assert.equal(
    f.probes.filter(({ access }) => access === "workspace-write").length,
    1,
  );
  assert.equal(f.calls.length, 0);
  assert.equal(await readFile(path, "utf8"), "Retain output\n");
});

test("directory recovery freezes project content when the task root equals or contains the workspace", async (t) => {
  for (const placement of ["coincident", "ancestor"]) {
    await t.test(placement, async (t) => {
      const f = await fixture(t);
      const projectPath =
        placement === "coincident" ? f.taskPath : join(f.taskPath, "project");
      await mkdir(projectPath, { recursive: true });
      const sourcePath = join(projectPath, "source.js");
      await writeFile(sourcePath, "export const value = 1;\n");
      const transcriptPath = join(f.taskPath, "clarifications.md");
      const runner = f.runner(
        async ({ run, runtime }) => {
          await runtime.clarifications.ensureTranscript({
            artifactRoot: f.taskPath,
            transcriptPath,
          });
          await runtime.workspace.snapshot();
          return run;
        },
        {
          selection: () => ({
            kind: "directory",
            lease: "exclusive",
            artifactPaths: [transcriptPath],
          }),
        },
      );
      const { run } = await runner.run({ ...f.input, projectPath });
      assert.equal(run.pause, null);
      const resumed = await runner.resume({ runId: run.runId });
      assert.equal(resumed.run.pause, null);

      await writeFile(sourcePath, "export const value = 2;\n");
      const probes = f.probes.length;
      const paused = await runner.resume({ runId: run.runId });
      assert.equal(paused.run.pause?.reason, "workspace_changed");
      assert.equal(f.probes.length, probes);
      assert.equal(f.calls.length, 0);
    });
  }
});

test("directory input submission rejects frozen-input drift without consuming its edit authorization", async (t) => {
  const f = await fixture(t);
  const runner = f.runner(async ({ run, runtime }) => {
    const transcriptPath = join(f.taskPath, "clarifications.md");
    const initial = await runtime.clarifications.ensureTranscript({
      artifactRoot: f.taskPath,
      transcriptPath,
    });
    const question = "Which report format is required?";
    const rationale = "The format determines the report output.";
    const transcript = await runtime.clarifications.appendQuestionRound({
      artifactRoot: f.taskPath,
      transcriptPath,
      expectedHash: initial.hash,
      round: 1,
      questions: [{ question, whyItMatters: rationale }],
    });
    let paused;
    await runtime.clarifications.prepareEdit({
      artifactRoot: f.taskPath,
      transcriptPath,
      expectedHash: transcript.hash,
      suspendedState: "CLARIFY",
      action: "clarification-answers",
      async persistPendingEdit(pendingEdit) {
        paused = await runtime.transition({
          pipelineState: {
            ...run.pipelineState,
            workflowState: "WAITING_FOR_USER",
            pendingEdit,
          },
          pause: {
            reason: "clarification_required",
            inputRequest: {
              id: pendingEdit.id,
              kind: "clarification",
              artifactPath: transcriptPath,
              rationale,
              questions: [{ id: "q1", question, options: [] }],
            },
          },
        });
      },
    });
    return paused;
  });
  const unchanged = (await runner.run(f.input)).run;
  const response = {
    runId: unchanged.runId,
    requestId: unchanged.pause.inputRequest.id,
    expectedRevision: unchanged.revision,
    answers: [{ questionId: "q1", answer: "Markdown." }],
  };
  const acceptedPreview = await runner.previewInput(response);
  const submitted = await runner.submitInput({
    ...response,
    responseHash: acceptedPreview.responseHash,
  });
  assert.equal(
    submitted.run.pause.inputResponse.transcriptHash,
    acceptedPreview.responseHash,
  );

  for (const drift of ["changed-input", "new-context"]) {
    await t.test(drift, async () => {
      const { run } = await runner.run(f.input);
      const input = {
        runId: run.runId,
        requestId: run.pause.inputRequest.id,
        expectedRevision: run.revision,
        answers: [{ questionId: "q1", answer: "Markdown." }],
      };
      const preview = await runner.previewInput(input);
      const transcriptPath = run.pipelineState.pendingEdit.transcriptPath;
      const before = await readFile(transcriptPath, "utf8");
      const probes = f.probes.length;
      await writeFile(
        drift === "new-context"
          ? join(f.taskPath, "context.md")
          : join(f.projectPath, "input.txt"),
        "changed input\n",
      );

      await assert.rejects(
        runner.submitInput({ ...input, responseHash: preview.responseHash }),
        { code: "ERR_WORKSPACE_DRIFT" },
      );
      assert.equal(await readFile(transcriptPath, "utf8"), before);
      assert.deepEqual(await f.store.loadRun(run.runId), run);
      const resumed = (await runner.resume({ runId: run.runId })).run;
      assert.equal(resumed.pause.reason, "workspace_changed");
      assert.equal(f.probes.length, probes);
      assert.equal(await readFile(transcriptPath, "utf8"), before);
      assert.deepEqual(
        resumed.pipelineState.pendingEdit,
        run.pipelineState.pendingEdit,
      );
    });
  }
  assert.equal(f.calls.length, 0);
});

test("a reused Runner binds each foreground directory run to current provider policy", async (t) => {
  const f = await fixture(t);
  const native = { version: "fixture-1" };
  const adapters = [];
  const providers = createProviderRegistry(
    PROVIDER_REGISTRY.list().map((descriptor) =>
      descriptor.id !== "codex"
        ? descriptor
        : {
            ...descriptor,
            createAdapter() {
              // Each adapter memoizes one native inspection per access.
              const probes = new Map();
              const adapter = {
                inspections: [],
                probe(options) {
                  if (!probes.has(options.access)) {
                    adapter.inspections.push(options.access);
                    probes.set(
                      options.access,
                      f.adapter.probe(options).then((capabilities) => ({
                        ...capabilities,
                        version: native.version,
                        policyReceipt: {
                          ...capabilities.policyReceipt,
                          fingerprint: digest([options, native.version]),
                        },
                      })),
                    );
                  }
                  return probes.get(options.access);
                },
                run: (request) => f.adapter.run(request),
              };
              adapters.push(adapter);
              return adapter;
            },
          },
    ),
  );
  const turns = [];
  const runner = f.runner(
    async ({ run, runtime }) => {
      turns.push(run.runId);
      await turn(runtime, run, "read-only", "clarify");
      return runtime.transition({
        pipelineState: {
          ...run.pipelineState,
          workflowState: "WAITING_FOR_USER",
        },
        pause: {
          reason: "backend_unavailable",
          code: "ERR_BACKEND_UNAVAILABLE",
        },
      });
    },
    { adapters: undefined, providers },
  );
  const { run: first } = await runner.run(f.input);
  assert.equal(first.pipelineState.workflowState, "WAITING_FOR_USER");

  native.version = "fixture-2";
  const sets = adapters.length;
  const { run: second } = await runner.run(f.input);
  assert.equal(second.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.notDeepEqual(second.providerPolicies, first.providerPolicies);
  // One operation probes each declared access once and reuses it for its turn.
  assert.equal(adapters.length, sets + 1);
  assert.deepEqual(adapters.at(-1).inspections, [
    "read-only",
    "workspace-write",
  ]);
  assert.deepEqual(turns, [first.runId, second.runId]);

  await assert.rejects(runner.resume({ runId: first.runId }), {
    code: "ERR_PROVIDER_POLICY_CHANGED",
  });
  assert.deepEqual(turns, [first.runId, second.runId]);
  assert.deepEqual(
    (await f.store.loadRun(first.runId)).providerPolicies,
    first.providerPolicies,
  );
  assert.deepEqual(
    f.calls.map(({ access }) => access),
    ["read-only", "read-only"],
  );
});
