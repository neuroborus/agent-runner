import assert from "node:assert/strict";
import { lstat, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { getPipeline } from "../src/index.js";
import { createWorkspaceService } from "../src/workspace/index.js";
import { PROVIDER_REGISTRY } from "../src/agents/index.js";
import {
  createExecutionAdapter,
  createFixture,
  customExecutionFixture,
  PLAN,
  runnerFor,
} from "./support/index.js";

const fixture = (t, mode, options) =>
  customExecutionFixture(t, mode, { admit: false, ...options });

for (const backend of ["codex", "claude"]) {
  test(`${backend} rejects a missing slashless custom output before preparation or writable work`, async (t) => {
    const f = await fixture(t, "combined", {
      missingOutputRoot: true,
      outputDeclaration: "reports",
      assertOutputReady: (request) =>
        PROVIDER_REGISTRY.get(backend).assertWorkspaceReady(request),
    });
    await assert.rejects(f.run(), (error) => {
      assert.match(error.message, /missing/u);
      assert.match(error.message, /authorized fresh run/u);
      return true;
    });
    assert.equal(
      f.calls.some(({ request }) => request.access === "workspace-write"),
      false,
    );
    assert.equal(f.currentRun.pipelineState.customResults, null);
    await assert.rejects(lstat(join(f.projectPath, "reports")), {
      code: "ENOENT",
    });
  });
}

test("a backend with exact-file creation accepts an absent slashless output without directory preparation", async (t) => {
  const f = await fixture(t, "combined", {
    admit: true,
    outputDeclaration: "reports/summary.md",
    assertOutputReady: ({ preparableOutputPaths }) => {
      assert.deepEqual(preparableOutputPaths, []);
    },
  });
  assert.deepEqual(f.currentRun.workspace.policy.outputPaths, [f.output]);
  const { run } = await f.run();
  assert.equal(
    run.pipelineState.workflowState,
    "DONE",
    JSON.stringify(run.pause),
  );
  assert.deepEqual(run.pipelineState.customResults.preparedRoots, []);
  assert.ok((await lstat(f.output)).isFile());
  assert.ok(f.probes.some(({ access }) => access === "workspace-write"));
});

test("all custom directory parents must exist before any new root is prepared", async (t) => {
  const f = await fixture(t, "combined", {
    missingOutputRoot: true,
    outputDeclarations: ["reports/", "unavailable/child/"],
  });
  await assert.rejects(f.run(), { code: "ERR_WORKSPACE_PATH" });
  assert.equal(f.currentRun.pipelineState.customResults, null);
  assert.equal(
    f.calls.some(({ request }) => request.access === "workspace-write"),
    false,
  );
  await assert.rejects(lstat(join(f.projectPath, "reports")), {
    code: "ENOENT",
  });
});

test("project commit selection overrides a runner custom default before execution plan discovery", async (t) => {
  const f = await createFixture(t);
  const configurationPath = join(
    f.projectPath,
    "LOCAL_ARTIFACTS",
    "agent-runner.json",
  );
  await mkdir(join(f.projectPath, "LOCAL_ARTIFACTS"));
  await writeFile(
    configurationPath,
    JSON.stringify({
      schemaVersion: 1,
      pipelines: { "plan-execution": { planKind: "commit" } },
    }),
  );
  await writeFile(join(f.taskPath, "plan.md"), PLAN);
  const workspace = createWorkspaceService();
  const adapter = createExecutionAdapter();
  const runner = runnerFor(
    f,
    { codex: adapter },
    {
      configuration: {
        schemaVersion: 1,
        defaultBackend: "codex",
        pipelines: { "plan-execution": { planKind: "custom" } },
      },
      git: {
        async preflight() {
          return { snapshot: { projectPath: f.projectPath } };
        },
        async inspectPath(request) {
          return {
            ...(await workspace.inspectPath(request)),
            ignored: true,
            tracked: false,
          };
        },
      },
    },
  );
  const input = {
    pipelineId: "plan-execution",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  };
  assert.equal(
    (await runner.validateBoundary(input)).projectPath,
    f.projectPath,
  );
  const { run } = await runner.create(input);
  assert.equal(run.workspace.kind, "git");
  assert.equal(run.pipelineState.settings.planKind, "commit");
  assert.equal(run.projectConfigurationProtection.path, configurationPath);
  assert.deepEqual(adapter.calls, []);
});

for (const mode of ["independent", "lazy", "combined"]) {
  test(`${mode} executes sequential analysis and output steps without Git or automatic coding checks`, async (t) => {
    const f = await fixture(t, mode);
    const { providerPolicies } = f.currentRun;
    assert.deepEqual(
      f.probes.map(({ access }) => access),
      mode === "lazy" ? ["read-only"] : ["read-only", "read-only"],
    );
    assert.deepEqual(providerPolicies.worker.supportedAccess, ["read-only"]);
    if (mode === "lazy") {
      assert.deepEqual(Object.keys(providerPolicies), ["worker"]);
    } else {
      assert.deepEqual(providerPolicies.reviewer.supportedAccess, [
        "read-only",
      ]);
      assert.equal(providerPolicies.arbiter, null);
    }
    const { run } = await f.run();
    assert.equal(
      run.pipelineState.workflowState,
      "DONE",
      JSON.stringify(run.pause),
    );
    assert.deepEqual(run.pipelineState.completedCommits, []);
    assert.deepEqual(run.pipelineState.requiredChecks, []);
    assert.equal(run.pipelineState.customResults.accepted.length, 2);
    assert.equal(
      run.pipelineState.customResults.accepted[0].result.outputPaths.length,
      0,
    );
    assert.equal(
      run.pipelineState.customResults.accepted[1].previous,
      run.pipelineState.customResults.accepted[0].receipt,
    );
    assert.equal(await readFile(join(f.taskPath, "plan.md"), "utf8"), f.plan);
    assert.match(await readFile(f.output, "utf8"), /source.md/u);
    for (const step of [1, 2]) {
      const phases = f.calls
        .filter((call) => call.step === step)
        .map((call) => call.phase);
      assert.equal(phases.filter((phase) => phase === "implement").length, 1);
      assert.ok(phases.includes("finalize") && phases.includes("confirm"));
      if (mode !== "independent")
        assert.ok(
          phases.includes("check-and-fix") && phases.includes("clean-confirm"),
        );
      if (mode !== "lazy") assert.ok(phases.includes("review"));
    }
    assert.ok(
      f.calls.every(({ request }) => request.access !== "local-commit"),
    );
    assert.ok(f.probes.every((probe) => probe.access !== "local-commit"));
    if (mode === "lazy")
      assert.ok(f.calls.every(({ role }) => role === "worker"));
    if (mode === "combined") {
      const writable = /never as reserved-check coverage/u;
      const review = /Source observation or overlap alone is not a violation/u;
      const markers = {
        implement: writable,
        "check-and-fix": writable,
        "clean-confirm": review,
        review,
        confirm: review,
      };
      for (const { phase, request } of f.calls) {
        if (!Object.hasOwn(markers, phase)) continue;
        for (const prompt of [request.prompt, request.recoveryPrompt])
          if (prompt !== undefined) assert.match(prompt, markers[phase]);
      }
    }
  });
}

test("custom reconstruction rejects writable policy drift before another turn", async (t) => {
  let interrupted = false;
  let policy = "initial";
  const f = await fixture(t, "combined", {
    writablePolicy: () => policy,
    beforeTurn({ saved, request }) {
      if (request.access === "workspace-write")
        assert.deepEqual(
          saved.pipelineState.customWritePolicy.supportedAccess,
          ["workspace-write"],
        );
      if (
        !interrupted &&
        saved.pipelineState.currentStep === 2 &&
        saved.activeTurn.phase === "implement"
      ) {
        interrupted = true;
        throw Object.assign(new Error("Provider temporarily unavailable"), {
          recoverable: true,
        });
      }
    },
  });
  const { run: paused } = await f.run();
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pipelineState.customResults.accepted.length, 1);
  const receipt = structuredClone(paused.pipelineState.customWritePolicy);
  assert.deepEqual(receipt.supportedAccess, ["workspace-write"]);
  const calls = f.calls.length;
  policy = "changed";
  await assert.rejects(f.run(), { code: "ERR_PROVIDER_POLICY_CHANGED" });
  const run = f.currentRun;
  assert.equal(f.calls.length, calls);
  assert.deepEqual(run.pipelineState.customWritePolicy, receipt);
  assert.deepEqual(run.providerPolicies, paused.providerPolicies);
  assert.deepEqual(run.workspace, paused.workspace);
  assert.deepEqual(
    run.pipelineState.customResults.accepted,
    paused.pipelineState.customResults.accepted,
  );
});

test("a legacy full baseline above state capacity stops for a fresh custom run", async (t) => {
  let oversized = false;
  let interrupted = false;
  const f = await fixture(t, "combined", {
    syntheticEntries: () =>
      oversized
        ? Array.from({ length: 10_001 }, (_, index) => ({
            path: join(f.projectPath, "reports", `generated-${index}.md`),
            kind: "file",
            mode: 0o644,
            size: 0,
            hash: "0".repeat(64),
            identity: { device: "0", inode: String(index), mode: "33188" },
            modifiedNs: "0",
            changedNs: "0",
          }))
        : [],
    beforeTurn({ saved }) {
      if (
        saved.pipelineState.currentStep !== 2 ||
        saved.activeTurn.phase !== "implement"
      )
        return;
      if (!interrupted) {
        interrupted = true;
        throw Object.assign(new Error("Provider temporarily unavailable"), {
          recoverable: true,
        });
      }
      oversized = true;
    },
  });
  const { run: paused } = await f.run();
  assert.equal(paused.pause.reason, "backend_unavailable");
  const earlier = structuredClone(paused.pipelineState.customResults.accepted);
  const compact = paused.pipelineState.repositoryBaseline;
  f.currentRun = {
    ...paused,
    pipelineState: {
      ...paused.pipelineState,
      repositoryBaseline: {
        ...(await f.workspace.snapshot({ allowedPaths: compact.allowedPaths })),
        contentFingerprint: compact.contentFingerprint,
      },
    },
  };
  const { run } = await f.run();
  assert.equal(run.pause.reason, "plan_revision_required");
  assert.equal(run.pause.code, "ERR_CUSTOM_BASELINE_CAPACITY");
  assert.match(run.pause.explanation, /10,000-entry state capacity/u);
  assert.equal(
    Object.hasOwn(run.pipelineState.repositoryBaseline, "entries"),
    true,
  );
  assert.deepEqual(run.pipelineState.customResults.accepted, earlier);
  const calls = f.calls.length;
  assert.equal(f.calls.at(-1).phase, "implement");
  await f.run();
  assert.equal(f.calls.length, calls);
});

test("output preparation cannot adopt content added before its identity checkpoint", async (t) => {
  const f = await fixture(t, "combined", {
    missingOutputRoot: true,
    afterOutputPreparation: ({ output }) =>
      writeFile(output, "Unexpected content.\n"),
  });
  await assert.rejects(f.run(), { code: "ERR_READ_ONLY_REPOSITORY_CHANGED" });
  assert.equal(
    f.currentRun.pipelineState.customResults.preparation.prepared,
    null,
  );
  assert.equal(
    f.calls.some(({ phase }) => phase === "implement"),
    false,
  );
  assert.equal(await readFile(f.output, "utf8"), "Unexpected content.\n");
});

test("terminal confirmation cannot mutate outputs or accept changed content", async (t) => {
  let changed = false;
  const f = await fixture(t, "combined", {
    async beforeTurn({ saved, output }) {
      if (
        saved.pipelineState.currentStep === 2 &&
        saved.activeTurn.phase === "confirm" &&
        !changed
      ) {
        changed = true;
        await writeFile(output, "Unexpected replacement.\n");
      }
    },
  });
  const stopped = await f.run();
  assert.deepEqual(stopped.run.pause, {
    reason: "read_only_agent_mutated_repository",
    code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
  });
  const projected = getPipeline("plan-execution").projections.pause(
    stopped.run,
  );
  assert.deepEqual(projected.evidence, [
    "Changed snapshot domains: unavailable.",
  ]);
  assert.deepEqual(projected.nextActions, [
    { type: "start-new-run", requirement: "uncontaminated-worktree" },
  ]);
  assert.equal(f.calls.filter(({ phase }) => phase === "implement").length, 2);
  assert.equal(f.currentRun.pipelineState.customResults.accepted.length, 1);
  assert.equal(await readFile(f.output, "utf8"), "Unexpected replacement.\n");
});

test("custom trusted validation binds the workspace bytes while semantic gates bind the result", async (t) => {
  const f = await fixture(t, "combined", { trusted: true });
  const { run } = await f.run();
  assert.equal(
    run.pipelineState.workflowState,
    "DONE",
    JSON.stringify(run.pause),
  );
  assert.equal(f.trustedCalls.length, 2);
  const command = run.pipelineState.trustedValidation.commands[0];
  for (const request of f.trustedCalls) {
    assert.equal(request.commandIdentity, command.identity);
    assert.deepEqual(request.snapshot.commands[0].arguments, [
      "verify-result.js",
    ]);
    assert.notEqual(
      request.bindings.contentFingerprint,
      run.pipelineState.customResults.accepted[0].resultFingerprint,
    );
  }
  assert.equal(
    run.pipelineState.finalizationResult.checks[0].executor,
    "runner",
  );
  assert.equal(
    run.pipelineState.finalizationResult.checks[0].commandIdentity,
    command.identity,
  );
});

test("misreported result-only edits consume bounded output correction without accepting new analysis", async (t) => {
  let checks = 0;
  const f = await fixture(t, "lazy", {
    beforeTurn({ saved }) {
      if (saved.pipelineState.workflowState !== "CHECK_AND_FIX") return;
      checks += 1;
      return {
        status: "UNCHANGED",
        summary: "Claimed unchanged analysis.",
        reason: "",
        question: "",
        whyBlocked: "",
        options: [],
        evidence: [],
        customResult: {
          ...saved.pipelineState.customCandidate,
          analysis: `Different proposed analysis ${checks}.`,
        },
      };
    },
  });
  const { run } = await f.run();
  assert.equal(run.pause.reason, "lazy_output_invalid");
  assert.equal(checks, 2);
  assert.equal(run.pipelineState.customResults.accepted.length, 0);
  assert.equal(
    run.pipelineState.customCandidate.analysis,
    f.result(1).analysis,
  );
});

test("inactive custom results receive bounded output correction without accepting result data", async (t) => {
  let attempts = 0;
  const f = await fixture(t, "lazy", {
    beforeTurn({ saved }) {
      if (saved.pipelineState.workflowState !== "CHECK_AND_FIX") return;
      attempts += 1;
      return {
        status: "BLOCKED",
        summary: "",
        reason: "A fixture dependency is unavailable.",
        question: "",
        whyBlocked: "",
        options: [],
        evidence: ["The fixture dependency could not be opened."],
        customResult: {
          ...saved.pipelineState.customCandidate,
          analysis: "Result data cannot be accepted from a blocked outcome.",
        },
      };
    },
  });
  const { run } = await f.run();
  assert.equal(run.pause.reason, "lazy_output_invalid");
  assert.equal(attempts, 2);
  assert.equal(run.pipelineState.customResults.accepted.length, 0);
  assert.equal(
    run.pipelineState.customCandidate.analysis,
    f.result(1).analysis,
  );
  assert.equal(
    run.pipelineState.pendingLazyCorrection.diagnostics[0].constraint,
    "null-for-inactive-status",
  );
});

test("repository-contained custom execution shares canonical exclusion and leaves Git controls untouched", async (t) => {
  const f = await fixture(t, "combined", { admit: true, contained: true });
  const paths = ["HEAD", "config"].map((name) =>
    join(f.repositoryPath, ".git", name),
  );
  const before = await Promise.all(paths.map((path) => readFile(path, "utf8")));
  assert.equal(f.currentRun.workspace.leasePath, f.repositoryPath);
  assert.equal(f.currentRun.workspace.policy.workspacePath, f.projectPath);
  const { run } = await f.run();
  assert.equal(
    run.pipelineState.workflowState,
    "DONE",
    JSON.stringify(run.pause),
  );
  assert.deepEqual(
    await Promise.all(paths.map((path) => readFile(path, "utf8"))),
    before,
  );
  await assert.rejects(readFile(join(f.repositoryPath, ".git", "index")), {
    code: "ENOENT",
  });
  assert.deepEqual(run.pipelineState.completedCommits, []);
  assert.deepEqual(run.pipelineState.requiredChecks, []);
});

test("explicit custom finalization guidance is frozen and reviewed without automatic coding gates", async (t) => {
  const f = await fixture(t, "combined", { finalization: "review/SKILL.md" });
  const { run } = await f.run();
  assert.equal(
    run.pipelineState.workflowState,
    "DONE",
    JSON.stringify(run.pause),
  );
  assert.equal(
    run.pipelineState.finalizationGuidance.skillPath,
    "review/SKILL.md",
  );
  assert.deepEqual(run.workspace.policy.infrastructurePaths, [
    join(f.projectPath, "review/SKILL.md"),
  ]);
  assert.deepEqual(
    run.pipelineState.finalizationResult.validationInfrastructure,
    ["review/SKILL.md"],
  );
  assert.deepEqual(run.pipelineState.requiredChecks, []);
  assert.equal(run.pipelineState.customResults.accepted.length, 2);
});

for (const phase of ["bootstrap", "finalize"]) {
  test(`custom ${phase} corrects an unselected external guidance label before workspace inspection`, async (t) => {
    let injected = false;
    let correction;
    const f = await fixture(t, "combined", {
      finalization: "review/SKILL.md",
      afterTransition({ pipelineState }) {
        const corrections =
          phase === "bootstrap"
            ? pipelineState.bootstrapCorrections
            : pipelineState.finalizationCorrections;
        if (corrections.length) correction = corrections.at(-1);
      },
      beforeTurn({ saved }) {
        if (injected || saved.activeTurn.phase !== phase) return;
        injected = true;
        const skillPath = saved.pipelineState.finalizationGuidance.skillPath;
        const inventory = {
          requiredChecks: [],
          validationInfrastructure: [skillPath, "finalization://other.md"],
        };
        if (phase === "bootstrap")
          return {
            result: {
              stepAssessment: {
                step: 1,
                subject: "Analyze evidence",
                disposition: "CURRENT",
                evidence: [],
              },
              summary: "Inspect the result against the traceability criterion.",
              ...inventory,
              capabilityRequirements: [],
              environmentBlockers: [],
            },
          };
        return {
          status: "PASS",
          summary: "Inspected the result against its criterion.",
          skillPath,
          ...inventory,
          checks: [],
          issues: [],
          reason: "",
          question: "",
          whyBlocked: "",
          options: [],
          evidence: [],
        };
      },
    });
    const { run } = await f.run();
    assert.equal(
      run.pipelineState.workflowState,
      "DONE",
      JSON.stringify(run.pause),
    );
    assert.ok(injected);
    assert.equal(correction.attempt, 1);
    assert.deepEqual(
      correction.diagnostics.map(({ field, constraint }) => ({
        field,
        constraint,
      })),
      [
        {
          field: "validationInfrastructure[1]",
          constraint: "existing-canonical-repository-file",
        },
      ],
    );
    assert.deepEqual(run.pipelineState.validationInfrastructure, [
      "review/SKILL.md",
    ]);
    assert.equal(run.pipelineState.customResults.accepted.length, 2);
  });
}
