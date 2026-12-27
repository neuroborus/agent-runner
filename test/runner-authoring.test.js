import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import { CodexAdapterError } from "../src/agents/index.js";
import { createGitService } from "../src/git/index.js";
import { getPipeline } from "../src/pipeline-registry.js";
import { reviewTransportFixture } from "./support/review-transport.js";
import {
  authoringFixture as fixture,
  criteria,
  emptyDecision,
  reviewTransportDiagnostic,
  reviewTransportPauseProposal,
} from "./support/runner-authoring.js";

test("Runner acknowledges a child before a bounded naming rejection without consuming a retry", async (t) => {
  const f = await fixture(t, {
    planKind: "custom",
    mode: "lazy",
    criteriaPath: "criteria.md",
  });
  f.queue.push(async (request) => {
    assert.match(request.sessionNaming.runId, /^[a-f0-9-]{36}$/u);
    assert.equal(request.sessionNaming.role, "planner");
    assert.equal(request.sessionNaming.pipeline, "plan-authoring");
    await request.onSessionCreated("child-1");
    const before = await f.runStore.loadRun(request.sessionNaming.runId);
    assert.equal(before.sessionLineage.children[0].sessionId, "child-1");
    await request.onSessionNaming({ status: "rejected" });
    const after = await f.runStore.loadRun(before.runId);
    for (const field of [
      "pipelineState",
      "counters",
      "activeTurn",
      "observations",
      "availabilityRetry",
      "inactivityRecovery",
    ])
      assert.deepEqual(after[field], before[field]);
    return {
      status: "QUESTIONS",
      questions: [
        {
          question: "Which evidence is in scope?",
          whyItMatters: "It determines coverage.",
        },
      ],
      criteria: [],
    };
  });
  const { run } = await f.runner.run(f.input);
  assert.equal(run.pause.reason, "clarification_answers_required");
  assert.equal(f.calls.length, 1);
  assert.equal(run.sessionLineage.children.length, 1);
  assert.equal(Object.hasOwn(run.sessionLineage.children[0], "naming"), false);
  const history = await f.runStore.loadRunHistory(run.runId);
  const naming = history.events.filter(
    (event) => event.activity?.kind === "session-naming",
  );
  assert.equal(naming.length, 1);
  assert.deepEqual(naming[0].activity, {
    actor: "planner",
    phase: "session",
    kind: "session-naming",
    message: "Session naming: rejected.",
  });
});

test("a lost naming transport pauses with its durable child and resumes the complete original request", async (t) => {
  const f = await fixture(t, {
    planKind: "custom",
    mode: "lazy",
    criteriaPath: "criteria.md",
  });
  f.queue.push(async (request) => {
    await request.onSessionCreated("child-1");
    await request.onSessionNaming({ status: "unavailable" });
    throw new CodexAdapterError("Session naming requires request recovery.", {
      code: "ERR_CODEX_SESSION_NAMING_UNAVAILABLE",
      method: "thread/name/set",
      recoverable: true,
    });
  });
  const { run: paused } = await f.runner.run(f.input);
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.code, "ERR_CODEX_SESSION_NAMING_UNAVAILABLE");
  assert.equal(paused.sessionLineage.children.length, 1);
  assert.equal(paused.availabilityRetry, null);
  const counters = structuredClone(paused.counters);
  f.queue.push(async (request) => {
    assert.deepEqual(request.session, { mode: "continue", id: "child-1" });
    assert.equal(request.prompt, request.recoveryPrompt);
    assert.deepEqual(
      (await f.runStore.loadRun(paused.runId)).counters,
      counters,
    );
    return {
      status: "QUESTIONS",
      questions: [
        {
          question: "Which evidence is in scope?",
          whyItMatters: "It determines coverage.",
        },
      ],
      criteria: [],
    };
  });
  const { run: resumed } = await f.runner.resume({ runId: paused.runId });
  assert.equal(resumed.pause.reason, "clarification_answers_required");
  assert.equal(resumed.sessionLineage.children.length, 1);
  assert.deepEqual(resumed.counters, {
    ...counters,
    clarificationRounds: counters.clarificationRounds + 1,
  });
  assert.equal(f.calls.length, 2);
});

test("external project selection freezes custom directory configuration before Git inspection", async (t) => {
  const f = await fixture(t);
  const rootPath = join(f.root, "infrastructure");
  await mkdir(rootPath);
  const projectConfigurationPath = join(rootPath, "agent-runner.json");
  await writeFile(
    projectConfigurationPath,
    JSON.stringify({
      schemaVersion: 1,
      infrastructure: {
        schemaVersion: 1,
        placement: "external",
        projectPath: f.projectPath,
        rootPath,
      },
      pipelines: {
        "plan-authoring": {
          planKind: "custom",
          mode: "lazy",
          criteriaPath: "criteria.md",
        },
      },
    }),
  );
  const input = { ...f.input, projectConfigurationPath };
  assert.equal(
    (await f.runner.validateBoundary(input)).projectPath,
    f.projectPath,
  );
  const { run } = await f.runner.create(input);
  assert.equal(run.workspace.kind, "directory");
  assert.deepEqual(Object.keys(run.roles), ["planner"]);
  assert.equal(run.pipelineState.settings.planKind, "custom");
  assert.equal(run.projectConfigurationProtection.schemaVersion, 2);
  assert.equal(run.projectConfigurationProtection.infrastructureRoot, rootPath);
  assert.deepEqual(run.workspace.policy.configurationPaths, [
    projectConfigurationPath,
  ]);
  assert.deepEqual(
    (await f.runStore.loadRun(run.runId)).projectConfigurationProtection,
    run.projectConfigurationProtection,
  );
  await writeFile(projectConfigurationPath, '{"schemaVersion":1}\n');
  const stopped = await f.runner.resume({ runId: run.runId });
  assert.equal(stopped.run.pause.reason, "project_configuration_changed");
  assert.deepEqual(f.calls, []);
});

test("custom resume uses frozen selections and rejects source drift before another model turn", async (t) => {
  const f = await fixture(t, {
    planKind: "custom",
    mode: "lazy",
    criteriaPath: "criteria.md",
  });
  f.queue.push({
    status: "QUESTIONS",
    questions: [
      {
        question: "Which evidence is in scope?",
        whyItMatters: "It determines result coverage.",
      },
    ],
    criteria: [],
  });
  const { run } = await f.runner.run({
    ...f.input,
    settingOverrides: { sourceReferences: [f.source] },
  });
  assert.equal(run.pause.reason, "clarification_answers_required");
  f.setConfiguration({ schemaVersion: 1, defaultBackend: "codex" });
  await writeFile(f.source, "Changed evidence.\n");
  const transcript = await readFile(
    join(f.taskPath, "clarifications.md"),
    "utf8",
  );
  const resumed = await f.runner.resume({ runId: run.runId });
  assert.equal(resumed.run.pause.reason, "workspace_changed");
  assert.equal(resumed.run.pipelineState.settings.planKind, "custom");
  assert.equal(
    await readFile(join(f.taskPath, "clarifications.md"), "utf8"),
    transcript,
  );
  assert.equal(f.calls.length, 1);
});

test("criteria alone never select custom, and invalid kinds fail before provider work", async (t) => {
  const f = await fixture(t);
  await assert.rejects(
    f.runner.create({
      ...f.input,
      settingOverrides: { criteriaPath: "criteria.md" },
    }),
    /requires Git/u,
  );
  await assert.rejects(
    f.runner.create({ ...f.input, settingOverrides: { planKind: "unknown" } }),
    /planKind/u,
  );
  assert.deepEqual(f.probes, []);
  assert.deepEqual(f.calls, []);
});

test("artifact separation uses the effective project overrides", async (t) => {
  const f = await fixture(t, {
    planKind: "custom",
    criteriaPath: "task/plan.md",
    sourceReferences: ["task/clarifications.md"],
  });
  await mkdir(join(f.projectPath, "LOCAL_ARTIFACTS"));
  await writeFile(
    join(f.projectPath, "LOCAL_ARTIFACTS", "agent-runner.json"),
    JSON.stringify({
      schemaVersion: 1,
      pipelines: {
        "plan-authoring": {
          criteriaPath: "criteria.md",
          sourceReferences: [f.source],
        },
      },
    }),
  );
  assert.equal(
    (await f.runner.validateBoundary(f.input)).projectPath,
    f.projectPath,
  );
  const { run } = await f.runner.create(f.input);
  assert.equal(run.pipelineState.settings.criteriaPath, "criteria.md");
  assert.deepEqual(
    run.workspace.policy.inputPaths,
    [join(f.projectPath, "criteria.md"), join(f.taskPath, "task.md")].sort(),
  );
  assert.deepEqual(run.workspace.policy.sourcePaths, [f.source]);
  assert.deepEqual(f.calls, []);
});

test("planning artifacts cannot overwrite declared criteria or source inputs", async (t) => {
  const f = await fixture(t, { planKind: "custom" });
  await writeFile(join(f.taskPath, "plan.md"), "Existing source evidence.\n");
  await assert.rejects(
    f.runner.create({
      ...f.input,
      settingOverrides: { sourceReferences: [join(f.taskPath, "plan.md")] },
    }),
    /must not overlap/u,
  );
  await assert.rejects(
    f.runner.create({
      ...f.input,
      settingOverrides: { criteriaPath: join(f.taskPath, "plan.md") },
    }),
    /must not overlap/u,
  );
  assert.equal(
    await readFile(join(f.taskPath, "plan.md"), "utf8"),
    "Existing source evidence.\n",
  );
  assert.deepEqual(f.probes, []);
});

test("authoring rejects configuration collisions before replacing either artifact", async (t) => {
  for (const filename of ["clarifications.md", "plan.md"]) {
    await t.test(filename, async (t) => {
      const f = await fixture(t, { planKind: "custom" });
      const configurationPath = join(f.taskPath, filename);
      const content = '{"schemaVersion":1}\n';
      await writeFile(configurationPath, content);
      await assert.rejects(
        f.runner.create({
          ...f.input,
          projectConfigurationPath: configurationPath,
        }),
        { code: "ERR_UNSAFE_WORKSPACE_ACCESS" },
      );
      assert.equal(await readFile(configurationPath, "utf8"), content);
      assert.deepEqual(f.probes, []);
      assert.deepEqual(f.calls, []);
    });
  }
});

test("authoring artifacts cannot be published inside provider controls", async (t) => {
  const f = await fixture(t, { planKind: "custom" });
  const taskPath = join(f.projectPath, ".agents", "task");
  await mkdir(taskPath, { recursive: true });
  await writeFile(join(taskPath, "task.md"), "Plan a traceable summary.\n");
  await assert.rejects(f.runner.create({ ...f.input, taskPath }), {
    code: "ERR_UNSAFE_WORKSPACE_ACCESS",
  });
  for (const filename of ["clarifications.md", "plan.md"])
    await assert.rejects(readFile(join(taskPath, filename)), {
      code: "ENOENT",
    });
  assert.deepEqual(f.probes, []);
});

test("commit authoring from a subdirectory resolves repository-root configuration", async (t) => {
  const f = await fixture(t, {}, { git: createGitService() });
  await promisify(execFile)("git", ["init", "-q", f.projectPath]);
  const nestedPath = join(f.projectPath, "nested");
  const configurationPath = join(
    f.projectPath,
    "LOCAL_ARTIFACTS",
    "agent-runner.json",
  );
  await mkdir(nestedPath);
  await mkdir(join(f.projectPath, "LOCAL_ARTIFACTS"));
  await writeFile(join(f.projectPath, ".gitignore"), "/LOCAL_ARTIFACTS/\n");
  await writeFile(
    configurationPath,
    JSON.stringify({
      schemaVersion: 1,
      pipelines: { "plan-authoring": { mode: "lazy" } },
    }),
  );
  const input = { ...f.input, projectPath: nestedPath };
  assert.equal(
    (await f.runner.validateBoundary(input)).projectPath,
    f.projectPath,
  );
  const { run } = await f.runner.create(input);
  assert.equal(run.projectPath, f.projectPath);
  assert.equal(run.workspace.kind, "git");
  assert.equal(run.pipelineState.settings.mode, "lazy");
  assert.equal(run.pipelineState.settings.planKind, "commit");
  assert.equal(run.projectConfigurationProtection.path, configurationPath);
  assert.equal(run.projectConfigurationProtection.projectPath, f.projectPath);
  assert.deepEqual(f.calls, []);
});

test("custom authoring retains its selected subdirectory configuration scope", async (t) => {
  for (const configured of [false, true]) {
    await t.test(
      configured ? "configured kind" : "explicit kind",
      async (t) => {
        const f = await fixture(t, configured ? { planKind: "custom" } : {});
        await promisify(execFile)("git", ["init", "-q", f.projectPath]);
        const nestedPath = join(f.projectPath, "nested");
        await mkdir(nestedPath);
        await mkdir(join(f.projectPath, "LOCAL_ARTIFACTS"));
        await writeFile(
          join(f.projectPath, "LOCAL_ARTIFACTS", "agent-runner.json"),
          "Unselected repository-root configuration.\n",
        );
        const input = {
          ...f.input,
          projectPath: nestedPath,
          settingOverrides: configured ? {} : { planKind: "custom" },
        };
        assert.equal(
          (await f.runner.validateBoundary(input)).projectPath,
          nestedPath,
        );
        const { run } = await f.runner.create(input);
        assert.equal(run.projectPath, nestedPath);
        assert.equal(run.workspace.kind, "directory");
        assert.equal(run.workspace.leasePath, f.projectPath);
        assert.equal(run.projectConfigurationProtection, null);
        assert.deepEqual(f.calls, []);
      },
    );
  }
});

test("custom authoring rejects an unbound parent configuration without widening its scope", async (t) => {
  const f = await fixture(t);
  await promisify(execFile)("git", ["init", "-q", f.projectPath]);
  const projectPath = join(f.projectPath, "nested");
  await mkdir(projectPath);
  await mkdir(join(f.projectPath, "LOCAL_ARTIFACTS"));
  const projectConfigurationPath = join(
    f.projectPath,
    "LOCAL_ARTIFACTS",
    "agent-runner.json",
  );
  await writeFile(
    projectConfigurationPath,
    JSON.stringify({
      schemaVersion: 1,
      pipelines: { "plan-authoring": { planKind: "custom" } },
    }),
  );
  const input = { ...f.input, projectPath, projectConfigurationPath };
  await assert.rejects(f.runner.validateBoundary(input), {
    code: "ERR_PROJECT_CONFIGURATION_BINDING",
  });
  await assert.rejects(f.runner.create(input), {
    code: "ERR_PROJECT_CONFIGURATION_BINDING",
  });
  assert.deepEqual(f.probes, []);
  assert.deepEqual(f.calls, []);
});

test("external custom configuration cannot widen the requested directory to its bound worktree", async (t) => {
  const f = await fixture(t);
  await promisify(execFile)("git", ["init", "-q", f.projectPath]);
  const projectPath = join(f.projectPath, "nested");
  const rootPath = join(f.root, "infrastructure");
  await Promise.all([mkdir(projectPath), mkdir(rootPath)]);
  const projectConfigurationPath = join(rootPath, "agent-runner.json");
  await writeFile(
    projectConfigurationPath,
    JSON.stringify({
      schemaVersion: 1,
      infrastructure: {
        schemaVersion: 1,
        placement: "external",
        projectPath: f.projectPath,
        rootPath,
      },
      pipelines: { "plan-authoring": { planKind: "custom" } },
    }),
  );
  const input = { ...f.input, projectPath, projectConfigurationPath };
  await assert.rejects(f.runner.validateBoundary(input), {
    code: "ERR_PROJECT_CONFIGURATION_BINDING",
  });
  await assert.rejects(f.runner.create(input), {
    code: "ERR_PROJECT_CONFIGURATION_BINDING",
  });
  assert.deepEqual(f.probes, []);
  assert.deepEqual(f.calls, []);
});

test("external configuration drift at retry observation startup prevents Reviewer dispatch", async (t) => {
  const f = await reviewTransportFixture(t, {
    processKind: "simulated-app-server",
  });
  const rootPath = join(f.root, "infrastructure");
  await mkdir(rootPath);
  const projectConfigurationPath = join(rootPath, "agent-runner.json");
  await writeFile(
    projectConfigurationPath,
    JSON.stringify({
      schemaVersion: 1,
      infrastructure: {
        schemaVersion: 1,
        placement: "external",
        projectPath: f.projectPath,
        rootPath,
      },
    }),
  );
  const { run: paused } = await f.runner.run({
    ...f.input,
    projectConfigurationPath,
  });
  assert.equal(paused.pause.reason, "review_transport_lost");

  const observing = f.reopen((store) => ({
    ...store,
    async startObservationAttempt(...args) {
      const next = await store.startObservationAttempt(...args);
      await writeFile(projectConfigurationPath, "Changed configuration.\n");
      return next;
    },
  }));
  const callsBefore = f.calls.length;
  const { run } = await observing.runner.resume({ runId: paused.runId });
  assert.equal(f.calls.length, callsBefore);
  assert.equal(run.pause.reason, "project_configuration_changed");
  assert.equal(run.pause.code, "ERR_PROJECT_CONFIGURATION_CHANGED");
  assert.equal(run.pipelineState.draft, paused.pipelineState.draft);
  assert.equal(run.activeTurn, null);
  await assert.rejects(readFile(join(f.taskPath, "plan.md")), {
    code: "ENOENT",
  });
});

test("the registered review transport transition binds the start, its observation and the pause", async (t) => {
  const { f, plan, runId, runStore, checkpoint, patch, options, guard } =
    await reviewTransportPauseProposal(t);
  const lease = await runStore.acquireRunLease(runId);
  let paused;
  try {
    const append = (patch, revision = checkpoint.revision) =>
      runStore.transitionRun(
        lease,
        patch,
        { ...options, expectedRevision: revision },
        guard,
      );
    await assert.rejects(
      append({
        ...patch,
        pause: {
          ...patch.pause,
          diagnosticClass: "app_server_incomplete_drain",
        },
      }),
      { code: "ERR_INVALID_RUN_STATE" },
    );
    const substituted = plan.replace("Summarize evidence", "Summarize sources");
    const draftFingerprint = createHash("sha256")
      .update(substituted)
      .digest("hex");
    const substitution = {
      ...patch,
      pause: { ...patch.pause, draftFingerprint },
      pipelineState: {
        ...patch.pipelineState,
        draft: substituted,
        draftFingerprint,
      },
    };
    await assert.rejects(append(substitution), {
      code: "ERR_REVIEW_TRANSPORT_BINDING",
    });
    await assert.rejects(
      runStore.startAgentTurn(lease, checkpoint.activeTurn, {
        activity: getPipeline(checkpoint.pipelineId).reviewRetryActivity,
        expectedRevision: checkpoint.revision,
        pipelineState: checkpoint.pipelineState,
        resumePausedReview: true,
      }),
      { code: "ERR_REVIEW_TRANSPORT_BINDING" },
    );
    paused = await append(patch);
  } finally {
    await lease.release();
  }
  assert.equal(paused.pipelineState.reviewApproved, false);

  const pipeline = getPipeline(paused.pipelineId);
  assert.doesNotThrow(() => pipeline.validateResumeAction(paused, null));
  const invalid = {
    ...paused,
    pause: { ...paused.pause, code: "ERR_OTHER" },
  };
  assert.throws(() => pipeline.validateCheckpoint(invalid));
  const wrapped = {
    ...paused,
    pause: {
      reason: "operator_paused",
      operatorResume: {
        activeTurn: null,
        workflowState: "WAITING_FOR_USER",
        pause: invalid.pause,
      },
    },
  };
  assert.throws(() => pipeline.validateCheckpoint(wrapped));
  assert.deepEqual(pipeline.projections.pause(wrapped).nextActions, []);
  for (const reason of ["operator_paused", "operator_canceled"]) {
    const projected = pipeline.projections.pause({
      ...paused,
      pause: {
        reason,
        operatorResume: {
          activeTurn: null,
          workflowState: "WAITING_FOR_USER",
          pause: paused.pause,
        },
      },
    });
    const resumable = reason === "operator_paused";
    assert.equal(projected.resumeState, resumable ? "REVIEW" : null);
    assert.deepEqual(
      projected.nextActions,
      resumable ? [{ type: "resume", action: null }] : [],
    );
    assert.ok(
      projected.evidence.includes(
        `Adapter diagnostic: ${paused.pause.diagnosticClass}.`,
      ),
    );
    const [retainedBlocker] = projected.evidence;
    assert.doesNotMatch(retainedBlocker, /starts a fresh review/u);
    if (resumable) assert.match(retainedBlocker, /Resume restores that pause/u);
    else assert.doesNotMatch(retainedBlocker, /resume/iu);
  }
});
