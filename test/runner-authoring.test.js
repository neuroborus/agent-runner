import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import { serializeCustomPlan } from "@agent-runner/custom-plan";

import {
  CODEX_APP_SERVER_PROCESS,
  CodexAdapterError,
} from "../src/agents/index.js";
import { createGitService } from "../src/git/index.js";
import { getPipeline } from "../src/pipeline-registry.js";
import { createRunner } from "../src/runner/index.js";
import { reviewTransportFixture } from "./support/review-transport.js";
import {
  authoringFixture as fixture,
  criteria,
  emptyDecision,
  reviewTransportDiagnostic,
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
  const pid = 123456;
  let loseClearAcknowledgement = false;
  let proposed;
  const f = await fixture(
    t,
    { planKind: "custom" },
    {
      storeOptions: {
        processIdentity: (pid) => ({
          bootId: "11111111-1111-4111-8111-111111111111",
          startTicks: String(pid),
        }),
        onTransitionBoundary(boundary) {
          if (loseClearAcknowledgement && boundary === "event-appended") {
            loseClearAcknowledgement = false;
            throw new Error("Process clear publication was interrupted.");
          }
        },
      },
      wrapStore: (store) => ({
        ...store,
        transitionRun(lease, patch, options, guard) {
          if (patch.pause?.reason === "review_transport_lost") {
            proposed = { patch, options, guard };
            throw new Error("Pause append refused.");
          }
          return store.transitionRun(lease, patch, options, guard);
        },
      }),
    },
  );
  const plan = serializeCustomPlan({
    kind: "custom",
    criteria,
    inputs: [],
    outputs: [],
    steps: [
      {
        number: 1,
        title: "Summarize evidence",
        work: "Read the task and record unavailable references.",
        expectedResults: "A traceable summary with explicit evidence gaps.",
        criterionRefs: ["traceability"],
      },
    ],
  });
  const loss = new CodexAdapterError("Private native transport details", {
    ...reviewTransportDiagnostic,
    ambiguous: true,
  });
  f.queue.push(
    { status: "READY", questions: [], criteria },
    { status: "DRAFT", plan, ...emptyDecision },
    async (request) => {
      const scope = { purpose: CODEX_APP_SERVER_PROCESS };
      await request.onProcess(pid, null, undefined, scope);
      await request.onSessionCreated("reviewer-child");
      loseClearAcknowledgement = true;
      await request.onProcess(null, null, undefined, scope);
      assert.equal(loseClearAcknowledgement, false);
      throw loss;
    },
  );
  await assert.rejects(f.runner.run(f.input), /Pause append refused/u);
  const runId = f.calls.at(-1).sessionNaming.runId;
  const { runStore } = f.reopen();
  const checkpoint = await runStore.loadRun(runId);
  assert.equal(checkpoint.pipelineState.draft, plan);
  assert.equal(checkpoint.observations.attempts.at(-1).status, "failed");
  const { patch, options, guard } = proposed;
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

  const directory = await runStore.getRunDirectory(runId);
  const eventsPath = join(directory, "events.jsonl");
  const source = await readFile(eventsPath, "utf8");
  const events = () => source.trimEnd().split("\n").map(JSON.parse);
  const replaceHistory = async (records, causeCode) => {
    await writeFile(
      eventsPath,
      records.map((event) => JSON.stringify(event)).join("\n") + "\n",
    );
    await assert.rejects(
      f.reopen().runStore.loadRun(runId),
      (error) =>
        error.code === "ERR_INVALID_EVENT_LOG" &&
        (causeCode === undefined || error.cause?.code === causeCode),
    );
  };
  const unrelatedChild = { role: "planner", sessionId: "unrelated-child" };
  const childActivity = {
    actor: "planner",
    phase: "session",
    kind: "started",
    message: "planner session recorded.",
  };
  const appendUnrelatedChild = async (journal) => {
    const records = journal.trimEnd().split("\n").map(JSON.parse);
    const { state, ...event } = records.at(-1);
    const revision = state.revision + 1;
    records.push({
      ...event,
      revision,
      activity: childActivity,
      state: {
        ...state,
        revision,
        sessionLineage: {
          ...state.sessionLineage,
          children: [...state.sessionLineage.children, unrelatedChild],
        },
      },
    });
    await replaceHistory(records, "ERR_REVIEW_TRANSPORT_BINDING");
    await writeFile(eventsPath, journal);
  };
  const pausedLease = await runStore.acquireRunLease(runId);
  try {
    await assert.rejects(
      runStore.recordChildSession(pausedLease, unrelatedChild, {
        activity: childActivity,
      }),
      { code: "ERR_REVIEW_TRANSPORT_BINDING" },
    );
  } finally {
    await pausedLease.release();
  }
  await appendUnrelatedChild(source);
  const altered = events();
  const reviewStart = altered.findIndex(
    (event) => event.state.activeTurn?.role === "reviewer",
  );
  for (const { state } of altered.slice(reviewStart + 1)) {
    const draft = plan.replace("Summarize evidence", "Summarize sources");
    const draftFingerprint = createHash("sha256").update(draft).digest("hex");
    Object.assign(state.pipelineState, { draft, draftFingerprint });
    if (state.pause !== null) state.pause.draftFingerprint = draftFingerprint;
  }
  await replaceHistory(altered, "ERR_REVIEW_TRANSPORT_BINDING");

  for (const replace of [
    (attempt) => {
      attempt.checkpoint = "review:read-only:other";
    },
    (attempt) => {
      if (attempt.status === "failed") attempt.status = "completed";
    },
  ]) {
    const altered = events();
    const id = paused.observations.attempts.at(-1).id;
    for (const { state } of altered) {
      const attempt = state.observations?.attempts.find(
        (attempt) => attempt.id === id,
      );
      if (attempt !== undefined) replace(attempt);
    }
    await replaceHistory(altered);
  }
  await writeFile(eventsPath, source);

  const statePath = join(directory, "state.json");
  const originalState = await readFile(statePath);
  const replacement = plan.replace("Summarize evidence", "Summarize sources");
  const replacementHash = createHash("sha256")
    .update(replacement)
    .digest("hex");
  const planPath = join(f.taskPath, "plan.md");
  const transcriptPath = join(f.taskPath, "clarifications.md");
  const transcript = await readFile(transcriptPath);
  const approval = { status: "APPROVED", findings: [], ...emptyDecision };
  f.queue.push((request) => {
    assert.equal(request.session, undefined);
    return approval;
  });
  const staleSession = f.reopen(undefined, {
    buildRunner(options) {
      const { codex } = options.adapters;
      return createRunner({
        ...options,
        adapters: {
          codex: {
            ...codex,
            async run(request) {
              return {
                ...(await codex.run(request)),
                sessionId: paused.sessionLineage.children.at(-1).sessionId,
              };
            },
          },
        },
      });
    },
  });
  await assert.rejects(staleSession.runner.resume({ runId }), {
    code: "ERR_INVALID_PLAN_AUTHORING_OUTPUT",
  });
  const refusedSession = await staleSession.runStore.loadRun(runId);
  assert.equal(refusedSession.pipelineState.reviewApproved, false);
  assert.deepEqual(refusedSession.sessionLineage, paused.sessionLineage);
  await assert.rejects(readFile(planPath), { code: "ENOENT" });
  await writeFile(eventsPath, source);
  await writeFile(statePath, originalState);

  const findings = {
    status: "FINDINGS",
    findings: [
      {
        id: "scope",
        description: "Identify the source scope.",
        evidence: ["The draft does not state the source scope."],
      },
    ],
    ...emptyDecision,
  };
  const decision = {
    status: "PRODUCT_DECISION_REQUIRED",
    findings: [],
    question: "Which source should the report cover?",
    options: ["The summary", "The full report"],
    whyBlocked: "The available sources support incompatible scopes.",
    evidence: ["The task does not select a scope."],
  };
  for (const outcome of [null, approval, findings, decision]) {
    const callsBefore = f.calls.length;
    if (outcome !== null)
      f.queue.push((request) => {
        assert.ok(request.prompt.includes(plan));
        return outcome;
      });
    const injected = f.reopen((store) => {
      const substitute = (lease, run) =>
        store.transitionRun(lease, {
          pipelineState: {
            ...run.pipelineState,
            draft: replacement,
            draftFingerprint: replacementHash,
          },
        });
      return {
        ...store,
        async startAgentTurn(lease, ...args) {
          const reserved = await store.startAgentTurn(lease, ...args);
          if (outcome === null) await substitute(lease, reserved);
          return reserved;
        },
        async finishAgentTurn(lease, ...args) {
          const retired = await store.finishAgentTurn(lease, ...args);
          return outcome !== null ? substitute(lease, retired) : retired;
        },
      };
    });
    await assert.rejects(injected.runner.resume({ runId }), {
      code: "ERR_REVIEW_TRANSPORT_BINDING",
    });
    assert.equal(f.calls.length, callsBefore + Number(outcome !== null));
    const rejected = await f.reopen().runStore.loadRun(runId);
    assert.deepEqual(rejected.pipelineState, {
      ...paused.pipelineState,
      workflowState: "REVIEW",
      draft: replacement,
      draftFingerprint: replacementHash,
    });
    assert.deepEqual(rejected.counters, paused.counters);
    assert.deepEqual(await readFile(transcriptPath), transcript);
    await assert.rejects(readFile(planPath), { code: "ENOENT" });
    await writeFile(eventsPath, source);
    await writeFile(statePath, originalState);
  }
  const callsBefore = f.calls.length;
  const lostStart = f.reopen((store) => ({
    ...store,
    async startAgentTurn(...args) {
      await store.startAgentTurn(...args);
      throw new Error("Lost retry acknowledgement.");
    },
  }));
  await assert.rejects(
    lostStart.runner.resume({ runId }),
    /Lost retry acknowledgement/u,
  );
  const resumed = f.reopen();
  const reserved = await resumed.runStore.loadRun(runId);
  assert.equal(reserved.pause, null);
  assert.deepEqual(reserved.activeTurn, { role: "reviewer", phase: "review" });
  assert.equal(f.calls.length, callsBefore);
  const reservedSource = await readFile(eventsPath, "utf8");
  await appendUnrelatedChild(reservedSource);
  const approvalActivity = {
    actor: "reviewer",
    phase: "review",
    kind: "approved",
    message: "Plan review approved.",
  };
  const retryLease = await resumed.runStore.acquireRunLease(runId);
  try {
    await assert.rejects(
      resumed.runStore.recordChildSession(
        retryLease,
        { role: "reviewer", sessionId: "unobserved-child" },
        { activity: { ...childActivity, actor: "reviewer" } },
      ),
      { code: "ERR_REVIEW_TRANSPORT_BINDING" },
    );
  } finally {
    await retryLease.release();
  }
  for (const completed of [false, true]) {
    const { runStore: store } = f.reopen();
    const lease = await store.acquireRunLease(runId);
    let retired;
    let fabricatedApproval;
    try {
      if (completed) {
        const identity = {
          role: "reviewer",
          checkpoint: "review:read-only:planning",
        };
        const started = await store.startObservationAttempt(lease, identity);
        const { id } = started.observations.attempts.at(-1);
        await store.recordObservationBatch(lease, { ...identity, id }, [], {
          status: "completed",
          structuredResultBytes: Buffer.byteLength(JSON.stringify(approval)),
        });
      }
      retired = await store.finishAgentTurn(lease, reserved.activeTurn);
      assert.deepEqual(retired.sessionLineage, paused.sessionLineage);
      if (completed) {
        assert.equal(retired.observations.attempts.at(-1).status, "completed");
      } else {
        assert.deepEqual(retired.observations, paused.observations);
      }
      fabricatedApproval = {
        ...retired.pipelineState,
        workflowState: "VALIDATE",
        reviewApproved: true,
      };
      await assert.rejects(
        store.transitionRun(
          lease,
          { pipelineState: fabricatedApproval },
          { activity: approvalActivity },
        ),
        { code: "ERR_REVIEW_TRANSPORT_BINDING" },
      );
    } finally {
      await lease.release();
    }
    const retiredSource = await readFile(eventsPath, "utf8");
    const recordedAt = new Date(
      Date.parse(retired.updatedAt) + 1,
    ).toISOString();
    const revision = retired.revision + 1;
    await replaceHistory(
      [
        ...retiredSource.trimEnd().split("\n").map(JSON.parse),
        {
          schemaVersion: retired.schemaVersion,
          runId,
          revision,
          recordedAt,
          activity: approvalActivity,
          state: {
            ...retired,
            revision,
            updatedAt: recordedAt,
            pipelineState: fabricatedApproval,
          },
        },
      ],
      "ERR_REVIEW_TRANSPORT_BINDING",
    );
    await writeFile(eventsPath, completed ? retiredSource : reservedSource);
    if (!completed) await writeFile(statePath, JSON.stringify(reserved));
  }
  await assert.rejects(readFile(planPath), { code: "ENOENT" });

  f.queue.push((request) => {
    assert.equal(request.session, undefined);
    assert.ok(request.recoveryPrompt.includes(plan));
    return { status: "APPROVED", findings: [], ...emptyDecision };
  });
  assert.equal(
    (await resumed.runner.resume({ runId })).run.pipelineState.workflowState,
    "DONE",
  );
  assert.equal(f.calls.length, callsBefore + 1);
  assert.equal(await readFile(join(f.taskPath, "plan.md"), "utf8"), plan);

  // Reopen the settlement predecessor and legally append a different draft.
  // The next pause agrees with that predecessor, but not with the start.
  const prefix = source.trimEnd().split("\n").slice(0, -1).join("\n") + "\n";
  await writeFile(eventsPath, prefix);
  await writeFile(join(directory, "state.json"), JSON.stringify(checkpoint));
  const { runStore: freshStore } = f.reopen();
  const replacementLease = await freshStore.acquireRunLease(runId);
  try {
    const draft = plan.replace("Summarize evidence", "Summarize sources");
    const draftFingerprint = createHash("sha256").update(draft).digest("hex");
    const changed = await freshStore.transitionRun(replacementLease, {
      pipelineState: { ...checkpoint.pipelineState, draft, draftFingerprint },
    });
    await assert.rejects(
      freshStore.transitionRun(
        replacementLease,
        {
          ...patch,
          pipelineState: { ...patch.pipelineState, draft, draftFingerprint },
          pause: { ...patch.pause, draftFingerprint },
        },
        { ...options, expectedRevision: changed.revision },
        guard,
      ),
      {
        code: "ERR_REVIEW_TRANSPORT_BINDING",
      },
    );
  } finally {
    await replacementLease.release();
  }
});
