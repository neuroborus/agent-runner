import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdir,
  mkdtemp,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import { serializeCustomPlan } from "@agent-runner/custom-plan";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";

import { ClaudeAdapterError, CodexAdapterError } from "../src/agents/index.js";
import { createClarificationService } from "../src/clarifications/index.js";
import { parseRunnerConfiguration } from "../src/config/index.js";
import { createGitService } from "../src/git/index.js";
import { main } from "../src/index.js";
import { createMcpControlPlane, createMcpServer } from "../src/mcp/index.js";
import { createRunner } from "../src/runner/index.js";
import { createRunStore } from "../src/state/index.js";

const criteria = [
  {
    id: "traceability",
    condition: "Trace each conclusion to the supplied evidence.",
  },
];
const emptyDecision = {
  question: "",
  options: [],
  whyBlocked: "",
  evidence: [],
};

async function fixture(
  t,
  settings = {},
  { git, claude = false, wrapStore = (store) => store } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "runner-custom-authoring-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const projectPath = join(root, "workspace");
  const taskPath = join(projectPath, "task");
  await mkdir(taskPath, { recursive: true });
  await writeFile(
    join(taskPath, "task.md"),
    "Plan an evidence-based summary.\n",
  );
  await writeFile(
    join(projectPath, "criteria.md"),
    "Trace each conclusion to supplied evidence.\n",
  );
  const source = join(root, "source.md");
  await writeFile(source, "Supplied evidence.\n");
  const calls = [];
  const probes = [];
  const stateRoot = join(root, "state");
  const runStore = wrapStore(createRunStore({ stateRoot }));
  let configuration = {
    schemaVersion: 1,
    defaultBackend: "codex",
    pipelines: { "plan-authoring": settings },
  };
  const queue = [];
  const adapter = {
    async probe(request) {
      probes.push(request);
      return {
        version: "fixture",
        readOnly: true,
        structuredOutput: true,
        declaredWorkspace: true,
        remoteWriteBlocked: true,
        nativeSessionContinuation: true,
        policyReceipt: {
          schemaVersion: 1,
          fingerprint: createHash("sha256")
            .update(JSON.stringify(request))
            .digest("hex"),
          supportedAccess: ["read-only"],
        },
      };
    },
    async run(request) {
      calls.push(request);
      assert.ok(queue.length > 0, "Unexpected model turn");
      const next = queue.shift();
      return {
        output: "structured",
        structured: typeof next === "function" ? await next(request) : next,
        sessionId:
          request.session?.mode === "continue"
            ? request.session.id
            : `child-${calls.length}`,
      };
    },
  };
  const createAuthoringRunner = (store) =>
    createRunner({
      adapters: { codex: adapter, ...(claude ? { claude: adapter } : {}) },
      runStore: store,
      clarifications: createClarificationService({ interactive: false }),
      git:
        git ??
        new Proxy(
          {},
          {
            get() {
              throw new Error(
                "Commit selection requires Git; custom selection must not inspect Git.",
              );
            },
          },
        ),
      loadConfiguration: async () =>
        parseRunnerConfiguration(JSON.stringify(configuration)),
    });
  const runner = createAuthoringRunner(runStore);
  return {
    projectPath,
    taskPath,
    root,
    source,
    calls,
    probes,
    queue,
    runner,
    runStore,
    setConfiguration(value) {
      configuration = value;
    },
    // A fresh store and Runner read the same durable state without caches.
    reopen() {
      const store = createRunStore({ stateRoot });
      return { runStore: store, runner: createAuthoringRunner(store) };
    },
    input: { pipelineId: "plan-authoring", projectPath, taskPath },
  };
}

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

test("a cold Reviewer permission settlement stays terminal through resume, configuration drift and status", async (t) => {
  const marker = "DO_NOT_PERSIST_DENIED_COMMAND";
  const f = await fixture(
    t,
    { roles: { reviewer: { backend: "claude" } } },
    {
      claude: true,
      wrapStore: (store) => ({
        ...store,
        async recordObservationBatch(lease, identity, records, options) {
          if (options?.status === "failed")
            throw new Error("Terminal observation write failed.");
          return store.recordObservationBatch(
            lease,
            identity,
            records,
            options,
          );
        },
        async transitionRun(...args) {
          const next = await store.transitionRun(...args);
          if (next.pipelineState.workflowState === "FAILED")
            throw new Error("Settlement acknowledgement was lost.");
          return next;
        },
      }),
    },
  );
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
          mode: "independent",
          criteriaPath: "criteria.md",
        },
      },
    }),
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
  const denial = new ClaudeAdapterError(`Denied ${marker}.`, {
    code: "ERR_CLAUDE_PERMISSION_DENIED",
    diagnosticClass: "permission_bash_unclassified",
  });
  let runId;
  f.queue.push(
    { status: "READY", questions: [], criteria },
    { status: "DRAFT", plan, ...emptyDecision },
    (request) => {
      runId = request.sessionNaming.runId;
      throw denial;
    },
  );
  const input = { ...f.input, projectConfigurationPath };
  await assert.rejects(f.runner.run(input), {
    code: "ERR_CLAUDE_PERMISSION_DENIED",
  });

  const { runStore, runner } = f.reopen();
  const { events } = await runStore.loadRunHistory(runId);
  const index = events.findIndex(({ state }) => state.pause?.role);
  const { state: reviewing } = events[index - 1];
  const { state: failed } = events[index];
  const pause = {
    reason: "internal_failure",
    code: "ERR_CLAUDE_PERMISSION_DENIED",
    diagnosticClass: "permission_bash_unclassified",
    role: "reviewer",
  };
  assert.equal(reviewing.roles.reviewer.backend, "claude");
  assert.deepEqual(reviewing.activeTurn, { role: "reviewer", phase: "review" });
  const attempt = reviewing.observations.attempts.at(-1);
  assert.equal(attempt.role, "reviewer");
  assert.equal(attempt.status, "active");
  assert.equal(failed.activeTurn, null);
  for (const field of ["preparation", "executionProcess", "executionResource"])
    assert.equal(failed[field], null);
  assert.deepEqual(failed.observations.attempts.at(-1), {
    ...attempt,
    status: "interrupted",
    accounting: "incomplete",
  });
  assert.deepEqual(failed.pause, pause);
  assert.deepEqual(failed.pipelineState, {
    ...reviewing.pipelineState,
    workflowState: "FAILED",
  });
  assert.equal(failed.pipelineState.reviewApproved, false);
  assert.deepEqual(failed.counters, reviewing.counters);
  assert.deepEqual(failed.hashes, reviewing.hashes);
  assert.equal(index, events.length - 1);
  await assert.rejects(readFile(join(f.taskPath, "plan.md")), {
    code: "ENOENT",
  });

  const turns = f.calls.length;
  const probes = f.probes.length;
  assert.deepEqual((await runner.resume({ runId })).run.pause, pause);
  await writeFile(projectConfigurationPath, '{"schemaVersion":1}\n');
  const drifted = await runner.resume({ runId });
  assert.deepEqual(drifted.run.pause, pause);
  assert.equal(drifted.run.pipelineState.workflowState, "FAILED");
  assert.equal(f.calls.length, turns);
  assert.equal(f.probes.length, probes);

  const explanation = `The read-only Reviewer turn ended with a terminal provider permission diagnostic. The saved draft was preserved without Reviewer approval and no plan was written; this run cannot resume, so start a new run. Adapter diagnostic: ${pause.diagnosticClass}.`;
  const evidence = [
    "Failed role: reviewer.",
    `Adapter diagnostic: ${pause.diagnosticClass}.`,
    "Saved draft: preserved without Reviewer approval.",
  ];
  let output = "";
  assert.equal(
    await main(["status", "--run", runId], {
      runner,
      stdout: {
        write: (value) => {
          output += value;
        },
      },
      stderr: { write: (value) => assert.fail(value) },
    }),
    0,
  );
  assert.ok(output.includes(`Explanation: ${explanation}`));
  assert.ok(
    output.includes(
      `Evidence:\n${evidence.map((line) => `  ${line}`).join("\n")}\n`,
    ),
  );
  assert.doesNotMatch(output, /Next actions:|Resume state:/u);

  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const server = createMcpServer({
    runner,
    runStore,
    issueReportingEnabled: false,
  });
  const client = new Client({ name: "authoring-status", version: "1.0.0" });
  t.after(async () => {
    await client.close();
    await server.close();
  });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  const status = await client.callTool({
    name: "run_status",
    arguments: { runId },
  });
  assert.equal(status.isError, undefined);
  const projected = status.structuredContent.pause;
  assert.equal(projected.explanation, explanation);
  assert.deepEqual(projected.evidence, evidence);
  assert.equal(projected.resumeState, null);
  assert.deepEqual(projected.nextActions, []);
  assert.doesNotMatch(
    JSON.stringify({ events, output, status }),
    new RegExp(marker, "u"),
  );
});

test("configured custom authoring freezes declarations and publishes only its plan in an ordinary directory", async (t) => {
  const f = await fixture(t);
  await mkdir(join(f.projectPath, "LOCAL_ARTIFACTS"));
  await writeFile(
    join(f.projectPath, "LOCAL_ARTIFACTS", "agent-runner.json"),
    JSON.stringify({
      schemaVersion: 1,
      pipelines: {
        "plan-authoring": {
          planKind: "custom",
          mode: "combined",
          criteriaPath: "criteria.md",
        },
      },
    }),
  );
  const sourceReferences = [f.source, "https://example.invalid/evidence"];
  const outputPaths = ["reports/summary.md"];
  const plan = serializeCustomPlan({
    kind: "custom",
    criteria,
    inputs: sourceReferences,
    outputs: outputPaths,
    steps: [
      {
        number: 1,
        title: "Summarize evidence",
        work: "Read the supplied source and record unavailable references.",
        expectedResults: "A traceable summary with explicit evidence gaps.",
        criterionRefs: ["traceability"],
      },
    ],
  });
  f.queue.push(
    { status: "READY", questions: [], criteria },
    { status: "DRAFT", plan, ...emptyDecision },
    { status: "UNCHANGED", plan: "", ...emptyDecision },
    { status: "CLEAN", findings: [], ...emptyDecision },
    { status: "APPROVED", findings: [], ...emptyDecision },
  );
  assert.equal(
    (
      await f.runner.validateBoundary({
        ...f.input,
        settingOverrides: { sourceReferences, outputPaths },
      })
    ).projectPath,
    f.projectPath,
  );
  const { run } = await f.runner.run({
    ...f.input,
    settingOverrides: { sourceReferences, outputPaths },
  });
  assert.equal(run.pipelineState.workflowState, "DONE");
  assert.equal(run.workspace.kind, "directory");
  assert.deepEqual(run.workspace.policy.outputPaths, []);
  assert.deepEqual(run.workspace.retrievalPermissions, []);
  assert.ok(
    run.workspace.policy.inputPaths.includes(
      join(f.projectPath, "criteria.md"),
    ),
  );
  assert.deepEqual(run.workspace.policy.sourcePaths, [f.source]);
  const baseline = run.pipelineState.repositoryBaseline;
  assert.equal(Object.hasOwn(baseline, "entries"), false);
  assert.equal(Object.hasOwn(baseline, "linkResolutions"), false);
  assert.ok(baseline.entryCount > 0);
  assert.deepEqual(baseline.allowedPaths, [
    join(f.taskPath, "clarifications.md"),
    join(f.taskPath, "plan.md"),
  ]);
  assert.equal(await readFile(join(f.taskPath, "plan.md"), "utf8"), plan);
  await assert.rejects(readFile(join(f.projectPath, outputPaths[0])), {
    code: "ENOENT",
  });
  assert.ok(
    f.calls.every(
      (request) =>
        request.access === "read-only" &&
        request.workspacePolicy.kind === "directory",
    ),
  );
  assert.ok(f.probes.every((request) => request.access === "read-only"));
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
  const rootPath = join(f.root, "infrastructure");
  const externalPath = join(rootPath, "agent-runner.json");
  await mkdir(rootPath);
  await writeFile(
    externalPath,
    JSON.stringify({
      schemaVersion: 1,
      infrastructure: {
        schemaVersion: 1,
        placement: "external",
        projectPath: f.projectPath,
        rootPath,
      },
      pipelines: { "plan-authoring": { mode: "lazy" } },
    }),
  );
  for (const [projectConfigurationPath, selectedPath] of [
    [undefined, configurationPath],
    [configurationPath, configurationPath],
    ["LOCAL_ARTIFACTS/agent-runner.json", configurationPath],
    [externalPath, externalPath],
    [relative(nestedPath, externalPath), externalPath],
  ]) {
    const input = {
      ...f.input,
      projectPath: nestedPath,
      projectConfigurationPath,
    };
    assert.equal(
      (await f.runner.validateBoundary(input)).projectPath,
      f.projectPath,
    );
    const { run } = await f.runner.create(input);
    assert.equal(run.projectPath, f.projectPath);
    assert.equal(run.workspace.kind, "git");
    assert.equal(run.pipelineState.settings.mode, "lazy");
    assert.equal(run.pipelineState.settings.planKind, "commit");
    assert.equal(run.projectConfigurationProtection.path, selectedPath);
    assert.equal(run.projectConfigurationProtection.projectPath, f.projectPath);
  }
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

test("MCP start recovery retains a reserved custom workspace after configured kind changes", async (t) => {
  const f = await fixture(
    t,
    { planKind: "custom" },
    { git: createGitService() },
  );
  await promisify(execFile)("git", ["init", "-q", f.projectPath]);
  const projectPath = join(f.projectPath, "nested");
  await mkdir(projectPath);
  const input = {
    ...f.input,
    projectPath,
    proactiveClarification: false,
    sourceSession: null,
    idempotencyKey: "reserved-custom-start",
  };
  const { idempotencyKey, ...argumentsWithoutKey } = input;
  const runId = "11111111-1111-4111-8111-111111111111";
  const intent = await f.runStore.beginAction({
    key: idempotencyKey,
    tool: "run_start",
    arguments: argumentsWithoutKey,
    context: { runId },
  });
  let reserved;
  try {
    ({ run: reserved } = await f.runner.create(argumentsWithoutKey, {
      runId,
    }));
  } finally {
    await intent.release();
  }
  assert.equal(reserved.workspace.kind, "directory");
  assert.equal(reserved.projectPath, projectPath);

  f.setConfiguration({ schemaVersion: 1, defaultBackend: "codex" });
  assert.equal(
    (await f.runner.validateBoundary(argumentsWithoutKey)).projectPath,
    f.projectPath,
  );
  const launches = [];
  const control = createMcpControlPlane({
    runner: f.runner,
    runStore: f.runStore,
    async launchRun(id, _action, { dispatch }) {
      launches.push(id);
      const lease = await f.runStore.acquireRunLease(id);
      try {
        await f.runStore.recoverRun(lease);
        await f.runStore.recordRecoveryDispatch(lease, dispatch);
        await f.runStore.recordRecoveryDispatch(lease, dispatch, true);
      } finally {
        await lease.release();
      }
    },
  });
  assert.deepEqual(await control.runStart(input), { runId });
  assert.deepEqual(await control.runStart(input), { runId });
  await assert.rejects(control.runStart({ ...input, planKind: "commit" }), {
    code: "ERR_MCP_IDEMPOTENCY_CONFLICT",
  });
  const recovered = await f.runStore.loadRun(runId);
  assert.deepEqual(recovered.workspace, reserved.workspace);
  assert.equal(recovered.pipelineState.settings.planKind, "custom");
  assert.deepEqual(launches, [runId]);
  assert.deepEqual(f.calls, []);
});

test("project-selected custom authoring keeps the requested repository subdirectory", async (t) => {
  for (const selector of ["implicit", "absolute", "relative"]) {
    await t.test(selector, async (t) => {
      const f = await fixture(t);
      await promisify(execFile)("git", ["init", "-q", f.projectPath]);
      const projectPath = join(f.projectPath, "nested");
      const relativeConfigurationPath = "LOCAL_ARTIFACTS/agent-runner.json";
      const configurationPath = join(projectPath, relativeConfigurationPath);
      await mkdir(join(projectPath, "LOCAL_ARTIFACTS"), { recursive: true });
      await writeFile(
        join(projectPath, "criteria.md"),
        "Use supplied evidence.\n",
      );
      await writeFile(join(projectPath, "evidence.md"), "Local evidence.\n");
      await writeFile(
        configurationPath,
        JSON.stringify({
          schemaVersion: 1,
          pipelines: {
            "plan-authoring": {
              planKind: "custom",
              criteriaPath: "criteria.md",
              sourceReferences: ["evidence.md"],
            },
          },
        }),
      );
      const input = {
        ...f.input,
        projectPath,
        ...(selector === "implicit"
          ? {}
          : {
              projectConfigurationPath:
                selector === "absolute"
                  ? configurationPath
                  : relativeConfigurationPath,
            }),
      };
      assert.equal(
        (await f.runner.validateBoundary(input)).projectPath,
        projectPath,
      );
      const { run } = await f.runner.create(input);
      assert.equal(run.projectPath, projectPath);
      assert.equal(run.workspace.kind, "directory");
      assert.equal(run.workspace.leasePath, f.projectPath);
      assert.ok(
        run.workspace.policy.inputPaths.includes(
          join(projectPath, "criteria.md"),
        ),
      );
      assert.deepEqual(run.workspace.policy.sourcePaths, [
        join(projectPath, "evidence.md"),
      ]);
      assert.equal(run.projectConfigurationProtection.projectPath, projectPath);
      assert.equal(run.projectConfigurationProtection.path, configurationPath);
      assert.deepEqual(f.calls, []);
    });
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

test("commit supplemental reads tolerate unrelated ignored links and reject declared source drift", async (t) => {
  const f = await fixture(t, {}, { git: createGitService() });
  await promisify(execFile)("git", ["init", "-q", f.projectPath]);
  await mkdir(join(f.projectPath, "node_modules"));
  const sourcePath = join(f.root, "evidence");
  await mkdir(sourcePath);
  const sourceFile = join(sourcePath, "source.md");
  await writeFile(sourceFile, "Original evidence.\n");
  await symlink(sourcePath, join(f.projectPath, "node_modules", "linked"));
  await writeFile(
    join(f.projectPath, ".gitignore"),
    "/node_modules/\n/task/clarifications.md\n",
  );
  f.queue.push(async () => {
    await writeFile(sourceFile, "Changed evidence.\n");
    return { status: "READY", questions: [] };
  });
  const { run } = await f.runner.run({
    ...f.input,
    settingOverrides: {
      criteriaPath: "criteria.md",
      sourceReferences: [sourcePath],
    },
  });
  assert.equal(run.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(run.pause.reason, "input_changed");
  assert.equal(run.workspace.kind, "git");
  assert.equal(f.calls.length, 1);
  await assert.rejects(readFile(join(f.taskPath, "plan.md")), {
    code: "ENOENT",
  });
});

test("repository-contained custom authoring requires an ignored clarification artifact", async (t) => {
  const f = await fixture(
    t,
    { planKind: "custom" },
    { git: createGitService() },
  );
  await promisify(execFile)("git", ["init", "-q", f.projectPath]);
  await assert.rejects(f.runner.run(f.input), {
    code: "ERR_REPOSITORY_ARTIFACT_NOT_IGNORED",
  });
  await assert.rejects(readFile(join(f.taskPath, "clarifications.md")), {
    code: "ENOENT",
  });
  assert.deepEqual(f.calls, []);

  await writeFile(
    join(f.projectPath, ".gitignore"),
    "/task/clarifications.md\n",
  );
  const plan = serializeCustomPlan({
    kind: "custom",
    criteria,
    inputs: [],
    outputs: [],
    steps: [
      {
        number: 1,
        title: "Analyze the evidence",
        work: "Identify the supplied evidence.",
        expectedResults: "A traceable analysis with explicit evidence gaps.",
        criterionRefs: ["traceability"],
      },
    ],
  });
  f.queue.push(
    { status: "READY", questions: [], criteria },
    { status: "DRAFT", plan, ...emptyDecision },
    { status: "APPROVED", findings: [], ...emptyDecision },
  );
  const { run } = await f.runner.run(f.input);
  assert.equal(run.pipelineState.workflowState, "DONE");
  assert.equal(run.workspace.kind, "directory");
  assert.equal(await readFile(join(f.taskPath, "plan.md"), "utf8"), plan);
});
