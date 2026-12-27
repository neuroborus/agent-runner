import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import { serializeCustomPlan } from "@agent-runner/custom-plan";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";

import { ClaudeAdapterError } from "../src/agents/index.js";
import { createGitService } from "../src/git/index.js";
import { main } from "../src/index.js";
import { createMcpControlPlane, createMcpServer } from "../src/mcp/index.js";
import { createRunner } from "../src/runner/index.js";
import {
  authoringFixture as fixture,
  criteria,
  emptyDecision,
  reviewTransportDiagnostic,
  reviewTransportPauseProposal,
} from "./support/runner-authoring.js";
import { reviewTransportFixture } from "./support/review-transport.js";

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

test("explicit integrated commit selection from a subdirectory resolves repository-root configuration", async (t) => {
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
  const input = {
    ...f.input,
    projectPath: nestedPath,
    projectConfigurationPath: configurationPath,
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
  assert.equal(run.projectConfigurationProtection.path, configurationPath);
  assert.equal(run.projectConfigurationProtection.projectPath, f.projectPath);
  assert.deepEqual(f.calls, []);
});

test("project-selected custom authoring keeps the requested repository subdirectory", async (t) => {
  const f = await fixture(t);
  await promisify(execFile)("git", ["init", "-q", f.projectPath]);
  const projectPath = join(f.projectPath, "nested");
  const relativeConfigurationPath = "LOCAL_ARTIFACTS/agent-runner.json";
  const configurationPath = join(projectPath, relativeConfigurationPath);
  await mkdir(join(projectPath, "LOCAL_ARTIFACTS"), { recursive: true });
  await writeFile(join(projectPath, "criteria.md"), "Use supplied evidence.\n");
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
  const runIds = new Set();
  for (const selector of ["implicit", "relative"]) {
    const input = {
      ...f.input,
      projectPath,
      ...(selector === "implicit"
        ? {}
        : { projectConfigurationPath: relativeConfigurationPath }),
    };
    assert.equal(
      (await f.runner.validateBoundary(input)).projectPath,
      projectPath,
      selector,
    );
    const { run } = await f.runner.create(input);
    runIds.add(run.runId);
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
  }
  assert.equal(runIds.size, 2);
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

async function authoringCommand(args, runner) {
  let output = "";
  let error = "";
  const code = await main(args, {
    runner,
    stdout: {
      write: (value) => {
        output += value;
      },
    },
    stderr: {
      write: (value) => {
        error += value;
      },
    },
  });
  return { code, output, error };
}

test("a cold CLI resume reviews the saved draft once after a lost reservation acknowledgement", async (t) => {
  const f = await reviewTransportFixture(t);
  const started = await f.runner.run(f.input);
  const { runId } = started.run;
  const { runner, runStore } = f.reopen();
  const paused = await runStore.loadRun(runId);
  assert.deepEqual(paused.pause, {
    reason: "review_transport_lost",
    ...reviewTransportDiagnostic,
    role: "reviewer",
    resumeState: "REVIEW",
    draftFingerprint: paused.pipelineState.draftFingerprint,
  });
  const { events } = await runStore.loadRunHistory(runId);
  const reviewing = events.at(-2).state;
  assert.equal(reviewing.observations.attempts.at(-1).status, "failed");
  assert.deepEqual(paused.observations, reviewing.observations);
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.executionProcess, null);
  assert.equal(paused.pipelineState.draft, reviewing.pipelineState.draft);
  assert.equal(paused.pipelineState.reviewApproved, false);
  assert.deepEqual(paused.hashes, reviewing.hashes);
  assert.deepEqual(paused.counters, reviewing.counters);
  assert.deepEqual(paused.sessionLineage, reviewing.sessionLineage);
  assert.equal(
    paused.sessionLineage.children.at(-1).sessionId,
    "reviewer-before-loss",
  );
  const planPath = join(f.taskPath, "plan.md");
  await assert.rejects(readFile(planPath), { code: "ENOENT" });

  const cli = await authoringCommand(["status", "--run", runId], runner);
  assert.equal(cli.code, 0, cli.error);
  assert.match(cli.output, /Resume state: REVIEW/u);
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
  assert.equal(projected.code, paused.pause.code);
  assert.equal(projected.resumeState, "REVIEW");
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);
  assert.ok(cli.output.includes(projected.explanation));
  for (const entry of projected.evidence) assert.ok(cli.output.includes(entry));
  assert.doesNotMatch(
    JSON.stringify({ status, cli }),
    /processBinding|reviewer-before-loss|PRIVATE_NATIVE_TRANSPORT_DETAIL/u,
  );

  for (const append of [false, true]) {
    const interrupted = f.reopen((store) => ({
      ...store,
      async startAgentTurn(...args) {
        if (append) await store.startAgentTurn(...args);
        throw new Error("Injected reservation acknowledgement failure.");
      },
    }));
    const failed = await authoringCommand(
      ["resume", "--run", runId],
      interrupted.runner,
    );
    assert.equal(failed.code, 1);
    const cold = await f.reopen().runStore.loadRun(runId);
    assert.deepEqual(cold.pause, append ? null : paused.pause);
    assert.deepEqual(
      cold.activeTurn,
      append ? { role: "reviewer", phase: "review" } : null,
    );
    assert.equal(cold.pipelineState.draft, paused.pipelineState.draft);
    assert.equal(f.calls.length, 3);
  }

  f.queue.push((request) => {
    assert.equal(request.session, undefined);
    assert.equal(request.prompt, request.recoveryPrompt);
    assert.ok(request.prompt.includes(paused.pipelineState.draft));
    return { status: "APPROVED", findings: [], ...emptyDecision };
  });
  const finished = await authoringCommand(
    ["resume", "--run", runId],
    f.reopen().runner,
  );
  assert.equal(finished.code, 0, finished.error);
  assert.equal(f.calls.length, 4);
  assert.equal(f.calls.at(-1).sessionNaming.role, "reviewer");
  assert.equal(
    (await runStore.loadRun(runId)).pipelineState.workflowState,
    "DONE",
  );
  assert.equal(await readFile(planPath, "utf8"), f.plan);
});

test("review transport retries refuse input and draft drift before another Reviewer call", async (t) => {
  for (const timing of [
    "paused",
    "after-start",
    "observation-start",
    "cold-start",
    "substituted-draft",
  ]) {
    await t.test(timing, async (t) => {
      const f = await reviewTransportFixture(t);
      const { run: paused } = await f.runner.run(f.input);
      const { runId } = paused;
      const changeInput = () =>
        writeFile(join(f.taskPath, "task.md"), "Changed task.\n");
      if (timing === "paused") await changeInput();
      else if (timing === "observation-start") {
        // Drift after the workflow's own recheck must still stop dispatch,
        // even when the bytes are restored before the failure settles.
        const taskFile = join(f.taskPath, "task.md");
        const original = await readFile(taskFile, "utf8");
        const observing = f.reopen((store) => ({
          ...store,
          async startObservationAttempt(...args) {
            const next = await store.startObservationAttempt(...args);
            await changeInput();
            return next;
          },
          async recordObservationBatch(...args) {
            const next = await store.recordObservationBatch(...args);
            await writeFile(taskFile, original);
            return next;
          },
        }));
        const result = await observing.runner.resume({ runId, action: null });
        assert.equal(result.run.pause.reason, "input_changed");
      } else {
        const duringStart = f.reopen((store) => ({
          ...store,
          async startAgentTurn(...args) {
            const next = await store.startAgentTurn(...args);
            if (timing === "after-start") {
              await changeInput();
              return next;
            }
            throw new Error("Lost start acknowledgement.");
          },
        }));
        if (timing === "after-start") {
          const result = await duringStart.runner.resume({
            runId,
            action: null,
          });
          assert.equal(result.run.pause.reason, "input_changed");
        } else {
          await assert.rejects(
            duringStart.runner.resume({ runId, action: null }),
            /Lost start acknowledgement/u,
          );
          if (timing === "cold-start") await changeInput();
          else {
            const directory = await f.runStore.getRunDirectory(runId);
            const path = join(directory, "events.jsonl");
            const events = (await readFile(path, "utf8"))
              .trimEnd()
              .split("\n")
              .map(JSON.parse);
            const original = events.at(-1).state;
            assert.equal(original.pause, null);
            // Preserve the certified retry reservation itself. The later
            // predecessor assertion must still consult its original binding.
            const changed = structuredClone(original);
            const draft = changed.pipelineState.draft.replace(
              "requested behavior",
              "new behavior",
            );
            assert.notEqual(draft, changed.pipelineState.draft);
            Object.assign(changed.pipelineState, {
              draft,
              draftFingerprint: createHash("sha256")
                .update(draft)
                .digest("hex"),
            });
            changed.revision++;
            changed.updatedAt = new Date(
              Date.parse(original.updatedAt) + 1,
            ).toISOString();
            events.push({
              ...events.at(-1),
              state: changed,
              revision: changed.revision,
              recordedAt: changed.updatedAt,
              activity: {
                actor: "runner",
                phase: "test",
                kind: "changed",
                message: "Replace draft in fixture history.",
              },
            });
            await writeFile(
              path,
              events.map((event) => JSON.stringify(event)).join("\n") + "\n",
            );
            await assert.rejects(
              f.reopen().runner.resume({ runId, action: null }),
              {
                code: "ERR_REVIEW_TRANSPORT_BINDING",
              },
            );
          }
        }
      }
      if (timing === "paused" || timing === "cold-start") {
        const result = await f.reopen().runner.resume({ runId, action: null });
        assert.equal(result.run.pause.reason, "input_changed");
      }
      assert.equal(f.calls.length, 3);
      await assert.rejects(readFile(join(f.taskPath, "plan.md")), {
        code: "ENOENT",
      });
    });
  }
});

test("a review transport loss needs the retirement of that attempt's App Server", async (t) => {
  for (const processKind of ["none", "discovery", "held"]) {
    await t.test(processKind, async (t) => {
      const f = await reviewTransportFixture(t, { processKind });
      const held = processKind === "held";
      await assert.rejects(f.runner.run(f.input), {
        code: held
          ? "ERR_EXECUTION_PROCESS_ACTIVE"
          : reviewTransportDiagnostic.code,
      });
      const { runId } = f.calls.at(-1).sessionNaming;
      const { runStore, runner } = f.reopen(
        undefined,
        held
          ? {
              // The supervised child has exited. Simulate loss of the original
              // Runner owner while retaining its durable registered custody.
              processId: 123456,
              processIsAlive: (pid) => pid === 123456,
              processIdentity: (pid) =>
                pid === 123456
                  ? {
                      bootId: "11111111-1111-4111-8111-111111111111",
                      startTicks: "1",
                    }
                  : null,
            }
          : {},
      );
      const checkpoint = await runStore.loadRun(runId);
      assert.notEqual(checkpoint.pause?.reason, "review_transport_lost");
      if (held) {
        assert.ok(checkpoint.executionProcess);
        const stop = await authoringCommand(["pause", "--run", runId], runner);
        assert.equal(stop.code, 0, stop.error);
        const reconciled = await authoringCommand(
          ["resume", "--run", runId],
          runner,
        );
        assert.equal(reconciled.code, 2, reconciled.error);
        const history = await f.reopen().runStore.loadRunHistory(runId);
        assert.equal(history.run.pause.reason, "operator_paused");
        assert.equal(history.run.executionProcess, null);
        assert.equal(
          history.events.findLast(
            ({ activity }) =>
              activity?.phase === "execution" && activity.kind === "stopped",
          ).processBinding,
          undefined,
        );
        assert.equal(history.pipelineProof?.attempt?.retired ?? null, null);
      } else {
        assert.equal(checkpoint.pipelineState.workflowState, "FAILED");
        assert.equal(checkpoint.executionProcess, null);
      }
      assert.equal(f.calls.length, 3);
    });
  }
});

test("review transport history, resume substitutions and fabricated approvals stay bound to the paused review", async (t) => {
  const { f, plan, runId, runStore, checkpoint, patch, options, guard } =
    await reviewTransportPauseProposal(t);
  const lease = await runStore.acquireRunLease(runId);
  let paused;
  try {
    paused = await runStore.transitionRun(
      lease,
      patch,
      { ...options, expectedRevision: checkpoint.revision },
      guard,
    );
  } finally {
    await lease.release();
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
