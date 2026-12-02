import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  auditPipeline,
  createAuditState,
  runAuditDiscovery,
} from "../pipelines/audit/src/index.js";
import {
  AgentBoundaryError,
  ClaudeAdapterError,
  CodexAdapterError,
  normalizeAdapterFailure,
  PROVIDER_REGISTRY,
  STRUCTURED_OUTPUT_FAILURE_CLASS,
} from "../src/agents/index.js";
import { createClarificationService } from "../src/clarifications/index.js";
import { parseRunnerConfiguration } from "../src/config/index.js";
import { createRunner, createRunStore, main } from "../src/index.js";
import { createMcpControlPlane } from "../src/mcp/index.js";
import { createAuthenticationPolicy } from "../src/runner/authentication.js";
import { createDispositionPolicy } from "../src/runner/dispositions.js";
import { bindWorkspace, directorySafety } from "../src/runner/workspace.js";
import {
  normalizeChildSession,
  normalizeTransitionPatch,
} from "../src/state/validation.js";
import {
  createWorkspaceService,
  SNAPSHOT_RACE_CODE,
  SNAPSHOT_RACE_SCOPES,
  SNAPSHOT_RACE_WORKSPACE_GUARDS,
} from "../src/workspace/index.js";
import {
  AUDIT_RACE_SCOPES,
  AUDIT_RACE_WORKSPACE_GUARDS,
} from "../pipelines/audit/src/verification-contract.js";
import { authenticationFailure } from "./support/authentication.js";
import {
  attachAvailability,
  availabilityFailure,
} from "./support/availability.js";
import { attachInactivity } from "./support/inactivity.js";
import {
  modelCatalogMiss,
  withModelCompletion,
} from "./support/model-catalog.js";
import { outputExhaustion } from "./support/output-exhaustion.js";

const HASH = "a".repeat(64);
const INPUTS = {
  scope: ["Complete workspace"],
  references: [],
  exclusions: [],
  criteria: ["Established project rules"],
};
const READY = { status: "READY", inputs: INPUTS, questions: [], reason: "" };
const COMPLETE = {
  status: "COMPLETE",
  snapshotFingerprint: HASH,
  candidates: [],
  limitations: [],
  hypotheses: [],
  reportCorrections: [],
};

// Real runner policies and transition normalization, with effect-free storage.
function policyFixture(outputs, { mode = "independent", source = null } = {}) {
  let current = {
    runId: "audit-fixture",
    revision: 1,
    pipelineId: "audit",
    projectPath: "/workspace/project",
    taskPath: "/workspace/task",
    roles: { auditor: { backend: "codex" } },
    hashes: {},
    pause: null,
    activeTurn: null,
    sessionLineage: { source, children: [] },
    pipelineState: createAuditState({ settings: { mode } }),
  };
  const calls = [];
  const runtime = {
    transition: async (patch) => {
      const pipelinePatch = Object.fromEntries(
        Object.entries(patch).filter(([key]) =>
          ["pipelineState", "pause", "activeTurn", "hashes"].includes(key),
        ),
      );
      current = {
        ...current,
        ...structuredClone(patch),
        ...normalizeTransitionPatch(pipelinePatch),
        revision: current.revision + 1,
      };
      return current;
    },
    workspace: {
      snapshot: async () => ({ contentFingerprint: HASH }),
      baseline: async () => ({ contentFingerprint: HASH }),
      assertUnchanged: async (snapshot) =>
        assert.equal(snapshot.contentFingerprint, HASH),
    },
    readInputs: async () => ({
      task: { content: "Audit the workspace", hash: "b".repeat(64) },
      context: null,
    }),
    clarifications: {
      ensureTranscript: async () => ({ content: "", hash: HASH }),
      inspectTranscript: async () => ({ content: "", hash: HASH }),
      freezeTranscript: async () => ({ hash: HASH }),
    },
    authentication: createAuthenticationPolicy({
      providers: PROVIDER_REGISTRY,
    }),
    outputExhaustion: createDispositionPolicy({
      providers: PROVIDER_REGISTRY,
      disposition: "output_exhausted",
    }),
    startAgentTurn: (activeTurn, patch) =>
      runtime.transition({ ...patch, activeTurn }),
    finishAgentTurn: (_turn, { patch } = {}) =>
      runtime.transition({ ...patch, activeTurn: null }),
    recordChildSession: async (child) => {
      current = {
        ...current,
        sessionLineage: {
          ...current.sessionLineage,
          children: [
            ...current.sessionLineage.children,
            normalizeChildSession(child),
          ],
        },
      };
      return current;
    },
    adapters: {
      auditor: {
        run: async (request) => {
          calls.push(request);
          assert.ok(outputs.length > 0, "Unexpected Auditor invocation");
          const selected = outputs.shift();
          const output =
            typeof selected === "function" ? await selected(request) : selected;
          if (output instanceof Error) throw output;
          return {
            structured: output,
            sessionId:
              request.session?.mode === "continue"
                ? request.session.id
                : `child-${calls.length}`,
          };
        },
      },
    },
  };
  runtime.git = runtime.workspace;
  return {
    runtime,
    calls,
    get currentRun() {
      return current;
    },
    execute: () => runAuditDiscovery({ run: current, runtime }),
  };
}

test("audit initializes actual inactivity checkpoints and preserves reconstruction accounting", async () => {
  const f = policyFixture(
    [READY, (request) => watchdog.expire(request), COMPLETE],
    { mode: "lazy", source: "source-session" },
  );
  const watchdog = await attachInactivity(f);
  const result = await f.execute();
  assert.equal(result.pipelineState.workflowState, "DISCOVERY_CLEAN");
  assert.equal(result.inactivityRecovery, null);
  assert.deepEqual(
    f.calls.map(({ session }) => session),
    [
      { mode: "fork", id: "source-session" },
      { mode: "continue", id: "child-1" },
      undefined,
    ],
  );
  assert.deepEqual(
    watchdog.events
      .filter(({ phase }) => phase === "inactivity")
      .map(({ kind }) => kind),
    ["expired", "reconstructing", "recovered"],
  );
  assert.deepEqual(
    result.observations.attempts.map(({ checkpoint }) => checkpoint),
    [
      "audit:clarify:read-only:0",
      "audit:discovery:read-only:1",
      "audit:discovery:read-only:1",
    ],
  );
  assert.equal(result.pipelineState.history.length, 1);
});

test("repeated inactivity resumes the original checkpoint without renewing its allowance", async () => {
  const f = policyFixture([
    READY,
    (request) => watchdog.expire(request),
    (request) => watchdog.expire(request),
    COMPLETE,
  ]);
  const watchdog = await attachInactivity(f);
  const paused = await f.execute();
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.code, "ERR_PROVIDER_INACTIVE");
  assert.equal(paused.inactivityRecovery.attempt, 2);
  assert.equal(paused.pipelineState.history.length, 1);
  watchdog.restart();
  const result = await f.execute();
  assert.equal(result.pipelineState.workflowState, "DISCOVERY_CLEAN");
  assert.equal(result.inactivityRecovery, null);
  assert.equal(result.pipelineState.history.length, 1);
  assert.equal(f.calls.length, 4);
});

test("input drift during reconstruction preserves recovery evidence and blocks further turns", async () => {
  const f = policyFixture([
    READY,
    (request) => watchdog.expire(request),
    () => {
      f.runtime.readInputs = async () => ({
        task: { content: "Changed input", hash: "c".repeat(64) },
        context: null,
      });
      return COMPLETE;
    },
  ]);
  const watchdog = await attachInactivity(f);
  const result = await f.execute();
  assert.equal(result.pause.reason, "input_changed");
  assert.equal(result.inactivityRecovery.attempt, 2);
  assert.equal(result.activeTurn, null);
  assert.notEqual(result.pipelineState.history[0].outcome, "clean");
  await f.execute();
  assert.equal(f.calls.length, 3);
});

test("terminal provider isolation failures cannot be resumed as clean audit discovery", async () => {
  const cause = new AgentBoundaryError(
    { code: "ERR_CODEX_MULTI_AGENT" },
    {
      failureClass: "operation_multi_agent",
      checkpoint: "turn",
      outcome: "rejected",
      effect: "possible",
      retry: "terminal",
    },
  );
  const f = policyFixture([READY, cause]);
  await assert.rejects(f.execute(), (error) => error === cause);
  assert.equal(f.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(f.currentRun.activeTurn, null);
  assert.equal(f.currentRun.pause.code, "ERR_CODEX_MULTI_AGENT");
  assert.equal(f.currentRun.pause.diagnosticClass, "operation_multi_agent");
  assert.deepEqual(auditPipeline.projections.pause(f.currentRun).evidence, [
    "Adapter diagnostic: operation_multi_agent.",
  ]);
  assert.equal(f.currentRun.pipelineState.history[0].outcome, "interrupted");
  assert.equal((await f.execute()).pipelineState.workflowState, "FAILED");
  assert.equal(f.calls.length, 2);
});

test("audit retains only normalized terminal classes and rejects contradictory diagnostic state", async () => {
  for (const [backend, AdapterError, diagnosticClass] of [
    ["codex", CodexAdapterError, "isolation_feature"],
    ["claude", ClaudeAdapterError, "isolation_workspace_policy"],
    ["codex", CodexAdapterError, undefined],
    ["codex", CodexAdapterError, "unknown_diagnostic"],
  ]) {
    const cause = normalizeAdapterFailure(
      backend,
      new AdapterError("PRIVATE_PROVIDER_MESSAGE", {
        code: `ERR_${backend.toUpperCase()}_ISOLATION`,
        diagnosticClass,
        cause: new Error("PRIVATE_CAUSE"),
      }),
    );
    const f = policyFixture([READY, cause]);
    await assert.rejects(f.execute(), (error) => error === cause);
    const failed = f.currentRun;
    const expectedClass =
      diagnosticClass === "unknown_diagnostic" ? undefined : diagnosticClass;
    assert.equal(cause.diagnosticClass, expectedClass);
    assert.equal(failed.pause.diagnosticClass, expectedClass);
    assert.equal(
      Object.hasOwn(failed.pause, "diagnosticClass"),
      expectedClass !== undefined,
    );
    const projected = auditPipeline.projections.pause(failed);
    assert.deepEqual(
      projected.evidence,
      expectedClass === undefined
        ? []
        : [`Adapter diagnostic: ${expectedClass}.`],
    );
    assert.deepEqual(projected.nextActions, []);
    assert.equal(projected.resumeState, null);
    if (expectedClass !== "isolation_workspace_policy")
      assert.equal(projected.explanation, "Audit failed.");
    assert.doesNotMatch(JSON.stringify({ failed, projected }), /PRIVATE_/u);
    assert.doesNotThrow(() => auditPipeline.workflow.validateRun(failed));
    for (const invalid of [null, 7, "unknown_diagnostic", "PRIVATE_VALUE\n"]) {
      assert.throws(
        () =>
          normalizeTransitionPatch({
            pause: { ...failed.pause, diagnosticClass: invalid },
          }),
        { code: "ERR_INVALID_RUN_STATE" },
      );
    }
    if (expectedClass !== undefined) {
      for (const patch of [
        { reason: "backend_unavailable" },
        { resumeState: "DISCOVER" },
        { code: null },
        { rawCause: "PRIVATE_CAUSE" },
      ]) {
        assert.throws(
          () =>
            auditPipeline.workflow.validateRun({
              ...failed,
              pause: { ...failed.pause, ...patch },
            }),
          { code: "ERR_INVALID_AUDIT_STATE" },
        );
      }
      assert.throws(
        () =>
          auditPipeline.workflow.validateRun({
            ...failed,
            pipelineState: {
              ...failed.pipelineState,
              workflowState: "WAITING_FOR_USER",
            },
          }),
        { code: "ERR_INVALID_AUDIT_STATE" },
      );
    }
    const legacy = structuredClone(failed);
    delete legacy.pause.diagnosticClass;
    assert.doesNotThrow(() => auditPipeline.workflow.validateRun(legacy));
    assert.deepEqual(auditPipeline.projections.pause(legacy).evidence, []);
    assert.equal(
      auditPipeline.projections.pause(legacy).explanation,
      "Audit failed.",
    );
  }
});

test("normalized structured-output failures pause as invalid audit passes and resume", async (t) => {
  for (const [backend, AdapterError, code] of [
    ["codex", CodexAdapterError, "ERR_CODEX_STRUCTURED_OUTPUT"],
    ["claude", ClaudeAdapterError, "ERR_CLAUDE_STRUCTURED_OUTPUT"],
  ]) {
    for (const phase of ["clarify", "discovery"])
      await t.test(`${backend}: ${phase}`, async () => {
        const cause = normalizeAdapterFailure(
          backend,
          new AdapterError("Private malformed provider output", {
            code,
            failureClass: STRUCTURED_OUTPUT_FAILURE_CLASS,
          }),
        );
        const f = policyFixture(
          phase === "clarify"
            ? [cause, READY, COMPLETE]
            : [READY, cause, COMPLETE],
        );
        const waiting = await f.execute();
        assert.equal(waiting.pipelineState.workflowState, "WAITING_FOR_USER");
        assert.equal(waiting.pause.reason, "invalid_discovery");
        assert.equal(
          waiting.pause.resumeState,
          phase === "clarify" ? "CLARIFY" : "DISCOVER",
        );
        assert.equal(waiting.activeTurn, null);
        assert.deepEqual(
          waiting.pipelineState.history.map(({ outcome }) => outcome),
          phase === "clarify" ? [] : ["invalid"],
        );
        assert.doesNotMatch(
          JSON.stringify(waiting),
          /Private malformed provider output/u,
        );
        const feedback = structuredClone(
          waiting.pipelineState.correctionFeedback,
        );
        assert.deepEqual(feedback.diagnostics, [
          { field: "result", code: "invalid-result" },
        ]);
        const resumed = await f.execute();
        assert.equal(resumed.pipelineState.workflowState, "DISCOVERY_CLEAN");
        assert.equal(resumed.pipelineState.correctionFeedback, null);
        assert.deepEqual(
          JSON.parse(
            f.calls[phase === "clarify" ? 1 : 2].prompt.split("\n").at(-1),
          ).correctionFeedback,
          feedback,
        );
        assert.deepEqual(
          resumed.pipelineState.history.map(({ outcome }) => outcome),
          phase === "clarify" ? ["clean"] : ["invalid", "clean"],
        );
        assert.equal(f.calls.length, 3);
      });
  }
});

test("audit availability failures retain runner backoff and the same discovery checkpoint", async () => {
  const f = policyFixture(
    [READY, availabilityFailure(), availabilityFailure(), COMPLETE],
    { source: "source-session" },
  );
  const recovery = attachAvailability(f);
  const result = await f.execute();
  assert.equal(result.pipelineState.workflowState, "DISCOVERY_CLEAN");
  assert.equal(result.availabilityRetry, null);
  assert.deepEqual(recovery.delays, [5000, 7000]);
  assert.deepEqual(
    recovery.scheduled.map(
      ({ availabilityRetry }) => availabilityRetry.checkpoint,
    ),
    Array(2).fill("audit:discovery:read-only:1"),
  );
  assert.equal(result.pipelineState.history.length, 1);
  assert.deepEqual(
    f.calls.map(({ session }) => session),
    [
      { mode: "fork", id: "source-session" },
      { mode: "fork", id: "source-session" },
      undefined,
      undefined,
    ],
  );
});

test("authentication and output exhaustion persist distinct pauses without repeating possible source forks", async () => {
  for (const [reason, failure] of [
    ["authentication_required", authenticationFailure()],
    ["output_exhausted", outputExhaustion()],
  ]) {
    const f = policyFixture([failure, READY, COMPLETE], {
      source: "source-session",
    });
    const waiting = await f.execute();
    assert.equal(waiting.pause.reason, reason);
    assert.equal(waiting.activeTurn, null);
    assert.ok(waiting.pipelineState.sourceForkRecovery);
    const result = await f.execute();
    assert.equal(result.pipelineState.workflowState, "DISCOVERY_CLEAN");
    assert.deepEqual(
      f.calls.map(({ session }) => session),
      [
        { mode: "fork", id: "source-session" },
        undefined,
        { mode: "fork", id: "source-session" },
      ],
    );
    assert.equal(result.pipelineState.sourceForkRecovery, null);
  }
});

test("a lazy Auditor restores only a proven unused source fork", async () => {
  for (const effect of ["none", "possible"]) {
    const f = policyFixture(
      [authenticationFailure({ effect }), READY, COMPLETE],
      { mode: "lazy", source: "source-session" },
    );
    const waiting = await f.execute();
    assert.equal(
      waiting.pipelineState.sourceForkConsumed,
      effect === "possible",
    );
    const result = await f.execute();
    assert.equal(result.pipelineState.workflowState, "DISCOVERY_CLEAN");
    assert.deepEqual(
      f.calls[1].session,
      effect === "none" ? { mode: "fork", id: "source-session" } : undefined,
    );
    assert.deepEqual(f.calls[2].session, { mode: "continue", id: "child-2" });
  }
});

test("audit rejects persistence field overflow before freezing inputs or accepting a pass", async () => {
  const value = "x".repeat(100_001);
  assert.throws(() => normalizeTransitionPatch({ pipelineState: { value } }), {
    code: "ERR_INVALID_RUN_STATE",
  });
  for (const outputs of [
    [{ ...READY, inputs: { ...INPUTS, scope: [value] } }],
    [READY, { ...COMPLETE, limitations: [value] }],
    [{ ...READY, inputs: null }],
    [
      {
        status: "QUESTIONS",
        inputs: null,
        questions: [{ question: "Which scope?", whyItMatters: value }],
        reason: "",
      },
    ],
  ]) {
    const f = policyFixture(outputs);
    const result = await f.execute();
    assert.equal(result.pause.reason, "invalid_discovery");
    assert.equal(result.activeTurn, null);
    assert.notEqual(result.pipelineState.history.at(-1)?.outcome, "running");
    assert.doesNotThrow(() =>
      normalizeTransitionPatch({ pipelineState: result.pipelineState }),
    );
  }
  const references = Array.from(
    { length: 10_001 },
    (_, index) => `reference-${index}`,
  );
  assert.throws(
    () => normalizeTransitionPatch({ pipelineState: { references } }),
    { code: "ERR_INVALID_RUN_STATE" },
  );
  const f = policyFixture([{ ...READY, inputs: { ...INPUTS, references } }]);
  const result = await f.execute();
  assert.equal(result.pause.reason, "invalid_discovery");
  assert.equal(result.pipelineState.inputs, null);
});

test("audit pause diagnostics survive transition normalization and project identically through CLI and MCP", async () => {
  const f = policyFixture([
    READY,
    {
      ...COMPLETE,
      candidates: [{ id: "PRIVATE_VALUE", PRIVATE_KEY: "SECRET_VALUE" }],
    },
    COMPLETE,
  ]);
  const waiting = await f.execute();
  const feedback = waiting.pipelineState.correctionFeedback;
  assert.deepEqual(feedback.diagnostics, [
    { field: "discovery.candidates[0]", code: "unsupported-fields" },
  ]);
  assert.deepEqual(
    normalizeTransitionPatch({ pipelineState: waiting.pipelineState })
      .pipelineState.correctionFeedback,
    feedback,
  );
  const runner = {
    status: async () => ({ run: waiting, directoryPath: "/state/run" }),
  };
  const control = createMcpControlPlane({
    runner,
    runStore: { inspectRunLeaseOwner: async () => ({ status: "none" }) },
  });
  const status = await control.runStatus({ runId: waiting.runId });
  assert.deepEqual(status.pause, auditPipeline.projections.pause(waiting));
  assert.deepEqual(status.pause.nextActions, [
    { type: "resume", action: null },
  ]);
  assert.match(
    status.pause.evidence[0],
    /DISCOVER: \[unsupported-fields\] discovery\.candidates\[0\]/u,
  );
  let output = "";
  assert.equal(
    await main(["status", "--run", waiting.runId], {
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
  assert.ok(output.includes(status.pause.evidence[0]));
  assert.doesNotMatch(
    JSON.stringify({ waiting, status, output }),
    /PRIVATE_KEY|PRIVATE_VALUE|SECRET_VALUE/u,
  );
  const result = await f.execute();
  assert.equal(result.pipelineState.correctionFeedback, null);
  assert.deepEqual(
    JSON.parse(f.calls[2].prompt.split("\n").at(-1)).correctionFeedback,
    feedback,
  );
  assert.deepEqual(
    result.pipelineState.history.map(({ outcome }) => outcome),
    ["invalid", "clean"],
  );
});

test("persistent text limits retain the aggregate two-MiB audit-result allowance", async () => {
  const report = {
    ...COMPLETE,
    limitations: Array.from({ length: 20 }, (_, index) =>
      String(index).padEnd(100_000, "x"),
    ),
  };
  const f = policyFixture([READY, report, report]);
  const result = await f.execute();
  assert.equal(result.pipelineState.workflowState, "DISCOVERY_CLEAN");
  assert.deepEqual(result.pipelineState.report.limitations, report.limitations);
});

test("ordinary-directory audit recovers journaled questions before confined edits without session replay", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "runner-audit-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const projectPath = join(root, "project");
  const taskPath = join(root, "task");
  await mkdir(projectPath);
  await mkdir(taskPath);
  await writeFile(join(projectPath, "source.txt"), "Original source\n");
  await writeFile(join(taskPath, "task.md"), "Audit the complete workspace.\n");
  const workspace = createWorkspaceService();
  const selection =
    auditPipeline.resolveWorkspace?.({ projectPath, taskPath }) ??
    auditPipeline.workspace;
  const binding = await bindWorkspace({
    selection,
    projectPath,
    taskPath,
    taskInputs: auditPipeline.taskInputs,
    configurationPath: null,
    stateRoot: join(root, "state"),
    workspace,
  });
  let current = {
    pipelineId: "audit",
    projectPath,
    taskPath,
    roles: { auditor: {} },
    hashes: {},
    pause: null,
    activeTurn: null,
    sessionLineage: { source: null, children: [] },
    pipelineState: createAuditState(),
  };
  let turns = 0;
  const runtime = {
    workspace: directorySafety(binding, workspace),
    clarifications: createClarificationService({ interactive: false }),
    readInputs: async () => {
      const content = await readFile(join(taskPath, "task.md"), "utf8");
      return {
        task: {
          content,
          hash: createHash("sha256").update(content).digest("hex"),
        },
        context: null,
      };
    },
    transition: async (patch) =>
      (current = { ...current, ...normalizeTransitionPatch(patch) }),
    startAgentTurn: async (activeTurn, { pipelineState }) =>
      (current = { ...current, activeTurn, pipelineState }),
    finishAgentTurn: async () => (current = { ...current, activeTurn: null }),
    recordChildSession: async (child) =>
      (current = {
        ...current,
        sessionLineage: {
          ...current.sessionLineage,
          children: [
            ...current.sessionLineage.children,
            normalizeChildSession(child),
          ],
        },
      }),
    adapters: {
      auditor: {
        run: async (request) => {
          turns += 1;
          const structured =
            turns === 1
              ? {
                  status: "QUESTIONS",
                  inputs: null,
                  questions: [
                    {
                      question: "Which source scope is agreed?",
                      whyItMatters:
                        "The inspected material depends on the scope",
                    },
                  ],
                  reason: "",
                }
              : turns === 2
                ? {
                    status: "READY",
                    inputs: {
                      scope: ["Complete workspace"],
                      references: [],
                      exclusions: [],
                      criteria: ["Established project rules"],
                    },
                    questions: [],
                    reason: "",
                  }
                : {
                    status: "COMPLETE",
                    snapshotFingerprint:
                      current.pipelineState.repositoryBaseline
                        .contentFingerprint,
                    candidates: [],
                    limitations: [],
                    hypotheses: [],
                    reportCorrections: [],
                  };
          return {
            structured,
            sessionId: request.session?.id ?? `audit-child-${turns}`,
          };
        },
      },
    },
  };

  const append = runtime.clarifications.appendQuestionRound;
  runtime.clarifications = {
    ...runtime.clarifications,
    appendQuestionRound: async (request) => {
      const result = await append(request);
      assert.equal(
        result.hash,
        current.pipelineState.pendingClarificationAppend.resultHash,
      );
      throw Object.assign(new Error("Lost append readback"), {
        code: "ERR_CLARIFICATION_READ",
      });
    },
  };
  const interrupted = await runAuditDiscovery({ run: current, runtime });
  assert.equal(interrupted.pause.reason, "clarification_append_interrupted");
  assert.equal(interrupted.pipelineState.pendingEdit, null);
  assert.equal(interrupted.pipelineState.clarificationRounds, 0);
  const appendedBytes = await readFile(
    join(taskPath, "clarifications.md"),
    "utf8",
  );
  current = JSON.parse(JSON.stringify(interrupted));
  runtime.clarifications = createClarificationService({ interactive: false });
  for (let index = 0; index < 2; index += 1) {
    const stopped = await runAuditDiscovery({
      run: current,
      runtime,
      operatorStop: true,
    });
    assert.deepEqual(stopped, interrupted);
  }
  const waiting = await runAuditDiscovery({ run: current, runtime });
  assert.equal(turns, 1);
  assert.equal(
    await readFile(join(taskPath, "clarifications.md"), "utf8"),
    appendedBytes,
  );
  assert.equal(waiting.pipelineState.pendingClarificationAppend, null);
  assert.equal(waiting.pause.reason, "clarification_answers_required");
  assert.ok(waiting.pipelineState.pendingEdit);
  await writeFile(
    join(taskPath, "clarifications.md"),
    `${await readFile(join(taskPath, "clarifications.md"), "utf8")}\nInspect the complete workspace.\n`,
  );
  const result = await runAuditDiscovery({ run: waiting, runtime });
  assert.equal(result.pipelineState.workflowState, "DISCOVERY_CLEAN");
  assert.equal(
    Object.hasOwn(result.pipelineState.repositoryBaseline, "entries"),
    false,
  );
  assert.equal(result.pipelineState.clarificationRounds, 1);
  assert.equal(result.pipelineState.pendingEdit, null);
  assert.equal(result.sessionLineage.children.length, 2);
  assert.equal(turns, 3);
  assert.equal(
    await readFile(join(projectPath, "source.txt"), "utf8"),
    "Original source\n",
  );

  // Version-8 runs may retain a legacy full baseline with its exact comparison.
  // Its filtered entries are unchanged since capture; fingerprints stay bound.
  const { allowedPaths, contentFingerprint, identityFingerprint } =
    result.pipelineState.repositoryBaseline;
  const legacyState = {
    ...result.pipelineState,
    repositoryBaseline: {
      ...(await runtime.workspace.snapshot({ allowedPaths })),
      contentFingerprint,
      identityFingerprint,
    },
  };
  const legacy = {
    ...result,
    pipelineState: auditPipeline.migrations[8]({ pipelineState: legacyState }),
  };
  assert.deepEqual(legacy.pipelineState, legacyState);
  await runtime.workspace.assertUnchanged(legacyState.repositoryBaseline);

  await writeFile(join(projectPath, "source.txt"), "Intervening source edit\n");
  for (const run of [result, legacy]) {
    const drifted = await runAuditDiscovery({ run, runtime });
    assert.equal(drifted.pause.reason, "workspace_changed");
  }
  assert.equal(turns, 3);
});

test("compact directory baselines exempt only their declared artifacts", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "runner-audit-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const projectPath = join(root, "project");
  const taskPath = join(projectPath, "task");
  await mkdir(taskPath, { recursive: true });
  await writeFile(join(projectPath, "source.txt"), "Original source\n");
  await writeFile(join(taskPath, "task.md"), "Audit the complete workspace.\n");
  const workspace = createWorkspaceService();
  const binding = await bindWorkspace({
    selection: auditPipeline.resolveWorkspace({ projectPath, taskPath }),
    projectPath,
    taskPath,
    taskInputs: auditPipeline.taskInputs,
    configurationPath: null,
    stateRoot: join(root, "state"),
    workspace,
  });
  const safety = directorySafety(binding, workspace);
  const allowedPaths = binding.policy.artifactPaths;
  const exempt = await safety.baseline({ allowedPaths });
  const strict = await safety.baseline();
  assert.equal(Object.hasOwn(exempt, "entries"), false);
  assert.deepEqual(exempt.allowedPaths, allowedPaths);
  assert.equal(exempt.projectPath, projectPath);
  await assert.rejects(
    safety.baseline({ allowedPaths: [join(projectPath, "source.txt")] }),
    { code: "ERR_UNSAFE_WORKSPACE_ACCESS" },
  );

  for (const path of allowedPaths) await writeFile(path, "Artifact\n");
  await safety.assertUnchanged(exempt);
  await assert.rejects(safety.assertUnchanged(strict), {
    code: "ERR_WORKSPACE_DRIFT",
  });
  await writeFile(join(projectPath, "source.txt"), "Changed source\n");
  await assert.rejects(safety.assertUnchanged(exempt), {
    code: "ERR_WORKSPACE_DRIFT",
  });
});

test("directory output baselines project one filtered inspection", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "runner-audit-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const projectPath = join(root, "project");
  const taskPath = join(projectPath, "task");
  await mkdir(taskPath, { recursive: true });
  await writeFile(join(projectPath, "source.txt"), "Original source\n");
  await writeFile(join(taskPath, "task.md"), "Audit the complete workspace.\n");
  const workspace = createWorkspaceService();
  const binding = await bindWorkspace({
    selection: auditPipeline.resolveWorkspace({ projectPath, taskPath }),
    projectPath,
    taskPath,
    taskInputs: auditPipeline.taskInputs,
    configurationPath: null,
    stateRoot: join(root, "state"),
    workspace,
  });
  let inspections = 0;
  const safety = directorySafety(binding, {
    ...workspace,
    snapshot: (...args) => (inspections++, workspace.snapshot(...args)),
  });
  const allowedPaths = binding.policy.artifactPaths;
  for (const path of allowedPaths) await writeFile(path, "Artifact\n");
  const { snapshot, baseline } = await safety.outputBaseline({ allowedPaths });
  assert.equal(inspections, 1);
  assert.deepEqual(snapshot, await safety.snapshot({ allowedPaths }));
  assert.equal(
    snapshot.entries.some(({ path }) => allowedPaths.includes(path)),
    false,
  );
  assert.deepEqual(baseline, {
    ...workspace.outputBaseline(snapshot),
    allowedPaths,
    projectPath,
  });
  assert.equal(Object.hasOwn(baseline, "entries"), false);
  await safety.assertUnchanged(baseline);
  await assert.rejects(
    safety.outputBaseline({ allowedPaths: [join(projectPath, "source.txt")] }),
    { code: "ERR_UNSAFE_WORKSPACE_ACCESS" },
  );
});

const snapshotRace = () =>
  Object.assign(new Error("Synthetic snapshot race"), {
    code: SNAPSHOT_RACE_CODE,
  });

test("audit race settlement after an input read preserves verified drift and recovery ownership", async () => {
  for (const [input, settlementFailure] of [
    ["rejected"],
    ["changed"],
    ["ownership"],
    ["unchanged", true],
  ]) {
    const race = snapshotRace();
    const ownership = Object.assign(new Error("Synthetic ownership failure"), {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    });
    const writeFailure = new Error("Settlement refused");
    let before;
    const f = policyFixture([
      READY,
      availabilityFailure(),
      () => {
        before = f.currentRun;
        const read = f.runtime.readInputs;
        f.runtime.readInputs = async () => {
          if (input === "ownership") throw ownership;
          if (input === "rejected") throw new Error("Input read rejected");
          const state = await read();
          if (input === "changed") state.task.hash = "e".repeat(64);
          return state;
        };
        return race;
      },
    ]);
    const retirements = [];
    let completed = 0;
    attachAvailability(f, { onCompleted: () => completed++ });
    const finish = f.runtime.finishAgentTurn;
    f.runtime.finishAgentTurn = (turn, options) => {
      if (options?.patch !== undefined) {
        retirements.push({ turn, options });
        if (settlementFailure) throw writeFailure;
      }
      return finish(turn, options);
    };
    if (input === "changed") await f.execute();
    else
      await assert.rejects(
        f.execute(),
        (cause) =>
          cause ===
          (settlementFailure
            ? writeFailure
            : input === "ownership"
              ? ownership
              : race),
      );
    const run = f.currentRun;
    assert.deepEqual(run.availabilityRetry, before.availabilityRetry);
    assert.ok(run.availabilityRetry);
    assert.equal(completed, 0);
    if (input === "ownership" || settlementFailure) {
      assert.deepEqual(run, before);
      assert.equal(retirements.length, settlementFailure ? 1 : 0);
      continue;
    }
    assert.equal(run.revision, before.revision + 1);
    assert.equal(run.activeTurn, null);
    assert.equal(retirements.length, 1);
    assert.equal(retirements[0].options.repositoryReconciled, false);
    assert.deepEqual(retirements[0].options.patch.pause, run.pause);
    if (input === "changed") {
      assert.deepEqual(run.pause, {
        reason: "input_changed",
        resumeState: "DISCOVER",
      });
      assert.equal(run.pipelineState.history[0].outcome, "running");
    } else {
      assert.equal(run.pipelineState.workflowState, "FAILED");
      assert.deepEqual(run.pause, {
        reason: "internal_failure",
        code: SNAPSHOT_RACE_CODE,
      });
      assert.equal(run.pipelineState.history[0].outcome, "interrupted");
      assert.equal(
        retirements[0].options.activity.message,
        `Audit failed: ${SNAPSHOT_RACE_CODE}.`,
      );
    }
  }
});

test("a clarification race retires atomically without creating a reservation", async () => {
  for (const baseline of [false, true]) {
    const race = snapshotRace();
    let before;
    const f = policyFixture([
      () => {
        before = f.currentRun;
        if (!baseline) return race;
        f.runtime.workspace.assertUnchanged = async () => {
          throw race;
        };
        return READY;
      },
    ]);
    if (baseline) await f.execute();
    else await assert.rejects(f.execute(), (cause) => cause === race);
    const run = f.currentRun;
    assert.equal(run.revision, before.revision + 1);
    assert.equal(run.activeTurn, null);
    assert.deepEqual(run.pipelineState.history, []);
    assert.deepEqual(run.pipelineState.recheckHistory, []);
    assert.equal(run.pipelineState.outputRecovery, null);
    assert.equal(run.pipelineState.inputs, null);
    if (baseline) {
      assert.equal(run.pause.resumeState, "CLARIFY");
      assert.deepEqual(run.pause.auditSnapshotRace, {
        guard: "audit-workflow",
        checkpoint: "audit-post-turn-baseline",
      });
    } else assert.equal(run.pipelineState.workflowState, "FAILED");
  }
});

test("pre-turn race after accepting a catalog retry retains its discovery reservation", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "audit-catalog-race-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const projectPath = join(root, "project");
  const taskPath = join(root, "task");
  const stateRoot = join(root, "state");
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  await writeFile(join(taskPath, "task.md"), "Audit the workspace.\n");
  const store = createRunStore({ stateRoot });
  const workspace = createWorkspaceService();
  const configuration = parseRunnerConfiguration(
    '{"schemaVersion":1,"defaultBackend":"codex"}',
  );
  let calls = 0;
  let accepted;
  let baselineChecks = 0;
  const runner = createRunner({
    loadConfiguration: async () => configuration,
    runStore: {
      ...store,
      async transitionRun(...args) {
        const run = await store.transitionRun(...args);
        if (run.modelCatalogResume !== null) accepted = run;
        return run;
      },
    },
    workspace: {
      ...workspace,
      assertUnchanged(request) {
        if (accepted && ++baselineChecks === 2) throw snapshotRace();
        return workspace.assertUnchanged(request);
      },
    },
    adapters: {
      codex: {
        async probe(request) {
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
          assert.equal(request.model, "test-model");
          assert.ok(++calls <= 2, "Unexpected retry invocation");
          if (calls === 2) throw modelCatalogMiss(request);
          return withModelCompletion(
            { structured: READY, sessionId: "clarification-child" },
            request,
          );
        },
      },
    },
  });
  const { run: paused } = await runner.run({
    pipelineId: "audit",
    projectPath,
    taskPath,
    roleOverrides: { auditor: { model: "test-model" } },
  });
  assert.equal(paused.pause.code, "ERR_MODEL_CATALOG_RETRY");
  const { run: blocked } = await runner.resume({
    runId: paused.runId,
    action: null,
  });
  assert.equal(baselineChecks, 2);
  assert.deepEqual(accepted.modelCatalogResume, {
    role: "auditor",
    checkpoint: "discovery:read-only:1",
    resumeState: "DISCOVER",
  });
  assert.match(accepted.modelCompletionReceipts.auditor, /^[a-f0-9]{64}$/u);
  assert.equal(accepted.activeTurn, null);
  assert.equal(accepted.pipelineState.history.at(-1).outcome, "running");
  assert.deepEqual(
    accepted.pipelineState.history,
    paused.pipelineState.history,
  );
  assert.equal(blocked.revision, accepted.revision + 1);
  assert.equal(blocked.activeTurn, null);
  assert.equal(blocked.modelCatalogResume, null);
  assert.deepEqual(
    blocked.modelCompletionReceipts,
    accepted.modelCompletionReceipts,
  );
  assert.deepEqual(
    blocked.pipelineState.history,
    accepted.pipelineState.history,
  );
  assert.deepEqual(blocked.pause, {
    reason: "workspace_changed",
    resumeState: "DISCOVER",
    code: SNAPSHOT_RACE_CODE,
    auditSnapshotRace: {
      guard: "audit-workflow",
      checkpoint: "audit-pre-turn-baseline",
    },
  });
  assert.equal(calls, 2);
  assert.deepEqual(
    await createRunStore({ stateRoot }).loadRun(paused.runId),
    blocked,
  );
});

test("audit owns the same closed workspace race vocabularies as workspace inspection", () => {
  assert.deepEqual(AUDIT_RACE_WORKSPACE_GUARDS, SNAPSHOT_RACE_WORKSPACE_GUARDS);
  assert.deepEqual(AUDIT_RACE_SCOPES, SNAPSHOT_RACE_SCOPES);
});
