import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { constants } from "node:fs";
import * as filesystem from "node:fs/promises";
import {
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readlink,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { auditPipeline } from "@agent-runner/audit";

import { publicationContent } from "../pipelines/audit/src/publication-contract.js";
import {
  READY,
  complete,
  decision,
  finding,
  fixture as publicationFixture,
  recheck,
  withLegacyOverlap,
} from "../pipelines/audit/test/support/index.js";
import { CodexAdapterError } from "../src/agents/index.js";
import { createClarificationService } from "../src/clarifications/index.js";
import { parseRunnerConfiguration } from "../src/config/index.js";
import { createGitService } from "../src/git/index.js";
import { main } from "../src/index.js";
import { createMcpControlPlane } from "../src/mcp/index.js";
import { createRunStore as createRegistryRunStore } from "../src/pipeline-registry.js";
import { createRunner } from "../src/runner/index.js";
import {
  RUN_STATE_SCHEMA_VERSION,
  createRunStore,
} from "../src/state/index.js";
import { workspacePreparationInputFingerprint } from "../src/state/validation.js";
import {
  createWorkspaceService,
  SNAPSHOT_RACE_CODE,
  WorkspaceSafetyError,
} from "../src/workspace/index.js";
import { availabilityFailure } from "./support/availability.js";
import { assertColdReadbackRejection } from "./support/clarification-append.js";
import {
  APPEND_QUESTIONS,
  appendReadFailure,
  executeFile,
  transcriptHash,
} from "./support/index.js";
import { outputExhaustion } from "./support/output-exhaustion.js";

const evidence = (request) => JSON.parse(request.prompt.split("\n").at(-1));
const interrupted = () =>
  Object.assign(new Error("Controlled owner interruption"), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
const batch = (candidates) => (request) =>
  complete({
    snapshotFingerprint: evidence(request).snapshotFingerprint,
    candidates,
  });
const clean = batch([]);
const confirmed = (run) =>
  auditPipeline.projections.status(run).auditReport.confirmedFindings;

async function holdUntilStopped(signal, teardown) {
  const stopped = AbortSignal.any([signal, teardown]);
  if (!stopped.aborted) await once(stopped, "abort");
  stopped.throwIfAborted();
}

// Real journals, leases, workspace snapshots and artifact writes; only provider
// responses and scheduling are injected. Every reopen discards store caches.
async function fixture(t, mode, sourceScope = "directory") {
  const root = await mkdtemp(join(tmpdir(), "audit-recovery-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const projectPath = join(root, "project");
  const taskPath = join(root, "task");
  const stateRoot = join(root, "state");
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  await writeFile(join(projectPath, "source.txt"), "Original source\n");
  await writeFile(join(taskPath, "task.md"), "Audit the complete workspace.\n");
  if (sourceScope === "git")
    await executeFile("git", ["init", "--quiet", projectPath]);
  const calls = [];
  const outputs = [];
  const probes = [];
  let child = 0;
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
        nativeSessionFork: true,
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
      assert.equal(request.access, "read-only");
      assert.ok(outputs.length, "Unexpected provider invocation");
      const next = outputs.shift();
      const structured =
        typeof next === "function" ? await next(request) : next;
      if (structured instanceof Error) throw structured;
      return {
        structured,
        sessionId:
          request.session?.mode === "continue"
            ? request.session.id
            : `child-${++child}`,
      };
    },
  };
  const configuration = parseRunnerConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      defaultBackend: "codex",
      pipelines: { audit: { mode, sourceScope } },
    }),
  );
  function open(options = {}) {
    const store = options.runStore ?? createRunStore({ stateRoot });
    const runner = createRunner({
      adapters: { codex: adapter },
      runStore: store,
      loadConfiguration: async () => configuration,
      ...options,
    });
    return { store, runner };
  }
  return {
    root,
    stateRoot,
    taskPath,
    projectPath,
    calls,
    outputs,
    probes,
    adapter,
    open,
    input: {
      pipelineId: "audit",
      projectPath,
      taskPath,
      sourceSession: { backend: "codex", id: "synthetic-source" },
    },
    report: () => readFile(join(taskPath, "audit.md"), "utf8"),
  };
}

function frozen(run) {
  const state = run.pipelineState;
  return {
    hashes: run.hashes,
    roles: run.roles,
    workspace: run.workspace,
    configuration: run.projectConfigurationProtection,
    counters: run.counters,
    inputs: state.inputs,
    inputsFingerprint: state.inputsFingerprint,
    settings: state.settings,
    baseline: state.repositoryBaseline,
  };
}

test("cold service-readback rejection audit questions preserves the durable blocker", async (t) => {
  const f = await fixture(t, "combined");
  f.outputs.push({
    status: "QUESTIONS",
    inputs: null,
    questions: APPEND_QUESTIONS,
    reason: "",
  });
  await assertColdReadbackRejection(t, f);
});

for (const boundary of [
  "unpublished-intent",
  "journaled-intent",
  "journaled-editor",
]) {
  test(`cold clarification append audit retains ${boundary} evidence without role replay`, async (t) => {
    const f = await fixture(t, "combined");
    f.outputs.push({
      status: "QUESTIONS",
      inputs: null,
      questions: APPEND_QUESTIONS,
      reason: "",
    });
    const failure = new Error("Controlled append intent publication loss.");
    let runId;
    let injected = false;
    const store = createRunStore({
      stateRoot: f.stateRoot,
      async onTransitionBoundary(point) {
        if (
          boundary === "unpublished-intent" ||
          injected ||
          point !== "event-appended" ||
          !runId
        )
          return;
        const state = (await store.loadRun(runId)).pipelineState;
        if (
          boundary === "journaled-intent"
            ? state.pendingClarificationAppend !== null
            : state.pendingEdit !== null
        ) {
          injected = true;
          throw failure;
        }
      },
    });
    const initial = f.open({
      runStore: {
        ...store,
        async transitionRun(lease, patch, options) {
          if (
            boundary === "unpublished-intent" &&
            patch.pipelineState?.pendingClarificationAppend != null
          ) {
            injected = true;
            throw failure;
          }
          return store.transitionRun(lease, patch, options);
        },
      },
      clarifications: createClarificationService({ interactive: false }),
    });
    runId = (await initial.runner.create(f.input)).run.runId;
    await assert.rejects(
      initial.runner.resume({ runId }),
      (error) => error === failure,
    );
    assert.equal(injected, true);
    const cold = f.open();
    const retained = await cold.store.loadRun(runId);
    const prior = await readFile(join(f.taskPath, "clarifications.md"), "utf8");
    assert.equal(transcriptHash(prior), retained.hashes.clarifications);
    if (boundary === "journaled-editor") {
      assert.equal(retained.pipelineState.pendingClarificationAppend, null);
      assert.equal(retained.pipelineState.clarificationRounds, 1);
      assert.equal(
        retained.pause.inputRequest.id,
        retained.pipelineState.pendingEdit.id,
      );
      assert.equal(
        retained.pipelineState.pendingEdit.preEditorHash,
        transcriptHash(prior),
      );
      const waiting = (await cold.runner.resume({ runId })).run;
      assert.equal(waiting.pipelineState.clarificationRounds, 1);
      assert.equal(
        await readFile(join(f.taskPath, "clarifications.md"), "utf8"),
        prior,
      );
      assert.equal(f.calls.length, 1);
      return;
    }
    assert.equal(retained.pipelineState.clarificationRounds, 0);
    assert.equal(retained.pipelineState.pendingEdit, null);
    assert.equal(f.calls.length, 1);
    if (boundary === "unpublished-intent") {
      assert.equal(retained.pipelineState.pendingClarificationAppend, null);
      return;
    }
    const intent = retained.pipelineState.pendingClarificationAppend;
    assert.deepEqual(intent.questions, APPEND_QUESTIONS);
    assert.equal(intent.expectedHash, transcriptHash(prior));
    const waiting = (await cold.runner.resume({ runId })).run;
    const bytes = await readFile(join(f.taskPath, "clarifications.md"), "utf8");
    assert.equal(transcriptHash(bytes), intent.resultHash);
    assert.equal(waiting.hashes.clarifications, intent.resultHash);
    assert.equal(waiting.pipelineState.pendingClarificationAppend, null);
    assert.equal(waiting.pipelineState.clarificationRounds, 1);
    assert.equal(
      waiting.pause.inputRequest.id,
      waiting.pipelineState.pendingEdit.id,
    );
    const repeated = (await f.open().runner.resume({ runId })).run;
    assert.equal(repeated.pipelineState.clarificationRounds, 1);
    assert.equal(
      await readFile(join(f.taskPath, "clarifications.md"), "utf8"),
      bytes,
    );
    assert.equal(f.calls.length, 1);
    const history = await cold.store.loadRunHistory(runId);
    assert.ok(
      history.events.some(
        ({ state }) =>
          state.pipelineState.pendingClarificationAppend?.resultHash ===
          intent.resultHash,
      ),
    );
  });
}

test("cold clarification append audit legacy migration grants no proof and refuses unsupported ownership", async (t) => {
  const f = await fixture(t, "lazy");
  f.outputs.push({
    status: "QUESTIONS",
    inputs: null,
    questions: APPEND_QUESTIONS,
    reason: "",
  });
  const service = createClarificationService({ interactive: false });
  const initial = f.open({
    clarifications: {
      ...service,
      appendQuestionRound(options) {
        return service.appendQuestionRound({
          ...options,
          async persistAppend(proof) {
            await options.persistAppend(proof);
            throw appendReadFailure();
          },
        });
      },
    },
  });
  const pending = (await initial.runner.run(f.input)).run;
  assert.equal(pending.pause.reason, "clarification_append_interrupted");
  const bytes = await readFile(join(f.taskPath, "clarifications.md"), "utf8");
  const { pendingClarificationAppend, ...legacyState } = pending.pipelineState;
  assert.ok(pendingClarificationAppend);
  const fields = Object.fromEntries(
    [
      "pipelineId",
      "projectPath",
      "taskPath",
      "roles",
      "workspace",
      "projectConfigurationProtection",
      "hashes",
      "pause",
      "counters",
      "providerPolicies",
      "availabilityPolicy",
      "providerInactivityTimeoutMs",
    ].map((key) => [key, pending[key]]),
  );
  for (const unsupported of [false, true]) {
    const store = createRunStore({ stateRoot: f.stateRoot });
    // Historical shapes enter through normal creation; canonical journal bytes
    // are never rewritten to manufacture migration or ownership evidence.
    const imported = await store.createRun({
      ...fields,
      pipelineStateVersion: 9,
      pipelineState: unsupported ? pending.pipelineState : legacyState,
      sourceSession: pending.sessionLineage.source,
      sourceProfile: pending.sessionLineage.sourceProfile,
      childSessions: pending.sessionLineage.children,
    });
    await imported.lease.release();
    const runId = imported.state.runId;
    const cold = f.open({
      adapters: {
        codex: {
          async probe() {
            return {
              version: "fixture",
              readOnly: false,
              structuredOutput: true,
              remoteWriteBlocked: true,
            };
          },
          run() {
            assert.fail("Unavailable capabilities cannot invoke a role");
          },
        },
      },
      clarifications: {
        ...service,
        appendQuestionRound() {
          assert.fail("Legacy absence grants no append authority");
        },
        prepareEdit() {
          assert.fail("Migration cannot authorize an editor");
        },
      },
    });
    if (unsupported) {
      await assert.rejects(cold.runner.resume({ runId }), {
        code: "ERR_PIPELINE_MIGRATION_FAILED",
      });
      assert.equal((await cold.store.loadRun(runId)).pipelineStateVersion, 9);
    } else {
      await assert.rejects(cold.runner.resume({ runId }), {
        code: "ERR_UNSUPPORTED_BACKEND",
      });
      const paused = await cold.store.loadRun(runId);
      assert.equal(paused.pipelineStateVersion, auditPipeline.stateVersion);
      assert.equal(paused.pipelineState.pendingClarificationAppend, null);
      assert.equal(paused.pipelineState.pendingEdit, null);
      assert.equal(paused.pipelineState.clarificationRounds, 0);
    }
    assert.equal(
      await readFile(join(f.taskPath, "clarifications.md"), "utf8"),
      bytes,
    );
    assert.equal(f.calls.length, 1);
  }
});

test("combined pending revisions survive exhaustion, legacy cold migration and interruption before replacement launch", async (t) => {
  const f = await fixture(t, "combined");
  const dismissed = finding({ id: "dismissed", causeId: "guarded-caller" });
  const uncertain = finding({ id: "uncertain", causeId: "unknown-caller" });
  const dispositions = [
    decision(finding().id),
    decision(dismissed.id, {
      kind: "reject",
      rationale: "The caller checks the input",
    }),
    decision(uncertain.id, {
      kind: "hypothesis",
      hypothesis: {
        id: uncertain.id,
        title: uncertain.title,
        evidence: [],
        uncertainty: "Caller input is unknown",
      },
    }),
  ];
  const additional = finding({
    id: "unchecked-size",
    causeId: "size-boundary",
  });
  f.outputs.push(
    READY,
    batch([finding(), dismissed, uncertain]),
    (request) => recheck(request, { decisions: dispositions }),
    recheck,
    recheck,
    batch([
      finding({ impact: "Another caller aborts before allocation" }),
      additional,
    ]),
    (request) => recheck(request, { decisions: [] }),
  );
  const initial = f.open();
  const invalid = (await initial.runner.run(f.input)).run;
  assert.equal(invalid.pause.reason, "invalid_recheck");
  assert.equal(
    confirmed(invalid),
    0,
    "Old acceptance cannot approve a revision",
  );
  assert.equal(invalid.pipelineState.acceptedBatches.length, 1);
  f.outputs.push(outputExhaustion());
  const waiting = (
    await f.open().runner.resume({ runId: invalid.runId, action: null })
  ).run;
  assert.equal(waiting.pause.reason, "output_exhausted");
  assert.equal(confirmed(waiting), 0);
  assert.deepEqual(
    waiting.pipelineState.correctionFeedback,
    invalid.pipelineState.correctionFeedback,
  );
  const report = await f.report();
  assert.match(report, /## Confirmed findings\n\nNone\.\n/u);

  // Import an exercised legacy snapshot through the store's creation boundary,
  // preserving its evidence rather than rewriting canonical journal bytes.
  const legacyStore = f.open().store;
  const { outputRecovery, pendingClarificationAppend, ...legacyState } =
    waiting.pipelineState;
  const legacy = await legacyStore.createRun({
    ...Object.fromEntries(
      [
        "pipelineId",
        "projectPath",
        "taskPath",
        "roles",
        "workspace",
        "projectConfigurationProtection",
        "hashes",
        "pause",
        "counters",
        "providerPolicies",
        "availabilityPolicy",
        "providerInactivityTimeoutMs",
      ].map((key) => [key, waiting[key]]),
    ),
    pipelineStateVersion: 7,
    pipelineState: legacyState,
    sourceSession: waiting.sessionLineage.source,
    sourceProfile: waiting.sessionLineage.sourceProfile,
    childSessions: waiting.sessionLineage.children,
  });
  await legacy.lease.release();
  const legacyRunId = legacy.state.runId;
  const coldStore = f.open().store;
  let stopped = false;
  const pausedClear = f.open({
    runStore: {
      ...coldStore,
      async transitionRun(...args) {
        const next = await coldStore.transitionRun(...args);
        if (
          !stopped &&
          next.pause === null &&
          next.pipelineState.outputRecovery !== null
        ) {
          stopped = true;
          throw interrupted();
        }
        return next;
      },
    },
  });
  const turns = f.calls.length;
  await assert.rejects(
    pausedClear.runner.resume({ runId: legacyRunId, action: null }),
    { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
  );
  assert.equal(stopped, true);
  assert.equal(f.calls.length, turns);
  const replacement = f.open();
  const saved = await replacement.store.loadRun(legacyRunId);
  assert.equal(saved.pipelineStateVersion, auditPipeline.stateVersion);
  assert.equal(saved.pause, null);
  assert.deepEqual(saved.pipelineState.outputRecovery, outputRecovery);
  assert.deepEqual(frozen(saved), frozen(waiting));
  for (const field of [
    "history",
    "recheckHistory",
    "pendingBatch",
    "ledger",
    "acceptedBatches",
    "publication",
    "correctionFeedback",
    "sourceForkContexts",
  ])
    assert.deepEqual(saved.pipelineState[field], waiting.pipelineState[field]);
  assert.equal(await f.report(), report);
  const reservation = saved.pipelineState.recheckHistory.at(-1);
  f.outputs.push(
    async (request) => {
      assert.equal(request.session, undefined);
      const current = await replacement.store.loadRun(saved.runId);
      assert.equal(confirmed(current), 0);
      assert.equal(current.activeTurn.role, waiting.pause.role);
      assert.deepEqual(
        current.pipelineState.sourceForkContexts,
        saved.pipelineState.sourceForkContexts,
      );
      assert.deepEqual(
        current.pipelineState.recheckHistory.at(-1),
        reservation,
      );
      const context = evidence(request);
      assert.deepEqual(context.batch, saved.pipelineState.pendingBatch);
      assert.deepEqual(context.accumulatedFindings, saved.pipelineState.ledger);
      assert.deepEqual(
        context.correctionFeedback,
        saved.pipelineState.correctionFeedback,
      );
      assert.deepEqual(
        context.outputRecovery.acceptedBatches[0].dispositions,
        dispositions,
      );
      return recheck(request);
    },
    (request) => recheck(request, { decisions: [decision(finding().id)] }),
  );
  const missing = (
    await replacement.runner.resume({ runId: saved.runId, action: null })
  ).run;
  assert.equal(missing.pause.reason, "invalid_recheck");
  assert.equal(confirmed(missing), 0);
  assert.match(await f.report(), /## Confirmed findings\n\nNone\.\n/u);
  assert.deepEqual(
    missing.pipelineState.acceptedBatches,
    saved.pipelineState.acceptedBatches,
  );
  const finish = f.open();
  f.outputs.push((request) => recheck(request, { status: "INCOMPLETE" }));
  const incomplete = (
    await finish.runner.resume({ runId: saved.runId, action: null })
  ).run;
  assert.equal(incomplete.pause.reason, "recheck_incomplete");
  assert.equal(confirmed(incomplete), 0);
  assert.match(await f.report(), /## Confirmed findings\n\nNone\.\n/u);
  f.outputs.push(
    recheck,
    async (request) => {
      assert.equal(confirmed(await finish.store.loadRun(saved.runId)), 0);
      return recheck(request);
    },
    clean,
    clean,
  );
  const done = (
    await finish.runner.resume({ runId: saved.runId, action: null })
  ).run;
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(confirmed(done), 2);
  assert.deepEqual(frozen(done), frozen(saved));
  assert.equal(done.pipelineState.pendingBatch, null);
  assert.equal(done.pipelineState.acceptedBatches.length, 2);
  assert.deepEqual(
    done.pipelineState.acceptedBatches[0],
    saved.pipelineState.acceptedBatches[0],
  );
  assert.deepEqual(
    done.pipelineState.acceptedBatches[1].batch.entries,
    saved.pipelineState.pendingBatch.entries,
  );
  const finalReport = await f.report();
  assert.match(finalReport, /2 confirmed findings\./u);
  const confirmedSection = finalReport
    .split("## Confirmed findings\n")[1]
    .split("## Pending candidates")[0];
  assert.match(confirmedSection, /negative-count/u);
  assert.match(confirmedSection, /unchecked-size/u);
  assert.doesNotMatch(confirmedSection, /dismissed|uncertain/u);
  assert.match(finalReport, /Caller input is unknown/u);
  assert.equal(done.pipelineState.history.length, 4);
  assert.deepEqual(
    done.pipelineState.history.slice(0, 3).map(({ contextKey }) => contextKey),
    Array(3).fill(saved.pipelineState.history[0].contextKey),
  );
  assert.notEqual(
    done.pipelineState.history[3].contextKey,
    saved.pipelineState.history[0].contextKey,
  );
  assert.deepEqual(
    done.pipelineState.recheckHistory.map(({ outcome }) => outcome),
    [
      "corrected",
      "clean",
      "clean",
      "invalid",
      "clean",
      "invalid",
      "incomplete",
      "clean",
      "clean",
    ],
  );
  const history = await finish.store.loadRunHistory(saved.runId);
  assert.ok(
    history.events.some(({ state }) => state.pipelineStateVersion === 7),
  );
  assert.ok(
    history.events.some(
      ({ state, activity }) =>
        state.pipelineStateVersion === auditPipeline.stateVersion &&
        activity?.kind === "migrated",
    ),
  );
});

test("paused preparation resumes from frozen inputs and configuration in a replacement runner", async (t) => {
  const f = await fixture(t, "lazy");
  const input = { ...f.input, sourceSession: null };
  const captureEntered = Promise.withResolvers();
  const teardown = new AbortController();
  const workspace = createWorkspaceService();
  const { runner, store } = f.open({
    workspace: {
      ...workspace,
      inspect(declarations, traversal) {
        return workspace.inspect(declarations, {
          ...traversal,
          onProgress() {
            captureEntered.resolve();
            return holdUntilStopped(traversal.signal, teardown.signal);
          },
        });
      },
    },
  });
  await runner.validateBoundary(input);
  const { run } = await runner.create(input);
  const running = runner.resume({ runId: run.runId });
  try {
    await Promise.race([
      captureEntered.promise,
      running.then(() => assert.fail("Preparation completed before capture.")),
    ]);
    assert.equal(f.probes.length, 0);
    const inspected = await store.loadRun(run.runId);
    await runner.requestOperatorStop({
      runId: run.runId,
      kind: "pause_requested",
      expectedRevision: inspected.revision,
      idempotencyKey: "pause-capture",
    });
    const paused = (await running).run;
    assert.equal(paused.pause.reason, "operator_paused");
    assert.deepEqual(paused.workspacePreparation, run.workspacePreparation);
    f.outputs.push(READY, clean);
    const { runner: replacement } = f.open({
      loadConfiguration: () =>
        assert.fail("Resume must not resolve current configuration."),
      getPipeline: () => ({
        ...auditPipeline,
        resolveWorkspace: () =>
          assert.fail("Resume must not select preparation again."),
      }),
    });
    const { run: resumed } = await replacement.resume({ runId: run.runId });
    assert.equal(resumed.pipelineState.workflowState, "DONE");
    assert.equal(resumed.workspacePreparation, null);
    assert.deepEqual(resumed.workspace.policy, run.workspacePreparation.policy);
    assert.deepEqual(resumed.roles, run.roles);
    assert.deepEqual(
      resumed.pipelineState.settings,
      run.pipelineState.settings,
    );
    assert.match(await f.report(), /complete/iu);
    assert.equal(f.probes.length, 1);
  } finally {
    teardown.abort();
    await running.catch(() => {});
  }
});

test("interrupted capture recovers without adopting partial evidence and rejects substituted inputs", async (t) => {
  const f = await fixture(t, "lazy");
  const input = { ...f.input, sourceSession: null };
  const workspace = createWorkspaceService();
  const { runner, store } = f.open({
    workspace: {
      ...workspace,
      async snapshot(request) {
        await workspace.snapshot(request);
        throw new Error("Capture interrupted.");
      },
    },
  });
  const { run } = await runner.create(input);
  await assert.rejects(
    runner.resume({ runId: run.runId }),
    /Capture interrupted/u,
  );
  const saved = await store.loadRun(run.runId);
  assert.equal(saved.workspace, null);
  assert.deepEqual(saved.workspacePreparation, run.workspacePreparation);
  assert.equal(f.probes.length, 0);
  assert.equal(f.calls.length, 0);
  f.outputs.push(READY, clean);
  const { runner: cold } = f.open({
    loadConfiguration: () =>
      assert.fail("Frozen admission must survive reconstruction."),
  });
  const resumed = (await cold.resume({ runId: run.runId })).run;
  assert.equal(resumed.pipelineState.workflowState, "DONE");

  const { run: substituted } = await f.open().runner.create(input);
  const taskFile = join(f.taskPath, "task.md");
  const replacement = join(f.taskPath, "replacement.md");
  await writeFile(replacement, await readFile(taskFile));
  await rename(replacement, taskFile);
  const { runner: reopening } = f.open({
    workspace: {
      ...workspace,
      inspect: () => assert.fail("A substituted input must block capture."),
    },
  });
  const blocked = (await reopening.resume({ runId: substituted.runId })).run;
  assert.equal(blocked.pause.reason, "workspace_changed");
  assert.equal(blocked.workspace, null);
  assert.equal(f.probes.length, 1);
  assert.equal(f.calls.length, 2);
});

test("acknowledged Git audit preserves its frozen scope and bounded baseline through cold recovery", async (t) => {
  const f = await fixture(t, "independent");
  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([name]) => !name.startsWith("GIT_")),
    ),
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_OPTIONAL_LOCKS: "0",
    HOME: f.root,
    XDG_CONFIG_HOME: f.root,
  };
  const git = (...args) =>
    executeFile("git", ["-C", f.projectPath, ...args], { env });
  await git("init", "--quiet");
  await mkdir(join(f.projectPath, "dependencies"));
  await writeFile(join(f.projectPath, ".gitignore"), "dependencies/\n");
  await writeFile(join(f.projectPath, "dependencies/tracked.txt"), "Tracked\n");
  for (const path of ["dirty.txt", "deleted.txt"])
    await writeFile(join(f.projectPath, path), "Original\n");
  await git("add", ".");
  await git("add", "-f", "dependencies/tracked.txt");
  await git(
    "-c",
    "user.name=Fixture",
    "-c",
    "user.email=fixture@example.invalid",
    "-c",
    "commit.gpgsign=false",
    "commit",
    "-qm",
    "fixture",
  );
  await writeFile(join(f.projectPath, "dirty.txt"), "Dirty worktree\n");
  await rm(join(f.projectPath, "deleted.txt"));
  await writeFile(join(f.projectPath, "new.txt"), "Untracked\n");
  await writeFile(join(f.projectPath, "dependencies/ignored.txt"), "Ignored\n");
  const inspectionPaths = [
    ".gitignore",
    "deleted.txt",
    "dependencies/tracked.txt",
    "dirty.txt",
    "new.txt",
    "source.txt",
  ].map((path) => join(f.projectPath, path));
  const service = createGitService({ env });
  const gitBefore = await service.snapshot({ projectPath: f.projectPath });
  let selections = 0;
  const scopedGit = {
    ...service,
    selectSources(options) {
      if (options.expectedSelectionFingerprint === undefined) selections++;
      return service.selectSources(options);
    },
  };
  const configuration = parseRunnerConfiguration(
    JSON.stringify({
      schemaVersion: 1,
      defaultBackend: "codex",
      pipelines: {
        audit: {
          maxDiscoveryPasses: 1,
          maxFindingRecheckPasses: 2,
          roles: { reviewer: { backend: "claude" } },
        },
      },
    }),
  );
  const clarifying = Promise.withResolvers();
  const teardown = new AbortController();
  f.outputs.push(async (request) => {
    clarifying.resolve();
    await holdUntilStopped(request.signal, teardown.signal);
  });
  const options = {
    git: scopedGit,
    adapters: { codex: f.adapter, claude: f.adapter },
    loadConfiguration: async () => configuration,
  };
  const { runner, store } = f.open(options);
  let continuation;
  const control = createMcpControlPlane({
    runner,
    runStore: store,
    launchRun(runId, _action, launch) {
      continuation = runner.resume({
        runId,
        dispatch: launch.dispatch,
        expectedRuntimeCompatibility: launch.expectedRuntimeCompatibility,
      });
      continuation.then(
        () => launch.onExit(0, null),
        () => launch.onExit(1, null),
      );
    },
  });
  try {
    const { runId } = await control.runStart({
      pipelineId: "audit",
      projectPath: f.projectPath,
      taskPath: f.taskPath,
      mode: "independent",
      sourceScope: "git",
      proactiveClarification: false,
      idempotencyKey: "start-git-audit",
    });
    await Promise.race([
      clarifying.promise,
      continuation.then(() => assert.fail("Audit completed before clarify.")),
    ]);
    const held = await store.loadRun(runId);
    assert.equal(held.pipelineState.workflowState, "CLARIFY");
    assert.equal(held.activeTurn.role, "auditor");
    assert.deepEqual(
      [held.roles.auditor.backend, held.roles.reviewer.backend],
      ["codex", "claude"],
    );
    assert.ok(held.providerPolicies.auditor);
    assert.ok(held.providerPolicies.reviewer);
    assert.equal(held.workspace.policy.inspectionFilesOnly, true);
    assert.deepEqual(held.workspace.policy.inspectionPaths, inspectionPaths);
    const selection = held.workspace.sourceSelection;
    assert.match(selection.fingerprint, /^[a-f0-9]{64}$/u);
    const baseline = held.pipelineState.repositoryBaseline;
    assert.ok(baseline.entryCount > 0);
    for (const field of ["entries", "linkResolutions"])
      assert.equal(Object.hasOwn(baseline, field), false);
    assert.deepEqual(baseline.sourceSelection, selection);
    assert.equal(f.probes.length, 2);
    assert.equal(selections, 1);
    await runner.requestOperatorStop({
      runId,
      kind: "pause_requested",
      expectedRevision: held.revision,
      idempotencyKey: "pause-clarify",
    });
    const paused = (await continuation).run;
    assert.equal(paused.pause.reason, "operator_paused");
    assert.deepEqual(paused.pipelineState.repositoryBaseline, baseline);

    f.outputs.push(READY, clean);
    const { runner: replacement } = f.open({
      ...options,
      loadConfiguration: () =>
        assert.fail("Resume must not resolve current configuration."),
    });
    const completed = (await replacement.resume({ runId })).run;
    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.deepEqual(completed.pipelineState.repositoryBaseline, baseline);
    assert.deepEqual(completed.providerPolicies, held.providerPolicies);
    assert.deepEqual(
      completed.pipelineState.settings,
      held.pipelineState.settings,
    );
    assert.equal(completed.pipelineState.settings.maxDiscoveryPasses, 1);
    assert.equal(completed.pipelineState.settings.maxFindingRecheckPasses, 2);
    assert.equal(completed.pipelineState.history.length, 1);
    assert.deepEqual(completed.pipelineState.recheckHistory, []);
    assert.deepEqual(completed.workspace.sourceSelection, selection);
    assert.equal(f.calls.length, 3);
    for (const request of [...f.probes, ...f.calls]) {
      assert.equal(request.access, "read-only");
      assert.equal(request.workspacePolicy.inspectionFilesOnly, true);
      assert.deepEqual(
        request.workspacePolicy.inspectionPaths,
        inspectionPaths,
      );
    }
    for (const request of f.calls)
      assert.equal(
        evidence(request).sourceSelection.fingerprint,
        selection.fingerprint,
      );
    assert.equal(
      (await service.selectSources({ projectPath: f.projectPath }))
        .selectionFingerprint,
      selection.fingerprint,
    );
    assert.deepEqual(
      await service.snapshot({ projectPath: f.projectPath }),
      gitBefore,
    );

    await writeFile(join(f.projectPath, "later.txt"), "Membership changed\n");
    const probeCount = f.probes.length;
    const blocked = (await replacement.resume({ runId })).run;
    assert.equal(blocked.pause.reason, "workspace_changed");
    assert.deepEqual(blocked.workspace.sourceSelection, selection);
    assert.equal(f.calls.length, 3);
    assert.equal(f.probes.length, probeCount);
    assert.equal(selections, 1);
  } finally {
    teardown.abort();
    await continuation?.catch(() => {});
  }
});

test("legacy pending audit resumes whole-directory capture without changing frozen settings or budgets", async (t) => {
  const f = await fixture(t, "lazy");
  const input = { ...f.input, sourceSession: null };
  const { run, directoryPath } = await f.open().runner.create(input);
  const event = JSON.parse(
    (await readFile(join(directoryPath, "events.jsonl"), "utf8")).trim(),
  );
  const legacy = event.state;
  event.schemaVersion =
    legacy.schemaVersion =
    legacy.runtimeCompatibility.runStateVersion =
      25;
  legacy.pipelineStateVersion = 6;
  delete legacy.pipelineState.outputRecovery;
  delete legacy.pipelineState.pendingClarificationAppend;
  delete legacy.pipelineState.settings.sourceScope;
  delete legacy.pipelineState.settings.excludePaths;
  legacy.workspacePreparation.inputFingerprint =
    workspacePreparationInputFingerprint(legacy);
  await writeFile(
    join(directoryPath, "events.jsonl"),
    `${JSON.stringify(event)}\n`,
  );
  await writeFile(join(directoryPath, "state.json"), JSON.stringify(legacy));
  f.outputs.push(READY, clean);
  const { runner: cold } = f.open({
    loadConfiguration: () =>
      assert.fail("Legacy resume retains frozen configuration."),
  });
  const resumed = (await cold.resume({ runId: run.runId })).run;
  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(resumed.pipelineStateVersion, auditPipeline.stateVersion);
  assert.equal(resumed.pipelineState.outputRecovery, null);
  assert.equal(resumed.pipelineState.pendingClarificationAppend, null);
  assert.deepEqual(
    resumed.pipelineState.settings,
    legacy.pipelineState.settings,
  );
  assert.deepEqual(
    resumed.workspace.policy,
    legacy.workspacePreparation.policy,
  );
  assert.equal(resumed.workspace.sourceSelection, undefined);
  assert.deepEqual(resumed.counters, run.counters);
  assert.equal(resumed.pipelineState.history.length, 1);
  assert.equal(resumed.pipelineState.recheckHistory.length, 0);
});

test("cold resume migrates a version-3 directory audit report that predates publication evidence", async (t) => {
  const f = await fixture(t, "lazy");
  const { runner, store } = f.open();
  f.outputs.push(READY, clean);
  const done = (await runner.run({ ...f.input, sourceSession: null })).run;
  assert.equal(done.pipelineState.workflowState, "DONE");
  const pipelineState = structuredClone(done.pipelineState);
  for (const field of [
    "publication",
    "proactiveClarification",
    "proactiveClarificationComplete",
    "correctionFeedback",
    "outputRecovery",
    "pendingClarificationAppend",
  ])
    delete pipelineState[field];
  delete pipelineState.settings.sourceScope;
  delete pipelineState.settings.excludePaths;
  pipelineState.workflowState = "DISCOVER";
  const { state, directoryPath, lease } = await store.createRun({
    pipelineId: "audit",
    pipelineStateVersion: auditPipeline.stateVersion,
    projectPath: f.projectPath,
    taskPath: f.taskPath,
    workspace: done.workspace,
    roles: done.roles,
    hashes: done.hashes,
    childSessions: done.sessionLineage.children,
    pipelineState,
  });
  await lease.release();
  const eventsPath = join(directoryPath, "events.jsonl");
  const event = JSON.parse((await readFile(eventsPath, "utf8")).trim());
  const legacy = event.state;
  event.schemaVersion =
    legacy.schemaVersion =
    legacy.runtimeCompatibility.runStateVersion =
      25;
  legacy.pipelineStateVersion = 3;
  assert.equal(auditPipeline.preInspectionPause(legacy), null);
  await writeFile(eventsPath, `${JSON.stringify(event)}\n`);
  await writeFile(join(directoryPath, "state.json"), JSON.stringify(legacy));
  const reportPath = join(f.taskPath, "audit.md");
  const reportBytes = await readFile(reportPath, "utf8");
  const calls = f.calls.length;
  const { runner: cold } = f.open();
  // Without publication evidence there is no rendering refusal; the leased
  // migration runs and the existing changed-report refusal keeps the file.
  const resumed = (await cold.resume({ runId: state.runId })).run;
  assert.equal(resumed.pipelineStateVersion, auditPipeline.stateVersion);
  assert.deepEqual(resumed.pause, {
    reason: "audit_report_changed",
    resumeState: "DISCOVER",
    code: "ERR_WORKSPACE_REPORT_CHANGED",
  });
  assert.equal(resumed.pipelineState.publication.published, null);
  assert.equal(await readFile(reportPath, "utf8"), reportBytes);
  assert.equal(f.calls.length, calls);
});

// Regression: a protected Git control tree larger than the state collection
// limit made the first CLARIFY baseline transition unpersistable. Snapshots of
// this tree take seconds each, so the reproduction belongs to the slow tier.
test("Git audit with a large control tree persists a bounded baseline through continuation", async (t) => {
  const f = await fixture(t, "lazy", "git");
  const objects = join(f.projectPath, ".git", "objects", "synthetic");
  await mkdir(objects, { recursive: true });
  for (let index = 0; index < 10_050; index += 1)
    await writeFile(join(objects, String(index).padStart(5, "0")), "");
  const { run } = await f.open().runner.create(f.input);
  assert.notEqual(run.workspacePreparation, null);
  // The clarify turn follows the formerly rejected baseline transition.
  f.outputs.push(outputExhaustion());
  await f.open().runner.resume({ runId: run.runId });
  const saved = await f.open().store.loadRun(run.runId);
  assert.equal(saved.pause.reason, "output_exhausted");
  assert.equal(saved.pause.resumeState, "CLARIFY");
  assert.equal(f.calls.length, 1);
  assert.equal(saved.workspacePreparation, null);
  assert.deepEqual(Object.keys(saved.providerPolicies), ["auditor"]);
  const baseline = saved.pipelineState.repositoryBaseline;
  assert.ok(baseline.entryCount > 10_050);
  for (const field of ["entries", "linkResolutions"])
    assert.equal(Object.hasOwn(baseline, field), false);
  assert.deepEqual(baseline.sourceSelection, saved.workspace.sourceSelection);
});

test("lazy acknowledged replacement survives cold response loss, availability, inactivity and repeated exhaustion", async (t) => {
  const f = await fixture(t, "lazy", "git");
  const gitBefore = await executeFile("git", [
    "-C",
    f.projectPath,
    "status",
    "--porcelain",
  ]);
  f.outputs.push(READY, outputExhaustion());
  const waiting = (await f.open().runner.run(f.input)).run;
  const reservation = waiting.pipelineState.history[0];
  const report = await f.report();
  const firstReplacement = f.open();
  f.outputs.push(async (request) => {
    assert.equal(request.session, undefined);
    await request.onSessionCreated("acknowledged-replacement");
    throw interrupted();
  });
  await assert.rejects(
    firstReplacement.runner.resume({ runId: waiting.runId, action: null }),
    { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
  );
  const cold = f.open();
  const acknowledged = await cold.store.loadRun(waiting.runId);
  assert.equal(
    acknowledged.sessionLineage.children.at(-1).sessionId,
    "acknowledged-replacement",
  );
  assert.deepEqual(
    acknowledged.pipelineState.outputRecovery,
    waiting.pipelineState.outputRecovery,
  );
  assert.deepEqual(
    acknowledged.pipelineState.history,
    waiting.pipelineState.history,
  );
  assert.deepEqual(
    acknowledged.pipelineState.publication,
    waiting.pipelineState.publication,
  );
  assert.equal(await f.report(), report);
  let fire;
  let now = Date.now();
  const schedules = [];
  const resumed = f.open({
    inactivityTimers: {
      setTimeout(callback) {
        fire = callback;
        return callback;
      },
      clearTimeout(handle) {
        if (fire === handle) fire = undefined;
      },
    },
    availabilityClock: () => now,
    availabilityWait: async (delay) => {
      const current = await cold.store.loadRun(waiting.runId);
      now = Math.max(
        now + delay,
        Date.parse(current.availabilityRetry.nextRetryAt),
      );
      schedules.push(current.availabilityRetry);
      assert.deepEqual(current.pipelineState.history[0], reservation);
      assert.deepEqual(
        current.pipelineState.outputRecovery,
        waiting.pipelineState.outputRecovery,
      );
    },
  });
  f.outputs.push(
    (request) => {
      assert.deepEqual(request.session, {
        mode: "continue",
        id: "acknowledged-replacement",
      });
      throw availabilityFailure();
    },
    (request) =>
      new Promise((resolve, reject) => {
        request.signal.addEventListener(
          "abort",
          () => reject(request.signal.reason),
          { once: true },
        );
        assert.equal(typeof fire, "function");
        fire();
      }),
    async (request) => {
      assert.equal(request.session, undefined);
      await request.onSessionCreated("exhausted-reconstruction");
      throw outputExhaustion();
    },
  );
  const repeated = (
    await resumed.runner.resume({ runId: waiting.runId, action: null })
  ).run;
  assert.equal(repeated.pause.reason, "output_exhausted");
  assert.equal(schedules.length, 1);
  assert.equal(schedules[0].attempt, 1);
  assert.equal(repeated.inactivityRecovery.attempt, 2);
  assert.equal(
    repeated.pipelineState.outputRecovery.retiredChildren,
    repeated.sessionLineage.children.length,
  );
  assert.deepEqual(
    repeated.pipelineState.history,
    waiting.pipelineState.history,
  );
  assert.deepEqual(frozen(repeated), frozen(waiting));
  const final = f.open();
  f.outputs.push((request) => {
    assert.equal(request.session, undefined);
    return clean(request);
  });
  const done = (
    await final.runner.resume({ runId: waiting.runId, action: null })
  ).run;
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(done.pipelineState.outputRecovery, null);
  assert.equal(done.inactivityRecovery, null);
  assert.equal(done.availabilityRetry, null);
  assert.equal(done.pipelineState.history.length, 1);
  assert.equal(done.pipelineState.sourceForkConsumed, true);
  assert.equal(
    f.calls.filter(({ session }) => session?.mode === "fork").length,
    1,
  );
  assert.deepEqual(Object.keys(done.roles), ["auditor"]);
  assert.ok(
    done.sessionLineage.children.every(({ role }) => role === "auditor"),
  );
  assert.equal(
    (await executeFile("git", ["-C", f.projectPath, "status", "--porcelain"]))
      .stdout,
    gitBefore.stdout,
  );
  assert.deepEqual(frozen(done), frozen(waiting));
});

test("independent verification recovery projects identical redacted CLI and MCP status/wait and keeps terminal completion inert", async (t) => {
  const f = await fixture(t, "independent");
  f.outputs.push(READY, batch([finding()]), async (request) => {
    await request.onSessionCreated("retired-reviewer");
    throw outputExhaustion();
  });
  const waiting = (await f.open().runner.run(f.input)).run;
  const cold = f.open();
  const control = createMcpControlPlane({
    runner: cold.runner,
    runStore: cold.store,
  });
  const status = await control.runStatus({ runId: waiting.runId });
  const waited = await control.runWait({
    runId: waiting.runId,
    cursor: 0,
    timeoutMs: 0,
  });
  assert.deepEqual(waited.pause, status.pause);
  assert.deepEqual(status.pause, auditPipeline.projections.pause(waiting));
  assert.deepEqual(status.pause.nextActions, [
    { type: "resume", action: null },
  ]);
  assert.match(status.pause.explanation, /fresh native context/u);
  assert.equal(status.auditReport.confirmedFindings, 0);
  let output = "";
  assert.equal(
    await main(["status", "--run", waiting.runId], {
      runner: cold.runner,
      stdout: {
        write(value) {
          output += value;
        },
      },
      stderr: { write: (value) => assert.fail(value) },
    }),
    0,
  );
  assert.ok(output.includes(status.pause.explanation));
  assert.doesNotMatch(
    JSON.stringify({ status, waited, output }),
    /synthetic-source|retired-reviewer|contextKey|retiredChildren/u,
  );
  const turns = f.calls.length;
  await assert.rejects(
    cold.runner.resume({ runId: waiting.runId, action: "retry" }),
  );
  assert.equal(f.calls.length, turns);
  f.outputs.push(async (request) => {
    assert.equal(request.session, undefined);
    const current = await cold.store.loadRun(waiting.runId);
    assert.equal(current.activeTurn.role, "reviewer");
    assert.deepEqual(
      current.pipelineState.history,
      waiting.pipelineState.history,
    );
    assert.deepEqual(
      current.pipelineState.recheckHistory,
      waiting.pipelineState.recheckHistory,
    );
    assert.equal(confirmed(current), 0);
    assert.deepEqual(
      evidence(request).batch,
      waiting.pipelineState.pendingBatch,
    );
    return recheck(request);
  }, clean);
  const done = (
    await cold.runner.resume({ runId: waiting.runId, action: null })
  ).run;
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(confirmed(done), 1);
  assert.deepEqual(
    done.sessionLineage.children.map(({ role }) => role),
    ["auditor", "auditor", "reviewer", "reviewer", "auditor"],
  );
  assert.equal(f.calls[3].session, undefined);
  assert.equal(f.calls[4].session.mode, "fork");
  assert.equal(done.pipelineState.recheckHistory.length, 1);
  const terminalReport = await f.report();
  const terminalTurns = f.calls.length;
  const resumed = (
    await f.open().runner.resume({ runId: waiting.runId, action: null })
  ).run;
  assert.deepEqual(resumed, done);
  assert.equal(f.calls.length, terminalTurns);
  assert.equal(await f.report(), terminalReport);
});

test("failure and cancellation after exhaustion stay inert across cold resume", async (t) => {
  for (const terminal of ["FAILED", "CANCELED"]) {
    await t.test(terminal, async () => {
      const f = await fixture(t, "independent");
      f.outputs.push(READY, outputExhaustion());
      const waiting = (await f.open().runner.run(f.input)).run;
      const cold = f.open();
      if (terminal === "FAILED") {
        f.outputs.push(
          new CodexAdapterError("PRIVATE_PROVIDER_MESSAGE", {
            code: "ERR_CODEX_ISOLATION",
            diagnosticClass: "isolation_workspace_policy",
          }),
        );
        await assert.rejects(
          cold.runner.resume({ runId: waiting.runId, action: null }),
          { code: "ERR_CODEX_ISOLATION" },
        );
      } else {
        await cold.runner.requestOperatorStop({
          runId: waiting.runId,
          kind: "cancel_requested",
          expectedRevision: waiting.revision,
          idempotencyKey: "cancel-exhausted-audit",
        });
        await cold.runner.resume({ runId: waiting.runId, action: null });
      }
      const saved = await cold.store.loadRun(waiting.runId);
      assert.equal(saved.pipelineState.workflowState, terminal);
      assert.equal(confirmed(saved), 0);
      assert.equal(saved.pipelineState.history.length, 1);
      const report = await f.report();
      const turns = f.calls.length;
      const probes = f.probes.length;
      const replacement = f.open();
      const control = createMcpControlPlane({
        runner: replacement.runner,
        runStore: replacement.store,
      });
      const status = await control.runStatus({ runId: waiting.runId });
      assert.deepEqual(status.pause.nextActions, []);
      if (terminal === "CANCELED")
        await assert.rejects(
          replacement.runner.resume({ runId: waiting.runId, action: null }),
          { code: "ERR_RUN_CANCELED" },
        );
      else
        await replacement.runner.resume({ runId: waiting.runId, action: null });
      const resumed = await replacement.store.loadRun(waiting.runId);
      assert.deepEqual(resumed, saved);
      assert.deepEqual(frozen(resumed), frozen(waiting));
      assert.equal(f.calls.length, turns);
      assert.equal(f.probes.length, probes);
      assert.equal(await f.report(), report);
      assert.doesNotMatch(
        JSON.stringify({ saved, status }),
        /PRIVATE_PROVIDER_MESSAGE/u,
      );
    });
  }
});

test("cold audit replay recovers atomic race settlements and distinguishes a rejected append", async (t) => {
  for (const [checkpoint, rejectAppend] of [
    ["audit-pre-turn-baseline", false],
    ["audit-post-turn-baseline", false],
    ["adapter-after-read-only", false],
    ["adapter-after-read-only", true],
  ]) {
    await t.test(
      `${checkpoint}: ${rejectAppend ? "before append" : "after append"}`,
      async (t) => {
        const f = await fixture(t, "independent");
        const cold = f.open();
        const workspace = createWorkspaceService();
        const race = new WorkspaceSafetyError("Synthetic snapshot race", {
          code: SNAPSHOT_RACE_CODE,
        });
        const interruption = new Error("Controlled settlement interruption");
        const preTurn = checkpoint === "audit-pre-turn-baseline";
        const postTurn = checkpoint === "audit-post-turn-baseline";
        let runId;
        let armed = false;
        let inspections = 0;
        let fired = false;
        let beforeAppend;
        let published;
        let report;
        const store = createRunStore({
          stateRoot: f.stateRoot,
          async onTransitionBoundary(boundary) {
            if (!rejectAppend && fired && boundary === "event-appended") {
              const saved = await cold.store.loadRun(runId);
              if (saved.pause?.auditSnapshotRace?.checkpoint === checkpoint) {
                published = saved;
                throw interruption;
              }
            }
          },
        });
        f.outputs.push(READY, async (request) => {
          assert.equal(preTurn, false, "Unexpected discovery launch");
          report = await f.report();
          armed = true;
          return clean(request);
        });
        const runner = f.open({
          runStore: {
            ...store,
            async transitionRun(...args) {
              const saved = await store.transitionRun(...args);
              if (
                preTurn &&
                saved.pipelineState.history.at(-1)?.outcome === "running"
              ) {
                report = await f.report();
                armed = true;
              }
              return saved;
            },
            async finishAgentTurn(lease, turn, options) {
              if (!rejectAppend || options?.patch === undefined)
                return store.finishAgentTurn(lease, turn, options);
              beforeAppend = await cold.store.loadRun(runId);
              return store.finishAgentTurn(lease, turn, {
                ...options,
                validate(next, prior) {
                  options.validate(next, prior);
                  assert.deepEqual(prior, beforeAppend);
                  assert.equal(
                    next.pause.auditSnapshotRace.checkpoint,
                    checkpoint,
                  );
                  throw interruption;
                },
              });
            },
          },
          workspace: {
            ...workspace,
            async inspect(...args) {
              if (armed && ++inspections === (postTurn ? 2 : 1)) {
                armed = false;
                fired = true;
                throw race;
              }
              return workspace.inspect(...args);
            },
          },
          onActivity: (activity) => {
            runId ??= activity.runId;
          },
        }).runner;
        await assert.rejects(
          runner.run(f.input),
          (cause) => cause === interruption,
        );
        assert.equal(fired, true);
        assert.equal(f.calls.length, preTurn ? 1 : 2);
        const reopened = f.open();
        const history = await reopened.store.loadRunHistory(runId);
        assert.equal(await f.report(), report);
        if (rejectAppend) {
          assert.ok(beforeAppend);
          assert.equal(published, undefined);
          assert.deepEqual(history.run, beforeAppend);
          assert.deepEqual(history.events.at(-1).state.activeTurn, {
            role: "auditor",
            phase: "discovery",
          });
          assert.equal(history.run.pipelineState.history[0].outcome, "running");
          assert.equal(history.run.pause, null);
          return;
        }

        assert.deepEqual(history.run, published);
        const { state: prior } = history.events.at(-2);
        const { state: settled, activity } = history.events.at(-1);
        assert.equal(settled.revision, prior.revision + 1);
        assert.equal(prior.pipelineState.history.at(-1).outcome, "running");
        assert.deepEqual(
          prior.activeTurn,
          preTurn
            ? null
            : {
                role: "auditor",
                phase: "discovery",
              },
        );
        assert.equal(settled.activeTurn, null);
        assert.equal(
          settled.pipelineState.history.at(-1).outcome,
          "interrupted",
        );
        assert.equal(settled.pause.auditSnapshotRace.checkpoint, checkpoint);
        assert.deepEqual(
          settled.pipelineState.publication,
          prior.pipelineState.publication,
        );
        assert.ok(settled.pipelineState.publication.published);
        assert.deepEqual(frozen(settled), frozen(prior));
        if (preTurn || postTurn) {
          assert.equal(settled.pipelineState.workflowState, "WAITING_FOR_USER");
          await assert.rejects(
            reopened.runner.resume({ runId, action: null }),
            {
              code: "ERR_INAPPLICABLE_RESUME_ACTION",
            },
          );
        } else {
          assert.equal(settled.pipelineState.workflowState, "FAILED");
          assert.equal(activity.kind, "failed");
          assert.match(
            activity.message,
            /workspace guard unavailable, scope unavailable/u,
          );
          await reopened.runner.resume({ runId, action: null });
        }
        assert.equal(f.calls.length, preTurn ? 1 : 2);
        assert.deepEqual(await reopened.store.loadRun(runId), settled);
        assert.equal(await f.report(), report);
      },
    );
  }
});

async function saveLegacyOverlap(
  f,
  {
    stage = "DISCOVERY_CLEAN",
    custody = null,
    withIntent = true,
    withReceipt = true,
    projectConfigurationPath,
    migrate = false,
  } = {},
) {
  const interruption = new Error("Controlled legacy checkpoint interruption");
  const witness = f.open().store;
  let runId;
  let stopped = false;
  const store = createRegistryRunStore({
    stateRoot: f.stateRoot,
    async onTransitionBoundary(point) {
      if (!runId || stopped || point !== "event-appended") return;
      const saved = await witness.loadRun(runId);
      if (saved.pipelineState.workflowState === stage) {
        stopped = true;
        throw interruption;
      }
    },
  });
  const initial = f.open({ runStore: store }).runner;
  const { run, directoryPath } = await initial.create({
    ...f.input,
    projectConfigurationPath,
  });
  runId = run.runId;
  await assert.rejects(
    initial.resume({ runId }),
    (cause) => cause === interruption,
  );
  assert.equal(stopped, true);
  const original = await witness.loadRun(runId);
  assert.equal(original.activeTurn, null);
  const path = join(f.taskPath, "audit.md");
  const temporaryPath = join(f.taskPath, ".audit.md.tmp");
  const state = withLegacyOverlap(original.pipelineState);
  const { content, binding } = publicationContent(state);
  const priorBytes = withReceipt ? await f.report() : null;
  let temporary = null;
  if (!withReceipt) await rm(path);
  if (custody !== null) {
    await writeFile(temporaryPath, content, { mode: 0o600 });
    const stat = await lstat(temporaryPath, { bigint: true });
    temporary = {
      phase: "prepared",
      identity: {
        device: String(stat.dev),
        inode: String(stat.ino),
        mode: String(stat.mode),
        birthtimeNs: String(stat.birthtimeNs),
      },
    };
    if (custody === "destination") await rename(temporaryPath, path);
  }

  const cold = f.open().store;
  const lease = await cold.acquireRunLease(runId);
  const publication = {
    pending: withIntent ? binding : null,
    published: withReceipt ? state.publication.published : null,
    temporary,
  };
  let saved;
  try {
    saved = await cold.transitionRun(
      lease,
      { pipelineState: { ...state, publication } },
      {},
      { validate: auditPipeline.workflow.validateRun },
    );
  } finally {
    await lease.release();
  }
  let prefix = null;
  const eventsPath = join(directoryPath, "events.jsonl");
  if (migrate) {
    const predecessor = (current) => ({
      ...current,
      schemaVersion: 30,
      pipelineStateVersion: 11,
      runtimeCompatibility: { runnerVersion: 1, runStateVersion: 30 },
    });
    prefix = `${(await readFile(eventsPath, "utf8"))
      .trimEnd()
      .split("\n")
      .map(JSON.parse)
      .map((event) =>
        JSON.stringify({
          ...event,
          schemaVersion: 30,
          state: predecessor(event.state),
        }),
      )
      .join("\n")}\n`;
    await writeFile(eventsPath, prefix);
    saved = predecessor(saved);
    await writeFile(join(directoryPath, "state.json"), JSON.stringify(saved));
  }
  return {
    saved,
    runId,
    path,
    temporaryPath,
    priorBytes,
    content,
    binding,
    eventsPath,
    prefix,
  };
}

const combinedDiscovery = [
  READY,
  batch([finding()]),
  recheck,
  recheck,
  clean,
  clean,
];
const identityActions = [
  { type: "start-new-run", requirement: "separate-task-directory" },
];
const readOptionalArtifact = (path) =>
  readFile(path, "utf8").catch((error) => {
    if (error.code === "ENOENT") return null;
    throw error;
  });

test("cold audit refuses an unreproducible legacy report before artifact inspection", async (t) => {
  const f = await fixture(t, "independent");
  f.outputs.push(READY, batch([finding()]), recheck, clean);
  const { runId, path, temporaryPath, saved, priorBytes } =
    await saveLegacyOverlap(f, { stage: "DONE", withIntent: false });
  const state = saved.pipelineState;
  const lastBytes = priorBytes.replace(
    "**Status:** Complete",
    "**Status:** Completed",
  );
  const publication = {
    ...state.publication,
    published: {
      ...state.publication.published,
      contentHash: createHash("sha256").update(lastBytes).digest("hex"),
    },
  };
  assert.notEqual(
    publication.published.contentHash,
    state.publication.published.contentHash,
  );
  await writeFile(path, lastBytes);
  await symlink(path, temporaryPath);
  const calls = f.calls.length;
  const probes = f.probes.length;
  const workspace = createWorkspaceService({
    fileSystem: {
      ...filesystem,
      lstat(path, ...args) {
        assert.doesNotMatch(path, /\/(?:audit\.md|\.audit\.md\.tmp)$/u);
        return filesystem.lstat(path, ...args);
      },
    },
  });
  for (const stage of ["DONE", "DISCOVERY_CLEAN"]) {
    const { store, runner } = f.open({ workspace });
    const lease = await store.acquireRunLease(runId);
    try {
      await store.transitionRun(lease, {
        pipelineState: { ...state, workflowState: stage, publication },
        pause: null,
      });
    } finally {
      await lease.release();
    }
    const paused = (await runner.resume({ runId })).run;
    assert.deepEqual(paused.pause, {
      reason: "audit_report_rendering_changed",
      resumeState: stage,
      code: "ERR_AUDIT_REPORT_RENDERING_CHANGED",
    });
    assert.deepEqual(paused.pipelineState, {
      ...state,
      workflowState: "WAITING_FOR_USER",
      publication,
    });
    assert.equal(await readFile(path, "utf8"), lastBytes);
    assert.equal(await readlink(temporaryPath), path);
  }
  assert.equal(f.calls.length, calls);
  assert.equal(f.probes.length, probes);
});

test("cold audit refuses an unsupported probe before charging a recheck pass", async (t) => {
  const f = await fixture(t, "independent");
  f.outputs.push(READY, batch([finding()]));
  const legacy = await saveLegacyOverlap(f, {
    stage: "VERIFY_FINDINGS",
    custody: "temporary",
  });
  const { runId, saved } = legacy;
  let atProbe;
  let nativeTurns = 0;
  const cold = f.open({
    adapters: {
      codex: {
        async probe() {
          atProbe = await cold.store.loadRun(runId);
          return { version: "fixture", readOnly: false };
        },
        run() {
          nativeTurns++;
          assert.fail("Unsupported capability cannot invoke a role");
        },
      },
    },
  });
  await assert.rejects(cold.runner.resume({ runId }), {
    code: "ERR_UNSUPPORTED_BACKEND",
  });

  const checkpoint = {
    ...saved.pipelineState,
    publication: { pending: null, published: legacy.binding, temporary: null },
  };
  assert.equal(nativeTurns, 0);
  assert.equal(atProbe.activeTurn, null);
  assert.deepEqual(atProbe.pipelineState, checkpoint);
  assert.deepEqual(await cold.store.loadRun(runId), atProbe);
  assert.equal(await f.report(), legacy.content);
  assert.equal(await readOptionalArtifact(legacy.temporaryPath), null);

  f.outputs.push((request) => {
    assert.deepEqual(evidence(request).batch, checkpoint.pendingBatch);
    return recheck(request, { status: "INCOMPLETE" });
  });
  const resumed = (await f.open().runner.resume({ runId })).run;
  assert.equal(resumed.pause.reason, "recheck_incomplete");
  assert.equal(resumed.pipelineState.recheckHistory.length, 1);
  assert.deepEqual(resumed.pipelineState.pendingBatch, checkpoint.pendingBatch);
  await assert.rejects(cold.runner.resume({ runId }), {
    code: "ERR_UNSUPPORTED_BACKEND",
  });
  assert.equal(nativeTurns, 0);
  assert.deepEqual(atProbe, resumed);
  assert.deepEqual(await cold.store.loadRun(runId), resumed);
});

test("cold audit settles prepared report custody and verifies the exact legacy batch before correction", async (t) => {
  for (const custody of ["temporary", "destination"]) {
    await t.test(custody, async (t) => {
      const f = await fixture(t, "independent");
      f.outputs.push(READY, batch([finding()]));
      const legacy = await saveLegacyOverlap(f, {
        stage: "VERIFY_FINDINGS",
        custody,
        migrate: true,
      });
      const { runId, saved } = legacy;
      assert.deepEqual(await f.open().store.loadRun(runId), saved);
      const cold = f.open();
      const checkpoint = saved.pipelineState.pendingBatch;
      const before = f.calls.length;
      f.outputs.push(
        async (request) => {
          assert.deepEqual(evidence(request).batch, checkpoint);
          const { pipelineState, schemaVersion, pipelineStateVersion } =
            await cold.store.loadRun(runId);
          assert.equal(schemaVersion, RUN_STATE_SCHEMA_VERSION);
          assert.equal(pipelineStateVersion, 12);
          assert.deepEqual(pipelineState.publication, {
            pending: null,
            published: legacy.binding,
            temporary: null,
          });
          assert.equal(await f.report(), legacy.content);
          assert.equal(await readOptionalArtifact(legacy.temporaryPath), null);
          return recheck(request);
        },
        async (request) => {
          const { pipelineState } = await cold.store.loadRun(runId);
          assert.equal(pipelineState.pendingBatch, null);
          assert.deepEqual(
            pipelineState.acceptedBatches[0].batch.entries,
            checkpoint.entries,
          );
          assert.equal(await f.report(), legacy.content);
          return clean(request);
        },
        clean,
      );
      const done = (await cold.runner.resume({ runId })).run;
      assert.equal(done.pipelineState.workflowState, "DONE");
      assert.deepEqual(done.pipelineState.report.hypotheses, []);
      assert.deepEqual(done.pipelineState.ledger, saved.pipelineState.ledger);
      assert.deepEqual(
        done.pipelineState.history[0],
        saved.pipelineState.history[0],
      );
      assert.equal(f.calls.length, before + 3);
      assert.match(await f.report(), /\*\*Status:\*\* Complete/u);
      const history = await cold.store.loadRunHistory(runId);
      const firstNew = history.events.find(
        ({ state }) => state.schemaVersion === RUN_STATE_SCHEMA_VERSION,
      );
      assert.equal(firstNew.activity.kind, "migrated");
      assert.deepEqual(firstNew.state.pipelineState, saved.pipelineState);
      assert.ok(
        (await readFile(legacy.eventsPath, "utf8")).startsWith(legacy.prefix),
      );
    });
  }
});

for (const [variant, reason] of [
  ["baseline", "audit_report_identity_conflict"],
  ["absent baseline", "audit_report_identity_conflict"],
  ["temporary", "audit_report_temporary_conflict"],
  ["intended destination", "audit_report_temporary_conflict"],
  ["foreign destination", "audit_report_changed"],
  ["missing destination", "audit_report_changed"],
  ["destination and temporary race", "audit_report_changed"],
]) {
  test(`cold audit unrecorded intent: ${variant}`, async (t) => {
    const f = await fixture(t, "combined");
    f.outputs.push(...combinedDiscovery);
    const legacy = await saveLegacyOverlap(f, {
      withReceipt: variant !== "absent baseline",
    });
    const { runId, path, temporaryPath, saved } = legacy;
    const racing = variant === "destination and temporary race";
    const foreign = "Foreign report bytes\n";
    if (variant === "temporary" || racing)
      await writeFile(temporaryPath, "unowned\n");
    if (variant === "intended destination")
      await writeFile(path, legacy.content);
    if (variant === "foreign destination") await writeFile(path, foreign);
    if (variant === "missing destination") await rm(path);
    let observing = false;
    let destinationReads = 0;
    let interleaved = false;
    const workspace = createWorkspaceService({
      fileSystem: {
        ...filesystem,
        open(candidate, flags, ...options) {
          if (observing) {
            assert.equal(typeof flags, "number");
            assert.equal(
              flags &
                (constants.O_CREAT | constants.O_WRONLY | constants.O_RDWR),
              0,
            );
          }
          return filesystem.open(candidate, flags, ...options);
        },
        rename(...options) {
          assert.equal(observing, false, "Recovery must not rename");
          return filesystem.rename(...options);
        },
        async lstat(candidate, ...options) {
          if (racing && observing && candidate.startsWith("/proc/self/fd/")) {
            if (candidate.endsWith("/audit.md")) destinationReads++;
            if (candidate.endsWith("/.audit.md.tmp") && !interleaved) {
              assert.equal(destinationReads, 1);
              interleaved = true;
              await writeFile(path, foreign);
              await rm(temporaryPath);
            }
          }
          return lstat(candidate, ...options);
        },
      },
    });
    const cold = f.open({
      workspace: {
        ...workspace,
        async reportArtifact(request, options) {
          assert.equal(options.inspectOnly, true, "Recovery must not publish");
          try {
            return await workspace.reportArtifact(request, {
              ...options,
              async assertAuthorized() {
                await options.assertAuthorized?.();
                // The preliminary workspace snapshot has already finished.
                observing = true;
              },
            });
          } finally {
            observing = false;
          }
        },
      },
    });
    const before = f.calls.length;
    const probes = f.probes.length;
    const destination = await readOptionalArtifact(path);
    const temporary = await readOptionalArtifact(temporaryPath);
    const paused = (await cold.runner.resume({ runId })).run;
    assert.equal(interleaved, racing);
    if (racing) assert.equal(destinationReads, 2);
    assert.equal(paused.pause.reason, reason);
    assert.equal(paused.pause.resumeState, "DISCOVERY_CLEAN");
    assert.equal(f.calls.length, before);
    assert.equal(f.probes.length, probes);
    assert.equal(
      await readOptionalArtifact(path),
      racing ? foreign : destination,
    );
    assert.equal(
      await readOptionalArtifact(temporaryPath),
      racing ? null : temporary,
    );
    const { publication, ...checkpoint } = saved.pipelineState;
    assert.deepEqual(paused.pipelineState, {
      ...checkpoint,
      workflowState: "WAITING_FOR_USER",
      publication:
        reason === "audit_report_identity_conflict"
          ? { ...publication, pending: null }
          : publication,
    });
    if (reason === "audit_report_identity_conflict") {
      assert.equal(await readOptionalArtifact(path), legacy.priorBytes);
      assert.equal(await readOptionalArtifact(temporaryPath), null);
      const history = await cold.store.loadRunHistory(runId);
      assert.deepEqual(history.events.at(-2).state.pipelineState, {
        ...saved.pipelineState,
        publication: { ...publication, pending: null },
      });
    }
  });
}

test("cold legacy audit refuses a no-intent baseline change before pending verification or provider probes", async (t) => {
  const f = await fixture(t, "independent");
  f.outputs.push(READY, batch([finding()]));
  const legacy = await saveLegacyOverlap(f, {
    stage: "VERIFY_FINDINGS",
    withIntent: false,
  });
  const { runId, saved } = legacy;
  await rm(legacy.path);
  const before = f.calls.length;
  const probes = f.probes.length;
  const result = (await f.open().runner.resume({ runId })).run;
  assert.equal(result.pause.reason, "audit_report_changed");
  assert.equal(result.pause.resumeState, "VERIFY_FINDINGS");
  assert.deepEqual(result.pipelineState, {
    ...saved.pipelineState,
    workflowState: "WAITING_FOR_USER",
  });
  assert.equal(await readOptionalArtifact(legacy.path), null);
  assert.equal(await readOptionalArtifact(legacy.temporaryPath), null);
  assert.equal(f.calls.length, before);
  assert.equal(f.probes.length, probes);
});

for (const sourceScope of ["directory", "git"]) {
  test(`cold ${sourceScope} audit projects the sole direct and operator-retained identity action`, async (t) => {
    const f = await fixture(t, "combined", sourceScope);
    const projectConfigurationPath = join(f.projectPath, "project.json");
    await writeFile(projectConfigurationPath, '{"schemaVersion":1}\n');
    f.outputs.push(...combinedDiscovery);
    const legacy = await saveLegacyOverlap(f, {
      withIntent: false,
      projectConfigurationPath,
      migrate: true,
    });
    const { runId } = legacy;
    const store = createRegistryRunStore({ stateRoot: f.stateRoot });
    const { runner } = f.open({ runStore: store });
    const control = createMcpControlPlane({ runner, runStore: store });
    const before = f.calls.length;
    const probes = f.probes.length;
    const direct = (await runner.resume({ runId })).run;
    assert.equal(direct.schemaVersion, RUN_STATE_SCHEMA_VERSION);
    assert.equal(direct.pipelineStateVersion, 12);
    assert.deepEqual(direct.pause, {
      reason: "audit_report_identity_conflict",
      resumeState: "DISCOVERY_CLEAN",
    });
    const atPause = (await readFile(legacy.eventsPath, "utf8"))
      .trimEnd()
      .split("\n")
      .map(JSON.parse);
    assert.equal(atPause.at(-2).activity.kind, "migrated");
    assert.equal(atPause.at(-2).state.schemaVersion, RUN_STATE_SCHEMA_VERSION);
    await writeFile(
      projectConfigurationPath,
      '{"schemaVersion":1,"defaultModel":"changed"}\n',
    );
    for (const retained of [false, true]) {
      let paused = direct;
      if (retained) {
        await runner.requestOperatorStop({
          runId,
          kind: "pause_requested",
          idempotencyKey: "retain-identity-checkpoint",
          expectedRevision: direct.revision,
        });
        paused = (await runner.resume({ runId })).run;
        assert.equal(paused.pause.reason, "operator_paused");
        assert.deepEqual(paused.pause.operatorResume, {
          workflowState: "WAITING_FOR_USER",
          activeTurn: null,
          pause: direct.pause,
        });
      }
      const status = await control.runStatus({ runId });
      assert.deepEqual(status.pause.nextActions, identityActions);
      assert.match(
        JSON.stringify(status.pause),
        /Preserve the original report and start a fresh audit in a separate task directory/u,
      );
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
      assert.match(
        output,
        /Preserve the original report and start a fresh audit in a separate task directory/u,
      );
      await assert.rejects(runner.resume({ runId }), {
        code: "ERR_INAPPLICABLE_RESUME_ACTION",
      });
      assert.deepEqual(await store.loadRun(runId), paused);
      assert.equal(await f.report(), legacy.priorBytes);
    }
    assert.equal(f.calls.length, before);
    assert.equal(f.probes.length, probes);
  });
}

test("interrupted report writes resume accepted discovery and preserve unproven custody", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "audit-write-recovery-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const variant of [
    "owned partial write",
    "substituted temporary",
    "missing writing custody",
    "prepared destination substitute",
  ]) {
    await t.test(variant, async () => {
      const projectPath = join(root, variant.replaceAll(" ", "-"));
      await mkdir(projectPath);
      const path = join(projectPath, "audit.md");
      const temporaryPath = join(projectPath, ".audit.md.tmp");
      const f = publicationFixture([READY, complete()]);
      f.run().taskPath = projectPath;
      const prepared = variant === "prepared destination substitute";
      let writes = 0;
      let renames = 0;
      const workspace = createWorkspaceService({
        fileSystem: {
          ...filesystem,
          async rename(...args) {
            if (prepared && ++renames === 2)
              throw new Error("Interrupted report rename");
            return filesystem.rename(...args);
          },
          async open(candidate, flags, ...args) {
            const handle = await filesystem.open(candidate, flags, ...args);
            if (
              !candidate.endsWith("/.audit.md.tmp") ||
              !(
                flags === "wx" ||
                (typeof flags === "number" && flags & constants.O_WRONLY)
              )
            )
              return handle;
            return {
              stat: (...values) => handle.stat(...values),
              truncate: (...values) => handle.truncate(...values),
              sync: () => handle.sync(),
              close: () => handle.close(),
              async writeFile(content) {
                assert.equal(
                  f.run().pipelineState.publication.temporary.phase,
                  "writing",
                );
                if (!prepared && ++writes === 2) {
                  await handle.writeFile(content.slice(0, 12));
                  throw new Error("Interrupted temporary write");
                }
                return handle.writeFile(content);
              },
            };
          },
        },
      });
      f.runtime.workspace.reportArtifact = async (request, options) =>
        workspace.reportArtifact(
          {
            inspection: await workspace.inspect({
              workspacePath: projectPath,
              artifactPaths: [path, temporaryPath],
              stateRoot: join(root, "state"),
            }),
            ...request,
          },
          options,
        );
      await assert.rejects(f.executePublic(), {
        code: "ERR_WORKSPACE_INSPECTION",
      });
      const saved = structuredClone(f.run());
      assert.equal(saved.pipelineState.history.length, 1);
      assert.equal(saved.pipelineState.history[0].outcome, "clean");
      assert.equal(
        saved.pipelineState.publication.temporary.phase,
        prepared ? "prepared" : "writing",
      );
      assert.equal(saved.pipelineState.publication.pending.complete, true);
      const partial = await readFile(temporaryPath, "utf8");
      const original = await readFile(path, "utf8");
      assert.match(original, /In progress/u);
      if (variant === "substituted temporary") {
        const replacement = join(projectPath, "replacement.md");
        await writeFile(replacement, partial);
        await rename(replacement, temporaryPath);
      } else if (variant === "missing writing custody") {
        await rm(temporaryPath);
      } else if (prepared) {
        const replacement = join(projectPath, "replacement.md");
        await writeFile(replacement, partial);
        await rename(replacement, path);
      }
      const destination = await readFile(path, "utf8");
      const result = await f.executePublic();
      assert.equal(f.calls.length, 2, "Accepted model work must not replay");
      if (variant === "owned partial write") {
        assert.equal(result.pipelineState.workflowState, "DONE");
        assert.equal(result.pipelineState.publication.temporary, null);
        assert.match(await readFile(path, "utf8"), /\*\*Status:\*\* Complete/u);
        await assert.rejects(filesystem.stat(temporaryPath), {
          code: "ENOENT",
        });
        return;
      }
      assert.equal(result.pause.reason, "audit_report_temporary_conflict");
      assert.equal(result.pause.resumeState, saved.pipelineState.workflowState);
      assert.deepEqual(
        result.pipelineState.publication,
        saved.pipelineState.publication,
      );
      assert.equal(await readFile(path, "utf8"), destination);
      if (variant === "missing writing custody")
        await assert.rejects(filesystem.stat(temporaryPath), {
          code: "ENOENT",
        });
      else assert.equal(await readFile(temporaryPath, "utf8"), partial);
      assert.deepEqual(auditPipeline.projections.pause(result).nextActions, []);
      assert.throws(
        () => auditPipeline.validateResumeAction(result, null),
        /temporary custody cannot be verified/u,
      );
    });
  }
});
