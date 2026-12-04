import assert from "node:assert/strict";
import * as fs from "node:fs/promises";
import {
  cp,
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join, relative } from "node:path";
import test from "node:test";

import {
  BOOTSTRAP_LIMITS,
  bootstrapScopeFor,
} from "../pipelines/plan-execution/src/bootstrap-progress.js";
import { createBootstrapWork } from "../pipelines/plan-execution/src/bootstrap-units.js";
import { canonicalExecutionPlan } from "../pipelines/plan-execution/src/step-policy.js";
import { validationEvidenceFingerprint } from "../pipelines/plan-execution/src/validation-schedule.js";
import { createFinalizationGuidanceDecision } from "../pipelines/plan-execution/src/workflow-contract.js";
import {
  createClarificationService,
  createGitService,
  createMcpControlPlane,
  createRunStore,
  createWorkspaceService,
  getPipeline,
  main,
} from "../src/index.js";

import {
  appendReadFailure,
  clarificationAppendFixture,
  createExecutionAdapter,
  createFixture,
  executeFile,
  PLAN,
  runnerFor,
  transcriptHash,
} from "./support/index.js";

const CLARIFICATION_OWNERSHIP_VERSIONS = Object.freeze({
  "plan-execution": 43,
  polishing: 23,
});

async function externalFixture(t, pipelineId, settings = {}) {
  const f = await createFixture(t);
  const projectPath = join(f.projectPath, "nested");
  const rootPath = join(f.workspace, "infrastructure");
  await Promise.all([mkdir(projectPath), mkdir(rootPath)]);
  const configurationPath = join(rootPath, "agent-runner.json");
  await writeFile(
    configurationPath,
    JSON.stringify({
      schemaVersion: 1,
      infrastructure: {
        schemaVersion: 1,
        placement: "external",
        projectPath: f.projectPath,
        rootPath,
      },
      pipelines: { [pipelineId]: { mode: "lazy", ...settings } },
    }),
  );
  const adapter = createExecutionAdapter();
  return {
    ...f,
    adapter,
    configurationPath,
    input: {
      pipelineId,
      projectPath,
      taskPath: f.taskPath,
      projectConfigurationPath: relative(projectPath, configurationPath),
    },
  };
}

for (const change of [
  "provider alias",
  "target provider alias",
  "ignore rules",
]) {
  test(`external transcript answers reject changed ${change} before mutation`, async (t) => {
    const f = await clarificationAppendFixture(t, "plan-execution", {
      external: true,
      artifactRoot: "artifacts",
    });
    if (change === "ignore rules") {
      await executeFile("git", ["init", "-q", f.rootPath]);
      await writeFile(join(f.rootPath, ".git/info/exclude"), "artifacts/\n");
    }
    if (change === "target provider alias")
      await writeFile(join(f.projectPath, ".git/info/exclude"), "/.codex\n");
    const { runner } = f.open();
    const runId = (await runner.create(f.input)).run.runId;
    const waiting = (await runner.resume({ runId })).run;
    const response = {
      runId,
      requestId: waiting.pause.inputRequest.id,
      expectedRevision: waiting.revision,
      answers: [{ questionId: "q1", answer: "Use behavior A." }],
    };
    const preview = await runner.previewInput(response);
    const before = await f.transcript(waiting);
    if (change === "provider alias")
      await symlink("artifacts", join(f.rootPath, ".codex"));
    else if (change === "target provider alias")
      await symlink(
        join(f.rootPath, "artifacts"),
        join(f.projectPath, ".codex"),
      );
    else await writeFile(join(f.rootPath, ".git/info/exclude"), "");
    const cold = f.open();
    const rejection = {
      code:
        change === "provider alias"
          ? "ERR_UNSAFE_CLARIFICATION_PATH"
          : change === "target provider alias"
            ? "ERR_WORKSPACE_PATH"
            : "ERR_REPOSITORY_ARTIFACT_NOT_IGNORED",
    };
    await assert.rejects(cold.runner.previewInput(response), rejection);
    await assert.rejects(
      cold.runner.submitInput({
        ...response,
        responseHash: preview.responseHash,
      }),
      rejection,
    );
    assert.equal(await f.transcript(waiting), before);
    const retained = await cold.store.loadRun(runId);
    assert.deepEqual(
      retained.pipelineState.pendingEdit,
      waiting.pipelineState.pendingEdit,
    );
    assert.equal(retained.pause.inputResponse, undefined);
    assert.deepEqual(retained.counters, waiting.counters);
    assert.equal(f.calls.length, 1);
  });
}

test("external transcript append recovery rejects a new provider alias without replay", async (t) => {
  const f = await clarificationAppendFixture(t, "plan-execution", {
    external: true,
    artifactRoot: "artifacts",
  });
  const service = createClarificationService({ interactive: false });
  const { runner } = f.open({
    clarifications: {
      ...service,
      appendQuestionRound(request) {
        return service.appendQuestionRound({
          ...request,
          async persistAppend(proof) {
            await request.persistAppend(proof);
            throw appendReadFailure();
          },
        });
      },
    },
  });
  const runId = (await runner.create(f.input)).run.runId;
  const interrupted = (await runner.resume({ runId })).run;
  assert.equal(interrupted.pause.reason, "clarification_append_interrupted");
  const before = await f.transcript(interrupted);
  await symlink("artifacts", join(f.rootPath, ".codex"));
  const cold = f.open();
  const blocked = (await cold.runner.resume({ runId })).run;
  assert.equal(blocked.pause.reason, "clarifications_changed");
  assert.equal(await f.transcript(blocked), before);
  assert.deepEqual(
    blocked.pipelineState.pendingClarificationAppend,
    interrupted.pipelineState.pendingClarificationAppend,
  );
  assert.deepEqual(blocked.counters, interrupted.counters);
  assert.equal(f.calls.length, 1);
});

test("polishing preserves a relative external selector when rebasing a Git subdirectory", async (t) => {
  const f = await externalFixture(t, "polishing");
  const runner = runnerFor(f, { codex: f.adapter });
  const { run } = await runner.create(f.input);
  assert.equal(run.projectPath, f.projectPath);
  assert.equal(run.workspace.kind, "git");
  assert.equal(run.pipelineState.settings.mode, "lazy");
  assert.equal(run.projectConfigurationProtection.path, f.configurationPath);
  assert.equal(run.projectConfigurationProtection.projectPath, f.projectPath);
  assert.deepEqual(f.adapter.calls, []);
});

for (const pipelineId of ["plan-authoring", "plan-execution"]) {
  test(`${pipelineId} resolves an external commit override of a runner custom default from a subdirectory`, async (t) => {
    const f = await externalFixture(t, pipelineId, { planKind: "commit" });
    await writeFile(join(f.taskPath, "plan.md"), PLAN);
    const runner = runnerFor(
      f,
      { codex: f.adapter },
      {
        configuration: {
          schemaVersion: 1,
          defaultBackend: "codex",
          pipelines: { [pipelineId]: { planKind: "custom" } },
        },
      },
    );
    assert.equal(
      (await runner.validateBoundary(f.input)).projectPath,
      f.projectPath,
    );
    const { run } = await runner.create(f.input);
    assert.equal(run.projectPath, f.projectPath);
    assert.equal(run.workspace.kind, "git");
    assert.equal(run.pipelineState.settings.planKind, "commit");
    assert.equal(run.projectConfigurationProtection.path, f.configurationPath);
    assert.equal(run.projectConfigurationProtection.projectPath, f.projectPath);
    assert.deepEqual(f.adapter.calls, []);
  });
}

for (const pipelineId of ["plan-execution", "polishing"]) {
  test(`${pipelineId} freezes external clarification ownership and exposes only its transcript`, async (t) => {
    const f = await clarificationAppendFixture(t, pipelineId, {
      external: true,
      artifactRoot: "artifacts",
    });
    const { runner } = f.open();
    const created = (await runner.create(f.input)).run;
    assert.equal(created.pipelineState.clarificationRoot, f.rootPath);
    const pipeline = getPipeline(pipelineId);
    const { clarificationRoot: _selected, ...legacyInitial } =
      created.pipelineState;
    assert.equal(
      pipeline.migrations[CLARIFICATION_OWNERSHIP_VERSIONS[pipelineId]]({
        ...created,
        pipelineState: legacyInitial,
      }).clarificationRoot,
      null,
    );
    const waiting = (await runner.resume({ runId: created.runId })).run;
    const transcript = join(
      f.rootPath,
      "artifacts",
      "agent-runner",
      created.runId,
      "clarifications.md",
    );
    assert.equal(waiting.pause.reason, "clarification_answers_required");
    assert.equal(waiting.pipelineState.clarificationPath, transcript);
    assert.equal(waiting.pipelineState.pendingEdit.artifactRoot, f.rootPath);
    for (const mutate of [
      (run) => {
        delete run.pipelineState.clarificationRoot;
      },
      (run) => {
        run.pipelineState.clarificationRoot = null;
      },
      (run) => {
        run.pipelineState.clarificationRoot = join(f.rootPath, "other");
      },
      (run) => {
        run.pipelineState.pendingEdit.artifactRoot = f.projectPath;
      },
      (run) => {
        run.pipelineState.repositoryBaseline.allowedPaths = [transcript];
      },
    ]) {
      const rejected = structuredClone(waiting);
      mutate(rejected);
      assert.throws(() => pipeline.workflow.validateRun(rejected));
    }
    assert.deepEqual(waiting.pipelineState.repositoryBaseline.allowedPaths, []);
    assert.equal((await readdir(f.projectPath)).includes("artifacts"), false);
    assert.match(await readFile(transcript, "utf8"), /## Round 1/u);
    const cold = f.open();
    assert.equal(
      (await cold.store.loadRun(created.runId)).pipelineState.clarificationRoot,
      f.rootPath,
    );
    const status = await createMcpControlPlane({
      runner: cold.runner,
      runStore: cold.store,
    }).runStatus({ runId: created.runId });
    assert.equal(status.clarificationPath, transcript);
    assert.equal(
      JSON.stringify(status).includes(f.input.projectConfigurationPath),
      false,
    );
    let output = "";
    assert.equal(
      await main(["status", "--run", created.runId], {
        runner: cold.runner,
        stdout: {
          write(chunk) {
            output += chunk;
          },
        },
        stderr: {
          write(chunk) {
            assert.fail(chunk);
          },
        },
      }),
      0,
    );
    assert.ok(output.includes(transcript));
  });

  test(`${pipelineId} rejects an integrated unignored transcript before creation or role work`, async (t) => {
    const f = await clarificationAppendFixture(t, pipelineId, {
      artifactRoot: "visible-artifacts",
    });
    const { runner, store } = f.open();
    const runId = (await runner.create(f.input)).run.runId;
    const blocked = (await runner.resume({ runId })).run;
    assert.equal(blocked.pause.reason, "local_artifacts_not_ignored");
    assert.equal(blocked.pipelineState.preflightComplete, false);
    assert.deepEqual(f.calls, []);
    assert.equal(
      (await readdir(f.projectPath)).includes("visible-artifacts"),
      false,
    );
    const status = await createMcpControlPlane({
      runner,
      runStore: store,
    }).runStatus({ runId });
    assert.equal(status.pause.reason, "local_artifacts_not_ignored");
    assert.equal(JSON.stringify(status.pause).includes("provider"), false);
  });
}

for (const pipelineId of ["plan-execution", "polishing"]) {
  test(`${pipelineId} migration preserves the exact legacy pending editor and accounting`, async (t) => {
    const f = await clarificationAppendFixture(t, pipelineId);
    const { runner } = f.open();
    const runId = (await runner.create(f.input)).run.runId;
    const waiting = (await runner.resume({ runId })).run;
    const pipeline = getPipeline(pipelineId);
    const { clarificationRoot: _root, ...legacy } = waiting.pipelineState;
    const saved = structuredClone(legacy);
    const migrated = pipeline.migrations[
      CLARIFICATION_OWNERSHIP_VERSIONS[pipelineId]
    ]({
      ...waiting,
      pipelineState: legacy,
    });
    assert.deepEqual(migrated, waiting.pipelineState);
    assert.deepEqual(legacy, saved);
    assert.equal(migrated.pendingEdit.artifactRoot, f.projectPath);
    assert.doesNotThrow(() =>
      pipeline.workflow.validateRun({ ...waiting, pipelineState: migrated }),
    );
  });
}

test("external transcript admission checks a nested artifact worktree before creation", async (t) => {
  const f = await clarificationAppendFixture(t, "plan-execution", {
    external: true,
    artifactRoot: "nested/artifacts",
  });
  const nested = join(f.rootPath, "nested");
  await mkdir(nested);
  await executeFile("git", ["init", "-q", nested]);
  const { runner } = f.open();
  const runId = (await runner.create(f.input)).run.runId;
  const waiting = (await runner.resume({ runId })).run;
  assert.equal(waiting.pause.reason, "local_artifacts_not_ignored");
  assert.deepEqual(f.calls, []);
  assert.deepEqual(await readdir(nested), [".git"]);
});

for (const [kind, artifactRoot] of [
  ["reserved", ".codex/artifacts"],
  ["nested reserved", "artifacts/.codex"],
  ["aliased", "artifacts"],
  ["target-aliased", "artifacts"],
]) {
  test(`external transcript admission protects ${kind} provider controls`, async (t) => {
    const alias = kind === "aliased" || kind === "target-aliased";
    const f = await clarificationAppendFixture(t, "plan-execution", {
      external: true,
      artifactRoot,
    });
    if (alias) {
      await mkdir(join(f.rootPath, artifactRoot));
      if (kind === "target-aliased") {
        await writeFile(join(f.projectPath, ".git/info/exclude"), "/.codex\n");
        await symlink(
          join(f.rootPath, artifactRoot),
          join(f.projectPath, ".codex"),
        );
      } else await symlink(artifactRoot, join(f.rootPath, ".codex"));
    }
    const { runner, store } = f.open();
    const runId = (await runner.create(f.input)).run.runId;
    const code =
      kind === "target-aliased"
        ? "ERR_WORKSPACE_PATH"
        : "ERR_UNSAFE_CLARIFICATION_PATH";
    await assert.rejects(runner.resume({ runId }), { code });
    const blocked = await store.loadRun(runId);
    assert.equal(blocked.pause.code, code);
    assert.equal(blocked.pipelineState.preflightComplete, false);
    assert.deepEqual(f.calls, []);
    assert.deepEqual(
      await readdir(alias ? join(f.rootPath, artifactRoot) : f.rootPath),
      alias ? [] : ["agent-runner.json"],
    );
  });
}

// Real Git controls and Runner prechecks; only the listing guard's second
// descriptor stat of a selected `.git` is perturbed while controls are queried.
const CLARIFICATION_FREEZE_CASES = [
  {
    name: "a transient project race",
    race: (c, owner) => owner === "project" && c.traversals.length === 1,
    traversals: ["record", "bind"],
    freezes: 1,
  },
  {
    name: "an infrastructure race after a changed project binding",
    external: true,
    async race(c, owner) {
      if (owner !== "infrastructure" || c.traversals.length !== 2) return false;
      const refs = join(c.f.projectPath, ".git", "refs");
      await cp(refs, `${refs}.new`, { recursive: true });
      await rm(refs, { recursive: true });
      await rename(`${refs}.new`, refs);
      return true;
    },
    traversals: ["record", "record", "bind"],
    check: "control_binding_changed",
  },
  {
    name: "an ignored sibling write",
    async race(c) {
      await writeFile(join(c.f.projectPath, "LOCAL_ARTIFACTS", "sibling"), "");
      return false;
    },
    traversals: ["record"],
    freezes: 1,
  },
  {
    name: "a persistent race",
    race: (c, owner) => owner === "project",
    traversals: ["record", "bind"],
    check: "control_listing_race_repeated",
  },
  {
    name: "a provider alias found before the race",
    arm: (f) =>
      symlink("LOCAL_ARTIFACTS", join(f.projectPath, ".codex"), "dir"),
    race: (c, owner) => owner === "project",
    traversals: ["record"],
    check: "protected_overlap",
  },
  {
    name: "a removed ignore rule",
    arm: (f) => writeFile(join(f.projectPath, ".gitignore"), ""),
    race: (c, owner) => owner === "project" && c.traversals.length === 1,
    traversals: ["record", "bind"],
    check: "transcript_not_ignored",
  },
  {
    name: "a pause accepted during the first traversal",
    async race(c, owner) {
      if (owner !== "project" || c.traversals.length !== 1) return false;
      await c.store.requestOperatorStop({
        runId: c.runId,
        kind: "pause_requested",
        expectedRevision: (await c.store.loadRun(c.runId)).revision,
        idempotencyKey: "freeze-precheck-pause",
      });
      return true;
    },
    traversals: ["record", "plain"],
    paused: true,
  },
  {
    name: "a pause accepted during a clean first traversal",
    async race(c, owner) {
      if (owner === "project" && c.traversals.length === 1)
        await c.store.requestOperatorStop({
          runId: c.runId,
          kind: "pause_requested",
          expectedRevision: (await c.store.loadRun(c.runId)).revision,
          idempotencyKey: "freeze-precheck-clean-pause",
        });
      return false;
    },
    traversals: ["record", "plain"],
    paused: true,
  },
  {
    name: "a Plan Execution race",
    pipelineId: "plan-execution",
    race: (c, owner) => owner === "project",
    traversals: ["plain"],
    code: "ERR_WORKSPACE_SNAPSHOT_RACE",
  },
];

test("clarification freeze prechecks reacquire controls once only for Git Polishing", async (t) => {
  for (const scenario of CLARIFICATION_FREEZE_CASES)
    await t.test(scenario.name, async (t) => {
      const pipelineId = scenario.pipelineId ?? "polishing";
      const f = await clarificationAppendFixture(t, pipelineId, {
        mode: "lazy",
        kind: "ready",
        external: scenario.external,
      });
      if (scenario.external) {
        await executeFile("git", ["init", "-q", f.rootPath]);
        await writeFile(
          join(f.rootPath, ".git/info/exclude"),
          "/LOCAL_ARTIFACTS/\n",
        );
      }
      const git = async (...args) =>
        (await executeFile("git", ["-C", f.projectPath, ...args])).stdout;
      const index = [
        await git("rev-parse", "HEAD"),
        await git("ls-files", "-s"),
      ];
      const c = {
        f,
        armed: false,
        inspecting: false,
        traversals: [],
        freezes: 0,
      };
      const owners = new Map([
        [join(f.rootPath, ".git"), "infrastructure"],
        [join(f.projectPath, ".git"), "project"],
      ]);
      const service = createWorkspaceService({
        fileSystem: {
          ...fs,
          async open(path, flags) {
            const handle = await fs.open(path, flags);
            if (!c.inspecting || !owners.has(path)) return handle;
            const stat = handle.stat.bind(handle);
            let calls = 0;
            handle.stat = async (options) => {
              const value = await stat(options);
              if (++calls !== 2 || !(await scenario.race(c, owners.get(path))))
                return value;
              return Object.assign(
                Object.create(Object.getPrototypeOf(value)),
                value,
                { mtimeNs: value.mtimeNs + 1n, ctimeNs: value.ctimeNs + 1n },
              );
            };
            return handle;
          },
        },
      });
      const base = createRunStore({ stateRoot: f.stateRoot });
      c.store = {
        ...base,
        async finishAgentTurn(...args) {
          const run = await base.finishAgentTurn(...args);
          if (f.calls.length === 1 && !c.armed) {
            c.transcript = await f.transcript(run);
            await scenario.arm?.(f);
            c.armed = true;
          }
          return run;
        },
      };
      const clarifications = createClarificationService({ interactive: false });
      const ready = [];
      const { runner } = f.open({
        store: c.store,
        workspace: {
          ...service,
          async inspectControls(request) {
            if (!c.armed || c.freezes > 0)
              return service.inspectControls(request);
            c.traversals.push(
              request.reacquisition === undefined
                ? "plain"
                : request.reacquisition === null
                  ? "record"
                  : "bind",
            );
            c.inspecting = true;
            try {
              return await service.inspectControls(request);
            } finally {
              c.inspecting = false;
            }
          },
        },
        clarifications: {
          ...clarifications,
          freezeTranscript(request) {
            c.freezes += 1;
            return clarifications.freezeTranscript(request);
          },
        },
        async onActivity(event) {
          if (event.phase !== "clarification" || event.kind !== "ready") return;
          ready.push(event);
          await base.requestOperatorStop({
            runId: event.runId,
            kind: "pause_requested",
            expectedRevision: event.revision,
            idempotencyKey: "freeze-ready-pause",
          });
        },
      });
      c.runId = (await runner.create(f.input)).run.runId;
      const rejection = await runner.resume({ runId: c.runId }).then(
        () => null,
        (cause) => cause,
      );
      const run = await base.loadRun(c.runId);
      assert.equal(f.calls.length, 1);
      assert.deepEqual(c.traversals, scenario.traversals);
      assert.equal(c.freezes, scenario.freezes ?? 0);
      assert.deepEqual(
        [await git("rev-parse", "HEAD"), await git("ls-files", "-s")],
        index,
      );
      const bytes = await f.transcript(run);
      assert.equal(bytes, c.transcript);
      if (scenario.freezes) {
        assert.equal(ready.length, 1);
        assert.equal(run.pause.reason, "operator_paused");
        assert.equal(run.pipelineState.clarificationFrozen, true);
        assert.equal(run.hashes.executionClarifications, transcriptHash(bytes));
      } else if (scenario.paused) {
        assert.equal(run.pause.reason, "operator_paused");
        assert.equal(run.pipelineState.clarificationFrozen, false);
      } else {
        assert.equal(rejection?.code, run.pause.code);
        assert.equal(run.pause.clarificationCheck, scenario.check);
        if (scenario.code) assert.equal(run.pause.code, scenario.code);
      }
    });
});

// Real Git controls, Runner, store and services. Once the Reviewer discovery
// catalog is durable, the targeted `.git` listing really creates and removes an
// ordinary lock while its second descriptor stat is pinned to a timestamp-only
// change, so the typed listing race does not depend on filesystem resolution.
const BOOTSTRAP_CONTROL_CASES = [
  {
    name: "a transient project race",
    discover: true,
    race: (c) => c.traversals.length === 1,
    traversals: ["record", "bind"],
    guardedReads: 1,
  },
  {
    name: "a repeated project race",
    race: () => true,
    traversals: ["record", "bind"],
    check: "control_listing_race_repeated",
    surfaces: true,
  },
  {
    name: "a changed binding between attempts",
    race: (c) => c.traversals.length === 1,
    async beforeBind(f) {
      const refs = join(f.projectPath, ".git", "refs");
      await cp(refs, `${refs}.new`, { recursive: true });
      await rm(refs, { recursive: true });
      await rename(`${refs}.new`, refs);
    },
    traversals: ["record", "bind"],
    check: "control_binding_changed",
  },
  {
    name: "a provider alias found before the retry",
    beforeRecord: (f) =>
      symlink("LOCAL_ARTIFACTS", join(f.projectPath, ".codex"), "dir"),
    race: () => true,
    traversals: ["record"],
    check: "protected_overlap",
  },
  {
    name: "a pause accepted during the raced first traversal",
    race: (c) => c.traversals.length === 1,
    async during(c) {
      await c.store.requestOperatorStop({
        runId: c.runId,
        kind: "pause_requested",
        expectedRevision: (await c.store.loadRun(c.runId)).revision,
        idempotencyKey: "bootstrap-precheck-pause",
      });
    },
    traversals: ["record"],
    paused: true,
  },
];

async function seedReviewerApplicability(
  run,
  { store, clarifications, adapter },
) {
  const { runId, projectPath, taskPath, pipelineState: initial } = run;
  const clarificationPath = join(
    initial.clarificationRoot,
    initial.artifactRoot,
    "agent-runner",
    runId,
    "clarifications.md",
  );
  const git = createGitService();
  const transcript = {
    artifactRoot: initial.clarificationRoot,
    transcriptPath: clarificationPath,
  };
  const validationInfrastructure = [];
  const lease = await store.acquireRunLease(runId);
  try {
    const [{ snapshot }, task, plan, { version }, infrastructureFingerprint] =
      await Promise.all([
        git.preflight({
          projectPath,
          allowedPaths: [clarificationPath],
          requiredIgnoredPaths: [clarificationPath],
          requireClean: true,
          requireIdentity: true,
        }),
        readFile(join(taskPath, "task.md"), "utf8"),
        readFile(join(taskPath, "plan.md"), "utf8"),
        adapter.probe(),
        git.validationInfrastructureFingerprint({
          projectPath,
          paths: validationInfrastructure,
        }),
      ]);
    const { hash } = await clarifications.ensureTranscript(transcript);
    const frozen = await clarifications.freezeTranscript({
      ...transcript,
      expectedHash: hash,
    });
    const hashes = {
      task: transcriptHash(task),
      plan: transcriptHash(plan),
      taskClarifications: null,
      context: null,
      executionClarifications: frozen.hash,
    };
    const requiredChecks = [{ id: "C1", command: "git diff --check HEAD" }];
    const inventory = {
      validationInfrastructure,
      capabilityRequirements: [],
      environmentBlockers: [],
    };
    const pipelineState = {
      ...initial,
      workflowState: "BOOTSTRAP",
      preflightComplete: true,
      repositoryBaseline: snapshot,
      backendVersions: { worker: version, reviewer: version, arbiter: null },
      clarificationPath,
      clarificationFrozen: true,
      canonicalPlan: canonicalExecutionPlan(plan),
      finalizationGuidance: createFinalizationGuidanceDecision({
        configuredPolicy: initial.settings.finalization,
      }),
      workerSummary: "Worker discovered the validation inventory.",
      workerValidation: {
        ...inventory,
        requiredChecks: requiredChecks.map((check) => ({
          ...check,
          steps: [1],
        })),
      },
    };
    const scope = bootstrapScopeFor(
      pipelineState,
      "reviewer",
      validationEvidenceFingerprint(hashes),
      infrastructureFingerprint,
    );
    const { step, subject } = scope.binding;
    pipelineState.bootstrapProgress = {
      ...initial.bootstrapProgress,
      reviewer: {
        ...initial.bootstrapProgress.reviewer,
        work: createBootstrapWork(
          scope,
          {
            ...inventory,
            stepAssessment: {
              step,
              subject,
              disposition: "CURRENT",
              evidence: [],
            },
            summary: "Reviewer discovered the validation inventory.",
            requiredChecks,
          },
          BOOTSTRAP_LIMITS,
          0,
        ),
      },
    };
    const { validateRun } = getPipeline(run.pipelineId).workflow;
    await store.writeRunArtifact(
      lease,
      "context/worker.md",
      `${pipelineState.workerSummary}\n`,
    );
    return await store.transitionRun(
      lease,
      { hashes, pipelineState },
      {},
      { validate: validateRun },
    );
  } finally {
    await lease.release();
  }
}

function providerTurn(request) {
  if (request.prompt.startsWith("Validate the proposed context"))
    return "plan-context";
  if (request.prompt.includes("Provide a concise bootstrap summary"))
    return "discovery";
  // Multi-step batch and one-step singleton requests are both applicability.
  if (
    [
      "Assess only the supplied contiguous canonical plan range",
      "Review your own accepted repository discovery against the validated one-step commit plan",
    ].some((opening) => request.prompt.startsWith(opening))
  )
    return "applicability";
  return "other";
}

// Each case owns its fixture, services and store, so the cases run concurrently.
test(
  "frozen Plan Execution bootstrap reads reacquire controls once",
  {
    concurrency: true,
  },
  async (t) => {
    await Promise.all(
      BOOTSTRAP_CONTROL_CASES.map((scenario) =>
        t.test(scenario.name, async (t) => {
          const f = await clarificationAppendFixture(t, "plan-execution", {
            mode: "independent",
            kind: "ready",
          });
          const gitPath = join(f.projectPath, ".git");
          await writeFile(
            join(gitPath, "info", "exclude"),
            `${await readFile(join(gitPath, "info", "exclude"), "utf8")}/.codex\n`,
          );
          const git = async (...args) =>
            (await executeFile("git", ["-C", f.projectPath, ...args])).stdout;
          const gitBaseline = async () => [
            await git("rev-parse", "HEAD"),
            await git("ls-files", "-s"),
            await git("for-each-ref"),
            await git("status", "--porcelain"),
          ];
          const c = {
            armed: false,
            injecting: false,
            traversals: [],
            events: [],
            requests: [],
            retired: null,
          };
          async function arm(run) {
            const { clarificationPath, bootstrapProgress } = run.pipelineState;
            c.unitId = bootstrapProgress.reviewer.work.units[0].id;
            c.transcriptPath = clarificationPath;
            c.transcript = await f.transcript(run);
            c.baseline = await gitBaseline();
            c.armed = true;
          }
          const service = createWorkspaceService({
            fileSystem: {
              ...fs,
              async readdir(path, options) {
                if (
                  c.injecting &&
                  path.startsWith("/proc/self/fd/") &&
                  (await fs.readlink(path)) === gitPath
                ) {
                  const lock = join(gitPath, "fixture.lock");
                  await writeFile(lock, "");
                  await rm(lock);
                  await scenario.during?.(c);
                }
                return fs.readdir(path, options);
              },
              async open(path, flags) {
                const handle = await fs.open(path, flags);
                if (!c.injecting || path !== gitPath) return handle;
                const stat = handle.stat.bind(handle);
                let calls = 0;
                handle.stat = async (options) => {
                  const value = await stat(options);
                  if (++calls !== 2) return value;
                  return Object.assign(
                    Object.create(Object.getPrototypeOf(value)),
                    value,
                    {
                      mtimeNs: value.mtimeNs + 1n,
                      ctimeNs: value.ctimeNs + 1n,
                    },
                  );
                };
                return handle;
              },
            },
          });
          const base = createRunStore({ stateRoot: f.stateRoot });
          c.store = {
            ...base,
            async transitionRun(...args) {
              const run = await base.transitionRun(...args);
              const reviewer =
                run.pipelineState.bootstrapProgress?.reviewer.work;
              if (
                !c.armed &&
                run.pipelineState.workflowState === "BOOTSTRAP" &&
                run.activeTurn === null &&
                c.retired?.role === "reviewer" &&
                c.retired.phase === "plan-context" &&
                reviewer?.units.length > 0 &&
                reviewer.accepted.length === 0
              ) {
                await arm(run);
              }
              return run;
            },
            async finishAgentTurn(lease, activeTurn) {
              const run = await base.finishAgentTurn(lease, activeTurn);
              // Only a successfully retired turn can satisfy arming.
              c.retired = { role: activeTurn.role, phase: activeTurn.phase };
              if (
                scenario.guardedReads &&
                c.requests.length === 1 &&
                !c.stopped
              ) {
                c.stopped = true;
                await base.requestOperatorStop({
                  runId: c.runId,
                  kind: "pause_requested",
                  expectedRevision: (await base.loadRun(c.runId)).revision,
                  idempotencyKey: "bootstrap-retired-pause",
                });
              }
              return run;
            },
          };
          const adapter = createExecutionAdapter();
          const codex = {
            ...adapter,
            async run(request) {
              assert.equal(request.access, "read-only");
              const turn = providerTurn(request);
              if (c.armed)
                c.requests.push(
                  turn === "applicability"
                    ? {
                        turn,
                        unitId: JSON.parse(
                          /Applicability request \(data\):\n([^\n]+)/u.exec(
                            request.prompt,
                          )[1],
                        ).unitId,
                      }
                    : { turn },
                );
              return adapter.run(request);
            },
          };
          const clarifications = createClarificationService({
            interactive: false,
          });
          const { runner } = f.open({
            store: c.store,
            adapters: { codex },
            workspace: {
              ...service,
              async inspectControls(request) {
                if (!c.armed || request.paths?.[0] !== c.transcriptPath)
                  return service.inspectControls(request);
                const kind =
                  request.reacquisition === undefined
                    ? "plain"
                    : request.reacquisition === null
                      ? "record"
                      : "bind";
                if (
                  !scenario.discover &&
                  kind === "record" &&
                  c.traversals.length === 0
                ) {
                  const pending = (await base.loadRun(c.runId)).pipelineState
                    .bootstrapProgress.reviewer.work;
                  c.pendingUnitId = pending?.units[pending.accepted.length]?.id;
                }
                if (kind !== "plain") c.traversals.push(kind);
                c.events.push(kind);
                // Introduce the alias after the resumed run's plain input read.
                if (kind === "record") await scenario.beforeRecord?.(f);
                if (kind === "bind") await scenario.beforeBind?.(f);
                c.injecting = kind !== "plain" && scenario.race(c);
                try {
                  return await service.inspectControls(request);
                } finally {
                  c.injecting = false;
                }
              },
            },
            clarifications: {
              ...clarifications,
              inspectTranscript(request) {
                if (c.armed) c.events.push("read");
                return clarifications.inspectTranscript(request);
              },
            },
          });
          const created = (await runner.create(f.input)).run;
          c.runId = created.runId;
          if (!scenario.discover)
            await arm(
              await seedReviewerApplicability(created, {
                store: base,
                clarifications,
                adapter,
              }),
            );
          const rejection = await runner.resume({ runId: c.runId }).then(
            () => null,
            (cause) => cause,
          );
          const run = await base.loadRun(c.runId);
          assert.equal(c.armed, true);
          if (!scenario.discover)
            assert.equal(
              c.pendingUnitId,
              c.unitId,
              "The saved Reviewer applicability unit must still be pending at the first guarded traversal.",
            );
          assert.deepEqual(c.traversals, scenario.traversals);
          // The guarded read directly follows routed traversals; stop
          // reconciliation reads follow a plain traversal.
          const guarded = c.events.filter(
            (event, index) =>
              event === "read" &&
              ["record", "bind"].includes(c.events[index - 1]),
          );
          assert.equal(guarded.length, scenario.guardedReads ?? 0);
          assert.ok(
            c.events.every(
              (event, index) =>
                event !== "read" ||
                ["record", "bind", "plain"].includes(c.events[index - 1]),
            ),
          );
          assert.deepEqual(await gitBaseline(), c.baseline);
          const bytes = await f.transcript(run);
          assert.equal(bytes, c.transcript);
          assert.equal(
            transcriptHash(bytes),
            run.hashes.executionClarifications,
          );
          if (scenario.guardedReads) {
            assert.equal(rejection, null);
            assert.deepEqual(c.requests, [
              { turn: "applicability", unitId: c.unitId },
            ]);
            assert.equal(run.pause.reason, "operator_paused");
            return;
          }
          assert.deepEqual(c.requests, []);
          if (scenario.paused) {
            assert.equal(rejection, null);
            assert.equal(run.pause.reason, "operator_paused");
            assert.equal(Object.hasOwn(run.pause, "clarificationCheck"), false);
            return;
          }
          assert.equal(rejection?.code, run.pause.code);
          assert.equal(run.pipelineState.workflowState, "FAILED");
          assert.equal(run.pause.clarificationCheck, scenario.check);
          if (!scenario.surfaces) return;
          const guidance =
            "Protected control directory listings changed during both bounded checks";
          const pause = (
            await createMcpControlPlane({ runner, runStore: base }).runStatus({
              runId: c.runId,
            })
          ).pause;
          let output = "";
          assert.equal(
            await main(["status", "--run", c.runId], {
              runner,
              stdout: {
                write(chunk) {
                  output += chunk;
                },
              },
              stderr: {
                write(chunk) {
                  assert.fail(chunk);
                },
              },
            }),
            0,
          );
          const lines = output.split("\n");
          const details = lines
            .slice(
              lines.findIndex((line) => line.startsWith("Pause:")),
              lines.findIndex((line) => line.startsWith("Clarifications:")),
            )
            .join("\n");
          for (const surface of [JSON.stringify(pause), details]) {
            assert.ok(surface.includes(scenario.check));
            assert.ok(surface.includes(guidance));
            assert.equal(surface.includes(f.projectPath), false);
          }
        }),
      ),
    );
  },
);
