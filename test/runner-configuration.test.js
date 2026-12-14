import assert from "node:assert/strict";
import { mkdir, readdir, symlink, writeFile } from "node:fs/promises";
import { join, relative } from "node:path";
import test from "node:test";

import { createFixture as createExecutionFixture } from "../pipelines/plan-execution/test/support/index.js";
import { createMcpControlPlane } from "../src/index.js";

import {
  clarificationAppendFixture,
  createExecutionAdapter,
  createFixture,
  executeFile,
  PLAN,
  runnerFor,
} from "./support/index.js";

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
    assert.equal(run.pipelineState.settings.mode, "lazy");
    assert.equal(run.pipelineState.settings.planKind, "commit");
    assert.equal(run.projectConfigurationProtection.path, f.configurationPath);
    assert.equal(run.projectConfigurationProtection.projectPath, f.projectPath);
    assert.deepEqual(f.adapter.calls, []);
  });
}

for (const pipelineId of ["plan-execution", "polishing"]) {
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

test("a failed frozen clarification precheck prevents Reviewer applicability dispatch", async (t) => {
  const f = await createExecutionFixture(t);
  const clarificationCheck = "control_listing_race_repeated";
  const refusal = Object.assign(new Error("Fixture control listing race."), {
    code: "ERR_WORKSPACE_SNAPSHOT_RACE",
    clarificationCheck,
  });
  const clarifications = f.runtime.clarifications;
  f.runtime.clarifications = {
    ...clarifications,
    async inspectTranscript(request, options) {
      const state = f.currentRun.pipelineState;
      const work = state.bootstrapProgress.reviewer.work;
      if (state.workflowState === "BOOTSTRAP" && work?.accepted.length === 0) {
        assert.equal(state.clarificationFrozen, true);
        assert.equal(request.transcriptPath, f.clarificationPath);
        assert.deepEqual(options, { controlReacquisition: "bootstrap" });
        throw refusal;
      }
      return clarifications.inspectTranscript(request);
    },
  };

  await assert.rejects(f.run(), (cause) => cause === refusal);
  const { activeTurn, pause, pipelineState } = f.currentRun;
  assert.equal(pipelineState.workflowState, "FAILED");
  assert.deepEqual(pause, {
    reason: "internal_failure",
    code: refusal.code,
    clarificationCheck,
  });
  assert.equal(activeTurn, null);
  const work = pipelineState.bootstrapProgress.reviewer.work;
  assert.equal(work.units.length, 1);
  assert.deepEqual(work.accepted, []);
  assert.deepEqual(
    f.applicabilityCalls.map(({ role }) => role),
    ["worker"],
  );
});
