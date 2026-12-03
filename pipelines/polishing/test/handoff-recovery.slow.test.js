import assert from "node:assert/strict";
import {
  appendFile,
  chmod,
  mkdir,
  readFile,
  rm,
  truncate,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { createGitService, createRunStore } from "../../../src/index.js";
import {
  createExecutionAdapter,
  operatorFixture,
  runnerFor,
} from "../../../test/support/index.js";

import { migratePolishingStateV5, polishingPipeline } from "../src/index.js";
import { assertCompletionTransition } from "../src/workflow-contract.js";
import {
  bootstrapCapacityExhausted,
  bootstrapReady,
  candidateApproved,
  clarificationReady,
  createIntegrationFixture,
  createRealGitFixture,
  finalizationBlocked,
  finalizationPassed,
  polishingCompleted,
  reconciliationResolved,
  reviewApproved,
  runGit,
} from "./support/index.js";

async function createHookFixture(t, options = {}) {
  const fixture = await createRealGitFixture(t, {
    ...options,
    async prepareProject(projectPath) {
      const hooksPath = join(projectPath, "LOCAL_ARTIFACTS", "hooks");
      await mkdir(hooksPath, { recursive: true });
      await writeFile(
        join(hooksPath, "post-index-change"),
        '#!/bin/sh\nprintf "%s\\n" invoked >> ../hook-receipt\n',
        { mode: 0o755 },
      );
      await runGit(
        projectPath,
        "config",
        "core.hooksPath",
        "LOCAL_ARTIFACTS/hooks",
      );
    },
  });
  const receiptPath = join(fixture.projectPath, "..", "hook-receipt");
  // Initial fixture staging proves that ordinary Git activates the hook.
  assert.match(await readFile(receiptPath, "utf8"), /^invoked\n/u);
  await rm(receiptPath);
  const configPath = join(fixture.projectPath, ".git", "config");
  const configuration = await readFile(configPath);
  return Object.assign(fixture, {
    receiptPath,
    async assertHookUnchanged() {
      assert.deepEqual(await readFile(configPath), configuration);
      await assert.rejects(readFile(receiptPath), { code: "ENOENT" });
    },
  });
}

function forbidStaging(fixture) {
  fixture.runtime.git = {
    ...fixture.runtime.git,
    async stagePolishingHandoff() {
      assert.fail("Recovery must inspect without staging.");
    },
  };
}

function migratedLegacyHandoff(completed, repositoryBaseline) {
  const { gitModeFingerprint: _mode, ...finalizationResult } =
    completed.pipelineState.finalizationResult;
  return migratePolishingStateV5({
    pipelineState: {
      ...completed.pipelineState,
      workflowState: "HANDOFF",
      repositoryBaseline,
      finalizationResult,
    },
  });
}

test("reconciles a completed version-5 HANDOFF before validation rediscovery", async (t) => {
  const fixture = await createHookFixture(t);
  const completed = await fixture.run();
  await fixture.assertHookUnchanged();
  await runGit(fixture.projectPath, "reset", "-q");
  const preEffect = await fixture.runtime.git.snapshot({
    allowedPaths: completed.pipelineState.repositoryBaseline.allowedPaths,
    projectPath: fixture.projectPath,
  });
  await runGit(fixture.projectPath, "add", "-A");
  await rm(fixture.receiptPath);
  const staged = await fixture.runtime.git.snapshot({
    allowedPaths: preEffect.allowedPaths,
    projectPath: fixture.projectPath,
  });
  const migrated = migratedLegacyHandoff(completed, preEffect);
  assert.equal(migrated.validationMigrationPending, true);
  await fixture.persistPipelineState(migrated);
  const roleCalls = Object.values(fixture.calls).flat().length;
  forbidStaging(fixture);

  const resumed = await fixture.run();

  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(resumed.pipelineState.validationMigrationPending, false);
  assert.equal(Object.values(fixture.calls).flat().length, roleCalls);
  assert.deepEqual(resumed.pipelineState.repositoryBaseline, staged);
  assert.equal(
    (await runGit(fixture.projectPath, "diff", "--name-only")).stdout,
    "",
  );
  assert.notEqual(
    (await runGit(fixture.projectPath, "diff", "--cached", "--name-only"))
      .stdout,
    "",
  );
  await fixture.assertHookUnchanged();
});

test("routes an untouched version-5 HANDOFF through validation rediscovery with hooks configured", async (t) => {
  const fixture = await createHookFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      bootstrapCapacityExhausted("requiredChecks"),
    ],
  });
  const completed = await fixture.run();
  await fixture.assertHookUnchanged();
  await runGit(fixture.projectPath, "reset", "-q");
  await rm(fixture.receiptPath);
  const preEffect = await fixture.runtime.git.snapshot({
    allowedPaths: completed.pipelineState.repositoryBaseline.allowedPaths,
    projectPath: fixture.projectPath,
  });
  await fixture.persistPipelineState(
    migratedLegacyHandoff(completed, preEffect),
  );
  const workerCalls = fixture.calls.worker.length;
  const reviewerCalls = fixture.calls.reviewer.length;
  forbidStaging(fixture);

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "bootstrap_inventory_capacity_exhausted");
  assert.equal(paused.pipelineState.validationMigrationPending, true);
  assert.equal(paused.pipelineState.finalizationResult, null);
  assert.equal(paused.pipelineState.reviewedFingerprint, null);
  assert.equal(fixture.calls.worker.length, workerCalls + 1);
  assert.equal(fixture.calls.reviewer.length, reviewerCalls);
  assert.match(
    fixture.calls.worker.at(-1).prompt,
    /versioned-state migration checkpoint/u,
  );
  assert.deepEqual(
    await fixture.runtime.git.snapshot({
      allowedPaths: preEffect.allowedPaths,
      projectPath: fixture.projectPath,
    }),
    preEffect,
  );
  await fixture.assertHookUnchanged();
});

test("fails closed on a partial version-5 HANDOFF effect", async (t) => {
  let polished = false;
  const fixture = await createHookFixture(t, {
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (
        role === "worker" &&
        /Polish the existing local/u.test(request.prompt) &&
        !polished
      ) {
        polished = true;
        await writeFile(join(projectPath, "tracked.txt"), "polished\n");
      }
    },
  });
  const completed = await fixture.run();
  await fixture.assertHookUnchanged();
  await runGit(fixture.projectPath, "reset", "-q");
  const preEffect = await fixture.runtime.git.snapshot({
    allowedPaths: completed.pipelineState.repositoryBaseline.allowedPaths,
    projectPath: fixture.projectPath,
  });
  await runGit(fixture.projectPath, "add", "change.txt");
  await rm(fixture.receiptPath);
  const partial = await fixture.runtime.git.snapshot({
    allowedPaths: preEffect.allowedPaths,
    projectPath: fixture.projectPath,
  });
  const migrated = migratedLegacyHandoff(completed, preEffect);
  await fixture.persistPipelineState(migrated);
  const roleCalls = Object.values(fixture.calls).flat().length;
  forbidStaging(fixture);

  await assert.rejects(
    fixture.run(),
    (cause) => cause.code === "ERR_POLISHING_HANDOFF_CONTAMINATED",
  );

  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(Object.values(fixture.calls).flat().length, roleCalls);
  assert.deepEqual(
    await fixture.runtime.git.snapshot({
      allowedPaths: preEffect.allowedPaths,
      projectPath: fixture.projectPath,
    }),
    partial,
  );
  await fixture.assertHookUnchanged();
});

for (const domain of [
  "task",
  "validation",
  "guidance",
  "configuration",
  "oversized validation",
]) {
  test(`production discovery assigns the ${domain} outcome to its owner`, async (t) => {
    const external = domain === "guidance";
    const oversized = domain === "oversized validation";
    const guidance = external ? "finalization://finalization.md" : null;
    const externalRoot = (root) => join(root, "..", "infrastructure");
    const configPath = (root) =>
      join(
        external ? externalRoot(root) : join(root, "LOCAL_ARTIFACTS"),
        "agent-runner.json",
      );
    const ignored = "LOCAL_ARTIFACTS/validation.txt";
    const validationInfrastructure = [
      ...(guidance ? [guidance] : []),
      ...(domain === "validation" || oversized ? [ignored] : []),
    ];
    const bootstrap = (role) => ({
      ...bootstrapReady(role),
      validationInfrastructure,
    });
    const pass = {
      ...finalizationPassed(guidance ?? ""),
      validationInfrastructure,
    };
    const externalOrProtected = external || domain === "configuration";
    const fixture = await createIntegrationFixture(t, {
      finalizationSkill: false,
      modeSettings: { finalization: external ? "finalization.md" : "none" },
      ...(externalOrProtected ? { projectConfigurationPath: configPath } : {}),
      worker: [
        clarificationReady(),
        bootstrap("Worker"),
        reconciliationResolved(),
        polishingCompleted(),
        pass,
        {
          ...finalizationBlocked(
            "Wait for revalidation.",
            "Fixture stops here.",
          ),
          skillPath: "",
          validationInfrastructure,
        },
      ],
      reviewer: [bootstrap("Reviewer"), candidateApproved(), reviewApproved()],
      async prepareProject(root) {
        await mkdir(join(root, "LOCAL_ARTIFACTS"), { recursive: true });
        await writeFile(join(root, ignored), "validation input\n");
        if (oversized)
          await truncate(join(root, ignored), 64 * 1024 * 1024 + 1);
        if (external) {
          const infrastructureRoot = externalRoot(root);
          await mkdir(infrastructureRoot);
          await writeFile(
            join(infrastructureRoot, "finalization.md"),
            "# Frozen guidance\n",
          );
          await writeFile(
            configPath(root),
            JSON.stringify({
              schemaVersion: 1,
              infrastructure: {
                schemaVersion: 1,
                placement: "external",
                projectPath: root,
                rootPath: infrastructureRoot,
              },
            }),
          );
        } else if (domain === "configuration") {
          await writeFile(
            configPath(root),
            JSON.stringify({ schemaVersion: 1 }),
          );
        }
      },
      async onRoleRun(role, _request, _turn, { projectPath }) {
        if (
          role === "worker" &&
          fixture.currentRun.activeTurn.phase === "finalize"
        )
          await rm(join(projectPath, "change.txt"), { force: true });
      },
    });
    const { git } = fixture.runtime;
    let injected = false;
    fixture.runtime.git = {
      ...git,
      async observePolishingAcceptance(options) {
        return git.observePolishingAcceptance({
          ...options,
          async discover(proofGit, createBindings) {
            const scope = await options.discover(proofGit, createBindings);
            assert.equal(scope.drift, undefined);
            if (oversized) {
              injected = true;
              assert.equal(scope.unavailable, true);
              return scope;
            }
            const root = fixture.projectPath;
            const path = {
              task: join(fixture.taskPath, "task.md"),
              validation: join(root, ignored),
              guidance: join(externalRoot(root), "finalization.md"),
              configuration: configPath(root),
            }[domain];
            await appendFile(path, "\nLate input change.\n");
            injected = true;
            return scope;
          },
        });
      },
      stagePolishingHandoff: () => assert.fail("Drift must not reach HANDOFF."),
    };

    const run = await fixture.run();

    assert.equal(injected, true);
    assert.equal(
      run.pause.reason,
      {
        task: "task_input_changed",
        validation: "environment_blocked",
        guidance: "finalization_skill_invalid",
        configuration: "project_configuration_changed",
        "oversized validation": "completion_proof_unavailable",
      }[domain],
    );
    if (domain === "validation") {
      assert.equal(run.pipelineState.finalizationResult, null);
      assert.ok(
        fixture.transitions.some(
          ({ options }) => options?.activity?.kind === "invalidated",
        ),
      );
    }
    if (oversized) {
      assert.equal(run.pipelineState.finalizationResult.status, "PASS");
      assert.ok(
        !fixture.transitions.some(
          ({ options }) => options?.activity?.kind === "invalidated",
        ),
      );
    }
    const reopened = createRunStore({ stateRoot: fixture.stateRoot });
    const { events } = await reopened.loadRunHistory(run.runId);
    assert.ok(
      events.every(
        ({ state }) => state.pipelineState.noChangeCompletion === null,
      ),
    );
  });
}

test("an immediate stop accepted during handoff preparation prevents native add", async (t) => {
  const fixture = await operatorFixture(t, "polishing");
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const git = createGitService();
  const index = join(fixture.projectPath, ".git", "index");
  const original = await readFile(index);
  let runId;
  let stopAccepted = false;
  const runner = runnerFor(
    fixture,
    { codex: createExecutionAdapter() },
    {
      runStore: store,
      git: {
        ...git,
        async stagePolishingHandoff(options, witness, scope) {
          return git.stagePolishingHandoff(options, witness, {
            ...scope,
            async discover(...args) {
              const prepared = await scope.discover(...args);
              const current = await store.loadRun(runId);
              await runner.requestOperatorStop({
                runId,
                kind: "pause_requested",
                expectedRevision: current.revision,
                idempotencyKey: "pause-before-handoff-add",
              });
              stopAccepted = true;
              return prepared;
            },
          });
        },
      },
    },
  );
  const created = await runner.create({
    pipelineId: "polishing",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    proactiveClarification: false,
    roleOverrides: {},
    sourceSession: null,
  });
  runId = created.run.runId;

  const { run } = await runner.resume({ runId, action: null });

  assert.equal(stopAccepted, true);
  assert.equal(run.pause.reason, "operator_paused");
  assert.equal(run.pause.operatorResume.workflowState, "HANDOFF");
  assert.deepEqual(await readFile(index), original);
});

for (const changedIndex of [false, true]) {
  test(`cold HANDOFF settles ${changedIndex ? "a changed index without a new witness" : "fully staged preflight content"} without restaging`, async (t) => {
    const fixture = await createIntegrationFixture(t);
    const root = fixture.projectPath;
    if (!changedIndex) await runGit(root, "add", "change.txt");
    const interruption = new Error("Handoff publication acknowledgement lost.");
    const transition = fixture.runtime.transition;
    let halted = false;
    fixture.runtime.transition = async (patch, options) => {
      if (halted) throw interruption;
      const run = await transition(patch, options);
      if (patch.pipelineState?.workflowState === "HANDOFF") {
        halted = true;
        throw interruption;
      }
      return run;
    };
    await assert.rejects(fixture.run(), (cause) => cause === interruption);
    const saved = await fixture.recover();
    assert.equal(saved.pipelineState.workflowState, "HANDOFF");

    if (changedIndex) {
      // This inactive driver is conservative witness refusal evidence. Git's
      // existing exact staged-content check can still verify the saved effect.
      await writeFile(
        join(root, ".git", "info", "attributes"),
        "change.txt filter=unconfigured\n",
      );
      await runGit(root, "add", "-A");
    }
    const index = join(root, ".git", "index");
    const before = await readFile(index);
    fixture.runtime.git = {
      ...fixture.runtime.git,
      stagePolishingHandoff: () =>
        assert.fail("Verified complete staging must settle by inspection."),
    };
    const resumed = await fixture.run();
    assert.equal(resumed.pipelineState.workflowState, "DONE");
    assert.equal(
      polishingPipeline.projections.status(resumed).completionDisposition,
      "staged",
    );
    assert.equal(
      resumed.pipelineState.repositoryBaseline.indexFingerprint !==
        saved.pipelineState.repositoryBaseline.indexFingerprint,
      changedIndex,
    );
    assert.deepEqual(await readFile(index), before);
  });
}

for (const cold of [false, true]) {
  test(`polishing rejects owner-execute drift ${cold ? "on cold handoff" : "during terminal confirmation"}`, async (t) => {
    let injected = false;
    const fixture = await createIntegrationFixture(t, {
      async onRoleRun(role, request, _turn, { projectPath }) {
        if (
          !cold &&
          role === "reviewer" &&
          request.prompt.includes(
            "Candidate validation tuple and finalization evidence:",
          )
        ) {
          injected = true;
          await chmod(join(projectPath, "tracked.txt"), 0o655);
        }
      },
    });
    const path = join(fixture.projectPath, "tracked.txt");
    await writeFile(path, "reviewed bytes\n");
    await chmod(path, 0o755);
    const index = join(fixture.projectPath, ".git", "index");
    const originalIndex = await readFile(index);
    forbidStaging(fixture);

    if (cold) {
      const interruption = new Error(
        "Handoff publication acknowledgement lost.",
      );
      const transition = fixture.runtime.transition;
      let halted = false;
      fixture.runtime.transition = async (patch, options) => {
        if (halted) throw interruption;
        const run = await transition(patch, options);
        if (patch.pipelineState?.workflowState === "HANDOFF") {
          halted = true;
          throw interruption;
        }
        return run;
      };
      await assert.rejects(fixture.run(), (cause) => cause === interruption);
      const saved = await fixture.recover();
      assert.equal(saved.pipelineState.workflowState, "HANDOFF");
      assert.match(
        saved.pipelineState.finalizationResult.gitModeFingerprint,
        /^[a-f0-9]{64}$/u,
      );
      await chmod(path, 0o655);
      await assert.rejects(fixture.run(), {
        code: "ERR_POLISHING_HANDOFF_CONTAMINATED",
      });
    } else {
      const run = await fixture.run();
      assert.equal(injected, true);
      assert.equal(run.pause.reason, "read_only_agent_mutated_repository");
    }
    assert.deepEqual(await readFile(index), originalIndex);
  });
}

test("owner-execute drift replaces a reopened finalization correction with one for the new mode", async (t) => {
  const fixture = await createIntegrationFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      { ...finalizationPassed(), checks: [] },
      { ...finalizationPassed(), checks: [] },
      finalizationPassed(),
    ],
  });
  const path = join(fixture.projectPath, "tracked.txt");
  await writeFile(path, "finalized bytes\n");
  await chmod(path, 0o755);
  const interruption = new Error(
    "Correction publication acknowledgement lost.",
  );
  const transition = fixture.runtime.transition;
  let halted = false;
  fixture.runtime.transition = async (patch, options) => {
    if (halted) throw interruption;
    const run = await transition(patch, options);
    if (options?.activity?.kind === "finalization-correction") {
      halted = true;
      throw interruption;
    }
    return run;
  };
  await assert.rejects(fixture.run(), (cause) => cause === interruption);

  const saved = await fixture.recover();
  const correction = saved.pipelineState.pendingFinalizationCorrection;
  assert.match(correction.gitModeFingerprint, /^[a-f0-9]{64}$/u);
  await chmod(path, 0o655);
  const snapshot = await fixture.runtime.git.snapshot({
    allowedPaths: saved.pipelineState.repositoryBaseline.allowedPaths,
    projectPath: fixture.projectPath,
  });
  assert.equal(snapshot.contentFingerprint, correction.contentFingerprint);
  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.finalizationRecovery.attempts, 1);
  assert.deepEqual(
    fixture.calls.worker.slice(-3).map(({ access }) => access),
    ["workspace-write", "workspace-write", "read-only"],
  );
  const reopened = createRunStore({ stateRoot: fixture.stateRoot });
  const { events } = await reopened.loadRunHistory(completed.runId);
  const reservations = events.filter(
    ({ activity }) => activity?.kind === "finalization-correction",
  );
  assert.equal(reservations.length, 2);
  const [original, replacement] = reservations.map(
    ({ state }) => state.pipelineState.pendingFinalizationCorrection,
  );
  assert.deepEqual(original, correction);
  assert.equal(replacement.contentFingerprint, original.contentFingerprint);
  assert.notEqual(replacement.gitModeFingerprint, original.gitModeFingerprint);
  const replacementEvent = reservations[1];
  assert.throws(
    () =>
      assertCompletionTransition(
        saved,
        replacementEvent.state,
        replacementEvent.activity,
      ),
    /correction provenance changed/u,
  );
  const predecessor = events.find(
    ({ state }) => state.revision === replacementEvent.state.revision - 1,
  ).state;
  const repeated = {
    ...replacementEvent.state,
    pipelineState: {
      ...replacementEvent.state.pipelineState,
      finalizationCorrection: original,
      pendingFinalizationCorrection: original,
    },
  };
  assert.throws(
    () =>
      assertCompletionTransition(
        predecessor,
        repeated,
        replacementEvent.activity,
      ),
    /correction provenance changed/u,
  );
  assert.equal(
    completed.pipelineState.finalizationResult.gitModeFingerprint,
    replacement.gitModeFingerprint,
  );
});
