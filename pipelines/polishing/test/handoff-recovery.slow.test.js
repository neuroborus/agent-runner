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

import {
  createGitService,
  createRunStore,
  getPipeline,
} from "../../../src/index.js";
import {
  createExecutionAdapter,
  operatorFixture,
  runnerFor,
} from "../../../test/support/index.js";

import {
  migratePolishingStateV10,
  migratePolishingStateV5,
  polishingPipeline,
} from "../src/index.js";
import { FINALIZATION_SCHEMA } from "../src/schemas.js";
import {
  RUNNER_HYGIENE_ISSUE_COMMAND,
  assertCompletionTransition,
} from "../src/workflow-contract.js";
import {
  bootstrapCapacityExhausted,
  bootstrapReady,
  candidateApproved,
  candidateClean,
  checkAndFix,
  clarificationReady,
  cleanConfirmation,
  createFixture,
  createIntegrationFixture,
  createRealGitFixture,
  finalizationBlocked,
  finalizationPassed,
  polishingCompleted,
  reconciliationResolved,
  recoveryFixture,
  resolution,
  reviewApproved,
  runGit,
} from "./support/index.js";

const POLISH_PROMPT = /Polish the existing local/u;

async function cachedNames(projectPath) {
  return (await runGit(projectPath, "diff", "--cached", "--name-only")).stdout;
}

function pauseAtHandoff(fixture, { inventory }) {
  return fixture.currentRun.pipelineState.workflowState === "HANDOFF"
    ? {
        status: "BLOCKED",
        blockers: [
          {
            command: inventory[0],
            reason: "unavailable",
            evidence: ["Fixture capability is unavailable."],
          },
        ],
      }
    : { status: "READY", blockers: [] };
}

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

for (const environmentPaused of [false, true]) {
  test(`reconciles a completed version-5 HANDOFF ${environmentPaused ? "after reopening an environment pause" : "before validation rediscovery"}`, async (t) => {
    const fixture = await createHookFixture(t, {
      ...(environmentPaused
        ? {
            stateStore: "disk",
            onRequirementInspection: (request) =>
              pauseAtHandoff(fixture, request),
          }
        : {}),
    });
    const { projectPath } = fixture;
    const initial = await fixture.run();
    await fixture.assertHookUnchanged();
    let preEffect = initial.pipelineState.repositoryBaseline;
    let migrated;
    if (environmentPaused) {
      assert.equal(initial.pause.reason, "environment_blocked");
      assert.equal(initial.pause.resumeState, "HANDOFF");
      migrated = { ...initial.pipelineState, validationMigrationPending: true };
    } else {
      await runGit(projectPath, "reset", "-q");
      preEffect = await fixture.runtime.git.snapshot({
        allowedPaths: preEffect.allowedPaths,
        projectPath,
      });
      migrated = migratedLegacyHandoff(initial, preEffect);
    }
    assert.equal(migrated.validationMigrationPending, true);
    await fixture.persistPipelineState(migrated);
    if (environmentPaused) {
      await fixture.runtime.git.stagePolishingHandoff({
        expectedSnapshot: preEffect,
        finalizedFingerprint: migrated.finalizedFingerprint,
        reviewedFingerprint: migrated.reviewedFingerprint,
        gitModeFingerprint: migrated.finalizationResult.gitModeFingerprint,
      });
      await fixture.recover();
    } else {
      await runGit(projectPath, "add", "-A");
      await rm(fixture.receiptPath);
    }
    const staged = await fixture.runtime.git.snapshot({
      allowedPaths: preEffect.allowedPaths,
      projectPath,
    });
    assert.notEqual(staged.indexFingerprint, preEffect.indexFingerprint);
    const indexPath = join(projectPath, ".git", "index");
    const stagedIndex = await readFile(indexPath);
    const roleCalls = Object.values(fixture.calls).flat().length;
    forbidStaging(fixture);

    const resumed = await fixture.run();

    assert.equal(resumed.pipelineState.workflowState, "DONE");
    assert.equal(resumed.pipelineState.validationMigrationPending, false);
    assert.equal(resumed.pipelineState.priorStaging, "possible");
    assert.equal(Object.values(fixture.calls).flat().length, roleCalls);
    assert.deepEqual(resumed.pipelineState.repositoryBaseline, staged);
    assert.deepEqual(
      resumed.pipelineState.finalizationResult,
      migrated.finalizationResult,
    );
    assert.equal((await runGit(projectPath, "diff", "--name-only")).stdout, "");
    assert.notEqual(await cachedNames(projectPath), "");
    assert.deepEqual(await readFile(indexPath), stagedIndex);
    await fixture.assertHookUnchanged();
  });
}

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
  const indexPath = join(fixture.projectPath, ".git", "index");
  const originalIndex = await readFile(indexPath);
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
  assert.deepEqual(await readFile(indexPath), originalIndex);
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
  const indexPath = join(fixture.projectPath, ".git", "index");
  const partialIndex = await readFile(indexPath);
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
  assert.deepEqual(await readFile(indexPath), partialIndex);
  await fixture.assertHookUnchanged();
});

test("runner gates new-file whitespace before any index write and stages the repair once", async (t) => {
  let resolved = false;
  const fixture = await createRealGitFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolution("FIX", "F1"),
      finalizationPassed(),
    ],
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      candidateApproved(),
      reviewApproved(),
    ],
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role === "worker" && POLISH_PROMPT.test(request.prompt))
        await writeFile(join(projectPath, "spaced.txt"), "value  \n");
      if (
        role === "worker" &&
        /Resolve every current blocker/u.test(request.prompt)
      ) {
        resolved = true;
        assert.equal(await cachedNames(projectPath), "");
        assert.deepEqual(await readFile(indexPath), originalIndex);
        const { issues } = fixture.currentRun.pipelineState.finalizationResult;
        assert.deepEqual(
          issues.map(({ command, evidence }) => [command, evidence]),
          [
            [
              RUNNER_HYGIENE_ISSUE_COMMAND,
              ["New file has whitespace errors: spaced.txt"],
            ],
          ],
        );
        await writeFile(join(projectPath, "spaced.txt"), "value\n");
      }
    },
  });
  const indexPath = join(fixture.projectPath, ".git", "index");
  const originalIndex = await readFile(indexPath);
  const staged = [];
  const git = fixture.runtime.git;
  fixture.runtime.git = {
    ...git,
    async stagePolishingHandoff(options, witness, scope) {
      assert.deepEqual(await readFile(indexPath), originalIndex);
      staged.push(options.finalizedFingerprint);
      return git.stagePolishingHandoff(options, witness, scope);
    },
  };

  const result = await fixture.run();

  assert.equal(resolved, true);
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.deepEqual(staged, [result.pipelineState.finalizedFingerprint]);
  assert.match(await cachedNames(fixture.projectPath), /^spaced\.txt$/mu);
  await runGit(fixture.projectPath, "diff", "--cached", "--check");
});

for (const domain of ["validation", "guidance"]) {
  test(`cold untouched HANDOFF refuses late ${domain} drift before add`, async (t) => {
    const external = domain === "guidance";
    const externalRoot = (root) => join(root, "..", "infrastructure");
    const configuration = (root) =>
      join(externalRoot(root), "agent-runner.json");
    const ignored = "LOCAL_ARTIFACTS/validation.txt";
    const skill = external ? "finalization://finalization.md" : "";
    const infrastructure = [external ? skill : ignored];
    const bootstrap = (role) => ({
      ...bootstrapReady(role),
      validationInfrastructure: infrastructure,
    });
    let blocked = true;
    const fixture = await createIntegrationFixture(t, {
      finalizationSkill: false,
      modeSettings: { finalization: external ? "finalization.md" : "none" },
      ...(external ? { projectConfigurationPath: configuration } : {}),
      worker: [
        clarificationReady(),
        bootstrap("Worker"),
        reconciliationResolved(),
        polishingCompleted(),
        {
          ...finalizationPassed(skill),
          validationInfrastructure: infrastructure,
        },
        {
          ...finalizationBlocked(
            "Wait for revalidation.",
            "Fixture stops here.",
          ),
          skillPath: skill,
          validationInfrastructure: infrastructure,
        },
      ],
      reviewer: [bootstrap("Reviewer"), candidateApproved(), reviewApproved()],
      async prepareProject(root) {
        if (external) {
          await mkdir(externalRoot(root));
          await writeFile(
            join(externalRoot(root), "finalization.md"),
            "# Frozen guidance\n",
          );
          await writeFile(
            configuration(root),
            JSON.stringify({
              schemaVersion: 1,
              infrastructure: {
                schemaVersion: 1,
                placement: "external",
                projectPath: root,
                rootPath: externalRoot(root),
              },
            }),
          );
        } else {
          await mkdir(join(root, "LOCAL_ARTIFACTS"), { recursive: true });
          await writeFile(join(root, ignored), "Frozen validation input.\n");
        }
      },
      onRequirementInspection: (request) =>
        blocked
          ? pauseAtHandoff(fixture, request)
          : { status: "READY", blockers: [] },
    });
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "environment_blocked");
    assert.equal(paused.pause.resumeState, "HANDOFF");
    const reopened = await fixture.recover();
    assert.deepEqual(reopened.pause, paused.pause);
    blocked = false;
    const original = await readFile(join(fixture.projectPath, ".git", "index"));
    const changed = external
      ? join(externalRoot(fixture.projectPath), "finalization.md")
      : join(fixture.projectPath, ignored);
    const { git } = fixture.runtime;
    let injected = false;
    fixture.runtime.git = {
      ...git,
      async stagePolishingHandoff(options, witness, scope) {
        return git.stagePolishingHandoff(options, witness, {
          ...scope,
          async discover(...args) {
            const bindings = await scope.discover(...args);
            assert.equal(bindings.drift, undefined);
            assert.equal(bindings.unavailable, undefined);
            await appendFile(changed, "Late input change.\n");
            injected = true;
            return bindings;
          },
        });
      },
    };

    const result = await fixture.run();
    assert.equal(injected, true);
    assert.equal(result.pipelineState.priorStaging, "possible");
    assert.deepEqual(
      await readFile(join(fixture.projectPath, ".git", "index")),
      original,
    );
    if (external) {
      assert.equal(result.pause.reason, "finalization_skill_invalid");
      assert.equal(result.pause.code, "ERR_FINALIZATION_GUIDANCE_CHANGED");
    } else {
      assert.equal(result.pause.reason, "environment_blocked");
      assert.equal(result.pause.resumeState, "FINALIZE");
      assert.equal(result.pipelineState.finalizationResult, null);
      assert.ok(
        fixture.transitions.some(
          ({ options }) => options?.activity?.kind === "invalidated",
        ),
      );
    }
  });
}

for (const options of [
  { mode: "independent" },
  {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      checkAndFix(),
      candidateClean(),
      finalizationPassed(),
      cleanConfirmation(),
    ],
  },
]) {
  test(`${options.mode} handoff accepts staged, unstaged, deleted, and untracked changes as one set`, async (t) => {
    const { projectPath, run } = await createRealGitFixture(t, {
      ...options,
      dirty: false,
    });
    const { stdout: head } = await runGit(projectPath, "rev-parse", "HEAD");
    const tracked = join(projectPath, "tracked.txt");
    await writeFile(tracked, "staged change\n");
    await runGit(projectPath, "add", "tracked.txt");
    await writeFile(tracked, "unstaged change\n");
    await rm(join(projectPath, "deleted.txt"));
    await writeFile(join(projectPath, "untracked.txt"), "untracked\n");

    const result = await run();

    assert.equal(result.pipelineState.workflowState, "DONE");
    assert.equal(result.pipelineState.repositoryBaseline.clean, false);
    assert.equal(
      await cachedNames(projectPath),
      "deleted.txt\ntracked.txt\nuntracked.txt\n",
    );
    assert.equal(
      (await runGit(projectPath, "show", ":tracked.txt")).stdout,
      "unstaged change\n",
    );
    assert.equal((await runGit(projectPath, "diff", "--name-only")).stdout, "");
    assert.equal((await runGit(projectPath, "rev-parse", "HEAD")).stdout, head);
  });
}

test("rejects a tracked task input with an index-only change", async (t) => {
  const fixture = await createRealGitFixture(t, {
    taskLocation: "tracked",
    reviewer: [],
    worker: [],
  });
  const taskFile = join(fixture.taskPath, "task.md");
  await appendFile(taskFile, "Staged input change.\n");
  await runGit(fixture.projectPath, "add", "task/task.md");
  await writeFile(taskFile, "# Polish fixture\n");

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "task_input_overlaps_changes");
  assert.match(result.pause.path, /task\.md$/u);
  assert.equal(fixture.calls.worker.length, 0);
});

for (const [name, flag] of [
  ["assume-unchanged", "--assume-unchanged"],
  ["skip-worktree", "--skip-worktree"],
]) {
  test(`rejects tracked task input hidden by ${name}`, async (t) => {
    const fixture = await createRealGitFixture(t, {
      dirty: false,
      taskLocation: "tracked",
      reviewer: [],
      worker: [],
    });
    await runGit(fixture.projectPath, "update-index", flag, "task/task.md");
    await appendFile(join(fixture.taskPath, "task.md"), "Hidden change.\n");

    const result = await fixture.run();

    assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(result.pause.reason, "task_input_overlaps_changes");
    assert.match(result.pause.path, /task\.md$/u);
    assert.equal(fixture.calls.worker.length, 0);
  });

  test(`fails closed when ${name} hides handoff content`, async (t) => {
    const fixture = await createRealGitFixture(t, { dirty: false });
    await runGit(fixture.projectPath, "update-index", flag, "tracked.txt");
    const indexPath = join(fixture.projectPath, ".git", "index");
    const originalIndex = await readFile(indexPath);
    await writeFile(
      join(fixture.projectPath, "tracked.txt"),
      "hidden change\n",
    );

    const result = await fixture.run();

    assert.equal(result.pipelineState.workflowState, "FAILED");
    assert.deepEqual(result.pause, {
      reason: "completion_proof_unavailable",
      code: "ERR_POLISHING_COMPLETION_PROOF_UNAVAILABLE",
    });
    assert.ok(
      !fixture.transitions.some(
        ({ patch }) => patch.pipelineState?.workflowState === "HANDOFF",
      ),
    );
    assert.deepEqual(await readFile(indexPath), originalIndex);
  });
}

test("binds finalization changes and review to one fingerprint without committing", async (t) => {
  let beforeFinalizationFingerprint;
  let beforePolishFingerprint;
  const fixture = await createRealGitFixture(t, {
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role === "worker" && POLISH_PROMPT.test(request.prompt)) {
        beforePolishFingerprint = await createGitService().contentFingerprint({
          allowedPaths: [],
          projectPath,
        });
        await writeFile(join(projectPath, "tracked.txt"), "polished\n");
      }
      if (
        role === "worker" &&
        /Run the complete project finalization procedure/u.test(request.prompt)
      ) {
        beforeFinalizationFingerprint =
          await createGitService().contentFingerprint({
            allowedPaths: [],
            projectPath,
          });
        await writeFile(join(projectPath, "generated.txt"), "generated\n");
      }
    },
  });
  const beforeHead = (
    await runGit(fixture.projectPath, "rev-parse", "HEAD")
  ).stdout.trim();

  const result = await fixture.run();

  const afterHead = (
    await runGit(fixture.projectPath, "rev-parse", "HEAD")
  ).stdout.trim();
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(
    result.pipelineState.finalizedFingerprint,
    result.pipelineState.reviewedFingerprint,
  );
  assert.equal(result.pipelineState.finalizationResult.status, "PASS");
  assert.notEqual(
    result.pipelineState.candidateReviewedFingerprint,
    result.pipelineState.finalizedFingerprint,
  );
  assert.equal(beforeHead, afterHead);
  assert.equal(
    await cachedNames(fixture.projectPath),
    "change.txt\ngenerated.txt\ntracked.txt\n",
  );
  assert.equal(
    (await runGit(fixture.projectPath, "diff", "--name-only")).stdout,
    "",
  );
  assert.equal(
    (
      await runGit(
        fixture.projectPath,
        "ls-files",
        "--others",
        "--exclude-standard",
      )
    ).stdout,
    "",
  );
  assert.equal(
    await readFile(join(fixture.projectPath, "generated.txt"), "utf8"),
    "generated\n",
  );
  assert.notEqual(beforePolishFingerprint, beforeFinalizationFingerprint);
  const polishCall = fixture.calls.worker.find(({ prompt }) =>
    POLISH_PROMPT.test(prompt),
  );
  const finalizationCall = fixture.calls.worker.find(({ prompt }) =>
    /Run the complete project finalization procedure/u.test(prompt),
  );
  assert.match(polishCall.prompt, new RegExp(beforePolishFingerprint, "u"));
  assert.match(
    finalizationCall.recoveryPrompt,
    new RegExp(beforeFinalizationFingerprint, "u"),
  );
});

test("rejects a writable Worker's unauthorized HEAD change before index drift", async (t) => {
  const fixture = await createRealGitFixture(t, {
    async onRoleRun(role, request, _turn, { projectPath }) {
      if (role !== "worker" || !POLISH_PROMPT.test(request.prompt)) return;
      await runGit(projectPath, "add", "-A");
      await runGit(projectPath, "commit", "-qm", "unauthorized");
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "unexpected_git_ref_change");
  const baseline = result.pipelineState.repositoryBaseline;
  const observed = await fixture.runtime.git.snapshot({
    projectPath: fixture.projectPath,
    allowedPaths: baseline.allowedPaths,
  });
  assert.notEqual(observed.head, baseline.head);
  assert.notEqual(observed.indexFingerprint, baseline.indexFingerprint);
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

test("lazy terminal confirmation cannot mutate the repository or reach handoff", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    repository: "git",
    stateStore: "disk",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      checkAndFix(),
      candidateClean(),
      finalizationPassed(),
      cleanConfirmation(),
    ],
    async onRoleRun() {
      if (fixture.currentRun.activeTurn.phase === "confirm")
        await writeFile(
          join(fixture.projectPath, "forbidden.txt"),
          "changed\n",
        );
    },
  });
  const staging = [];
  fixture.runtime.git = {
    ...fixture.runtime.git,
    async stagePolishingHandoff(options) {
      staging.push(options);
      throw new Error("Staging is not authorized in this test.");
    },
  };
  await fixture.run();
  const confirming = fixture.transitions.find(
    ({ patch }) => patch.pipelineState?.workflowState === "CONFIRM",
  ).patch.pipelineState;
  assert.notEqual(confirming.finalizedFingerprint, null);
  const result = await fixture.recover();
  assert.deepEqual(result.pause, {
    reason: "read_only_agent_mutated_repository",
    code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
    snapshotChanges: ["untracked-content"],
  });
  assert.doesNotThrow(() => polishingPipeline.workflow.validateRun(result));
  const projected = getPipeline("polishing").projections.pause(result);
  assert.equal(projected.code, "ERR_READ_ONLY_REPOSITORY_CHANGED");
  assert.deepEqual(projected.evidence, [
    "Changed snapshot domains: untracked-content.",
  ]);
  assert.deepEqual(projected.nextActions, [
    { type: "start-new-run", requirement: "uncontaminated-worktree" },
  ]);
  assert.equal(
    fixture.transitions.at(-1).options.activity.message,
    "Polishing paused: read_only_agent_mutated_repository. Changed snapshot domains: untracked-content.",
  );
  assert.equal(
    result.pipelineState.finalizedFingerprint,
    confirming.finalizedFingerprint,
  );
  assert.deepEqual(
    result.pipelineState.finalizationResult,
    confirming.finalizationResult,
  );
  assert.equal(
    fixture.transitions.some(
      ({ patch }) => patch.pipelineState?.workflowState === "HANDOFF",
    ),
    false,
  );
  assert.equal(result.pipelineState.reviewedFingerprint, null);
  assert.equal(result.pipelineState.reviewResult, null);
  assert.deepEqual(staging, []);
});

test("replacement finalization retains the Worker index restriction", async (t) => {
  const fixture = await recoveryFixture(t, {
    repository: "git",
    async onRoleRun(role, request) {
      if (
        request.schema === FINALIZATION_SCHEMA &&
        request.prompt.includes("Accepted evidence findings:")
      ) {
        await runGit(request.cwd, "add", "change.txt");
      }
    },
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "unexpected_git_index_change");
  assert.equal(paused.pipelineState.finalizationResult, null);
  assert.equal(fixture.handoffs.length, 0);
});

test("version-10 migration resumes an untouched handoff and settles completed staging without role replay", async (t) => {
  const fixture = await recoveryFixture(t, { repository: "git" });
  const { projectPath, runtime } = fixture;
  const indexPath = join(projectPath, ".git", "index");
  const originalIndex = await readFile(indexPath);
  const { stdout } = await runGit(projectPath, "rev-parse", "HEAD");
  const originalHead = stdout.trim();
  const transition = runtime.transition;

  async function interruptAt(checkpoint, { afterPersistence = false } = {}) {
    const stop = new Error(`Simulated interruption at ${checkpoint}.`);
    let stopped = false;
    runtime.transition = async (patch, options) => {
      const atCheckpoint = patch.pipelineState.workflowState === checkpoint;
      if (stopped || (atCheckpoint && !afterPersistence)) {
        stopped = true;
        throw stop;
      }
      const result = await transition(patch, options);
      if (atCheckpoint) {
        stopped = true;
        throw stop;
      }
      return result;
    };
    try {
      await assert.rejects(fixture.run(), (cause) => cause === stop);
    } finally {
      runtime.transition = transition;
    }
  }

  async function migrateHandoff() {
    const saved = fixture.currentRun.pipelineState;
    const { finalizationRecovery, ...legacy } = saved;
    assert.equal(legacy.workflowState, "HANDOFF");
    const migrated = migratePolishingStateV10({ pipelineState: legacy });
    assert.deepEqual({ ...migrated, finalizationRecovery }, saved);
    return (await fixture.persistPipelineState(migrated)).pipelineState;
  }

  await interruptAt("HANDOFF", { afterPersistence: true });
  assert.equal(fixture.handoffs.length, 0);
  assert.deepEqual(await readFile(indexPath), originalIndex);
  const roleCalls = () => Object.values(fixture.calls).flat().length;
  const acceptedRoleCalls = roleCalls();
  const inspections = [];
  const inspectHandoff = runtime.git.inspectPolishingHandoff;
  runtime.git.inspectPolishingHandoff = async (options, settings) => {
    const inspected = await inspectHandoff(options, settings);
    inspections.push(inspected);
    return inspected;
  };

  const accepted = await migrateHandoff();
  await interruptAt("DONE");
  assert.deepEqual(fixture.currentRun.pipelineState, accepted);
  assert.deepEqual(
    inspections.map(({ status }) => status),
    ["untouched"],
  );
  assert.equal(inspections[0].snapshot.head, originalHead);
  assert.equal(
    inspections[0].snapshot.contentFingerprint,
    accepted.finalizedFingerprint,
  );
  assert.equal(roleCalls(), acceptedRoleCalls);
  assert.equal(fixture.handoffs.length, 1);
  const stagedIndex = await readFile(indexPath);
  assert.notDeepEqual(stagedIndex, originalIndex);

  await migrateHandoff();
  const { pipelineState: completed } = await fixture.run();
  assert.equal(completed.workflowState, "DONE");
  assert.deepEqual(
    inspections.map(({ status }) => status),
    ["untouched", "complete"],
  );
  assert.equal(roleCalls(), acceptedRoleCalls);
  assert.equal(fixture.handoffs.length, 1);
  assert.deepEqual(await readFile(indexPath), stagedIndex);
  assert.deepEqual(completed.repositoryBaseline, inspections[1].snapshot);
  assert.equal(completed.repositoryBaseline.head, originalHead);
  assert.notEqual(
    completed.repositoryBaseline.indexFingerprint,
    accepted.repositoryBaseline.indexFingerprint,
  );
  assert.equal(completed.finalizedFingerprint, accepted.finalizedFingerprint);
  assert.equal(completed.reviewedFingerprint, accepted.reviewedFingerprint);
  assert.equal(
    completed.repositoryBaseline.contentFingerprint,
    completed.reviewedFingerprint,
  );
});
