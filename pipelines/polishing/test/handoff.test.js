import assert from "node:assert/strict";
import { appendFile, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { createGitService } from "../../../src/git/index.js";
import { getPipeline } from "../../../src/index.js";
import { polishingPipeline } from "../src/index.js";
import { CHECK_AND_FIX_SCHEMA } from "../src/schemas.js";
import { runPolishing } from "../src/workflow.js";
import { RUNNER_HYGIENE_ISSUE_COMMAND } from "../src/workflow-contract.js";
import {
  SOURCE_SESSION,
  bootstrapReady,
  candidateApproved,
  candidateClean,
  checkAndFix,
  clarificationReady,
  cleanConfirmation,
  createFixture,
  createRealGitFixture,
  createRealStoreFixture,
  finalizationBlocked,
  finalizationPassed,
  hash,
  polishingCompleted,
  reconciliationResolved,
  reconsideration,
  resolution,
  reviewApproved,
  reviewFindings,
  runGit,
} from "./support/index.js";

const POLISH_PROMPT = /Polish the existing local/u;

async function cachedNames(projectPath) {
  return (await runGit(projectPath, "diff", "--cached", "--name-only")).stdout;
}

function injectSnapshotDrift(fixture, field) {
  const git = fixture.runtime.git;
  const snapshot = git.snapshot;
  let drifted = false;
  git.snapshot = async (...args) => {
    const observed = await snapshot(...args);
    return drifted
      ? { ...observed, [field]: hash(`drifted-${field}`) }
      : observed;
  };
  return () => {
    drifted = true;
  };
}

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
  const staged = [];
  const git = fixture.runtime.git;
  fixture.runtime.git = {
    ...git,
    stagePolishingHandoff(options) {
      staged.push(options.finalizedFingerprint);
      return git.stagePolishingHandoff(options);
    },
  };

  const result = await fixture.run();

  assert.equal(resolved, true);
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.deepEqual(staged, [result.pipelineState.finalizedFingerprint]);
  assert.match(await cachedNames(fixture.projectPath), /^spaced\.txt$/mu);
  await runGit(fixture.projectPath, "diff", "--cached", "--check");
});

function handoffRejection(code) {
  return Object.assign(new Error("Handoff whitespace."), { code });
}

function assertTerminalWhitespace(fixture, result, code, evidence) {
  const handoff = fixture.transitions.findLast(
    ({ patch }) => patch.pipelineState?.workflowState === "HANDOFF",
  ).patch.pipelineState;
  assert.deepEqual(result.pipelineState, {
    ...handoff,
    workflowState: "FAILED",
  });
  assert.deepEqual(result.pause, {
    reason: "handoff_whitespace_rejected",
    code,
  });
  assert.doesNotThrow(() => polishingPipeline.workflow.validateRun(result));
  assert.deepEqual(getPipeline("polishing").projections.pause(result), {
    reason: "handoff_whitespace_rejected",
    code,
    explanation:
      "Finalized content failed Runner handoff whitespace hygiene; this run cannot resume. Repair the whitespace and start a new polishing run.",
    evidence: [evidence],
    resumeState: null,
    nextActions: [],
  });
  assert.throws(() => polishingPipeline.validateResumeAction(result, null));
}

test("an untouched handoff whitespace rejection is terminal without index effects", async (t) => {
  const code = "ERR_POLISHING_HANDOFF_UNSTAGED_WHITESPACE";
  const fixture = await createFixture(t);
  const git = fixture.runtime.git;
  let stageCalls = 0;
  git.stagePolishingHandoff = async () => {
    stageCalls += 1;
    throw handoffRejection(code);
  };

  const result = await fixture.run();

  assertTerminalWhitespace(fixture, result, code, "Index effect: none.");
  assert.equal(stageCalls, 1);
  assert.equal(
    (await git.snapshot({ projectPath: fixture.projectPath })).indexFingerprint,
    result.pipelineState.repositoryBaseline.indexFingerprint,
  );
  const calls = Object.values(fixture.calls).flat().length;
  assert.equal((await fixture.run()).pipelineState.workflowState, "FAILED");
  assert.equal(Object.values(fixture.calls).flat().length, calls);
  assert.equal(stageCalls, 1);
});

for (const operatorStop of [false, true]) {
  test(`${operatorStop ? "operator stop" : "resumed"} HANDOFF retains complete staging that fails late hygiene`, async (t) => {
    const code = "ERR_POLISHING_HANDOFF_WHITESPACE";
    const fixture = await createFixture(t);
    const interruption = new Error("Interrupted after HANDOFF persistence.");
    const transition = fixture.runtime.transition;
    let halted = false;
    fixture.runtime.transition = async (patch, options) => {
      if (halted) throw interruption;
      const run = await transition(patch, options);
      halted = patch.pipelineState?.workflowState === "HANDOFF";
      if (halted) throw interruption;
      return run;
    };
    await assert.rejects(fixture.run(), (cause) => cause === interruption);
    fixture.runtime.transition = transition;
    // Complete Runner staging that fails the late staged check.
    const git = fixture.runtime.git;
    git.inspectPolishingHandoff = async () => {
      throw handoffRejection(code);
    };
    git.stagePolishingHandoff = () => assert.fail("Recovery must not stage.");

    const result = operatorStop
      ? await runPolishing({
          run: fixture.currentRun,
          runtime: fixture.runtime,
          operatorStop: true,
        })
      : await fixture.run();

    assertTerminalWhitespace(
      fixture,
      result,
      code,
      "Index effect: verified staged content is retained. The original index comparison is unavailable.",
    );
  });
}

test("handoff contamination keeps the internal failure disposition", async (t) => {
  const fixture = await createFixture(t);
  fixture.runtime.git.inspectPolishingHandoff = async () => {
    throw Object.assign(new Error("Contaminated handoff."), {
      code: "ERR_POLISHING_HANDOFF_CONTAMINATED",
    });
  };

  await assert.rejects(fixture.run(), {
    code: "ERR_POLISHING_HANDOFF_CONTAMINATED",
  });

  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.deepEqual(fixture.currentRun.pause, {
    reason: "internal_failure",
    code: "ERR_POLISHING_HANDOFF_CONTAMINATED",
  });
});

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

test("reopened environment-paused legacy HANDOFF settles completed staging first", async (t) => {
  const fixture = await createRealStoreFixture(t, {
    onRequirementInspection: (request) => pauseAtHandoff(fixture, request),
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pause.resumeState, "HANDOFF");
  await fixture.persistPipelineState({
    ...paused.pipelineState,
    validationMigrationPending: true,
  });
  const baseline = paused.pipelineState.repositoryBaseline;
  const staged = await fixture.runtime.git.stagePolishingHandoff({
    expectedSnapshot: baseline,
    finalizedFingerprint: paused.pipelineState.finalizedFingerprint,
  });
  assert.notEqual(staged.indexFingerprint, baseline.indexFingerprint);
  const rolesBefore = Object.values(fixture.calls).flat().length;
  fixture.runtime.git = {
    ...fixture.runtime.git,
    stagePolishingHandoff: () =>
      assert.fail("Completed staging must settle without another add."),
  };
  await fixture.recover();

  const done = await fixture.run();
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(done.pipelineState.validationMigrationPending, false);
  assert.equal(done.pipelineState.priorStaging, "possible");
  assert.deepEqual(done.pipelineState.repositoryBaseline, staged);
  assert.deepEqual(
    done.pipelineState.finalizationResult,
    paused.pipelineState.finalizationResult,
  );
  assert.equal(Object.values(fixture.calls).flat().length, rolesBefore);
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
    const fixture = await createRealGitFixture(t, {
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

for (const testCase of [
  {
    backend: "codex",
    path: "tracked.txt",
    content: "codex content update\n",
  },
  {
    backend: "claude",
    path: "claude-added.txt",
    content: "claude content addition\n",
  },
]) {
  test(`runner stages a content-only ${testCase.backend} Worker handoff`, async (t) => {
    const fixture = await createFixture(t, {
      roleBackends: {
        worker: testCase.backend,
        reviewer: testCase.backend === "codex" ? "claude" : "codex",
        arbiter: testCase.backend,
      },
      async onRoleRun(role, request) {
        if (role !== "worker" || !POLISH_PROMPT.test(request.prompt)) return;
        const snapshot = await git.snapshot();
        assert.equal(snapshot.indexFingerprint, before.indexFingerprint);
        await writeFile(
          join(fixture.projectPath, testCase.path),
          testCase.content,
        );
      },
    });
    const git = fixture.runtime.git;
    const before = await git.snapshot();
    const stage = git.stagePolishingHandoff.bind(git);
    const staged = [];
    git.stagePolishingHandoff = async (options) => {
      assert.equal(
        options.expectedSnapshot.indexFingerprint,
        before.indexFingerprint,
      );
      staged.push(options.finalizedFingerprint);
      return stage(options);
    };

    const completed = await fixture.run();
    const after = completed.pipelineState.repositoryBaseline;

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(completed.roles.worker.backend, testCase.backend);
    assert.equal(after.head, before.head);
    assert.equal(after.refsFingerprint, before.refsFingerprint);
    assert.equal(
      after.remoteConfigurationFingerprint,
      before.remoteConfigurationFingerprint,
    );
    assert.equal(after.identityFingerprint, before.identityFingerprint);
    assert.notEqual(after.contentFingerprint, before.contentFingerprint);
    assert.notEqual(after.indexFingerprint, before.indexFingerprint);
    assert.deepEqual(staged, [completed.pipelineState.finalizedFingerprint]);
    assert.equal(after.contentFingerprint, staged[0]);
    assert.ok(
      fixture.calls.worker.every(({ access }) => access !== "local-commit"),
    );
    assert.equal(
      await readFile(join(fixture.projectPath, testCase.path), "utf8"),
      testCase.content,
    );
  });
}

test("runs lazy polishing with one Worker source fork and no review roles", async (t) => {
  const fixture = await createRealGitFixture(t, {
    mode: "lazy",
    sourceSession: SOURCE_SESSION,
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      checkAndFix(),
      candidateClean(),
      finalizationPassed(),
      cleanConfirmation(),
    ],
  });
  const beforeHead = (await runGit(fixture.projectPath, "rev-parse", "HEAD"))
    .stdout;

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.settings.mode, "lazy");
  assert.equal(result.pipelineState.lazySourceForkConsumed, true);
  assert.equal(
    result.pipelineState.cleanConfirmationFingerprint,
    result.pipelineState.finalizedFingerprint,
  );
  assert.equal(fixture.probes.worker, 1);
  assert.equal(fixture.probes.reviewer, 0);
  assert.equal(fixture.probes.arbiter, 0);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
  assert.equal(
    fixture.calls.worker.filter(({ session }) => session?.mode === "fork")
      .length,
    1,
  );
  assert.ok(
    fixture.calls.worker
      .slice(1)
      .every(({ session }) => session?.mode === "continue"),
  );
  assert.equal(
    (await runGit(fixture.projectPath, "rev-parse", "HEAD")).stdout,
    beforeHead,
  );
  assert.notEqual(
    (await runGit(fixture.projectPath, "diff", "--cached", "--name-only"))
      .stdout,
    "",
  );
  assert.equal(
    (await runGit(fixture.projectPath, "diff", "--name-only")).stdout,
    "",
  );
});

test("rejects index mutation during a writable lazy correction", async (t) => {
  let checkTurns = 0;
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      finalizationPassed(),
      { ...checkAndFix(), status: "INVALID" },
      checkAndFix(),
    ],
    onRoleRun(role, request) {
      if (role === "worker" && request.schema === CHECK_AND_FIX_SCHEMA) {
        checkTurns += 1;
        if (checkTurns === 2) {
          driftIndex();
        }
      }
    },
  });
  const driftIndex = injectSnapshotDrift(fixture, "indexFingerprint");

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "unexpected_git_index_change");
  assert.equal(paused.pipelineState.pendingLazyCorrection !== null, true);
  assert.equal(paused.pipelineState.cleanConfirmationFingerprint, null);
});

test("rejects Git-index mutation during lazy check/fix", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      polishingCompleted(),
      finalizationPassed(),
      checkAndFix(),
    ],
    onRoleRun(role, request) {
      if (role === "worker" && request.schema === CHECK_AND_FIX_SCHEMA) {
        driftIndex();
      }
    },
  });
  const driftIndex = injectSnapshotDrift(fixture, "indexFingerprint");

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "unexpected_git_index_change");
  assert.equal(result.pipelineState.cleanConfirmationFingerprint, null);
});

test("accepts staged, unstaged, deleted, and untracked changes as one set", async (t) => {
  const fixture = await createRealGitFixture(t, { dirty: false });
  await writeFile(join(fixture.projectPath, "tracked.txt"), "staged change\n");
  await runGit(fixture.projectPath, "add", "tracked.txt");
  await rm(join(fixture.projectPath, "deleted.txt"));
  await writeFile(join(fixture.projectPath, "untracked.txt"), "untracked\n");

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.repositoryBaseline.clean, false);
});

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
      if (
        role === "worker" &&
        /Polish the existing local/u.test(request.prompt)
      ) {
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
    /Polish the existing local/u.test(prompt),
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

test("rejects index drift from an interrupted content-only correction", async (t) => {
  let interrupted = false;
  const fixture = await createFixture(t, {
    reviewer: [
      bootstrapReady("Reviewer"),
      reviewFindings(),
      reconsideration("WITHDRAW"),
    ],
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      finalizationPassed(),
      resolution("DISPUTE"),
    ],
    onRoleRun(role, request) {
      if (
        role === "worker" &&
        /Resolve every current blocker/u.test(request.prompt) &&
        !interrupted
      ) {
        interrupted = true;
        driftIndex();
        const error = new Error("Claude provider is unavailable.");
        error.code = "ERR_CLAUDE_PROVIDER_UNAVAILABLE";
        error.recoverable = true;
        throw error;
      }
    },
  });
  const driftIndex = injectSnapshotDrift(fixture, "indexFingerprint");

  const interruptedRun = await fixture.run();
  assert.equal(interruptedRun.pause.reason, "unexpected_git_index_change");
  assert.notEqual(interruptedRun.pause.reason, "backend_unavailable");
  assert.equal(interruptedRun.counters.fixRounds, 0);
  assert.equal(interruptedRun.pipelineState.pendingCorrection, false);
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

for (const [name, field, expectedReason] of [
  ["refs", "refsFingerprint", "unexpected_git_ref_change"],
  [
    "remotes",
    "remoteConfigurationFingerprint",
    "unexpected_remote_configuration_change",
  ],
  ["identity", "identityFingerprint", "unexpected_git_identity_change"],
  ["index", "indexFingerprint", "unexpected_git_index_change"],
]) {
  test(`rejects writable Worker ${name} mutations`, async (t) => {
    const fixture = await createFixture(t, {
      onRoleRun(role, request) {
        if (role === "worker" && POLISH_PROMPT.test(request.prompt)) drift();
      },
    });
    const drift = injectSnapshotDrift(fixture, field);

    const result = await fixture.run();

    assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(result.pause.reason, expectedReason);
  });
}
