import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { isolateGitEnvironment } from "../../../src/git/index.js";
import {
  SOURCE_SESSION,
  createRealGitFixture,
  executeFile,
  finalizationPassed,
  implementationCompleted,
  reviewApproved,
} from "./support/index.js";

async function readHead(projectPath) {
  const { stdout } = await executeFile("git", [
    "-C",
    projectPath,
    "rev-parse",
    "HEAD",
  ]);
  return stdout.trim();
}

test("creates one verified local commit for every plan step", async (t) => {
  const plan = `## Commit 1: feat(test): add first behavior

Implement the first behavior.

## Commit 2: fix(test): add second behavior

Implement the second behavior.`;
  const fixture = await createRealGitFixture(t, {
    plan,
    sourceSession: SOURCE_SESSION,
    workReviewer: [reviewApproved(), reviewApproved()],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      implementationCompleted(),
      finalizationPassed(),
    ],
  });

  const result = await fixture.run();
  const { stdout } = await executeFile("git", [
    "-C",
    fixture.projectPath,
    "log",
    "-2",
    "--pretty=%s",
  ]);

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.currentStep, null);
  assert.equal(result.pipelineState.completedCommits.length, 2);
  assert.deepEqual(stdout.trim().split("\n"), [
    "fix(test): add second behavior",
    "feat(test): add first behavior",
  ]);
  assert.deepEqual(
    fixture.calls.worker
      .filter(({ access }) => access === "local-commit")
      .map(({ commit }) => commit.message),
    ["feat(test): add first behavior", "fix(test): add second behavior"],
  );
  const implementationCalls = fixture.calls.worker.filter(({ prompt }) =>
    prompt.includes("Implement the changes described"),
  );
  const reviewCalls = fixture.calls.reviewer.filter(({ prompt }) =>
    prompt.includes("Review the changes and verify"),
  );
  const confirmationCalls = fixture.calls.reviewer.filter(({ prompt }) =>
    prompt.includes("Confirm the finalized changes"),
  );
  assert.equal(implementationCalls.length, 2);
  assert.equal(reviewCalls.length, 2);
  assert.equal(confirmationCalls.length, 2);
  for (const request of [...implementationCalls, ...reviewCalls]) {
    assert.deepEqual(request.session, { mode: "fork", id: SOURCE_SESSION });
    assert.equal(request.prompt, request.recoveryPrompt);
  }
  assert.ok(
    confirmationCalls.every(({ session }) => session?.mode === "continue"),
  );
  const workerCheckpointKeys = result.sessionLineage.children
    .filter(({ role }) => role === "worker")
    .slice(-2)
    .map(({ contextKey }) => contextKey);
  const reviewerCheckpointKeys = result.sessionLineage.children
    .filter(({ role }) => role === "reviewer")
    .slice(-2)
    .map(({ contextKey }) => contextKey);
  assert.notEqual(workerCheckpointKeys[0], workerCheckpointKeys[1]);
  assert.notEqual(reviewerCheckpointKeys[0], reviewerCheckpointKeys[1]);
  assert.deepEqual(fixture.calls.reviewer.at(-1).session, {
    mode: "continue",
    id: result.sessionLineage.children
      .filter(({ role }) => role === "reviewer")
      .at(-1).sessionId,
  });
});

test("accepts a verified commit after an interrupted adapter result", async (t) => {
  const fixture = await createRealGitFixture(t, {
    async onCommitRun(request) {
      const env = isolateGitEnvironment(process.env);
      await executeFile("git", ["-C", request.cwd, "add", "-A"], { env });
      await executeFile(
        "git",
        ["-C", request.cwd, "commit", "-qm", request.commit.message],
        { env },
      );
      const error = new Error("Commit result was lost.");
      error.code = "ERR_FAKE_LOCAL_COMMIT_INTERRUPTED";
      error.ambiguous = true;
      throw error;
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.completedCommits.length, 1);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
});

test("reconstructs an interrupted writable turn with partial content and staging", async (t) => {
  let interrupt = true;
  let recovering = false;
  const fixture = await createRealGitFixture(t, {
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Implement the changes")
      ) {
        if (interrupt) {
          interrupt = false;
          const error = new Error("Provider interrupted.");
          error.recoverable = true;
          throw error;
        }
        if (recovering) {
          assert.equal(request.session, undefined);
          assert.equal(request.prompt, request.recoveryPrompt);
          assert.equal(
            await readFile(join(fixture.projectPath, "partial.txt"), "utf8"),
            "partial implementation\n",
          );
          const { stdout } = await executeFile("git", [
            "-C",
            fixture.projectPath,
            "diff",
            "--cached",
            "--name-only",
          ]);
          assert.match(stdout, /^partial\.txt$/mu);
          recovering = false;
        }
      }
    },
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.resumeState, "IMPLEMENT");
  await writeFile(
    join(fixture.projectPath, "partial.txt"),
    "partial implementation\n",
  );
  await executeFile("git", ["-C", fixture.projectPath, "add", "partial.txt"]);
  Object.assign(fixture.currentRun, {
    activeTurn: { role: "worker", phase: "implement" },
    pause: null,
    pipelineState: { ...paused.pipelineState, workflowState: "IMPLEMENT" },
  });
  recovering = true;

  const completed = await fixture.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.activeTurn, null);
});

test("accounts for a verified commit before retaining configuration drift", async (t) => {
  const fixture = await createRealGitFixture(t, {
    async onCommitRun(request) {
      const env = isolateGitEnvironment(process.env);
      await executeFile("git", ["-C", request.cwd, "add", "-A"], { env });
      await executeFile(
        "git",
        ["-C", request.cwd, "commit", "-qm", request.commit.message],
        { env },
      );
      const error = new Error("Project configuration changed after commit.");
      error.code = "ERR_PROJECT_CONFIGURATION_CHANGED";
      throw error;
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.deepEqual(result.pause, {
    reason: "project_configuration_changed",
    code: "ERR_PROJECT_CONFIGURATION_CHANGED",
  });
  assert.equal(result.pipelineState.currentStep, null);
  assert.equal(result.pipelineState.pendingCommit, null);
  assert.equal(result.pipelineState.completedCommits.length, 1);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
});

test("real staged executor failure remains verification-only across resume", async (t) => {
  const fixture = await createRealGitFixture(t, {
    async onCommitRun(request) {
      const env = isolateGitEnvironment(process.env);
      await executeFile("git", ["-C", request.cwd, "add", "-A"], { env });
      throw Object.assign(new Error("Post-staging failure."), {
        code: "ERR_FAKE_STAGED_FAILURE",
      });
    },
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "commit_failed");
  assert.deepEqual(paused.pause.changes, ["index"]);
  const pending = JSON.parse(
    JSON.stringify(paused.pipelineState.pendingCommit),
  );
  assert.equal(pending.status, "consumed");
  for (let attempt = 0; attempt < 2; attempt++) {
    const resumed = await fixture.run();
    assert.equal(resumed.pause.reason, "commit_failed");
    assert.deepEqual(resumed.pause.changes, ["index"]);
    assert.deepEqual(resumed.pipelineState.pendingCommit, pending);
    assert.deepEqual(resumed.pipelineState.completedCommits, []);
    assert.equal(
      await readHead(fixture.projectPath),
      pending.authorization.expectedHead,
    );
  }
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
});

test("pauses without rewriting a commit that violates its authorization", async (t) => {
  let unauthorizedHead;
  const fixture = await createRealGitFixture(t, {
    async onCommitRun(request) {
      const env = isolateGitEnvironment(process.env);
      await executeFile("git", ["-C", request.cwd, "add", "-A"], { env });
      await executeFile(
        "git",
        [
          "-C",
          request.cwd,
          "commit",
          "-qm",
          `${request.commit.message}\n\nCo-authored-by: Other <other@example.com>`,
        ],
        { env },
      );
      unauthorizedHead = await readHead(request.cwd);
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "commit_contract_violated");
  assert.ok(result.pause.changes.includes("co-author"));
  assert.deepEqual(result.pipelineState.completedCommits, []);
  assert.equal(result.pipelineState.pendingCommit.status, "consumed");
  assert.notEqual(
    unauthorizedHead,
    result.pipelineState.pendingCommit.authorization.expectedHead,
  );
  assert.equal(await readHead(fixture.projectPath), unauthorizedHead);

  const resumed = await fixture.run();
  assert.equal(resumed.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(resumed.pause.reason, "commit_contract_violated");
  assert.deepEqual(
    resumed.pipelineState.pendingCommit,
    result.pipelineState.pendingCommit,
  );
  assert.deepEqual(resumed.pipelineState.completedCommits, []);
  assert.equal(await readHead(fixture.projectPath), unauthorizedHead);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
});

test("does not let Claude provider recovery mask a control mutation", async (t) => {
  const fixture = await createRealGitFixture(t, {
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Implement the changes")
      ) {
        await executeFile("git", [
          "-C",
          request.cwd,
          "remote",
          "add",
          "unexpected",
          "https://example.invalid/repository.git",
        ]);
        const error = new Error("Claude provider is unavailable.");
        error.code = "ERR_CLAUDE_PROVIDER_UNAVAILABLE";
        error.recoverable = true;
        throw error;
      }
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pause.reason, "unexpected_remote_configuration_change");
  assert.notEqual(paused.pause.reason, "backend_unavailable");
});

test("pauses when a Worker changes Git history outside COMMIT", async (t) => {
  const fixture = await createRealGitFixture(t, {
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Implement the changes")
      ) {
        await executeFile("git", [
          "-C",
          request.cwd,
          "commit",
          "--allow-empty",
          "-qm",
          "test: unauthorized",
        ]);
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "unexpected_git_ref_change");
  assert.equal(result.pipelineState.finalizationResult, null);
});

test("pauses when a Worker changes remote configuration", async (t) => {
  const fixture = await createRealGitFixture(t, {
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Implement the changes")
      ) {
        await executeFile("git", [
          "-C",
          request.cwd,
          "remote",
          "add",
          "origin",
          "https://example.invalid/repository.git",
        ]);
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "unexpected_remote_configuration_change");
});
