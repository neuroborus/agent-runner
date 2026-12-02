import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  attachOutputExhaustion,
  outputExhaustion,
} from "../../../test/support/output-exhaustion.js";
import {
  ClaudeAdapterError,
  CodexAdapterError,
  normalizeAdapterFailure,
} from "../../../src/agents/index.js";
import { isolateGitEnvironment } from "../../../src/git/index.js";
import {
  attachAuthentication,
  authenticationFailure,
} from "../../../test/support/authentication.js";
import {
  migratePlanExecutionStateV5,
  migratePlanExecutionStateV21,
  planExecutionPipeline,
} from "../src/index.js";
import {
  SOURCE_SESSION,
  bootstrapReady,
  clarificationReady,
  finalizationWithTrustedCheck,
  trustedValidationSnapshot,
  createFixture,
  createRealGitFixture,
  executeFile,
  finalizationPassed,
  implementationCompleted,
  migrateVersionOneState,
  reconciliationResolved,
  reviewApproved,
  terminalConfirmation,
  versionOneState,
} from "./support/index.js";

test("carries saved effort through role turns and omits current", async (t) => {
  for (const effort of ["current", "xhigh", "max"]) {
    const fixture = await createFixture(t);
    fixture.currentRun.roles.worker.effort = effort;
    fixture.currentRun.roles.reviewer.effort = "medium";
    const result = await fixture.run();
    assert.equal(result.pipelineState.workflowState, "DONE");
    assert.ok(fixture.calls.worker.length > 0);
    assert.ok(fixture.calls.reviewer.length > 0);
    for (const request of fixture.calls.worker) {
      assert.equal(request.effort, effort === "current" ? undefined : effort);
    }
    assert.ok(
      fixture.calls.reviewer.every(({ effort }) => effort === "medium"),
    );
    assert.doesNotMatch(
      JSON.stringify(planExecutionPipeline.projections.status(result)),
      /effort|xhigh|medium/u,
    );
    assert.equal(fixture.calls.worker.at(-1).access, "local-commit");
  }
});

test("implements, reviews, finalizes, confirms, and commits one step", async (t) => {
  let initialHead;
  const fixture = await createRealGitFixture(t, {
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Implement the changes")
      ) {
        initialHead ??= (
          await executeFile("git", ["-C", request.cwd, "rev-parse", "HEAD"])
        ).stdout.trim();
        await writeFile(
          join(request.cwd, "source.js"),
          "export const value = 2;\n",
        );
      }
      if (
        role === "worker" &&
        request.prompt.includes(
          "Run the complete project finalization procedure",
        )
      ) {
        await writeFile(
          join(request.cwd, "generated.js"),
          "export const generated = true;\n",
        );
      }
    },
  });

  const result = await fixture.run();
  const head = (
    await executeFile("git", ["-C", fixture.projectPath, "rev-parse", "HEAD"])
  ).stdout.trim();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.finalizationResult.status, "PASS");
  assert.equal(
    result.pipelineState.finalizedFingerprint,
    result.pipelineState.reviewedFingerprint,
  );
  assert.notEqual(head, initialHead);
  assert.equal(result.pipelineState.completedCommits[0], head);
  assert.equal(fixture.calls.worker.at(-3).access, "workspace-write");
  assert.equal(fixture.calls.worker.at(-2).access, "workspace-write");
  assert.equal(fixture.calls.worker.at(-1).access, "local-commit");
  assert.equal(fixture.calls.reviewer.at(-1).access, "read-only");
});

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

test("renews a policy-rejected commit authorization after Git proves no effect", async (t) => {
  let rejectCommit = true;
  const fixture = await createFixture(t, {
    async onRoleRun(_role, request) {
      if (request.access === "local-commit" && rejectCommit) {
        rejectCommit = false;
        const error = new Error("The adapter rejected the commit request.");
        error.code = "ERR_FAKE_LOCAL_COMMIT_POLICY";
        error.effectStarted = false;
        throw error;
      }
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "commit_failed");
  assert.equal(paused.pause.code, "ERR_FAKE_LOCAL_COMMIT_POLICY");
  assert.equal(paused.pause.resumeState, "COMMIT");
  assert.equal(paused.pipelineState.pendingCommit, null);
  assert.equal(
    fixture.transitions.findLast(
      ({ options }) => options?.activity?.kind === "authorization-retired",
    ).patch.pipelineState.pendingCommit,
    null,
  );

  const resumed = await fixture.run();
  const commitRequests = fixture.calls.worker.filter(
    ({ access }) => access === "local-commit",
  );

  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.deepEqual(
    commitRequests.map(({ authorizationId }) => authorizationId),
    ["commit-1", "commit-2"],
  );
});

test("preserves pre-effect proof across interrupted Git verification", async (t) => {
  let rejectCommit = true;
  let interruptVerification = true;
  const fixture = await createFixture(t, {
    onCommitVerify() {
      if (interruptVerification) {
        interruptVerification = false;
        const error = new Error("Git verification was interrupted.");
        error.code = "ERR_FAKE_COMMIT_VERIFICATION";
        throw error;
      }
    },
    onRoleRun(_role, request) {
      if (request.access === "local-commit" && rejectCommit) {
        rejectCommit = false;
        const error = new Error("The adapter rejected the commit request.");
        error.code = "ERR_FAKE_LOCAL_COMMIT_POLICY";
        error.effectStarted = false;
        throw error;
      }
    },
  });

  const verificationPaused = await fixture.run();

  assert.equal(verificationPaused.pause.reason, "commit_failed");
  assert.equal(verificationPaused.pause.code, "ERR_FAKE_COMMIT_VERIFICATION");
  assert.deepEqual(
    verificationPaused.pipelineState.pendingCommit.preEffectRejection,
    {
      code: "ERR_FAKE_LOCAL_COMMIT_POLICY",
      recoverable: false,
    },
  );

  const rejectionPaused = await fixture.run();

  assert.equal(rejectionPaused.pause.reason, "commit_failed");
  assert.equal(rejectionPaused.pause.code, "ERR_FAKE_LOCAL_COMMIT_POLICY");
  assert.equal(rejectionPaused.pipelineState.pendingCommit, null);

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.deepEqual(
    fixture.calls.worker
      .filter(({ access }) => access === "local-commit")
      .map(({ authorizationId }) => authorizationId),
    ["commit-1", "commit-2"],
  );
});

test("persists authentication proof before retiring a commit authorization", async (t) => {
  let authenticationRequired = true;
  let interruptVerification = true;
  const fixture = await createFixture(t, {
    onCommitVerify() {
      if (interruptVerification) {
        interruptVerification = false;
        throw Object.assign(new Error("Git verification was interrupted."), {
          code: "ERR_FAKE_COMMIT_VERIFICATION",
        });
      }
    },
    onRoleRun(_role, request) {
      if (request.access === "local-commit" && authenticationRequired) {
        authenticationRequired = false;
        throw authenticationFailure({ commit: true });
      }
    },
  });
  attachAuthentication(fixture);

  const verificationPaused = await fixture.run();

  assert.equal(verificationPaused.pause.reason, "commit_failed");
  assert.deepEqual(
    verificationPaused.pipelineState.pendingCommit.preEffectRejection,
    {
      code: "ERR_AUTHENTICATION_REQUIRED",
      recoverable: false,
      authentication: {
        disposition: "authentication_required",
        commitExecutor: "not_started",
      },
    },
  );

  const authenticationPaused = await fixture.run();

  assert.equal(authenticationPaused.pause.reason, "authentication_required");
  assert.equal(authenticationPaused.pause.code, "ERR_AUTHENTICATION_REQUIRED");
  assert.equal(authenticationPaused.pause.resumeState, "COMMIT");
  assert.equal(authenticationPaused.pipelineState.pendingCommit, null);

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.deepEqual(
    fixture.calls.worker
      .filter(({ access }) => access === "local-commit")
      .map(({ authorizationId }) => authorizationId),
    ["commit-1", "commit-2"],
  );
});

test("carries a pre-effect Codex policy class into the commit pause", async (t) => {
  let rejectCommit = true;
  let interruptVerification = true;
  const fixture = await createFixture(t, {
    onCommitVerify() {
      if (interruptVerification) {
        interruptVerification = false;
        throw Object.assign(new Error("Git verification was interrupted."), {
          code: "ERR_FAKE_COMMIT_VERIFICATION",
        });
      }
    },
    onRoleRun(_role, request) {
      if (request.access === "local-commit" && rejectCommit) {
        rejectCommit = false;
        throw normalizeAdapterFailure(
          "codex",
          Object.assign(new Error("provider-native policy secret"), {
            code: "ERR_CODEX_LOCAL_COMMIT_POLICY",
            diagnosticClass: "operation_local_commit_git_operation",
            effectStarted: false,
          }),
        );
      }
    },
  });

  const verificationPaused = await fixture.run();

  assert.equal(verificationPaused.pause.reason, "commit_failed");
  assert.deepEqual(
    verificationPaused.pipelineState.pendingCommit.preEffectRejection,
    {
      code: "ERR_CODEX_LOCAL_COMMIT_POLICY",
      recoverable: false,
      diagnosticClass: "operation_local_commit_git_operation",
    },
  );

  const paused = await fixture.run();

  assert.deepEqual(paused.pause, {
    reason: "commit_failed",
    code: "ERR_CODEX_LOCAL_COMMIT_POLICY",
    resumeState: "COMMIT",
    diagnosticClass: "operation_local_commit_git_operation",
  });
  assert.equal(paused.pipelineState.pendingCommit, null);
  assert.doesNotThrow(() => planExecutionPipeline.workflow.validateRun(paused));
  assert.match(
    planExecutionPipeline.projections.pause(paused).explanation,
    / Adapter diagnostic: operation_local_commit_git_operation\.$/u,
  );
  assert.equal(
    fixture.transitions.findLast(
      ({ options }) => options?.activity?.kind === "authorization-retired",
    ).options.activity.message,
    "Commit authorization retired before effect: commit_failed (operation_local_commit_git_operation).",
  );
  assert.doesNotMatch(JSON.stringify(fixture.transitions), /policy secret/u);

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.deepEqual(
    fixture.calls.worker
      .filter(({ access }) => access === "local-commit")
      .map(({ authorizationId }) => authorizationId),
    ["commit-1", "commit-2"],
  );
});

test("readiness refusals preserve the candidate without offering blind COMMIT retry", async (t) => {
  for (const diagnosticClass of [
    "commit_readiness_declined",
    "commit_readiness_not_boolean",
  ]) {
    let interruptVerification = true;
    const fixture = await createFixture(t, {
      onCommitVerify() {
        if (interruptVerification) {
          interruptVerification = false;
          throw Object.assign(new Error("Git verification was interrupted."), {
            code: "ERR_FAKE_COMMIT_VERIFICATION",
          });
        }
      },
      onRoleRun(_role, request) {
        if (request.access === "local-commit") {
          throw normalizeAdapterFailure(
            "claude",
            new ClaudeAdapterError("PRIVATE_READINESS_VALUE", {
              code: "ERR_CLAUDE_LOCAL_COMMIT_POLICY",
              diagnosticClass,
              effectStarted: false,
            }),
          );
        }
      },
    });
    const verificationPaused = await fixture.run();
    const pending = verificationPaused.pipelineState.pendingCommit;
    assert.equal(pending.status, "consumed");
    assert.deepEqual(pending.preEffectRejection, {
      code: "ERR_CLAUDE_LOCAL_COMMIT_POLICY",
      recoverable: false,
      diagnosticClass,
    });
    assert.doesNotThrow(() =>
      planExecutionPipeline.validateResumeAction(verificationPaused, null),
    );
    const invalid = structuredClone(verificationPaused);
    invalid.pipelineState.pendingCommit.preEffectRejection.recoverable = true;
    assert.throws(() => planExecutionPipeline.workflow.validateRun(invalid), {
      code: "ERR_INVALID_PLAN_EXECUTION_STATE",
    });

    // Reconstruction consumes the saved proof; it never invokes readiness again.
    fixture.persistPipelineState(
      structuredClone(verificationPaused.pipelineState),
    );
    const paused = await fixture.run();
    assert.equal(paused.pipelineState.pendingCommit, null);
    assert.equal(paused.pause.diagnosticClass, diagnosticClass);
    for (const field of [
      "finalizedFingerprint",
      "reviewedFingerprint",
      "finalizationResult",
      "completedCommits",
    ]) {
      assert.deepEqual(
        paused.pipelineState[field],
        verificationPaused.pipelineState[field],
      );
    }
    assert.deepEqual(paused.counters, verificationPaused.counters);
    const projection = planExecutionPipeline.projections.pause(paused);
    assert.equal(projection.resumeState, null);
    assert.match(projection.explanation, /separately authorized follow-up/u);
    assert.match(
      projection.explanation,
      diagnosticClass === "commit_readiness_declined"
        ? /reason is unknown/u
        : /boolean ready field/u,
    );
    assert.deepEqual(projection.evidence, [
      `Adapter diagnostic: ${diagnosticClass}.`,
    ]);
    assert.deepEqual(projection.nextActions, [
      { type: "start-new-run", requirement: "resolved-commit-readiness" },
    ]);
    assert.throws(
      () => planExecutionPipeline.validateResumeAction(paused, null),
      /separately authorized follow-up/u,
    );
    assert.equal(
      (await fixture.run()).pipelineState.workflowState,
      "WAITING_FOR_USER",
    );
    assert.equal(
      fixture.calls.worker.filter(({ access }) => access === "local-commit")
        .length,
      1,
    );
    assert.doesNotMatch(
      JSON.stringify(fixture.transitions),
      /PRIVATE_READINESS/u,
    );
  }
});

function commitLaunchRejection(provider, code, diagnosticClass) {
  const AdapterError =
    provider === "claude" ? ClaudeAdapterError : CodexAdapterError;
  return normalizeAdapterFailure(
    provider,
    new AdapterError("PRIVATE_CATALOG_RESPONSE", {
      code,
      diagnosticClass,
      effectStarted: false,
    }),
  );
}

test("terminal model selection and launch failures verify consumed COMMIT without offering a fresh authorization", async (t) => {
  for (const [provider, code, diagnosticClass] of [
    ["codex", "ERR_CODEX_PROTOCOL", "model_catalog_invalid"],
    ["codex", "ERR_UNSUPPORTED_EFFORT", "effort_unsupported"],
    ["claude", "ERR_CLAUDE_SETTINGS_CAPACITY", "operation_settings_capacity"],
  ]) {
    let verifications = 0;
    const fixture = await createFixture(t, {
      onCommitVerify() {
        verifications++;
        if (verifications === 1) {
          throw Object.assign(new Error("Verification was interrupted."), {
            code: "ERR_FAKE_COMMIT_VERIFICATION",
          });
        }
      },
      onRoleRun(_role, request) {
        if (request.access === "local-commit")
          throw commitLaunchRejection(provider, code, diagnosticClass);
      },
    });
    const interrupted = await fixture.run();
    assert.equal(interrupted.pipelineState.pendingCommit.status, "consumed");
    assert.doesNotThrow(() =>
      planExecutionPipeline.validateResumeAction(interrupted, null),
    );
    fixture.persistPipelineState(structuredClone(interrupted.pipelineState));

    const paused = await fixture.run();
    assert.equal(paused.pipelineState.pendingCommit, null);
    assert.equal(paused.pause.reason, "commit_failed");
    assert.equal(paused.pause.diagnosticClass, diagnosticClass);
    assert.equal(
      paused.pipelineState.reviewedFingerprint,
      interrupted.pipelineState.reviewedFingerprint,
    );
    const projection = planExecutionPipeline.projections.pause(paused);
    assert.equal(projection.resumeState, null);
    assert.deepEqual(projection.nextActions, []);
    assert.deepEqual(projection.evidence, [
      `Adapter diagnostic: ${diagnosticClass}.`,
    ]);
    assert.throws(
      () => planExecutionPipeline.validateResumeAction(paused, null),
      /separately authorized follow-up/u,
    );
    assert.equal((await fixture.run()).pause.reason, "commit_failed");
    assert.equal(verifications, 2);
    assert.equal(
      fixture.calls.worker.filter(({ access }) => access === "local-commit")
        .length,
      1,
    );
    assert.doesNotMatch(JSON.stringify(paused), /PRIVATE_CATALOG_RESPONSE/u);
  }
});

test("interrupted launch-constraint pause publication recovers without redispatch", async (t) => {
  const interruption = new Error("Pause publication was interrupted.");
  let interrupt = true;
  const fixture = await createFixture(t, {
    onRoleRun(_role, request) {
      if (request.access === "local-commit")
        throw commitLaunchRejection(
          "claude",
          "ERR_CLAUDE_SETTINGS_CAPACITY",
          "operation_settings_capacity",
        );
    },
    onTransition(run) {
      if (interrupt && run.pause?.reason === "commit_failed") {
        interrupt = false;
        throw interruption;
      }
    },
  });
  // The pause write landed but its acknowledgement failed: the interruption
  // propagates without a generic failure overwriting the journaled pause.
  await assert.rejects(fixture.run(), (cause) => cause === interruption);
  const journaled = fixture.currentRun;
  assert.equal(journaled.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(journaled.pipelineState.pendingCommit, null);
  assert.deepEqual(journaled.pause, {
    reason: "commit_failed",
    code: "ERR_CLAUDE_SETTINGS_CAPACITY",
    resumeState: "COMMIT",
    diagnosticClass: "operation_settings_capacity",
  });
  const reviewedFingerprint = journaled.pipelineState.reviewedFingerprint;
  assert.equal(typeof reviewedFingerprint, "string");

  // Cold recovery returns the journaled pause without dispatching again.
  fixture.persistPipelineState(structuredClone(journaled.pipelineState));
  const paused = await fixture.run();
  assert.deepEqual(paused.pause, journaled.pause);
  assert.equal(paused.pipelineState.reviewedFingerprint, reviewedFingerprint);
  const projection = planExecutionPipeline.projections.pause(paused);
  assert.equal(projection.resumeState, null);
  assert.deepEqual(projection.nextActions, []);
  assert.equal(
    projection.explanation,
    "The provider settings exceed the adapter's argument limit or cause the supervised launch to exceed the host's per-string limit. The reviewed candidate is preserved for separately authorized follow-up.",
  );
  assert.deepEqual(projection.evidence, [
    "Adapter diagnostic: operation_settings_capacity.",
  ]);
  assert.throws(
    () => planExecutionPipeline.validateResumeAction(paused, null),
    /separately authorized follow-up/u,
  );
  assert.equal(
    (await fixture.run()).pause.diagnosticClass,
    "operation_settings_capacity",
  );
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
});

test("re-authorizes after a proven pre-effect Codex overload rejection", async (t) => {
  let backendUnavailable = true;
  const fixture = await createFixture(t, {
    workReviewer: [
      reviewApproved(),
      bootstrapReady("Migrating Reviewer"),
      reviewApproved(),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      bootstrapReady("Migrating Worker"),
      reconciliationResolved(),
      finalizationPassed(),
    ],
    async onRoleRun(_role, request) {
      if (request.access === "local-commit" && backendUnavailable) {
        backendUnavailable = false;
        throw normalizeAdapterFailure(
          "codex",
          Object.assign(new Error("provider-native overload secret"), {
            code: "ERR_CODEX_TURN_FAILED",
            diagnosticClass: "turn_server_overloaded",
            recoverable: true,
            ambiguous: false,
            effectStarted: false,
          }),
        );
      }
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.code, "ERR_CODEX_TURN_FAILED");
  assert.equal(paused.pause.resumeState, "COMMIT");
  assert.equal(paused.pipelineState.pendingCommit, null);
  const rejectedRequest = fixture.calls.worker.findLast(
    ({ access }) => access === "local-commit",
  );
  assert.equal(rejectedRequest.authorizationId, "commit-1");
  assert.doesNotMatch(JSON.stringify(fixture.transitions), /overload secret/u);

  const migrated = migrateVersionOneState(
    versionOneState(paused.pipelineState),
  );
  assert.equal(migrated.validationMigrationPending, true);
  assert.equal(migrated.pendingCommit, null);
  fixture.persistPipelineState(migrated, { pause: paused.pause });
  const resumed = await fixture.run();
  const commitRequests = fixture.calls.worker.filter(
    ({ access }) => access === "local-commit",
  );

  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(resumed.pipelineState.completedCommits.length, 1);
  assert.deepEqual(
    commitRequests.map(({ authorizationId }) => authorizationId),
    ["commit-1", "commit-2"],
  );
});

test("does not renew an unmarked provider rejection", async (t) => {
  const fixture = await createFixture(t, {
    onRoleRun(_role, request) {
      if (request.access === "local-commit") {
        const error = new Error("Provider capacity is unavailable.");
        error.code = "ERR_FAKE_PROVIDER_LIMIT";
        error.recoverable = true;
        error.ambiguous = false;
        throw error;
      }
    },
  });

  const paused = await fixture.run();
  const resumed = await fixture.run();

  assert.equal(paused.pause.reason, "commit_failed");
  assert.equal(paused.pipelineState.pendingCommit.status, "consumed");
  assert.equal(resumed.pause.reason, "commit_failed");
  assert.equal(resumed.pipelineState.pendingCommit.status, "consumed");
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
});

test("retains staged partial effects across interrupted and reconstructed verification without replay", async (t) => {
  let interrupt = true;
  let verifications = 0;
  const fixture = await createFixture(t, {
    async onCommitRun(_request, repository) {
      await repository.stageAll();
      throw Object.assign(new Error("Staged executor failed."), {
        code: "ERR_FAKE_STAGED_FAILURE",
      });
    },
    onCommitVerify() {
      verifications++;
      if (interrupt) {
        interrupt = false;
        throw Object.assign(new Error("Verification interrupted."), {
          code: "ERR_FAKE_COMMIT_VERIFICATION",
        });
      }
    },
  });
  const interrupted = await fixture.run();
  const original = JSON.parse(JSON.stringify(interrupted.pipelineState));
  assert.equal(interrupted.pause.code, "ERR_FAKE_COMMIT_VERIFICATION");
  assert.equal(original.pendingCommit.status, "consumed");
  assert.equal(original.pendingCommit.preEffectRejection, null);
  const calls = fixture.calls.worker.length;
  const probes = { ...fixture.probeCalls };
  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt === 1) interrupt = true;
    fixture.persistPipelineState(
      JSON.parse(JSON.stringify(fixture.currentRun.pipelineState)),
    );
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "commit_failed");
    assert.equal(
      paused.pause.code,
      attempt === 1 ? "ERR_FAKE_COMMIT_VERIFICATION" : "ERR_COMMIT_NOT_CREATED",
    );
    assert.deepEqual(paused.pause.changes, ["index"]);
    assert.deepEqual(
      paused.pipelineState.pendingCommit,
      original.pendingCommit,
    );
    assert.deepEqual(
      paused.pipelineState.repositoryBaseline,
      original.repositoryBaseline,
    );
    assert.deepEqual(paused.pipelineState.completedCommits, []);
    assert.equal(paused.pipelineState.currentStep, 1);
    assert.equal(fixture.calls.worker.length, calls);
    assert.deepEqual(fixture.probeCalls, probes);
  }
  assert.equal(verifications, 4);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
  assert.equal(
    fixture.transitions.some(
      ({ options }) => options?.activity?.kind === "authorization-retired",
    ),
    false,
  );
});

test("observed staging contradicts pre-executor proof and cannot retire authorization", async (t) => {
  const fixture = await createFixture(t, {
    async onRoleRun(_role, request, _count, repository) {
      if (request.access === "local-commit") {
        await repository.stageAll();
        throw authenticationFailure({ commit: true });
      }
    },
  });
  attachAuthentication(fixture);
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "commit_contract_violated");
  assert.equal(paused.pause.code, "ERR_COMMIT_CONTRACT_VIOLATED");
  assert.deepEqual(paused.pause.changes, ["index"]);
  assert.equal(paused.pipelineState.pendingCommit.status, "consumed");
  assert.equal(
    paused.pipelineState.pendingCommit.preEffectRejection.authentication
      .commitExecutor,
    "not_started",
  );
  assert.deepEqual(paused.pipelineState.completedCommits, []);
  const resumed = await fixture.run();
  assert.deepEqual(
    resumed.pipelineState.pendingCommit,
    paused.pipelineState.pendingCommit,
  );
  assert.equal(resumed.pause.reason, "commit_contract_violated");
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
  for (let attempt = 0; attempt < 2; attempt++) {
    const resumed = await fixture.run();
    assert.equal(resumed.pause.reason, "commit_failed");
    assert.deepEqual(resumed.pause.changes, ["index"]);
    assert.deepEqual(resumed.pipelineState.pendingCommit, pending);
    assert.deepEqual(resumed.pipelineState.completedCommits, []);
    assert.equal(
      (
        await executeFile("git", [
          "-C",
          fixture.projectPath,
          "rev-parse",
          "HEAD",
        ])
      ).stdout.trim(),
      pending.authorization.expectedHead,
    );
  }
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
});

test("staged output exhaustion without pre-executor proof keeps the commit-failed disposition", async (t) => {
  const fixture = await createFixture(t, {
    async onCommitRun(_request, repository) {
      await repository.stageAll();
      throw outputExhaustion({ commit: true, proof: false });
    },
  });
  attachOutputExhaustion(fixture);
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "commit_failed");
  assert.deepEqual(paused.pause.changes, ["index"]);
  assert.equal(paused.pipelineState.pendingCommit.preEffectRejection, null);
  const resumed = await fixture.run();
  assert.equal(resumed.pause.reason, "commit_failed");
  assert.deepEqual(
    resumed.pipelineState.pendingCommit,
    paused.pipelineState.pendingCommit,
  );
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
});

test("rejects unsafe unchanged-HEAD effects rather than renewing a pre-effect refusal", async (t) => {
  for (const effect of [
    "stage",
    "changeRefs",
    "changeIdentity",
    "changeRemote",
    "content",
  ]) {
    await t.test(effect, async (t) => {
      const fixture = await createFixture(t, {
        async onRoleRun(_role, request, _count, repository) {
          if (request.access === "local-commit") {
            if (effect === "content")
              await writeFile(
                join(request.cwd, "source.js"),
                "changed again\n",
              );
            else repository[effect]();
            throw Object.assign(new Error("Pre-effect refusal."), {
              code: "ERR_FAKE_LOCAL_COMMIT_POLICY",
              effectStarted: false,
            });
          }
        },
      });
      const paused = await fixture.run();
      assert.equal(paused.pause.reason, "commit_contract_violated");
      assert.equal(paused.pipelineState.pendingCommit.status, "consumed");
      assert.deepEqual(paused.pipelineState.completedCommits, []);
      const resumed = await fixture.run();
      assert.deepEqual(
        resumed.pipelineState.pendingCommit,
        paused.pipelineState.pendingCommit,
      );
      assert.equal(
        fixture.calls.worker.filter(({ access }) => access === "local-commit")
          .length,
        1,
      );
    });
  }
});

test("resumes commit verification without replaying the Worker", async (t) => {
  let verificationUnavailable = true;
  const fixture = await createFixture(t, {
    onCommitVerify() {
      if (verificationUnavailable) {
        verificationUnavailable = false;
        const error = new Error("Git verification was interrupted.");
        error.code = "ERR_FAKE_COMMIT_VERIFICATION";
        throw error;
      }
    },
  });

  const paused = await fixture.run();
  const resumed = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "commit_failed");
  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(resumed.pipelineState.completedCommits.length, 1);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
});

test("verifies a consumed version-5 authorization before validation migration", async (t) => {
  let verificationUnavailable = true;
  const trustedValidation = trustedValidationSnapshot();
  const finalization = finalizationWithTrustedCheck(trustedValidation);
  const requiredChecks = finalization.requiredChecks;
  const fixture = await createFixture(t, {
    trustedValidation,
    modeSettings: { trustedChecks: ["service-check"] },
    worker: [
      clarificationReady(),
      { ...bootstrapReady("Worker"), requiredChecks },
      reconciliationResolved(),
    ],
    reviewer: [{ ...bootstrapReady("Reviewer"), requiredChecks }],
    workWorker: [implementationCompleted(), finalization],
    onTrustedValidation(options) {
      return {
        ...options.bindings,
        status: "PASS",
        commandIdentity: options.commandIdentity,
        exitCode: 0,
        signal: null,
        timedOut: false,
        evidence: ["Fixture trusted check passed."],
      };
    },
    onCommitVerify() {
      if (verificationUnavailable) {
        verificationUnavailable = false;
        const error = new Error("Git verification was interrupted.");
        error.code = "ERR_FAKE_COMMIT_VERIFICATION";
        throw error;
      }
    },
  });
  const paused = await fixture.run({ trustedChecks: ["service-check"] });
  const roleCallCount = Object.values(fixture.calls).flat().length;
  const migratedV5 = migratePlanExecutionStateV5({
    pipelineState: paused.pipelineState,
    pause: paused.pause,
  });
  const legacyV21 = { ...migratedV5 };
  delete legacyV21.finalizationGuidance;
  const migrated = migratePlanExecutionStateV21({
    pipelineState: legacyV21,
  });
  assert.equal(migrated.pendingCommit.status, "consumed");
  assert.equal(migrated.validationMigrationPending, true);
  assert.equal(migrated.finalizationGuidance, null);
  assert.deepEqual(migrated.finalizationResult, migratedV5.finalizationResult);
  fixture.persistPipelineState(migrated, { pause: paused.pause });

  fixture.runtime.trustedValidation.preflight = async () => {
    assert.fail("Consumed commit verification must precede capability checks.");
  };
  const resumed = await fixture.run({ trustedChecks: ["service-check"] });

  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(resumed.pipelineState.validationMigrationPending, false);
  assert.equal(Object.values(fixture.calls).flat().length, roleCallCount);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
});

async function preparedCommitFixture(t) {
  const trustedValidation = trustedValidationSnapshot();
  const finalization = finalizationWithTrustedCheck(trustedValidation);
  const requiredChecks = finalization.requiredChecks;
  const settings = { trustedChecks: ["service-check"] };
  const interruption = new Error(
    "Interrupted after preparing commit authority",
  );
  let interrupt = true;
  const fixture = await createFixture(t, {
    trustedValidation,
    modeSettings: settings,
    worker: [
      clarificationReady(),
      { ...bootstrapReady("Worker"), requiredChecks },
      reconciliationResolved(),
    ],
    reviewer: [{ ...bootstrapReady("Reviewer"), requiredChecks }],
    workWorker: [implementationCompleted(), finalization],
    onTrustedValidation(options) {
      return {
        ...options.bindings,
        status: "PASS",
        commandIdentity: options.commandIdentity,
        exitCode: 0,
        signal: null,
        timedOut: false,
        evidence: ["Fixture trusted check passed."],
      };
    },
    onTransition(run) {
      if (interrupt && run.pipelineState.pendingCommit?.status === "prepared") {
        interrupt = false;
        throw interruption;
      }
    },
  });
  await assert.rejects(
    fixture.run(settings),
    (cause) => cause === interruption,
  );
  const prepared = fixture.currentRun.pipelineState.pendingCommit;
  assert.equal(prepared.status, "prepared");
  return { fixture, settings, prepared };
}

test("prepared commit authority survives an unavailable capability and resumes once", async (t) => {
  const { fixture, settings, prepared } = await preparedCommitFixture(t);
  const calls = Object.values(fixture.calls).flat().length;
  for (const code of [
    "ERR_TRUSTED_VALIDATION_CAPABILITY_UNAVAILABLE",
    "ERR_TRUSTED_VALIDATION_ISOLATION_UNAVAILABLE",
  ]) {
    fixture.runtime.trustedValidation.preflight = async () => {
      throw Object.assign(new Error("Fixture unavailable capability"), {
        code,
      });
    };
    const paused = await fixture.run(settings);
    assert.equal(paused.pause.reason, "environment_blocked");
    assert.equal(paused.pause.resumeState, "COMMIT");
    assert.deepEqual(paused.pipelineState.pendingCommit, prepared);
    assert.deepEqual(paused.pipelineState.completedCommits, []);
    assert.equal(Object.values(fixture.calls).flat().length, calls);
    assert.throws(() =>
      planExecutionPipeline.workflow.validateRun({
        ...paused,
        pause: { ...paused.pause, code: "ERR_UNRELATED_FAILURE" },
      }),
    );
  }
  fixture.runtime.trustedValidation.preflight = async () => {};
  const { inspectRequirements } = fixture.runtime.trustedValidation;
  fixture.runtime.trustedValidation.inspectRequirements = async () => ({
    status: "BLOCKED",
    blockers: [{ command: "Required checks", reason: "unavailable" }],
  });
  const blocked = await fixture.run(settings);
  assert.equal(blocked.pause.reason, "environment_blocked");
  assert.equal(blocked.pause.code, "ERR_REQUIRED_CHECK_CAPABILITY_UNAVAILABLE");
  assert.equal(blocked.pause.resumeState, "COMMIT");
  assert.deepEqual(blocked.pipelineState.pendingCommit, prepared);
  assert.deepEqual(blocked.pipelineState.completedCommits, []);
  assert.equal(Object.values(fixture.calls).flat().length, calls);
  assert.throws(() =>
    planExecutionPipeline.workflow.validateRun({
      ...blocked,
      pause: { ...blocked.pause, code: "ERR_UNRELATED_FAILURE" },
    }),
  );
  fixture.runtime.trustedValidation.inspectRequirements = inspectRequirements;
  const completed = await fixture.run(settings);
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.completedCommits.length, 1);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
});

test("repository drift retires unconsumed commit authority", async (t) => {
  for (const [name, drift, reason, code] of [
    [
      "refs drift",
      (repository) => repository.changeRefs(),
      "unsafe_git_state",
      "ERR_READ_ONLY_REPOSITORY_CHANGED",
    ],
    [
      "external HEAD change",
      (repository) => repository.commit("fix(test): advance external history"),
      "plan_revision_required",
      "ERR_STALE_EXECUTION_PLAN",
    ],
  ]) {
    await t.test(name, async (t) => {
      const { fixture, settings } = await preparedCommitFixture(t);
      const calls = Object.values(fixture.calls).flat().length;
      await drift(fixture.repository);
      const paused = await fixture.run(settings);
      assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(paused.pause.reason, reason);
      assert.equal(paused.pause.code, code);
      assert.equal(paused.pipelineState.pendingCommit, null);
      assert.deepEqual(paused.pipelineState.completedCommits, []);
      assert.equal(Object.values(fixture.calls).flat().length, calls);
      assert.equal(
        fixture.calls.worker.some(({ access }) => access === "local-commit"),
        false,
      );
      assert.doesNotThrow(() =>
        planExecutionPipeline.workflow.validateRun(paused),
      );
    });
  }
});

test("interrupted safety pauses do not inspect capabilities before recovery is authorized", async (t) => {
  const settings = { trustedChecks: ["service-check"] };
  const fixture = await createFixture(t, {
    trustedValidation: trustedValidationSnapshot(),
    modeSettings: settings,
    onRoleRun(_role, _request, _count, repository) {
      repository.changeRefs();
    },
  });
  const paused = await fixture.run(settings);
  assert.equal(paused.pause.reason, "read_only_agent_mutated_repository");
  fixture.repository.changeRefs("fixture-refs");
  fixture.currentRun.activeTurn = { role: "worker", phase: "clarify" };
  fixture.runtime.trustedValidation.preflight = async () => {
    assert.fail("A safety pause must not probe capabilities for new work.");
  };
  const calls = Object.values(fixture.calls).flat().length;
  const result = await fixture.run(settings);
  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, paused.pause.reason);
  assert.equal(Object.values(fixture.calls).flat().length, calls);
});

test("immutable failed execution does not inspect trusted capabilities", async (t) => {
  const failure = new Error("Fixture provider failure");
  const fixture = await createFixture(t, {
    trustedValidation: trustedValidationSnapshot(),
    modeSettings: { trustedChecks: ["service-check"] },
    onRoleRun() {
      throw failure;
    },
  });
  await assert.rejects(
    fixture.run({ trustedChecks: ["service-check"] }),
    (cause) => cause === failure,
  );
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  fixture.currentRun.activeTurn = { role: "worker", phase: "clarify" };
  fixture.runtime.trustedValidation.preflight = async () => {
    assert.fail("Immutable terminal reads must not probe capabilities.");
  };
  const calls = Object.values(fixture.calls).flat().length;
  const result = await fixture.run({ trustedChecks: ["service-check"] });
  assert.equal(result.pipelineState.workflowState, "FAILED");
  assert.equal(Object.values(fixture.calls).flat().length, calls);
});

test("never replays a consumed authorization when no commit was created", async (t) => {
  const fixture = await createFixture(t, {
    onCommitRun() {
      const error = new Error("Commit process was interrupted.");
      error.code = "ERR_FAKE_LOCAL_COMMIT_INTERRUPTED";
      error.ambiguous = true;
      throw error;
    },
  });

  const paused = await fixture.run();
  const migrated = migrateVersionOneState(
    versionOneState(paused.pipelineState),
  );
  assert.equal(migrated.validationMigrationPending, true);
  assert.equal(migrated.pendingCommit.status, "consumed");
  assert.equal(migrated.pendingCommit.preEffectRejection, null);
  fixture.persistPipelineState(migrated, { pause: paused.pause });
  const resumed = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "commit_failed");
  assert.equal(paused.pipelineState.pendingCommit.status, "consumed");
  assert.equal(resumed.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(resumed.pause.reason, "commit_failed");
  assert.ok(resumed.revision > paused.revision);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
});

test("pauses without rewriting a commit that violates its authorization", async (t) => {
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
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "commit_contract_violated");
  assert.ok(result.pause.changes.includes("co-author"));
  assert.deepEqual(result.pipelineState.completedCommits, []);
  assert.equal(result.pipelineState.pendingCommit.status, "consumed");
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

test("invalidates work when the Reviewer mutates the repository", async (t) => {
  const fixture = await createFixture(t, {
    async onRoleRun(role, request) {
      if (
        role === "reviewer" &&
        request.prompt.includes("Review the changes")
      ) {
        await writeFile(join(request.cwd, "source.js"), "reviewer mutation\n");
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "read_only_agent_mutated_repository");
  assert.equal(result.pipelineState.currentStep, null);
});

test("requires Reviewer acceptance for planned validation-infrastructure changes", async (t) => {
  const infrastructurePath = "package.json";
  const accepted = await createFixture(t, {
    onRoleRun: async (role, request) => {
      if (
        role === "worker" &&
        request.prompt.includes("Implement the changes")
      ) {
        await writeFile(
          join(request.cwd, infrastructurePath),
          '{"scripts":{"test":"node --test --test-reporter=spec"}}\n',
        );
      }
    },
    workReviewer: [terminalConfirmation(reviewApproved("ACCEPTED"))],
  });
  const completed = await accepted.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(
    completed.pipelineState.reviewResult.validationChange,
    "ACCEPTED",
  );
  const reviewPrompt = accepted.calls.reviewer.find(({ prompt }) =>
    prompt.includes("Confirm the finalized changes"),
  ).prompt;
  assert.match(
    reviewPrompt,
    /Established validation tuple:[\s\S]*Candidate validation tuple and finalization evidence:/u,
  );
  assert.match(
    reviewPrompt,
    /"validationInfrastructureFingerprint": "[a-f0-9]{64}"/u,
  );

  const rejected = await createFixture(t, {
    onRoleRun: async (role, request) => {
      if (
        role === "worker" &&
        request.prompt.includes("Implement the changes")
      ) {
        await writeFile(
          join(request.cwd, infrastructurePath),
          '{"scripts":{"test":"true"}}\n',
        );
      }
    },
    workReviewer: [
      terminalConfirmation(reviewApproved()),
      terminalConfirmation(reviewApproved()),
    ],
  });
  const paused = await rejected.run();
  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "confirmation_output_invalid");
  assert.deepEqual(paused.pause.evidence, [
    "Reviewer field validationChange violated matches-finalization-change.",
  ]);
});

for (const [proof, effect] of [
  [true, "possible"],
  [false, "possible"],
  [false, "none"],
]) {
  test(`output-exhausted commit (${effect}) ${proof ? "retires proven unused authorization" : "retains unproven authorization for verification only"}`, async (t) => {
    let reject = true;
    let interruptProofPublication = proof;
    let interruptVerification = proof;
    let interruptPausePublication = proof;
    const fixture = await createFixture(t, {
      onTransition(_run, patch) {
        if (
          interruptProofPublication &&
          patch.pipelineState.pendingCommit?.preEffectRejection
            ?.outputExhaustion !== undefined
        ) {
          interruptProofPublication = false;
          throw Object.assign(new Error("Proof publication interrupted"), {
            code: "ERR_FAKE_PROOF_PUBLICATION",
          });
        }
        if (
          interruptPausePublication &&
          patch.pause?.reason === "output_exhausted" &&
          patch.pipelineState.pendingCommit === null
        ) {
          interruptPausePublication = false;
          throw Object.assign(new Error("Pause publication interrupted"), {
            code: "ERR_FAKE_PAUSE_PUBLICATION",
          });
        }
      },
      onCommitVerify() {
        if (interruptVerification) {
          interruptVerification = false;
          throw Object.assign(new Error("Interrupted verification"), {
            code: "ERR_FAKE_COMMIT_VERIFICATION",
          });
        }
      },
      onRoleRun(_role, request) {
        if (request.access === "local-commit" && reject) {
          reject = false;
          throw outputExhaustion({ commit: true, proof, effect });
        }
      },
    });
    attachOutputExhaustion(fixture);
    let first;
    if (proof) {
      await assert.rejects(fixture.run(), {
        code: "ERR_FAKE_PROOF_PUBLICATION",
      });
      first = fixture.currentRun;
    } else {
      first = await fixture.run();
    }
    assert.equal(
      fixture.calls.worker.filter(({ access }) => access === "local-commit")
        .length,
      1,
    );
    assert.equal(first.pipelineState.pendingCommit.status, "consumed");
    if (proof) {
      const pending = first.pipelineState.pendingCommit;
      assert.deepEqual(pending.preEffectRejection.outputExhaustion, {
        disposition: "output_exhausted",
        commitExecutor: "not_started",
      });
      const invalid = structuredClone(first);
      invalid.pipelineState.pendingCommit.preEffectRejection.outputExhaustion.commitExecutor =
        "started";
      assert.throws(() => planExecutionPipeline.workflow.validateRun(invalid));
      const verificationPaused = await fixture.run();
      assert.equal(verificationPaused.pause.reason, "commit_failed");
      assert.deepEqual(
        verificationPaused.pipelineState.pendingCommit.preEffectRejection,
        pending.preEffectRejection,
      );
      await assert.rejects(fixture.run(), {
        code: "ERR_FAKE_PAUSE_PUBLICATION",
      });
      const paused = fixture.currentRun;
      assert.equal(paused.pause.reason, "output_exhausted");
      assert.equal(paused.pause.checkpoint, "commit:1");
      assert.equal(paused.pipelineState.pendingCommit, null);
      const completed = await fixture.run();
      assert.equal(completed.pipelineState.workflowState, "DONE");
      assert.deepEqual(
        fixture.calls.worker
          .filter(({ access }) => access === "local-commit")
          .map(({ authorizationId }) => authorizationId),
        ["commit-1", "commit-2"],
      );
    } else {
      assert.equal(first.pause.reason, "output_exhausted");
      assert.equal(first.pipelineState.pendingCommit.preEffectRejection, null);
      const second = await fixture.run();
      assert.equal(second.pipelineState.pendingCommit.status, "consumed");
      assert.deepEqual(
        second.pipelineState.pendingCommit.authorization,
        first.pipelineState.pendingCommit.authorization,
      );
      assert.equal(
        fixture.calls.worker.filter(({ access }) => access === "local-commit")
          .length,
        1,
      );
    }
  });
}
