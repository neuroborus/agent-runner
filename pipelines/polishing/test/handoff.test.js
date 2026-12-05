import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { getPipeline } from "../../../src/index.js";
import { polishingPipeline } from "../src/index.js";
import { CHECK_AND_FIX_SCHEMA } from "../src/schemas.js";
import { runPolishing } from "../src/workflow.js";
import {
  SOURCE_SESSION,
  bootstrapReady,
  candidateApproved,
  candidateClean,
  checkAndFix,
  clarificationReady,
  cleanConfirmation,
  createFixture,
  finalizationPassed,
  hash,
  polishingCompleted,
  reconciliationResolved,
  reconsideration,
  resolution,
  reviewApproved,
  reviewFindings,
} from "./support/index.js";

const POLISH_PROMPT = /Polish the existing local/u;

function injectSnapshotDrift(fixture, ...fields) {
  const git = fixture.runtime.git;
  const snapshot = git.snapshot;
  const changes = Object.fromEntries(
    fields.map((field) => [field, hash(`drifted-${field}`)]),
  );
  let drifted = false;
  git.snapshot = async (...args) => {
    const observed = await snapshot(...args);
    return drifted ? { ...observed, ...changes } : observed;
  };
  return () => {
    drifted = true;
  };
}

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

test("unavailable completion proof prevents HANDOFF and staging", async (t) => {
  const fixture = await createFixture(t);
  const git = fixture.runtime.git;
  git.observePolishingAcceptance = async ({ expected }) => ({
    status: "unavailable",
    contentFingerprint: expected.contentFingerprint,
  });
  git.stagePolishingHandoff = () =>
    assert.fail("Unavailable proof must prevent staging.");

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "FAILED");
  assert.deepEqual(result.pause, {
    reason: "completion_proof_unavailable",
    code: "ERR_POLISHING_COMPLETION_PROOF_UNAVAILABLE",
  });
  assert.equal(result.pipelineState.priorStaging, null);
  assert.ok(
    !fixture.transitions.some(
      ({ patch }) => patch.pipelineState?.workflowState === "HANDOFF",
    ),
  );
});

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
      staged.push(options);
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
    const {
      candidateReviewedFingerprint,
      finalizedFingerprint,
      reviewedFingerprint,
    } = completed.pipelineState;
    assert.equal(candidateReviewedFingerprint, finalizedFingerprint);
    assert.equal(reviewedFingerprint, finalizedFingerprint);
    assert.equal(after.contentFingerprint, finalizedFingerprint);
    assert.equal((await fixture.run()).pipelineState.workflowState, "DONE");
    assert.equal(staged.length, 1);
    assert.equal(staged[0].finalizedFingerprint, finalizedFingerprint);
    assert.equal(staged[0].reviewedFingerprint, reviewedFingerprint);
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
  const fixture = await createFixture(t, {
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
  const before = await fixture.runtime.git.snapshot();

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.settings.mode, "lazy");
  assert.equal(result.pipelineState.lazySourceForkConsumed, true);
  assert.equal(
    result.pipelineState.candidateConfirmationFingerprint,
    before.contentFingerprint,
  );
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
  const after = result.pipelineState.repositoryBaseline;
  assert.equal(after.head, before.head);
  assert.equal(
    after.contentFingerprint,
    result.pipelineState.finalizedFingerprint,
  );
  assert.notEqual(after.indexFingerprint, before.indexFingerprint);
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

for (const [name, fields, expectedReason] of [
  ["refs", ["refsFingerprint"], "unexpected_git_ref_change"],
  ["HEAD and index", ["head", "indexFingerprint"], "unexpected_git_ref_change"],
  [
    "remotes",
    ["remoteConfigurationFingerprint"],
    "unexpected_remote_configuration_change",
  ],
  ["identity", ["identityFingerprint"], "unexpected_git_identity_change"],
  ["index", ["indexFingerprint"], "unexpected_git_index_change"],
]) {
  test(`rejects writable Worker ${name} mutations`, async (t) => {
    const fixture = await createFixture(t, {
      onRoleRun(role, request) {
        if (role === "worker" && POLISH_PROMPT.test(request.prompt)) drift();
      },
    });
    const drift = injectSnapshotDrift(fixture, ...fields);

    const result = await fixture.run();

    assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(result.pause.reason, expectedReason);
  });
}
