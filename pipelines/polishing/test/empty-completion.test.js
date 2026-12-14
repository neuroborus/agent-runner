import assert from "node:assert/strict";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { createRunner, createRunStore, main } from "../../../src/index.js";
import { createMcpControlPlane } from "../../../src/mcp/index.js";

import { polishingPipeline, migratePolishingStateV27 } from "../src/index.js";
import {
  assertCompletionTransition,
  assertRun,
  COMPLETION_STATE_FIELDS,
} from "../src/workflow-contract.js";
import {
  bootstrapReady,
  candidateApproved,
  candidateClean,
  checkAndFix,
  clarificationReady,
  cleanConfirmation,
  createFixture,
  createRealStoreFixture,
  finalizationBlocked,
  finalizationPassed,
  hash,
  polishingCompleted,
  reconciliationResolved,
  reviewApproved,
} from "./support/index.js";

function noChangeProof(
  fixture,
  {
    verify = async () => null,
    staged = false,
    baseline = { kind: "file", sha256: hash("original index") },
  } = {},
) {
  const { git } = fixture.runtime;
  fixture.runtime.git = {
    ...git,
    async preflight(options) {
      return { ...(await git.preflight(options)), indexByteBaseline: baseline };
    },
    async observePolishingAcceptance({ expected, indexBaseline }) {
      assert.deepEqual(indexBaseline, baseline);
      return {
        status: "empty",
        contentFingerprint: expected.contentFingerprint,
        hasPreexistingStagedEntries: staged,
        verify,
      };
    },
    inspectPolishingHandoff: () =>
      assert.fail("Empty completion must skip HANDOFF."),
    stagePolishingHandoff: () =>
      assert.fail("Empty completion must not stage."),
  };
  return baseline;
}

for (const mode of ["independent", "combined", "lazy"]) {
  test(`empty formatter result completes from terminal confirmation in ${mode}`, async (t) => {
    const fixture = await createFixture(t, {
      mode,
      worker: [
        clarificationReady(),
        bootstrapReady("Worker"),
        ...(mode === "lazy" ? [] : [reconciliationResolved()]),
        polishingCompleted(),
        ...(mode === "independent" ? [] : [checkAndFix(), candidateClean()]),
        finalizationPassed(),
        ...(mode === "lazy" ? [cleanConfirmation()] : []),
      ],
      async onRoleRun(role, _request, _turn, { projectPath }) {
        if (
          role === "worker" &&
          fixture.currentRun.activeTurn.phase === "finalize"
        )
          await rm(join(projectPath, "change.txt"), { force: true });
      },
    });
    const indexByteBaseline = noChangeProof(fixture, {
      staged: mode === "lazy",
    });
    const run = await fixture.run();
    assert.equal(run.pipelineState.workflowState, "DONE");
    assert.equal(run.pipelineState.priorStaging, null);
    assert.deepEqual(run.pipelineState.noChangeCompletion, {
      indexByteBaseline,
      indexFingerprint: run.pipelineState.repositoryBaseline.indexFingerprint,
      head: run.pipelineState.repositoryBaseline.head,
      finalizedFingerprint: run.pipelineState.finalizedFingerprint,
      reviewedFingerprint: run.pipelineState.reviewedFingerprint,
      hasPreexistingStagedEntries: mode === "lazy",
    });
    assert.equal(
      polishingPipeline.projections.status(run).completionDisposition,
      "no_change",
    );
    assert.equal(
      fixture.transitions.some(
        ({ patch }) => patch.pipelineState?.workflowState === "HANDOFF",
      ),
      false,
    );
    assert.doesNotThrow(() => assertRun(run));
    assert.throws(
      () =>
        assertRun({
          ...run,
          pipelineState: { ...run.pipelineState, priorStaging: "possible" },
        }),
      /completion state/u,
    );
  });
}

for (const appended of [false, true]) {
  test(`empty completion interruption ${appended ? "after" : "before"} append reopens the durable checkpoint`, async (t) => {
    const fixture = await createRealStoreFixture(t, {
      reviewer: [
        bootstrapReady("Reviewer"),
        candidateApproved(),
        reviewApproved(),
        reviewApproved(),
      ],
    });
    noChangeProof(fixture);
    const interruption = new Error("Injected journal acknowledgement loss.");
    const transition = fixture.runtime.transition;
    fixture.runtime.transition = async (patch, options) => {
      if (!patch.pipelineState?.noChangeCompletion)
        return transition(patch, options);
      if (!appended) {
        return transition(patch, {
          ...options,
          async beforeAppend() {
            await options.beforeAppend();
            throw interruption;
          },
        });
      }
      await transition(patch, options);
      throw interruption;
    };
    await assert.rejects(fixture.run(), (cause) => cause === interruption);
    const reopened = await fixture.recover();
    assert.equal(
      reopened.pipelineState.workflowState,
      appended ? "DONE" : "CONFIRM",
    );
    assert.equal(reopened.activeTurn, null);
    const confirmations = fixture.calls.reviewer.length;
    const complete = await fixture.run();
    assert.equal(complete.pipelineState.workflowState, "DONE");
    assert.equal(
      fixture.calls.reviewer.length,
      confirmations + Number(!appended),
    );
    if (appended) assert.equal(complete.revision, reopened.revision);
    else assert.ok(complete.revision > reopened.revision);
  });
}

test("cold replay rejects a no-change receipt without finalization Git mode evidence", async (t) => {
  const fixture = await createRealStoreFixture(t);
  noChangeProof(fixture);
  const complete = await fixture.run();
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const { events } = await store.loadRunHistory(complete.runId);
  const forged = structuredClone(events);
  for (const { state } of forged) {
    if (state.pipelineState.finalizationResult !== null)
      delete state.pipelineState.finalizationResult.gitModeFingerprint;
  }
  const terminal = forged.at(-1).state;
  assert.throws(() => assertRun(terminal), /completion state/u);
  await writeFile(
    join(fixture.directoryPath, "events.jsonl"),
    `${forged.map((event) => JSON.stringify(event)).join("\n")}\n`,
  );
  await writeFile(
    join(fixture.directoryPath, "state.json"),
    `${JSON.stringify(terminal)}\n`,
  );
  const reopened = createRunStore({ stateRoot: fixture.stateRoot });
  await assert.rejects(reopened.loadRun(complete.runId), {
    code: "ERR_INVALID_RUN_STATE",
  });
});

test("v27 completion and rediscovery retain possible staging under v28", () => {
  for (const [checkpoint, polishStarted, expected] of [
    ["BOOTSTRAP", false, null],
    ["BOOTSTRAP", true, "possible"],
    ["HANDOFF", true, "possible"],
    ["DONE", true, "possible"],
  ]) {
    const legacy = {
      pipelineStateVersion: 27,
      pipelineState: {
        workflowState: "WAITING_FOR_USER",
        preflightComplete: true,
        polishStarted,
      },
      pause: {
        operatorResume: {
          workflowState: "WAITING_FOR_USER",
          pause: { resumeState: checkpoint },
        },
      },
    };
    const migrated = migratePolishingStateV27(legacy);
    assert.equal(migrated.priorStaging, expected);
    assert.equal(migrated.indexByteBaseline, null);
    assert.equal(migrated.noChangeCompletion, null);
    for (const field of COMPLETION_STATE_FIELDS) {
      assert.throws(
        () =>
          migratePolishingStateV27({
            ...legacy,
            pipelineState: { ...legacy.pipelineState, [field]: null },
          }),
        /cannot own/u,
      );
    }
    const before = {
      ...legacy,
      pipelineStateVersion: 28,
      pipelineState: migrated,
    };
    if (expected !== null)
      assert.throws(
        () =>
          assertCompletionTransition(before, {
            ...before,
            pipelineState: { ...migrated, priorStaging: null },
          }),
        /provenance changed/u,
      );
  }
});

test("an accepted stop wins ahead of the no-change append on a reopened store", async (t) => {
  const fixture = await createRealStoreFixture(t);
  noChangeProof(fixture);
  const transition = fixture.runtime.transition;
  fixture.runtime.transition = async (patch, options) => {
    if (patch.pipelineState?.noChangeCompletion) {
      const store = createRunStore({ stateRoot: fixture.stateRoot });
      const { runId, revision } = fixture.currentRun;
      await store.requestOperatorStop({
        runId,
        expectedRevision: revision,
        kind: "pause_requested",
        idempotencyKey: "empty-completion-stop",
      });
    }
    return transition(patch, options);
  };

  await assert.rejects(fixture.run(), {
    code: "ERR_STOP_RECONCILIATION_REQUIRED",
  });
  const reopened = createRunStore({ stateRoot: fixture.stateRoot });
  const saved = await reopened.loadRun(fixture.currentRun.runId);
  assert.equal(saved.pipelineState.workflowState, "CONFIRM");
  assert.equal(saved.pipelineState.noChangeCompletion, null);
  assert.equal(saved.stopRequest.kind, "pause_requested");
});

test("CLI and MCP project the guarded completion and retained staged entries", async (t) => {
  const fixture = await createRealStoreFixture(t);
  noChangeProof(fixture, {
    staged: true,
    baseline: { kind: "absent", sha256: null },
  });
  const completed = await fixture.run();
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const runner = createRunner({ runStore: store });
  const control = createMcpControlPlane({ runner, runStore: store });
  const runId = completed.runId;
  const status = await control.runStatus({ runId });
  const wait = await control.runWait({
    runId,
    cursor: completed.revision,
    timeoutMs: 0,
  });
  const activity = await control.runActivity({
    runId,
    cursor: completed.revision - 1,
    limit: 1,
  });
  for (const projection of [status, wait, activity]) {
    assert.equal(projection.completionDisposition, "no_change");
    assert.equal(projection.hasPreexistingStagedEntries, true);
  }
  let output = "";
  assert.equal(
    await main(["status", "--run", runId], {
      runner,
      stdout: {
        write: (chunk) => {
          output += chunk;
        },
      },
      stderr: { write: (chunk) => assert.fail(chunk) },
    }),
    0,
  );
  assert.match(output, /Polishing completion: no_change/u);
  assert.match(
    output,
    /Pre-existing cached differences remain outside this run’s acceptance/u,
  );
});

test("a v27 checkpoint migrates and replays its v28 shape from a fresh store", async (t) => {
  const fixture = await createFixture(t);
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const state = structuredClone(fixture.currentRun.pipelineState);
  for (const field of COMPLETION_STATE_FIELDS) delete state[field];
  const { state: legacy, lease } = await store.createRun({
    pipelineId: "polishing",
    pipelineStateVersion: 27,
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    roles: fixture.currentRun.roles,
    pipelineState: state,
  });
  const migrated = await store.migrateRun(
    lease,
    {
      pipelineStateVersion: 28,
      pipelineState: migratePolishingStateV27(legacy),
    },
    {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Migrated.",
      },
    },
  );
  await lease.release();
  const reopened = createRunStore({ stateRoot: fixture.stateRoot });
  assert.deepEqual(await reopened.loadRun(legacy.runId), migrated);
});

test("late validation drift invalidates finalization even when approval adds a work report", async (t) => {
  const infrastructure = "LOCAL_ARTIFACTS/validation.txt";
  const passing = {
    ...finalizationPassed(),
    validationInfrastructure: [
      ...finalizationPassed().validationInfrastructure,
      infrastructure,
    ],
  };
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      passing,
      finalizationBlocked(
        "Wait for a replacement finalization.",
        "Fixture stops here.",
      ),
    ],
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      reviewApproved("ACCEPTED"),
    ],
    async prepareProject(root) {
      await mkdir(join(root, "LOCAL_ARTIFACTS"));
      await writeFile(join(root, infrastructure), "validation input\n");
    },
  });
  const drift = { reason: "validation" };
  noChangeProof(fixture, { verify: async () => drift });

  const run = await fixture.run();

  assert.equal(run.pause.reason, "environment_blocked");
  assert.equal(run.pipelineState.noChangeCompletion, null);
  assert.equal(run.pipelineState.finalizationResult, null);
  assert.ok(
    fixture.transitions.some(
      ({ patch }) =>
        patch.pipelineState?.noChangeCompletion &&
        patch.pipelineState.workReports.some(
          (entry) => entry.phase === "CONFIRM",
        ),
    ),
  );
  assert.ok(
    fixture.transitions.some(
      ({ options }) => options?.activity?.kind === "invalidated",
    ),
  );
});

test("CLI and MCP describe legacy staged whitespace without guessing who wrote the index", async (t) => {
  const fixture = await createRealStoreFixture(t);
  fixture.runtime.git.inspectPolishingHandoff = async () => {
    throw Object.assign(new Error("Legacy staged whitespace."), {
      code: "ERR_POLISHING_HANDOFF_WHITESPACE",
    });
  };
  const failed = await fixture.run();
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const runner = createRunner({ runStore: store });
  const control = createMcpControlPlane({ runner, runStore: store });
  const runId = failed.runId;

  const status = await control.runStatus({ runId });
  assert.equal(status.pause.reason, "handoff_whitespace_rejected");
  assert.deepEqual(status.pause.evidence, [
    "Index effect: verified staged content is retained. The original index comparison is unavailable.",
  ]);
  let output = "";
  assert.equal(
    await main(["status", "--run", runId], {
      runner,
      stdout: {
        write: (chunk) => {
          output += chunk;
        },
      },
      stderr: { write: (chunk) => assert.fail(chunk) },
    }),
    0,
  );
  assert.ok(output.includes(status.pause.evidence[0]));
});

test("an unsupported first validation binding retains passing finalization evidence", async (t) => {
  const infrastructure = "LOCAL_ARTIFACTS/validation.txt";
  const bootstrap = (role) => ({
    ...bootstrapReady(role),
    validationInfrastructure: [
      ...bootstrapReady(role).validationInfrastructure,
      infrastructure,
    ],
  });
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      bootstrap("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      {
        ...finalizationPassed(),
        validationInfrastructure: bootstrap("Worker").validationInfrastructure,
      },
    ],
    reviewer: [bootstrap("Reviewer"), candidateApproved(), reviewApproved()],
    async prepareProject(root) {
      await mkdir(join(root, "LOCAL_ARTIFACTS"));
      await writeFile(
        join(root, infrastructure),
        "unchanged validation input\n",
      );
    },
  });
  const { git } = fixture.runtime;
  git.observePolishingAcceptance = async ({ expected, discover }) => {
    const result = await discover(git, () => ({
      async bind(path) {
        if (path === join(fixture.projectPath, infrastructure)) {
          throw Object.assign(
            new Error("Fixture exceeds the proof binding limit."),
            {
              code: "ERR_POLISHING_COMPLETION_PROOF_UNAVAILABLE",
            },
          );
        }
      },
      verify: async () => true,
    }));
    assert.deepEqual(result, { unavailable: true });
    return {
      status: "unavailable",
      contentFingerprint: expected.contentFingerprint,
    };
  };

  const run = await fixture.run();

  assert.equal(run.pause.reason, "completion_proof_unavailable");
  assert.equal(run.pipelineState.finalizationResult.status, "PASS");
  assert.equal(run.pipelineState.noChangeCompletion, null);
  assert.ok(
    !fixture.transitions.some(
      ({ options }) => options?.activity?.kind === "invalidated",
    ),
  );
});
