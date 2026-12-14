import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { RUN_STATE_SCHEMA_VERSION } from "../../../src/state/index.js";
import {
  createRunStore,
  migratePipelineState,
} from "../../../src/pipeline-registry.js";
import { preparePipelineMigration } from "../../../src/runner/migration.js";
import {
  candidateGatePassed,
  clearedCandidateAndTerminalGate,
} from "../src/gate-evidence.js";
import { findingOverrideApplies } from "../src/replacement-findings.js";
import {
  migratePlanExecutionStateV13,
  planExecutionPipeline,
} from "../src/index.js";
import {
  FINALIZATION_SCHEMA,
  PLAN_COMPATIBILITY_SCHEMA,
} from "../src/schemas.js";
import { appendCheckpointFingerprint } from "../src/workflow-contract.js";
import {
  EXPANDED,
  assertConsumedLegacyCommitSettles,
  compatibilityReady,
  createLegacyRecoveryFixture,
  createRealGitFixture,
  finalized,
  implementationCompleted,
  implementationProductDecision,
  recoveryFixture,
  rejected,
  removeUnchangedEvents,
} from "./support/index.js";

function calls(fixture, schema) {
  return Object.values(fixture.calls)
    .flat()
    .filter((request) => request.schema === schema);
}

test("legacy confirmation proof crosses authentic persisted migration history", async (t) => {
  const fixture = await createLegacyRecoveryFixture(t, {
    format: true,
    pendingCorrection: false,
    steps: 1,
  });
  await fixture.rewrite(({ events }) => {
    const accepted = events.findIndex(
      ({ activity }) =>
        activity?.phase === "clean-confirm" && activity.kind === "clean",
    );
    // A migration marks old context provisional; it cannot synthesize a review.
    for (const event of events) {
      event.state.runtimeCompatibility.runnerVersion = 1;
      delete event.state.pipelineState.pendingClarificationAppend;
      delete event.state.pipelineState.clarificationRoot;
      delete event.state.pipelineState.validationMigrationDisagreement;
      event.state.pipelineState.planContextVersion = 0;
      event.state.pipelineState.stepImplementation = null;
      event.state.pipelineState.implementationEvidenceLegacy = true;
    }
    const migration = structuredClone(events[accepted]);
    delete migration.state.pipelineState.finalizationGuidance;
    migration.state.pipelineStateVersion = 21;
    migration.activity = {
      actor: "runner",
      phase: "runtime",
      kind: "migrated",
      message: "Migrated fixture state.",
    };
    for (const event of events.slice(0, accepted + 1)) {
      event.state.pipelineStateVersion = 14;
      delete event.state.pipelineState.finalizationRecovery;
      delete event.state.pipelineState.finalizationGuidance;
    }
    for (const event of events.slice(accepted + 1)) {
      event.state.pipelineStateVersion = 21;
      delete event.state.pipelineState.finalizationGuidance;
    }
    events.splice(accepted + 1, 0, migration);
    events.forEach((event, index) => {
      event.revision = index + 1;
      event.state.revision = index + 1;
    });
    removeUnchangedEvents(events);
  });
  assert.deepEqual(await fixture.recoveryAction(), [
    { type: "resume", action: null },
  ]);
  await fixture.rewrite(({ events }) => {
    events.find(
      ({ activity }) => activity?.kind === "migrated",
    ).state.counters.fixRounds += 1;
  });
  assert.deepEqual(await fixture.recoveryAction(), []);
  await fixture.rewrite(({ events }) => {
    events.find(
      ({ activity }) => activity?.kind === "migrated",
    ).state.counters.fixRounds -= 1;
  });
  assert.equal(
    (await fixture.openRunner().resume({ runId: fixture.runId })).run
      .pipelineState.workflowState,
    "DONE",
  );

  const unproven = structuredClone(fixture.failed);
  unproven.pipelineStateVersion = 13;
  for (const field of [
    "pendingClarificationAppend",
    "clarificationRoot",
    "candidateReviewResult",
    "candidateReviewedFingerprint",
    "candidateConfirmationFingerprint",
    "candidateMigrationPending",
    "confirmationCorrection",
    "pendingConfirmationCorrection",
    "finalizationRecovery",
    "validationMigrationDisagreement",
  ])
    delete unproven.pipelineState[field];
  unproven.revision = 1;
  unproven.updatedAt = unproven.createdAt;
  const projected = {
    ...unproven,
    pipelineStateVersion: 21,
    pipelineState: {
      ...migratePlanExecutionStateV13(unproven),
      finalizationRecovery: {
        attempts: 0,
        additionalAttempts: 0,
        required: false,
        pending: false,
        feedback: null,
      },
    },
  };
  assert.equal(
    projected.pipelineState.candidateReviewResult.status,
    "APPROVED",
  );
  await planExecutionPipeline.prepareRecovery(projected, {
    run: unproven,
    events: [
      {
        runId: unproven.runId,
        revision: 1,
        state: unproven,
        activity: null,
      },
    ],
  });
  assert.throws(() =>
    planExecutionPipeline.validateResumeAction(projected, null),
  );
});

test("independent consumed legacy commit settles before evidence discovery for the next step", (t) =>
  assertConsumedLegacyCommitSettles(t, "independent", createRealGitFixture));

async function migratePartialEvidenceOverride(
  t,
  before,
  after,
  findings,
  { pending, predecessorVersion = 49, retainCandidate = false } = {},
) {
  const stateRoot = await mkdtemp(join(tmpdir(), "legacy-evidence-"));
  t.after(() => rm(stateRoot, { recursive: true, force: true }));
  const open = () => createRunStore({ stateRoot });
  const store = open();
  const { directoryPath, lease, state } = await store.createRun({
    runId: before.runId,
    pipelineId: before.pipelineId,
    pipelineStateVersion: predecessorVersion,
    projectPath: before.projectPath,
    taskPath: before.taskPath,
    roles: before.roles,
    hashes: before.hashes,
    counters: before.counters,
    childSessions: (pending ?? before).sessionLineage.children,
    pipelineState: {
      ...before.pipelineState,
      workflowState: "FINALIZE",
      previousFindings: findings,
    },
  });
  t.after(() => lease.release().catch(() => {}));
  const statePath = join(directoryPath, "state.json");
  const eventsPath = join(directoryPath, "events.jsonl");
  const envelope = predecessorVersion === 46 ? 31 : 33;
  const predecessor = {
    ...state,
    schemaVersion: envelope,
    runtimeCompatibility: {
      ...state.runtimeCompatibility,
      runStateVersion: envelope,
    },
  };
  const first = {
    ...JSON.parse(await readFile(eventsPath, "utf8")),
    schemaVersion: envelope,
    state: predecessor,
  };
  await writeFile(eventsPath, `${JSON.stringify(first)}\n`);
  await writeFile(statePath, JSON.stringify(predecessor));

  await store.transitionRun(lease, {
    pipelineState: { ...before.pipelineState, previousFindings: findings },
    pause: before.pause,
  });
  let overridden = await store.transitionRun(
    lease,
    {
      pipelineState: {
        ...after.pipelineState,
        previousFindings: findings,
        findingOverrides: after.pipelineState.findingOverrides.map(
          ({ findingId, fingerprint }) => ({ findingId, fingerprint }),
        ),
      },
      pause: after.pause,
    },
    {
      activity: {
        actor: "runner",
        phase: "finalization",
        kind: "finding-overridden",
        message: "Finalization finding R1 explicitly overridden.",
      },
    },
  );
  if (retainCandidate) {
    // A subsequent predecessor review used the same ID-bound grant as the
    // terminal path. Preserve the accepted result across migration.
    const { pipelineState } = overridden;
    overridden = await store.transitionRun(lease, {
      pipelineState: {
        ...pipelineState,
        candidateReviewResult: {
          ...pipelineState.candidateReviewResult,
          status: "FINDINGS",
          findingIds: ["R1"],
        },
      },
    });
    const historical = preparePipelineMigration(
      overridden,
      planExecutionPipeline,
    );
    assert.equal(candidateGatePassed(historical.pipelineState), true);
  }
  if (pending !== undefined) {
    const pipelineState = {
      ...pending.pipelineState,
      previousFindings: findings,
      findingOverrides: overridden.pipelineState.findingOverrides,
    };
    const append = pipelineState.pendingClarificationAppend;
    if (append !== null) {
      pipelineState.pendingClarificationAppend = {
        ...append,
        checkpoint: {
          ...append.checkpoint,
          fingerprint: appendCheckpointFingerprint(
            {
              ...overridden,
              hashes: pending.hashes,
              counters: pending.counters,
              pipelineState,
            },
            append.checkpoint.workflowState,
          ),
        },
      };
    }
    await store.transitionRun(lease, {
      pipelineState,
      pause: pending.pause,
      hashes: pending.hashes,
      counters: pending.counters,
    });
  }
  await lease.release();

  if (predecessorVersion === 46) {
    // Reproduce the historical identity migration before the new reader opens
    // the journal. Keep the override disposition at its original version.
    const saved = {
      ...overridden,
      revision: overridden.revision + 1,
      pipelineStateVersion: 47,
      pipelineState: migratePipelineState(overridden, 47),
    };
    const event = {
      schemaVersion: envelope,
      revision: saved.revision,
      runId: saved.runId,
      recordedAt: saved.updatedAt,
      state: saved,
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Upgrade execution state.",
      },
    };
    const prefix = await readFile(eventsPath, "utf8");
    await writeFile(eventsPath, prefix + JSON.stringify(event) + "\n");
    await writeFile(statePath, JSON.stringify(saved));
  }

  const cold = open();
  const saved = await cold.loadRun(state.runId);
  assert.equal(saved.schemaVersion, envelope);
  assert.equal(saved.pipelineStateVersion, predecessorVersion === 46 ? 47 : 49);
  const compatible = preparePipelineMigration(saved, planExecutionPipeline);
  assert.equal(
    compatible.pipelineState.findingOverrides[0].findingFingerprint,
    undefined,
  );
  const coldLease = await cold.acquireRunLease(state.runId);
  try {
    const prefix = await readFile(eventsPath, "utf8");
    const migrated = await cold.migrateRun(coldLease, compatible, {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Upgrade terminal finding evidence.",
      },
    });
    assert.deepEqual(await open().loadRun(state.runId), migrated);
    assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
    const history = await cold.loadRunHistory(state.runId, {
      includeMigrationProof: true,
    });
    assert.deepEqual(
      migratePipelineState(saved, 50, history.events.at(-1).migrationProof),
      migrated.pipelineState,
    );
    assert.deepEqual(migrated.pause, saved.pause);
    assert.deepEqual(
      migrated.pipelineState.pendingEdit,
      saved.pipelineState.pendingEdit,
    );
    const append = saved.pipelineState.pendingClarificationAppend;
    if (append !== null) {
      const rebound = migrated.pipelineState.pendingClarificationAppend;
      assert.notEqual(
        rebound.checkpoint.fingerprint,
        append.checkpoint.fingerprint,
      );
      assert.deepEqual(rebound, {
        ...append,
        checkpoint: {
          ...append.checkpoint,
          fingerprint: appendCheckpointFingerprint(
            migrated,
            append.checkpoint.workflowState,
          ),
        },
      });
    }
    const migratedJournal = await readFile(eventsPath, "utf8");
    assert.ok(migratedJournal.startsWith(prefix));
    const withoutDisposition = migratedJournal
      .trimEnd()
      .split("\n")
      .map((line) => {
        const event = JSON.parse(line);
        return event.activity?.kind === "finding-overridden"
          ? JSON.stringify({ ...event, activity: null })
          : line;
      });
    await writeFile(eventsPath, `${withoutDisposition.join("\n")}\n`);
    try {
      await assert.rejects(
        open().loadRun(state.runId),
        (error) =>
          error.cause?.message ===
          "Migrated finding authority must match the predecessor and its journaled dispositions.",
      );
    } finally {
      await writeFile(eventsPath, migratedJournal);
    }
    return migrated;
  } finally {
    await coldLease.release();
  }
}

test("a state-46 terminal override survives cold migration through 31/47", async (t) => {
  const finding = rejected({ ids: ["R1", "R2"] });
  // Distinct stable concerns must not share the same problem text.
  finding.findings[1] = {
    ...finding.findings[1],
    problem: "Finalization added unauthorized infrastructure.",
  };
  const fixture = await recoveryFixture(t, {
    runId: "11111111-1111-4111-8111-111111111111",
    mode: "independent",
    replacements: [finalized(EXPANDED), finalized(EXPANDED), finalized()],
    rejections: [finding, finding, finding, finding],
  });
  const before = await fixture.run();
  const paused = await fixture.run(
    {},
    { type: "override-finding", findingId: "R1" },
  );
  assert.equal(paused.pause.reason, "finalization_evidence_rejected");
  assert.deepEqual(planExecutionPipeline.projections.pause(paused).evidence, [
    "Finalization evidence finding R2 remains unresolved.",
  ]);
  assert.equal(paused.pipelineState.finalizationRecovery.attempts, 2);
  assert.equal(paused.pipelineState.finalizationRecovery.additionalAttempts, 0);
  assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 3);
  assert.throws(() =>
    planExecutionPipeline.validateResumeAction(paused, {
      type: "override-finding",
      findingId: "R1",
    }),
  );
  const migrated = await migratePartialEvidenceOverride(
    t,
    before,
    paused,
    finding.findings,
    { predecessorVersion: 46, retainCandidate: true },
  );
  assert.deepEqual(
    migrated.pipelineState.findingOverrides,
    paused.pipelineState.findingOverrides,
  );
  assert.deepEqual(
    migrated.pipelineState.finalizationRecovery,
    paused.pipelineState.finalizationRecovery,
  );
  const [terminal] = finding.findings;
  const { pipelineState } = migrated;
  const fingerprint = pipelineState.findingOverrides[0].fingerprint;
  assert.deepEqual(
    pipelineState.candidateReviewResult.legacyOverrideFindingIds,
    ["R1"],
  );
  assert.equal(candidateGatePassed(pipelineState), true);
  assert.equal(
    findingOverrideApplies(migrated.pipelineState, terminal, fingerprint),
    false,
  );
  assert.equal(
    findingOverrideApplies(pipelineState, terminal, fingerprint, true),
    true,
  );
  const fresh = { ...pipelineState, ...clearedCandidateAndTerminalGate() };
  assert.equal(findingOverrideApplies(fresh, terminal, fingerprint), false);
  assert.equal(
    candidateGatePassed({
      ...fresh,
      candidateReviewedFingerprint: fingerprint,
      candidateReviewResult: {
        status: "FINDINGS",
        findingIds: ["R1"],
        fingerprint,
      },
    }),
    false,
  );
  assert.throws(
    () =>
      planExecutionPipeline.assertProposedTransition(
        { ...migrated, pipelineState: fresh },
        migrated,
        null,
        null,
      ),
    /Legacy candidate approval requires its saved predecessor/u,
  );
  fixture.persistPipelineState(migrated.pipelineState, {
    pause: migrated.pause,
  });
  const completed = await fixture.run(
    {},
    { type: "override-finding", findingId: "R2" },
  );
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 4);
  assert.equal(
    completed.pipelineState.reviewResult.validationChange,
    "REJECTED",
  );
  assert.deepEqual(
    completed.pipelineState.reviewResult.findingReview.findings,
    finding.findings,
  );
});

for (const checkpoint of ["append", "answer"]) {
  test(`cold migration carries a terminal override through the pending clarification ${checkpoint}`, async (t) => {
    const finding = rejected({ ids: ["R1", "R2"] });
    finding.findings[1] = {
      ...finding.findings[1],
      problem: "A different evidence requirement remains.",
    };
    const decision = {
      ...implementationProductDecision(),
      skillPath: "",
      issues: [],
      requiredChecks: [],
      validationInfrastructure: [],
      checks: [],
    };
    const fixture = await recoveryFixture(t, {
      runId: "11111111-1111-4111-8111-111111111111",
      mode: "independent",
      replacements: [
        finalized(EXPANDED),
        finalized(EXPANDED),
        decision,
        compatibilityReady(),
        implementationCompleted(),
        finalized(),
      ],
      rejections: [
        finding,
        finding,
        finding,
        {
          ...finding,
          findings: [finding.findings[0]],
          finalizationFindingIds: ["R1"],
        },
      ],
    });
    const before = await fixture.run();
    const overridden = await fixture.run(
      {},
      { type: "override-finding", findingId: "R1" },
    );
    const clarifications = fixture.runtime.clarifications;
    if (checkpoint === "append") {
      const interruption = new Error(
        "Interrupted after clarification replacement.",
      );
      fixture.runtime.clarifications = {
        ...clarifications,
        async appendProductDecision(options) {
          await clarifications.appendProductDecision(options);
          throw interruption;
        },
      };
      await assert.rejects(fixture.run(), (cause) => cause === interruption);
      fixture.runtime.clarifications = clarifications;
      assert.ok(fixture.currentRun.pipelineState.pendingClarificationAppend);
    } else {
      assert.equal(
        (await fixture.run()).pause?.reason,
        "product_decision_required",
      );
    }
    const pending = fixture.currentRun;
    const migrated = await migratePartialEvidenceOverride(
      t,
      before,
      overridden,
      finding.findings,
      { pending },
    );
    assert.deepEqual(
      migrated.pipelineState.findingOverrides,
      overridden.pipelineState.findingOverrides,
    );
    await fixture.runtime.transition(
      { sessionLineage: migrated.sessionLineage },
      {},
    );
    fixture.persistPipelineState(migrated.pipelineState, {
      pause: migrated.pause,
    });
    if (checkpoint === "append")
      assert.equal(
        (await fixture.run()).pause?.reason,
        "product_decision_required",
      );
    fixture.writeClarification(`${fixture.readClarification()}Behavior A.\n`);
    const exhausted = await fixture.run();
    assert.equal(exhausted.pause?.reason, "finalization_evidence_rejected");
    assert.equal(exhausted.pipelineState.finalizationRecovery.attempts, 3);
    const complete = await fixture.run();
    assert.equal(
      complete.pipelineState.workflowState,
      "DONE",
      JSON.stringify(complete.pause),
    );
    assert.equal(calls(fixture, PLAN_COMPATIBILITY_SCHEMA).length, 1);
    assert.equal(
      complete.pipelineState.reviewResult.validationChange,
      "REJECTED",
    );
    assert.deepEqual(
      complete.pipelineState.reviewResult.findingReview.findings,
      [finding.findings[0]],
    );
    assert.deepEqual(
      complete.pipelineState.findingOverrides,
      overridden.pipelineState.findingOverrides,
    );
  });
}
