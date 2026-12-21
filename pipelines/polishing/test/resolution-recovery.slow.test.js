import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  reconcileOperatorStop,
  restoreOperatorPause,
} from "../../../src/runner/stops.js";
import { matchesObservedInactivityExpiry } from "../../../src/state/index.js";
import { beginObservationAttempt } from "../../../src/state/observations.js";
import { availabilityFailure } from "../../../test/support/availability.js";
import { polishingPipeline } from "../src/index.js";
import { RESOLUTION_CORRECTION_CHECKPOINT } from "../src/workflow-contract.js";
import {
  LOST_EVIDENCE,
  SETTINGS,
  createRealStoreFixture,
  environmentBlocked,
  invalidResolution,
  isResolution,
  resolution,
  resolutionCalls,
  terminalFindingFlow,
  unfinished,
  writeRepair,
} from "./support/index.js";

test("lost repair-authorization acknowledgement preserves durable unstarted authority", async (t) => {
  let writes = 0;
  const fixture = await createRealStoreFixture(t, {
    ...terminalFindingFlow("independent", [
      invalidResolution(),
      unfinished(),
      resolution("FIX", "R1"),
    ]),
    settings: { ...SETTINGS, maxFixRounds: 1 },
    async onRoleRun(_role, request, _turn, { projectPath }) {
      if (!isResolution(request) || request.access !== "workspace-write")
        return;
      writes++;
      await writeFile(
        join(projectPath, "repair.txt"),
        writes === 1 ? "unfinished\n" : "fixed\n",
      );
    },
  });
  const required = await fixture.run();
  assert.equal(required.pause.reason, "finding_repair_required");
  const coldRequired = await fixture.recover();
  assert.deepEqual(coldRequired, required);
  assert.equal(coldRequired.activeTurn, null);
  assert.equal(
    coldRequired.pipelineState.resolutionCorrection.stage,
    "repair-required",
  );
  assert.equal(
    await readFile(join(fixture.projectPath, "repair.txt"), "utf8"),
    "unfinished\n",
  );
  const transition = fixture.runtime.transition;
  const loss = new Error("Synthetic authorization acknowledgement loss.");
  let lost = false;
  fixture.runtime.transition = async (...args) => {
    const next = await transition(...args);
    if (
      !lost &&
      next.pipelineState.resolutionCorrection?.stage === "repair-authorized"
    ) {
      lost = true;
      throw loss;
    }
    return next;
  };

  await assert.rejects(fixture.run(), (cause) => cause === loss);
  const reloaded = await fixture.recover();
  assert.equal(reloaded.pipelineState.workflowState, "RESOLVE_FINDINGS");
  assert.equal(reloaded.pause, null);
  assert.equal(reloaded.activeTurn, null);
  assert.equal(
    reloaded.pipelineState.resolutionCorrection.stage,
    "repair-authorized",
  );
  assert.deepEqual(reloaded.pipelineState.resolutionCorrection, {
    ...required.pipelineState.resolutionCorrection,
    stage: "repair-authorized",
  });
  assert.deepEqual(
    reloaded.pipelineState.workReports,
    required.pipelineState.workReports,
  );
  assert.equal(reloaded.counters.fixRounds, 1);
  for (const field of [
    "repositoryBaseline",
    "requiredChecks",
    "validationInfrastructure",
    "pendingCorrection",
  ])
    assert.deepEqual(
      reloaded.pipelineState[field],
      required.pipelineState[field],
      field,
    );
  assert.deepEqual(reloaded.hashes, required.hashes);
  assert.deepEqual(reloaded.roles, required.roles);
  assert.equal(writes, 1);
  const completed = await fixture.run();
  assert.equal(
    completed.pipelineState.workflowState,
    "DONE",
    JSON.stringify(completed.pause),
  );
  assert.equal(completed.counters.fixRounds, 1);
  assert.equal(writes, 2);
  assert.deepEqual(
    resolutionCalls(fixture).map(({ access }) => access),
    ["workspace-write", "read-only", "workspace-write"],
  );
  assert.equal(fixture.calls.reviewer.length, 5);
  const history = required.pipelineState.workReports.at(-1);
  assert.equal(history.status, "UNFINISHED");
  assert.deepEqual(
    completed.pipelineState.workReports.find(
      ({ status }) => status === "UNFINISHED",
    ),
    history,
  );
  const terminal = fixture.calls.reviewer.at(-1).recoveryPrompt;
  assert.ok(terminal.includes(history.reason));
  assert.ok(terminal.includes(history.evidence[0]));
});

for (const publication of [
  "invocation",
  "reconciliation",
  "retirement",
  "session",
  "restatement",
]) {
  test(`lost repair ${publication} acknowledgement preserves consumed authority for read-only recovery`, async (t) => {
    let writes = 0;
    const fixture = await createRealStoreFixture(t, {
      ...terminalFindingFlow("independent", [
        invalidResolution(),
        unfinished(),
        publication === "invocation"
          ? unfinished()
          : publication === "restatement"
            ? invalidResolution()
            : resolution("FIX", "R1"),
        resolution("FIX", "R1"),
      ]),
      settings: { ...SETTINGS, maxFixRounds: 1 },
      async onRoleRun(_role, request, _turn, { projectPath }) {
        if (!isResolution(request) || request.access !== "workspace-write")
          return;
        writes++;
        await writeFile(
          join(projectPath, "repair.txt"),
          writes === 1 ? "unfinished\n" : "fixed\n",
        );
      },
    });
    const required = await fixture.run();
    assert.equal(required.pause.reason, "finding_repair_required");
    const method = {
      invocation: "startAgentTurn",
      reconciliation: "transition",
      retirement: "finishAgentTurn",
      session: "recordChildSession",
      restatement: "startAgentTurn",
    }[publication];
    const publish = fixture.runtime[method];
    const loss = new Error("Synthetic repair acknowledgement loss.");
    const publishedStage = {
      invocation: "invoking",
      reconciliation: "ready",
      retirement: "ready",
      session: "ready",
      restatement: "correcting",
    }[publication];
    fixture.runtime[method] = async (...args) => {
      const next = await publish(...args);
      if (
        next.pipelineState.resolutionCorrection?.repair != null &&
        next.pipelineState.resolutionCorrection.stage === publishedStage
      )
        throw loss;
      return next;
    };
    if (publication === "restatement") {
      const exhausted = await fixture.run();
      assert.equal(exhausted.pause.reason, "resolution_output_invalid");
      assert.equal(writes, 2);
    }
    await assert.rejects(fixture.run(), (cause) => cause === loss);
    const reloaded = await fixture.recover();
    assert.equal(reloaded.pipelineState.workflowState, "RESOLVE_FINDINGS");
    assert.equal(reloaded.pause, null);
    assert.deepEqual(
      reloaded.activeTurn,
      ["invocation", "reconciliation", "restatement"].includes(publication)
        ? { role: "worker", phase: "resolve-findings" }
        : null,
    );
    assert.equal(
      reloaded.pipelineState.resolutionCorrection.stage,
      publishedStage,
    );
    assert.equal(
      reloaded.pipelineState.resolutionCorrection.repair,
      required.pipelineState.resolutionCorrection.repair,
    );
    const consumedRetry = publication === "restatement" ? 1 : 0;
    for (const field of ["attempts", "additionalAttempts"]) {
      assert.equal(
        reloaded.pipelineState.resolutionCorrection[field],
        required.pipelineState.resolutionCorrection[field] + consumedRetry,
      );
    }
    assert.equal(reloaded.counters.fixRounds, 1);
    assert.deepEqual(
      reloaded.pipelineState.resolutionCorrection.blockers,
      required.pipelineState.resolutionCorrection.blockers,
    );
    assert.deepEqual(
      reloaded.pipelineState.workReports,
      required.pipelineState.workReports,
    );
    const expectedWrites = publication === "invocation" ? 1 : 2;
    assert.equal(writes, expectedWrites);
    const exhausted = await fixture.run();
    assert.equal(exhausted.pause.reason, "resolution_output_invalid");
    assert.equal(exhausted.activeTurn, null);
    assert.equal(writes, expectedWrites);
    let completed = await fixture.run();
    if (publication === "invocation") {
      assert.equal(completed.pause.reason, "finding_repair_required");
      assert.equal(writes, expectedWrites);
      assert.equal(
        await readFile(join(fixture.projectPath, "repair.txt"), "utf8"),
        "unfinished\n",
      );
      completed = await fixture.run();
    }
    assert.equal(
      completed.pipelineState.workflowState,
      "DONE",
      JSON.stringify(completed.pause),
    );
    assert.equal(completed.counters.fixRounds, 1);
    assert.equal(writes, 2);
    assert.deepEqual(
      resolutionCalls(fixture).map(({ access }) => access),
      publication === "invocation"
        ? ["workspace-write", "read-only", "read-only", "workspace-write"]
        : ["workspace-write", "read-only", "workspace-write", "read-only"],
    );
    assert.equal(fixture.calls.reviewer.length, 5);
  });
}

test("a blocked restatement survives a cold reload and one explicit retry", async (t) => {
  const disposition = resolution("FIX", "R1");
  disposition.decisions[0].reason =
    "Retain the historical early execution without validation credit.";
  disposition.decisions[0].evidence = [
    "All later checks remain assigned to FINALIZE.",
  ];
  const fixture = await createRealStoreFixture(t, {
    ...terminalFindingFlow("independent", [
      invalidResolution(),
      environmentBlocked(
        "The original dispositions cannot be established safely.",
        "The repository does not show which blocker the edit addressed.",
      ),
      disposition,
    ]),
    onRoleRun: (_role, request, _turn, { projectPath }) =>
      writeRepair(request, projectPath),
  });

  const blocked = await fixture.run();
  assert.equal(blocked.pause.reason, "environment_blocked");
  assert.equal(blocked.pause.resumeState, "RESOLVE_FINDINGS");
  assert.equal(blocked.pipelineState.resolutionCorrection.stage, "blocked");

  const reloaded = await fixture.recover();
  assert.deepEqual(polishingPipeline.projections.pause(reloaded).nextActions, [
    { type: "resume", action: null },
  ]);
  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.counters.fixRounds, 1);
  // The blocked restatement report is retained too; select the accepted decisions.
  assert.deepEqual(
    completed.pipelineState.workReports.find(
      ({ decisions }) => decisions !== undefined,
    ).decisions,
    disposition.decisions,
  );
  const terminal = fixture.calls.reviewer.at(-1);
  assert.ok(terminal.recoveryPrompt.includes(disposition.decisions[0].reason));
  assert.ok(
    terminal.recoveryPrompt.includes(disposition.decisions[0].evidence[0]),
  );
  assert.deepEqual(
    resolutionCalls(fixture).map(({ access }) => access),
    ["workspace-write", "read-only", "read-only"],
  );
  const retried = fixture.transitions.find(
    ({ patch }) =>
      patch.pipelineState?.resolutionCorrection?.additionalAttempts === 1,
  ).patch.pipelineState.resolutionCorrection;
  assert.equal(retried.stage, "correcting");
  assert.equal(retried.attempts, 2);
});

async function legacyResolutionEvents(fixture) {
  const path = join(fixture.directoryPath, "events.jsonl");
  const events = (await readFile(path, "utf8"))
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  for (const event of events) {
    const { state } = event;
    event.schemaVersion = 27;
    state.schemaVersion = 27;
    state.runtimeCompatibility = { runnerVersion: 1, runStateVersion: 27 };
    delete state.modelCompletionReceipts;
    delete state.modelCatalogResume;
    state.pipelineStateVersion = 24;
    delete state.pipelineState.stagnationCorrection;
    delete state.pipelineState.polishStarted;
    delete state.pipelineState.polishReportRestatement;
    delete state.pipelineState.indexByteBaseline;
    delete state.pipelineState.priorStaging;
    delete state.pipelineState.noChangeCompletion;
    const correction = state.pipelineState.resolutionCorrection;
    if (correction !== null) {
      correction.schemaVersion = 1;
      delete correction.repair;
      delete correction.factsFingerprint;
      delete correction.restatementStartedAfter;
    }
  }
  return events;
}

function appendLegacyEvent(events, patch, activity) {
  const last = events.at(-1);
  const revision = last.revision + 1;
  const state = { ...last.state, ...patch, revision };
  events.push({
    ...last,
    revision,
    recordedAt: state.updatedAt,
    state,
    activity,
  });
}

async function persistLegacyResolutionEvents(fixture, events) {
  await writeFile(
    join(fixture.directoryPath, "events.jsonl"),
    `${events.map((event) => JSON.stringify(event)).join("\n")}\n`,
  );
  await writeFile(
    join(fixture.directoryPath, "state.json"),
    `${JSON.stringify(events.at(-1).state)}\n`,
  );
}

async function migrateLegacyResolution(store, lease, legacy) {
  assert.equal(legacy.schemaVersion, 27);
  assert.equal(legacy.pipelineStateVersion, 24);
  let current = legacy;
  while (current.pipelineStateVersion < polishingPipeline.stateVersion)
    current = {
      ...current,
      pipelineStateVersion: current.pipelineStateVersion + 1,
      pipelineState:
        polishingPipeline.migrations[current.pipelineStateVersion](current),
    };
  const run = await store.migrateRun(
    lease,
    {
      pipelineState: current.pipelineState,
      pipelineStateVersion: current.pipelineStateVersion,
    },
    {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Migrated common version 27 and polishing version 24.",
      },
    },
  );
  polishingPipeline.workflow.validateRun(run);
  return run;
}

for (const stale of [false, true]) {
  test(`common version 27 restatement backoff is ${stale ? "stale after a later turn" : "resumed after migration"}`, async (t) => {
    const loss = Object.assign(new Error("Owner lost."), {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    });
    const unavailable = availabilityFailure();
    let readOnlyCalls = 0;
    let scheduled;
    const fixture = await createRealStoreFixture(t, {
      ...terminalFindingFlow("independent", [invalidResolution()]),
      onRoleRun(_role, request) {
        if (!isResolution(request) || request.access !== "read-only") return;
        if (++readOnlyCalls === 1) throw unavailable;
        throw loss;
      },
    });
    fixture.runtime.availability = {
      eligible: (cause) => cause === unavailable,
      async schedule({ role, checkpoint, repository, reconciledTurn }) {
        await fixture.runtime.finishAgentTurn(reconciledTurn);
        scheduled = { role, checkpoint, repository };
        throw loss;
      },
    };
    await assert.rejects(fixture.run(), (cause) => cause === loss);
    assert.equal(fixture.currentRun.activeTurn, null);
    assert.equal(
      fixture.currentRun.pipelineState.resolutionCorrection.attempts,
      1,
    );

    // Version 27 recorded retirement and backoff separately, without a start marker.
    const events = await legacyResolutionEvents(fixture);
    const retired = events.at(-1);
    const invocation = events.findLast(
      ({ activity }) => activity?.kind === "turn-started",
    );
    const delayMs = 5_000;
    const episode = {
      id: randomUUID(),
      role: scheduled.role,
      checkpoint: scheduled.checkpoint,
      reason: "temporarily_overloaded",
      attempt: 1,
      delayMs,
      scheduledAt: retired.recordedAt,
      nextRetryAt: new Date(
        Date.parse(retired.recordedAt) + delayMs,
      ).toISOString(),
      contentFingerprint: scheduled.repository.contentFingerprint,
      reconciledRevision: retired.revision,
    };
    appendLegacyEvent(
      events,
      { availabilityRetry: episode },
      {
        actor: "worker",
        phase: "availability",
        kind: "retry-scheduled",
        message: "Scheduled read-only restatement backoff.",
      },
    );
    if (stale) {
      appendLegacyEvent(
        events,
        { updatedAt: episode.nextRetryAt },
        {
          actor: "worker",
          phase: "availability",
          kind: "retry-started",
          message: "Completed the recorded backoff.",
        },
      );
      appendLegacyEvent(
        events,
        { activeTurn: invocation.state.activeTurn },
        invocation.activity,
      );
      appendLegacyEvent(events, { activeTurn: null }, null);
    }
    await persistLegacyResolutionEvents(fixture, events);

    await fixture.recover(async (store, lease, legacy) => {
      const run = await migrateLegacyResolution(store, lease, legacy);
      const history = await store.loadRunHistory(run.runId, { stream: true });
      await polishingPipeline.prepareRecovery(run, history);
      return run;
    });
    let backoffCalls = 0;
    fixture.runtime.availability.before = async ({ role, checkpoint }) => {
      assert.equal(role, episode.role);
      assert.equal(checkpoint, episode.checkpoint);
      assert.deepEqual(fixture.currentRun.availabilityRetry, episode);
      backoffCalls++;
      return fixture.currentRun;
    };
    if (stale) {
      const paused = await fixture.run();
      assert.equal(paused.pause.reason, "resolution_output_invalid");
      assert.equal(backoffCalls, 0);
      assert.equal(readOnlyCalls, 1);
    } else {
      await assert.rejects(fixture.run(), (cause) => cause === loss);
      assert.equal(backoffCalls, 1);
      assert.equal(readOnlyCalls, 2);
    }
    assert.deepEqual(fixture.currentRun.availabilityRetry, episode);
    assert.equal(
      fixture.currentRun.pipelineState.resolutionCorrection.attempts,
      1,
    );
  });
}

for (const scenario of ["cold", "stop", "mismatched", "stale"]) {
  test(`common version 27 restatement watchdog expiry handles ${scenario} recovery`, async (t) => {
    const loss = Object.assign(new Error("Owner lost."), {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    });
    let restatements = 0;
    const fixture = await createRealStoreFixture(t, {
      ...terminalFindingFlow("independent", [invalidResolution()]),
      onRoleRun(_role, request) {
        if (!isResolution(request) || request.access !== "read-only") return;
        restatements++;
        throw loss;
      },
    });
    fixture.runtime.matchesObservedInactivityExpiry =
      matchesObservedInactivityExpiry;
    await assert.rejects(fixture.run(), (cause) => cause === loss);
    const events = await legacyResolutionEvents(fixture);
    const invocation = events.at(-1);
    assert.equal(invocation.activity.kind, "turn-started");
    const attempt = {
      role: "worker",
      checkpoint: RESOLUTION_CORRECTION_CHECKPOINT,
    };
    const observations = beginObservationAttempt(invocation.state, attempt);
    appendLegacyEvent(
      events,
      { observations },
      {
        actor: "worker",
        phase: "observations",
        kind: "active",
        message: "Read-only provider attempt started.",
      },
    );
    const expiry = {
      ...attempt,
      checkpoint:
        scenario === "mismatched"
          ? "resolve-findings:workspace-write:work"
          : attempt.checkpoint,
      attempt: 1,
      status: "expired",
      reconstructionRevision: null,
      expiryRevision: events.at(-1).revision + 1,
      configurationFingerprint: invocation.state.providerInactivityFingerprint,
      contentFingerprint:
        invocation.state.pipelineState.repositoryBaseline.contentFingerprint,
    };
    appendLegacyEvent(
      events,
      { inactivityRecovery: expiry },
      {
        actor: "worker",
        phase: "inactivity",
        kind: "expired",
        message: "Provider attempt expired.",
      },
    );
    if (scenario === "stale") {
      appendLegacyEvent(events, { activeTurn: null }, null);
      appendLegacyEvent(
        events,
        { activeTurn: invocation.state.activeTurn },
        invocation.activity,
      );
    }
    await persistLegacyResolutionEvents(fixture, events);

    let interrupted;
    let reconstructions = 0;
    await fixture.recover(async (store, lease, legacy) => {
      const run = await migrateLegacyResolution(store, lease, legacy);
      interrupted = run;
      let ready = run;
      if (scenario === "stop") {
        await store.requestOperatorStop({
          runId: run.runId,
          kind: "pause_requested",
          expectedRevision: run.revision,
          idempotencyKey: "pause-expired-restatement",
        });
        const stopped = await reconcileOperatorStop({
          run,
          pipeline: polishingPipeline,
          lease,
          runStore: store,
          runtime: fixture.runtime,
          publish: async () => {},
        });
        assert.equal(stopped.pause.reason, "operator_paused");
        assert.equal(stopped.pause.operatorResume.pause, null);
        assert.equal(stopped.activeTurn, null);
        assert.equal(
          stopped.pipelineState.resolutionCorrection.stage,
          "correcting",
        );
        assert.equal(restatements, 1);
        ready = await store.transitionRun(lease, restoreOperatorPause(stopped));
      }
      const history = await store.loadRunHistory(run.runId, { stream: true });
      await polishingPipeline.prepareRecovery(ready, history);
      fixture.runtime.inactivity = {
        before({ role, checkpoint, continueEpisode }) {
          assert.equal(role, expiry.role);
          assert.equal(checkpoint, expiry.checkpoint);
          assert.equal(continueEpisode, false);
          assert.deepEqual(fixture.currentRun.inactivityRecovery, expiry);
          reconstructions++;
          return store.recordInactivity(
            lease,
            { ...expiry, attempt: 2, status: "reconstructing" },
            "reconstructing",
          );
        },
      };
      return ready;
    });
    if (scenario === "cold" || scenario === "stop") {
      await assert.rejects(fixture.run(), (cause) => cause === loss);
      assert.equal(reconstructions, 1);
      assert.equal(restatements, 2);
      assert.equal(fixture.currentRun.inactivityRecovery.attempt, 2);
      assert.equal(
        fixture.currentRun.inactivityRecovery.expiryRevision,
        expiry.expiryRevision,
      );
      assert.equal(
        fixture.currentRun.pipelineState.resolutionCorrection.stage,
        "correcting",
      );
    } else {
      const paused = await fixture.run();
      assert.equal(paused.pause.reason, "resolution_output_invalid");
      assert.deepEqual(paused.pause.evidence, [LOST_EVIDENCE]);
      assert.equal(reconstructions, 0);
      assert.equal(restatements, 1);
    }
    assert.deepEqual(fixture.currentRun.counters, interrupted.counters);
    const correction = fixture.currentRun.pipelineState.resolutionCorrection;
    assert.equal(correction.attempts, 1);
    assert.equal(correction.additionalAttempts, 0);
  });
}
