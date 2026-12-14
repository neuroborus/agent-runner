import assert from "node:assert/strict";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  createClarificationService,
  createGitService,
  createMcpControlPlane,
  createRunner,
  createRunStore,
} from "../src/index.js";
import { createRunStore as createEnvelopeStore } from "../src/state/index.js";
import {
  BOOTSTRAP_ARBITRATION_SCHEMA as POLISHING_BOOTSTRAP_ARBITRATION,
  CANDIDATE_REVIEW_SCHEMA as POLISHING_CANDIDATE_REVIEW,
  FINDING_ARBITRATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA as POLISHING_RESOLUTION,
  STAGNATION_SCHEMA,
} from "../pipelines/polishing/src/schemas.js";
import { polishingPipeline } from "../pipelines/polishing/src/index.js";
import {
  appendCheckpointFingerprint,
  assertStagnationTransition,
  LEGACY_ARBITRATION_CHECKPOINT,
  STAGNATION_CHECKPOINT,
} from "../pipelines/polishing/src/workflow-contract.js";
import {
  arbitrationResolved,
  candidateFindings,
  productDecision,
  resolution,
  stagnationDirection,
} from "../pipelines/polishing/test/support/index.js";
import { normalizeExecutionState } from "../pipelines/plan-execution/src/bootstrap-progress.js";
import { COMMIT_SIZE_ASSESSMENT_SCHEMA } from "../pipelines/plan-execution/src/commit-size-assessment.js";
import {
  CANDIDATE_REVIEW_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA as EXECUTION_RESOLUTION,
  IMPLEMENTATION_SCHEMA,
  PLAN_COMPATIBILITY_SCHEMA,
  STAGNATION_SCHEMA as EXECUTION_STAGNATION,
} from "../pipelines/plan-execution/src/schemas.js";
import {
  ACTIVE_STAGNATION_OUTPUT_EVIDENCE,
  STAGNATION_TEXT_RULE,
  resolution as executionResolution,
  reviewFindings,
  reviewProductDecision,
  stagnation as executionStagnation,
} from "../pipelines/plan-execution/test/support/index.js";
import {
  appendReadFailure,
  configurationLoader,
  createExecutionAdapter,
  executeFile,
  operatorFixture,
  requestedStepAssessment,
  runnerFor,
  RUNNER_CONFIGURATION,
  transcriptHash,
} from "./support/index.js";

import { availabilityFailure } from "./support/availability.js";
import {
  modelCatalogMiss,
  recordCompletedModelTurn,
  recordReadOnlyCatalogMiss,
  withModelCompletion,
} from "./support/model-catalog.js";

const STAGNATION_DECISION = productDecision(
  stagnationDirection("PRODUCT_DECISION_REQUIRED"),
);
const STAGNATION_TURN = { role: "arbiter", phase: "resolve-findings" };

async function polishingStagnationEffects(
  t,
  outcomes = [],
  { inactivityTimers, projectConfiguration = false } = {},
) {
  const fixture = await operatorFixture(t, "polishing");
  const configurationPath = join(
    fixture.projectPath,
    "LOCAL_ARTIFACTS",
    "agent-runner.json",
  );
  if (projectConfiguration) {
    await mkdir(join(fixture.projectPath, "LOCAL_ARTIFACTS"));
    await writeFile(configurationPath, '{"schemaVersion":1}\n');
  }
  const adapter = createExecutionAdapter({ bootstrapDisagreement: true });
  const fallback = adapter.run.bind(adapter);
  const configuration = {
    ...RUNNER_CONFIGURATION,
    pipelines: {
      polishing: {
        finalization: "none",
        maxDisputesPerFinding: 1,
        maxSameFindingRounds: 5,
        stagnationWindowRounds: 1,
      },
    },
  };
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const invocations = [];
  let replies = 0;
  let perFinding = 0;
  adapter.run = async (request) => {
    const respond = (structured) =>
      withModelCompletion(
        {
          sessionId: `polishing-stagnation-${++replies}`,
          structured,
        },
        request,
      );
    if (request.schema === STAGNATION_SCHEMA) {
      assert.equal(request.access, "read-only");
      assert.equal(request.session, undefined);
      invocations.push(request);
      const outcome = outcomes.shift() ?? STAGNATION_DECISION;
      if (outcome instanceof Error) throw outcome;
      if (typeof outcome === "function") return outcome(request);
      return respond(outcome);
    }
    if (request.schema === FINDING_ARBITRATION_SCHEMA) {
      perFinding++;
      throw Object.assign(new Error("Observed per-finding dispatch."), {
        code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
      });
    }
    if (request.schema === POLISHING_CANDIDATE_REVIEW) {
      const result = candidateFindings("R1");
      return respond({
        ...result,
        findings: result.findings.map((finding) => ({
          ...finding,
          file: "source.js",
        })),
      });
    }
    if (request.schema === POLISHING_RESOLUTION)
      return respond(resolution("FIX", "R1"));
    if (request.schema === POLISHING_BOOTSTRAP_ARBITRATION)
      return respond(arbitrationResolved());
    return withModelCompletion(await fallback(request), request);
  };
  const open = (
    runStore = createRunStore({ stateRoot: fixture.stateRoot }),
    {
      clarifications = createClarificationService({ interactive: false }),
    } = {},
  ) =>
    createRunner({
      adapters: { codex: adapter },
      clarifications,
      git: createGitService(),
      loadConfiguration: configurationLoader(configuration),
      runStore,
      availabilityClock: () => Number.MAX_SAFE_INTEGER,
      ...(inactivityTimers === undefined ? {} : { inactivityTimers }),
    });
  const runner = open(store);
  const { run } = await runner.create({
    pipelineId: "polishing",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    roleOverrides: { arbiter: { model: "arbiter-model" } },
  });
  return {
    fixture,
    configurationPath,
    store,
    open,
    run,
    invocations,
    perFinding: () => perFinding,
  };
}

function lostStagnationEffect() {
  return Object.assign(new Error("Interrupted stagnation effect."), {
    code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
  });
}

for (const boundary of [
  "cold loss",
  "turn start",
  "retirement",
  "operator stop",
  "configuration drift stop",
]) {
  test(`cold stagnation recovery after ${boundary} preserves the reservation and charge`, async (t) => {
    const failure = lostStagnationEffect();
    const stopping = boundary.endsWith("stop");
    const drifting = boundary === "configuration drift stop";
    const f = await polishingStagnationEffects(
      t,
      boundary === "cold loss" || stopping ? [failure] : [],
      { projectConfiguration: drifting },
    );

    const { runId } = f.run;
    const interrupted = {
      ...f.store,
      async startAgentTurn(lease, turn, options) {
        const result = await f.store.startAgentTurn(lease, turn, options);
        if (
          boundary === "turn start" &&
          turn.role === "arbiter" &&
          turn.phase === "resolve-findings"
        )
          throw failure;
        return result;
      },
      async finishAgentTurn(lease, turn) {
        const result = await f.store.finishAgentTurn(lease, turn);
        if (
          boundary === "retirement" &&
          turn.role === "arbiter" &&
          turn.phase === "resolve-findings"
        )
          throw failure;
        return result;
      },
    };
    await assert.rejects(
      f.open(interrupted).resume({ runId }),
      (cause) => cause.code === failure.code,
    );
    const durable = await f.store.loadRun(runId);
    const reservation = durable.pipelineState.stagnationCorrection;
    assert.equal(reservation.attempts, 1);
    assert.equal(reservation.stage, "invoked");
    assert.equal(Boolean(durable.activeTurn), boundary !== "retirement");
    assert.equal(
      Boolean(reservation.decisionIntent),
      boundary === "retirement",
    );
    const history = await f.store.loadRunHistory(runId);
    assert.ok(
      history.events.some(
        ({ state, activity }) =>
          activity?.kind === "turn-started" &&
          state.revision === reservation.startedAfter + 1 &&
          state.activeTurn.role === "arbiter",
      ),
    );
    if (stopping) {
      await f.store.requestOperatorStop({
        runId,
        kind: "pause_requested",
        expectedRevision: durable.revision,
        idempotencyKey: "lost-stagnation-stop",
      });
    }
    if (drifting)
      await writeFile(
        f.configurationPath,
        '{"schemaVersion":1,"artifactRoot":"changed"}\n',
      );
    let { run: recovered } = await f.open().resume({ runId });
    if (drifting) {
      // Drift supersedes the correction pause; the charge stays consumed.
      assert.equal(recovered.pause.reason, "operator_paused");
      assert.deepEqual(recovered.pause.operatorResume.pause, {
        reason: "project_configuration_changed",
        code: "ERR_PROJECT_CONFIGURATION_CHANGED",
      });
      assert.equal(recovered.activeTurn, null);
      const correction = recovered.pipelineState.stagnationCorrection;
      assert.equal(correction.stage, "exhausted");
      assert.equal(correction.attempts, 1);
      assert.equal(
        correction.outputDiagnostics[0].constraint,
        "interrupted-response",
      );
      assert.equal(f.invocations.length, 1);
      const { run: replayed, events } = await f.store.loadRunHistory(runId);
      assert.deepEqual(replayed, await f.store.loadRun(runId));
      // Only the reconciled stop may exhaust the attempt under drift.
      const index = events.findLastIndex(
        ({ activity }) =>
          activity?.phase === "stop" && activity.kind === "reconciled",
      );
      const { state: previous } = events[index - 1];
      assert.equal(
        previous.pipelineState.stagnationCorrection.stage,
        "invoked",
      );
      const plain = {
        ...events[index].state,
        stopRequest: previous.stopRequest,
        pause: recovered.pause.operatorResume.pause,
      };
      assert.throws(
        () =>
          assertStagnationTransition(previous, plain, {
            actor: "runner",
            phase: "configuration",
            kind: "changed",
            message: "Resolved project configuration changed.",
          }),
        /Stagnation attempt history is inconsistent/u,
      );
      return;
    }
    if (stopping) {
      assert.equal(recovered.pause.reason, "operator_paused");
      assert.equal(
        recovered.pause.operatorResume.pause.reason,
        "arbitration_output_invalid",
      );
      ({ run: recovered } = await f.open().resume({ runId }));
    }
    assert.equal(recovered.activeTurn, null);
    assert.equal(f.invocations.length, boundary === "turn start" ? 0 : 1);
    if (boundary === "retirement") {
      assert.equal(recovered.pause.reason, "product_decision_required");
      assert.equal(recovered.counters.productDecisions, 1);
    } else {
      assert.equal(recovered.pause.reason, "arbitration_output_invalid");
      assert.equal(recovered.pipelineState.stagnationCorrection.attempts, 1);
      assert.equal(
        recovered.pipelineState.stagnationCorrection.outputDiagnostics[0]
          .constraint,
        "interrupted-response",
      );
    }
  });
}

for (const boundary of ["durable", "undurable", "older"]) {
  test(`stagnation availability recovery honors only the ${boundary === "durable" ? "exact" : boundary} backoff boundary`, async (t) => {
    const failure = lostStagnationEffect();
    const f = await polishingStagnationEffects(t, [
      availabilityFailure(),
      ...(boundary === "older" ? [failure] : []),
    ]);
    const { runId } = f.run;
    const interrupted = {
      ...f.store,
      async scheduleAvailabilityRetry(lease, value, options) {
        assert.deepEqual(options.reconciledTurn, STAGNATION_TURN);
        assert.equal(value.reason, "temporarily_overloaded");
        if (boundary === "undurable") throw failure;
        const result = await f.store.scheduleAvailabilityRetry(
          lease,
          value,
          options,
        );
        if (boundary === "durable") throw failure;
        return result;
      },
    };
    await assert.rejects(f.open(interrupted).resume({ runId }), (cause) => {
      if (boundary === "older") return cause.code === failure.code;
      assert.equal(cause.code, "ERR_AVAILABILITY_RECOVERY", cause.stack);
      assert.equal(cause.cause, failure);
      return true;
    });
    const saved = await f.store.loadRun(runId);
    const correction = saved.pipelineState.stagnationCorrection;
    assert.equal(correction.attempts, 1);
    assert.equal(Boolean(saved.activeTurn), boundary !== "durable");
    if (boundary === "undurable") {
      assert.equal(saved.availabilityRetry, null);
      const attempt = saved.observations.attempts.at(-1);
      assert.equal(attempt.status, "failed");
      assert.equal(attempt.checkpoint, correction.checkpoint);
      assert.ok(attempt.id > correction.startedAfter + 1);
    } else if (boundary === "older") {
      assert.ok(
        saved.availabilityRetry.reconciledRevision < correction.startedAfter,
      );
    }
    const { run: recovered } = await f.open().resume({ runId });
    assert.equal(f.invocations.length, boundary === "undurable" ? 1 : 2);
    if (boundary === "durable") {
      assert.equal(recovered.pause.reason, "product_decision_required");
      const history = await f.store.loadRunHistory(runId);
      assert.deepEqual(
        history.events.flatMap(({ state, activity }) =>
          activity?.kind === "turn-started" &&
          state.activeTurn?.role === "arbiter" &&
          state.activeTurn.phase === "resolve-findings"
            ? [state.pipelineState.stagnationCorrection.attempts]
            : [],
        ),
        [1, 1],
      );
    } else {
      assert.equal(recovered.pause.reason, "arbitration_output_invalid");
      assert.equal(recovered.pipelineState.stagnationCorrection.attempts, 1);
    }
  });
}

test("a backoff scheduled after separate stagnation retirement is invalid on cold replay", async (t) => {
  const f = await polishingStagnationEffects(t, [availabilityFailure()]);
  const { runId } = f.run;
  const rawStore = createEnvelopeStore({ stateRoot: f.fixture.stateRoot });
  const interruption = lostStagnationEffect();
  const store = {
    ...rawStore,
    async scheduleAvailabilityRetry(lease, value) {
      const retired = await rawStore.finishAgentTurn(lease, STAGNATION_TURN);
      // Construct a historically well-shaped envelope with the backoff in a
      // separate event. The owning descriptor must reject that replay.
      await rawStore.scheduleAvailabilityRetry(lease, {
        ...value,
        expectedRevision: retired.revision,
      });
      throw interruption;
    },
  };
  await assert.rejects(
    f.open(store).resume({ runId }),
    (cause) =>
      cause.code === "ERR_AVAILABILITY_RECOVERY" &&
      cause.cause === interruption,
  );
  const untrusted = await rawStore.loadRun(runId);
  assert.equal(untrusted.activeTurn, null);
  assert.equal(untrusted.availabilityRetry.checkpoint, STAGNATION_CHECKPOINT);
  assert.ok(
    untrusted.availabilityRetry.reconciledRevision >
      untrusted.pipelineState.stagnationCorrection.startedAfter + 1,
  );
  await assert.rejects(f.open().resume({ runId }), {
    code: "ERR_INVALID_EVENT_LOG",
  });
  assert.equal(f.invocations.length, 1);
});

test("first stagnation catalog pause cold-resumes the same consumed attempt", async (t) => {
  const f = await polishingStagnationEffects(t, [
    modelCatalogMiss(),
    STAGNATION_DECISION,
  ]);
  const { runId } = f.run;
  const { run: paused } = await f.open().resume({ runId });
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.checkpoint, STAGNATION_CHECKPOINT);
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.pipelineState.stagnationCorrection.attempts, 1);
  const { run: resumed } = await f.open().resume({ runId });
  assert.equal(resumed.pause.reason, "product_decision_required");
  assert.equal(f.invocations.length, 2);
  const history = await f.store.loadRunHistory(runId);
  assert.deepEqual(
    history.events.flatMap(({ state, activity }) =>
      activity?.kind === "turn-started" &&
      state.activeTurn?.role === "arbiter" &&
      state.activeTurn.phase === "resolve-findings"
        ? [state.pipelineState.stagnationCorrection.attempts]
        : [],
    ),
    [1, 1],
  );
});

async function legacyPolishingStagnation(t) {
  const f = await polishingStagnationEffects(t);
  const failure = new Error("Stopped before the v26 reservation.");
  const { runId } = f.run;
  await assert.rejects(
    f
      .open({
        ...f.store,
        async startAgentTurn(lease, turn, options) {
          if (turn.role === "arbiter" && turn.phase === "resolve-findings")
            throw failure;
          return f.store.startAgentTurn(lease, turn, options);
        },
      })
      .resume({ runId }),
    (cause) => cause === failure,
  );
  const base = await f.store.loadRun(runId);
  const stateRoot = join(f.fixture.workspace, "legacy-state");
  const store = createRunStore({ stateRoot });
  const omitCurrentFields = ({
    stagnationCorrection: _stagnation,
    polishStarted: _started,
    polishReportRestatement: _restatement,
    indexByteBaseline: _indexBytes,
    priorStaging: _priorStaging,
    noChangeCompletion: _noChange,
    ...state
  }) => state;
  const initial = omitCurrentFields(f.run.pipelineState);
  const legacy = omitCurrentFields(base.pipelineState);
  const { lease } = await store.createRun({
    runId,
    pipelineId: "polishing",
    pipelineStateVersion: 25,
    projectPath: base.projectPath,
    taskPath: base.taskPath,
    projectConfigurationProtection: base.projectConfigurationProtection,
    workspace: base.workspace,
    roles: base.roles,
    providerPolicies: base.providerPolicies,
    pipelineState: initial,
  });
  t.after(() => lease.release().catch(() => {}));
  for (const child of base.sessionLineage.children)
    await store.recordChildSession(lease, child);
  await store.transitionRun(lease, {
    counters: base.counters,
    hashes: base.hashes,
    pipelineState: legacy,
  });
  return {
    ...f,
    base,
    lease,
    legacy,
    store,
    cold: () => createRunStore({ stateRoot }),
  };
}

test("a v25 interrupted stagnation turn pauses after migration without dispatch", async (t) => {
  const f = await legacyPolishingStagnation(t);
  const { runId } = f.base;
  const started = await f.store.startAgentTurn(f.lease, STAGNATION_TURN, {
    activity: {
      actor: "arbiter",
      phase: "resolve-findings",
      kind: "turn-started",
      message: "Started legacy Arbiter turn.",
    },
  });
  await f.lease.release();

  const { run: paused } = await f.open(f.cold()).resume({ runId });
  assert.equal(paused.pipelineStateVersion, polishingPipeline.stateVersion);
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  const correction = paused.pipelineState.stagnationCorrection;
  assert.equal(correction.startedAfter, started.revision - 1);
  assert.equal(correction.attempts, 1);
  assert.equal(
    correction.outputDiagnostics[0].constraint,
    "interrupted-response",
  );
  assert.deepEqual(paused.counters, started.counters);
  assert.deepEqual(
    paused.pipelineState.findings,
    started.pipelineState.findings,
  );
  assert.equal(f.invocations.length, 0);
  assert.equal(f.perFinding(), 0);
  assert.equal((await f.cold().loadRun(runId)).revision, paused.revision);
});

test("v25 operator-paused stagnation restores its recorded start before reconciling loss", async (t) => {
  const f = await legacyPolishingStagnation(t);
  const { runId } = f.base;
  const started = await f.store.startAgentTurn(f.lease, STAGNATION_TURN, {
    activity: {
      actor: "arbiter",
      phase: "resolve-findings",
      kind: "turn-started",
      message: "Started legacy Arbiter turn.",
    },
  });
  const stop = await f.store.requestOperatorStop({
    runId,
    kind: "pause_requested",
    expectedRevision: started.revision,
    idempotencyKey: "legacy-stagnation-operator-pause",
  });
  await f.store.completeOperatorStop(f.lease, {
    requestId: stop.requestId,
    patch: {
      pipelineState: { ...f.legacy, workflowState: "WAITING_FOR_USER" },
      activeTurn: null,
      pause: {
        reason: "operator_paused",
        resumeAction: null,
        operatorResume: {
          workflowState: "RESOLVE_FINDINGS",
          pause: null,
          activeTurn: STAGNATION_TURN,
        },
      },
    },
  });
  await f.lease.release();

  const { run: paused } = await f.open(f.cold()).resume({ runId });
  assert.equal(paused.pipelineStateVersion, polishingPipeline.stateVersion);
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  assert.equal(paused.activeTurn, null);
  assert.equal(
    paused.pipelineState.stagnationCorrection.startedAfter,
    started.revision - 1,
  );
  assert.equal(paused.pipelineState.stagnationCorrection.attempts, 1);
  assert.deepEqual(paused.counters, started.counters);
  assert.deepEqual(
    paused.pipelineState.findings,
    started.pipelineState.findings,
  );
  assert.equal(f.invocations.length, 0);
  assert.equal(f.perFinding(), 0);
});

test("a durable v25 stagnation backoff requires explicit correction after migration", async (t) => {
  const f = await legacyPolishingStagnation(t);
  const { runId } = f.base;
  await f.store.startAgentTurn(f.lease, STAGNATION_TURN, {
    activity: {
      actor: "arbiter",
      phase: "resolve-findings",
      kind: "turn-started",
      message: "Started legacy Arbiter turn.",
    },
  });
  const retired = await f.store.finishAgentTurn(f.lease, STAGNATION_TURN);
  const scheduled = await f.store.scheduleAvailabilityRetry(f.lease, {
    role: "arbiter",
    checkpoint: LEGACY_ARBITRATION_CHECKPOINT,
    reason: "temporarily_overloaded",
    contentFingerprint: f.legacy.repositoryBaseline.contentFingerprint,
    expectedRevision: retired.revision,
  });
  await f.lease.release();

  const { run: paused } = await f.open(f.cold()).resume({ runId });
  assert.equal(paused.pipelineStateVersion, polishingPipeline.stateVersion);
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  assert.equal(paused.activeTurn, null);
  assert.deepEqual(paused.availabilityRetry, scheduled.availabilityRetry);
  assert.equal(paused.pipelineState.stagnationCorrection.attempts, 1);
  assert.equal(f.invocations.length, 0);
  const { run: corrected } = await f.open(f.cold()).resume({ runId });
  assert.equal(corrected.pause.reason, "product_decision_required");
  assert.equal(f.invocations.length, 1);
});

test("a retired v25 stagnation inactivity expiry requires explicit correction after migration", async (t) => {
  const f = await legacyPolishingStagnation(t);
  const { runId } = f.base;
  const started = await f.store.startAgentTurn(f.lease, STAGNATION_TURN, {
    activity: {
      actor: "arbiter",
      phase: "resolve-findings",
      kind: "turn-started",
      message: "Started legacy Arbiter turn.",
    },
  });
  const role = "arbiter";
  const checkpoint = LEGACY_ARBITRATION_CHECKPOINT;
  const observed = await f.store.startObservationAttempt(f.lease, {
    role,
    checkpoint,
  });
  const expired = await f.store.recordInactivity(
    f.lease,
    {
      role,
      checkpoint,
      attempt: 1,
      status: "expired",
      configurationFingerprint: started.providerInactivityFingerprint,
      contentFingerprint: f.legacy.repositoryBaseline.contentFingerprint,
    },
    "expired",
  );
  await f.store.recordObservationBatch(
    f.lease,
    { id: observed.observations.attempts.at(-1).id, role, checkpoint },
    [],
    { status: "interrupted" },
  );
  await f.store.finishAgentTurn(f.lease, STAGNATION_TURN);
  await f.lease.release();

  const { run: paused } = await f.open(f.cold()).resume({ runId });
  assert.equal(paused.pipelineStateVersion, polishingPipeline.stateVersion);
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  assert.deepEqual(paused.inactivityRecovery, expired.inactivityRecovery);
  assert.deepEqual(paused.counters, started.counters);
  assert.equal(paused.pipelineState.stagnationCorrection.attempts, 1);
  assert.equal(f.invocations.length, 0);

  const { run: corrected } = await f.open(f.cold()).resume({ runId });
  assert.equal(corrected.pause.reason, "product_decision_required");
  assert.equal(f.invocations.length, 1);
  const history = await f.cold().loadRunHistory(runId);
  const correction = history.events.find(
    ({ state, activity }) =>
      state.pipelineStateVersion === polishingPipeline.stateVersion &&
      activity?.kind === "turn-started" &&
      state.activeTurn?.role === "arbiter",
  );
  assert.equal(
    correction.state.pipelineState.stagnationCorrection.checkpoint,
    checkpoint,
  );
  assert.equal(correction.state.pipelineState.stagnationCorrection.attempts, 2);
});

for (const route of ["stagnation", "per-finding", "ineligible"]) {
  test(`v25 catalog recovery preserves the shared checkpoint for the ${route} route`, async (t) => {
    const f = await legacyPolishingStagnation(t);
    const { runId } = f.base;
    const state =
      route === "per-finding"
        ? {
            ...f.legacy,
            pendingDisputes: [
              {
                findingId: "R1",
                reason: "The existing behavior is intentional.",
                evidence: ["The fixture has one supported behavior."],
              },
            ],
            disputeCounts: { R1: 1 },
            disputeHistory: [
              {
                findingId: "R1",
                attempt: 1,
                direction: "UPHOLD",
                workerReason: "The existing behavior is intentional.",
                workerEvidence: ["The fixture has one supported behavior."],
                reviewerReason: "The required correction is still missing.",
                reviewerEvidence: [],
              },
            ],
          }
        : {
            ...f.legacy,
            blockedSinceStagnation:
              route === "ineligible" ? 0 : f.legacy.blockedSinceStagnation,
          };
    if (route !== "stagnation")
      await f.store.transitionRun(f.lease, { pipelineState: state });
    const activity = {
      actor: "arbiter",
      phase: STAGNATION_TURN.phase,
      kind: "turn-started",
      message: "Arbiter turn started.",
    };
    const checkpoint = LEGACY_ARBITRATION_CHECKPOINT;
    await f.store.startAgentTurn(f.lease, STAGNATION_TURN, { activity });
    await recordCompletedModelTurn(f.store, f.lease, STAGNATION_TURN, {
      model: f.base.roles.arbiter.model,
    });
    await recordReadOnlyCatalogMiss(f.store, f.lease, STAGNATION_TURN, {
      activity,
      checkpoint,
    });
    await f.store.transitionRun(f.lease, {
      activeTurn: null,
      pipelineState: { ...state, workflowState: "WAITING_FOR_USER" },
      pause: {
        reason: "backend_unavailable",
        code: "ERR_MODEL_CATALOG_RETRY",
        role: "arbiter",
        checkpoint,
        resumeState: "RESOLVE_FINDINGS",
      },
    });
    if (route === "per-finding")
      await f.store.transitionRun(f.lease, {
        pipelineState: state,
        pause: null,
      });
    await f.lease.release();

    const runner = f.open(f.cold());
    if (route === "ineligible") {
      await assert.rejects(runner.resume({ runId }), {
        code: "ERR_INAPPLICABLE_RESUME_ACTION",
      });
      assert.equal(f.invocations.length, 0);
      assert.equal(f.perFinding(), 0);
    } else if (route === "per-finding") {
      await assert.rejects(runner.resume({ runId }), {
        code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
      });
      assert.equal(f.perFinding(), 1);
      assert.equal(f.invocations.length, 0);
    } else {
      const { run } = await runner.resume({ runId });
      assert.equal(run.pause.reason, "product_decision_required");
      assert.equal(f.invocations.length, 1);
    }
    const history = await f.cold().loadRunHistory(runId);
    assert.equal(
      history.run.pipelineStateVersion,
      polishingPipeline.stateVersion,
    );
    const consumed = history.events.find(
      ({ state: eventState, catalogCheckpoint }) =>
        eventState.pipelineStateVersion === polishingPipeline.stateVersion &&
        catalogCheckpoint === checkpoint,
    );
    assert.equal(Boolean(consumed), route !== "ineligible");
    if (route === "stagnation")
      assert.equal(
        consumed.state.pipelineState.stagnationCorrection.checkpoint,
        checkpoint,
      );
    if (route === "per-finding")
      assert.equal(consumed.state.pipelineState.stagnationCorrection, null);
  });
}

for (const mismatched of [false, true]) {
  test(`v25 stagnation decision append ${mismatched ? "rejects substituted payload" : "recovers exact published bytes"}`, async (t) => {
    const f = await legacyPolishingStagnation(t);
    const { runId } = f.base;
    const service = createClarificationService({ interactive: false });
    const legacyArbiter = {
      role: "arbiter",
      sessionId: "legacy-stagnation-arbitration",
    };
    await f.store.recordChildSession(f.lease, legacyArbiter);
    const run = await f.store.loadRun(runId);
    const { question, options, whyBlocked, evidence, rationale } =
      STAGNATION_DECISION;
    const decision = { question, options, whyBlocked, evidence };
    const expectedHash = run.hashes.executionClarifications;
    const { clarificationRoot, clarificationPath } = run.pipelineState;
    const infrastructureFingerprint =
      await createGitService().validationInfrastructureFingerprint({
        paths: run.pipelineState.validationInfrastructure,
        projectPath: run.projectPath,
      });
    await service.appendProductDecision({
      artifactRoot: clarificationRoot,
      transcriptPath: clarificationPath,
      expectedHash,
      number: 1,
      ...decision,
      async persistAppend({ hash }) {
        await f.store.transitionRun(f.lease, {
          pipelineState: {
            ...run.pipelineState,
            pendingClarificationAppend: {
              kind: "product-decision",
              questions: [],
              decision: mismatched
                ? { ...decision, question: "Which other behavior applies?" }
                : decision,
              number: 1,
              expectedHash,
              resultHash: hash,
              checkpoint: {
                workflowState: "RESOLVE_FINDINGS",
                suspendedState: "BOOTSTRAP",
                infrastructureFingerprint,
                fingerprint: appendCheckpointFingerprint(
                  run,
                  "RESOLVE_FINDINGS",
                ),
                workReport: {
                  phase: "ARBITRATE_STAGNATION",
                  arbitration: {
                    direction: "PRODUCT_DECISION_REQUIRED",
                    rationale,
                  },
                },
              },
            },
          },
        });
      },
    });
    await f.lease.release();
    const { run: recovered } = await f.open(f.cold()).resume({ runId });
    assert.equal(
      recovered.pipelineStateVersion,
      polishingPipeline.stateVersion,
    );
    assert.equal(f.invocations.length, 0);
    if (mismatched) {
      assert.equal(recovered.pause.reason, "clarifications_changed");
      assert.equal(recovered.pipelineState.pendingEdit, null);
      assert.equal(recovered.counters.productDecisions, 0);
    } else {
      assert.equal(recovered.pause.reason, "product_decision_required");
      assert.equal(recovered.pipelineState.pendingClarificationAppend, null);
      assert.equal(
        recovered.pipelineState.pendingEdit.action,
        "product-decision",
      );
      assert.equal(recovered.counters.productDecisions, 1);
    }
  });
}

test("interrupted stagnation decision settlement publishes one editor authorization", async (t) => {
  const f = await polishingStagnationEffects(t);
  const { runId } = f.run;
  const service = createClarificationService({ interactive: false });
  const interruption = appendReadFailure();
  const store = {
    ...f.store,
    async startAgentTurn(lease, turn, options) {
      if (turn.role === "arbiter" && turn.phase === "resolve-findings") {
        const run = await f.store.loadRun(runId);
        const state = run.pipelineState;
        const {
          question,
          options: choices,
          whyBlocked,
          evidence,
          rationale,
        } = STAGNATION_DECISION;
        await assert.rejects(
          f.store.transitionRun(lease, {
            pipelineState: {
              ...state,
              pendingClarificationAppend: {
                kind: "product-decision",
                questions: [],
                decision: { question, options: choices, whyBlocked, evidence },
                number: 1,
                expectedHash: run.hashes.executionClarifications,
                resultHash: transcriptHash("Unproved append"),
                checkpoint: {
                  workflowState: "RESOLVE_FINDINGS",
                  suspendedState: "BOOTSTRAP",
                  fingerprint: appendCheckpointFingerprint(
                    run,
                    "RESOLVE_FINDINGS",
                  ),
                  infrastructureFingerprint:
                    state.validationInfrastructureFingerprint,
                  workReport: {
                    phase: "ARBITRATE_STAGNATION",
                    arbitration: {
                      direction: "PRODUCT_DECISION_REQUIRED",
                      rationale,
                    },
                  },
                },
              },
            },
          }),
          { code: "ERR_INVALID_EVENT_LOG" },
        );
      }
      return f.store.startAgentTurn(lease, turn, options);
    },
  };
  const { run: paused } = await f
    .open(store, {
      clarifications: {
        ...service,
        async appendProductDecision(options) {
          await service.appendProductDecision(options);
          throw interruption;
        },
      },
    })
    .resume({ runId });
  assert.equal(paused.pause.reason, "clarification_append_interrupted");
  assert.equal(paused.counters.productDecisions, 0);
  assert.equal(paused.pipelineState.pendingEdit, null);
  const pending = paused.pipelineState.pendingClarificationAppend;
  assert.equal(
    pending.resultHash,
    transcriptHash(await readFile(paused.pipelineState.clarificationPath)),
  );
  const lease = await f.store.acquireRunLease(runId);
  try {
    // Retain the actual result hash but substitute the saved append payload.
    await assert.rejects(
      f.store.transitionRun(lease, {
        pipelineState: {
          ...paused.pipelineState,
          pendingClarificationAppend: {
            ...pending,
            decision: {
              ...pending.decision,
              question: "Which other behavior applies?",
            },
          },
        },
      }),
      { code: "ERR_INVALID_EVENT_LOG" },
    );
  } finally {
    await lease.release();
  }
  const substituted = {
    ...f.store,
    async transitionRun(lease, patch, options) {
      if (patch.pause?.reason === "product_decision_required") {
        const request = patch.pause.inputRequest;
        for (const variant of [
          {
            pause: {
              ...patch.pause,
              inputRequest: {
                ...request,
                questions: [
                  {
                    ...request.questions[0],
                    question: "Which substituted question applies?",
                  },
                ],
              },
            },
          },
          {
            pipelineState: {
              ...patch.pipelineState,
              pendingEdit: {
                ...patch.pipelineState.pendingEdit,
                suspendedState: "POLISH",
              },
            },
          },
        ]) {
          await assert.rejects(
            f.store.transitionRun(lease, { ...patch, ...variant }, options),
            { code: "ERR_INVALID_EVENT_LOG" },
          );
        }
      }
      return f.store.transitionRun(lease, patch, options);
    },
  };
  const { run: recovered } = await f.open(substituted).resume({ runId });
  assert.equal(recovered.pause.reason, "product_decision_required");
  assert.equal(recovered.counters.productDecisions, 1);
  assert.equal(recovered.pipelineState.stagnationCorrection, null);
  assert.equal(recovered.pipelineState.pendingClarificationAppend, null);
  assert.equal(f.invocations.length, 1);
  const history = await f.store.loadRunHistory(runId);
  const authorizations = new Set(
    history.events.flatMap(({ state }) =>
      state.pipelineState.pendingEdit?.action === "product-decision"
        ? [state.pipelineState.pendingEdit.id]
        : [],
    ),
  );
  assert.deepEqual(
    [...authorizations],
    [recovered.pipelineState.pendingEdit.id],
  );
  const directory = await f.store.getRunDirectory(runId);
  const eventsPath = join(directory, "events.jsonl");
  const events = (await readFile(eventsPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map(JSON.parse);
  const last = events.at(-1);
  assert.equal(last.state.revision, recovered.revision);
  last.state.pause.inputRequest.rationale = "Substituted editor rationale.";
  last.state.pause.inputRequest.questions[0].options = ["Substituted option"];
  await writeFile(
    eventsPath,
    `${events.map((event) => JSON.stringify(event)).join("\n")}\n`,
  );
  await writeFile(
    join(directory, "state.json"),
    `${JSON.stringify(last.state)}\n`,
  );
  await assert.rejects(f.open().resume({ runId }), {
    code: "ERR_INVALID_EVENT_LOG",
  });
  assert.equal(
    pending.resultHash,
    transcriptHash(await readFile(paused.pipelineState.clarificationPath)),
  );
  assert.equal(f.invocations.length, 1);
});

test("cold stagnation correction reuses the journaled pre-dispatch inactivity record", async (t) => {
  let fire;
  const f = await polishingStagnationEffects(
    t,
    [
      (request) =>
        new Promise((_resolve, reject) => {
          request.signal.addEventListener(
            "abort",
            () => reject(request.signal.reason),
            { once: true },
          );
          fire();
        }),
    ],
    {
      inactivityTimers: {
        setTimeout(callback) {
          fire = callback;
          return callback;
        },
        clearTimeout(handle) {
          if (fire === handle) fire = undefined;
        },
      },
    },
  );
  const { runId } = f.run;
  const { run: paused } = await f.open().resume({ runId });
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  assert.equal(paused.inactivityRecovery.status, "expired");

  const interruption = new Error(
    "Inactivity reconstruction acknowledgement lost.",
  );
  const interrupted = {
    ...f.store,
    async recordInactivity(lease, recovery, kind) {
      const saved = await f.store.recordInactivity(lease, recovery, kind);
      if (kind === "reconstructing") throw interruption;
      return saved;
    },
  };
  await assert.rejects(
    f.open(interrupted).resume({ runId }),
    (cause) =>
      cause.code === "ERR_INACTIVITY_RECOVERY" && cause.cause === interruption,
  );
  const saved = await f.store.loadRun(runId);
  const correction = saved.pipelineState.stagnationCorrection;
  assert.equal(saved.pause, null);
  assert.equal(saved.activeTurn, null);
  assert.equal(correction.stage, "ready");
  assert.equal(correction.attempts, 1);
  assert.equal(saved.inactivityRecovery.attempt, 2);
  assert.ok(
    saved.inactivityRecovery.reconstructionRevision > correction.retryReadyAt,
  );
  assert.equal(f.invocations.length, 1);

  const { run: recovered } = await f.open().resume({ runId });
  assert.equal(recovered.pause.reason, "product_decision_required");
  assert.equal(f.invocations.length, 2);
  const history = await f.store.loadRunHistory(runId);
  assert.equal(
    history.events.filter(
      ({ activity }) =>
        activity?.actor === "arbiter" &&
        activity.phase === "inactivity" &&
        activity.kind === "reconstructing",
    ).length,
    1,
  );
});

test("cold replay rejects a stagnation rework settlement that omits its workflow effect", async (t) => {
  const f = await polishingStagnationEffects(t, [
    stagnationDirection("REWORK_IMPLEMENTATION"),
  ]);
  const { runId } = f.run;
  const interruption = lostStagnationEffect();
  let previous;
  const store = {
    ...f.store,
    async transitionRun(lease, patch, options) {
      if (
        patch.pipelineState?.stagnationDirection?.direction ===
        "REWORK_IMPLEMENTATION"
      ) {
        previous = await f.store.loadRun(runId);
        await f.store.transitionRun(lease, patch, options);
        throw interruption;
      }
      return f.store.transitionRun(lease, patch, options);
    },
  };
  await assert.rejects(
    f.open(store).resume({ runId }),
    (cause) => cause === interruption,
  );
  const settled = await f.store.loadRun(runId);
  assert.equal(settled.pipelineState.workflowState, "POLISH");
  assert.deepEqual(settled.pipelineState.findings, []);
  assert.equal(settled.pipelineState.candidateReviewResult, null);
  assert.equal(settled.pipelineState.stagnationCorrection, null);

  const directory = await f.store.getRunDirectory(runId);
  const eventsPath = join(directory, "events.jsonl");
  const events = (await readFile(eventsPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map(JSON.parse);
  const last = events.at(-1);
  assert.equal(last.revision, settled.revision);
  last.state.pipelineState = {
    ...previous.pipelineState,
    stagnationArbitrationUsed: true,
    stagnationDirection: settled.pipelineState.stagnationDirection,
    stagnationCorrection: null,
  };
  await writeFile(
    eventsPath,
    `${events.map((event) => JSON.stringify(event)).join("\n")}\n`,
  );
  await writeFile(
    join(directory, "state.json"),
    `${JSON.stringify(last.state)}\n`,
  );
  await assert.rejects(f.open().resume({ runId }), {
    code: "ERR_INVALID_EVENT_LOG",
  });
  assert.equal(f.invocations.length, 1);
});

async function executionStagnationEffects(t, outcomes) {
  const fixture = await operatorFixture(t, "plan-execution");
  const adapter = createExecutionAdapter();
  const fallback = adapter.run.bind(adapter);
  const configuration = {
    ...RUNNER_CONFIGURATION,
    pipelines: {
      "plan-execution": { maxSameFindingRounds: 10, stagnationWindowRounds: 1 },
    },
  };
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const invocations = [];
  let reviews = 0;
  adapter.run = async (request) => {
    if (request.schema === EXECUTION_STAGNATION) {
      assert.equal(request.access, "read-only");
      invocations.push(request);
      return {
        output: "structured",
        structured: {
          ...outcomes.shift(),
          stepAssessment: requestedStepAssessment(request),
        },
        sessionId: `execution-stagnation-${invocations.length}`,
      };
    }
    if (request.schema === EXECUTION_RESOLUTION)
      return {
        output: "structured",
        structured: {
          result: executionResolution({ id: `R${reviews}`, decision: "FIX" }),
        },
        sessionId: request.session?.id ?? `execution-resolution-${reviews}`,
      };
    const response = await fallback(request);
    if (request.schema === CANDIDATE_REVIEW_SCHEMA) {
      const {
        validationChange: _,
        finalizationFindingIds: __,
        validationEvidence: ___,
        ...review
      } = reviewFindings(`R${++reviews}`);
      const result = response.structured.result ?? response.structured;
      Object.assign(result, review);
    }
    return response;
  };
  const open = (runStore = createRunStore({ stateRoot: fixture.stateRoot })) =>
    createRunner({
      adapters: { codex: adapter },
      clarifications: createClarificationService({ interactive: false }),
      git: createGitService(),
      loadConfiguration: configurationLoader(configuration),
      runStore,
    });
  const { run } = await open(store).create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
  });
  const git = async (...args) =>
    (await executeFile("git", ["-C", fixture.projectPath, ...args])).stdout;
  const repository = async () => ({
    head: await git("rev-parse", "HEAD"),
    log: await git("log", "--format=%H %s"),
    refs: await git("for-each-ref"),
  });
  const before = await repository();
  const { run: paused } = await open(store).resume({ runId: run.runId });
  return { fixture, store, open, paused, invocations, before, repository };
}

const executionStagnationRejected = () =>
  executionStagnation("RECONSIDER_FINDINGS", []);
const executionStagnationDecision = () => ({
  ...executionStagnation("PRODUCT_DECISION_REQUIRED"),
  question: "Which behavior should the step keep?",
  options: ["Keep the current behavior", "Adopt the reviewed behavior"],
  whyBlocked: "Both behaviors satisfy the plan but are incompatible.",
  evidence: ["The plan does not select either behavior."],
});

test("Runner consumes a product answer with unowned reconsideration before read-only compatibility", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const git = createGitService();
  const configuration = {
    ...RUNNER_CONFIGURATION,
    pipelines: {
      "plan-execution": {
        automaticCommitSplitting: true,
        preferredCommitLineLimit: 1,
        commitSizeAssessmentMultiplier: 1,
        stagnationWindowRounds: 1,
      },
    },
  };
  const adapter = createExecutionAdapter();
  const fallback = adapter.run;
  let reviewCount = 0;
  let compatibilityTurns = 0;
  adapter.run = async (request) => {
    if (request.schema === COMMIT_SIZE_ASSESSMENT_SCHEMA) {
      assert.equal(request.access, "read-only");
      const { bindingFingerprint } = JSON.parse(
        /Assessment binding \(data\):\n([^\n]+)/u.exec(request.prompt)[1],
      );
      return {
        structured: {
          bindingFingerprint,
          decision: "ATOMIC",
          reason: "Both declarations implement the same behavior.",
          replacementPlan: "",
        },
        sessionId: "atomic-assessment",
      };
    }
    if (request.schema === EXECUTION_RESOLUTION)
      return {
        structured: {
          result: executionResolution({ id: "R1", decision: "FIX" }),
        },
        sessionId: request.session?.id ?? "resolve-first-finding",
      };
    if (request.schema === EXECUTION_STAGNATION) {
      assert.equal(request.access, "read-only");
      return {
        structured: {
          ...executionStagnation("RECONSIDER_FINDINGS", ["R2"]),
          stepAssessment: requestedStepAssessment(request),
        },
        sessionId: "reconsideration",
      };
    }
    if (request.schema === PLAN_COMPATIBILITY_SCHEMA) {
      assert.equal(request.access, "read-only");
      compatibilityTurns++;
      return {
        structured: {
          stepAssessment: requestedStepAssessment(request),
          status: "READY",
          reason: "",
          evidence: [],
        },
        sessionId: request.session?.id ?? "answer-compatibility",
      };
    }
    assert.ok(
      request.schema !== FINALIZATION_SCHEMA &&
        request.access !== "local-commit",
    );
    const response = await fallback(request);
    if (request.schema === IMPLEMENTATION_SCHEMA)
      await writeFile(
        join(request.cwd, "feature.js"),
        "export const value = 1;\nexport const enabled = true;\n",
      );
    if (request.schema === CANDIDATE_REVIEW_SCHEMA) {
      assert.ok(++reviewCount <= 3);
      if (reviewCount === 3)
        assert.match(request.prompt, /as requested by the Arbiter:\nR2/u);
      const {
        validationChange: _,
        finalizationFindingIds: __,
        validationEvidence: ___,
        ...review
      } = reviewCount === 3
        ? reviewProductDecision()
        : reviewFindings(`R${reviewCount}`);
      Object.assign(response.structured.result ?? response.structured, review);
    }
    return response;
  };
  const lost = Object.assign(new Error("Lost clarification acknowledgement."), {
    code: "ERR_RUN_REVISION_CHANGED",
  });
  const open = (runStore) =>
    runnerFor(fixture, { codex: adapter }, { configuration, git, runStore });
  const interruptAfter = (kind) =>
    open({
      ...store,
      async transitionRun(lease, patch, options) {
        const next = await store.transitionRun(lease, patch, options);
        if (
          options?.activity?.phase === "clarification" &&
          options.activity.kind === kind
        )
          throw lost;
        return next;
      },
    });
  const { run: created } = await open().create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
  });
  const { runId } = created;
  const { run: paused } = await open().resume({ runId });
  const { run: saved } = await open().status(runId);
  assert.deepEqual(saved, paused);
  assert.equal(saved.pause.reason, "product_decision_required");
  assert.deepEqual(saved.pipelineState.reviewReconsideration, ["R2"]);
  const assessment = saved.pipelineState.commitSizeAssessment;
  assert.equal(assessment.lineages[0].attempts[0].result.decision, "ATOMIC");
  assert.deepEqual(saved.pipelineState.effectivePlanRevisions.revisions, []);
  const [change] = saved.pipelineState.replacementExecution.inputChanges;
  assert.equal(change.checkpoint, "REVIEW");
  assert.equal(change.after, null);

  const input = {
    runId,
    requestId: saved.pause.inputRequest.id,
    expectedRevision: saved.revision,
    answers: [{ questionId: "decision", answer: "Use behavior A." }],
  };
  const responder = open();
  const { responseHash } = await responder.previewInput(input);
  const { run: submitted } = await responder.submitInput({
    ...input,
    responseHash,
  });
  assert.equal(submitted.pause.inputResponse.transcriptHash, responseHash);
  await assert.rejects(
    interruptAfter("accepted").resume({ runId }),
    (error) => error === lost,
  );

  const cold = open();
  const { run: consumed } = await cold.status(runId);
  assert.equal(consumed.pipelineState.workflowState, "IMPLEMENT");
  assert.equal(consumed.pipelineState.compatibilityCheckRequired, true);
  assert.equal(consumed.pipelineState.clarificationFrozen, false);
  assert.equal(consumed.pipelineState.pendingEdit, null);
  assert.equal(consumed.pause, null);
  assert.equal(consumed.hashes.executionClarifications, responseHash);
  assert.deepEqual(consumed.pipelineState.reviewReconsideration, []);
  assert.deepEqual(
    consumed.pipelineState.replacementExecution.findingAccounting,
    [],
  );
  assert.deepEqual(consumed.pipelineState.commitSizeAssessment, assessment);
  assert.deepEqual(consumed.counters, saved.counters);
  for (const field of [
    "previousFindings",
    "stagnationDirection",
    "disputeHistory",
    "correctionHistory",
    "additionalFixRounds",
  ])
    assert.deepEqual(consumed.pipelineState[field], saved.pipelineState[field]);
  const [acceptedChange] =
    consumed.pipelineState.replacementExecution.inputChanges;
  assert.deepEqual(acceptedChange, { ...change, after: acceptedChange.after });
  assert.match(acceptedChange.after, /^[a-f0-9]{64}$/u);
  assert.equal(compatibilityTurns, 0);
  const history = await store.loadRunHistory(runId);
  const previous = history.events.at(-2).state;
  assert.deepEqual(
    previous.pipelineState.pendingEdit,
    submitted.pipelineState.pendingEdit,
  );
  assert.deepEqual(previous.pause, submitted.pause);
  assert.equal(
    previous.hashes.executionClarifications,
    saved.hashes.executionClarifications,
  );
  assert.equal(history.events.at(-1).activity.kind, "accepted");

  const directory = await store.getRunDirectory(runId);
  const paths = [
    join(directory, "state.json"),
    join(directory, "events.jsonl"),
    consumed.pipelineState.clarificationPath,
  ];
  const readBytes = () => Promise.all(paths.map((path) => readFile(path)));
  const bytes = await readBytes();
  assert.equal(transcriptHash(bytes[2]), responseHash);
  await assert.rejects(
    cold.submitInput({
      ...input,
      responseHash,
      expectedRevision: consumed.revision,
    }),
    { code: "ERR_STALE_INPUT_REQUEST" },
  );
  assert.deepEqual(await readBytes(), bytes);

  const before = await git.snapshot({ projectPath: fixture.projectPath });
  await assert.rejects(
    interruptAfter("compatible").resume({ runId }),
    (error) => error === lost,
  );
  const { run: frozen } = await open().status(runId);
  assert.equal(compatibilityTurns, 1);
  assert.equal(frozen.pipelineState.workflowState, "IMPLEMENT");
  assert.equal(frozen.pipelineState.compatibilityCheckRequired, false);
  assert.equal(frozen.pipelineState.clarificationFrozen, true);
  assert.equal(frozen.hashes.executionClarifications, responseHash);
  assert.deepEqual(await readFile(paths[2]), bytes[2]);
  assert.deepEqual(
    await git.snapshot({ projectPath: fixture.projectPath }),
    before,
  );
  await store.requestOperatorStop({
    runId,
    kind: "cancel_requested",
    expectedRevision: frozen.revision,
    idempotencyKey: "cancel-after-unowned-reconsideration",
  });
  const { run: canceled } = await open().resume({ runId, action: null });
  const reopened = createRunStore({ stateRoot: fixture.stateRoot });
  const reloaded = await reopened.loadRun(runId);
  assert.deepEqual(reloaded, canceled);
  assert.equal(reloaded.pipelineState.workflowState, "CANCELED");
  assert.equal(reloaded.pause.reason, "operator_canceled");
  assert.equal(reloaded.pause.operatorResume.workflowState, "IMPLEMENT");
  assert.equal(reloaded.stopRequest.reconciledRevision, reloaded.revision);
  assert.deepEqual(reloaded.hashes, frozen.hashes);
  const state = normalizeExecutionState(reloaded.pipelineState);
  assert.equal(state.stagnationArbitrationUsed, true);
  assert.equal(state.stagnationDirection.direction, "RECONSIDER_FINDINGS");
  assert.deepEqual(
    state.stagnationDirection,
    frozen.pipelineState.stagnationDirection,
  );
  assert.deepEqual(state.reviewReconsideration, []);
  assert.equal(compatibilityTurns, 1);
  assert.deepEqual(await readFile(paths[2]), bytes[2]);
  assert.deepEqual(
    await git.snapshot({ projectPath: fixture.projectPath }),
    before,
  );
});

test("execution stagnation-output pause retries its spent correction from a fresh Runner", async (t) => {
  const rationale = "Synthetic single-line rationale.";
  for (const retry of ["product decision", "rejected retry"])
    await t.test(retry, async (t) => {
      const f = await executionStagnationEffects(t, [
        executionStagnationRejected(),
        {
          ...executionStagnation("CONTINUE_FIXES"),
          rationale: "Synthetic-tab-marker first.\tSecond part.",
        },
        retry === "product decision"
          ? { ...executionStagnationDecision(), rationale }
          : executionStagnationRejected(),
      ]);
      const { runId } = f.paused;

      assert.deepEqual(f.paused.pause, {
        reason: "arbitration_output_invalid",
        code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
        resumeState: "RESOLVE_FINDINGS",
      });
      assert.equal(f.invocations.length, 2);
      assert.ok(f.invocations[1].prompt.includes(STAGNATION_TEXT_RULE));
      assert.ok(
        f.invocations[1].prompt.includes(
          "Latest Runner-validated rejection: findingIds (nonempty-for-reconsider-findings).",
        ),
      );
      assert.deepEqual(await f.repository(), f.before);
      assert.equal(
        await readFile(join(f.fixture.projectPath, "feature.js"), "utf8"),
        "export const value = 1;\n",
      );
      const control = createMcpControlPlane({
        runner: f.open(),
        runStore: f.store,
      });
      const status = await control.runStatus({ runId });
      assert.equal(
        status.pause.explanation,
        "The bounded automatic stagnation-Arbiter correction remains invalid. Resume retries the same read-only correction; the candidate, findings and budgets are preserved.",
      );
      assert.deepEqual(
        status.pause.evidence,
        ACTIVE_STAGNATION_OUTPUT_EVIDENCE,
      );
      assert.deepEqual(status.pause.nextActions, [
        { type: "resume", action: null },
      ]);
      assert.ok(!JSON.stringify(status.pause).includes("Synthetic-tab-marker"));
      await assert.rejects(
        f.open().resume({
          runId,
          action: { type: "extra-fix-rounds", amount: 1 },
        }),
        /Stagnation arbitration retry is not applicable/u,
      );
      const snapshot = () =>
        createGitService().snapshot({ projectPath: f.fixture.projectPath });
      const beforeResume = await snapshot();

      const { run: resumed } = await f.open().resume({ runId });

      assert.equal(resumed.runId, runId);
      assert.equal(f.invocations.length, 3);
      assert.match(
        f.invocations[2].prompt,
        /Correction diagnostic batch:[\s\S]*stagnation-semantic-contract/u,
      );
      // The cold retry relies on the static rule, not an old rejection.
      assert.ok(f.invocations[2].prompt.includes(STAGNATION_TEXT_RULE));
      assert.ok(
        !f.invocations[2].prompt.includes("Latest Runner-validated rejection"),
      );
      for (const { prompt } of f.invocations)
        assert.ok(!prompt.includes("Synthetic-tab-marker"));
      assert.deepEqual(await snapshot(), beforeResume);
      assert.deepEqual(await f.repository(), f.before);
      assert.equal(
        await readFile(join(f.fixture.projectPath, "feature.js"), "utf8"),
        "export const value = 1;\n",
      );
      if (retry === "product decision") {
        assert.equal(resumed.pause.reason, "product_decision_required");
        assert.equal(resumed.pipelineState.pendingBootstrapCorrection, null);
        assert.deepEqual(
          resumed.pipelineState.workReports
            .filter(({ phase }) => phase === "ARBITRATE_STAGNATION")
            .map(({ arbitration }) => arbitration),
          [{ direction: "PRODUCT_DECISION_REQUIRED", rationale }],
        );
      } else {
        assert.deepEqual(resumed.pause, f.paused.pause);
        assert.deepEqual(
          resumed.pipelineState.pendingBootstrapCorrection,
          f.paused.pipelineState.pendingBootstrapCorrection,
        );
      }
      // Bind each published rejection to the revision that saved its pause.
      const { events } = await f.store.loadRunHistory(runId);
      const pauseRevision = (after, through) =>
        events.find(
          ({ revision, state }, index) =>
            revision > after &&
            revision <= through &&
            state.pause?.reason === "arbitration_output_invalid" &&
            events[index - 1]?.state.pause === null,
        ).revision;
      for (const [revision, rejection] of [
        [
          pauseRevision(0, f.paused.revision),
          "rationale (single-line-without-control-characters)",
        ],
        ...(retry === "rejected retry"
          ? [
              [
                pauseRevision(f.paused.revision, resumed.revision),
                "findingIds (nonempty-for-reconsider-findings)",
              ],
            ]
          : []),
      ]) {
        const { activities } = await control.runActivity({
          runId,
          cursor: revision - 1,
          limit: 1,
        });
        assert.equal(activities.length, 1);
        const [entry] = activities;
        assert.equal(entry.revision, revision);
        assert.deepEqual(
          [entry.actor, entry.phase, entry.kind],
          ["runner", "resolution", "paused"],
        );
        assert.equal(
          entry.message,
          `Plan execution paused: arbitration_output_invalid. Latest Arbiter rejection: ${rejection}.`,
        );
        assert.doesNotMatch(entry.message, /stagnation-semantic-contract/u);
      }
      for (let cursor = 0, more = true; more;) {
        const page = await control.runActivity({ runId, cursor, limit: 100 });
        for (const { message } of page.activities)
          assert.ok(!message.includes("Synthetic-tab-marker"));
        more = page.activities.length === 100;
        cursor = page.cursor;
      }
      assert.deepEqual(
        resumed.pipelineState.bootstrapCorrections,
        f.paused.pipelineState.bootstrapCorrections,
      );
    });
});

test("a lost execution stagnation resume acknowledgement continues durably", async (t) => {
  const f = await executionStagnationEffects(t, [
    executionStagnationRejected(),
    executionStagnationRejected(),
    executionStagnationDecision(),
  ]);
  const { runId } = f.paused;
  const lost = Object.assign(new Error("Lost resume acknowledgement."), {
    code: "ERR_TEST_LOST_ACKNOWLEDGEMENT",
  });
  let acknowledged = false;
  const interrupted = {
    ...f.store,
    async transitionRun(lease, patch, options) {
      const result = await f.store.transitionRun(lease, patch, options);
      if (
        !acknowledged &&
        patch.pause === null &&
        patch.pipelineState?.workflowState === "RESOLVE_FINDINGS"
      ) {
        acknowledged = true;
        throw lost;
      }
      return result;
    },
  };

  await assert.rejects(
    f.open(interrupted).resume({ runId }),
    (cause) => cause === lost,
  );

  const durable = await f.store.loadRun(runId);
  assert.equal(durable.pipelineState.workflowState, "RESOLVE_FINDINGS");
  assert.equal(durable.pause, null);
  assert.deepEqual(
    durable.pipelineState.pendingBootstrapCorrection,
    f.paused.pipelineState.pendingBootstrapCorrection,
  );
  assert.deepEqual(
    durable.pipelineState.bootstrapCorrections,
    f.paused.pipelineState.bootstrapCorrections,
  );
  assert.equal(f.invocations.length, 2);

  const { run: resumed } = await f.open().resume({ runId });

  assert.equal(f.invocations.length, 3);
  assert.match(
    f.invocations[2].prompt,
    /Correction diagnostic batch:[\s\S]*stagnation-semantic-contract/u,
  );
  assert.equal(resumed.pause.reason, "product_decision_required");
  assert.deepEqual(await f.repository(), f.before);
});
