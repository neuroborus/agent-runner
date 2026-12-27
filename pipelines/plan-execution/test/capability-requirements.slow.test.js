import assert from "node:assert/strict";
import test from "node:test";

import { planExecutionPipeline } from "../src/index.js";
import {
  APPLICABILITY_BATCH_SCHEMA,
  SINGLETON_APPLICABILITY_SCHEMA,
} from "../src/bootstrap-unit-schemas.js";
import {
  bootstrapScopeFor,
  normalizeExecutionState,
} from "../src/bootstrap-progress.js";
import { createBootstrapWork } from "../src/bootstrap-units.js";
import { normalizePipelineState } from "../src/workflow-contract.js";
import {
  REQUIRED_CHECKS,
  checkAndFix,
  bootstrapReady,
  clarificationReady,
  reconciliationResolved,
  createFixture,
  implementationCompleted,
  finalizationPassed,
  finalizationFailed,
  resolution,
} from "./support/index.js";

const command = REQUIRED_CHECKS[0].command;
const requirement = (target = command) => ({
  command: target,
  commandIdentity: null,
  capabilities: {
    scratch: true,
    cache: false,
    sourceProjection: false,
    artifacts: [],
  },
  unsupported: [],
  basis: "assigned-executor",
});
const blocked = (target = command) => ({
  status: "BLOCKED",
  blockers: [
    { command: target, reason: "unavailable", evidence: ["Unavailable."] },
  ],
});
const ready = { status: "READY", blockers: [] };

const bootstrapTurns = (mode, worker = bootstrapReady("Worker")) => [
  clarificationReady(),
  worker,
  ...(mode === "lazy" ? [] : [reconciliationResolved()]),
];
const cacheReport = (basis, target) => ({
  command: target,
  commandIdentity: null,
  capabilities: {
    scratch: false,
    cache: true,
    sourceProjection: false,
    artifacts: [],
  },
  unsupported: [],
  basis,
});
const withoutBasis = (report) => {
  const copy = structuredClone(report);
  delete copy.basis;
  return copy;
};

for (const [mode, checkpoint] of [
  ["lazy", "CHECK_AND_FIX"],
  ["combined", "RESOLVE_FINDINGS"],
]) {
  test(`${mode} availability loss blocks ${checkpoint} in the same invocation and retries`, async (t) => {
    let unavailable = true;
    const fixture = await createFixture(t, {
      mode,
      worker: bootstrapTurns(mode),
      workWorker: [
        implementationCompleted(),
        ...(mode === "independent" ? [] : [checkAndFix()]),
        ...(checkpoint === "RESOLVE_FINDINGS"
          ? [
              finalizationFailed("F1"),
              resolution({ id: "F1", decision: "FIX" }),
              checkAndFix(),
            ]
          : []),
        finalizationPassed(),
      ],
      onRequirementInspection() {
        return unavailable &&
          fixture.currentRun.pipelineState.workflowState === checkpoint
          ? blocked()
          : ready;
      },
    });
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "environment_blocked");
    assert.equal(paused.pause.resumeState, checkpoint);
    assert.deepEqual(paused.pipelineState.completedCommits, []);
    const turns = Object.values(fixture.calls).flat().length;
    await fixture.run();
    assert.equal(Object.values(fixture.calls).flat().length, turns);
    unavailable = false;
    assert.equal((await fixture.run()).pipelineState.workflowState, "DONE");
    assert.doesNotThrow(() =>
      normalizePipelineState(fixture.currentRun.pipelineState),
    );
  });
}

const stop = Object.assign(new Error("Interrupted durable checkpoint."), {
  code: "ERR_RUN_REVISION_CHANGED",
});
const supplied = (request) =>
  JSON.parse(
    /Applicability request \(data\):\n([^\n]+)/u.exec(request.prompt)[1],
  );
const correctionBatch = (request, capabilityRequirements) => ({
  result: {
    status: "CATALOG_CORRECTION_REQUIRED",
    unitId: supplied(request).unitId,
    ...(request.schema === APPLICABILITY_BATCH_SCHEMA
      ? { assignments: [] }
      : {}),
    missingCommands: [],
    missingInfrastructure: [],
    capabilityRequirements,
    environmentBlockers: [],
  },
});
// Simulate the saved bytes of a version-39 run: stored reports lack a basis and
// the unfinished catalog is self-consistent with those exact bytes. Such work
// predates the singleton contract and therefore persists no response contract.
function legacyBootstrap(state, pending) {
  const legacyState = structuredClone(state);
  const progress = legacyState.bootstrapProgress.worker;
  if (pending) {
    delete progress.work.applicability;
    progress.work.catalogCorrection.capabilityRequirements =
      progress.work.catalogCorrection.capabilityRequirements.map(withoutBasis);
    return legacyState;
  }
  const { binding, discovery, limits, correctionAttempt } = progress.work;
  progress.work = JSON.parse(
    JSON.stringify(
      createBootstrapWork(
        bootstrapScopeFor(
          legacyState,
          "worker",
          binding.inputFingerprint,
          binding.infrastructureFingerprint,
        ),
        {
          ...discovery,
          capabilityRequirements:
            discovery.capabilityRequirements.map(withoutBasis),
        },
        limits,
        correctionAttempt,
        { legacy: true },
      ),
    ),
  );
  return legacyState;
}

for (const pending of [false, true]) {
  test(`version-39 ${pending ? "pending correction" : "catalog"} rows survive canonical catalog replacement`, async (t) => {
    const observed = cacheReport("read-only-turn", command);
    const legacyRow = withoutBasis(requirement());
    const requests = [];
    let captured;
    let published;
    let reloaded = false;
    let reported = false;
    const fixture = await createFixture(t, {
      mode: "lazy",
      worker: [
        clarificationReady(),
        {
          ...bootstrapReady("Worker"),
          capabilityRequirements: pending ? [] : [requirement()],
        },
        {
          ...bootstrapReady("Corrected Worker"),
          capabilityRequirements: pending
            ? [requirement()]
            : [requirement(), observed],
        },
      ],
      workWorker: [
        implementationCompleted(),
        checkAndFix(),
        finalizationPassed(),
      ],
      onRoleRun(role, request) {
        if (
          ![
            APPLICABILITY_BATCH_SCHEMA,
            SINGLETON_APPLICABILITY_SCHEMA,
          ].includes(request.schema) ||
          reported
        )
          return;
        // Saved version-39 work replays the assignment contract after reload.
        if (reloaded) assert.equal(request.schema, APPLICABILITY_BATCH_SCHEMA);
        if (!pending && !reloaded) return;
        reported = true;
        if (!pending) {
          const work =
            fixture.currentRun.pipelineState.bootstrapProgress.worker.work;
          assert.equal(
            supplied(request).catalogFingerprint,
            work.catalogFingerprint,
          );
          assert.equal(supplied(request).unitId, work.units[0].id);
        }
        return correctionBatch(request, [pending ? requirement() : observed]);
      },
      onTransition(run) {
        const work = run.pipelineState.bootstrapProgress.worker.work;
        if (!captured && work !== null) {
          if (
            pending
              ? work.pendingCorrection === "catalog"
              : work.accepted.length === 0 && work.catalogCorrection === null
          ) {
            captured = structuredClone(run.pipelineState);
            throw stop;
          }
        }
        if (
          reloaded &&
          !published &&
          work?.catalogCorrection === null &&
          work.correctionAttempt === 1
        )
          published = structuredClone(run.pipelineState);
      },
      onRequirementInspection(input) {
        requests.push(structuredClone(input));
        return ready;
      },
    });
    await assert.rejects(fixture.run(), (cause) => cause === stop);
    const saved = legacyBootstrap(captured, pending);
    const bytes = JSON.stringify(saved);
    const migrated = planExecutionPipeline.migrations[39]({
      pipelineState: saved,
    });
    assert.equal(JSON.stringify(migrated), bytes);
    assert.doesNotThrow(() => normalizeExecutionState(migrated));
    const legacyWork = saved.bootstrapProgress.worker.work;
    fixture.persistPipelineState(migrated, { pause: null });
    reloaded = true;

    const done = await fixture.run();
    assert.equal(done.pipelineState.workflowState, "DONE");
    assert.equal(done.pipelineState.bootstrapCorrections.length, 1);
    const work = published.bootstrapProgress.worker.work;
    assert.deepEqual(
      work.discovery.capabilityRequirements,
      pending ? [legacyRow] : [legacyRow, observed],
    );
    assert.equal(work.correctionAttempt, 1);
    assert.equal(work.pendingCorrection, null);
    assert.deepEqual(work.accepted, []);
    assert.notEqual(work.catalogFingerprint, legacyWork.catalogFingerprint);
    assert.notEqual(work.units[0].id, legacyWork.units[0].id);
    assert.doesNotThrow(() => normalizeExecutionState(published));
    assert.deepEqual(
      done.pipelineState.workerValidation.capabilityRequirements,
      work.discovery.capabilityRequirements,
    );
    // The legacy need stays admitted; the read-only observation never is.
    assert.ok(requests.length > 0);
    for (const { requirements } of requests)
      assert.deepEqual(requirements, [
        {
          command,
          commandIdentity: null,
          unsupported: [],
          capabilities: { scratch: true },
        },
      ]);
  });
}
