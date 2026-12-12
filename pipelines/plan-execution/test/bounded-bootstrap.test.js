import assert from "node:assert/strict";
import test from "node:test";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
  migratePlanExecutionStateV27,
  planExecutionPipeline,
} from "../src/index.js";
import {
  APPLICABILITY_BATCH_SCHEMA,
  REPOSITORY_DISCOVERY_SCHEMA,
  SINGLETON_APPLICABILITY_SCHEMA,
} from "../src/bootstrap-unit-schemas.js";
import {
  assertExecutionRun,
  normalizeExecutionState,
} from "../src/bootstrap-progress.js";
import { validationEvidenceFingerprint } from "../src/validation-schedule.js";
import {
  canRecoverLegacyConfirmation,
  prepareLegacyConfirmationRecovery,
} from "../src/legacy-confirmation-recovery.js";
import { FINALIZATION_SCHEMA, REVIEW_SCHEMA } from "../src/schemas.js";
import {
  createFixture,
  bootstrapReady,
  checkAndFix,
  clarificationReady,
  finalizationPassed,
  implementationCompleted,
  reconciliationResolved,
  reviewApproved,
  terminalConfirmation,
  trustedValidationSnapshot,
} from "./support/index.js";
import {
  attachOutputExhaustion,
  outputExhaustion,
} from "../../../test/support/output-exhaustion.js";
import {
  attachAvailability,
  availabilityFailure,
} from "../../../test/support/availability.js";
import { attachInactivity } from "../../../test/support/inactivity.js";

const plan = Array.from(
  { length: 6 },
  (_, index) =>
    `## Commit ${index + 1}: feat(test): add part ${index + 1}\n\nImplement part ${index + 1}.`,
).join("\n\n");
const stop = Object.assign(new Error("Interrupted durable checkpoint."), {
  code: "ERR_RUN_REVISION_CHANGED",
});
const suppliedJson = (request) =>
  /Applicability request \(data\):\n([^\n]+)/u.exec(request.prompt)[1];
const supplied = (request) => JSON.parse(suppliedJson(request));

function unversionedRequest(steps, work, unit) {
  const { binding, catalogFingerprint, discovery } = work;
  const { start, end } = unit;
  return JSON.stringify({
    unitId: validationEvidenceFingerprint({
      binding,
      catalogFingerprint,
      start,
      end,
    }),
    binding,
    catalogFingerprint,
    discovery,
    steps,
  });
}
const ready = (unit) => ({
  result: {
    status: "READY",
    unitId: unit.unitId,
    assignments: unit.discovery.requiredChecks.map(({ id }) => ({
      checkId: id,
      steps: unit.steps.map(({ number }) => number),
    })),
    missingCommands: [],
    missingInfrastructure: [],
    capabilityRequirements: [],
    environmentBlockers: [],
  },
});
// One-step plans use the singleton contract; longer plans assign steps.
const applicability = (schema) =>
  schema === APPLICABILITY_BATCH_SCHEMA ||
  schema === SINGLETON_APPLICABILITY_SCHEMA;
const pauseBeforeWrites = (run) => {
  if (run.pipelineState.resolvedSummary !== null) throw stop;
};

test("discovery batches omitted trusted commands with staging and path diagnostics", async (t) => {
  const trustedValidation = trustedValidationSnapshot();
  const corrected = {
    ...bootstrapReady("Corrected Worker"),
    requiredChecks: [
      { id: "C1", command: trustedValidation.commands[0].command },
    ],
  };
  const fixture = await createFixture(t, {
    trustedValidation,
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        requiredChecks: [{ id: "C1", command: "git diff --cached --check" }],
        validationInfrastructure: ["missing-validation.js"],
      },
      corrected,
      reconciliationResolved(),
    ],
    reviewer: [corrected],
    onTransition: pauseBeforeWrites,
  });
  await assert.rejects(
    fixture.run({ trustedChecks: ["service-check"] }),
    (error) => error === stop,
  );
  assert.deepEqual(
    fixture.currentRun.pipelineState.bootstrapCorrections[0].diagnostics.map(
      ({ field, constraint }) => ({ field, constraint }),
    ),
    [
      {
        field: "requiredChecks[0].command",
        constraint: "staging-independent-validation-command",
      },
      {
        field: "validationInfrastructure[0]",
        constraint: "existing-canonical-repository-file",
      },
      {
        field: "requiredChecks",
        constraint: "includes-runner-trusted-commands",
      },
    ],
  );
  assert.equal(fixture.currentRun.pipelineState.bootstrapCorrections.length, 1);
  assert.equal(
    fixture.currentRun.pipelineState.pendingBootstrapCorrection,
    null,
  );
});

for (const mode of ["independent", "combined", "lazy"]) {
  test(`${mode} reload reuses accepted units and preserves independent discovery before any effect`, async (t) => {
    let interrupted = false;
    const fixture = await createFixture(t, {
      plan,
      mode,
      onTransition(run) {
        if (
          !interrupted &&
          run.pipelineState.bootstrapProgress.worker.work?.accepted.length === 1
        ) {
          interrupted = true;
          throw stop;
        }
        pauseBeforeWrites(run);
      },
    });
    await assert.rejects(fixture.run(), (error) => error === stop);
    const saved = JSON.parse(JSON.stringify(fixture.currentRun.pipelineState));
    const first = saved.bootstrapProgress.worker.work.accepted[0].unitId;
    assert.equal(saved.workerValidation, null);
    assert.equal(saved.validationSchedule, null);
    for (const change of [
      (state) => {
        state.bootstrapProgress.worker.work.accepted[0].unitId = "0".repeat(64);
      },
      (state) => {
        state.bootstrapProgress.worker.work.binding.role = "reviewer";
      },
      (state) => {
        state.bootstrapProgress.worker.subdivisions = 17;
      },
    ]) {
      const invalid = structuredClone(saved);
      change(invalid);
      assert.throws(() => normalizeExecutionState(invalid), {
        code: "ERR_INVALID_PLAN_EXECUTION_STATE",
      });
    }
    fixture.persistPipelineState(saved);
    await assert.rejects(fixture.run(), (error) => error === stop);
    assert.equal(
      fixture.applicabilityCalls.filter(
        (request) => supplied(request).unitId === first,
      ).length,
      1,
    );
    assert.equal(
      fixture.calls.worker.filter(
        ({ schema }) => schema === REPOSITORY_DISCOVERY_SCHEMA,
      ).length,
      1,
    );
    assert.equal(
      fixture.calls.reviewer.filter(
        ({ schema }) => schema === REPOSITORY_DISCOVERY_SCHEMA,
      ).length,
      mode === "lazy" ? 0 : 1,
    );
    assert.ok(
      fixture.applicabilityCalls.every(({ access }) => access === "read-only"),
    );
    assert.deepEqual(
      fixture.currentRun.pipelineState.validationSchedule.steps.map(
        ({ step }) => step,
      ),
      [1, 2, 3, 4, 5, 6],
    );
    const focused = fixture.applicabilityCalls.at(-1);
    assert.doesNotMatch(focused.prompt, /Validated plan \(/u);
    assert.match(focused.recoveryPrompt, /Frozen input hashes/u);
  });
}

test("output exhaustion subdivides only unfinished coverage and survives restart without correction charges", async (t) => {
  let interrupted = false;
  let exhausted = false;
  const fixture = await createFixture(t, {
    plan,
    onRoleRun(role, request) {
      if (role === "worker" && request.schema === APPLICABILITY_BATCH_SCHEMA) {
        const unit = supplied(request);
        if (!exhausted && unit.steps[0].number === 5) {
          exhausted = true;
          throw outputExhaustion();
        }
      }
    },
    onTransition(run) {
      if (
        !interrupted &&
        run.pipelineState.bootstrapProgress.worker.subdivisions === 1
      ) {
        interrupted = true;
        throw stop;
      }
      pauseBeforeWrites(run);
    },
  });
  attachOutputExhaustion(fixture);
  await assert.rejects(fixture.run(), (error) => error === stop);
  fixture.persistPipelineState(
    JSON.parse(JSON.stringify(fixture.currentRun.pipelineState)),
  );
  await assert.rejects(fixture.run(), (error) => error === stop);
  const ranges = fixture.applicabilityCalls
    .filter(({ role }) => role === "worker")
    .map((request) => supplied(request).steps.map(({ number }) => number));
  assert.deepEqual(ranges, [[1, 2, 3, 4], [5, 6], [5], [6]]);
  assert.equal(
    fixture.currentRun.pipelineState.bootstrapProgress.worker.subdivisions,
    1,
  );
  assert.deepEqual(fixture.currentRun.pipelineState.bootstrapCorrections, []);
  assert.equal(fixture.currentRun.counters.fixRounds, 0);
});

test("a charged unversioned catalog correction replays with its accepted batches and allowances", async (t) => {
  const original = bootstrapReady("Worker", [1, 2, 3, 4, 5, 6]);
  const corrected = {
    ...original,
    requiredChecks: [
      ...original.requiredChecks,
      { id: "C2", command: "node validation.js", steps: [1, 2, 3, 4, 5, 6] },
    ],
  };
  let exhausted = false;
  let reported = false;
  const correctionPrompts = [];
  let published;
  const fixture = await createFixture(t, {
    plan,
    worker: [
      clarificationReady(),
      original,
      corrected,
      reconciliationResolved(),
    ],
    onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.schema === REPOSITORY_DISCOVERY_SCHEMA &&
        request.prompt.includes("Correct this accepted catalog")
      ) {
        correctionPrompts.push(request.prompt);
        if (correctionPrompts.length === 1) throw stop;
      }
      if (role !== "worker" || request.schema !== APPLICABILITY_BATCH_SCHEMA)
        return;
      const unit = supplied(request);
      if (!exhausted) {
        exhausted = true;
        throw outputExhaustion();
      }
      if (!reported && unit.steps[0].number === 3) {
        reported = true;
        return {
          result: {
            ...ready(unit).result,
            status: "CATALOG_CORRECTION_REQUIRED",
            assignments: [],
            missingCommands: ["node validation.js"],
          },
        };
      }
    },
    onTransition(run) {
      const state = run.pipelineState;
      if (state.bootstrapProgress.worker.work?.requestVersion !== undefined)
        published ??= structuredClone(state);
      pauseBeforeWrites(run);
    },
  });
  attachOutputExhaustion(fixture);
  await assert.rejects(fixture.run(), (error) => error === stop);
  const pending = JSON.parse(JSON.stringify(fixture.currentRun.pipelineState));
  const saved = pending.bootstrapProgress.worker;
  const { work } = saved;
  assert.equal(work.requestVersion, undefined);
  assert.equal(work.pendingCorrection, "catalog");
  assert.equal(work.correctionAttempt, 1);
  assert.equal(saved.subdivisions, 1);
  assert.equal(work.accepted.length, 1);
  assert.deepEqual(work.accepted[0].assignments, [
    { checkId: "C1", steps: [1, 2] },
  ]);
  assert.deepEqual(
    pending.pendingBootstrapCorrection,
    pending.bootstrapCorrections[0],
  );
  for (const [index, call] of fixture.applicabilityCalls.slice(1).entries()) {
    const unit = work.units[index];
    const json = suppliedJson(call);
    const { steps, unitId } = supplied(call);
    assert.equal(json, unversionedRequest(steps, work, unit));
    assert.equal(unitId, unit.id);
    assert.equal(Buffer.byteLength(json), unit.suppliedBytes);
  }
  assert.deepEqual(
    normalizeExecutionState(pending).bootstrapProgress.worker,
    saved,
  );
  fixture.persistPipelineState(pending);
  await assert.rejects(fixture.run(), (error) => error === stop);
  assert.equal(correctionPrompts.length, 2);
  const correctionData =
    /Correct this accepted catalog and its missing requirements \(data\):\n([^\n]+)/u;
  for (const prompt of correctionPrompts) {
    assert.equal(correctionData.exec(prompt)[1], JSON.stringify(work));
    assert.ok(
      prompt.includes(
        JSON.stringify(pending.pendingBootstrapCorrection, null, 2),
      ),
    );
  }
  assert.equal(published.pendingBootstrapCorrection, null);
  assert.deepEqual(
    published.bootstrapCorrections,
    pending.bootstrapCorrections,
  );
  assert.deepEqual(published.bootstrapProgress.worker.work.accepted, []);
  assert.deepEqual(
    published.bootstrapProgress.worker.work.minimumApplicability,
    work.accepted[0].assignments,
  );
  const state = fixture.currentRun.pipelineState;
  assert.equal(state.bootstrapProgress.worker.subdivisions, 1);
  assert.equal(state.bootstrapCorrections.length, 1);
  assert.equal(state.pendingBootstrapCorrection, null);
  assert.equal(state.workerValidation.requiredChecks.length, 2);
  const requests = fixture.applicabilityCalls
    .filter(({ role }) => role === "worker")
    .map(supplied);
  assert.equal(requests.filter(({ steps }) => steps[0].number === 1).length, 3);
  assert.notEqual(
    requests[1].catalogFingerprint,
    requests.at(-1).catalogFingerprint,
  );
});

test("catalog correction discards prior coverage when an ignored infrastructure file changes", async (t) => {
  const reference = "LOCAL_ARTIFACTS/validation.md";
  const supplement = { id: "C2", command: "node validation.js" };
  const original = bootstrapReady("Worker", [1, 2, 3, 4, 5, 6]);
  const discovery = {
    ...original,
    validationInfrastructure: [...original.validationInfrastructure, reference],
  };
  const corrected = {
    ...discovery,
    requiredChecks: [...discovery.requiredChecks, supplement],
  };
  let charged;
  let invalidated;
  const attempts = [];
  const fixture = await createFixture(t, {
    plan,
    async prepareProject(path) {
      await mkdir(join(path, "LOCAL_ARTIFACTS"));
      await writeFile(join(path, reference), "Original validation.\n");
    },
    worker: [
      clarificationReady(),
      discovery,
      corrected,
      corrected,
      reconciliationResolved(),
    ],
    async onRoleRun(role, request) {
      if (role !== "worker") return;
      if (
        request.schema === REPOSITORY_DISCOVERY_SCHEMA &&
        request.prompt.includes("Correct this accepted catalog")
      ) {
        charged = fixture.currentRun.pipelineState;
        await writeFile(join(request.cwd, reference), "Changed validation.\n");
      }
      if (request.schema !== APPLICABILITY_BATCH_SCHEMA) return;
      const unit = supplied(request);
      attempts.push(unit);
      if (attempts.length === 1) throw outputExhaustion();
      if (attempts.length === 3)
        return {
          result: {
            ...ready(unit).result,
            status: "CATALOG_CORRECTION_REQUIRED",
            assignments: [],
            missingCommands: [supplement.command],
          },
        };
    },
    onTransition(run) {
      const state = run.pipelineState;
      const work = state.bootstrapProgress.worker.work;
      if (charged && invalidated === undefined) {
        assert.equal(work?.requestVersion, undefined);
        if (work === null) invalidated = state;
      }
      pauseBeforeWrites(run);
    },
  });
  attachOutputExhaustion(fixture);
  await assert.rejects(fixture.run(), (error) => error === stop);
  assert.equal(charged.bootstrapProgress.worker.work.accepted.length, 1);
  assert.deepEqual(
    invalidated.pendingBootstrapCorrection,
    charged.pendingBootstrapCorrection,
  );
  assert.deepEqual(
    invalidated.bootstrapCorrections,
    charged.bootstrapCorrections,
  );
  assert.equal(invalidated.bootstrapProgress.worker.subdivisions, 1);
  assert.equal(attempts[3].minimumApplicability, undefined);
  assert.notEqual(
    attempts[3].binding.infrastructureFingerprint,
    attempts[0].binding.infrastructureFingerprint,
  );
  const state = fixture.currentRun.pipelineState;
  assert.deepEqual(state.bootstrapCorrections, charged.bootstrapCorrections);
  assert.equal(state.bootstrapProgress.worker.subdivisions, 1);
  assert.equal(
    state.workerValidation.requiredChecks[1].command,
    supplement.command,
  );
});

test("discovery, applicability and validation migration deliver check ownership to both roles", async (t) => {
  const prompts = [];
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      bootstrapReady("Migrating Worker"),
      reconciliationResolved(),
    ],
    reviewer: [
      bootstrapReady("Reviewer"),
      bootstrapReady("Migrating Reviewer"),
    ],
    onRoleRun(role, { schema, prompt }) {
      if (schema === REPOSITORY_DISCOVERY_SCHEMA || applicability(schema))
        prompts.push({
          key: `${role}:${fixture.currentRun.activeTurn.phase}:${schema === REPOSITORY_DISCOVERY_SCHEMA ? "discovery" : "applicability"}`,
          prompt,
        });
    },
    onTransition(run) {
      if (
        run.pipelineState.workflowState === "IMPLEMENT" &&
        !run.pipelineState.validationMigrationPending
      )
        throw stop;
    },
  });
  await assert.rejects(fixture.run(), (error) => error === stop);
  fixture.persistPipelineState({
    ...fixture.currentRun.pipelineState,
    validationMigrationPending: true,
    validationScopeLegacy: true,
    validationSchedule: null,
    workerValidation: null,
    reviewerValidation: null,
  });
  await assert.rejects(fixture.run(), (error) => error === stop);

  assert.deepEqual(
    [...new Set(prompts.map(({ key }) => key))].sort(),
    ["reviewer", "worker"]
      .flatMap((role) =>
        ["bootstrap", "validation-migration"].flatMap((phase) => [
          `${role}:${phase}:applicability`,
          `${role}:${phase}:discovery`,
        ]),
      )
      .sort(),
  );
  for (const { key, prompt } of prompts) {
    if (key.endsWith(":applicability")) {
      assert.match(prompt, /Catalog correction never adds post-completion/u);
      continue;
    }
    assert.match(prompt, /determine the owner and checkpoint/u);
    assert.match(prompt, /selected Runner-trusted commands, which remain/u);
    assert.match(prompt, /mandatory external acceptance, not a pipeline/u);
    assert.match(prompt, /expected to fail never becomes a PASS-required/u);
    assert.match(prompt, /never drops other genuine in-scope requirements/u);
  }
});

for (const target of ["discovery", "indivisible", "mutation", "input-drift"]) {
  test(`${target} cannot accept partial bootstrap or acquire writable authority`, async (t) => {
    let affected = false;
    const fixture = await createFixture(t, {
      onRoleRun(role, request) {
        if (role !== "worker" || affected) return;
        if (
          target === "discovery" &&
          request.schema === REPOSITORY_DISCOVERY_SCHEMA
        ) {
          affected = true;
          throw outputExhaustion();
        }
        if (target !== "discovery" && applicability(request.schema)) {
          affected = true;
          if (target === "indivisible") throw outputExhaustion();
          return writeFile(
            target === "mutation"
              ? join(fixture.projectPath, "source.js")
              : fixture.clarificationPath,
            "Unexpected drift.\n",
          );
        }
      },
    });
    attachOutputExhaustion(fixture);
    const result = await fixture.run();
    assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(
      result.pause.reason,
      target === "mutation"
        ? "read_only_agent_mutated_repository"
        : target === "input-drift"
          ? "clarifications_changed"
          : "output_exhausted",
    );
    assert.equal(result.pipelineState.workerValidation, null);
    assert.equal(result.pipelineState.requiredChecks, null);
    assert.equal(result.pipelineState.bootstrapProgress.worker.subdivisions, 0);
    assert.ok(
      Object.values(fixture.calls)
        .flat()
        .every(({ access }) => access === "read-only"),
    );
  });
}

test("version-27 migration retains complete evidence, amendments, counters and consumed effects without batch proof", async (t) => {
  let legacy;
  const fixture = await createFixture(t, {
    onCommitVerify() {
      if (!legacy) {
        legacy = structuredClone(fixture.currentRun.pipelineState);
        delete legacy.bootstrapProgress;
        throw stop;
      }
    },
  });
  await assert.rejects(fixture.run(), (error) => error === stop);
  const migrated = migratePlanExecutionStateV27({ pipelineState: legacy });
  const { bootstrapProgress, ...retained } = migrated;
  assert.deepEqual(retained, legacy);
  assert.deepEqual(bootstrapProgress, {
    worker: { work: null, subdivisions: 0 },
    reviewer: { work: null, subdivisions: 0 },
  });
  fixture.persistPipelineState(migrated);
  const before = fixture.calls.worker.length;
  const completed = await fixture.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(fixture.calls.worker.length, before);
  assert.equal(completed.pipelineState.completedCommits.length, 1);
});

for (const kind of ["availability", "inactivity"]) {
  test(`version-27 migration resumes saved ${kind} retries without renewing allowances`, async (t) => {
    let migrating = false;
    let attempts = 0;
    let inactivity;
    const fixture = await createFixture(t, {
      mode: "combined",
      worker: [
        clarificationReady(),
        bootstrapReady("Worker"),
        reconciliationResolved(),
        bootstrapReady("Migrating Worker"),
        reconciliationResolved(),
      ],
      reviewer: [
        bootstrapReady("Reviewer"),
        bootstrapReady("Migrating Reviewer"),
      ],
      onTransition(run) {
        if (
          run.pipelineState.workflowState === "IMPLEMENT" &&
          (!migrating || !run.pipelineState.validationMigrationPending)
        )
          throw stop;
      },
      onRoleRun(role, request) {
        if (!migrating) return;
        assert.equal(request.access, "read-only");
        assert.deepEqual(fixture.currentRun.activeTurn, {
          role,
          phase: "validation-migration",
        });
        if (role !== "worker" || request.schema !== REPOSITORY_DISCOVERY_SCHEMA)
          return;
        if (++attempts !== 1) return;
        if (kind === "availability") throw availabilityFailure();
        return inactivity.expire(request);
      },
    });
    await assert.rejects(fixture.run(), (error) => error === stop);
    migrating = true;
    const legacy = structuredClone(fixture.currentRun.pipelineState);
    delete legacy.bootstrapProgress;
    Object.assign(legacy, {
      validationMigrationPending: true,
      validationScopeLegacy: true,
      validationSchedule: null,
      workerValidation: null,
      reviewerValidation: null,
    });
    fixture.persistPipelineState(
      migratePlanExecutionStateV27({ pipelineState: legacy }),
    );
    const checkpoint = "implement:read-only:validation-migration";
    const field =
      kind === "availability" ? "availabilityRetry" : "inactivityRecovery";
    const counters = structuredClone(fixture.currentRun.counters);
    if (kind === "availability") {
      attachAvailability(fixture, {
        onSchedule(run) {
          if (run.availabilityRetry.attempt === 2) throw stop;
        },
      });
      await fixture.runtime.availability.schedule({
        cause: availabilityFailure(),
        role: "worker",
        checkpoint,
        repository: legacy.repositoryBaseline,
      });
    } else {
      inactivity = await attachInactivity(fixture);
      await fixture.runtime.transition({
        inactivityRecovery: {
          role: "worker",
          checkpoint,
          attempt: 1,
          status: "expired",
          expiryRevision: fixture.currentRun.revision + 1,
          reconstructionRevision: null,
          configurationFingerprint:
            fixture.currentRun.providerInactivityFingerprint,
          contentFingerprint: legacy.repositoryBaseline.contentFingerprint,
        },
      });
      inactivity.restart();
    }
    const saved = structuredClone(fixture.currentRun[field]);
    fixture.persistPipelineState(
      migratePlanExecutionStateV27({
        ...fixture.currentRun,
        pipelineStateVersion: 27,
        pipelineState: JSON.parse(JSON.stringify(legacy)),
      }),
    );
    assert.deepEqual(fixture.currentRun[field], saved);
    for (const invalid of [
      "implement:workspace-write:validation-migration",
      "finalize:read-only:validation-migration",
    ]) {
      await fixture.runtime.transition({
        [field]: { ...saved, checkpoint: invalid },
      });
      await assert.rejects(fixture.run(), {
        code:
          kind === "availability"
            ? "ERR_AVAILABILITY_RECOVERY"
            : "ERR_INACTIVITY_RECOVERY",
      });
      assert.equal(attempts, 0);
    }
    await fixture.runtime.transition({ [field]: saved });
    if (kind === "availability") {
      await assert.rejects(fixture.run(), {
        code: "ERR_AVAILABILITY_RECOVERY",
      });
      assert.equal(fixture.currentRun.availabilityRetry.id, saved.id);
    } else {
      const paused = await fixture.run();
      assert.equal(paused.pause.reason, "backend_unavailable");
      assert.equal(paused.pause.code, "ERR_PROVIDER_INACTIVE");
      assert.ok(
        paused.inactivityRecovery.reconstructionRevision > saved.expiryRevision,
      );
    }
    assert.equal(attempts, 1);
    assert.equal(fixture.currentRun[field].checkpoint, checkpoint);
    assert.equal(fixture.currentRun[field].attempt, 2);
    assert.deepEqual(fixture.currentRun.counters, counters);
    fixture.persistPipelineState(
      JSON.parse(JSON.stringify(fixture.currentRun.pipelineState)),
    );
    inactivity?.restart();
    await assert.rejects(fixture.run(), (error) => error === stop);
    assert.equal(attempts, 2);
    assert.equal(fixture.currentRun[field], null);
    assert.equal(
      fixture.currentRun.pipelineState.validationMigrationPending,
      false,
    );
    assert.deepEqual(fixture.currentRun.counters, counters);
    assert.deepEqual(fixture.currentRun.pipelineState.bootstrapCorrections, []);
  });
}

for (const target of ["discovery", "indivisible"]) {
  test(`${target} validation-migration exhaustion pauses and resumes at its read-only checkpoint`, async (t) => {
    let migrating = false;
    let exhausted = false;
    const fixture = await createFixture(t, {
      mode: "combined",
      worker: [
        clarificationReady(),
        bootstrapReady("Worker"),
        reconciliationResolved(),
        bootstrapReady("Migrating Worker"),
        reconciliationResolved(),
      ],
      reviewer: [
        bootstrapReady("Reviewer"),
        bootstrapReady("Migrating Reviewer"),
      ],
      workWorker: [
        implementationCompleted(),
        checkAndFix(),
        finalizationPassed(),
      ],
      onTransition(run) {
        if (!migrating && run.pipelineState.workflowState === "IMPLEMENT")
          throw stop;
      },
      onRoleRun(role, request) {
        if (
          migrating &&
          !exhausted &&
          role === "worker" &&
          (target === "discovery"
            ? request.schema === REPOSITORY_DISCOVERY_SCHEMA
            : applicability(request.schema))
        ) {
          exhausted = true;
          throw outputExhaustion();
        }
      },
    });
    attachOutputExhaustion(fixture);
    await assert.rejects(fixture.run(), (error) => error === stop);
    const initial = structuredClone(fixture.currentRun.pipelineState);
    const initialCounters = structuredClone(fixture.currentRun.counters);
    fixture.persistPipelineState({
      ...initial,
      validationMigrationPending: true,
      validationScopeLegacy: true,
      validationSchedule: null,
      workerValidation: null,
      reviewerValidation: null,
    });
    migrating = true;
    const paused = await fixture.run();
    assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.deepEqual(paused.pause, {
      reason: "output_exhausted",
      code: "ERR_OUTPUT_EXHAUSTED",
      resumeState: "IMPLEMENT",
      role: "worker",
      checkpoint: "validation-migration:read-only:validation-migration",
    });
    assert.equal(paused.activeTurn, null);
    assert.equal(paused.pipelineState.workerValidation, null);
    assert.equal(paused.pipelineState.bootstrapProgress.worker.subdivisions, 0);
    assert.deepEqual(paused.pipelineState.bootstrapCorrections, []);
    assert.deepEqual(paused.counters, initialCounters);
    assert.throws(
      () =>
        assertExecutionRun({
          ...paused,
          pipelineState: { ...initial, workflowState: "WAITING_FOR_USER" },
        }),
      { code: "ERR_INVALID_PLAN_EXECUTION_STATE" },
    );
    fixture.persistPipelineState(
      JSON.parse(JSON.stringify(paused.pipelineState)),
    );
    const completed = await fixture.run();
    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(completed.pipelineState.completedCommits.length, 1);
    assert.deepEqual(completed.pipelineState.bootstrapCorrections, []);
    assert.equal(
      fixture.calls.worker.filter(
        ({ schema }) => schema === REPOSITORY_DISCOVERY_SCHEMA,
      ).length,
      target === "discovery" ? 3 : 2,
    );
  });
}

test("interrupted migration batches reject repository drift and retire stale proof without renewing allowances", async (t) => {
  let migrating = false;
  let attempts = 0;
  const fixture = await createFixture(t, {
    plan,
    mode: "combined",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker", [1, 2, 3, 4, 5, 6]),
      reconciliationResolved(),
      bootstrapReady("Migrating Worker", [1, 2, 3, 4, 5, 6]),
    ],
    onTransition(run) {
      if (!migrating && run.pipelineState.workflowState === "IMPLEMENT")
        throw stop;
    },
    onRoleRun(role, request) {
      if (
        !migrating ||
        role !== "worker" ||
        request.schema !== APPLICABILITY_BATCH_SCHEMA
      )
        return;
      attempts++;
      if (attempts === 1)
        return {
          result: { ...ready(supplied(request)).result, assignments: [] },
        };
      if (attempts === 2) throw outputExhaustion();
      if (attempts === 4) throw stop;
    },
  });
  attachOutputExhaustion(fixture);
  await assert.rejects(fixture.run(), (error) => error === stop);
  fixture.persistPipelineState({
    ...fixture.currentRun.pipelineState,
    validationMigrationPending: true,
    validationScopeLegacy: true,
    validationSchedule: null,
    workerValidation: null,
    reviewerValidation: null,
  });
  migrating = true;
  const finishAgentTurn = fixture.runtime.finishAgentTurn;
  fixture.runtime.finishAgentTurn = (...args) => {
    if (attempts === 4) throw stop;
    return finishAgentTurn(...args);
  };
  await assert.rejects(fixture.run(), (error) => error === stop);
  fixture.runtime.finishAgentTurn = finishAgentTurn;
  const interrupted = fixture.currentRun.activeTurn;
  const saved = JSON.parse(JSON.stringify(fixture.currentRun.pipelineState));
  assert.equal(saved.bootstrapProgress.worker.work.accepted.length, 1);
  assert.equal(saved.bootstrapProgress.worker.subdivisions, 1);
  assert.equal(saved.bootstrapCorrections.length, 1);
  fixture.persistPipelineState(saved);
  await writeFile(
    join(fixture.projectPath, "source.js"),
    "Unexpected drift.\n",
  );
  const paused = await fixture.run();
  assert.deepEqual(interrupted, {
    role: "worker",
    phase: "validation-migration",
  });
  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "read_only_agent_mutated_repository");
  assert.deepEqual(
    paused.pipelineState.repositoryBaseline,
    saved.repositoryBaseline,
  );
  assert.equal(paused.pipelineState.bootstrapProgress.worker.work, null);
  assert.equal(paused.pipelineState.bootstrapProgress.worker.subdivisions, 1);
  assert.deepEqual(
    paused.pipelineState.bootstrapCorrections,
    saved.bootstrapCorrections,
  );
  assert.equal(paused.pipelineState.workerValidation, null);
  assert.equal(paused.pipelineState.requiredChecks, null);
  assert.equal(attempts, 4);
});

test("invalid-unit correction survives output subdivision and reload without a second semantic attempt", async (t) => {
  let attempts = 0;
  let interrupted = false;
  const fixture = await createFixture(t, {
    plan,
    onRoleRun(role, request) {
      if (role !== "worker" || request.schema !== APPLICABILITY_BATCH_SCHEMA)
        return;
      attempts++;
      if (attempts === 1)
        return {
          result: { ...ready(supplied(request)).result, assignments: [] },
        };
      if (attempts === 2) throw outputExhaustion();
    },
    onTransition(run) {
      if (
        !interrupted &&
        run.pipelineState.bootstrapProgress.worker.subdivisions === 1
      ) {
        interrupted = true;
        throw stop;
      }
      pauseBeforeWrites(run);
    },
  });
  attachOutputExhaustion(fixture);
  await assert.rejects(fixture.run(), (error) => error === stop);
  const saved = JSON.parse(JSON.stringify(fixture.currentRun.pipelineState));
  assert.equal(saved.bootstrapProgress.worker.work.pendingCorrection, "unit");
  assert.equal(saved.bootstrapProgress.worker.work.correctionAttempt, 1);
  fixture.persistPipelineState(saved);
  await assert.rejects(fixture.run(), (error) => error === stop);
  assert.equal(fixture.currentRun.pipelineState.bootstrapCorrections.length, 1);
  assert.equal(
    fixture.currentRun.pipelineState.pendingBootstrapCorrection,
    null,
  );
  assert.equal(fixture.currentRun.counters.fixRounds, 0);
});

test("an exhausted persisted subdivision allowance pauses the unfinished unit without replenishment", async (t) => {
  let interrupted = false;
  let exhaust = false;
  const fixture = await createFixture(t, {
    plan,
    onRoleRun(role, request) {
      if (
        exhaust &&
        role === "worker" &&
        request.schema === APPLICABILITY_BATCH_SCHEMA
      )
        throw outputExhaustion();
    },
    onTransition(run) {
      if (
        !interrupted &&
        run.pipelineState.bootstrapProgress.worker.work?.accepted.length === 1
      ) {
        interrupted = true;
        throw stop;
      }
    },
  });
  attachOutputExhaustion(fixture);
  await assert.rejects(fixture.run(), (error) => error === stop);
  const saved = structuredClone(fixture.currentRun.pipelineState);
  // Earlier invalidated catalogs may have consumed this allowance without
  // leaving their retired units in the current catalog's partition.
  saved.bootstrapProgress.worker.subdivisions = 16;
  fixture.persistPipelineState(saved);
  exhaust = true;
  for (let attempt = 0; attempt < 2; attempt++) {
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "output_exhausted");
    assert.equal(
      paused.pipelineState.bootstrapProgress.worker.subdivisions,
      16,
    );
    assert.equal(
      paused.pipelineState.bootstrapProgress.worker.work.accepted.length,
      1,
    );
    assert.equal(paused.pipelineState.workerValidation, null);
    assert.deepEqual(paused.pipelineState.bootstrapCorrections, []);
  }
});

test("version-27 unfinished roles rediscover independently while compatible complete inventories remain accepted", async (t) => {
  let interrupted = false;
  const fixture = await createFixture(t, {
    plan,
    onRoleRun(role, request) {
      if (
        !interrupted &&
        role === "reviewer" &&
        request.schema === REPOSITORY_DISCOVERY_SCHEMA
      ) {
        interrupted = true;
        throw stop;
      }
    },
    onTransition: pauseBeforeWrites,
  });
  await assert.rejects(fixture.run(), (error) => error === stop);
  const legacy = JSON.parse(JSON.stringify(fixture.currentRun.pipelineState));
  const accepted = legacy.workerValidation;
  delete legacy.bootstrapProgress;
  const migrated = migratePlanExecutionStateV27({ pipelineState: legacy });
  assert.equal(migrated.bootstrapProgress.reviewer.work, null);
  assert.deepEqual(migrated.workerValidation, accepted);
  fixture.persistPipelineState(migrated);
  await assert.rejects(fixture.run(), (error) => error === stop);
  assert.deepEqual(fixture.currentRun.pipelineState.workerValidation, accepted);
  assert.equal(
    fixture.calls.worker.filter(
      ({ schema }) => schema === REPOSITORY_DISCOVERY_SCHEMA,
    ).length,
    1,
  );
  assert.equal(
    fixture.calls.reviewer.filter(
      ({ schema }) => schema === REPOSITORY_DISCOVERY_SCHEMA,
    ).length,
    2,
  );
  assert.equal(
    fixture.applicabilityCalls.filter(({ role }) => role === "reviewer").length,
    2,
  );
});

test("confirmation recovery retains journal proof across bounded validation migration", async (t) => {
  const failure = Object.assign(new Error("Confirmation turn failed."), {
    code: "ERR_CODEX_TURN_FAILED",
    diagnosticClass: "turn_other",
  });
  const fixture = await createFixture(t, {
    mode: "combined",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      bootstrapReady("Migrating Worker"),
      reconciliationResolved(),
    ],
    reviewer: [
      bootstrapReady("Reviewer"),
      bootstrapReady("Migrating Reviewer"),
    ],
    workWorker: [
      implementationCompleted(),
      checkAndFix(),
      finalizationPassed(),
    ],
    onRoleRun(_role, request) {
      if (request.schema === REVIEW_SCHEMA) throw failure;
    },
  });
  const events = [];
  const record = (activity = null) => {
    const state = structuredClone(fixture.currentRun);
    events.push({
      runId: state.runId,
      revision: state.revision,
      state,
      activity,
    });
  };
  record();
  let interrupted = false;
  for (const name of [
    "transition",
    "startAgentTurn",
    "finishAgentTurn",
    "recordChildSession",
  ]) {
    const original = fixture.runtime[name].bind(fixture.runtime);
    fixture.runtime[name] = async (...args) => {
      const run = await original(...args);
      record(
        name === "startAgentTurn"
          ? { actor: args[0].role, phase: args[0].phase, kind: "turn-started" }
          : name === "transition"
            ? (args[1]?.activity ?? null)
            : null,
      );
      if (!interrupted && run.pipelineState.workflowState === "IMPLEMENT") {
        interrupted = true;
        throw stop;
      }
      return run;
    };
  }
  await assert.rejects(fixture.run(), (error) => error === stop);
  fixture.persistPipelineState({
    ...fixture.currentRun.pipelineState,
    validationMigrationPending: true,
    validationScopeLegacy: true,
    validationSchedule: null,
    workerValidation: null,
    reviewerValidation: null,
  });
  record();
  await assert.rejects(fixture.run(), (error) => error === failure);
  const failed = fixture.currentRun;
  const migrationTurns = events.filter(
    ({ activity }) =>
      activity?.kind === "turn-started" &&
      activity.phase === "validation-migration",
  );
  assert.deepEqual(
    migrationTurns.map(({ activity }) => activity.actor),
    ["worker", "worker", "reviewer", "reviewer", "worker"],
  );
  assert.ok(
    migrationTurns.every(
      ({ state }) =>
        state.pipelineState.workflowState === "IMPLEMENT" &&
        state.pipelineState.validationMigrationPending,
    ),
  );
  const prepare = (history) =>
    prepareLegacyConfirmationRecovery(
      failed,
      { run: failed, events: history },
      (run) => run,
    );
  await prepare(events);
  assert.equal(canRecoverLegacyConfirmation(failed), true);

  const invalid = structuredClone(events);
  for (const event of invalid) {
    if (event.state.activeTurn?.phase !== "implement") continue;
    event.state.activeTurn.phase = "validation-migration";
    if (event.activity?.kind === "turn-started")
      event.activity.phase = "validation-migration";
  }
  await prepare(invalid);
  assert.equal(canRecoverLegacyConfirmation(failed), false);

  const unreviewed = structuredClone(events);
  unreviewed.find(
    ({ activity }) =>
      activity?.actor === "reviewer" && activity.kind === "approved",
  ).activity = null;
  await prepare(unreviewed);
  assert.equal(canRecoverLegacyConfirmation(failed), false);
});

test("one-step discovery correction and Reviewer-only checks derive singleton coverage before writes", async (t) => {
  let interrupted = false;
  const reviewerCheck = { id: "C2", command: "node reviewer-check.js" };
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        requiredChecks: [{ id: "C1", command: "git diff --cached --check" }],
      },
      bootstrapReady("Corrected Worker"),
      reconciliationResolved(),
    ],
    reviewer: [
      {
        ...bootstrapReady("Reviewer"),
        requiredChecks: [
          ...bootstrapReady("Reviewer").requiredChecks,
          { ...reviewerCheck, steps: [1] },
        ],
      },
    ],
    onRoleRun(role, request) {
      if (!applicability(request.schema)) return;
      // The response contract is durable before the unfinished unit runs.
      assert.equal(request.schema, SINGLETON_APPLICABILITY_SCHEMA);
      assert.equal(
        fixture.currentRun.pipelineState.bootstrapProgress[role].work
          .applicability,
        "singleton",
      );
    },
    onTransition(run) {
      if (
        !interrupted &&
        run.pipelineState.bootstrapProgress.worker.work?.accepted.length === 1
      ) {
        interrupted = true;
        throw stop;
      }
      pauseBeforeWrites(run);
    },
  });
  await assert.rejects(fixture.run(), (error) => error === stop);
  const saved = JSON.parse(JSON.stringify(fixture.currentRun.pipelineState));
  assert.equal(saved.workerValidation, null);
  assert.deepEqual(
    saved.bootstrapProgress.worker.work.accepted[0].assignments,
    [{ checkId: "C1", steps: [1] }],
  );
  assert.deepEqual(
    saved.bootstrapCorrections.map(({ diagnostics }) =>
      diagnostics.map(({ role, field }) => [role, field]),
    ),
    [[["worker", "requiredChecks[0].command"]]],
  );
  fixture.persistPipelineState(saved);
  await assert.rejects(fixture.run(), (error) => error === stop);
  const state = fixture.currentRun.pipelineState;
  const fast = { id: "C1", command: "npm test", steps: [1] };
  assert.deepEqual(state.workerValidation.requiredChecks, [fast]);
  assert.deepEqual(state.reviewerValidation.requiredChecks, [
    fast,
    { ...reviewerCheck, steps: [1] },
  ]);
  assert.deepEqual(state.validationSchedule.steps, [
    { step: 1, commandIndexes: [0, 1] },
  ]);
  assert.deepEqual(
    state.requiredChecks.map(({ command }) => command),
    ["npm test", reviewerCheck.command],
  );
  assert.equal(state.bootstrapCorrections.length, 1);
  assert.deepEqual(
    fixture.applicabilityCalls.map(({ role }) => role),
    ["worker", "reviewer"],
  );
  assert.ok(
    Object.values(fixture.calls)
      .flat()
      .every(({ access }) => access === "read-only"),
  );
});

test("a catalog report after the spent Worker correction fails with its initial bootstrap boundary", async (t) => {
  const missing = "node validation.js";
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        requiredChecks: [{ id: "C1", command: "git diff --cached --check" }],
      },
      bootstrapReady("Corrected Worker"),
    ],
    onRoleRun(role, request) {
      if (
        role !== "worker" ||
        request.schema !== SINGLETON_APPLICABILITY_SCHEMA
      )
        return;
      return {
        result: {
          status: "CATALOG_CORRECTION_REQUIRED",
          unitId: supplied(request).unitId,
          missingCommands: [missing],
          missingInfrastructure: [],
          capabilityRequirements: [],
          environmentBlockers: [],
        },
      };
    },
    onTransition: pauseBeforeWrites,
  });
  const code = "ERR_INVALID_PLAN_EXECUTION_OUTPUT";
  await assert.rejects(fixture.run(), (error) => error.code === code);
  const failed = fixture.currentRun;
  assert.equal(failed.pipelineState.workflowState, "FAILED");
  assertExecutionRun(failed);
  assert.deepEqual(failed.pause, {
    reason: "internal_failure",
    code,
    diagnostic: {
      role: "worker",
      phase: "bootstrap",
      contract: "bootstrap-catalog-correction",
      field: "catalogCorrection",
      constraint: "role-correction-exhausted",
    },
  });
  const projection = planExecutionPipeline.projections.pause(failed);
  assert.deepEqual(projection.evidence, [
    "bootstrap catalog-correction: worker catalogCorrection (role-correction-exhausted).",
  ]);
  assert.deepEqual(projection.nextActions, []);
  const saved = structuredClone(failed);
  saved.pause.diagnostic.contract = "bootstrap";
  assert.deepEqual(planExecutionPipeline.projections.pause(saved).evidence, []);
  const activity = fixture.transitions.find(
    ({ options }) => options?.activity?.kind === "failed",
  ).options.activity;
  assert.ok(
    activity.message.includes(
      "(worker/bootstrap catalogCorrection: role-correction-exhausted)",
    ),
  );
  const state = failed.pipelineState;
  assert.equal(state.bootstrapCorrections.length, 1);
  assert.ok(
    state.bootstrapCorrections
      .flatMap(({ diagnostics }) => diagnostics)
      .every(({ contract }) => contract === "bootstrap"),
  );
  assert.ok(
    fixture.calls.worker.every(
      ({ prompt }) => !prompt.includes("Correct this accepted catalog"),
    ),
  );
  assert.equal(state.workerValidation, null);
  assert.ok(
    [
      ...Object.values(fixture.calls).flat(),
      ...fixture.applicabilityCalls,
      ...fixture.contextCalls,
    ].every(({ access }) => access === "read-only"),
  );
  assert.doesNotMatch(
    JSON.stringify([projection, activity]),
    /node validation\.js/u,
  );
});

test("independent confirmation preserves the Reviewer supplement ahead of final hygiene", async (t) => {
  const fast = { id: "C1", command: "npm test" };
  const hygiene = { id: "C2", command: "git diff --check HEAD" };
  const supplement = { id: "C9", command: "node review-check.js" };
  const reference = "review-guidance.md";
  const trustedValidation = trustedValidationSnapshot([
    {
      alias: "head-hygiene",
      command: hygiene.command,
      executable: "git",
      arguments: ["diff", "--check", "HEAD"],
    },
  ]);
  const base = (role) => ({
    ...bootstrapReady(role),
    requiredChecks: [fast, hygiene],
  });
  const original = base("Reviewer");
  const corrected = {
    ...original,
    requiredChecks: [fast, supplement, hygiene],
    validationInfrastructure: [...original.validationInfrastructure, reference],
  };
  const activeSupplement = { ...supplement, id: "C3" };
  const established = [fast, hygiene, activeSupplement];
  const amended = [fast, activeSupplement, hygiene];
  const confirmationCalls = [];
  let originalWork;
  let originalRequest;
  let correctedWork;
  let acceptedWorker;
  let initialInventory;
  let fingerprintedBeforePublication = false;
  const fixture = await createFixture(t, {
    prepareProject: (path) =>
      writeFile(join(path, reference), "Review guidance.\n"),
    trustedValidation,
    worker: [clarificationReady(), base("Worker"), reconciliationResolved()],
    reviewer: [original, corrected],
    workWorker: [
      implementationCompleted(),
      {
        ...finalizationPassed(),
        requiredChecks: amended,
        validationInfrastructure: corrected.validationInfrastructure,
        checks: amended.map(({ id, command }) => ({
          checkId: id,
          command,
          status: id === hygiene.id ? "NOT_RUN" : "PASS",
          evidence: ["Model-free fixture evidence."],
        })),
      },
    ],
    workReviewer: [
      reviewApproved(),
      terminalConfirmation(reviewApproved("ACCEPTED")),
    ],
    onRoleRun(role, request) {
      const state = fixture.currentRun.pipelineState;
      if (request.schema === FINALIZATION_SCHEMA)
        initialInventory = state.requiredChecks;
      if (request.schema === REVIEW_SCHEMA)
        confirmationCalls.push({ role, request });
      if (role !== "reviewer" || !applicability(request.schema)) return;
      assert.equal(request.access, "read-only");
      assert.equal(request.schema, SINGLETON_APPLICABILITY_SCHEMA);
      const work = state.bootstrapProgress.reviewer.work;
      if (work.requestVersion !== undefined) {
        correctedWork = work;
        assert.deepEqual(state.workerValidation, acceptedWorker);
        assert.equal(state.pendingBootstrapCorrection, null);
        return;
      }
      const { unitId, steps } = supplied(request);
      assert.equal(
        suppliedJson(request),
        unversionedRequest(steps, work, work.units[0]),
      );
      if (originalWork === undefined) {
        originalWork = work;
        originalRequest = suppliedJson(request);
        acceptedWorker = state.workerValidation;
        throw stop;
      }
      assert.equal(suppliedJson(request), originalRequest);
      assert.deepEqual(work, originalWork);
      return {
        result: {
          status: "CATALOG_CORRECTION_REQUIRED",
          unitId,
          missingCommands: [supplement.command],
          missingInfrastructure: [reference],
          capabilityRequirements: [],
          environmentBlockers: [],
        },
      };
    },
    onTrustedValidation({ bindings, commandIdentity }) {
      assert.equal(commandIdentity, trustedValidation.commands[0].identity);
      assert.equal(fixture.currentRun.activeTurn, null);
      return {
        status: "PASS",
        evidence: ["Model-free Runner receipt."],
        commandIdentity,
        exitCode: 0,
        signal: null,
        timedOut: false,
        ...bindings,
      };
    },
    onTransition(run) {
      if (run.pipelineState.workflowState === "COMMIT") throw stop;
    },
  });
  const fingerprintInfrastructure =
    fixture.runtime.git.validationInfrastructureFingerprint;
  fixture.runtime.git.validationInfrastructureFingerprint = (options) => {
    if (options.paths.includes(reference)) {
      const state = fixture.currentRun.pipelineState;
      const work = state.bootstrapProgress.reviewer.work;
      if (work?.pendingCorrection === "catalog") {
        assert.deepEqual(work.units, originalWork.units);
        assert.ok(state.pendingBootstrapCorrection);
        fingerprintedBeforePublication = true;
      }
    }
    return fingerprintInfrastructure(options);
  };
  const settings = { trustedChecks: ["head-hygiene"] };
  await assert.rejects(fixture.run(settings), (error) => error === stop);
  fixture.persistPipelineState(
    JSON.parse(JSON.stringify(fixture.currentRun.pipelineState)),
  );
  await assert.rejects(fixture.run(settings), (error) => error === stop);
  const state = normalizeExecutionState(fixture.currentRun.pipelineState);
  assert.ok(fingerprintedBeforePublication);
  assert.ok(state.validationInfrastructure.includes(reference));
  assert.notEqual(
    correctedWork.binding.infrastructureFingerprint,
    originalWork.binding.infrastructureFingerprint,
  );
  assert.equal(
    correctedWork.binding.infrastructureFingerprint,
    state.validationInfrastructureFingerprint,
  );
  assert.deepEqual(correctedWork.minimumApplicability, []);
  assert.notEqual(originalWork.units[0].id, correctedWork.units[0].id);
  assert.deepEqual(
    state.reviewerValidation.requiredChecks,
    corrected.requiredChecks.map((check) => ({ ...check, steps: [1] })),
  );
  assert.deepEqual(initialInventory, established);
  assert.deepEqual(
    state.validationSchedule.commands,
    established.map(({ command }) => command),
  );
  assert.deepEqual(state.requiredChecks, amended);
  assert.deepEqual(state.validationAmendment.requiredChecks, amended);
  const { finalizationResult, reviewResult } = state;
  assert.deepEqual(finalizationResult.requiredChecks, amended);
  assert.deepEqual(
    finalizationResult.checks.map(({ checkId, command }) => ({
      id: checkId,
      command,
    })),
    amended,
  );
  assert.equal(finalizationResult.checks.at(-1).executor, "runner");
  assert.equal(reviewResult.validationChange, "ACCEPTED");
  assert.equal(
    reviewResult.validationTupleFingerprint,
    validationEvidenceFingerprint(finalizationResult),
  );
  assert.deepEqual(
    confirmationCalls.map(({ role, request }) => [role, request.access]),
    [["reviewer", "read-only"]],
  );
  assert.ok(
    confirmationCalls[0].request.prompt.includes(
      JSON.stringify(finalizationResult, null, 2),
    ),
  );
});

test("legacy pending assignment correction replays its original contract on reload", async (t) => {
  let phase = "create";
  let reported = false;
  let correcting = false;
  let retired;
  const turns = [];
  const fixture = await createFixture(t, {
    onRoleRun(role, request) {
      if (!applicability(request.schema)) return;
      turns.push(fixture.currentRun.activeTurn);
      correcting = /Correction diagnostic batch/u.test(request.prompt);
      if (
        phase === "legacy" &&
        !reported &&
        role === "worker" &&
        request.schema === APPLICABILITY_BATCH_SCHEMA
      ) {
        reported = true;
        return {
          result: { ...ready(supplied(request)).result, assignments: [] },
        };
      }
    },
    onTransition(run) {
      const { pipelineState: state } = run;
      // A consumed unit correction never persists without its diagnostic.
      if (state.bootstrapProgress.worker.work?.pendingCorrection)
        assert.notEqual(state.pendingBootstrapCorrection, null);
      if (
        (phase === "create" && state.bootstrapProgress.worker.work !== null) ||
        (phase === "legacy" && state.pendingBootstrapCorrection !== null) ||
        (phase === "replay" && state.pendingBootstrapCorrection === null)
      ) {
        if (phase === "replay") retired = structuredClone(state);
        phase = { create: "created", legacy: "corrected" }[phase] ?? "retired";
        throw stop;
      }
      pauseBeforeWrites(run);
    },
  });
  await assert.rejects(fixture.run(), (error) => error === stop);
  // Work saved before the singleton contract carries no response contract.
  const legacy = JSON.parse(JSON.stringify(fixture.currentRun.pipelineState));
  delete legacy.bootstrapProgress.worker.work.applicability;
  fixture.persistPipelineState(legacy);
  phase = "legacy";
  await assert.rejects(fixture.run(), (error) => error === stop);
  const pending = JSON.parse(JSON.stringify(fixture.currentRun.pipelineState));
  const work = pending.bootstrapProgress.worker.work;
  assert.equal(Object.hasOwn(work, "applicability"), false);
  assert.equal(work.pendingCorrection, "unit");
  assert.equal(work.correctionAttempt, 1);
  assert.deepEqual(pending.pendingBootstrapCorrection.diagnostics, [
    {
      role: "worker",
      phase: "bootstrap",
      contract: "bootstrap",
      field: "assignments",
      constraint: "complete-unit-coverage",
    },
  ]);
  // Interrupt the corrected turn after its provider result, before acceptance.
  phase = "replay";
  const finishAgentTurn = fixture.runtime.finishAgentTurn;
  fixture.runtime.finishAgentTurn = (...args) => {
    if (correcting) {
      fixture.runtime.finishAgentTurn = finishAgentTurn;
      throw stop;
    }
    return finishAgentTurn(...args);
  };
  fixture.persistPipelineState(pending);
  await assert.rejects(fixture.run(), (error) => error === stop);
  const interrupted = JSON.parse(
    JSON.stringify(fixture.currentRun.pipelineState),
  );
  assert.deepEqual(
    interrupted.pendingBootstrapCorrection,
    pending.pendingBootstrapCorrection,
  );
  assert.deepEqual(interrupted.bootstrapProgress, pending.bootstrapProgress);
  assert.deepEqual(
    interrupted.bootstrapCorrections,
    pending.bootstrapCorrections,
  );
  fixture.persistPipelineState(interrupted);
  await assert.rejects(fixture.run(), (error) => error === stop);
  // The diagnostic retires in the same transition that publishes coverage.
  const published = retired.bootstrapProgress.worker.work;
  assert.equal(phase, "retired");
  assert.equal(published.accepted.length, 1);
  assert.equal(published.pendingCorrection, null);
  assert.equal(published.correctionAttempt, 1);
  assert.equal(Object.hasOwn(published, "applicability"), false);
  fixture.persistPipelineState(JSON.parse(JSON.stringify(retired)));
  await assert.rejects(fixture.run(), (error) => error === stop);
  const state = fixture.currentRun.pipelineState;
  const calls = fixture.applicabilityCalls.map((request) => ({
    role: request.role,
    singleton: request.schema === SINGLETON_APPLICABILITY_SCHEMA,
    unitId: supplied(request).unitId,
    correcting: request.prompt.includes(
      JSON.stringify(pending.pendingBootstrapCorrection, null, 2),
    ),
  }));
  assert.deepEqual(
    calls.map(({ role, singleton, correcting }) => [
      role,
      singleton,
      correcting,
    ]),
    [
      ["worker", false, false],
      ["worker", false, true],
      ["worker", false, true],
      ["reviewer", true, false],
    ],
  );
  assert.deepEqual(
    turns.slice(0, 3),
    Array(3).fill({ role: "worker", phase: "bootstrap" }),
  );
  assert.ok(
    calls.slice(1, 3).every(({ unitId }) => unitId === calls[0].unitId),
  );
  assert.deepEqual(state.bootstrapCorrections, pending.bootstrapCorrections);
  assert.equal(state.pendingBootstrapCorrection, null);
  assert.deepEqual(state.workerValidation.requiredChecks, [
    { id: "C1", command: "npm test", steps: [1] },
  ]);
});

for (const repeated of [false, true]) {
  test(`an out-of-scope singleton report gains no coverage ${repeated ? "and fails closed when repeated" : "and consumes the shared allowance"}`, async (t) => {
    let reports = 0;
    const fixture = await createFixture(t, {
      onRoleRun(role, request) {
        if (
          role !== "worker" ||
          request.schema !== SINGLETON_APPLICABILITY_SCHEMA ||
          reports === (repeated ? 2 : 1)
        )
          return;
        reports++;
        assert.equal(
          fixture.currentRun.pipelineState.bootstrapProgress.worker.work
            .accepted.length,
          0,
        );
        return {
          result: {
            status: "OUT_OF_SCOPE_CATALOG_ENTRIES",
            unitId: supplied(request).unitId,
            checkIds: ["C1"],
          },
        };
      },
      onTransition: pauseBeforeWrites,
    });
    if (repeated) {
      await assert.rejects(fixture.run(), {
        code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
      });
      assert.equal(fixture.currentRun.pipelineState.workerValidation, null);
    } else await assert.rejects(fixture.run(), (error) => error === stop);
    const state = fixture.currentRun.pipelineState;
    assert.deepEqual(
      state.bootstrapCorrections.map(({ diagnostics }) =>
        diagnostics.map(({ field, constraint }) => [field, constraint]),
      ),
      [[["checkIds", "pipeline-owned-step-1-catalog"]]],
    );
    assert.equal(state.bootstrapProgress.worker.work?.accepted.length ?? 0, 0);
    if (!repeated)
      assert.deepEqual(state.workerValidation.requiredChecks, [
        { id: "C1", command: "npm test", steps: [1] },
      ]);
    assert.ok(
      Object.values(fixture.calls)
        .flat()
        .every(({ access }) => access === "read-only"),
    );
  });
}
