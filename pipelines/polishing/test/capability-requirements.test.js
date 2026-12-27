import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { createOwnershipDiagnostic } from "../../../src/platform/index.js";
import {
  createTrustedValidationService,
  projectCapabilityBlockerEvidence,
} from "../../../src/trusted-validation/index.js";
import { inspectionRequirements } from "../src/capability-requirements.js";
import {
  migratePolishingStateV13,
  migratePolishingStateV16,
  polishingPipeline,
} from "../src/index.js";
import { BOOTSTRAP_SCHEMA, FINALIZATION_SCHEMA } from "../src/schemas.js";
import {
  normalizeBootstrapResult,
  normalizePipelineState,
} from "../src/workflow-contract.js";
import {
  bootstrapReady,
  candidateApproved,
  candidateClean,
  checkAndFix,
  clarificationReady,
  cleanConfirmation,
  createFixture,
  finalizationPassed,
  finalizationFailed,
  resolution,
  polishingCompleted,
  reconciliationDisagreement,
  reconciliationResolved,
  arbitrationResolved,
  trustedValidationSnapshot,
} from "./support/index.js";

const command = bootstrapReady("Worker").requiredChecks[0].command;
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
const emptyRequirement = (target = command) => ({
  command: target,
  commandIdentity: null,
  capabilities: {
    scratch: false,
    cache: false,
    sourceProjection: false,
    artifacts: [],
  },
  unsupported: [],
  basis: "assigned-executor",
});
const projectionRequirement = (target, commandIdentity = null) => ({
  ...emptyRequirement(target),
  commandIdentity,
  capabilities: {
    ...emptyRequirement(target).capabilities,
    sourceProjection: true,
  },
});
const blockedFor = (target) => ({
  status: "BLOCKED",
  blockers: [{ command: target, reason: "unavailable" }],
});
const blocked = () => blockedFor(command);
const ready = { status: "READY", blockers: [] };

const bootstrap = (mode, report = bootstrapReady("Worker")) => [
  clarificationReady(),
  report,
  ...(mode === "lazy" ? [] : [reconciliationResolved()]),
];
const finish = (mode, finalization = finalizationPassed()) => [
  polishingCompleted(),
  ...(mode === "independent" ? [] : [checkAndFix(), candidateClean()]),
  finalization,
  ...(mode === "lazy" ? [cleanConfirmation()] : []),
];
const writes = (fixture) =>
  Object.values(fixture.calls)
    .flat()
    .filter(({ access }) => access !== "read-only");
const ordinaryChecks = [
  { id: "C1", command },
  { id: "C2", command: "npm run lint" },
  { id: "C3", command: "npm run docs:check" },
];
const ordinaryFinalization = () => ({
  ...finalizationPassed(),
  requiredChecks: ordinaryChecks,
  checks: ordinaryChecks.map(({ id, command: target }) => ({
    checkId: id,
    command: target,
    status: "PASS",
    evidence: ["Passed"],
  })),
});
const cacheReport = (basis, target = ordinaryChecks[2].command) => ({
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
const withoutBasis = ({ basis: _basis, ...report }) => report;
function legacy(run) {
  const pipelineState = structuredClone(run.pipelineState);
  for (const role of ["worker", "reviewer"]) {
    const value = pipelineState[`${role}Validation`];
    if (value) {
      delete value.capabilityRequirements;
      delete value.environmentBlockers;
    }
  }
  return migratePolishingStateV13({ ...run, pipelineState });
}

test("trusted ownership diagnostics survive capability pause publication", async (t) => {
  const diagnostic = createOwnershipDiagnostic("launcher-setup");
  const evidence = [
    "The runner could not prepare the frozen command capabilities.",
    `Ownership diagnostic: ${JSON.stringify(diagnostic)}`,
  ];
  const fixture = await createFixture(t, {
    onRequirementInspection: () => ({
      status: "BLOCKED",
      blockers: [{ command, reason: "unavailable", evidence }],
    }),
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pause.resumeState, "POLISH");
  assert.deepEqual(paused.pause.evidence, [
    "Required check capability blocker: unavailable",
    ...evidence,
  ]);
  // Availability blockers have no mismatch details; ownership stays public.
  assert.equal(Object.hasOwn(paused.pause, "capabilityDiagnostic"), false);
  assert.deepEqual(
    polishingPipeline.projections.pause(paused, {
      capabilityBlockerEvidence: projectCapabilityBlockerEvidence,
    }).evidence,
    ["Capability mismatch details: unknown.", evidence[1]],
  );
  assert.equal(writes(fixture).length, 0);
});

test("trusted ownership diagnostics survive caught inspection, preflight and cleanup refusals", async (t) => {
  for (const boundary of ["inspection", "preflight", "cleanup"]) {
    const diagnostic = createOwnershipDiagnostic("trusted-resource-custody");
    const failure = Object.assign(new Error("PRIVATE_NATIVE_OUTPUT"), {
      code:
        boundary === "cleanup"
          ? "ERR_TRUSTED_VALIDATION_RESOURCE_UNVERIFIABLE"
          : "ERR_TRUSTED_VALIDATION_CAPABILITY_UNAVAILABLE",
      ownershipDiagnostic: diagnostic,
      evidence: ["PRIVATE_NATIVE_OUTPUT"],
    });
    const snapshot = trustedValidationSnapshot();
    const requiredChecks = [
      ...finalizationPassed().requiredChecks,
      { id: "C2", command: snapshot.commands[0].command },
    ];
    const finalization = {
      ...finalizationPassed(),
      requiredChecks,
      checks: [
        ...finalizationPassed().checks,
        {
          checkId: "C2",
          command: snapshot.commands[0].command,
          status: "NOT_RUN",
          evidence: ["Reserved for runner"],
        },
      ],
    };
    const fixture = await createFixture(t, {
      mode: "lazy",
      trustedValidation: snapshot,
      modeSettings: { trustedChecks: ["service-check"] },
      worker: [
        ...bootstrap("lazy", { ...bootstrapReady("Worker"), requiredChecks }),
        ...finish("lazy", finalization),
      ],
      onRequirementInspection() {
        if (boundary === "inspection") throw failure;
        return ready;
      },
      onTrustedValidation() {
        assert.equal(boundary, "cleanup");
        throw failure;
      },
    });
    if (boundary === "preflight")
      fixture.runtime.trustedValidation.preflight = () => {
        throw failure;
      };
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "environment_blocked");
    assert.ok(
      paused.pause.evidence.includes(
        `Ownership diagnostic: ${JSON.stringify(diagnostic)}`,
      ),
    );
    assert.doesNotMatch(JSON.stringify(paused), /PRIVATE_NATIVE_OUTPUT/u);
    assert.equal(Object.hasOwn(paused.pause, "capabilityDiagnostic"), false);
    assert.equal(paused.pipelineState.finalizationResult, null);
    if (boundary === "cleanup") {
      assert.equal(paused.pause.resumeState, "FINALIZE");
      assert.equal(paused.pause.code, failure.code);
      assert.equal(paused.pipelineState.reviewedFingerprint, null);
    } else {
      assert.equal(writes(fixture).length, 0);
    }
  }
});

test("polishing capability contracts reject empty needs, mismatched identities, and malformed reports", () => {
  const base = bootstrapReady("Worker");
  for (const report of [
    emptyRequirement(),
    { ...requirement(), command: "node outside-inventory" },
    { ...requirement(), commandIdentity: "invalid" },
    {
      ...requirement(),
      capabilities: { ...requirement().capabilities, scratch: "/tmp" },
    },
    {
      ...requirement(),
      capabilities: { scratch: true, cache: false, artifacts: [] },
    },
    {
      ...projectionRequirement(command),
      capabilities: {
        ...projectionRequirement(command).capabilities,
        sourcePath: "/tmp/projected-source",
      },
    },
    { ...requirement(), unsupported: ["network", "network"] },
  ])
    assert.throws(
      () =>
        normalizeBootstrapResult(
          { ...base, capabilityRequirements: [report] },
          "worker",
        ),
      { code: "ERR_INVALID_POLISHING_OUTPUT" },
    );
  assert.throws(() =>
    normalizeBootstrapResult(
      {
        ...base,
        environmentBlockers: [
          {
            command,
            source: "host",
            evidence: ["Unavailable"],
            basis: "assigned-executor",
          },
        ],
      },
      "worker",
    ),
  );
  assert.throws(() =>
    normalizeBootstrapResult(
      { ...base, capabilityRequirements: Array(257).fill(requirement()) },
      "worker",
    ),
  );
  assert.ok(
    Object.isFrozen(
      normalizeBootstrapResult(
        { ...base, capabilityRequirements: [requirement()] },
        "worker",
      ).capabilityRequirements[0].capabilities,
    ),
  );
  assert.equal(
    normalizeBootstrapResult(
      { ...base, capabilityRequirements: [projectionRequirement(command)] },
      "worker",
    ).capabilityRequirements[0].capabilities.sourceProjection,
    true,
  );
  const capabilitySchema =
    BOOTSTRAP_SCHEMA.properties.capabilityRequirements.items.properties
      .capabilities;
  assert.deepEqual(capabilitySchema.required, [
    "scratch",
    "cache",
    "sourceProjection",
    "artifacts",
  ]);

  const snapshot = trustedValidationSnapshot();
  const selected = snapshot.commands[0];
  const selectedResult = {
    ...base,
    requiredChecks: [
      ...base.requiredChecks,
      { id: "C2", command: selected.command },
    ],
  };
  assert.throws(
    () =>
      normalizeBootstrapResult(
        {
          ...selectedResult,
          capabilityRequirements: [
            {
              ...requirement(selected.command),
              commandIdentity: "a".repeat(64),
            },
          ],
        },
        "worker",
        { trustedCommands: snapshot.commands },
      ),
    { code: "ERR_INVALID_POLISHING_OUTPUT" },
  );
  assert.equal(
    normalizeBootstrapResult(
      {
        ...selectedResult,
        capabilityRequirements: [
          {
            ...requirement(selected.command),
            commandIdentity: selected.identity,
          },
        ],
      },
      "worker",
      { trustedCommands: snapshot.commands },
    ).capabilityRequirements[0].commandIdentity,
    selected.identity,
  );
});

test("version-16 migration denies source projection without disturbing handoff proof", () => {
  const capabilityRequirements = [
    {
      command,
      commandIdentity: null,
      capabilities: { scratch: true, cache: false, artifacts: [] },
      unsupported: [],
    },
  ];
  const validation = {
    requiredChecks: [{ id: "C1", command }],
    validationInfrastructure: [".agents/skills/finalization/SKILL.md"],
    capabilityRequirements,
    environmentBlockers: [],
  };
  const trustedValidation = trustedValidationSnapshot();
  const bootstrapCorrections = [{ attempt: 1, diagnostics: [] }];
  const reviewResult = { status: "APPROVED", fingerprint: "a".repeat(64) };
  const repositoryBaseline = { head: "b".repeat(40) };
  const legacy = {
    workerValidation: validation,
    reviewerValidation: validation,
    trustedValidation,
    workflowState: "HANDOFF",
    bootstrapCorrections,
    reviewResult,
    repositoryBaseline,
  };

  const migrated = migratePolishingStateV16({ pipelineState: legacy });

  for (const role of ["worker", "reviewer"]) {
    assert.deepEqual(
      migrated[`${role}Validation`].capabilityRequirements[0].capabilities,
      {
        scratch: true,
        cache: false,
        artifacts: [],
        sourceProjection: false,
      },
    );
    assert.ok(
      Object.isFrozen(
        migrated[`${role}Validation`].capabilityRequirements[0].capabilities,
      ),
    );
  }
  assert.equal(migrated.trustedValidation, trustedValidation);
  assert.equal(migrated.bootstrapCorrections, bootstrapCorrections);
  assert.equal(migrated.reviewResult, reviewResult);
  assert.equal(migrated.repositoryBaseline, repositoryBaseline);
  assert.equal(migrated.workflowState, "HANDOFF");
});

test("combined polishing corrects empty needs without delegating ordinary checks", async (t) => {
  const inspections = [];
  const fixture = await createFixture(t, {
    mode: "combined",
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        capabilityRequirements: [emptyRequirement()],
      },
      bootstrapReady("Worker"),
      reconciliationResolved(),
      ...finish("combined"),
    ],
    onRequirementInspection(input) {
      inspections.push(structuredClone(input));
      return ready;
    },
  });

  const completed = await fixture.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.bootstrapCorrections.length, 1);
  assert.ok(inspections.length > 0);
  assert.ok(inspections.every(({ requirements }) => requirements.length === 0));
  assert.ok(
    completed.pipelineState.finalizationResult.checks.every(
      ({ executor }) => executor === "agent",
    ),
  );
});

for (const mode of ["independent", "lazy"]) {
  test(`${mode} persists corrected reports and blocks unselected needs without content or index mutation`, async (t) => {
    const root = createTrustedValidationService();
    const report = {
      ...bootstrapReady("Worker"),
      capabilityRequirements: [requirement()],
    };
    const fixture = await createFixture(t, {
      mode,
      worker: [
        clarificationReady(),
        { ...report, capabilityRequirements: [requirement("unknown")] },
        report,
        ...(mode === "lazy" ? [] : [reconciliationResolved()]),
      ],
      onRequirementInspection(input) {
        assert.deepEqual(
          fixture.currentRun.pipelineState.workerValidation
            .capabilityRequirements,
          report.capabilityRequirements,
        );
        return root.inspectRequirements(input);
      },
    });
    const before = await fixture.runtime.git.snapshot({
      projectPath: fixture.projectPath,
    });
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "environment_blocked");
    assert.match(paused.pause.evidence[0], /not-selected/u);
    assert.equal(paused.pipelineState.bootstrapCorrections.length, 1);
    assert.equal(writes(fixture).length, 0);
    await fixture.run();
    assert.equal(writes(fixture).length, 0);
    const after = await fixture.runtime.git.snapshot({
      projectPath: fixture.projectPath,
    });
    assert.equal(after.contentFingerprint, before.contentFingerprint);
    assert.equal(after.indexFingerprint, before.indexFingerprint);
  });

  test(`${mode} capability loss after bootstrap blocks the next writable checkpoint`, async (t) => {
    const checkpoint = mode === "independent" ? "FINALIZE" : "CHECK_AND_FIX";
    let unavailable = true;
    const fixture = await createFixture(t, {
      mode,
      worker: [...bootstrap(mode), ...finish(mode)],
      onRequirementInspection: () =>
        unavailable &&
        fixture.currentRun.pipelineState.workflowState === checkpoint
          ? blocked()
          : ready,
    });
    const paused = await fixture.run();
    assert.equal(paused.pause.resumeState, checkpoint);
    const before = await fixture.runtime.git.snapshot({
      projectPath: fixture.projectPath,
    });
    const calls = writes(fixture).length;
    await fixture.run();
    assert.equal(writes(fixture).length, calls);
    const after = await fixture.runtime.git.snapshot({
      projectPath: fixture.projectPath,
    });
    assert.equal(after.contentFingerprint, before.contentFingerprint);
    assert.equal(after.indexFingerprint, before.indexFingerprint);
    unavailable = false;
    assert.equal((await fixture.run()).pipelineState.workflowState, "DONE");
  });
}

for (const mode of ["independent", "lazy", "combined"]) {
  test(`${mode} routes projected checks through frozen requirements only in FINALIZE`, async (t) => {
    const snapshot = trustedValidationSnapshot(
      "service-check",
      "npm run test:service",
      { sourceProjection: true },
    );
    const target = snapshot.commands[0].command;
    const requiredChecks = [
      ...finalizationPassed().requiredChecks,
      { id: "C2", command: target },
    ];
    const finalization = {
      ...finalizationPassed(),
      requiredChecks,
      checks: [
        ...finalizationPassed().checks,
        {
          checkId: "C2",
          command: target,
          status: "NOT_RUN",
          evidence: ["Reserved for runner"],
        },
      ],
    };
    const report = {
      ...bootstrapReady("Worker"),
      requiredChecks,
      capabilityRequirements: [
        projectionRequirement(target, snapshot.commands[0].identity),
      ],
      environmentBlockers: [
        {
          command: target,
          source: "agent-sandbox",
          evidence: ["Agent isolation is unavailable"],
          basis: "assigned-executor",
        },
      ],
    };
    let available = false;
    const requests = [];
    const executions = [];
    const fixture = await createFixture(t, {
      mode,
      trustedValidation: snapshot,
      modeSettings: { trustedChecks: ["service-check"] },
      worker: [...bootstrap(mode, report), ...finish(mode, finalization)],
      reviewer: [{ ...bootstrapReady("Reviewer"), requiredChecks }],
      onRequirementInspection(input) {
        requests.push(structuredClone(input));
        return available ? ready : blockedFor(target);
      },
      onTrustedValidation(input) {
        assert.equal(
          fixture.currentRun.pipelineState.workflowState,
          "FINALIZE",
        );
        executions.push(input);
        assert.equal(
          input.sourceHead,
          fixture.currentRun.pipelineState.repositoryBaseline.head,
        );
        assert.equal(
          input.bindings.contentFingerprint,
          fixture.currentRun.pipelineState.repositoryBaseline
            .contentFingerprint,
        );
        return {
          ...input.bindings,
          commandIdentity: input.commandIdentity,
          status: "PASS",
          exitCode: 0,
          signal: null,
          timedOut: false,
          evidence: ["Passed"],
        };
      },
    });
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "environment_blocked");
    assert.deepEqual(paused.pause.evidence, [
      "Required check capability blocker: unavailable",
    ]);
    assert.equal(executions.length, 0);
    assert.equal(writes(fixture).length, 0);
    available = true;
    const done = await fixture.run();
    assert.equal(done.pipelineState.workflowState, "DONE");
    assert.equal(executions.length, 1);
    assert.equal(
      executions[0].bindings.contentFingerprint,
      done.pipelineState.finalizationResult.fingerprint,
    );
    assert.deepEqual(done.pipelineState.trustedValidation, snapshot);
    assert.ok(requests.length >= 4);
    assert.ok(
      requests.every(
        (value) => JSON.stringify(value) === JSON.stringify(requests[0]),
      ),
    );
    assert.ok(
      requests.every(({ requirements }) =>
        requirements.some(
          (value) =>
            value.command === target &&
            value.capabilities.sourceProjection === true,
        ),
      ),
    );
    if (mode === "lazy") assert.equal(fixture.calls.reviewer.length, 0);
  });

  test(`${mode} legacy discovery is read-only and saved availability is rechecked on resume`, async (t) => {
    let available = false;
    const fixture = await createFixture(t, {
      mode,
      worker: [
        ...bootstrap(mode),
        bootstrapReady("Migrating Worker"),
        ...(mode === "lazy" ? [] : [reconciliationResolved()]),
        ...finish(mode),
      ],
      reviewer: [
        bootstrapReady("Reviewer"),
        bootstrapReady("Migrating Reviewer"),
      ],
      onRequirementInspection: () => (available ? ready : blocked()),
    });
    const paused = await fixture.run();
    await fixture.persistPipelineState(legacy(paused));
    const migrated = await fixture.run();
    assert.equal(migrated.pause.reason, "environment_blocked");
    assert.equal(migrated.pipelineState.validationMigrationPending, false);
    assert.equal(writes(fixture).length, 0);
    const discovery = Object.values(fixture.calls)
      .flat()
      .filter(({ prompt }) =>
        prompt.includes("versioned-state migration checkpoint"),
      );
    assert.equal(discovery.length, mode === "lazy" ? 1 : 2);
    assert.ok(discovery.every(({ access }) => access === "read-only"));
    available = true;
    assert.equal((await fixture.run()).pipelineState.workflowState, "DONE");
  });
}

test("arbitration cannot drop Reviewer-only requirements or grant frozen authority", async (t) => {
  const root = createTrustedValidationService();
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationDisagreement(),
    ],
    reviewer: [
      {
        ...bootstrapReady("Reviewer"),
        environmentBlockers: [
          {
            command,
            source: "agent-sandbox",
            evidence: ["Not delegated"],
            basis: "assigned-executor",
          },
        ],
      },
    ],
    arbiter: [arbitrationResolved()],
    onRequirementInspection: (input) => root.inspectRequirements(input),
  });
  assert.equal((await fixture.run()).pause.reason, "environment_blocked");
  assert.equal(writes(fixture).length, 0);
  assert.equal(
    fixture.currentRun.pipelineState.reviewerValidation.environmentBlockers
      .length,
    1,
  );
});

test("legacy requirement discovery preserves a safety pause", async (t) => {
  const fixture = await createFixture(t, { onRequirementInspection: blocked });
  const paused = await fixture.run();
  const pause = { reason: "unsafe_git_state", code: "ERR_TEST_UNSAFE" };
  await fixture.persistPipelineState(legacy(paused), paused.counters, pause);
  const before = structuredClone(fixture.currentRun.pipelineState);
  const calls = Object.values(fixture.calls).flat().length;
  assert.deepEqual((await fixture.run()).pause, pause);
  assert.deepEqual(fixture.currentRun.pipelineState, before);
  assert.equal(Object.values(fixture.calls).flat().length, calls);
});

for (const reason of [
  "unsafe_git_state",
  "bootstrap_inventory_capacity_exhausted",
]) {
  test(`pending legacy discovery preserves ${reason} on resume`, async (t) => {
    const fixture = await createFixture(t, {
      onRequirementInspection: blocked,
    });
    const paused = await fixture.run();
    const pause = { reason, code: "ERR_TEST_PAUSE" };
    await fixture.persistPipelineState(
      { ...legacy(paused), validationMigrationPending: true },
      paused.counters,
      pause,
    );
    const before = structuredClone(fixture.currentRun.pipelineState);
    const calls = Object.values(fixture.calls).flat().length;
    fixture.runtime.trustedValidation.preflight = () =>
      assert.fail("No preparation while paused");
    fixture.runtime.trustedValidation.inspectRequirements = () =>
      assert.fail("No inspection while paused");
    assert.deepEqual((await fixture.run()).pause, pause);
    assert.deepEqual(fixture.currentRun.pipelineState, before);
    assert.equal(Object.values(fixture.calls).flat().length, calls);
  });
}

test("interrupted legacy bootstrap settles the old role before rediscovering both inventories", async (t) => {
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Old Worker"),
      bootstrapReady("New Worker"),
      reconciliationResolved(),
    ],
    onRequirementInspection: blocked,
  });
  const transition = fixture.runtime.transition;
  const interruption = new Error("Before Reviewer bootstrap");
  let captured;
  fixture.runtime.transition = async (patch, options) => {
    const run = await transition(patch, options);
    if (
      patch.pipelineState.workerValidation !== null &&
      patch.pipelineState.reviewerValidation === null
    ) {
      captured = structuredClone(run);
      throw interruption;
    }
    return run;
  };
  await assert.rejects(fixture.run(), (cause) => cause === interruption);
  fixture.runtime.transition = transition;
  await fixture.persistPipelineState(legacy(captured), captured.counters, null);
  fixture.currentRun.activeTurn = { role: "reviewer", phase: "bootstrap" };
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.activeTurn, null);
  assert.match(paused.pipelineState.workerSummary, /New Worker/u);
  assert.equal(writes(fixture).length, 0);
});

for (const applied of [true, false]) {
  test(`${applied ? "completed" : "untouched"} legacy handoff is inspected before discovery or preparation`, async (t) => {
    const fixture = await createFixture(t);
    const git = fixture.runtime.git;
    if (!applied)
      fixture.runtime.git = {
        ...git,
        stagePolishingHandoff: async ({ expectedSnapshot }) => expectedSnapshot,
      };
    const transition = fixture.runtime.transition;
    const interruption = new Error("Interrupted handoff");
    fixture.runtime.transition = async (patch, options) => {
      if (["DONE", "FAILED"].includes(patch.pipelineState.workflowState))
        throw interruption;
      return transition(patch, options);
    };
    await assert.rejects(fixture.run(), (cause) => cause === interruption);
    fixture.runtime.transition = transition;
    fixture.runtime.git = git;
    await fixture.persistPipelineState(legacy(fixture.currentRun));
    fixture.runtime.trustedValidation.inspectRequirements = () =>
      assert.fail("No new preparation before handoff reconciliation");
    const calls = Object.values(fixture.calls).flat().length;
    if (applied) {
      assert.equal((await fixture.run()).pipelineState.workflowState, "DONE");
      assert.equal(Object.values(fixture.calls).flat().length, calls);
    } else {
      fixture.runtime.adapters.worker.run = async (request) => {
        assert.match(request.prompt, /versioned-state migration checkpoint/u);
        assert.equal(request.access, "read-only");
        throw interruption;
      };
      await assert.rejects(fixture.run(), (cause) => cause === interruption);
    }
  });
}

for (const mode of ["lazy", "combined"]) {
  test(`${mode} interrupted legacy correction is charged once before migrated writable entry`, async (t) => {
    const fixture = await createFixture(t, {
      mode,
      worker: [
        ...bootstrap(mode),
        polishingCompleted(),
        bootstrapReady("Migrating Worker"),
        ...(mode === "lazy" ? [] : [reconciliationResolved()]),
      ],
      reviewer: [
        bootstrapReady("Reviewer"),
        bootstrapReady("Migrating Reviewer"),
      ],
    });
    const transition = fixture.runtime.transition;
    const interruption = new Error("Before correction");
    let captured;
    fixture.runtime.transition = async (patch, options) => {
      const run = await transition(patch, options);
      if (patch.pipelineState.workflowState === "CHECK_AND_FIX") {
        captured = structuredClone(run);
        throw interruption;
      }
      return run;
    };
    await assert.rejects(fixture.run(), (cause) => cause === interruption);
    fixture.runtime.transition = transition;
    await fixture.persistPipelineState(
      legacy(captured),
      captured.counters,
      null,
    );
    fixture.currentRun.activeTurn = { role: "worker", phase: "check-and-fix" };
    await writeFile(join(fixture.projectPath, "partial.txt"), "correction\n");
    fixture.runtime.trustedValidation.inspectRequirements = () => {
      assert.equal(fixture.currentRun.counters.fixRounds, 1);
      return blocked();
    };
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "environment_blocked");
    assert.equal(paused.activeTurn, null);
    assert.equal((await fixture.run()).counters.fixRounds, 1);
    assert.doesNotThrow(() =>
      normalizePipelineState(fixture.currentRun.pipelineState),
    );
  });
}

for (const checkpoint of ["RESOLVE_FINDINGS", "HANDOFF"]) {
  test(`availability loss blocks ${checkpoint} without new writes or staging`, async (t) => {
    let unavailable = true;
    const fixture = await createFixture(t, {
      worker: [
        ...bootstrap("independent"),
        polishingCompleted(),
        ...(checkpoint === "RESOLVE_FINDINGS"
          ? [finalizationFailed(), resolution("FIX")]
          : []),
        finalizationPassed(),
      ],
      onRequirementInspection: () =>
        unavailable &&
        fixture.currentRun.pipelineState.workflowState === checkpoint
          ? blocked()
          : ready,
    });
    const paused = await fixture.run();
    assert.equal(paused.pause.resumeState, checkpoint);
    const before = await fixture.runtime.git.snapshot({
      projectPath: fixture.projectPath,
    });
    const count = writes(fixture).length;
    await fixture.run();
    assert.equal(writes(fixture).length, count);
    const after = await fixture.runtime.git.snapshot({
      projectPath: fixture.projectPath,
    });
    assert.equal(after.contentFingerprint, before.contentFingerprint);
    assert.equal(after.indexFingerprint, before.indexFingerprint);
    unavailable = false;
    assert.equal((await fixture.run()).pipelineState.workflowState, "DONE");
  });
}

for (const changed of [false, true]) {
  test(`legacy interrupted read-only finalization correction ${changed ? "rejects mutation" : "rediscovers requirements"}`, async (t) => {
    const fixture = await createFixture(t, {
      worker: [
        ...bootstrap("independent"),
        polishingCompleted(),
        { ...finalizationPassed(), checks: [] },
        bootstrapReady("Migrating Worker"),
        reconciliationResolved(),
      ],
      reviewer: [
        bootstrapReady("Reviewer"),
        candidateApproved(),
        bootstrapReady("Migrating Reviewer"),
        candidateApproved(),
      ],
    });
    const transition = fixture.runtime.transition;
    const interruption = new Error("Before read-only correction");
    let captured;
    fixture.runtime.transition = async (patch, options) => {
      const run = await transition(patch, options);
      if (patch.pipelineState.pendingFinalizationCorrection !== null) {
        captured = structuredClone(run);
        throw interruption;
      }
      return run;
    };
    await assert.rejects(fixture.run(), (cause) => cause === interruption);
    fixture.runtime.transition = transition;
    await fixture.persistPipelineState(
      legacy(captured),
      captured.counters,
      null,
    );
    fixture.currentRun.activeTurn = { role: "worker", phase: "finalize" };
    if (changed) {
      const finishTurn = fixture.runtime.finishAgentTurn;
      let stopped = false;
      fixture.runtime.finishAgentTurn = async () => {
        stopped = true;
        throw interruption;
      };
      fixture.runtime.transition = (patch, options) => {
        if (stopped) throw interruption;
        return transition(patch, options);
      };
      await assert.rejects(fixture.run(), (cause) => cause === interruption);
      fixture.runtime.transition = transition;
      fixture.runtime.finishAgentTurn = finishTurn;
      assert.notEqual(
        fixture.currentRun.pipelineState.pendingFinalizationCorrection,
        null,
      );
      await writeFile(join(fixture.projectPath, "unauthorized.txt"), "edit\n");
    }
    const calls = Object.values(fixture.calls).flat().length;
    const writableCalls = writes(fixture).length;
    fixture.runtime.trustedValidation.inspectRequirements = () => {
      assert.equal(
        changed,
        false,
        "Reconcile read-only permissions before acquisition",
      );
      return blocked();
    };
    const paused = await fixture.run();
    assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(writes(fixture).length, writableCalls);
    if (changed) {
      assert.notEqual(paused.pause.reason, "environment_blocked");
      assert.equal(Object.values(fixture.calls).flat().length, calls);
    } else {
      assert.equal(paused.pause.reason, "environment_blocked");
      assert.equal(paused.activeTurn, null);
      assert.equal(paused.pipelineState.pendingFinalizationCorrection, null);
      assert.doesNotThrow(() => normalizePipelineState(paused.pipelineState));
    }
  });
}

test("saved needs cannot expand selected frozen authority and diagnostics stay bounded", async (t) => {
  const snapshot = trustedValidationSnapshot();
  const target = snapshot.commands[0].command;
  const requiredChecks = [
    ...bootstrapReady("Worker").requiredChecks,
    { id: "C2", command: target },
  ];
  const root = createTrustedValidationService();
  const fixture = await createFixture(t, {
    trustedValidation: snapshot,
    modeSettings: { trustedChecks: ["service-check"] },
    worker: bootstrap("independent", {
      ...bootstrapReady("Worker"),
      requiredChecks,
      capabilityRequirements: [
        {
          ...requirement(target),
          commandIdentity: snapshot.commands[0].identity,
        },
      ],
    }),
    reviewer: [{ ...bootstrapReady("Reviewer"), requiredChecks }],
    onRequirementInspection: (input) => root.inspectRequirements(input),
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.match(paused.pause.evidence[0], /insufficient-authority/u);
  assert.deepEqual(paused.pipelineState.trustedValidation, snapshot);
  assert.equal(writes(fixture).length, 0);
  fixture.runtime.trustedValidation.inspectRequirements = () => {
    throw Object.assign(new Error("PRIVATE_DIAGNOSTIC"), {
      code: "ERR_TRUSTED_VALIDATION_ISOLATION_UNAVAILABLE",
    });
  };
  assert.doesNotMatch(
    JSON.stringify(await fixture.run()),
    /PRIVATE_DIAGNOSTIC/u,
  );
});

test("polishing reports require a closed basis that keeps every structural rule", () => {
  const base = bootstrapReady("Worker");
  const observed = { ...requirement(), basis: "read-only-turn" };
  const blocker = {
    command,
    source: "agent-sandbox",
    evidence: ["Unavailable"],
    basis: "read-only-turn",
  };
  for (const reports of [
    { capabilityRequirements: [withoutBasis(requirement())] },
    { capabilityRequirements: [{ ...requirement(), basis: "reviewer-turn" }] },
    { environmentBlockers: [withoutBasis(blocker)] },
    { environmentBlockers: [{ ...blocker, basis: null }] },
    {
      capabilityRequirements: [
        { ...emptyRequirement(), basis: "read-only-turn" },
      ],
    },
    {
      capabilityRequirements: [
        { ...observed, command: "node outside-inventory" },
      ],
    },
    {
      capabilityRequirements: [
        { ...observed, commandIdentity: "a".repeat(64) },
      ],
    },
    { environmentBlockers: [{ ...blocker, evidence: [] }] },
  ])
    assert.throws(
      () => normalizeBootstrapResult({ ...base, ...reports }, "worker"),
      (cause) =>
        cause.code === "ERR_INVALID_POLISHING_OUTPUT" &&
        cause.diagnostic?.constraint === "exact-command-capability-reports",
    );
  const accepted = normalizeBootstrapResult(
    {
      ...base,
      capabilityRequirements: [observed],
      environmentBlockers: [blocker],
    },
    "worker",
  );
  assert.deepEqual(accepted.capabilityRequirements, [observed]);
  assert.deepEqual(accepted.environmentBlockers, [blocker]);
  for (const field of ["capabilityRequirements", "environmentBlockers"]) {
    const items = BOOTSTRAP_SCHEMA.properties[field].items;
    assert.ok(items.required.includes("basis"));
    assert.deepEqual(items.properties.basis.enum, [
      "assigned-executor",
      "read-only-turn",
    ]);
  }

  // Admission forwards assigned-executor and legacy rows, never the basis.
  assert.deepEqual(
    inspectionRequirements([
      {
        capabilityRequirements: [
          cacheReport("read-only-turn"),
          cacheReport("assigned-executor", command),
          withoutBasis(cacheReport("assigned-executor")),
        ],
        environmentBlockers: [
          blocker,
          { ...blocker, command: "npm run lint", basis: "assigned-executor" },
          withoutBasis({ ...blocker, command: "npm run docs:check" }),
        ],
      },
    ]),
    [
      {
        command,
        commandIdentity: null,
        unsupported: [],
        capabilities: { cache: true },
      },
      {
        command: "npm run docs:check",
        commandIdentity: null,
        unsupported: [],
        capabilities: { cache: true },
      },
      { command: "npm run lint" },
      { command: "npm run docs:check" },
    ],
  );
});

async function reviewerCacheFixture(t, basis, requests) {
  const root = createTrustedValidationService();
  return createFixture(t, {
    mode: "combined",
    worker: [
      clarificationReady(),
      { ...bootstrapReady("Worker"), requiredChecks: ordinaryChecks },
      reconciliationResolved(),
      ...finish("combined", ordinaryFinalization()),
    ],
    reviewer: [
      {
        ...bootstrapReady("Reviewer"),
        requiredChecks: ordinaryChecks,
        capabilityRequirements: [cacheReport(basis)],
      },
    ],
    onRequirementInspection(input) {
      requests.push(structuredClone(input));
      return root.inspectRequirements(input);
    },
  });
}

test("combined polishing keeps a read-only-turn observation without requiring it in Worker FINALIZE", async (t) => {
  const requests = [];
  const fixture = await reviewerCacheFixture(t, "read-only-turn", requests);
  const done = await fixture.run();
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.deepEqual(
    done.pipelineState.workerValidation.capabilityRequirements,
    [],
  );
  assert.deepEqual(
    done.pipelineState.reviewerValidation.capabilityRequirements,
    [cacheReport("read-only-turn")],
  );
  assert.ok(requests.length > 0);
  assert.ok(requests.every(({ requirements }) => requirements.length === 0));
  assert.deepEqual(
    done.pipelineState.finalizationResult.checks.map(
      ({ checkId, executor }) => [checkId, executor],
    ),
    ordinaryChecks.map(({ id }) => [id, "agent"]),
  );
  const finalization = fixture.calls.worker.filter(
    ({ schema }) => schema === FINALIZATION_SCHEMA,
  );
  assert.equal(finalization.length, 1);
  assert.equal(finalization[0].access, "workspace-write");
});

test("combined polishing blocks a genuine assigned-executor need before writable work", async (t) => {
  const requests = [];
  const fixture = await reviewerCacheFixture(t, "assigned-executor", requests);
  const before = await fixture.runtime.git.snapshot({
    projectPath: fixture.projectPath,
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.match(paused.pause.evidence[0], /not-selected/u);
  // The sparse inventory index is bound to its check ID, not command text.
  assert.deepEqual(paused.pause.capabilityDiagnostic, {
    schemaVersion: 1,
    blockers: [
      {
        checkIndex: 2,
        reason: "not-selected",
        missingCapabilities: [],
        unmatchedArtifactDigests: [],
        commandIdentityMismatch: false,
        omittedArtifactDigests: 0,
      },
    ],
    omittedBlockers: 0,
  });
  assert.deepEqual(paused.pause.capabilityChecks, [
    { checkIndex: 2, label: "C3" },
  ]);
  assert.doesNotMatch(
    JSON.stringify(paused.pause.evidence),
    /npm run docs:check/u,
  );
  assert.deepEqual(requests[0].requirements, [
    {
      command: ordinaryChecks[2].command,
      commandIdentity: null,
      unsupported: [],
      capabilities: { cache: true },
    },
  ]);
  assert.equal(writes(fixture).length, 0);
  const after = await fixture.runtime.git.snapshot({
    projectPath: fixture.projectPath,
  });
  assert.equal(after.contentFingerprint, before.contentFingerprint);
  assert.equal(after.indexFingerprint, before.indexFingerprint);
});

test("legacy validation migration does not admit a read-only-turn observation", async (t) => {
  const root = createTrustedValidationService();
  let migrating = false;
  const requests = [];
  const fixture = await createFixture(t, {
    worker: [
      ...bootstrap("independent"),
      bootstrapReady("Migrating Worker"),
      reconciliationResolved(),
      ...finish("independent"),
    ],
    reviewer: [
      bootstrapReady("Reviewer"),
      {
        ...bootstrapReady("Migrating Reviewer"),
        capabilityRequirements: [cacheReport("read-only-turn", command)],
      },
    ],
    onRequirementInspection(input) {
      if (!migrating) return blocked();
      requests.push(structuredClone(input));
      return root.inspectRequirements(input);
    },
  });
  const paused = await fixture.run();
  await fixture.persistPipelineState(legacy(paused));
  migrating = true;
  const done = await fixture.run();
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.deepEqual(
    done.pipelineState.reviewerValidation.capabilityRequirements,
    [cacheReport("read-only-turn", command)],
  );
  assert.ok(requests.length > 0);
  assert.ok(requests.every(({ requirements }) => requirements.length === 0));
});

test("version-20 migration keeps saved reports and their admission unchanged", async (t) => {
  const completed = await (await createFixture(t)).run();
  const validation = {
    ...completed.pipelineState.workerValidation,
    capabilityRequirements: [
      withoutBasis(cacheReport("assigned-executor", command)),
    ],
    environmentBlockers: [
      { command, source: "agent-sandbox", evidence: ["Not delegated"] },
    ],
  };
  const saved = { ...completed.pipelineState, workerValidation: validation };
  const provisional = legacy(completed);
  for (const state of [saved, provisional]) {
    const bytes = JSON.stringify(state);
    const migrated = polishingPipeline.migrations[20]({ pipelineState: state });
    assert.equal(JSON.stringify(migrated), bytes);
    assert.ok(Object.isFrozen(migrated));
    assert.doesNotThrow(() => normalizePipelineState(migrated));
  }
  for (const role of ["worker", "reviewer"])
    assert.equal(provisional[`${role}Validation`].capabilityRequirements, null);
  const migrated = polishingPipeline.migrations[20]({ pipelineState: saved });
  const request = inspectionRequirements([
    saved.workerValidation,
    saved.reviewerValidation,
  ]);
  assert.deepEqual(
    inspectionRequirements([
      migrated.workerValidation,
      migrated.reviewerValidation,
    ]),
    request,
  );
  assert.deepEqual(request, [
    {
      command,
      commandIdentity: null,
      unsupported: [],
      capabilities: { cache: true },
    },
    { command },
  ]);
});
