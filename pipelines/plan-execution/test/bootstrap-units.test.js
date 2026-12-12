import assert from "node:assert/strict";
import test from "node:test";
import { serializeCommitPlan } from "@agent-runner/commit-plan";
import {
  acceptBootstrapBatch,
  applicabilityRequest,
  assembleBootstrapInventory,
  consumeBootstrapCorrection,
  correctBootstrapCatalog,
  createBootstrapScope,
  createBootstrapWork,
  normalizeBootstrapWork,
  normalizeRepositoryDiscovery,
  SINGLETON_AFFIRMATION,
  singletonApplicability,
  subdivideBootstrapWork,
} from "../src/bootstrap-units.js";
import {
  APPLICABILITY_BATCH_SCHEMA,
  REPOSITORY_DISCOVERY_SCHEMA,
  SINGLETON_APPLICABILITY_SCHEMA,
} from "../src/bootstrap-unit-schemas.js";
import {
  deriveValidationSchedule,
  validationEvidenceFingerprint,
} from "../src/validation-schedule.js";
import { inspectionRequirements } from "../src/capability-requirements.js";
import { assertStrictSchema, matchesSchemaSubset } from "./support/index.js";

const hash = (character) => character.repeat(64);
const limits = { maxSteps: 2, maxBytes: 100_000 };
function scope(count = 4, overrides = {}) {
  return createBootstrapScope({
    canonicalPlan: serializeCommitPlan({
      steps: Array.from({ length: count }, (_, index) => ({
        number: index + 1,
        subject: `feat(sample): add part ${index + 1}`,
        body: "Inspect the relevant café module.",
      })),
    }),
    role: "worker",
    inputFingerprint: hash("a"),
    repositoryFingerprint: hash("b"),
    infrastructureFingerprint: hash("c"),
    position: { step: 1, subject: "feat(sample): add part 1" },
    ...overrides,
  });
}
function discovery() {
  return {
    stepAssessment: {
      step: 1,
      subject: "feat(sample): add part 1",
      disposition: "CURRENT",
      evidence: ["The selected step is pending."],
    },
    summary: "The validation scripts own the checks for these modules.",
    requiredChecks: [
      { id: "C1", command: "node validation/fast.js" },
      { id: "C2", command: "node validation/extended.js" },
    ],
    validationInfrastructure: ["package.json"],
    capabilityRequirements: [
      {
        command: "node validation/extended.js",
        commandIdentity: null,
        capabilities: {
          scratch: true,
          cache: false,
          sourceProjection: false,
          artifacts: [],
        },
        unsupported: [],
        basis: "assigned-executor",
      },
    ],
    environmentBlockers: [
      {
        command: "node validation/extended.js",
        source: "agent-sandbox",
        evidence: ["Private scratch is required."],
        basis: "assigned-executor",
      },
    ],
  };
}
function batch(work, ids = ["C1", "C2"], index = work.accepted.length) {
  const unit = work.units[index];
  return {
    status: "READY",
    unitId: unit.id,
    assignments: ids.map((checkId) => ({
      checkId,
      steps: Array.from(
        { length: unit.end - unit.start + 1 },
        (_, offset) => unit.start + offset,
      ),
    })),
    missingCommands: [],
    missingInfrastructure: [],
    capabilityRequirements: [],
    environmentBlockers: [],
  };
}
const reload = (work, context, attempt = work.correctionAttempt) =>
  normalizeBootstrapWork(JSON.parse(JSON.stringify(work)), context, attempt);
// Work saved before the singleton contract carries no response contract.
const legacy = ({ applicability, ...work }) => work;
const singletonReady = (work) => ({
  status: "READY",
  unitId: work.units[0].id,
  catalogAffirmation: SINGLETON_AFFIRMATION,
});
const bootstrapDiagnostic = (field, constraint) => ({
  code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
  diagnostic: { field, constraint },
});

function rejectsChanges(value, changes, normalize) {
  for (const [path, replacement] of changes) {
    const invalid = structuredClone(value);
    const keys = path.split(".");
    const field = keys.pop();
    const parent = keys.reduce((current, key) => current[key], invalid);
    parent[field] = replacement;
    assert.throws(() => normalize(invalid), path);
  }
}

test("discovery is a strict catalog using the existing phase-safe inventory contracts", () => {
  const context = scope();
  const valid = discovery();
  assertStrictSchema(REPOSITORY_DISCOVERY_SCHEMA);
  assertStrictSchema(APPLICABILITY_BATCH_SCHEMA);
  assert.ok(
    matchesSchemaSubset(REPOSITORY_DISCOVERY_SCHEMA, { result: valid }),
  );
  assert.deepEqual(normalizeRepositoryDiscovery(valid, context), valid);
  assert.throws(() =>
    normalizeRepositoryDiscovery(
      valid,
      scope(4, {
        trustedCommands: [
          { command: "node validation/selected.js", identity: hash("d") },
        ],
      }),
    ),
  );
  rejectsChanges(
    valid,
    [
      ["requiredChecks.0.steps", [1]],
      ["requiredChecks.0.command", "git diff --cached --check"],
      ["requiredChecks.0.command", " node validation/fast.js"],
      ["validationInfrastructure", ["validation/../package.json"]],
      ["requiredChecks.1", valid.requiredChecks[0]],
      ["stepAssessment.disposition", "LATER_STEP"],
      ["stepAssessment.subject", "feat(sample): add another part"],
      ["capabilityRequirements.0.command", "node foreign.js"],
      ["environmentBlockers.0.source", "provider"],
      ["transcript", "Unaccepted output."],
    ],
    (value) => normalizeRepositoryDiscovery(value, context),
  );
});

test("only complete accepted coverage assembles the original inventory and applicability union", () => {
  const context = scope();
  let work = createBootstrapWork(context, discovery(), limits, 0);
  assert.throws(() => assembleBootstrapInventory(context, work));
  const first = batch(work, ["C1"]);
  assert.ok(matchesSchemaSubset(APPLICABILITY_BATCH_SCHEMA, { result: first }));
  work = acceptBootstrapBatch(context, work, first);
  assert.throws(() => assembleBootstrapInventory(context, work));
  work = acceptBootstrapBatch(context, reload(work, context), batch(work));
  const inventory = assembleBootstrapInventory(context, reload(work, context));
  assert.deepEqual(inventory.requiredChecks, [
    { ...discovery().requiredChecks[0], steps: [1, 2, 3, 4] },
    { ...discovery().requiredChecks[1], steps: [3, 4] },
  ]);
  assert.deepEqual(inspectionRequirements([inventory]), [
    {
      command: "node validation/extended.js",
      commandIdentity: null,
      unsupported: [],
      capabilities: { scratch: true },
    },
    { command: "node validation/extended.js" },
  ]);
  assert.deepEqual(
    deriveValidationSchedule(
      [
        inventory,
        {
          requiredChecks: [{ ...discovery().requiredChecks[1], steps: [1] }],
        },
      ],
      4,
    ).steps.map(({ commandIndexes }) => commandIndexes),
    [[0, 1], [0], [0, 1], [0, 1]],
  );
  assert.throws(() => acceptBootstrapBatch(context, work, first));
});

test("incomplete final applicability remains repairable within the shared role allowance", () => {
  for (const count of [1, 4]) {
    const context = scope(count);
    // The one-step case is a legacy assignment record saved before singletons.
    let work = legacy(createBootstrapWork(context, discovery(), limits, 0));
    while (work.accepted.length < work.units.length - 1)
      work = acceptBootstrapBatch(context, work, batch(work, ["C1"]));
    const prior = work.accepted;
    const incomplete = batch(work, ["C1"]);
    const rejectIncomplete = () =>
      assert.throws(() => acceptBootstrapBatch(context, work, incomplete), {
        code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
      });
    rejectIncomplete();
    assert.equal(work.correctionAttempt, 0);
    work = reload(consumeBootstrapCorrection(context, work), context, 1);
    assert.deepEqual(work.accepted, prior);
    assert.equal(work.pendingCorrection, "unit");
    rejectIncomplete();
    assert.throws(() => consumeBootstrapCorrection(context, work));
    work = acceptBootstrapBatch(context, work, batch(work));
    assert.equal(work.correctionAttempt, 1);
    assert.equal(work.pendingCorrection, null);
    const inventory = assembleBootstrapInventory(
      context,
      reload(work, context),
    );
    assert.deepEqual(inventory.requiredChecks, [
      {
        ...discovery().requiredChecks[0],
        steps: Array.from({ length: count }, (_, index) => index + 1),
      },
      {
        ...discovery().requiredChecks[1],
        steps: incomplete.assignments[0].steps,
      },
    ]);
    assert.throws(() => consumeBootstrapCorrection(context, work));
  }
});

test("batch acceptance rejects missing, duplicate, reordered, foreign and cross-range assignments", () => {
  const context = scope();
  const work = createBootstrapWork(context, discovery(), limits, 0);
  const valid = batch(work);
  rejectsChanges(
    valid,
    [
      ["assignments", []],
      ["assignments", [...valid.assignments, valid.assignments[0]]],
      ["assignments", [...valid.assignments].reverse()],
      ["assignments.0.checkId", "C3"],
      ["assignments.0.steps", [2, 1]],
      ["assignments.0.steps", [1, 1]],
      ["assignments.0.steps", [3]],
      [
        "assignments",
        valid.assignments.map((entry) => ({ ...entry, steps: [2] })),
      ],
      ["unitId", work.units[1].id],
      ["status", "CATALOG_CORRECTION_REQUIRED"],
      ["missingCommands", ["node new.js"]],
      ["missingInfrastructure", undefined],
    ],
    (value) => acceptBootstrapBatch(context, work, value),
  );
  const partial = acceptBootstrapBatch(context, work, batch(work));
  assert.throws(() => acceptBootstrapBatch(context, partial, batch(work)));
  const unused = acceptBootstrapBatch(context, partial, batch(partial, ["C1"]));
  // A discovered requirement may not disappear merely because all units returned.
  const missing = {
    ...unused,
    accepted: unused.accepted.map((entry) => ({
      ...entry,
      assignments: entry.assignments.filter(({ checkId }) => checkId === "C1"),
    })),
  };
  assert.throws(() => assembleBootstrapInventory(context, missing));
});

test("reload rejects stale bindings, evidence order, gaps, overlaps and foreign role evidence", () => {
  const context = scope();
  let work = createBootstrapWork(context, discovery(), limits, 0);
  for (let index = 0; index < work.units.length; index++)
    work = acceptBootstrapBatch(context, work, batch(work));
  for (const overrides of [
    { role: "reviewer" },
    { inputFingerprint: hash("d") },
    { repositoryFingerprint: hash("d") },
    { infrastructureFingerprint: hash("d") },
    {
      trustedCommands: [
        { command: discovery().requiredChecks[0].command, identity: hash("d") },
      ],
    },
    {
      canonicalPlan: context.steps
        .map(
          (step) => `## Commit ${step.number}: ${step.subject}\nOther module.`,
        )
        .join("\n"),
    },
  ])
    assert.throws(() => reload(work, scope(4, overrides)));
  rejectsChanges(
    work,
    [
      ["binding.version", 2],
      ["discovery.summary", "Different repository evidence."],
      ["discovery.summary", ` ${work.discovery.summary} `],
      ["accepted", [...work.accepted].reverse()],
      ["accepted.1", work.accepted[0]],
      ["units", work.units.slice(1)],
      ["units.1.start", 2],
      ["units.0.end", 1],
      ["units.0.suppliedBytes", 1],
    ],
    (value) => reload(value, context),
  );
  const reviewer = createBootstrapWork(
    scope(4, { role: "reviewer" }),
    discovery(),
    limits,
    0,
  );
  const worker = createBootstrapWork(context, discovery(), limits, 0);
  assert.throws(() => acceptBootstrapBatch(context, worker, batch(reviewer)));
});

test("supplied UTF-8 bytes and deterministic subdivision stay bounded through single-step exhaustion", () => {
  const context = scope(5);
  const catalog = discovery();
  const request = applicabilityRequest(context, catalog, 1, 1);
  const bytes = Buffer.byteLength(JSON.stringify(request));
  assert.ok(bytes > JSON.stringify(request).length);
  let work = createBootstrapWork(
    context,
    catalog,
    { maxSteps: 5, maxBytes: 100_000 },
    1,
  );
  assert.equal(
    work.units[0].suppliedBytes,
    Buffer.byteLength(
      JSON.stringify(applicabilityRequest(context, catalog, 1, 5)),
    ),
  );
  const foreignPartition = createBootstrapWork(context, catalog, limits, 1);
  assert.throws(() =>
    reload({ ...work, units: foreignPartition.units }, context),
  );
  work = subdivideBootstrapWork(context, reload(work, context));
  assert.deepEqual(
    work.units.map(({ start, end }) => [start, end]),
    [
      [1, 3],
      [4, 5],
    ],
  );
  work = subdivideBootstrapWork(context, work);
  work = subdivideBootstrapWork(context, work);
  assert.equal(work.units[0].start, work.units[0].end);
  assert.equal(work.correctionAttempt, 1);
  assert.throws(() => subdivideBootstrapWork(context, work), {
    code: "ERR_BOOTSTRAP_UNIT_CAPACITY_EXHAUSTED",
  });
  assert.throws(() => consumeBootstrapCorrection(context, work));
  assert.throws(() => reload({ ...work, correctionAttempt: 0 }, context, 1));
  const exact = createBootstrapWork(
    scope(1),
    catalog,
    {
      maxSteps: 1,
      maxBytes: Buffer.byteLength(
        JSON.stringify(applicabilityRequest(scope(1), catalog, 1, 1)),
      ),
    },
    0,
  );
  assert.equal(exact.units.length, 1);
  assert.throws(
    () =>
      createBootstrapWork(
        scope(1),
        catalog,
        { ...exact.limits, maxBytes: exact.units[0].suppliedBytes - 1 },
        0,
      ),
    { code: "ERR_BOOTSTRAP_UNIT_CAPACITY_EXHAUSTED" },
  );
  const bounded = createBootstrapWork(
    context,
    catalog,
    { maxSteps: 5, maxBytes: bytes + 20 },
    0,
  );
  assert.ok(
    bounded.units.every(
      (unit) => unit.suppliedBytes <= bounded.limits.maxBytes,
    ),
  );
  assert.equal(bounded.units.length, 5);
  assert.deepEqual(
    bounded,
    createBootstrapWork(context, catalog, bounded.limits, 0),
  );
});

test("catalog correction consumes the shared role allowance before rediscovery and invalidates coverage", () => {
  const context = scope();
  let work = createBootstrapWork(context, discovery(), limits, 0);
  const firstBatch = batch(work);
  firstBatch.assignments[1].steps = [1];
  work = acceptBootstrapBatch(context, work, firstBatch);
  const correction = {
    ...batch(work),
    status: "CATALOG_CORRECTION_REQUIRED",
    assignments: [],
    missingCommands: ["node validation/special.js"],
    missingInfrastructure: ["validation/config.json"],
    capabilityRequirements: [
      {
        ...discovery().capabilityRequirements[0],
        command: "node validation/special.js",
      },
    ],
    environmentBlockers: [
      {
        ...discovery().environmentBlockers[0],
        command: "node validation/special.js",
      },
    ],
  };
  assert.ok(
    matchesSchemaSubset(APPLICABILITY_BATCH_SCHEMA, { result: correction }),
  );
  work = acceptBootstrapBatch(context, work, correction);
  const replacement = discovery();
  replacement.requiredChecks.splice(1, 0, {
    id: "C3",
    command: correction.missingCommands[0],
  });
  replacement.validationInfrastructure.push(
    correction.missingInfrastructure[0],
  );
  replacement.capabilityRequirements.push(...correction.capabilityRequirements);
  replacement.environmentBlockers.push(...correction.environmentBlockers);
  assert.throws(() => correctBootstrapCatalog(context, work, replacement));
  work = reload(consumeBootstrapCorrection(context, work), context, 1);
  assert.throws(() => correctBootstrapCatalog(context, work, discovery()));
  const stripped = structuredClone(replacement);
  stripped.capabilityRequirements = [];
  assert.throws(() => correctBootstrapCatalog(context, work, stripped));
  const [fast, inserted, extended] = replacement.requiredChecks;
  for (const requiredChecks of [
    [extended, inserted, fast],
    [fast, { ...inserted, id: extended.id }, extended],
    [{ ...fast, command: "node other.js" }, inserted, extended],
    [{ ...fast, id: "C4" }, inserted, extended],
    [
      ...replacement.requiredChecks,
      { id: "C4", command: "git diff --cached --check" },
    ],
  ]) {
    assert.throws(() =>
      correctBootstrapCatalog(context, work, {
        ...replacement,
        requiredChecks,
      }),
    );
  }
  work = correctBootstrapCatalog(context, work, replacement);
  assert.equal(work.accepted.length, 0);
  assert.notEqual(work.units[0].id, firstBatch.unitId);
  assert.equal(work.correctionAttempt, 1);
  assert.equal(work.pendingCorrection, null);
  assert.throws(() => acceptBootstrapBatch(context, work, correction));
  assert.throws(() => acceptBootstrapBatch(context, work, firstBatch));
  assert.deepEqual(work.minimumApplicability, firstBatch.assignments);
  for (const unit of work.units) {
    const request = applicabilityRequest(
      context,
      work.discovery,
      unit.start,
      unit.end,
      work,
    );
    const { binding, catalogFingerprint, requestVersion } = work;
    const { start, end } = unit;
    const unitId = validationEvidenceFingerprint({
      binding,
      catalogFingerprint,
      requestVersion: 2,
      applicability: "batch",
      minimumFingerprint: validationEvidenceFingerprint(firstBatch.assignments),
      start,
      end,
    });
    const expected = JSON.stringify({
      unitId,
      binding,
      catalogFingerprint,
      discovery: work.discovery,
      steps: context.steps.slice(start - 1, end),
      requestVersion,
      minimumApplicability: start === 1 ? firstBatch.assignments : [],
    });
    assert.equal(unit.id, unitId);
    assert.equal(unit.suppliedBytes, Buffer.byteLength(expected));
    assert.equal(JSON.stringify(request), expected);
  }

  const weakened = [{ checkId: "C1", steps: [1, 2] }];
  const later = work.units[1];
  assert.notEqual(
    applicabilityRequest(context, work.discovery, later.start, later.end, {
      requestVersion: work.requestVersion,
      minimumApplicability: weakened,
    }).unitId,
    later.id,
  );
  rejectsChanges(
    work,
    [
      ["requestVersion", 1],
      ["minimumApplicability", weakened],
      ["minimumApplicability", [...work.minimumApplicability].reverse()],
      ["minimumApplicability.1.checkId", "C1"],
      ["minimumApplicability.1.checkId", "C99"],
      ["minimumApplicability.1.steps", []],
      ["minimumApplicability.1.steps", [2, 1]],
      ["minimumApplicability.1.steps", [1, 1]],
      ["minimumApplicability.1.steps", [5]],
      ["minimumApplicability.1.unexpected", true],
    ],
    (invalid) => reload(invalid, context),
  );
  const { requestVersion, minimumApplicability, ...downgraded } = work;
  assert.throws(() => reload({ ...downgraded, requestVersion }, context));
  assert.throws(() => reload({ ...downgraded, minimumApplicability }, context));
  assert.throws(() => reload(downgraded, context));

  // Every command and step still appears, but C2 moved off its accepted step.
  const moved = batch(work, ["C1", "C3", "C2"]);
  moved.assignments[2].steps = [2];
  const priorApplicability = bootstrapDiagnostic(
    "assignments",
    "preserve-prior-catalog-applicability",
  );
  assert.throws(
    () => acceptBootstrapBatch(context, work, moved),
    priorApplicability,
  );
  const fabricatedCoverage = [moved, batch(work, ["C1", "C3", "C2"], 1)];
  assert.throws(
    () => reload({ ...work, accepted: fabricatedCoverage }, context),
    priorApplicability,
  );

  work = subdivideBootstrapWork(context, reload(work, context, 1));
  assert.deepEqual(
    applicabilityRequest(context, work.discovery, 2, 2, work)
      .minimumApplicability,
    [{ checkId: "C1", steps: [2] }],
  );
  assert.throws(() => consumeBootstrapCorrection(context, work));
  while (work.accepted.length < work.units.length)
    work = acceptBootstrapBatch(context, work, batch(work, ["C1", "C3", "C2"]));
  const inventory = assembleBootstrapInventory(context, work);
  assert.equal(inventory.requiredChecks.length, 3);
  assert.deepEqual(
    inventory.capabilityRequirements,
    replacement.capabilityRequirements,
  );
  assert.deepEqual(
    inventory.environmentBlockers,
    replacement.environmentBlockers,
  );
});

test("invalid-unit correction and aggregate capacity cannot be renewed or truncated by batching", () => {
  const context = scope(2);
  let work = createBootstrapWork(context, discovery(), limits, 0);
  work = consumeBootstrapCorrection(context, work);
  work = acceptBootstrapBatch(context, reload(work, context, 1), batch(work));
  assert.equal(work.pendingCorrection, null);
  assert.equal(work.correctionAttempt, 1);
  let reports = createBootstrapWork(context, discovery(), limits, 0);
  const blocker = {
    command: discovery().requiredChecks[0].command,
    source: "runner",
    evidence: ["The required executable is unavailable."],
    basis: "assigned-executor",
  };
  reports = acceptBootstrapBatch(context, reports, {
    ...batch(reports),
    status: "CATALOG_CORRECTION_REQUIRED",
    assignments: [],
    environmentBlockers: [blocker],
  });
  const replacement = discovery();
  replacement.environmentBlockers.push(blocker);
  reports = correctBootstrapCatalog(
    context,
    consumeBootstrapCorrection(context, reports),
    replacement,
  );
  assert.deepEqual(
    reports.discovery.environmentBlockers,
    replacement.environmentBlockers,
  );
  for (const field of ["requiredChecks", "validationInfrastructure"]) {
    const payload = discovery();
    payload[field] = Array.from({ length: 256 }, (_, index) =>
      field === "requiredChecks"
        ? { id: `C${index + 1}`, command: `node validation/check-${index}.js` }
        : `validation/config-${index}.json`,
    );
    if (field === "requiredChecks") {
      payload.capabilityRequirements = [];
      payload.environmentBlockers = [];
    }
    let full = createBootstrapWork(context, payload, limits, 0);
    const ready = acceptBootstrapBatch(
      context,
      full,
      batch(
        full,
        payload.requiredChecks.map(({ id }) => id),
      ),
    );
    assert.equal(assembleBootstrapInventory(context, ready)[field].length, 256);
    full = acceptBootstrapBatch(context, full, {
      ...batch(full),
      status: "CATALOG_CORRECTION_REQUIRED",
      assignments: [],
      missingCommands:
        field === "requiredChecks" ? ["node validation/extra.js"] : [],
      missingInfrastructure:
        field === "validationInfrastructure" ? ["validation/extra.json"] : [],
    });
    full = consumeBootstrapCorrection(context, full);
    payload[field].push(
      field === "requiredChecks"
        ? { id: "C257", command: "node validation/extra.js" }
        : "validation/extra.json",
    );
    assert.throws(() => correctBootstrapCatalog(context, full, payload));
    assert.throws(() => createBootstrapWork(context, payload, limits, 0));
  }
});

test("only a validated original one-step commit plan persists the singleton contract", () => {
  const context = scope(1);
  const work = createBootstrapWork(context, discovery(), limits, 0);
  assert.equal(work.applicability, "singleton");
  assert.equal(work.units.length, 1);
  assert.equal(singletonApplicability(context), true);
  for (const binding of [
    { ...context.binding, planKind: "custom" },
    { ...context.binding, effectivePlan: {} },
  ])
    assert.equal(singletonApplicability({ ...context, binding }), false);
  const multiple = scope(2);
  assert.equal(singletonApplicability(multiple), false);
  assert.equal(
    Object.hasOwn(
      createBootstrapWork(multiple, discovery(), limits, 0),
      "applicability",
    ),
    false,
  );
  // A legacy record keeps assignments; reload never reclassifies either record.
  assert.deepEqual(reload(legacy(work), context), legacy(work));
  assert.throws(() =>
    reload({ ...work, applicability: "assignments" }, context),
  );
  assert.throws(() =>
    reload(
      {
        ...createBootstrapWork(multiple, discovery(), limits, 0),
        applicability: "singleton",
      },
      multiple,
    ),
  );
  assert.throws(
    () => acceptBootstrapBatch(context, legacy(work), singletonReady(work)),
    bootstrapDiagnostic("batch", "exact-bound-unit-result"),
  );
  assert.throws(
    () => acceptBootstrapBatch(context, work, batch(work)),
    bootstrapDiagnostic("batch", "exact-bound-unit-result"),
  );
});

test("a strict singleton READY derives canonical step-1 coverage for every catalog entry", () => {
  const context = scope(1);
  let work = createBootstrapWork(context, discovery(), limits, 0);
  assertStrictSchema(SINGLETON_APPLICABILITY_SCHEMA);
  const ready = singletonReady(work);
  assert.ok(
    matchesSchemaSubset(SINGLETON_APPLICABILITY_SCHEMA, { result: ready }),
  );
  assert.ok(
    !matchesSchemaSubset(SINGLETON_APPLICABILITY_SCHEMA, {
      result: batch(work),
    }),
  );
  rejectsChanges(
    ready,
    [
      ["unitId", hash("0")],
      ["catalogAffirmation", "complete"],
      ["catalogAffirmation", undefined],
      ["assignments", []],
      ["status", "toString"],
      ["status", "CATALOG_CORRECTION_REQUIRED"],
    ],
    (value) => acceptBootstrapBatch(context, work, value),
  );
  const reviewer = scope(1, { role: "reviewer" });
  assert.throws(() =>
    acceptBootstrapBatch(
      context,
      work,
      singletonReady(createBootstrapWork(reviewer, discovery(), limits, 0)),
    ),
  );
  work = acceptBootstrapBatch(context, reload(work, context), ready);
  assert.deepEqual(work.accepted, [
    {
      status: "READY",
      unitId: ready.unitId,
      assignments: [
        { checkId: "C1", steps: [1] },
        { checkId: "C2", steps: [1] },
      ],
      missingCommands: [],
      missingInfrastructure: [],
      capabilityRequirements: [],
      environmentBlockers: [],
    },
  ]);
  const saved = reload(work, context);
  assert.deepEqual(saved, work);
  rejectsChanges(
    saved,
    [
      ["accepted.0.assignments", [{ checkId: "C1", steps: [1] }]],
      ["applicability", "assignments"],
    ],
    (value) => reload(value, context),
  );
  assert.throws(() => acceptBootstrapBatch(context, saved, ready));
  const inventory = assembleBootstrapInventory(context, saved);
  assert.deepEqual(
    inventory.requiredChecks,
    discovery().requiredChecks.map((check) => ({ ...check, steps: [1] })),
  );
  const payload = discovery();
  payload.requiredChecks = Array.from({ length: 256 }, (_, index) => ({
    id: `C${index + 1}`,
    command: `node validation/check-${index}.js`,
  }));
  payload.capabilityRequirements = [];
  payload.environmentBlockers = [];
  const full = createBootstrapWork(context, payload, limits, 0);
  assert.deepEqual(
    assembleBootstrapInventory(
      context,
      acceptBootstrapBatch(context, full, singletonReady(full)),
    ).requiredChecks.map(({ id, command, steps }) => [id, command, steps]),
    payload.requiredChecks.map(({ id, command }) => [id, command, [1]]),
  );
});

test("singleton out-of-scope and malformed reports gain no coverage under the shared allowance", () => {
  const context = scope(1);
  let work = createBootstrapWork(context, discovery(), limits, 0);
  const report = {
    status: "OUT_OF_SCOPE_CATALOG_ENTRIES",
    unitId: work.units[0].id,
    checkIds: ["C2"],
  };
  assert.ok(
    matchesSchemaSubset(SINGLETON_APPLICABILITY_SCHEMA, { result: report }),
  );
  const outOfScope = bootstrapDiagnostic(
    "checkIds",
    "pipeline-owned-step-1-catalog",
  );
  assert.throws(() => acceptBootstrapBatch(context, work, report), outOfScope);
  for (const checkIds of [[], ["C3"], ["C2", "C1"], ["C1", "C1"], "C1"])
    assert.throws(
      () => acceptBootstrapBatch(context, work, { ...report, checkIds }),
      bootstrapDiagnostic("checkIds", "unique-catalog-order"),
    );
  assert.throws(
    () => acceptBootstrapBatch(context, work, { ...report, unitId: hash("0") }),
    bootstrapDiagnostic("batch", "exact-bound-unit-result"),
  );
  assert.throws(
    () => acceptBootstrapBatch(context, work, { ...report, extra: [] }),
    bootstrapDiagnostic("batch", "exact-bound-unit-result"),
  );
  for (const malformed of [
    null,
    [],
    "READY",
    { ...report, status: 1 },
    // A JSON-valid object status must not reach property-key conversion.
    { ...report, status: { toString: null } },
    { ...report, status: ["READY"] },
  ])
    assert.throws(
      () => acceptBootstrapBatch(context, work, malformed),
      bootstrapDiagnostic("status", "supported-status"),
    );
  work = reload(consumeBootstrapCorrection(context, work), context, 1);
  assert.equal(work.applicability, "singleton");
  assert.equal(work.pendingCorrection, "unit");
  assert.deepEqual(work.accepted, []);
  assert.throws(() => consumeBootstrapCorrection(context, work));
  assert.throws(() => acceptBootstrapBatch(context, work, report), outOfScope);
  work = acceptBootstrapBatch(context, work, singletonReady(work));
  assert.equal(work.correctionAttempt, 1);
  assert.equal(work.pendingCorrection, null);
  assert.deepEqual(
    assembleBootstrapInventory(context, work).requiredChecks.map(
      ({ id }) => id,
    ),
    ["C1", "C2"],
  );
});

test("singleton catalog correction consumes the shared allowance and keeps each record's contract", () => {
  const context = scope(1);
  const initial = createBootstrapWork(context, discovery(), limits, 0);
  const correction = {
    status: "CATALOG_CORRECTION_REQUIRED",
    unitId: initial.units[0].id,
    missingCommands: ["node validation/special.js"],
    missingInfrastructure: [],
    capabilityRequirements: [],
    environmentBlockers: [],
  };
  assert.ok(
    matchesSchemaSubset(SINGLETON_APPLICABILITY_SCHEMA, {
      result: correction,
    }),
  );
  rejectsChanges(
    correction,
    [
      ["missingCommands", []],
      ["missingCommands", [discovery().requiredChecks[0].command]],
      ["assignments", []],
    ],
    (value) => acceptBootstrapBatch(context, initial, value),
  );
  let work = acceptBootstrapBatch(context, initial, correction);
  assert.deepEqual(work.catalogCorrection, {
    ...correction,
    assignments: [],
  });
  assert.deepEqual(reload(work, context), work);
  const replacement = discovery();
  replacement.requiredChecks.push({
    id: "C3",
    command: correction.missingCommands[0],
  });
  assert.throws(() => correctBootstrapCatalog(context, work, replacement));
  work = reload(consumeBootstrapCorrection(context, work), context, 1);
  assert.equal(work.pendingCorrection, "catalog");
  assert.throws(() => correctBootstrapCatalog(context, work, discovery()));
  const corrected = correctBootstrapCatalog(context, work, replacement);
  assert.equal(corrected.applicability, "singleton");
  assert.equal(corrected.correctionAttempt, 1);
  assert.notEqual(corrected.units[0].id, initial.units[0].id);
  assert.throws(() => reload(legacy(corrected), context));
  assert.throws(() => consumeBootstrapCorrection(context, corrected));
  assert.deepEqual(
    assembleBootstrapInventory(
      context,
      acceptBootstrapBatch(context, corrected, singletonReady(corrected)),
    ).requiredChecks,
    replacement.requiredChecks.map((check) => ({ ...check, steps: [1] })),
  );
  // Correcting a legacy record replays its assignment contract unchanged.
  let saved = legacy(initial);
  saved = acceptBootstrapBatch(context, saved, {
    ...correction,
    assignments: [],
  });
  saved = reload(consumeBootstrapCorrection(context, saved), context, 1);
  const replayed = correctBootstrapCatalog(context, saved, replacement);
  assert.equal(Object.hasOwn(replayed, "applicability"), false);
  assert.equal(replayed.correctionAttempt, 1);
  assert.throws(() =>
    acceptBootstrapBatch(context, replayed, singletonReady(replayed)),
  );
  assert.deepEqual(
    assembleBootstrapInventory(
      context,
      acceptBootstrapBatch(
        context,
        replayed,
        batch(replayed, ["C1", "C2", "C3"]),
      ),
    ).requiredChecks.map(({ steps }) => steps),
    [[1], [1], [1]],
  );
});
