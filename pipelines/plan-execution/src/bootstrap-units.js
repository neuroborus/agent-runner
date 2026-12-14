import { isDeepStrictEqual } from "node:util";

import { planKindPolicy, stepLabel } from "./step-policy.js";
import { matchesPlanPosition, validStepAssessment } from "./plan-position.js";
import {
  canonicalReports,
  freezeReport,
  legacyEquivalent,
  validCapabilityReports,
} from "./capability-requirements.js";
import { validationEvidenceFingerprint as fingerprint } from "./validation-schedule.js";
import {
  MAX_BOOTSTRAP_ITEMS,
  MAX_PLAN_LENGTH,
  assertStructuredResultSize,
  isRecord,
  normalizeBootstrapResult,
  normalizePhaseSafeRequiredChecks,
  normalizeRequiredChecks,
  stagingDependentCheckDiagnostics,
  normalizeSummary,
  normalizeValidationInfrastructure,
  sha256,
  workflowError,
} from "./workflow-contract.js";

const VERSION = 1;
const CORRECTED_REQUEST_VERSION = 2;
const INVALID = "ERR_INVALID_PLAN_EXECUTION_OUTPUT";
const exact = (value, keys) =>
  isRecord(value) &&
  Object.keys(value).length === keys.length &&
  keys.every((key) => Object.hasOwn(value, key));
const fail = (field, constraint) => {
  throw workflowError("Invalid bounded bootstrap evidence.", INVALID, {
    field,
    constraint,
  });
};
const assert = (valid, field, constraint) => {
  if (!valid) fail(field, constraint);
};
const finish = (value) => freezeReport(structuredClone(value));
const WORK_FIELDS = [
  "binding",
  "discovery",
  "catalogFingerprint",
  "limits",
  "correctionAttempt",
  "pendingCorrection",
  "units",
  "accepted",
  "catalogCorrection",
];
const CORRECTED_WORK_FIELDS = ["requestVersion", "minimumApplicability"];
const BATCH_FIELDS = [
  "status",
  "unitId",
  "assignments",
  "missingCommands",
  "missingInfrastructure",
  "capabilityRequirements",
  "environmentBlockers",
];
const CORRECTION_FIELDS = BATCH_FIELDS.filter(
  (field) => !["status", "unitId", "assignments"].includes(field),
);
const SINGLETON = "singleton";
const SINGLETON_FIELDS = Object.freeze({
  READY: ["catalogAffirmation"],
  CATALOG_CORRECTION_REQUIRED: CORRECTION_FIELDS,
  OUT_OF_SCOPE_CATALOG_ENTRIES: ["checkIds"],
});
export const SINGLETON_AFFIRMATION =
  "complete-applicable-pipeline-owned-step-1-procedure";
const DISCOVERY_FIELDS = [
  "stepAssessment",
  "summary",
  "requiredChecks",
  "validationInfrastructure",
  "capabilityRequirements",
  "environmentBlockers",
];

// The caller supplies frozen root-owned fingerprints and the existing role
// correction attempt. Neither provider output nor a reconstructed session owns
// these values. Scope contains plan text for requests; work records contain hashes.
export function createBootstrapScope({
  canonicalPlan,
  planKind = "commit",
  role,
  inputFingerprint,
  repositoryFingerprint,
  infrastructureFingerprint,
  position,
  planBinding = null,
  stepMapping = null,
  previousValidation = null,
  validationAmendment = null,
  inheritedAssignments = null,
  trustedCommands = [],
}) {
  assert(
    typeof canonicalPlan === "string" &&
      canonicalPlan.length <= MAX_PLAN_LENGTH,
    "canonicalPlan",
    "bounded-canonical-plan",
  );
  const policy = planKindPolicy(planKind);
  const plan = policy.parse(canonicalPlan);
  assert(
    policy.serialize(plan) === canonicalPlan,
    "canonicalPlan",
    "canonical-plan",
  );
  assert(["worker", "reviewer"].includes(role), "role", "producing-role");
  for (const value of [
    inputFingerprint,
    repositoryFingerprint,
    infrastructureFingerprint,
  ])
    assert(
      typeof value === "string" && /^[a-f0-9]{64}$/u.test(value),
      "binding",
      "sha256-fingerprints",
    );
  assert(
    Number.isSafeInteger(position?.step) &&
      position.step > 0 &&
      position.step <= plan.steps.length &&
      stepLabel(plan.steps[position.step - 1]) === position.subject,
    "stepAssessment",
    "runner-selected-position",
  );
  if (planBinding !== null) {
    assert(
      exact(planBinding, [
        "revision",
        "revisionFingerprint",
        "planFingerprint",
        "step",
        "originalStep",
        "replacement",
        "subject",
        "stepFingerprint",
      ]) &&
        Number.isSafeInteger(planBinding.revision) &&
        planBinding.revision > 0 &&
        ["revisionFingerprint", "planFingerprint", "stepFingerprint"].every(
          (field) =>
            typeof planBinding[field] === "string" &&
            /^[a-f0-9]{64}$/u.test(planBinding[field]),
        ) &&
        planBinding.planFingerprint === sha256(canonicalPlan) &&
        planBinding.step === position.step &&
        planBinding.subject === position.subject &&
        Array.isArray(stepMapping) &&
        stepMapping.length === plan.steps.length &&
        stepMapping.every(
          (entry, index) =>
            exact(entry, ["step", "originalStep", "replacement"]) &&
            entry.step === index + 1 &&
            [entry.originalStep, entry.replacement].every(
              (value) => Number.isSafeInteger(value) && value > 0,
            ),
        ) &&
        stepMapping[position.step - 1].originalStep ===
          planBinding.originalStep &&
        stepMapping[position.step - 1].replacement ===
          planBinding.replacement &&
        planBinding.stepFingerprint ===
          sha256(JSON.stringify(plan.steps[position.step - 1])),
      "effectivePlan",
      "accepted-revision-and-exact-replacement",
    );
  } else
    assert(stepMapping === null, "effectivePlan", "mapping-requires-authority");
  return finish({
    binding: {
      version: VERSION,
      ...(planKind === "custom" ? { planKind } : {}),
      role,
      inputFingerprint,
      planFingerprint: sha256(canonicalPlan),
      repositoryFingerprint,
      infrastructureFingerprint,
      trustedFingerprint: fingerprint(trustedCommands),
      step: position.step,
      subject: position.subject,
      ...(planBinding === null ? {} : { effectivePlan: planBinding }),
      ...(planBinding === null
        ? {}
        : { amendmentFingerprint: fingerprint(validationAmendment) }),
      ...(previousValidation === null
        ? {}
        : { validationFingerprint: fingerprint(previousValidation) }),
    },
    steps: plan.steps,
    ...(stepMapping === null ? {} : { stepMapping }),
    ...(previousValidation === null ? {} : { previousValidation }),
    ...(planBinding === null ? {} : { validationAmendment }),
    ...(inheritedAssignments === null ? {} : { inheritedAssignments }),
    trustedCommands,
  });
}

// Provider output supplies its saved inherited sources and stays strict; null
// marks internal discovery that was already accepted and canonicalized.
export function normalizeRepositoryDiscovery(
  payload,
  scope,
  { deferredDiagnostics = false, inherited = null } = {},
) {
  assertStructuredResultSize(payload);
  assert(exact(payload, DISCOVERY_FIELDS), "discovery", "exact-field-set");
  const provider = inherited !== null;
  const discovery = provider
    ? canonicalReports(payload, [scope.previousValidation, ...inherited])
    : payload;
  assert(
    validStepAssessment(payload.stepAssessment) &&
      matchesPlanPosition(payload.stepAssessment, scope.binding),
    "stepAssessment",
    "runner-selected-position",
  );
  const requiredChecks = (
    deferredDiagnostics
      ? normalizeRequiredChecks
      : normalizePhaseSafeRequiredChecks
  )(payload.requiredChecks, INVALID, {
    maxItems: MAX_BOOTSTRAP_ITEMS,
    allowEmpty: scope.binding.planKind === "custom",
  });
  if (scope.previousValidation !== undefined) {
    const previous = scope.previousValidation;
    assert(
      previous.requiredChecks.every(
        ({ command }, index) => requiredChecks[index]?.command === command,
      ) &&
        [
          "validationInfrastructure",
          "capabilityRequirements",
          "environmentBlockers",
        ].every(
          (field) =>
            Array.isArray(previous[field]) &&
            Array.isArray(discovery[field]) &&
            previous[field].every((item) =>
              discovery[field].some((next) => isDeepStrictEqual(item, next)),
            ),
        ),
      "discovery",
      "preserve-prior-revision-requirements",
    );
  }
  if (scope.binding.role === "worker" && scope.validationAmendment != null) {
    const amendment = scope.validationAmendment;
    assert(
      amendment.requiredChecks.every(({ command }) =>
        requiredChecks.some((check) => check.command === command),
      ) &&
        amendment.validationInfrastructure.every((path) =>
          payload.validationInfrastructure.includes(path),
        ),
      "discovery",
      "preserve-confirmed-amendment-requirements",
    );
  }
  // A canonical inherited row differs from its strict provider copy only by basis.
  assert(
    validCapabilityReports(payload, requiredChecks, scope.trustedCommands, {
      legacy: !provider,
    }),
    "capabilityRequirements",
    "exact-command-capability-reports",
  );
  assert(
    deferredDiagnostics ||
      scope.trustedCommands.every(({ command }) =>
        requiredChecks.some((check) => check.command === command),
      ),
    "requiredChecks",
    "includes-runner-trusted-commands",
  );
  const result = finish({
    ...discovery,
    summary: normalizeSummary(
      payload.summary,
      "repository discovery",
      INVALID,
      {
        field: "summary",
        constraint: "concise-markdown-up-to-20000-characters",
      },
    ),
    requiredChecks,
    validationInfrastructure: normalizeValidationInfrastructure(
      payload.validationInfrastructure,
      INVALID,
      { maxItems: MAX_BOOTSTRAP_ITEMS },
    ),
  });
  return deferredDiagnostics
    ? { result, diagnostics: stagingDependentCheckDiagnostics(requiredChecks) }
    : result;
}

// This exact request is the measured supplied JSON. Referenced file contents and
// provider framing are not measured here and must not be reported as included.
export function applicabilityRequest(scope, discovery, start, end, work) {
  return requestForRange(
    scope,
    discovery,
    start,
    end,
    requestBinding(discovery, work),
  );
}

function requestBinding(
  discovery,
  { requestVersion, minimumApplicability, applicability } = {},
) {
  return {
    catalogFingerprint: fingerprint(discovery),
    ...(requestVersion === undefined
      ? {}
      : {
          corrected: {
            requestVersion,
            applicability: applicability ?? "batch",
            minimumFingerprint: fingerprint(minimumApplicability),
          },
          minimumApplicability,
        }),
  };
}

function requestForRange(
  scope,
  discovery,
  start,
  end,
  { catalogFingerprint, corrected, minimumApplicability },
) {
  assert(
    Number.isSafeInteger(start) &&
      Number.isSafeInteger(end) &&
      start >= 1 &&
      end >= start &&
      end <= scope.steps.length,
    "range",
    "contiguous-canonical-range",
  );
  return {
    unitId: fingerprint({
      binding: scope.binding,
      catalogFingerprint,
      ...corrected,
      start,
      end,
    }),
    binding: scope.binding,
    catalogFingerprint,
    discovery,
    steps: scope.steps.slice(start - 1, end),
    ...(corrected === undefined
      ? {}
      : {
          requestVersion: corrected.requestVersion,
          minimumApplicability: minimumForRange(
            minimumApplicability,
            start,
            end,
          ),
        }),
    ...(scope.stepMapping === undefined
      ? {}
      : {
          correspondence: scope.stepMapping.slice(start - 1, end),
        }),
    ...(scope.inheritedAssignments === undefined
      ? {}
      : {
          inheritedAssignments: scope.inheritedAssignments.filter(({ steps }) =>
            steps.some((step) => step >= start && step <= end),
          ),
        }),
  };
}

function minimumForRange(minimum, start, end) {
  return minimum.flatMap(({ checkId, steps }) => {
    let first = 0;
    let last = steps.length;
    while (first < last) {
      const middle = Math.floor((first + last) / 2);
      if (steps[middle] < start) first = middle + 1;
      else last = middle;
    }
    while (last < steps.length && steps[last] <= end) last++;
    const inRange = steps.slice(first, last);
    return inRange.length === 0 ? [] : [{ checkId, steps: inRange }];
  });
}

function unitBuilder(scope, work) {
  const { discovery } = work;
  const binding = requestBinding(discovery, work);
  return (start, end) => {
    const request = requestForRange(scope, discovery, start, end, binding);
    return {
      id: request.unitId,
      start,
      end,
      suppliedBytes: Buffer.byteLength(JSON.stringify(request)),
    };
  };
}

function capacity() {
  throw workflowError(
    "Bootstrap applicability cannot subdivide beyond one canonical step.",
    "ERR_BOOTSTRAP_UNIT_CAPACITY_EXHAUSTED",
  );
}

function children(buildUnit, unit) {
  if (unit.start === unit.end) capacity();
  const middle = Math.floor((unit.start + unit.end) / 2);
  return [buildUnit(unit.start, middle), buildUnit(middle + 1, unit.end)];
}

function boundedUnits(scope, buildUnit, limits) {
  assert(
    exact(limits, ["maxSteps", "maxBytes"]) &&
      [limits.maxSteps, limits.maxBytes].every(
        (value) => Number.isSafeInteger(value) && value > 0,
      ),
    "limits",
    "positive-finite-unit-bounds",
  );
  const fit = (unit) => {
    if (unit.suppliedBytes <= limits.maxBytes) return [unit];
    return children(buildUnit, unit).flatMap(fit);
  };
  const units = [];
  for (let start = 1; start <= scope.steps.length; start += limits.maxSteps) {
    units.push(
      ...fit(
        buildUnit(
          start,
          Math.min(scope.steps.length, start + limits.maxSteps - 1),
        ),
      ),
    );
  }
  return units;
}

// Only a validated original one-step commit plan selects the singleton contract.
// Multi-step, custom and effective-revision scopes keep assignment batches.
export function singletonApplicability(scope) {
  return (
    scope.binding.planKind === undefined &&
    scope.binding.effectivePlan === undefined &&
    scope.steps.length === 1
  );
}

// New work persists its response contract before any unit is invoked. Legacy work
// saved without one keeps the assignment contract, even through catalog correction.
export function createBootstrapWork(
  scope,
  payload,
  limits,
  correctionAttempt,
  options,
) {
  return finish(
    prepareBootstrapWork(scope, payload, limits, correctionAttempt, options)
      .work,
  );
}

function prepareBootstrapWork(
  scope,
  payload,
  limits,
  correctionAttempt,
  { legacy = false, minimumApplicability } = {},
) {
  assert(
    [0, 1].includes(correctionAttempt),
    "correctionAttempt",
    "existing-role-allowance",
  );
  const discovery = normalizeRepositoryDiscovery(payload, scope);
  if (minimumApplicability !== undefined) {
    assert(
      correctionAttempt === 1,
      "correctionAttempt",
      "consumed-catalog-authorization",
    );
    validateAssignments(
      minimumApplicability,
      discovery.requiredChecks,
      1,
      scope.steps.length,
      "minimumApplicability",
    );
  }
  const work = {
    binding: scope.binding,
    ...(!legacy && singletonApplicability(scope)
      ? { applicability: SINGLETON }
      : {}),
    discovery,
    catalogFingerprint: fingerprint(discovery),
    ...(minimumApplicability === undefined
      ? {}
      : { requestVersion: CORRECTED_REQUEST_VERSION, minimumApplicability }),
  };
  const buildUnit = unitBuilder(scope, work);
  return {
    buildUnit,
    work: {
      ...work,
      limits,
      correctionAttempt,
      pendingCorrection: null,
      units: boundedUnits(scope, buildUnit, limits),
      accepted: [],
      catalogCorrection: null,
    },
  };
}

function validateAssignments(assignments, checks, start, end, field) {
  assert(Array.isArray(assignments), field, "exact-assignment-list");
  let previous = -1;
  for (const assignment of assignments) {
    assert(exact(assignment, ["checkId", "steps"]), field, "exact-field-set");
    const index = checks.findIndex(({ id }) => id === assignment.checkId);
    assert(index > previous, field, "unique-catalog-order");
    previous = index;
    assert(
      Array.isArray(assignment.steps) &&
        assignment.steps.length > 0 &&
        Array.from(assignment.steps).every(
          (step, offset, steps) =>
            Number.isSafeInteger(step) &&
            step >= start &&
            step <= end &&
            (offset === 0 || step > steps[offset - 1]),
        ),
      field,
      "ascending-unit-steps",
    );
  }
}

function normalizeBatch(payload, scope, work, unit, legacy = false) {
  assertStructuredResultSize(payload);
  assert(
    exact(payload, BATCH_FIELDS) &&
      payload.unitId === unit.id &&
      Array.isArray(payload.assignments),
    "batch",
    "exact-bound-unit-result",
  );
  const correction = payload.status === "CATALOG_CORRECTION_REQUIRED";
  assert(
    correction || payload.status === "READY",
    "status",
    "supported-status",
  );
  assert(
    Array.isArray(payload.missingCommands),
    "missingCommands",
    "exact-command-list",
  );
  const missingChecks = payload.missingCommands.map((command, index) => ({
    id: `C${index + 1}`,
    command,
  }));
  normalizePhaseSafeRequiredChecks(missingChecks, INVALID, {
    allowEmpty: true,
    maxItems: MAX_BOOTSTRAP_ITEMS,
  });
  normalizeValidationInfrastructure(payload.missingInfrastructure, INVALID, {
    maxItems: MAX_BOOTSTRAP_ITEMS,
  });
  const reportFields = ["capabilityRequirements", "environmentBlockers"];
  assert(
    validCapabilityReports(
      payload,
      [...work.discovery.requiredChecks, ...missingChecks],
      scope.trustedCommands,
      { legacy },
    ),
    "capabilityRequirements",
    "exact-command-capability-reports",
  );
  assert(
    reportFields.every((field) =>
      payload[field].every(
        (report) =>
          !work.discovery[field].some(
            (existing) =>
              isDeepStrictEqual(existing, report) ||
              legacyEquivalent(existing, report),
          ),
      ),
    ),
    "catalogCorrection",
    "new-capability-evidence",
  );
  assert(
    payload.missingCommands.every(
      (command) =>
        !work.discovery.requiredChecks.some(
          (check) => check.command === command,
        ),
    ) &&
      payload.missingInfrastructure.every(
        (path) => !work.discovery.validationInfrastructure.includes(path),
      ),
    "catalogCorrection",
    "missing-catalog-requirements",
  );
  if (correction) {
    assert(
      payload.assignments.length === 0 &&
        payload.missingCommands.length +
          payload.missingInfrastructure.length +
          payload.capabilityRequirements.length +
          payload.environmentBlockers.length >
          0,
      "catalogCorrection",
      "nonempty-correction-without-coverage",
    );
  } else {
    assert(
      payload.missingCommands.length === 0 &&
        payload.missingInfrastructure.length === 0 &&
        reportFields.every((field) => payload[field].length === 0),
      "batch",
      "ready-without-correction",
    );
    const checks = work.discovery.requiredChecks;
    validateAssignments(
      payload.assignments,
      checks,
      unit.start,
      unit.end,
      "assignments",
    );
    const coverage = new Set(payload.assignments.flatMap(({ steps }) => steps));
    assert(
      scope.binding.planKind === "custom" ||
        coverage.size === unit.end - unit.start + 1,
      "assignments",
      "complete-unit-coverage",
    );
    for (const { checkId, steps } of minimumForRange(
      work.minimumApplicability ?? [],
      unit.start,
      unit.end,
    )) {
      const assigned = payload.assignments.find(
        (assignment) => assignment.checkId === checkId,
      );
      assert(
        assigned !== undefined &&
          steps.every((step) => assigned.steps.includes(step)),
        "assignments",
        "preserve-prior-catalog-applicability",
      );
    }
    // Once the last descendant is inspected, an omitted inherited assignment
    // must fail here, while this unit can still repair it under its allowance.
    for (const { command, steps } of scope.inheritedAssignments ?? []) {
      if (steps.at(-1) > unit.end) continue;
      const checkId = checks.find((check) => check.command === command)?.id;
      assert(
        [...work.accepted, payload].some((batch) =>
          batch.assignments.some(
            (assignment) =>
              assignment.checkId === checkId &&
              assignment.steps.some((step) => steps.includes(step)),
          ),
        ),
        "assignments",
        "preserve-prior-revision-applicability",
      );
    }
  }
  return finish(payload);
}

const singletonCoverage = (work, unit) => ({
  status: "READY",
  unitId: unit.id,
  assignments: work.discovery.requiredChecks.map(({ id }) => ({
    checkId: id,
    steps: [1],
  })),
  ...Object.fromEntries(CORRECTION_FIELDS.map((field) => [field, []])),
});

// A strict singleton response never supplies applicability. READY affirms the
// bound catalog and is journaled as canonical step-1 coverage; correction keeps
// the existing record. Out-of-scope reports receive a diagnostic, never coverage.
function normalizeSingleton(payload, scope, work, unit) {
  assertStructuredResultSize(payload);
  assert(
    isRecord(payload) &&
      typeof payload.status === "string" &&
      Object.hasOwn(SINGLETON_FIELDS, payload.status),
    "status",
    "supported-status",
  );
  assert(
    exact(payload, ["status", "unitId", ...SINGLETON_FIELDS[payload.status]]) &&
      payload.unitId === unit.id,
    "batch",
    "exact-bound-unit-result",
  );
  if (payload.status === "OUT_OF_SCOPE_CATALOG_ENTRIES") {
    const ids = work.discovery.requiredChecks.map(({ id }) => id);
    assert(
      Array.isArray(payload.checkIds) &&
        payload.checkIds.length > 0 &&
        payload.checkIds.every(
          (id, index, list) =>
            ids.includes(id) &&
            (index === 0 || ids.indexOf(id) > ids.indexOf(list[index - 1])),
        ),
      "checkIds",
      "unique-catalog-order",
    );
    fail("checkIds", "pipeline-owned-step-1-catalog");
  }
  if (payload.status === "READY") {
    assert(
      payload.catalogAffirmation === SINGLETON_AFFIRMATION,
      "catalogAffirmation",
      "complete-applicable-pipeline-owned-step-1-procedure",
    );
    return normalizeBatch(singletonCoverage(work, unit), scope, work, unit);
  }
  return normalizeBatch(
    {
      status: payload.status,
      unitId: payload.unitId,
      assignments: [],
      ...Object.fromEntries(
        CORRECTION_FIELDS.map((field) => [field, payload[field]]),
      ),
    },
    scope,
    work,
    unit,
  );
}

// Reload validates saved acceptance against current frozen inputs and the saved
// role allowance. A session reset or a smaller batch cannot mint another attempt.
export function normalizeBootstrapWork(
  value,
  scope,
  correctionAttempt,
  subdivisionAllowance = Infinity,
) {
  const singleton = isRecord(value) && Object.hasOwn(value, "applicability");
  const corrected = isRecord(value) && Object.hasOwn(value, "requestVersion");
  assert(
    exact(value, [
      ...WORK_FIELDS,
      ...(singleton ? ["applicability"] : []),
      ...(corrected ? CORRECTED_WORK_FIELDS : []),
    ]) &&
      isDeepStrictEqual(value.binding, scope.binding) &&
      (!corrected ||
        (value.requestVersion === CORRECTED_REQUEST_VERSION &&
          Array.isArray(value.minimumApplicability))) &&
      (!singleton ||
        (value.applicability === SINGLETON && singletonApplicability(scope))),
    "binding",
    "matching-frozen-context",
  );
  const { work: initial, buildUnit } = prepareBootstrapWork(
    scope,
    value.discovery,
    value.limits,
    value.correctionAttempt,
    { legacy: !singleton, minimumApplicability: value.minimumApplicability },
  );
  assert(
    [0, 1].includes(correctionAttempt) &&
      value.correctionAttempt >= correctionAttempt,
    "correctionAttempt",
    "conserved-role-allowance",
  );
  assert(
    value.catalogFingerprint === initial.catalogFingerprint &&
      isDeepStrictEqual(value.discovery, initial.discovery),
    "catalogFingerprint",
    "accepted-discovery",
  );
  assert(
    Array.isArray(value.units) &&
      value.units.length > 0 &&
      value.units.length <= scope.steps.length &&
      value.units.length - initial.units.length <= subdivisionAllowance,
    "units",
    "bounded-complete-partition",
  );
  let leaf = 0;
  const inspectSubdivision = (unit) => {
    if (isDeepStrictEqual(unit, value.units[leaf])) {
      leaf++;
      return;
    }
    assert(unit.start < unit.end, "units", "deterministic-subdivision");
    for (const child of children(buildUnit, unit)) inspectSubdivision(child);
  };
  for (const unit of initial.units) inspectSubdivision(unit);
  assert(leaf === value.units.length, "units", "deterministic-subdivision");
  assert(
    Array.isArray(value.accepted) &&
      value.accepted.length <= value.units.length,
    "accepted",
    "ordered-unit-evidence",
  );
  for (const [index, accepted] of value.accepted.entries()) {
    const normalized = normalizeBatch(
      accepted,
      scope,
      value,
      value.units[index],
      true,
    );
    assert(normalized.status === "READY", "accepted", "ready-coverage-only");
    assert(
      !singleton ||
        isDeepStrictEqual(
          accepted,
          singletonCoverage(value, value.units[index]),
        ),
      "accepted",
      "canonical-singleton-coverage",
    );
  }
  if (value.catalogCorrection !== null) {
    assert(
      value.accepted.length < value.units.length,
      "catalogCorrection",
      "pending-unit",
    );
    const correction = normalizeBatch(
      value.catalogCorrection,
      scope,
      value,
      value.units[value.accepted.length],
      true,
    );
    assert(
      correction.status === "CATALOG_CORRECTION_REQUIRED",
      "catalogCorrection",
      "correction-only",
    );
  }
  assert(
    value.pendingCorrection === null ||
      (value.correctionAttempt === 1 &&
        value.accepted.length < value.units.length &&
        ((value.pendingCorrection === "catalog" &&
          value.catalogCorrection !== null) ||
          (value.pendingCorrection === "unit" &&
            value.catalogCorrection === null))),
    "pendingCorrection",
    "consumed-role-authorization",
  );
  return finish(value);
}

export function acceptBootstrapBatch(scope, value, payload) {
  const work = normalizeBootstrapWork(value, scope, value.correctionAttempt);
  assert(
    work.catalogCorrection === null && work.accepted.length < work.units.length,
    "batch",
    "next-unaccepted-unit",
  );
  const result = (
    work.applicability === SINGLETON ? normalizeSingleton : normalizeBatch
  )(payload, scope, work, work.units[work.accepted.length]);
  const next =
    result.status === "READY"
      ? {
          ...work,
          accepted: [...work.accepted, result],
          pendingCorrection: null,
        }
      : { ...work, catalogCorrection: result, pendingCorrection: null };
  if (next.accepted.length === next.units.length)
    assembleBootstrapInventory(scope, next);
  return finish(next);
}

export function subdivideBootstrapWork(scope, value) {
  const work = normalizeBootstrapWork(value, scope, value.correctionAttempt);
  assert(
    work.catalogCorrection === null && work.accepted.length < work.units.length,
    "units",
    "next-unaccepted-unit",
  );
  const index = work.accepted.length;
  return finish({
    ...work,
    units: [
      ...work.units.slice(0, index),
      ...children(unitBuilder(scope, work), work.units[index]),
      ...work.units.slice(index + 1),
    ],
  });
}

export function consumeBootstrapCorrection(scope, value) {
  const work = normalizeBootstrapWork(value, scope, value.correctionAttempt);
  assert(
    work.correctionAttempt === 0,
    "correctionAttempt",
    "role-correction-exhausted",
  );
  assert(
    work.accepted.length < work.units.length,
    "correctionAttempt",
    "pending-unit",
  );
  return finish({
    ...work,
    correctionAttempt: 1,
    pendingCorrection: work.catalogCorrection === null ? "unit" : "catalog",
  });
}

export function correctBootstrapCatalog(
  scope,
  value,
  payload,
  replacementScope = scope,
) {
  const work = normalizeBootstrapWork(value, scope, value.correctionAttempt);
  const missing = work.catalogCorrection;
  assert(
    missing !== null && work.pendingCorrection === "catalog",
    "catalogCorrection",
    "consumed-catalog-authorization",
  );
  const discovery = normalizeRepositoryDiscovery(payload, replacementScope);
  let preserved = 0;
  for (const check of discovery.requiredChecks) {
    if (isDeepStrictEqual(check, work.discovery.requiredChecks[preserved]))
      preserved++;
  }
  assert(
    preserved === work.discovery.requiredChecks.length &&
      [
        ...work.discovery.validationInfrastructure,
        ...missing.missingInfrastructure,
      ].every((path) => discovery.validationInfrastructure.includes(path)) &&
      missing.missingCommands.every((command) =>
        discovery.requiredChecks.some((check) => check.command === command),
      ) &&
      ["capabilityRequirements", "environmentBlockers"].every((field) =>
        [...work.discovery[field], ...missing[field]].every((report) =>
          discovery[field].some((candidate) =>
            isDeepStrictEqual(report, candidate),
          ),
        ),
      ),
    "catalogCorrection",
    "preserve-and-complete-catalog",
  );
  const minimumApplicability = discovery.requiredChecks.flatMap(({ id }) => {
    const steps = work.accepted.flatMap(
      ({ assignments }) =>
        assignments.find(({ checkId }) => checkId === id)?.steps ?? [],
    );
    return steps.length === 0 ? [] : [{ checkId: id, steps }];
  });
  return createBootstrapWork(
    replacementScope,
    discovery,
    work.limits,
    work.correctionAttempt,
    { legacy: work.applicability === undefined, minimumApplicability },
  );
}

export function assembleBootstrapInventory(scope, value) {
  const work = normalizeBootstrapWork(value, scope, value.correctionAttempt);
  assert(
    work.catalogCorrection === null &&
      work.accepted.length === work.units.length,
    "accepted",
    "complete-plan-coverage",
  );
  const checks = work.discovery.requiredChecks.map((check) => ({
    ...check,
    steps: work.accepted.flatMap(
      (batch) =>
        batch.assignments.find(({ checkId }) => checkId === check.id)?.steps ??
        [],
    ),
  }));
  return normalizeBootstrapResult(
    {
      ...work.discovery,
      status: "READY",
      requiredChecks: checks,
      capacityField: "",
      capacityLimit: 0,
      reason: "",
      question: "",
      options: [],
      whyBlocked: "",
      evidence: [],
    },
    scope.binding.role,
    scope.steps.length,
    {
      trustedCommands: scope.trustedCommands,
      allowEmpty: scope.binding.planKind === "custom",
      legacy: true,
    },
  );
}
