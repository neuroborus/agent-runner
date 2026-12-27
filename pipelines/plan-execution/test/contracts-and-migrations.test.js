import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join, relative } from "node:path";
import test from "node:test";
import { isDeepStrictEqual } from "node:util";

import {
  createPlanExecutionState,
  migratePlanExecutionStateV3,
  migratePlanExecutionStateV4,
  migratePlanExecutionStateV5,
  migratePlanExecutionStateV6,
  migratePlanExecutionStateV7,
  migratePlanExecutionStateV8,
  migratePlanExecutionStateV9,
  migratePlanExecutionStateV10,
  migratePlanExecutionStateV11,
  migratePlanExecutionStateV12,
  migratePlanExecutionStateV13,
  migratePlanExecutionStateV21,
  migratePlanExecutionStateV22,
  planExecutionPipeline,
  runPlanExecution,
} from "../src/index.js";

import {
  BOOTSTRAP_ARBITRATION_SCHEMA,
  BOOTSTRAP_RECONCILIATION_SCHEMA,
  BOOTSTRAP_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  CLEAN_CONFIRM_SCHEMA,
  FINALIZATION_SCHEMA,
  IMPLEMENTATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
} from "../src/schemas.js";
import {
  customTurnSchema,
  normalizeCustomResult,
} from "../src/custom-results.js";
import { createWritableResult } from "../src/writable-result.js";
import {
  assertExecutionRun,
  normalizeExecutionState,
} from "../src/bootstrap-progress.js";
import {
  MAX_BOOTSTRAP_ITEMS,
  appendCheckpointFingerprint,
  assertRun,
  createPersistedFinalizationEvidence,
  isStagnationRejection,
  normalizeBootstrapArbitration,
  normalizeBootstrapResult,
  normalizeCheckAndFixResult,
  normalizeCleanConfirmationResult,
  normalizeFinalizationResult,
  normalizeImplementationResult,
  normalizeResolutionResult,
  normalizePipelineState,
  normalizeReconciliationResult,
  normalizeStagnationResult,
  normalizeTerminalReviewResult,
  retainWorkReport,
} from "../src/workflow-contract.js";
import { assertInventoryChangeTransition } from "../src/inventory-change.js";
import {
  ACTIVE_STAGNATION_OUTPUT_EVIDENCE,
  REQUIRED_CHECKS,
  SETTINGS,
  STAGNATION_OUTPUT_GUIDANCE,
  VALIDATION_INFRASTRUCTURE,
  arbitrationProductDecision,
  arbitrationResolved,
  assertArraySchemasDeclareItems,
  assertStrictSchema,
  bootstrapCapacityExhausted,
  bootstrapCorrection,
  bootstrapProductDecision,
  bootstrapReady,
  checkAndFix,
  clarificationReady,
  clarificationQuestions,
  cleanConfirmation,
  createFixture,
  finalizationBlocked,
  finalizationFailed,
  finalizationPassed,
  hash,
  implementationBlocked,
  implementationCompleted,
  implementationProductDecision,
  matchesSchemaSubset,
  migrateVersionOneState,
  persistedFinalizationCorrection,
  persistedReviewCorrection,
  prepareValidationMigration,
  reconciliationDisagreement,
  reconciliationProductDecision,
  reconciliationResolved,
  resolution,
  reviewApproved,
  reviewFindings,
  reviewProductDecision,
  reviewRejected,
  schemaPatterns,
  stagnation,
  stop,
  trustedValidationSnapshot,
  versionFourState,
  versionOneState,
  versionThirteenState,
} from "./support/index.js";
import { customExecutionFixture } from "../../../test/support/index.js";

test("bounds each normalized product-decision field in UTF-16 code units", () => {
  const oversized = `${"😀".repeat(2_000)}a`;
  const decision = implementationProductDecision();
  for (const [field, replacement] of [
    ["question", { question: oversized }],
    ["whyBlocked", { whyBlocked: oversized }],
    ["options[1]", { options: ["Option A", oversized] }],
    ["evidence[1]", { evidence: ["Evidence A", oversized] }],
  ]) {
    assert.throws(
      () => normalizeImplementationResult({ ...decision, ...replacement }),
      {
        code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
        diagnostic: {
          field,
          constraint: "normalized-text-up-to-4000-utf16-code-units",
        },
      },
    );
  }

  const nonBmp = "😀".repeat(1_999);
  const padded = ` ${nonBmp}   a `;
  const exact = `${nonBmp} a`;
  assert.equal(exact.length, 4_000);
  assert.deepEqual(
    normalizeImplementationResult({
      ...decision,
      question: padded,
      whyBlocked: padded,
      options: [padded],
      evidence: [padded],
    }).decision,
    { question: exact, whyBlocked: exact, options: [exact], evidence: [exact] },
  );
});

function writableResultContracts() {
  const { summary: _blockedSummary, ...blocked } = implementationBlocked();
  const { summary: _decisionSummary, ...decision } =
    implementationProductDecision();
  return [
    {
      schema: IMPLEMENTATION_SCHEMA,
      normalize: normalizeImplementationResult,
      valid: [
        implementationCompleted(),
        implementationBlocked(),
        implementationProductDecision(),
      ],
    },
    {
      schema: FINDING_RESOLUTION_SCHEMA,
      normalize: (value) =>
        normalizeResolutionResult(value, [{ id: "R1" }], new Set()),
      valid: [
        resolution({ id: "R1", decision: "FIX" }),
        resolution({ id: "R1", decision: "DISPUTE" }),
        { ...blocked, decisions: [] },
        { ...decision, decisions: [] },
      ],
    },
  ];
}

test("writable result schemas agree with status and disposition normalization", () => {
  for (const { schema, normalize, valid } of writableResultContracts()) {
    assertStrictSchema(schema);
    assertArraySchemasDeclareItems(schema);
    for (const pattern of schemaPatterns(schema))
      assert.doesNotMatch(pattern, /\(\?(?:[=!]|<[=!])/u);
    const product = {
      ...valid.find(({ status }) => status === "PRODUCT_DECISION_REQUIRED"),
      options: [],
    };
    assert.equal(matchesSchemaSubset(schema, { result: product }), true);
    assert.doesNotThrow(() => normalize(product));
    for (const value of valid) {
      assert.equal(matchesSchemaSubset(schema, { result: value }), true);
      assert.equal(matchesSchemaSubset(schema, value), false);
      assert.doesNotThrow(() => normalize(value));
      const invalid = [
        { ...value, unexpected: "private-value" },
        { ...value, status: "UNKNOWN" },
        ...Object.entries(value)
          .filter(
            ([field, entry]) =>
              field !== "status" &&
              (typeof entry === "string" ||
                (Array.isArray(entry) &&
                  (entry.length === 0 || field === "evidence"))),
          )
          .map(([field, entry]) => ({
            ...value,
            [field]:
              typeof entry === "string"
                ? entry === ""
                  ? "private-value"
                  : ""
                : entry.length === 0
                  ? ["private-value"]
                  : [],
          })),
      ];
      for (const rejected of invalid) {
        assert.equal(matchesSchemaSubset(schema, { result: rejected }), false);
        assert.throws(() => normalize(rejected), {
          code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
        });
      }
    }
  }
  const fix = resolution({ id: "F1", decision: "FIX" });
  assert.equal(
    matchesSchemaSubset(FINDING_RESOLUTION_SCHEMA, { result: fix }),
    true,
  );
  assert.doesNotThrow(() =>
    normalizeResolutionResult(fix, [{ id: "F1" }], new Set()),
  );
  const base = resolution({ id: "R1", decision: "DISPUTE" });
  for (const change of [
    { id: "F1" },
    { id: "invalid" },
    { decision: "WITHDRAW" },
    { reason: "" },
    { evidence: [] },
    { evidence: [""] },
    { extra: "private-value" },
  ]) {
    const value = { ...base, decisions: [{ ...base.decisions[0], ...change }] };
    assert.equal(
      matchesSchemaSubset(FINDING_RESOLUTION_SCHEMA, { result: value }),
      false,
    );
    assert.throws(() =>
      normalizeResolutionResult(value, [{ id: "R1" }, { id: "F1" }], new Set()),
    );
  }
});

test("custom writable schemas keep criterion evidence separate from the status envelope", () => {
  const customResult = {
    analysis: "Compared the supplied sources.",
    evidence: [
      {
        criterionId: "coverage",
        observations: ["Both sources were inspected."],
      },
    ],
    outputPaths: [],
  };
  for (const { schema, normalize, valid } of writableResultContracts()) {
    const custom = customTurnSchema(schema, true);
    assertStrictSchema(custom);
    for (const value of valid) {
      const active = ["COMPLETED", "RESOLVED"].includes(value.status);
      const output = {
        result: value,
        customResult: active ? customResult : null,
      };
      assert.equal(matchesSchemaSubset(custom, output), true);
      assert.equal(matchesSchemaSubset(custom, { result: value }), false);
      assert.equal(matchesSchemaSubset(schema, output), false);
      assert.doesNotThrow(() => normalize(output.result));
      if (active) {
        assert.doesNotThrow(() =>
          normalizeCustomResult(output.customResult, {
            criterionRefs: ["coverage"],
          }),
        );
        assert.equal(
          matchesSchemaSubset(custom, {
            ...output,
            result: { ...value, evidence: customResult.evidence },
          }),
          false,
        );
      }
    }
  }
});

test("writable normalization diagnostics are bounded and omit rejected values", () => {
  const privateValue = "PRIVATE_REJECTED_VALUE";
  for (const { normalize, valid } of writableResultContracts()) {
    const success = valid[0];
    const blocked = valid.find(({ status }) => status === "BLOCKED");
    const product = valid.find(
      ({ status }) => status === "PRODUCT_DECISION_REQUIRED",
    );
    for (const [value, field, constraint] of [
      [null, "result", "object"],
      [
        { ...success, [privateValue]: privateValue },
        "result",
        "exact-field-set",
      ],
      [{ ...success, reason: privateValue }, "reason", "empty-string"],
      [{ ...success, evidence: [privateValue] }, "evidence", "empty-array"],
      [
        { ...blocked, reason: "" },
        "reason",
        "nonempty-plain-text-up-to-4000-characters",
      ],
      [
        { ...blocked, evidence: [] },
        "evidence",
        "nonempty-array-up-to-32-items",
      ],
      [
        { ...blocked, evidence: ["\0" + privateValue] },
        "evidence[0]",
        "nonempty-plain-text-up-to-4000-characters",
      ],
      [
        { ...product, question: "" },
        "question",
        "nonempty-plain-text-up-to-4000-characters",
      ],
      [
        { ...product, options: Array(17).fill(privateValue) },
        "options",
        "array-up-to-16-items",
      ],
      [
        { ...product, whyBlocked: "" },
        "whyBlocked",
        "nonempty-plain-text-up-to-4000-characters",
      ],
      [
        { ...product, evidence: [] },
        "evidence",
        "nonempty-array-up-to-32-items",
      ],
      [
        { ...success, reason: privateValue.repeat(100_000) },
        "result",
        "maximum-2-mebibytes",
      ],
    ]) {
      assert.throws(
        () => normalize(value),
        (cause) => {
          assert.equal(cause.code, "ERR_INVALID_PLAN_EXECUTION_OUTPUT");
          assert.deepEqual(cause.diagnostic, { field, constraint });
          assert.doesNotMatch(
            String(cause) + JSON.stringify(cause),
            /PRIVATE_REJECTED_VALUE/u,
          );
          return true;
        },
      );
    }
    const cyclic = { ...success };
    cyclic.reason = cyclic;
    assert.throws(
      () => normalize(cyclic),
      (cause) => {
        assert.deepEqual(cause.diagnostic, {
          field: "result",
          constraint: "serializable-json",
        });
        return true;
      },
    );
  }
  const base = resolution({ id: "R1", decision: "FIX" });
  for (const [decisions, field, constraint, arbitrated] of [
    [null, "decisions", "array-up-to-32-items"],
    [Array(33).fill(base.decisions[0]), "decisions", "array-up-to-32-items"],
    [[null], "decisions[0]", "object"],
    [
      [{ ...base.decisions[0], [privateValue]: privateValue }],
      "decisions[0]",
      "exact-field-set",
    ],
    [
      [{ ...base.decisions[0], id: privateValue }],
      "decisions[0].id",
      "current-blocker-id",
    ],
    [
      [{ ...base.decisions[0], id: "R2" }],
      "decisions[0].id",
      "current-blocker-id",
    ],
    [
      [{ ...base.decisions[0], decision: privateValue }],
      "decisions[0].decision",
      "fix-or-dispute",
    ],
    [
      [{ ...base.decisions[0], reason: "\0" + privateValue }],
      "decisions[0].reason",
      "nonempty-plain-text-up-to-4000-characters",
    ],
    [
      [{ ...base.decisions[0], evidence: ["\0" + privateValue] }],
      "decisions[0].evidence[0]",
      "nonempty-plain-text-up-to-4000-characters",
    ],
    [
      resolution({ id: "R1", decision: "DISPUTE" }).decisions,
      "decisions[0].decision",
      "disputable-blocker-only",
      ["R1"],
    ],
    [[], "decisions", "every-current-blocker-exactly-once"],
    [
      [...base.decisions, ...base.decisions],
      "decisions",
      "every-current-blocker-exactly-once",
    ],
  ]) {
    assert.throws(
      () =>
        normalizeResolutionResult(
          { ...base, decisions },
          [{ id: "R1" }],
          new Set(arbitrated),
        ),
      (cause) => {
        assert.deepEqual(cause.diagnostic, { field, constraint });
        assert.doesNotMatch(
          String(cause) + JSON.stringify(cause),
          /PRIVATE_REJECTED_VALUE/u,
        );
        return true;
      },
    );
  }
  const decisions = Array.from({ length: 32 }, (_, index) => ({
    ...base.decisions[0],
    id: `R${index + 1}`,
  }));
  decisions[31].reason = "";
  assert.throws(
    () =>
      normalizeResolutionResult({ ...base, decisions }, decisions, new Set()),
    (cause) => {
      assert.equal(cause.diagnostic.field, "decisions[31].reason");
      return true;
    },
  );
});

for (const phase of ["implementation", "finding-resolution"]) {
  test(`publishes redacted ${phase} normalization diagnostics`, async (t) => {
    const malformed = {
      ...(phase === "implementation"
        ? implementationCompleted()
        : resolution({ id: "F1", decision: "FIX" })),
      reason: "PRIVATE_REJECTED_VALUE",
    };
    const fixture = await createFixture(t, {
      workWorker:
        phase === "implementation"
          ? [malformed, malformed]
          : [
              implementationCompleted(),
              finalizationFailed("F1"),
              malformed,
              malformed,
            ],
    });
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "writable_output_invalid");
    assert.deepEqual(fixture.currentRun.pause.diagnostic, {
      role: "worker",
      phase,
      contract: phase,
      field: "reason",
      constraint: "empty-string",
    });
    assert.doesNotMatch(
      JSON.stringify(fixture.currentRun),
      /PRIVATE_REJECTED_VALUE/u,
    );
  });
}

test("classifies only journal-proven untouched immediate-stop checkpoints as pre-work", () => {
  const checkpoint = {
    runId: "initial-run",
    revision: 1,
    pipelineId: "plan-execution",
    pipelineState: createPlanExecutionState(),
    pause: null,
    hashes: {},
    activeTurn: null,
    executionProcess: null,
    executionResource: null,
    stopRequest: null,
  };
  const run = {
    ...checkpoint,
    revision: 2,
    stopRequest: {
      kind: "cancel_requested",
      effectiveTiming: "immediate",
      reconciledRevision: null,
      checkpoint: { revision: 1 },
    },
  };
  const classify = planExecutionPipeline.classifyStopCheckpoint;

  assert.equal(classify(run, checkpoint), "pre-work");
  assert.equal(classify({ ...run, revision: 4 }, checkpoint), "pre-work");
  assert.equal(
    classify(
      {
        ...run,
        stopRequest: { ...run.stopRequest, kind: "pause_requested" },
      },
      checkpoint,
    ),
    "pre-work",
  );
  assert.equal(classify(run, null), null);
  assert.equal(classify(run, { ...checkpoint, runId: "another-run" }), null);
  assert.equal(classify(run, { ...checkpoint, revision: 2 }), null);
  assert.equal(classify({ ...run, stopRequest: null }, checkpoint), null);
  assert.equal(
    classify(run, {
      ...checkpoint,
      stopRequest: { reconciledRevision: 1 },
    }),
    null,
  );
  for (const patch of [
    { effectiveTiming: "after-current-commit" },
    { reconciledRevision: 3 },
  ]) {
    assert.equal(
      classify(
        { ...run, stopRequest: { ...run.stopRequest, ...patch } },
        checkpoint,
      ),
      null,
    );
  }
  for (const [field, value] of [
    ["pipelineId", "polishing"],
    ["pause", { reason: "environment_blocked" }],
    ["activeTurn", { role: "worker", phase: "clarify" }],
    ["executionProcess", { pid: 100 }],
    ["executionResource", { kind: "validation" }],
    ["hashes", { executionClarifications: "a".repeat(64) }],
  ]) {
    assert.equal(classify({ ...run, [field]: value }, checkpoint), null, field);
    assert.equal(classify(run, { ...checkpoint, [field]: value }), null, field);
  }
  for (const [field, value] of [
    ["workflowState", "BOOTSTRAP"],
    ["preflightComplete", true],
    ["repositoryBaseline", {}],
    ["backendVersions", {}],
    ["clarificationPath", "/artifact/clarifications.md"],
    ["clarificationFrozen", true],
    ["pendingEdit", {}],
    ["canonicalPlan", "plan"],
    ["currentStep", 1],
    ["pendingCommit", { status: "consumed" }],
    ["completedCommits", ["a".repeat(40)]],
  ]) {
    const pipelineState = { ...checkpoint.pipelineState, [field]: value };
    assert.equal(
      classify({ ...run, pipelineState }, { ...checkpoint, pipelineState }),
      null,
      field,
    );
    assert.equal(classify(run, { ...checkpoint, pipelineState }), null, field);
  }
});

test("persists trusted-validation timeout snapshots and rejects invalid bounds", () => {
  const trustedValidation = trustedValidationSnapshot();
  const settings = { ...SETTINGS, trustedChecks: ["service-check"] };
  const state = createPlanExecutionState({
    settings,
    trustedValidation,
  });
  const legacyCommands = trustedValidation.commands.map(
    ({ identity: _identity, ...command }) => command,
  );
  const { timeoutMs: _timeoutMs, ...legacySnapshot } = trustedValidation;
  const versionTwo = {
    ...legacySnapshot,
    schemaVersion: 2,
    configurationFingerprint: hash(
      JSON.stringify({ schemaVersion: 2, commands: legacyCommands }),
    ),
  };

  assert.deepEqual(state.trustedValidation, trustedValidation);
  assert.deepEqual(
    createPlanExecutionState({
      settings,
      trustedValidation: versionTwo,
    }).trustedValidation,
    versionTwo,
  );
  for (const timeoutMs of [0, 2_147_483_648, 1.5]) {
    assert.throws(
      () =>
        normalizePipelineState({
          ...state,
          trustedValidation: { ...trustedValidation, timeoutMs },
        }),
      /trusted validation is invalid/u,
    );
  }
});

test("rejects incomplete or substituted finalization PASS evidence", () => {
  const valid = finalizationPassed();
  assert.throws(
    () => normalizeFinalizationResult({ ...valid, checks: [] }),
    /incomplete/u,
  );
  assert.throws(
    () =>
      normalizeFinalizationResult({
        ...valid,
        checks: [{ ...valid.checks[0], command: "npm test -- --exclude slow" }],
      }),
    /substituted/u,
  );
  assert.throws(
    () =>
      normalizeFinalizationResult({
        ...valid,
        checks: [{ ...valid.checks[0], status: "NOT_RUN" }],
      }),
    /substituted|status does not match/u,
  );
  const blocked = finalizationBlocked(
    "The sandbox blocked the required check.",
    "The subprocess was denied before validation could complete.",
  );
  assert.throws(
    () =>
      normalizeFinalizationResult({
        ...blocked,
        checks: [{ ...blocked.checks[0], status: "FAIL" }],
      }),
    /invalid check evidence/u,
  );
  const exactCommand = `node -e 'process.stdout.write("a  b")'`;
  const exactPath = "config/checks  strict.json";
  const exact = normalizeFinalizationResult({
    ...valid,
    requiredChecks: [{ id: "C1", command: exactCommand }],
    validationInfrastructure: [exactPath],
    checks: [
      {
        checkId: "C1",
        command: exactCommand,
        status: "PASS",
        evidence: ["The exact command passed."],
      },
    ],
  });
  assert.equal(exact.requiredChecks[0].command, exactCommand);
  assert.equal(exact.checks[0].command, exactCommand);
  assert.equal(exact.validationInfrastructure[0], exactPath);
});

test("custom finalization can fail criteria without a failing executable check", () => {
  const passed = finalizationPassed();
  for (const emptyInventory of [true, false]) {
    const payload = {
      ...passed,
      status: "FAIL",
      issues: [
        {
          id: "F1",
          command: "criterion:traceability",
          problem: "The analysis omits the source citation.",
          evidence: ["The conclusion names no source."],
        },
      ],
      ...(emptyInventory ? { requiredChecks: [], checks: [] } : {}),
    };
    assert.throws(() => normalizeFinalizationResult(payload));
    const workerResult = normalizeFinalizationResult(payload, {
      allowEmpty: true,
    });
    if (!emptyInventory)
      assert.throws(() =>
        normalizeFinalizationResult(
          {
            ...payload,
            checks: payload.checks.map((check) => ({
              ...check,
              status: "BLOCKED",
            })),
          },
          { allowEmpty: true },
        ),
      );
    assert.throws(() =>
      normalizeFinalizationResult(
        { ...payload, issues: [] },
        { allowEmpty: true },
      ),
    );
    assert.throws(() =>
      normalizeFinalizationResult(
        { ...payload, status: "PASS" },
        { allowEmpty: true },
      ),
    );
    const evidence = {
      workerResult,
      issues: workerResult.issues,
      checks: workerResult.checks.map((check) => ({
        ...check,
        executor: "agent",
        commandIdentity: null,
        exitCode: null,
        signal: null,
        timedOut: false,
      })),
      validationInfrastructureFingerprint: hash("infrastructure"),
      trustedCommandFingerprint: hash("commands"),
      trustedConfigurationFingerprint: hash("configuration"),
      validationChanged: false,
      fingerprint: hash("result"),
    };
    assert.throws(() => createPersistedFinalizationEvidence(evidence));
    const persisted = createPersistedFinalizationEvidence({
      ...evidence,
      allowEmpty: true,
    });
    assert.equal(persisted.status, "FAIL");
    assert.deepEqual(persisted.issues, workerResult.issues);
    assert.ok(persisted.checks.every(({ status }) => status === "PASS"));
  }
});

test("requires passing finalization for finalized-fingerprint finding scope", async (t) => {
  let failedState;
  const fixture = await createFixture(t, {
    workWorker: [
      implementationCompleted(),
      finalizationFailed("F1"),
      resolution({ id: "F1", decision: "FIX" }),
      finalizationPassed(),
    ],
    onTransition(run) {
      if (
        failedState === undefined &&
        run.pipelineState.workflowState === "RESOLVE_FINDINGS" &&
        run.pipelineState.finalizationResult?.status === "FAIL"
      ) {
        failedState = run.pipelineState;
      }
    },
  });

  await fixture.run();
  const findings = reviewFindings("R1").findings;

  assert.throws(
    () =>
      normalizePipelineState({
        ...failedState,
        candidateReviewResult: null,
        candidateReviewedFingerprint: null,
        findings,
        previousFindings: findings,
      }),
    /review progress is inconsistent/u,
  );
});

test("enforces exact bootstrap field sets without retaining unexpected values", () => {
  const sensitiveField = "DO_NOT_PERSIST_UNEXPECTED_FIELD";
  const sensitiveValue = "DO_NOT_PERSIST_UNEXPECTED_VALUE";
  const cases = [
    {
      normalize: (value) => normalizeBootstrapResult(value, "Worker"),
      value: bootstrapReady("Worker"),
    },
    {
      normalize: normalizeReconciliationResult,
      value: reconciliationResolved(),
    },
    {
      normalize: normalizeBootstrapArbitration,
      value: arbitrationResolved(),
    },
  ];

  for (const { normalize, value } of cases) {
    assert.throws(
      () => normalize({ ...value, [sensitiveField]: sensitiveValue }),
      (cause) => {
        assert.equal(cause.code, "ERR_INVALID_PLAN_EXECUTION_OUTPUT");
        assert.deepEqual(cause.diagnostic, {
          field: "result",
          constraint: "exact-field-set",
        });
        assert.doesNotMatch(String(cause), /DO_NOT_PERSIST/u);
        assert.doesNotMatch(JSON.stringify(cause), /DO_NOT_PERSIST/u);
        return true;
      },
    );
  }

  assert.throws(
    () =>
      normalizeBootstrapResult(
        {
          ...bootstrapReady("Worker"),
          requiredChecks: [
            {
              ...REQUIRED_CHECKS[0],
              [sensitiveField]: sensitiveValue,
            },
          ],
        },
        "Worker",
      ),
    (cause) => {
      assert.deepEqual(cause.diagnostic, {
        field: "requiredChecks[0]",
        constraint: "exact-field-set",
      });
      assert.doesNotMatch(String(cause), /DO_NOT_PERSIST/u);
      assert.doesNotMatch(JSON.stringify(cause), /DO_NOT_PERSIST/u);
      return true;
    },
  );
});

test("rejects reconciliation and arbitration inventory invention", () => {
  const inventedValue = "Review the implementation and then decide the path.";
  for (const [normalize, value] of [
    [
      normalizeReconciliationResult,
      {
        ...reconciliationResolved(),
        validationInfrastructure: [inventedValue],
      },
    ],
    [
      normalizeBootstrapArbitration,
      { ...arbitrationResolved(), requiredChecks: REQUIRED_CHECKS },
    ],
  ]) {
    assert.throws(
      () => normalize(value),
      (cause) => {
        assert.equal(cause.code, "ERR_INVALID_PLAN_EXECUTION_OUTPUT");
        assert.deepEqual(cause.diagnostic, {
          field: "result",
          constraint: "exact-field-set",
        });
        assert.doesNotMatch(
          JSON.stringify(cause),
          /Review the implementation/u,
        );
        return true;
      },
    );
  }
});

test("bootstrap schemas match conditional deterministic normalization", () => {
  const bootstrapPlanRevision = {
    ...bootstrapReady("Worker"),
    status: "PLAN_REVISION_REQUIRED",
    summary: "",
    requiredChecks: [],
    validationInfrastructure: [],
    reason: "The validated plan does not cover the required behavior.",
    evidence: ["The repository requires another planned commit."],
  };
  const reconciliationPlanRevision = {
    ...reconciliationResolved(),
    status: "PLAN_REVISION_REQUIRED",
    summary: "",
    reason: "The summaries expose a conflict with the validated plan.",
    evidence: ["The required behavior changes a planned commit boundary."],
  };
  const arbitrationPlanRevision = {
    ...arbitrationResolved(),
    direction: "PLAN_REVISION_REQUIRED",
    summary: "",
    reason: "The disagreement cannot be resolved within the validated plan.",
    evidence: ["Both reports require a different commit boundary."],
  };
  const arbitrationDirections = ["USE_WORKER", "USE_REVIEWER", "SYNTHESIZE"];
  const contracts = [
    {
      name: "bootstrap",
      schema: BOOTSTRAP_SCHEMA,
      normalize: (value) => normalizeBootstrapResult(value, "Worker"),
      valid: [
        bootstrapReady("Worker"),
        bootstrapCapacityExhausted("validationInfrastructure"),
        bootstrapPlanRevision,
        bootstrapProductDecision(),
      ],
      invalid: [
        { ...bootstrapReady("Worker"), summary: "" },
        { ...bootstrapReady("Worker"), requiredChecks: [] },
        {
          ...bootstrapCapacityExhausted("requiredChecks"),
          capacityLimit: MAX_BOOTSTRAP_ITEMS - 1,
        },
        {
          ...bootstrapCapacityExhausted("validationInfrastructure"),
          validationInfrastructure: VALIDATION_INFRASTRUCTURE,
        },
        { ...bootstrapPlanRevision, summary: "Unexpected summary." },
        { ...bootstrapPlanRevision, requiredChecks: REQUIRED_CHECKS },
        {
          ...bootstrapPlanRevision,
          validationInfrastructure: VALIDATION_INFRASTRUCTURE,
        },
        { ...bootstrapProductDecision(), question: "" },
      ],
    },
    {
      name: "reconciliation",
      schema: BOOTSTRAP_RECONCILIATION_SCHEMA,
      normalize: normalizeReconciliationResult,
      valid: [
        reconciliationResolved(),
        reconciliationDisagreement(),
        reconciliationPlanRevision,
        reconciliationProductDecision(),
      ],
      invalid: [
        { ...reconciliationResolved(), summary: "" },
        {
          ...reconciliationResolved(),
          validationInfrastructure: ["not a repository path from a model"],
        },
        { ...reconciliationDisagreement(), disagreement: "" },
        { ...reconciliationDisagreement(), evidence: [] },
        { ...reconciliationPlanRevision, summary: "Unexpected summary." },
        { ...reconciliationProductDecision(), reason: "Unexpected reason." },
      ],
    },
    {
      name: "arbitration",
      schema: BOOTSTRAP_ARBITRATION_SCHEMA,
      normalize: normalizeBootstrapArbitration,
      valid: [
        ...arbitrationDirections.map((direction) => ({
          ...arbitrationResolved(),
          direction,
        })),
        arbitrationPlanRevision,
        arbitrationProductDecision(),
      ],
      invalid: [
        ...arbitrationDirections.map((direction) => ({
          ...arbitrationResolved(),
          direction,
          rationale: "",
        })),
        { ...arbitrationResolved(), summary: "" },
        { ...arbitrationResolved(), requiredChecks: REQUIRED_CHECKS },
        { ...arbitrationPlanRevision, reason: "" },
        { ...arbitrationProductDecision(), whyBlocked: "" },
      ],
    },
  ];

  for (const contract of contracts) {
    assert.equal(contract.schema.type, "object");
    assert.equal(contract.schema.anyOf, undefined);
    assert.ok(contract.schema.properties.result.anyOf.length > 0);
    assertArraySchemasDeclareItems(contract.schema);
    for (const value of contract.valid) {
      assert.equal(matchesSchemaSubset(contract.schema, value), false);
      assert.equal(
        matchesSchemaSubset(contract.schema, { result: value }),
        true,
        `${contract.name} schema rejected ${value.status ?? value.direction}`,
      );
      assert.doesNotThrow(() => contract.normalize(value));
    }
    for (const value of contract.invalid) {
      assert.equal(
        matchesSchemaSubset(contract.schema, { result: value }),
        false,
        `${contract.name} schema accepted invalid ${value.status ?? value.direction}`,
      );
      assert.throws(() => contract.normalize(value));
    }
  }
});

test("bootstrap schemas use portable patterns with authoritative normalization", () => {
  const contracts = [
    {
      name: "bootstrap",
      schema: BOOTSTRAP_SCHEMA,
      normalize: (value) => normalizeBootstrapResult(value, "Worker"),
      valid: bootstrapReady("Worker"),
      whitespaceText: { ...bootstrapProductDecision(), question: "   " },
    },
    {
      name: "reconciliation",
      schema: BOOTSTRAP_RECONCILIATION_SCHEMA,
      normalize: normalizeReconciliationResult,
      valid: reconciliationResolved(),
      whitespaceText: {
        ...reconciliationDisagreement(),
        disagreement: "   ",
      },
    },
    {
      name: "arbitration",
      schema: BOOTSTRAP_ARBITRATION_SCHEMA,
      normalize: normalizeBootstrapArbitration,
      valid: arbitrationResolved(),
      whitespaceText: { ...arbitrationResolved(), rationale: "   " },
    },
  ];

  for (const schema of [
    ...contracts.map(({ schema }) => schema),
    FINALIZATION_SCHEMA,
  ]) {
    for (const pattern of schemaPatterns(schema)) {
      assert.doesNotMatch(pattern, /\(\?(?:[=!]|<[=!])/u);
    }
  }

  for (const contract of contracts) {
    const invalid = [
      { ...contract.valid, summary: "   " },
      contract.whitespaceText,
    ];
    if (contract.name === "bootstrap") {
      invalid.push(
        {
          ...contract.valid,
          requiredChecks: [
            { ...REQUIRED_CHECKS[0], steps: [1], command: " npm test" },
          ],
        },
        {
          ...contract.valid,
          validationInfrastructure: ["../outside.js"],
        },
      );
    }
    for (const value of invalid) {
      assert.equal(
        matchesSchemaSubset(contract.schema, { result: value }),
        true,
        `${contract.name} schema did not preserve its portable approximation`,
      );
      assert.throws(() => contract.normalize(value));
    }
  }
});

test("rejects validation-infrastructure directory paths", () => {
  for (const path of ["config/", "./"]) {
    assert.throws(
      () =>
        normalizeBootstrapResult(
          {
            ...bootstrapReady("Worker"),
            validationInfrastructure: [path],
          },
          "Worker",
        ),
      (cause) => {
        assert.deepEqual(cause.diagnostic, {
          field: "validationInfrastructure[0]",
          constraint: "exact-repository-relative-path-up-to-4000-characters",
        });
        return true;
      },
    );
  }
  assert.doesNotThrow(() =>
    normalizeBootstrapResult(
      {
        ...bootstrapReady("Worker"),
        validationInfrastructure: ["config/checks.json"],
      },
      "Worker",
    ),
  );
});

test("requires unique bootstrap check IDs, exact commands, and paths", () => {
  const duplicateCases = [
    {
      requiredChecks: [
        { ...REQUIRED_CHECKS[0], steps: [1] },
        { id: "C1", command: "npm run check", steps: [1] },
      ],
      diagnostic: {
        field: "requiredChecks",
        constraint: "unique-ids-and-commands",
      },
    },
    {
      requiredChecks: [
        { ...REQUIRED_CHECKS[0], steps: [1] },
        { id: "C2", command: REQUIRED_CHECKS[0].command, steps: [1] },
      ],
      diagnostic: {
        field: "requiredChecks",
        constraint: "unique-ids-and-commands",
      },
    },
    {
      validationInfrastructure: ["source.js", "source.js"],
      diagnostic: {
        field: "validationInfrastructure",
        constraint: "unique-paths",
      },
    },
  ];

  for (const { diagnostic, ...inventory } of duplicateCases) {
    assert.throws(
      () =>
        normalizeBootstrapResult(
          { ...bootstrapReady("Worker"), ...inventory },
          "Worker",
        ),
      (cause) => {
        assert.deepEqual(cause.diagnostic, diagnostic);
        return true;
      },
    );
  }
});

test("rejects staging-dependent validation commands while allowing HEAD checks", () => {
  const unsafeCommands = [
    "git add -A",
    "git -C . add -A",
    "GIT_INDEX_FILE=.alternate-index git add -A",
    "git diff --cached --check",
    "git diff --exit-code",
    "git status --short",
    "git ls-files --error-unmatch source.js",
    "git apply --index change.patch",
    "git show :source.js",
    "git rev-parse --git-path index",
    "sha256sum .git/index",
    "npm run prepare-commit-message",
  ];
  for (const command of unsafeCommands) {
    assert.throws(
      () =>
        normalizeBootstrapResult(
          {
            ...bootstrapReady("Worker"),
            requiredChecks: [{ id: "C1", command, steps: [1] }],
          },
          "Worker",
        ),
      (cause) => {
        assert.deepEqual(cause.diagnostic, {
          field: "requiredChecks[0].command",
          constraint: "staging-independent-validation-command",
        });
        return true;
      },
    );
  }

  for (const command of [
    "npm test",
    "git diff --check HEAD",
    "git diff HEAD --exit-code",
    "git diff-tree --check HEAD",
    "git apply --check change.patch",
  ]) {
    assert.doesNotThrow(() =>
      normalizeBootstrapResult(
        {
          ...bootstrapReady("Worker"),
          requiredChecks: [{ id: "C1", command, steps: [1] }],
        },
        "Worker",
      ),
    );
  }

  const commands = ["git diff --cached --check", "git status --short"];
  assert.throws(
    () =>
      normalizeFinalizationResult({
        ...finalizationPassed(),
        requiredChecks: commands.map((command, index) => ({
          id: `C${index + 1}`,
          command,
        })),
        checks: commands.map((command, index) => ({
          checkId: `C${index + 1}`,
          command,
          status: "PASS",
          evidence: ["The staged diff passed."],
        })),
      }),
    (cause) => {
      assert.deepEqual(cause.diagnostic, {
        field: "requiredChecks[0].command",
        constraint: "staging-independent-validation-command",
      });
      assert.deepEqual(cause.diagnostics, [
        {
          field: "requiredChecks[0].command",
          constraint: "staging-independent-validation-command",
        },
        {
          field: "requiredChecks[1].command",
          constraint: "staging-independent-validation-command",
        },
      ]);
      return true;
    },
  );
});

test("classifies oversized and unserializable bootstrap contracts", () => {
  const largePaths = Array.from(
    { length: 256 },
    (_, index) => `${"😀".repeat(3_990)}-${index}`,
  );
  const cases = [
    {
      normalize: (value) => normalizeBootstrapResult(value, "Worker"),
      value: {
        ...bootstrapReady("Worker"),
        validationInfrastructure: largePaths,
      },
    },
  ];

  for (const { normalize, value } of cases) {
    assert.throws(
      () => normalize(value),
      (cause) => {
        assert.deepEqual(cause.diagnostic, {
          field: "result",
          constraint: "maximum-2-mebibytes",
        });
        return true;
      },
    );
  }

  const cyclic = bootstrapReady("Worker");
  cyclic.evidence.push(cyclic);
  assert.throws(
    () => normalizeBootstrapResult(cyclic, "Worker"),
    (cause) => {
      assert.deepEqual(cause.diagnostic, {
        field: "result",
        constraint: "serializable-json",
      });
      return true;
    },
  );

  const sensitiveCause = "DO_NOT_RETAIN_SERIALIZATION_CAUSE";
  assert.throws(
    () =>
      normalizeBootstrapResult(
        {
          ...bootstrapReady("Worker"),
          toJSON() {
            throw new Error(sensitiveCause);
          },
        },
        "Worker",
      ),
    (cause) => {
      assert.deepEqual(cause.diagnostic, {
        field: "result",
        constraint: "serializable-json",
      });
      assert.equal(Object.hasOwn(cause, "cause"), false);
      assert.doesNotMatch(String(cause), /DO_NOT_RETAIN/u);
      return true;
    },
  );
});

test("migrates version-1 execution state to the fail-closed shape", () => {
  const legacy = versionOneState(createPlanExecutionState());
  const migrated = migrateVersionOneState(legacy);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
  assert.equal(migrated.pendingCommit, null);
  assert.equal(migrated.finalizationResult, null);
  assert.equal(migrated.reviewResult, null);
});

test("version 34 migration retains supported legacy setting defaults", () => {
  for (const mode of ["independent", "lazy", "combined"]) {
    const current = createPlanExecutionState({
      settings: { ...SETTINGS, mode },
    });
    for (const missing of [
      [],
      ["finalization"],
      ["trustedChecks"],
      [
        "preferredCommitLineLimit",
        "commitSizeAssessmentMultiplier",
        "finalization",
      ],
      [
        "preferredCommitLineLimit",
        "commitSizeAssessmentMultiplier",
        "trustedChecks",
      ],
    ]) {
      const legacy = structuredClone(current);
      delete legacy.customCandidate;
      delete legacy.customWritePolicy;
      delete legacy.settings.planKind;
      for (const field of missing) delete legacy.settings[field];
      const saved = structuredClone(legacy);
      const migrated = planExecutionPipeline.migrations[34]({
        pipelineState: legacy,
      });
      assert.deepEqual(normalizePipelineState(migrated), current);
      assert.deepEqual(legacy, saved);
    }
  }
});

test("migrates version-3 execution state with no consumed bootstrap corrections", () => {
  const current = createPlanExecutionState();
  const legacy = { ...current };
  delete legacy.bootstrapCorrections;
  delete legacy.pendingBootstrapCorrection;

  const migrated = migratePlanExecutionStateV3({ pipelineState: legacy });

  assert.deepEqual(migrated.bootstrapCorrections, []);
  assert.equal(migrated.pendingBootstrapCorrection, null);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
  assert.equal(planExecutionPipeline.stateVersion, 53);
  const legacyAuthenticationState = { ...current };
  delete legacyAuthenticationState.authenticationSourceForkRecovery;
  const authenticationMigration = planExecutionPipeline.migrations[25]({
    pipelineState: legacyAuthenticationState,
  });
  assert.deepEqual(authenticationMigration, current);
  assert.ok(Object.isFrozen(authenticationMigration));
});

test("version 36 pre-effect commit records migrate unchanged and classes stay bounded", async (t) => {
  let rejectCommit = true;
  let interruptVerification = true;
  const fixture = await createFixture(t, {
    onCommitVerify() {
      if (interruptVerification) {
        interruptVerification = false;
        throw Object.assign(new Error("Git verification was interrupted."), {
          code: "ERR_FAKE_COMMIT_VERIFICATION",
        });
      }
    },
    onRoleRun(_role, request) {
      if (request.access === "local-commit" && rejectCommit) {
        rejectCommit = false;
        throw Object.assign(new Error("The adapter rejected the commit."), {
          code: "ERR_FAKE_LOCAL_COMMIT_POLICY",
          effectStarted: false,
        });
      }
    },
  });
  const { validateRun } = planExecutionPipeline.workflow;
  const invalidState = { code: "ERR_INVALID_PLAN_EXECUTION_STATE" };
  const consumed = await fixture.run();
  const retired = await fixture.run();

  assert.deepEqual(consumed.pipelineState.pendingCommit.preEffectRejection, {
    code: "ERR_FAKE_LOCAL_COMMIT_POLICY",
    recoverable: false,
  });
  assert.equal(retired.pause.reason, "commit_failed");
  for (const run of [consumed, retired]) {
    const migrated = planExecutionPipeline.migrations[36](run);
    assert.deepEqual(migrated, run.pipelineState);
    const { writableResult: _recovery, ...legacy } = run.pipelineState;
    assert.deepEqual(
      planExecutionPipeline.migrations[37]({ ...run, pipelineState: legacy }),
      run.pipelineState,
    );
    assert.ok(Object.isFrozen(migrated));
    assert.doesNotThrow(() => validateRun({ ...run, pipelineState: migrated }));
  }

  const classed = structuredClone(consumed);
  classed.pipelineState.pendingCommit.preEffectRejection.diagnosticClass =
    "operation_local_commit_file_change";
  assert.doesNotThrow(() => validateRun(classed));
  for (const diagnosticClass of ["native provider value", 7]) {
    const invalid = structuredClone(classed);
    invalid.pipelineState.pendingCommit.preEffectRejection.diagnosticClass =
      diagnosticClass;
    assert.throws(() => validateRun(invalid), invalidState);
  }
  const withProof = structuredClone(classed);
  Object.assign(withProof.pipelineState.pendingCommit.preEffectRejection, {
    code: "ERR_AUTHENTICATION_REQUIRED",
    authentication: {
      disposition: "authentication_required",
      commitExecutor: "not_started",
    },
  });
  assert.throws(() => validateRun(withProof), invalidState);

  assert.doesNotThrow(() =>
    validateRun({
      ...retired,
      pause: {
        ...retired.pause,
        diagnosticClass: "operation_local_commit_confirmation",
      },
    }),
  );
  for (const pause of [
    { ...retired.pause, diagnosticClass: "native provider value" },
    {
      ...retired.pause,
      reason: "backend_unavailable",
      diagnosticClass: "operation_local_commit_confirmation",
    },
  ]) {
    assert.throws(() => validateRun({ ...retired, pause }), invalidState);
  }
  assert.throws(
    () =>
      validateRun({
        ...consumed,
        pause: {
          ...consumed.pause,
          diagnosticClass: "operation_local_commit_confirmation",
        },
      }),
    invalidState,
  );
});

test("version 21 migration preserves terminal proof", async (t) => {
  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const legacy = { ...completed.pipelineState };
  delete legacy.finalizationGuidance;

  const migrated = migratePlanExecutionStateV21({ pipelineState: legacy });

  assert.equal(migrated.finalizationGuidance, null);
  assert.deepEqual(migrated.finalizationResult, legacy.finalizationResult);
  assert.deepEqual(migrated.completedCommits, legacy.completedCommits);
  assert.deepEqual(migrated.workerValidation, legacy.workerValidation);
  assert.deepEqual(migrated.reviewerValidation, legacy.reviewerValidation);
  assert.equal(migrated.planContextVersion, 0);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
});

test("selects Worker-only lazy mode and migrates version 11 to independent", () => {
  assert.deepEqual(planExecutionPipeline.resolveActiveRoles(), [
    "worker",
    "reviewer",
    "arbiter",
  ]);
  assert.deepEqual(
    planExecutionPipeline.resolveActiveRoles({ mode: "independent" }),
    ["worker", "reviewer", "arbiter"],
  );
  assert.deepEqual(planExecutionPipeline.resolveActiveRoles({ mode: "lazy" }), [
    "worker",
  ]);
  assert.equal(planExecutionPipeline.settings.mode.defaultValue, "independent");
  assert.equal(planExecutionPipeline.settings.mode.validate("lazy"), true);
  assert.equal(
    planExecutionPipeline.settings.mode.validate("automatic"),
    false,
  );

  const current = createPlanExecutionState({ settings: SETTINGS });
  const {
    cleanConfirmationFingerprint: _confirmation,
    lazySourceForkConsumed: _sourceFork,
    ...legacy
  } = current;
  const { mode: _mode, ...legacySettings } = legacy.settings;
  const migrated = migratePlanExecutionStateV11({
    pipelineState: { ...legacy, settings: legacySettings },
  });

  assert.equal(migrated.workflowState, current.workflowState);
  assert.equal(migrated.settings.mode, "independent");
  assert.equal(migrated.cleanConfirmationFingerprint, null);
  assert.equal(migrated.lazySourceForkConsumed, false);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
});

test("version 12 migration initializes lazy correction state in place", () => {
  const current = createPlanExecutionState({
    settings: { ...SETTINGS, mode: "lazy" },
  });
  const legacy = { ...current };
  delete legacy.lazyCorrections;
  delete legacy.pendingLazyCorrection;

  const migrated = migratePlanExecutionStateV12({ pipelineState: legacy });

  assert.equal(migrated.workflowState, current.workflowState);
  assert.deepEqual(migrated.lazyCorrections, []);
  assert.equal(migrated.pendingLazyCorrection, null);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
});

test("version 13 migration invalidates active gates and preserves terminal proof", async (t) => {
  const stop = new Error("captured terminal confirmation");
  let confirming;
  const fixture = await createFixture(t, {
    onTransition(run) {
      if (
        confirming === undefined &&
        run.pipelineState.workflowState === "CONFIRM"
      ) {
        confirming = run.pipelineState;
        throw stop;
      }
    },
  });
  await assert.rejects(fixture.run(), (cause) => cause === stop);

  const active = migratePlanExecutionStateV13({
    pipelineState: versionThirteenState({
      ...confirming,
      workflowState: "REVIEW",
    }),
  });
  assert.equal(active.workflowState, "REVIEW");
  assert.equal(active.finalizationResult, null);
  assert.equal(active.reviewResult, null);
  assert.equal(active.candidateReviewedFingerprint, null);
  assert.doesNotThrow(() => normalizePipelineState(active));

  const paused = migratePlanExecutionStateV13({
    pipelineState: versionThirteenState({
      ...confirming,
      workflowState: "WAITING_FOR_USER",
    }),
  });
  assert.equal(paused.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.candidateMigrationPending, true);
  assert.equal(paused.finalizationResult, null);
  assert.doesNotThrow(() => normalizePipelineState(paused));

  const pausedImplementation = migratePlanExecutionStateV13({
    pipelineState: versionThirteenState({
      ...confirming,
      workflowState: "WAITING_FOR_USER",
      reviewerStep: null,
      finalizationResult: null,
      finalizedFingerprint: null,
      reviewResult: null,
      reviewedFingerprint: null,
    }),
    pause: {
      reason: "environment_blocked",
      resumeState: "IMPLEMENT",
    },
  });
  assert.equal(pausedImplementation.workflowState, "WAITING_FOR_USER");
  assert.equal(pausedImplementation.candidateMigrationPending, false);
  assert.doesNotThrow(() => normalizePipelineState(pausedImplementation));

  const legacyReviewCorrection = {
    attempt: 1,
    step: confirming.currentStep,
    contentFingerprint: confirming.finalizedFingerprint,
    validationInfrastructureFingerprint:
      confirming.finalizationResult.validationInfrastructureFingerprint,
    diagnostics: [
      {
        role: "reviewer",
        phase: "review",
        contract: "review",
        field: "result",
        constraint: "semantic-contract",
      },
    ],
  };
  const failed = migratePlanExecutionStateV13({
    pipelineState: versionThirteenState({
      ...confirming,
      workflowState: "FAILED",
      reviewCorrection: legacyReviewCorrection,
      pendingReviewCorrection: null,
    }),
  });
  assert.equal(failed.reviewCorrection, null);
  assert.deepEqual(failed.confirmationCorrection.diagnostics, [
    {
      role: "reviewer",
      phase: "confirmation",
      contract: "confirmation",
      field: "result",
      constraint: "semantic-contract",
    },
  ]);
  assert.doesNotThrow(() => normalizePipelineState(failed));

  const terminalFixture = await createFixture(t);
  const completed = await terminalFixture.run();
  const terminal = migratePlanExecutionStateV13({
    pipelineState: versionThirteenState(completed.pipelineState),
  });
  assert.equal(terminal.workflowState, "DONE");
  assert.deepEqual(
    terminal.completedCommits,
    completed.pipelineState.completedCommits,
  );
  assert.equal(
    terminal.candidateReviewedFingerprint,
    completed.pipelineState.reviewedFingerprint,
  );
  assert.doesNotThrow(() => normalizePipelineState(terminal));

  let consumed;
  const consumedFixture = await createFixture(t, {
    onCommitRun() {
      throw new Error("commit result was interrupted");
    },
    onTransition(run) {
      if (
        consumed === undefined &&
        run.pipelineState.pendingCommit?.status === "consumed"
      ) {
        consumed = run;
      }
    },
  });
  await consumedFixture.run();
  assert.doesNotThrow(() =>
    planExecutionPipeline.workflow.validateRun(consumed),
  );
  assert.equal(planExecutionPipeline.quiescentCheckpoint(consumed), false);
  const verificationOnly = migratePlanExecutionStateV13({
    pipelineState: versionThirteenState(consumed.pipelineState),
  });
  assert.equal(verificationOnly.workflowState, "COMMIT");
  assert.equal(verificationOnly.pendingCommit.status, "consumed");
  assert.deepEqual(
    verificationOnly.pendingCommit,
    consumed.pipelineState.pendingCommit,
  );
  assert.equal(
    verificationOnly.candidateReviewedFingerprint,
    consumed.pipelineState.reviewedFingerprint,
  );
  assert.doesNotThrow(() => normalizePipelineState(verificationOnly));
});

test("normalizes strict lazy convergence results", () => {
  assert.deepEqual(normalizeCheckAndFixResult(checkAndFix("UNCHANGED")), {
    status: "UNCHANGED",
    summary: "The complete check found no problem.",
  });
  assert.throws(() => normalizeCheckAndFixResult(checkAndFix("REFINALIZE")));
  assert.deepEqual(normalizeCleanConfirmationResult(cleanConfirmation()), {
    status: "CLEAN",
    findings: [],
    validationChange: "UNCHANGED",
    validationEvidence: [],
    finalizationFindingIds: [],
  });
  assert.equal(CHECK_AND_FIX_SCHEMA.additionalProperties, false);
  assert.equal(CLEAN_CONFIRM_SCHEMA.additionalProperties, false);
  assert.throws(() =>
    normalizeCheckAndFixResult({
      ...checkAndFix("UNCHANGED"),
      unexpected: "rejected",
    }),
  );
});

test("version 11 migration preserves terminal commits and effects", async (t) => {
  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const {
    cleanConfirmationFingerprint: _confirmation,
    lazySourceForkConsumed: _sourceFork,
    ...legacy
  } = completed.pipelineState;
  const { mode: _mode, ...legacySettings } = legacy.settings;

  const migrated = migratePlanExecutionStateV11({
    pipelineState: { ...legacy, settings: legacySettings },
  });

  assert.equal(migrated.workflowState, "DONE");
  assert.deepEqual(
    migrated.completedCommits,
    completed.pipelineState.completedCommits,
  );
  assert.equal(migrated.pendingCommit, null);
  assert.deepEqual(
    migrated.finalizationResult,
    completed.pipelineState.finalizationResult,
  );
  assert.deepEqual(migrated.reviewResult, completed.pipelineState.reviewResult);
  assert.doesNotThrow(() => normalizePipelineState(migrated));

  const versionTwelve = { ...completed.pipelineState };
  delete versionTwelve.lazyCorrections;
  delete versionTwelve.pendingLazyCorrection;
  const current = migratePlanExecutionStateV12({
    pipelineState: versionTwelve,
  });
  assert.equal(current.workflowState, "DONE");
  assert.deepEqual(
    current.completedCommits,
    completed.pipelineState.completedCommits,
  );
  assert.deepEqual(
    current.finalizationResult,
    completed.pipelineState.finalizationResult,
  );
  assert.deepEqual(current.reviewResult, completed.pipelineState.reviewResult);
  assert.doesNotThrow(() => normalizePipelineState(current));
});

test("migrates a consumed version-9 bootstrap diagnostic losslessly", async (t) => {
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        requiredChecks: [{ ...REQUIRED_CHECKS[0], unexpected: "rejected" }],
      },
      bootstrapReady("Corrected Worker"),
      reconciliationResolved(),
    ],
  });
  const completed = await fixture.run();
  const [currentCorrection] = completed.pipelineState.bootstrapCorrections;
  const [diagnostic] = currentCorrection.diagnostics;
  const legacyCorrection = {
    attempt: currentCorrection.attempt,
    ...diagnostic,
  };
  const legacy = {
    ...completed.pipelineState,
    bootstrapCorrections: [legacyCorrection],
  };

  const migrated = migratePlanExecutionStateV9({ pipelineState: legacy });

  assert.deepEqual(migrated, completed.pipelineState);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
  const historicalDiagnostic = {
    ...diagnostic,
    field: "result",
    constraint: "maximum-256-kibibytes",
  };
  const historical = migratePlanExecutionStateV9({
    pipelineState: {
      ...legacy,
      bootstrapCorrections: [{ attempt: 1, ...historicalDiagnostic }],
    },
  });
  assert.deepEqual(historical.bootstrapCorrections[0].diagnostics, [
    historicalDiagnostic,
  ]);
  assert.doesNotThrow(() => normalizePipelineState(historical));
});

test("migrates version-10 review state without reconstructing rejected output", async (t) => {
  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const active = fixture.transitions.findLast(
    ({ patch }) => patch?.pipelineState?.workflowState === "COMMIT",
  ).patch.pipelineState;
  const activeLegacy = { ...active };
  delete activeLegacy.reviewCorrection;
  delete activeLegacy.pendingReviewCorrection;
  const activeMigrated = migratePlanExecutionStateV10({
    pipelineState: activeLegacy,
  });
  const legacy = { ...completed.pipelineState };
  delete legacy.reviewCorrection;
  delete legacy.pendingReviewCorrection;

  const migrated = migratePlanExecutionStateV10({ pipelineState: legacy });
  const failedMigrated = migratePlanExecutionStateV10({
    pipelineState: { ...legacy, workflowState: "FAILED" },
  });

  assert.equal(activeMigrated.workflowState, "COMMIT");
  assert.deepEqual(
    activeMigrated.finalizationResult,
    active.finalizationResult,
  );
  assert.deepEqual(activeMigrated.reviewResult, active.reviewResult);
  assert.equal(activeMigrated.reviewCorrection, null);
  assert.equal(activeMigrated.pendingReviewCorrection, null);
  assert.doesNotThrow(() => normalizePipelineState(activeMigrated));
  assert.equal(migrated.workflowState, "DONE");
  assert.equal(migrated.reviewCorrection, null);
  assert.equal(migrated.pendingReviewCorrection, null);
  assert.deepEqual(
    migrated.finalizationResult,
    completed.pipelineState.finalizationResult,
  );
  assert.deepEqual(migrated.reviewResult, completed.pipelineState.reviewResult);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
  assert.equal(failedMigrated.workflowState, "FAILED");
  assert.equal(failedMigrated.reviewCorrection, null);
  assert.equal(failedMigrated.pendingReviewCorrection, null);
  assert.doesNotThrow(() => normalizePipelineState(failedMigrated));
});

test("migrates version-6 execution state with no finalization correction", () => {
  const current = createPlanExecutionState();
  const legacy = { ...current };
  delete legacy.finalizationCorrections;
  delete legacy.pendingFinalizationCorrection;

  const versionSeven = migratePlanExecutionStateV6({ pipelineState: legacy });

  assert.deepEqual(versionSeven, {
    ...legacy,
    finalizationCorrection: null,
    pendingFinalizationCorrection: null,
  });
  const migrated = migratePlanExecutionStateV7({
    pipelineState: versionSeven,
  });
  assert.deepEqual(migrated, {
    ...legacy,
    finalizationCorrections: [],
    pendingFinalizationCorrection: null,
  });
  assert.doesNotThrow(() => normalizePipelineState(migrated));
});

test("migrates consumed and pending version-7 finalization correction state losslessly", () => {
  const legacyCorrection = {
    attempt: 1,
    step: 2,
    guidance: "fallback",
    contentFingerprint: "a".repeat(64),
    role: "worker",
    phase: "finalization",
    contract: "finalization",
    field: "requiredChecks[3].command",
    constraint: "staging-independent-validation-command",
  };
  const migrated = migratePlanExecutionStateV7({
    pipelineState: {
      preserved: "value",
      finalizationCorrection: legacyCorrection,
      pendingFinalizationCorrection: legacyCorrection,
    },
  });

  const upgraded = {
    attempt: 1,
    step: 2,
    guidance: "fallback",
    contentFingerprint: "a".repeat(64),
    diagnostics: [
      {
        role: "worker",
        phase: "finalization",
        contract: "finalization",
        field: "requiredChecks[3].command",
        constraint: "staging-independent-validation-command",
      },
    ],
  };
  assert.deepEqual(migrated, {
    preserved: "value",
    finalizationCorrections: [upgraded],
    pendingFinalizationCorrection: upgraded,
  });
});

test("migrates version-4 state with empty trust and invalidates its active gate", async (t) => {
  const stop = new Error("captured version-4 state");
  let legacy;
  const fixture = await createFixture(t, {
    onTransition(run) {
      if (
        legacy === undefined &&
        run.pipelineState.workflowState === "REVIEW"
      ) {
        legacy = versionFourState(run.pipelineState);
        throw stop;
      }
    },
  });

  await assert.rejects(fixture.run(), (cause) => cause === stop);
  const migrated = migratePlanExecutionStateV4({ pipelineState: legacy });

  assert.equal(migrated.workflowState, "FINALIZE");
  assert.equal(migrated.finalizationResult, null);
  assert.equal(migrated.reviewResult, null);
  assert.equal(migrated.validationMigrationPending, true);
  assert.deepEqual(migrated.settings.trustedChecks, []);
  assert.deepEqual(migrated.trustedValidation.commands, []);
  const current = migratePlanExecutionStateV13({ pipelineState: migrated });
  assert.equal(current.workflowState, "REVIEW");
  assert.doesNotThrow(() =>
    normalizePipelineState(
      migratePlanExecutionStateV22({ pipelineState: current }),
    ),
  );
});

test("preserves version-4 consumed commit authority for verification", async (t) => {
  let legacy;
  const interrupted = new Error("commit adapter interrupted");
  const fixture = await createFixture(t, {
    onTransition(run) {
      if (
        legacy === undefined &&
        run.pipelineState.pendingCommit?.status === "consumed"
      ) {
        legacy = versionFourState(run.pipelineState);
      }
    },
    onCommitRun() {
      throw interrupted;
    },
  });

  await fixture.run();
  assert.notEqual(legacy, undefined);
  const migrated = migratePlanExecutionStateV4({ pipelineState: legacy });

  assert.equal(migrated.workflowState, "COMMIT");
  assert.equal(migrated.pendingCommit.status, "consumed");
  assert.equal(migrated.validationMigrationPending, true);
  assert.equal(migrated.finalizationResult.status, "PASS");
  // Legacy entries stay agent-attributed and establish no Runner order.
  assert.ok(migrated.finalizationResult.checks.length > 0);
  for (const check of migrated.finalizationResult.checks) {
    assert.equal(check.executor, "agent");
    assert.equal(check.commandIdentity, null);
  }
  assert.deepEqual(migrated.trustedValidation.commands, []);
  assert.doesNotThrow(() =>
    normalizePipelineState(
      migratePlanExecutionStateV22({ pipelineState: migrated }),
    ),
  );
});

test("migrates version-5 states according to their safe checkpoint", async (t) => {
  const initial = createPlanExecutionState();
  assert.deepEqual(
    migratePlanExecutionStateV5({ pipelineState: initial }),
    initial,
  );

  const stop = new Error("captured partial bootstrap");
  let partialBootstrap;
  const bootstrapFixture = await createFixture(t, {
    onTransition(run) {
      if (
        partialBootstrap === undefined &&
        run.pipelineState.workflowState === "BOOTSTRAP" &&
        run.pipelineState.workerSummary !== null
      ) {
        partialBootstrap = run.pipelineState;
        throw stop;
      }
    },
  });
  await assert.rejects(bootstrapFixture.run(), (cause) => cause === stop);
  const resetBootstrap = migratePlanExecutionStateV5({
    pipelineState: partialBootstrap,
  });
  assert.equal(resetBootstrap.workflowState, "BOOTSTRAP");
  assert.equal(resetBootstrap.workerSummary, null);
  assert.equal(resetBootstrap.reviewerSummary, null);
  assert.equal(resetBootstrap.workerValidation, null);
  assert.equal(resetBootstrap.resolvedSummary, null);
  assert.equal(resetBootstrap.requiredChecks, null);
  assert.equal(resetBootstrap.validationMigrationPending, false);
  assert.doesNotThrow(() => normalizePipelineState(resetBootstrap));

  const phaseStates = new Map();
  const completedFixture = await createFixture(t, {
    onTransition(run) {
      const state = run.pipelineState;
      if (
        (state.workflowState !== "CLARIFY" || state.preflightComplete) &&
        ["CLARIFY", "IMPLEMENT", "FINALIZE", "REVIEW", "COMMIT"].includes(
          state.workflowState,
        ) &&
        !phaseStates.has(state.workflowState)
      ) {
        phaseStates.set(state.workflowState, state);
      }
    },
  });
  const completed = await completedFixture.run();
  assert.deepEqual(
    migratePlanExecutionStateV5({
      pipelineState: phaseStates.get("CLARIFY"),
    }),
    phaseStates.get("CLARIFY"),
  );
  for (const [workflowState, expectedState] of [
    ["IMPLEMENT", "IMPLEMENT"],
    ["FINALIZE", "FINALIZE"],
    ["REVIEW", "FINALIZE"],
    ["COMMIT", "FINALIZE"],
  ]) {
    const current = phaseStates.get(workflowState);
    const migrated = migratePlanExecutionStateV5({ pipelineState: current });
    assert.equal(migrated.workflowState, expectedState);
    assert.equal(migrated.validationMigrationPending, true);
    assert.equal(migrated.workerValidation, null);
    assert.equal(migrated.reviewerValidation, null);
    assert.equal(migrated.finalizationResult, null);
    assert.equal(migrated.reviewResult, null);
    assert.deepEqual(migrated.requiredChecks, current.requiredChecks);
    assert.deepEqual(migrated.repositoryBaseline, current.repositoryBaseline);
    const upgraded = migratePlanExecutionStateV13({
      pipelineState: migrated,
    });
    assert.equal(
      upgraded.workflowState,
      expectedState === "IMPLEMENT" ? "IMPLEMENT" : "REVIEW",
    );
    assert.doesNotThrow(() =>
      normalizePipelineState(
        migratePlanExecutionStateV22({ pipelineState: upgraded }),
      ),
    );
  }

  let resolving;
  const resolvingFixture = await createFixture(t, {
    workWorker: [
      implementationCompleted(),
      finalizationFailed("F1"),
      resolution({ id: "F1", decision: "FIX" }),
      finalizationPassed(),
    ],
    onTransition(run) {
      if (
        resolving === undefined &&
        run.pipelineState.workflowState === "RESOLVE_FINDINGS"
      ) {
        resolving = run.pipelineState;
      }
    },
  });
  await resolvingFixture.run();
  const migratedResolution = migratePlanExecutionStateV5({
    pipelineState: resolving,
  });
  assert.equal(migratedResolution.workflowState, "FINALIZE");
  assert.equal(migratedResolution.validationMigrationPending, true);
  assert.equal(migratedResolution.finalizationResult, null);
  assert.deepEqual(migratedResolution.findings, []);
  assert.deepEqual(migratedResolution.previousFindings, resolving.findings);
  assert.doesNotThrow(() =>
    normalizePipelineState(
      migratePlanExecutionStateV22({ pipelineState: migratedResolution }),
    ),
  );

  for (const workflowState of ["DONE", "FAILED"]) {
    const immutable = {
      ...completed.pipelineState,
      workflowState,
      workerSummary: "Historical summary requires a staged handoff.",
      reviewerSummary: "Historical summary requires a staged handoff.",
      resolvedSummary: "Historical summary requires a staged handoff.",
      workerValidation: {
        requiredChecks: [{ id: "C1", command: "git diff --cached --check" }],
        capabilityRequirements: [],
        environmentBlockers: [],
        validationInfrastructure: VALIDATION_INFRASTRUCTURE,
      },
      reviewerValidation: {
        requiredChecks: [{ id: "C1", command: "git diff --cached --check" }],
        capabilityRequirements: [],
        environmentBlockers: [],
        validationInfrastructure: VALIDATION_INFRASTRUCTURE,
      },
      requiredChecks: [{ id: "C1", command: "git diff --cached --check" }],
      finalizationResult: {
        ...completed.pipelineState.finalizationResult,
        requiredChecks: [{ id: "C1", command: "git diff --cached --check" }],
        checks: completed.pipelineState.finalizationResult.checks.map(
          (check) => ({ ...check, command: "git diff --cached --check" }),
        ),
      },
    };
    assert.doesNotThrow(() =>
      normalizePipelineState(
        migratePlanExecutionStateV22({ pipelineState: immutable }),
      ),
    );
    assert.deepEqual(
      migratePlanExecutionStateV5({ pipelineState: immutable }),
      immutable,
    );
  }
});

test("preserves consumed version-5 commit authorization for verification", async (t) => {
  let consumed;
  const interrupted = new Error("commit adapter interrupted");
  const fixture = await createFixture(t, {
    onTransition(run) {
      if (
        consumed === undefined &&
        run.pipelineState.pendingCommit?.status === "consumed"
      ) {
        consumed = run.pipelineState;
      }
    },
    onCommitRun() {
      throw interrupted;
    },
  });

  await fixture.run();
  const migrated = migratePlanExecutionStateV5({ pipelineState: consumed });

  assert.equal(migrated.workflowState, "COMMIT");
  assert.equal(migrated.pendingCommit.status, "consumed");
  assert.deepEqual(migrated.pendingCommit, consumed.pendingCommit);
  assert.deepEqual(migrated.finalizationResult, consumed.finalizationResult);
  assert.equal(migrated.finalizedFingerprint, consumed.finalizedFingerprint);
  assert.equal(migrated.reviewedFingerprint, consumed.reviewedFingerprint);
  assert.equal(migrated.validationMigrationPending, true);
  assert.doesNotThrow(() => normalizePipelineState(migrated));
});

test("invalidates version-1 validation evidence before active execution resumes", async (t) => {
  const stop = new Error("captured active legacy state");
  let legacy;
  let captured = false;
  const fixture = await createFixture(t, {
    workReviewer: [bootstrapReady("Migrating Reviewer"), reviewApproved()],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      bootstrapReady("Migrating Worker"),
      reconciliationResolved(),
      finalizationPassed(),
    ],
    onTransition(run) {
      if (!captured && run.pipelineState.workflowState === "REVIEW") {
        captured = true;
        legacy = versionOneState(run.pipelineState);
        throw stop;
      }
    },
  });

  await assert.rejects(fixture.run(), (cause) => cause === stop);
  const migrated = migrateVersionOneState(legacy);

  assert.doesNotThrow(() => normalizePipelineState(migrated));
  assert.equal(migrated.workflowState, "REVIEW");
  assert.equal(migrated.finalizationResult, null);
  assert.equal(migrated.finalizedFingerprint, null);
  assert.equal(migrated.reviewResult, null);
  assert.equal(migrated.reviewedFingerprint, null);
  assert.equal(migrated.validationMigrationPending, true);

  fixture.persistPipelineState(migrated, { pause: null });
  const completed = await fixture.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.validationMigrationPending, false);
  assert.equal(
    completed.pipelineState.finalizationGuidance.skillPath,
    ".agents/skills/finalization/SKILL.md",
  );
  assert.ok(
    fixture.calls.worker.some(
      ({ prompt }) =>
        prompt.includes("versioned-state migration checkpoint") &&
        prompt.includes(
          "The frozen finalization skill or Markdown procedure is .agents/skills/finalization/SKILL.md",
        ),
    ),
  );
  assert.ok(
    fixture.calls.reviewer.some(
      ({ prompt }) =>
        prompt.includes("versioned-state migration checkpoint") &&
        prompt.includes(
          "The frozen finalization skill or Markdown procedure is .agents/skills/finalization/SKILL.md",
        ),
    ),
  );
});

test("pauses on capacity exhaustion during validation migration", async (t) => {
  const capacityField = "validationInfrastructure";
  const fixture = await prepareValidationMigration(t, {
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      bootstrapCapacityExhausted(capacityField),
    ],
  });

  const paused = await fixture.run();
  const projected = planExecutionPipeline.projections.pause(paused);

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pipelineState.validationMigrationPending, true);
  assert.equal(paused.pipelineState.workerValidation, null);
  assert.deepEqual(paused.pipelineState.bootstrapCorrections, []);
  assert.equal(paused.pipelineState.pendingBootstrapCorrection, null);
  assert.equal(
    fixture.calls.worker.filter(({ prompt }) =>
      prompt.includes("versioned-state migration checkpoint"),
    ).length,
    1,
  );
  assert.deepEqual(projected, {
    reason: "bootstrap_inventory_capacity_exhausted",
    code: "ERR_BOOTSTRAP_INVENTORY_CAPACITY_EXHAUSTED",
    explanation: `The worker bootstrap reported that the complete ${capacityField} inventory exceeds the supported per-role limit of ${MAX_BOOTSTRAP_ITEMS} items. Increase the bounded Runner contract or reduce the validation-controlling surface, then start a new run.`,
    evidence: [
      "Bootstrap role: worker.",
      `Inventory field: ${capacityField}.`,
      `Per-role item limit: ${MAX_BOOTSTRAP_ITEMS}.`,
    ],
    resumeState: null,
    nextActions: [],
  });
});

test("batches staging-dependent validation-migration checks", async (t) => {
  const unsafeCommands = ["git diff --cached --check", "git status --short"];
  const fixture = await prepareValidationMigration(t, {
    workReviewer: [bootstrapReady("Migrating Reviewer"), reviewApproved()],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      {
        ...bootstrapReady("Migrating Worker"),
        requiredChecks: unsafeCommands.map((command, index) => ({
          id: `C${index + 1}`,
          command,
        })),
      },
      bootstrapReady("Corrected Migrating Worker"),
      reconciliationResolved(),
      finalizationPassed(),
    ],
  });

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.deepEqual(completed.pipelineState.bootstrapCorrections, [
    {
      attempt: 1,
      diagnostics: unsafeCommands.map((_, index) => ({
        role: "worker",
        phase: "validation-migration",
        contract: "bootstrap",
        field: `requiredChecks[${index}].command`,
        constraint: "staging-independent-validation-command",
      })),
    },
  ]);
  assert.doesNotMatch(
    completed.pipelineState.resolvedSummary,
    /staged|cached/iu,
  );
});

test("redacts precise diagnostics across validation-migration contracts", async (t) => {
  const sensitiveSummary = "DO_NOT_PERSIST_MIGRATION_SUMMARY".repeat(1_000);
  const cases = [
    {
      name: "bootstrap",
      fixture: {
        workReviewer: [bootstrapReady("Migrating Reviewer"), reviewApproved()],
        workWorker: [
          implementationCompleted(),
          finalizationPassed(),
          { ...bootstrapReady("Migrating Worker"), summary: sensitiveSummary },
          bootstrapReady("Migrating Worker"),
          reconciliationResolved(),
          finalizationPassed(),
        ],
      },
      diagnostic: {
        role: "worker",
        phase: "validation-migration",
        contract: "bootstrap",
        field: "summary",
        constraint: "concise-markdown-up-to-20000-characters",
      },
    },
    {
      name: "reconciliation",
      fixture: {
        workReviewer: [bootstrapReady("Migrating Reviewer"), reviewApproved()],
        workWorker: [
          implementationCompleted(),
          finalizationPassed(),
          bootstrapReady("Migrating Worker"),
          { ...reconciliationResolved(), summary: sensitiveSummary },
          reconciliationResolved(),
          finalizationPassed(),
        ],
      },
      diagnostic: {
        role: "worker",
        phase: "validation-migration",
        contract: "bootstrap-reconciliation",
        field: "summary",
        constraint: "concise-markdown-up-to-20000-characters",
      },
    },
    {
      name: "arbitration",
      fixture: {
        arbiter: [
          { ...arbitrationResolved(), summary: sensitiveSummary },
          arbitrationResolved(),
        ],
        workReviewer: [bootstrapReady("Migrating Reviewer"), reviewApproved()],
        workWorker: [
          implementationCompleted(),
          finalizationPassed(),
          bootstrapReady("Migrating Worker"),
          reconciliationDisagreement(),
          finalizationPassed(),
        ],
      },
      diagnostic: {
        role: "arbiter",
        phase: "validation-migration",
        contract: "bootstrap-arbitration",
        field: "summary",
        constraint: "concise-markdown-up-to-20000-characters",
      },
    },
  ];

  for (const testCase of cases) {
    await t.test(testCase.name, async (t) => {
      const fixture = await prepareValidationMigration(t, testCase.fixture);

      const completed = await fixture.run();

      assert.equal(completed.pipelineState.workflowState, "DONE");
      assert.deepEqual(completed.pipelineState.bootstrapCorrections, [
        bootstrapCorrection(testCase.diagnostic),
      ]);
      assert.doesNotMatch(
        JSON.stringify(fixture.transitions),
        /DO_NOT_PERSIST/u,
      );
    });
  }
});

test("re-establishes validation before retrying a migrated finalization pause", async (t) => {
  const fixture = await createFixture(t, {
    workReviewer: [bootstrapReady("Migrating Reviewer"), reviewApproved()],
    workWorker: [
      implementationCompleted(),
      finalizationBlocked(
        "The validation IPC endpoint is unavailable.",
        "The test runner could not open its required IPC channel.",
      ),
      bootstrapReady("Migrating Worker"),
      reconciliationResolved(),
      finalizationPassed(),
    ],
  });
  const paused = await fixture.run();
  const migrated = migrateVersionOneState(
    versionOneState(paused.pipelineState),
  );
  fixture.persistPipelineState(migrated, { pause: paused.pause });

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.validationMigrationPending, false);
  assert.ok(
    fixture.calls.worker.some(({ prompt }) =>
      prompt.includes("versioned-state migration checkpoint"),
    ),
  );
});

test("resumes a pre-fix paused implementation through phase-safe validation", async (t) => {
  const unsafeCommand = "git add -A && git diff --cached --check";
  let implementationTurns = 0;
  const fixture = await createFixture(t, {
    workReviewer: [bootstrapReady("Migrating Reviewer"), reviewApproved()],
    workWorker: [
      implementationBlocked(),
      bootstrapReady("Migrating Worker"),
      reconciliationResolved(),
      implementationCompleted(),
      finalizationPassed(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Implement the changes")
      ) {
        implementationTurns += 1;
        if (implementationTurns === 1) {
          await writeFile(
            join(fixture.projectPath, "safe-partial-implementation.txt"),
            "safe partial implementation\n",
          );
        }
      }
    },
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pause.resumeState, "IMPLEMENT");

  const unsafeValidation = {
    capabilityRequirements: [],
    environmentBlockers: [],
    requiredChecks: [{ id: "C1", command: unsafeCommand }],
    validationInfrastructure: VALIDATION_INFRASTRUCTURE,
  };
  const legacy = {
    ...paused.pipelineState,
    workerSummary: "A staged handoff is mandatory.",
    reviewerSummary: "A staged handoff is mandatory.",
    resolvedSummary: "A staged handoff is mandatory.",
    workerValidation: unsafeValidation,
    reviewerValidation: unsafeValidation,
    requiredChecks: unsafeValidation.requiredChecks,
  };
  assert.doesNotThrow(() =>
    normalizePipelineState(
      migratePlanExecutionStateV22({ pipelineState: legacy }),
    ),
  );
  const migrated = migratePlanExecutionStateV5({
    pipelineState: legacy,
    pause: paused.pause,
  });
  assert.equal(migrated.validationMigrationPending, true);
  fixture.persistPipelineState(
    migratePlanExecutionStateV22({ pipelineState: migrated }),
    { pause: paused.pause },
  );

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.validationMigrationPending, false);
  assert.equal(
    completed.pipelineState.workerSummary.includes("Migrating"),
    true,
  );
  assert.equal(
    completed.pipelineState.reviewerSummary.includes("Migrating"),
    true,
  );
  assert.equal(
    completed.pipelineState.resolvedSummary.includes("staged"),
    false,
  );
  assert.equal(completed.pipelineState.completedCommits.length, 1);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
  assert.equal(
    await readFile(
      join(fixture.projectPath, "safe-partial-implementation.txt"),
      "utf8",
    ),
    "safe partial implementation\n",
  );
  for (const request of fixture.calls.worker.filter(({ prompt }) =>
    prompt.includes("Implement the changes"),
  )) {
    assert.doesNotMatch(
      request.prompt,
      /Established required-check inventory/u,
    );
    assert.doesNotMatch(request.recoveryPrompt, new RegExp(unsafeCommand, "u"));
  }
});

test("invalidates migrated findings before applying an override", async (t) => {
  const fixture = await createFixture(t, {
    workReviewer: [
      reviewFindings("R1"),
      reviewFindings("R1"),
      bootstrapReady("Migrating Reviewer"),
      reviewApproved(),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      bootstrapReady("Migrating Worker"),
      reconciliationResolved(),
      finalizationPassed(),
    ],
  });
  const paused = await fixture.run({
    maxFixRoundsPerStep: 1,
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 10,
  });
  const migrated = migrateVersionOneState(
    versionOneState(paused.pipelineState),
  );
  fixture.persistPipelineState(migrated, { pause: paused.pause });

  const completed = await fixture.run(
    {},
    { type: "override-finding", findingId: "R1" },
  );

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.deepEqual(completed.pipelineState.findingOverrides, []);
  assert.equal(completed.pipelineState.validationMigrationPending, false);
});

test("migrates duplicate overrides into fresh validation discovery", async (t) => {
  const fixture = await createFixture(t, {
    workReviewer: [
      reviewFindings("R1"),
      reviewFindings("R1"),
      bootstrapReady("Migrating Reviewer"),
      reviewApproved(),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      bootstrapReady("Migrating Worker"),
      reconciliationResolved(),
      finalizationPassed(),
    ],
  });
  const paused = await fixture.run({
    maxFixRoundsPerStep: 1,
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 10,
  });
  const override = {
    findingId: "R1",
    fingerprint:
      paused.pipelineState.reviewedFingerprint ??
      paused.pipelineState.candidateReviewedFingerprint,
  };
  const legacy = {
    ...paused.pipelineState,
    findingOverrides: [override, override, override],
  };
  assert.throws(
    () =>
      normalizePipelineState(
        migratePlanExecutionStateV22({ pipelineState: legacy }),
      ),
    /overrides must be unique/u,
  );

  const migrated = migratePlanExecutionStateV8({
    pipelineState: legacy,
    pause: paused.pause,
  });
  assert.doesNotThrow(() =>
    normalizePipelineState(
      migratePlanExecutionStateV22({ pipelineState: migrated }),
    ),
  );
  assert.deepEqual(migrated.findingOverrides, [override]);
  assert.equal(migrated.validationMigrationPending, true);
  fixture.persistPipelineState(
    migratePlanExecutionStateV22({ pipelineState: migrated }),
    { pause: paused.pause },
  );
  const projection = planExecutionPipeline.projections.pause(
    fixture.currentRun,
  );
  assert.ok(projection.nextActions.some(({ action }) => action === null));
  assert.equal(
    projection.nextActions.some(
      ({ action }) => action?.type === "override-finding",
    ),
    false,
  );

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.validationMigrationPending, false);
  assert.deepEqual(completed.pipelineState.findingOverrides, [override]);
  assert.ok(
    fixture.calls.worker.some(({ prompt }) =>
      prompt.includes("versioned-state migration checkpoint"),
    ),
  );
});

test("migrates invalid narrative infrastructure without losing completed work", async (t) => {
  const plan = `## Commit 1: feat(test): add first behavior

Implement the first behavior.

## Commit 2: fix(test): add second behavior

Implement the second behavior.`;
  let implementationTurns = 0;
  const safePath = "safe-current-step-content.txt";
  const fixture = await createFixture(t, {
    plan,
    workReviewer: [
      reviewApproved(),
      reviewFindings("R1"),
      reviewFindings("R1"),
      bootstrapReady("Migrating Reviewer", [1, 2]),
      reviewApproved(),
    ],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      bootstrapReady("Migrating Worker", [1, 2]),
      reconciliationResolved(),
      finalizationPassed(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Implement the changes")
      ) {
        implementationTurns += 1;
        if (implementationTurns === 2) {
          await writeFile(join(request.cwd, safePath), "safe partial work\n");
        }
      }
    },
  });
  const paused = await fixture.run({
    maxFixRoundsPerStep: 1,
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 10,
  });
  assert.equal(paused.pause.reason, "fix_limit_reached");
  assert.equal(paused.pause.resumeState, "RESOLVE_FINDINGS");
  assert.equal(paused.pipelineState.completedCommits.length, 1);
  assert.equal(paused.pipelineState.finalizationResult, null);
  assert.equal(paused.pipelineState.candidateReviewResult.status, "FINDINGS");
  const completedHead = paused.pipelineState.completedCommits[0];
  const narrativePath =
    "TMPDIR, bound HEAD, and worktree fingerprint from a prior turn";
  const invalidInfrastructure = [
    ".agents/skills/finalization/SKILL.md",
    narrativePath,
  ];
  const invalidInfrastructureFingerprint = hash(
    JSON.stringify([
      [
        ".agents/skills/finalization/SKILL.md",
        "---\nname: finalization\ndescription: Test validation.\n---\n\nRun tests.\n",
      ],
      [narrativePath, null],
    ]),
  );
  const legacy = {
    ...paused.pipelineState,
    workerValidation: {
      ...paused.pipelineState.workerValidation,
      validationInfrastructure: invalidInfrastructure,
    },
    reviewerValidation: {
      ...paused.pipelineState.reviewerValidation,
      validationInfrastructure: invalidInfrastructure,
    },
    validationInfrastructure: invalidInfrastructure,
    validationInfrastructureFingerprint: invalidInfrastructureFingerprint,
  };
  assert.doesNotThrow(() =>
    normalizePipelineState(
      migratePlanExecutionStateV22({ pipelineState: legacy }),
    ),
  );

  const migrated = migratePlanExecutionStateV8({
    pipelineState: legacy,
    pause: paused.pause,
  });
  assert.equal(migrated.validationMigrationPending, true);
  assert.deepEqual(migrated.completedCommits, [completedHead]);
  assert.equal(migrated.finalizationResult, null);
  assert.equal(migrated.candidateReviewResult.status, "FINDINGS");
  fixture.persistPipelineState(
    migratePlanExecutionStateV22({ pipelineState: migrated }),
    { pause: paused.pause },
  );
  const resumedCallOffsets = Object.fromEntries(
    Object.entries(fixture.calls).map(([role, calls]) => [role, calls.length]),
  );
  const resumedTransitionOffset = fixture.transitions.length;

  const completed = await fixture.run();

  const invalidation = fixture.transitions
    .slice(resumedTransitionOffset)
    .find(({ options }) => options.activity?.kind === "validation-invalidated")
    .patch.pipelineState;
  assert.equal(invalidation.finalizationResult, null);
  assert.equal(invalidation.reviewResult, null);
  assert.equal(invalidation.candidateReviewResult, null);
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.validationMigrationPending, false);
  assert.equal(completed.pipelineState.completedCommits.length, 2);
  assert.equal(completed.pipelineState.completedCommits[0], completedHead);
  assert.deepEqual(
    completed.pipelineState.validationInfrastructure,
    VALIDATION_INFRASTRUCTURE,
  );
  assert.deepEqual(
    completed.pipelineState.finalizationResult.validationInfrastructure,
    VALIDATION_INFRASTRUCTURE,
  );
  assert.deepEqual(
    completed.pipelineState.workerValidation.validationInfrastructure,
    VALIDATION_INFRASTRUCTURE,
  );
  assert.deepEqual(
    completed.pipelineState.reviewerValidation.validationInfrastructure,
    VALIDATION_INFRASTRUCTURE,
  );
  assert.equal(
    await readFile(join(fixture.projectPath, safePath), "utf8"),
    "safe partial work\n",
  );
  assert.equal(implementationTurns, 2);
  for (const [role, calls] of Object.entries(fixture.calls)) {
    for (const request of calls.slice(resumedCallOffsets[role])) {
      assert.equal(request.prompt.includes(narrativePath), false);
      assert.equal(
        (request.recoveryPrompt ?? "").includes(narrativePath),
        false,
      );
    }
  }
  assert.equal(
    JSON.stringify(completed.pipelineState).includes(narrativePath),
    false,
  );
});

test("rejects inconsistent persisted workflow state", async (t) => {
  // One real workflow supplies the validated predecessor for every case.
  let committed;
  const fixture = await createFixture(t, {
    onTransition(run, patch) {
      if (patch?.pipelineState?.workflowState === "COMMIT")
        committed = JSON.parse(JSON.stringify(run));
    },
  });
  await fixture.run();
  assert.notEqual(committed, undefined);
  assertExecutionRun(structuredClone(committed));
  // Validation must reject before the workflow reads any runtime authority.
  const runtime = new Proxy(
    {},
    {
      get() {
        assert.fail("read runtime authority");
      },
    },
  );

  async function rejectsState(name, mutate) {
    await t.test(name, async () => {
      const run = structuredClone(committed);
      mutate(run);

      await assert.rejects(
        runPlanExecution({ run, runtime, settings: SETTINGS }),
        (error) => error.code === "ERR_INVALID_PLAN_EXECUTION_STATE",
      );
    });
  }

  await rejectsState("unresolved used arbitration", (run) => {
    Object.assign(run.pipelineState, {
      workflowState: "BOOTSTRAP",
      currentStep: null,
      resolvedSummary: null,
      bootstrapDisagreement: {
        description: "The roles still disagree.",
        evidence: ["The repository evidence supports different boundaries."],
      },
      bootstrapArbitrationUsed: true,
    });
  });

  await rejectsState("arbitration without backend metadata", (run) => {
    run.pipelineState.bootstrapArbitrationUsed = true;
  });

  await rejectsState("changed finalization guidance decision", (run) => {
    run.pipelineState.finalizationGuidance.decisionFingerprint = "0".repeat(64);
  });

  await rejectsState(
    "validation inventory without selected guidance",
    (run) => {
      run.pipelineState.validationInfrastructure = ["package.json"];
    },
  );

  await rejectsState("pending bootstrap correction without history", (run) => {
    run.pipelineState.pendingBootstrapCorrection = bootstrapCorrection({
      role: "worker",
      phase: "bootstrap",
      contract: "bootstrap",
      field: "result",
      constraint: "semantic-contract",
    });
  });

  await rejectsState("duplicate bootstrap correction diagnostic", (run) => {
    const diagnostic = {
      role: "worker",
      phase: "bootstrap",
      contract: "bootstrap",
      field: "result",
      constraint: "semantic-contract",
    };
    run.pipelineState.bootstrapCorrections = [
      { attempt: 1, diagnostics: [diagnostic, diagnostic] },
    ];
  });

  await rejectsState("bootstrap correction with retained raw output", (run) => {
    run.pipelineState.bootstrapCorrections = [
      {
        attempt: 1,
        diagnostics: [
          {
            role: "worker",
            phase: "bootstrap",
            contract: "bootstrap",
            field: "result",
            constraint: "semantic-contract",
            rejectedValue: "DO_NOT_PERSIST_REJECTED_BOOTSTRAP_OUTPUT",
          },
        ],
      },
    ];
  });

  await rejectsState(
    "pending finalization correction without history",
    (run) => {
      run.pipelineState.pendingFinalizationCorrection = {
        attempt: 1,
        step: 1,
        guidance: "resolved",
        contentFingerprint: "a".repeat(64),
        diagnostics: [
          {
            role: "worker",
            phase: "finalization",
            contract: "finalization",
            field: "result",
            constraint: "semantic-contract",
          },
        ],
      };
    },
  );

  await rejectsState("finalization correction for another step", (run) => {
    run.pipelineState.finalizationCorrections = [
      {
        attempt: 1,
        step: 2,
        guidance: "resolved",
        contentFingerprint: "a".repeat(64),
        diagnostics: [
          {
            role: "worker",
            phase: "finalization",
            contract: "finalization",
            field: "result",
            constraint: "semantic-contract",
          },
        ],
      },
    ];
  });

  await rejectsState(
    "finalization correction with retained raw output",
    (run) => {
      run.pipelineState.finalizationCorrections = [
        {
          attempt: 1,
          step: 1,
          guidance: "resolved",
          contentFingerprint: "a".repeat(64),
          diagnostics: [
            {
              role: "worker",
              phase: "finalization",
              contract: "finalization",
              field: "result",
              constraint: "semantic-contract",
            },
          ],
          rawOutput: "must not be persisted",
        },
      ];
    },
  );

  await rejectsState("repeated finalization correction diagnostic", (run) => {
    run.pipelineState.finalizationCorrections = [
      persistedFinalizationCorrection(1, "requiredChecks[1].command"),
      persistedFinalizationCorrection(2, "requiredChecks[1].command"),
    ];
  });

  await rejectsState("pending finalization correction is not latest", (run) => {
    const first = persistedFinalizationCorrection(
      1,
      "requiredChecks[1].command",
    );
    const second = persistedFinalizationCorrection(
      2,
      "requiredChecks[2].command",
    );
    run.pipelineState.finalizationCorrections = [first, second];
    run.pipelineState.pendingFinalizationCorrection = first;
  });

  await rejectsState("pending review correction without history", (run) => {
    const correction = persistedReviewCorrection("result", {
      contentFingerprint: run.pipelineState.finalizedFingerprint,
      validationInfrastructureFingerprint:
        run.pipelineState.finalizationResult
          .validationInfrastructureFingerprint,
    });
    run.pipelineState.pendingReviewCorrection = correction;
  });

  await rejectsState(
    "review correction with retained rejected output",
    (run) => {
      run.pipelineState.reviewCorrection = {
        ...persistedReviewCorrection("result", {
          contentFingerprint: run.pipelineState.finalizedFingerprint,
          validationInfrastructureFingerprint:
            run.pipelineState.finalizationResult
              .validationInfrastructureFingerprint,
        }),
        rejectedOutput: "DO_NOT_PERSIST_REJECTED_REVIEW_OUTPUT",
      };
    },
  );

  await rejectsState("pending review correction with another scope", (run) => {
    const correction = persistedReviewCorrection("result", {
      contentFingerprint: run.pipelineState.finalizedFingerprint,
      validationInfrastructureFingerprint:
        run.pipelineState.finalizationResult
          .validationInfrastructureFingerprint,
    });
    run.pipelineState.reviewCorrection = correction;
    run.pipelineState.pendingReviewCorrection = {
      ...correction,
      validationInfrastructureFingerprint: "c".repeat(64),
    };
  });

  await rejectsState("lazy correction with an invalid diagnostic", (run) => {
    run.pipelineState.lazyCorrections = [
      {
        attempt: 1,
        fixRoundCharged: false,
        step: 1,
        phase: "CHECK_AND_FIX",
        contentFingerprint: run.pipelineState.finalizedFingerprint,
        validationInfrastructureFingerprint:
          run.pipelineState.finalizationResult
            .validationInfrastructureFingerprint,
        diagnostics: [null],
      },
    ];
  });

  await rejectsState("frozen compatibility re-entry", (run) => {
    Object.assign(run.pipelineState, {
      workflowState: "BOOTSTRAP",
      currentStep: null,
      clarificationFrozen: true,
      workerSummary: null,
      reviewerSummary: null,
      resolvedSummary: null,
      compatibilityCheckRequired: true,
    });
  });

  await rejectsState("edit pause without authorization", (run) => {
    run.pipelineState.workflowState = "WAITING_FOR_USER";
    run.pause = { reason: "product_decision_required" };
  });

  await rejectsState("retry pause with an invalid target", (run) => {
    run.pipelineState.workflowState = "WAITING_FOR_USER";
    run.pause = {
      reason: "environment_blocked",
      resumeState: "REVIEW",
    };
  });

  await rejectsState("retry pause without its target", (run) => {
    run.pipelineState.workflowState = "WAITING_FOR_USER";
    run.pause = { reason: "backend_unavailable" };
  });

  await rejectsState("retry pause with an inconsistent target state", (run) => {
    run.pipelineState.workflowState = "WAITING_FOR_USER";
    run.pause = {
      reason: "backend_unavailable",
      resumeState: "IMPLEMENT",
    };
  });

  await rejectsState("non-retryable pause with a target", (run) => {
    run.pipelineState.workflowState = "WAITING_FOR_USER";
    run.pause = {
      reason: "constructor",
      resumeState: "IMPLEMENT",
    };
  });

  await rejectsState("invalid output diagnostic", (run) => {
    run.pipelineState.workflowState = "FAILED";
    run.pause = {
      reason: "internal_failure",
      code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
      diagnostic: {
        role: "worker",
        phase: "bootstrap",
        contract: "bootstrap",
        field: "result",
        constraint: "x".repeat(129),
      },
    };
  });

  await rejectsState("invalid adapter diagnostic", (run) => {
    run.pipelineState.workflowState = "FAILED";
    run.pause = {
      reason: "internal_failure",
      code: "ERR_CODEX_TURN_FAILED",
      diagnosticClass: "native provider value",
    };
  });

  await rejectsState("retained raw terminal turn data", (run) => {
    run.pipelineState.workflowState = "FAILED";
    run.pause = {
      reason: "internal_failure",
      code: "ERR_CODEX_TURN_FAILED",
      diagnosticClass: "turn_bad_request",
      nativeResponse: "must not be persisted",
    };
  });

  for (const [name, diagnostic] of [
    ["legacy output failure", {}],
    [
      "diagnosed output failure",
      {
        diagnostic: {
          role: "worker",
          phase: "bootstrap",
          contract: "bootstrap",
          field: "result",
          constraint: "semantic-contract",
        },
      },
    ],
  ]) {
    await rejectsState(`retained raw output in ${name}`, (run) => {
      run.pipelineState.workflowState = "FAILED";
      run.pause = {
        reason: "internal_failure",
        code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
        ...diagnostic,
        rawOutput: "must not be persisted",
      };
    });
  }

  await rejectsState("duplicate child session", (run) => {
    run.sessionLineage.children.push({ ...run.sessionLineage.children[0] });
  });

  await rejectsState("same-finding count without a correction", (run) => {
    run.pipelineState.sameFindingRounds = { R1: 1 };
  });

  await rejectsState("pending correction at the commit gate", (run) => {
    run.pipelineState.pendingCorrection = true;
  });

  await rejectsState("stagnation use without a direction", (run) => {
    run.pipelineState.stagnationArbitrationUsed = true;
  });

  await rejectsState("stagnation direction without recorded use", (run) => {
    run.pipelineState.stagnationDirection = {
      direction: "CONTINUE_FIXES",
      rationale: "Continue the current correction strategy.",
    };
  });

  await rejectsState("implementation rework without arbitration", (run) => {
    Object.assign(run.pipelineState, {
      workflowState: "IMPLEMENT",
      implementationDirection: {
        direction: "REWORK_IMPLEMENTATION",
        rationale: "Rework the current implementation.",
      },
      finalizationResult: null,
      finalizedFingerprint: null,
      reviewedFingerprint: null,
    });
  });

  await t.test("bootstrap context before preflight", async (t) => {
    const fixture = await createFixture(t);
    fixture.currentRun.pipelineState = {
      ...fixture.currentRun.pipelineState,
      workflowState: "FAILED",
      clarificationFrozen: true,
      workerSummary: "Worker summary.",
      reviewerSummary: "Reviewer summary.",
      resolvedSummary: "Resolved summary.",
      currentStep: 1,
    };
    fixture.currentRun.pause = { reason: "internal_failure" };

    await assert.rejects(
      fixture.run(),
      (error) => error.code === "ERR_INVALID_PLAN_EXECUTION_STATE",
    );
  });
});

test("custom repository baselines accept only the legacy full or closed compact shape", async (t) => {
  const f = await customExecutionFixture(t, "combined");
  const { run } = await f.run();
  assert.equal(run.pipelineState.workflowState, "DONE");
  const baseline = run.pipelineState.repositoryBaseline;
  const [record] = baseline.outputs;
  const withBaseline = (repositoryBaseline) => ({
    ...run,
    pipelineState: { ...run.pipelineState, repositoryBaseline },
  });
  const { remainderCount, remainderHash, outputs, ...legacy } = baseline;
  const missing = {
    path: record.path,
    kind: "missing",
    mode: null,
    size: 0,
    hash: null,
  };
  const file = {
    path: record.path,
    kind: "file",
    mode: 0o644,
    size: 0,
    hash: "a".repeat(64),
    identity: { device: "1", inode: "2", mode: "33188" },
    modifiedNs: "-86400000000000",
    changedNs: "1",
  };
  for (const valid of [
    baseline,
    { ...baseline, outputs: [{ ...record, entry: missing }] },
    { ...baseline, outputs: [{ ...record, entry: file }] },
    { ...legacy, entries: [], linkResolutions: [] },
  ])
    assert.doesNotThrow(() => assertRun(withBaseline(valid)));
  for (const malformed of [
    { ...baseline, unknown: true },
    { ...baseline, inspectionPaths: [run.projectPath] },
    { ...baseline, linkResolutions: [] },
    { ...baseline, workspacePath: f.taskPath },
    { ...baseline, outputPaths: [] },
    { ...baseline, entryCount: -1 },
    { ...baseline, remainderCount: 1.5 },
    { ...baseline, remainderHash: "unbound" },
    { ...baseline, outputs: [] },
    { ...baseline, outputs: [{ ...record, unknown: true }] },
    { ...baseline, outputs: [{ ...record, path: run.projectPath }] },
    { ...baseline, outputs: [{ ...record, descendantsHash: null }] },
    {
      ...baseline,
      outputs: [{ ...record, entry: { ...record.entry, unknown: true } }],
    },
    {
      ...baseline,
      outputs: [{ ...record, entry: { ...record.entry, path: f.output } }],
    },
    {
      ...baseline,
      outputs: [{ ...record, entry: { ...missing, mode: 0o700 } }],
    },
    {
      ...baseline,
      outputs: [{ ...record, entry: { ...record.entry, identity: {} } }],
    },
    ...["--1", "1e3", "", 1].map((modifiedNs) => ({
      ...baseline,
      outputs: [{ ...record, entry: { ...file, modifiedNs } }],
    })),
    {
      ...baseline,
      outputs: [
        {
          ...record,
          entry: { ...file, identity: { ...file.identity, inode: "-2" } },
        },
      ],
    },
  ])
    assert.throws(() => assertRun(withBaseline(malformed)), {
      code: "ERR_INVALID_PLAN_EXECUTION_STATE",
    });
});

test("version 41 migration preserves custom baselines without rewriting state", () => {
  const pipelineState = {
    ...createPlanExecutionState(),
    planKind: "custom",
    repositoryBaseline: {
      schemaVersion: 1,
      entries: [],
      linkResolutions: [],
    },
  };
  const saved = structuredClone(pipelineState);
  const migrated = planExecutionPipeline.migrations[41]({ pipelineState });
  assert.deepEqual(migrated, saved);
  assert.deepEqual(pipelineState, saved);
  assert.ok(Object.isFrozen(migrated));
});

test("pending clarification append is closed, checkpoint-bound and grants no legacy authority", async (t) => {
  const interruption = new Error("Saved append proof");
  let saved;
  const fixture = await createFixture(t, {
    worker: [clarificationQuestions()],
    onTransition(run) {
      if (
        saved === undefined &&
        run.pipelineState.pendingClarificationAppend !== null
      ) {
        saved = structuredClone(run);
        throw interruption;
      }
    },
  });
  assert.doesNotThrow(() =>
    planExecutionPipeline.workflow.validateRun(fixture.currentRun),
  );
  assert.equal(
    planExecutionPipeline.quiescentCheckpoint(fixture.currentRun),
    true,
  );
  await assert.rejects(fixture.run(), (cause) => cause === interruption);
  assert.doesNotThrow(() => planExecutionPipeline.workflow.validateRun(saved));
  assert.equal(saved.pause, null);
  assert.equal(saved.pipelineState.pendingCommit, null);
  assert.equal(saved.pipelineState.pendingEdit, null);
  assert.equal(saved.pipelineState.writableResult, null);
  assert.equal(saved.pipelineState.workflowState, "CLARIFY");
  assert.equal(
    saved.pipelineState.pendingClarificationAppend.checkpoint.workflowState,
    saved.pipelineState.workflowState,
  );
  assert.equal(planExecutionPipeline.quiescentCheckpoint(saved), false);

  for (const mutate of [
    (run) => {
      run.pipelineState.pendingClarificationAppend.extra = true;
    },
    (run) => {
      run.pipelineState.pendingClarificationAppend.questions[0].extra = true;
    },
    (run) => {
      run.pipelineState.pendingClarificationAppend.questions = [];
    },
    (run) => {
      run.pipelineState.pendingClarificationAppend.number++;
    },
    (run) => {
      run.pipelineState.pendingClarificationAppend.expectedHash =
        hash("different");
    },
    (run) => {
      run.pipelineState.pendingClarificationAppend.resultHash =
        run.hashes.executionClarifications;
    },
    (run) => {
      run.pipelineState.pendingClarificationAppend.checkpoint.suspendedState =
        "IMPLEMENT";
    },
    (run) => {
      run.pipelineState.pendingClarificationAppend.checkpoint.preserveLineage = true;
    },
    (run) => {
      run.pipelineState.pendingClarificationAppend.checkpoint.workReport = {};
    },
    (run) => {
      run.pipelineState.pendingClarificationAppend.checkpoint.infrastructureFingerprint =
        hash("unsupported");
    },
    (run) => {
      run.pipelineState.pendingClarificationAppend.checkpoint.fingerprint =
        hash("changed");
    },
    (run) => {
      run.pipelineState.workReports = [
        { step: 1, phase: "IMPLEMENT", summary: "Intervening work." },
      ];
    },
    (run) => {
      run.counters.fixRounds++;
    },
    (run) => {
      run.hashes.context = hash("changed context");
    },
    (run) => {
      run.sessionLineage.children = [];
    },
  ]) {
    const rejected = structuredClone(saved);
    mutate(rejected);
    assert.throws(() => planExecutionPipeline.workflow.validateRun(rejected), {
      code: "ERR_INVALID_PLAN_EXECUTION_STATE",
    });
  }
  const { pendingClarificationAppend: _append, ...legacy } =
    saved.pipelineState;
  const migrated = planExecutionPipeline.migrations[42]({
    ...saved,
    pipelineState: legacy,
  });
  assert.deepEqual(migrated, { ...legacy, pendingClarificationAppend: null });
  assert.doesNotThrow(() =>
    planExecutionPipeline.workflow.validateRun({
      ...saved,
      pipelineState: migrated,
    }),
  );
  assert.throws(() => planExecutionPipeline.migrations[42](saved));

  const waiting = await fixture.run();
  assert.doesNotThrow(() =>
    planExecutionPipeline.workflow.validateRun(waiting),
  );
  assert.equal(waiting.pipelineState.pendingClarificationAppend, null);
  assert.notEqual(waiting.pipelineState.pendingEdit, null);
  assert.equal(planExecutionPipeline.quiescentCheckpoint(waiting), false);
});

test("legacy clarification ownership is explicit and preflight-paused state never selects current resources", () => {
  const current = createPlanExecutionState();
  const { clarificationRoot: _root, ...legacy } = current;
  assert.throws(() => normalizePipelineState(legacy));
  const migration = planExecutionPipeline.migrations[43];
  const saved = structuredClone(legacy);
  assert.deepEqual(migration({ pipelineState: legacy }), current);
  assert.deepEqual(legacy, saved);
  assert.throws(() => migration({ pipelineState: current }));
  for (const clarificationRoot of [
    "relative",
    "/workspace/../other",
    3,
    undefined,
  ])
    assert.throws(() =>
      normalizePipelineState({ ...current, clarificationRoot }),
    );
  assert.throws(() =>
    createPlanExecutionState({
      clarificationRoot: "/infrastructure",
      artifactPath: "/elsewhere/LOCAL_ARTIFACTS",
    }),
  );
});

test("clarification-check failures validate their fixed labels and project static guidance", async (t) => {
  const fixture = await createFixture(t);
  const failed = (pause) => ({
    ...fixture.currentRun,
    pipelineState: {
      ...fixture.currentRun.pipelineState,
      workflowState: "FAILED",
    },
    pause: { reason: "internal_failure", ...pause },
  });
  const effect =
    "This failed bootstrap check read no transcript and changed no transcript, index, HEAD or refs.";
  for (const [label, guidance] of [
    [
      "control_listing_race_repeated",
      "Protected control directory listings changed during both bounded checks; the controls were not shown to be invalid. Stop concurrent Git, IDE or provider-control writers",
    ],
    [
      "control_binding_changed",
      "Verify that the Git metadata, pointers, artifact parents and provider controls are intact",
    ],
    [
      "protected_overlap",
      "Remove the conflicting control or alias, or choose another artifact root",
    ],
    [
      "transcript_not_ignored",
      "Agent Runner never edits ignore rules: restore an ignore rule covering the artifact root and untrack the transcript",
    ],
    ["control_inspection", "Restore the protected controls"],
  ]) {
    const run = failed({
      code: "ERR_WORKSPACE_SNAPSHOT_RACE",
      clarificationCheck: label,
    });
    assert.doesNotThrow(() => assertRun(run));
    assert.equal(
      planExecutionPipeline.projections.pause(run).explanation,
      `Plan execution failed. Clarification check: ${label}. ${effect} ${guidance}, then start a new run.`,
    );
  }
  for (const [pause, explanation] of [
    [{ code: "ERR_PLAN_EXECUTION_FAILED" }, "Plan execution failed."],
    [
      { code: "ERR_CODEX_TURN_FAILED", diagnosticClass: "turn_bad_request" },
      "Plan execution failed. Adapter diagnostic: turn_bad_request.",
    ],
  ]) {
    assert.doesNotThrow(() => assertRun(failed(pause)));
    assert.equal(
      planExecutionPipeline.projections.pause(failed(pause)).explanation,
      explanation,
    );
  }
  for (const pause of [
    { code: "ERR_WORKSPACE_SNAPSHOT_RACE", clarificationCheck: "other" },
    {
      code: "ERR_WORKSPACE_SNAPSHOT_RACE",
      clarificationCheck: "control_inspection",
      path: "/synthetic/path",
    },
    {
      code: "ERR_CODEX_TURN_FAILED",
      diagnosticClass: "turn_bad_request",
      clarificationCheck: "control_inspection",
    },
    {
      code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
      diagnostic: {
        role: "worker",
        phase: "bootstrap",
        contract: "bootstrap",
        field: "result",
        constraint: "semantic-contract",
      },
      clarificationCheck: "control_inspection",
    },
  ])
    assert.throws(
      () => assertRun(failed(pause)),
      /Plan-execution (clarification check|output diagnostic) is invalid/u,
    );
  assert.throws(
    () =>
      assertRun({
        ...failed({}),
        pipelineState: {
          ...fixture.currentRun.pipelineState,
          workflowState: "WAITING_FOR_USER",
        },
        pause: {
          reason: "internal_failure",
          code: "ERR_WORKSPACE_SNAPSHOT_RACE",
          clarificationCheck: "control_inspection",
        },
      }),
    /Plan-execution clarification check is invalid/u,
  );
});

test("labels stagnation rationale text violations", () => {
  const state = { findings: [] };
  const valid = stagnation("CONTINUE_FIXES");
  const accepted = "😀".repeat(4_000);
  assert.equal(accepted.length, 8_000);
  assert.equal(
    normalizeStagnationResult({ ...valid, rationale: accepted }, state)
      .rationale,
    accepted,
  );
  const revision = {
    ...stagnation("PLAN_REVISION_REQUIRED"),
    evidence: ["Synthetic evidence."],
  };
  for (const [payload, field, constraint] of [
    [{ ...valid, rationale: "   " }, "rationale", "nonblank-string"],
    [{ ...valid, rationale: 7 }, "rationale", "nonblank-string"],
    [
      { ...valid, rationale: "😀".repeat(4_001) },
      "rationale",
      "up-to-4000-code-points",
    ],
    [
      { ...valid, rationale: "a\u2028b" },
      "rationale",
      "single-line-without-control-characters",
    ],
    [
      { ...revision, reason: "a\tb" },
      "reason",
      "single-line-without-control-characters",
    ],
  ]) {
    assert.throws(
      () => normalizeStagnationResult(payload, state),
      (cause) => {
        assert.equal(cause.code, "ERR_INVALID_PLAN_EXECUTION_OUTPUT");
        assert.deepEqual(cause.rejection, { field, constraint });
        assert.ok(isStagnationRejection(cause.rejection));
        return true;
      },
    );
  }
});

test("accepts only an exact retryable stagnation-output pause", async (t) => {
  const fixture = await createFixture(t, {
    arbiter: [
      stagnation("RECONSIDER_FINDINGS", []),
      stagnation("RECONSIDER_FINDINGS", []),
    ],
    workReviewer: [reviewFindings("R1"), reviewFindings("R2")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
    ],
  });
  const paused = await fixture.run({
    maxSameFindingRounds: 10,
    stagnationWindowRounds: 1,
  });
  const { validateRun } = planExecutionPipeline.workflow;
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  validateRun(paused);
  planExecutionPipeline.validateResumeAction(paused, null);
  const projection = planExecutionPipeline.projections.pause(paused);
  assert.equal(
    projection.explanation,
    "The bounded automatic stagnation-Arbiter correction remains invalid. Resume retries the same read-only correction; the candidate, findings and budgets are preserved.",
  );
  assert.deepEqual(projection.evidence, ACTIVE_STAGNATION_OUTPUT_EVIDENCE);
  assert.deepEqual(projection.nextActions, [{ type: "resume", action: null }]);
  // A retained blocker restores before any retry, so it offers none itself.
  for (const reason of ["operator_paused", "operator_canceled"]) {
    const retained = planExecutionPipeline.projections.pause({
      ...paused,
      pause: {
        reason,
        resumeAction: null,
        operatorResume: {
          workflowState: "WAITING_FOR_USER",
          pause: paused.pause,
          activeTurn: null,
        },
      },
    });
    assert.deepEqual(
      retained.evidence,
      [
        "Retained blocker: The bounded automatic stagnation-Arbiter correction remains invalid; the candidate, findings and budgets are preserved.",
        ...STAGNATION_OUTPUT_GUIDANCE,
      ],
      reason,
    );
    assert.doesNotMatch(
      retained.evidence.join("\n"),
      /null resume|retries (only )?the same read-only correction/iu,
      reason,
    );
  }
  assert.throws(
    () =>
      planExecutionPipeline.validateResumeAction(paused, {
        type: "extra-fix-rounds",
        amount: 1,
      }),
    /Stagnation arbitration retry is not applicable/u,
  );

  const turn = fixture.transitions.findLast(
    ({ kind }) => kind === "turn-started",
  ).activeTurn;
  const correction = paused.pipelineState.pendingBootstrapCorrection;
  const unmarked = {
    ...correction,
    diagnostics: [
      { ...correction.diagnostics[0], constraint: "semantic-contract" },
    ],
  };
  const dispute = { findingId: "R2", reason: "Disputed.", evidence: ["E."] };
  const upheld = (attempt) => ({
    findingId: "R2",
    attempt,
    direction: "UPHOLD",
    workerReason: "Disputed.",
    workerEvidence: ["E."],
    reviewerReason: "Upheld.",
    reviewerEvidence: [],
  });
  const saved = paused.pipelineState;
  const writableResult = createWritableResult(
    { ...saved, workflowState: "RESOLVE_FINDINGS" },
    paused.counters,
    {
      beforeFingerprint: saved.repositoryBaseline.contentFingerprint,
      blockers: saved.findings.map((finding) => ({
        ...finding,
        source: "review",
      })),
    },
  );
  const pendingClarificationAppend = {
    kind: "product-decision",
    questions: [],
    decision: {
      question: "Which behavior should the step keep?",
      options: [],
      whyBlocked: "Both behaviors satisfy the plan.",
      evidence: ["The plan selects neither behavior."],
    },
    number: (paused.counters.productDecisions ?? 0) + 1,
    expectedHash: paused.hashes.executionClarifications,
    resultHash: hash("appended transcript"),
    checkpoint: {
      workflowState: "RESOLVE_FINDINGS",
      suspendedState: "IMPLEMENT",
      fingerprint: appendCheckpointFingerprint(paused, "RESOLVE_FINDINGS"),
      infrastructureFingerprint: saved.validationInfrastructureFingerprint,
      preserveLineage: false,
      workReport: null,
    },
  };
  // The bound append passes run validation in its own interrupted pause.
  validateRun({
    ...paused,
    pause: {
      reason: "clarification_append_interrupted",
      code: "ERR_CLARIFICATION_WRITE",
    },
    pipelineState: { ...saved, pendingClarificationAppend },
  });
  // Saved step evidence requires a ready separation for the current revision,
  // so no unfinished separation can pass ordinary validation in this pause;
  // the guard must still reject one before replacement validation runs.
  const separation = (phase) => ({
    replacementExecution: {
      ...paused.pipelineState.replacementExecution,
      separations: [
        {
          revision: 1,
          preservationId: "00000000-0000-4000-8000-000000000001",
          operationId: "00000000-0000-4000-8000-000000000002",
          captureRevision: phase === "capture" ? null : 1,
          snapshot: null,
          phase,
        },
      ],
    },
  });
  for (const [name, change] of [
    ["resume state", { pause: { resumeState: "REVIEW" } }],
    ["saved explanation", { pause: { explanation: "Saved prose." } }],
    ["saved evidence", { pause: { evidence: [] } }],
    ["retained active turn", { activeTurn: turn }],
    [
      "unmarked correction",
      {
        state: {
          bootstrapCorrections: paused.pipelineState.bootstrapCorrections.map(
            (entry) =>
              isDeepStrictEqual(entry, correction) ? unmarked : entry,
          ),
          pendingBootstrapCorrection: unmarked,
        },
      },
    ],
    ["missing correction", { state: { pendingBootstrapCorrection: null } }],
    [
      "recorded stagnation use",
      {
        state: {
          stagnationArbitrationUsed: true,
          stagnationDirection: {
            direction: "CONTINUE_FIXES",
            rationale: "Continue the current fixes.",
          },
        },
      },
    ],
    [
      "dispute needing arbitration",
      {
        state: {
          pendingDisputes: [dispute],
          disputeCounts: { R2: 2 },
          disputeHistory: [upheld(1), upheld(2)],
        },
      },
    ],
    ["pending reconsideration", { state: { pendingDisputes: [dispute] } }],
    [
      "exhausted stable finding",
      {
        state: {
          settings: {
            ...paused.pipelineState.settings,
            maxSameFindingRounds: 1,
          },
        },
      },
    ],
    ["capture separation", { state: separation("capture") }],
    ["restore separation", { state: separation("restore") }],
    ["candidate migration", { state: { candidateMigrationPending: true } }],
    ["validation migration", { state: { validationMigrationPending: true } }],
    ["writable result", { state: { writableResult } }],
    ["clarification append", { state: { pendingClarificationAppend } }],
    ["legacy plan context", { state: { planContextVersion: 0 } }],
    [
      "legacy validation scope",
      {
        state: {
          validationScopeLegacy: true,
          validationSchedule: null,
          validationAmendment: null,
        },
      },
    ],
    [
      "unreported capabilities",
      {
        state: {
          workerValidation: {
            ...paused.pipelineState.workerValidation,
            capabilityRequirements: null,
            environmentBlockers: null,
          },
        },
      },
    ],
    ["failed run", { state: { workflowState: "FAILED" } }],
  ]) {
    const run = {
      ...paused,
      ...(change.activeTurn === undefined
        ? {}
        : { activeTurn: change.activeTurn }),
      pause: { ...paused.pause, ...change.pause },
      pipelineState: { ...paused.pipelineState, ...change.state },
    };
    if (!/separation/u.test(name))
      assert.doesNotThrow(
        () => normalizeExecutionState(structuredClone(run.pipelineState)),
        name,
      );
    assert.throws(
      () => validateRun(run),
      {
        code: "ERR_INVALID_PLAN_EXECUTION_STATE",
        message: "Plan-execution stagnation-output pause is invalid.",
      },
      name,
    );
    assert.throws(
      () => planExecutionPipeline.validateResumeAction(run, null),
      /Stagnation arbitration retry is not applicable/u,
      name,
    );
  }
});

test("terminal review requests name at most one linked frozen check", () => {
  const request = {
    findingId: "R1",
    checkId: "C1",
    command: REQUIRED_CHECKS[0].command,
    disposition: "REMOVE",
  };
  const rejectedReview = (changes = {}) => ({
    ...reviewRejected("R1"),
    inventoryChangeRequest: [request],
    ...changes,
  });
  assert.deepEqual(
    normalizeTerminalReviewResult(rejectedReview()).inventoryChangeRequest,
    [request],
  );
  assert.deepEqual(
    normalizeTerminalReviewResult({
      ...reviewApproved(),
      inventoryChangeRequest: [],
    }).inventoryChangeRequest,
    [],
  );
  assert.doesNotThrow(() =>
    normalizeTerminalReviewResult({
      ...reviewProductDecision(),
      inventoryChangeRequest: [],
    }),
  );
  for (const [payload, field, constraint] of [
    [reviewRejected("R1"), "result", "exact-field-set"],
    [
      rejectedReview({ inventoryChangeRequest: [request, request] }),
      "inventoryChangeRequest",
      "zero-or-one-request",
    ],
    [
      { ...reviewProductDecision(), inventoryChangeRequest: [request] },
      "inventoryChangeRequest",
      "empty-for-product-decision",
    ],
    [
      rejectedReview({
        inventoryChangeRequest: [{ ...request, reason: "extra" }],
      }),
      "inventoryChangeRequest[0]",
      "exact-field-set",
    ],
    [
      rejectedReview({
        inventoryChangeRequest: [{ ...request, disposition: "ADD" }],
      }),
      "inventoryChangeRequest[0].disposition",
      "inventory-change-disposition",
    ],
    [
      rejectedReview({ validationChange: "UNCHANGED", validationEvidence: [] }),
      "inventoryChangeRequest",
      "rejected-findings-for-request",
    ],
    [
      rejectedReview({ finalizationFindingIds: ["R1"] }),
      "inventoryChangeRequest[0].findingId",
      "linked-content-finding",
    ],
    [
      rejectedReview({
        inventoryChangeRequest: [{ ...request, findingId: "R7" }],
      }),
      "inventoryChangeRequest[0].findingId",
      "linked-content-finding",
    ],
  ])
    assert.throws(
      () => normalizeTerminalReviewResult(payload),
      (cause) => {
        assert.equal(cause.code, "ERR_INVALID_PLAN_EXECUTION_OUTPUT");
        assert.deepEqual(cause.diagnostic, { field, constraint });
        return true;
      },
    );
});

test("state 52 adds only a null inventory change certificate", () => {
  const current = createPlanExecutionState();
  const { inventoryChangeCertificate, ...legacy } = current;
  assert.equal(inventoryChangeCertificate, null);
  const migrated = planExecutionPipeline.migrations[51]({
    pipelineState: legacy,
  });
  assert.deepEqual(migrated, current);
  assert.ok(Object.isFrozen(migrated));
  assert.throws(
    () =>
      planExecutionPipeline.migrations[51]({
        pipelineState: { ...legacy, inventoryChangeCertificate: {} },
      }),
    /cannot hold an inventory change certificate/u,
  );
  assert.throws(
    () =>
      normalizePipelineState({
        ...current,
        inventoryChangeCertificate: { request: null },
      }),
    { code: "ERR_INVALID_PLAN_EXECUTION_STATE" },
  );
});

test("inventory change certification requires its completed response binding", async (t) => {
  const fixture = await createFixture(t);
  const run = await fixture.run();
  const forged = {
    ...run,
    pipelineState: {
      ...run.pipelineState,
      inventoryChangeCertificate: { forged: true },
    },
  };
  assert.throws(
    () => assertInventoryChangeTransition(run, forged),
    /Inventory change certification is inconsistent/u,
  );
  assert.throws(
    () =>
      assertInventoryChangeTransition(
        { ...run, pipelineStateVersion: 51 },
        forged,
      ),
    /require plan-execution state 52/u,
  );
  const published = {
    ...run,
    pause: {
      reason: "inventory_change_requested",
      code: "ERR_INVENTORY_CHANGE_REQUESTED",
      checkpoint: "CONFIRM",
      step: 1,
      checkId: "C1",
      disposition: "REMOVE",
      binding: "a".repeat(64),
    },
  };
  assert.throws(
    () => assertInventoryChangeTransition(run, published),
    /requires its certificate/u,
  );
});

test("adjudication history is strict normalized context without gate authority", () => {
  const decision = {
    findingId: "R1",
    direction: "WITHDRAW",
    reason: "Containment preserves the disclosure.",
    evidence: [],
  };
  const report = {
    step: 1,
    phase: "RECONSIDER_DISPUTES",
    decisions: [decision],
  };
  assert.deepEqual(retainWorkReport([], report), [report]);
  for (const decisions of [
    [],
    [decision, decision],
    [{ ...decision, findingId: "F1" }],
    [{ ...decision, findingId: ["R1"] }],
    [{ ...decision, direction: "CLEAN" }],
    [{ ...decision, reason: "" }],
    [{ ...decision, reason: " Noncanonical reason. " }],
    [{ ...decision, evidence: ["x".repeat(4001)] }],
    [{ ...decision, evidence: [" Noncanonical evidence. "] }],
    [{ ...decision, fingerprint: "untrusted" }],
  ])
    assert.throws(() => retainWorkReport([], { ...report, decisions }), {
      code: "ERR_INVALID_PLAN_EXECUTION_STATE",
    });
  for (const [phase, arbitration] of [
    ...["ARBITRATE_BOOTSTRAP", "ARBITRATE_VALIDATION_MIGRATION"].flatMap(
      (phase) =>
        [
          "USE_WORKER",
          "USE_REVIEWER",
          "SYNTHESIZE",
          "PLAN_REVISION_REQUIRED",
          ...(phase === "ARBITRATE_BOOTSTRAP"
            ? ["PRODUCT_DECISION_REQUIRED"]
            : []),
        ].map((direction) => [
          phase,
          { direction, rationale: "Historical disclosure remains preserved." },
        ]),
    ),
    [
      "ARBITRATE_FINDING",
      {
        findingId: "R1",
        direction: "WORKER_CORRECT",
        rationale: "Historical disclosure remains preserved.",
      },
    ],
    [
      "ARBITRATE_FINDING",
      {
        findingId: "R1",
        direction: "REQUIREMENT_AMBIGUOUS",
        rationale: "Historical disclosure remains preserved.",
      },
    ],
    [
      "ARBITRATE_STAGNATION",
      {
        direction: "PRODUCT_DECISION_REQUIRED",
        rationale: "Historical disclosure remains preserved.",
      },
    ],
    [
      "ARBITRATE_STAGNATION",
      {
        direction: "PLAN_REVISION_REQUIRED",
        rationale: "Historical disclosure remains preserved.",
      },
    ],
    [
      "ARBITRATE_STAGNATION",
      {
        direction: "CONTINUE_FIXES",
        rationale: "Historical disclosure remains preserved.",
      },
    ],
  ]) {
    const entry = {
      step: phase === "ARBITRATE_BOOTSTRAP" ? null : 1,
      phase,
      arbitration,
    };
    assert.deepEqual(retainWorkReport([], entry), [entry]);
    for (const step of [
      0,
      -1,
      "1",
      Number.MAX_SAFE_INTEGER + 1,
      phase === "ARBITRATE_BOOTSTRAP" ? 1 : undefined,
    ])
      assert.throws(() => retainWorkReport([], { ...entry, step }), {
        code: "ERR_INVALID_PLAN_EXECUTION_STATE",
      });
    if (phase === "ARBITRATE_VALIDATION_MIGRATION") {
      const runReport = { ...entry, step: null };
      assert.deepEqual(retainWorkReport([], runReport), [runReport]);
    } else if (phase !== "ARBITRATE_BOOTSTRAP")
      assert.throws(() => retainWorkReport([], { ...entry, step: null }), {
        code: "ERR_INVALID_PLAN_EXECUTION_STATE",
      });
    for (const invalid of [
      null,
      { ...arbitration, direction: "APPROVED" },
      ...(phase === "ARBITRATE_VALIDATION_MIGRATION"
        ? [{ ...arbitration, direction: "PRODUCT_DECISION_REQUIRED" }]
        : []),
      { ...arbitration, rationale: "" },
      { ...arbitration, rationale: " Noncanonical rationale. " },
      { ...arbitration, rationale: "x".repeat(4001) },
      {
        ...arbitration,
        direction:
          phase === "ARBITRATE_FINDING"
            ? "PRODUCT_DECISION_REQUIRED"
            : "REQUIREMENT_AMBIGUOUS",
      },
      { ...arbitration, decision: { question: "Unbound active decision" } },
      { ...arbitration, findingId: "F1" },
      { ...arbitration, findingId: ["R1"] },
      { ...arbitration, validationChange: "ACCEPTED" },
    ])
      assert.throws(
        () => retainWorkReport([], { ...entry, arbitration: invalid }),
        { code: "ERR_INVALID_PLAN_EXECUTION_STATE" },
      );
  }
});

test("blocked work reports retain strict normalized context without approval fields", () => {
  const report = {
    step: 1,
    phase: "IMPLEMENT",
    status: "BLOCKED",
    reason: "A prerequisite is unavailable.",
    evidence: ["Retained disclosure."],
  };
  assert.deepEqual(retainWorkReport([], report), [report]);
  assert.deepEqual(retainWorkReport([report], report), [report]);
  for (const invalid of [
    { ...report, step: 0 },
    { ...report, phase: "CONFIRM" },
    { ...report, status: "PASS" },
    { ...report, reason: "" },
    { ...report, reason: "  Noncanonical reason. " },
    { ...report, evidence: [] },
    { ...report, evidence: ["x".repeat(4001)] },
    { ...report, evidence: ["  Noncanonical evidence. "] },
    { ...report, checks: [] },
    { ...report, decisions: [] },
  ])
    assert.throws(() => retainWorkReport([], invalid), {
      code: "ERR_INVALID_PLAN_EXECUTION_STATE",
    });
});

const contracts = [
  [
    IMPLEMENTATION_SCHEMA,
    implementationCompleted,
    normalizeImplementationResult,
  ],
  [CHECK_AND_FIX_SCHEMA, checkAndFix, normalizeCheckAndFixResult],
  [
    FINDING_RESOLUTION_SCHEMA,
    () => resolution({ id: "R1", decision: "FIX" }),
    (value) => normalizeResolutionResult(value, [], new Set()),
  ],
  [FINALIZATION_SCHEMA, finalizationPassed, normalizeFinalizationResult],
];

test("policy stops strictly require inactive fields and bounded execution, requirement and disposition evidence", () => {
  for (const [schema, base, normalize] of contracts) {
    const value = stop(base());
    assert.ok(
      matchesSchemaSubset(
        schema,
        schema.properties.result ? { result: value } : value,
      ),
    );
    assert.equal(normalize(value).status, "VALIDATION_POLICY_BLOCKED");
    for (const invalid of [
      { ...stop(base()), evidence: ["unknown"] },
      { ...stop(base()), evidence: ["execution", "requirement", ""] },
      { ...stop(base()), reason: "" },
      { ...stop(base()), question: "Which policy?" },
      { ...stop(base()), extra: "untrusted" },
    ])
      assert.throws(() => normalize(invalid), {
        code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
      });
  }
});

test("terminal validation evidence reports are strict history without gate fields", () => {
  const findings = reviewFindings("R1").findings;
  const validationEvidence = ["Evidence-only disclosure retained as history."];
  for (const report of [
    { step: 1, phase: "CONFIRM", validationEvidence },
    { step: 1, phase: "CONFIRM", findings, validationEvidence },
  ])
    assert.deepEqual(retainWorkReport([], report), [report]);
  for (const invalid of [
    { step: 1, phase: "CONFIRM" },
    { step: 1, phase: "CONFIRM", validationEvidence: [] },
    {
      step: 1,
      phase: "CONFIRM",
      validationEvidence: ["  Noncanonical evidence.  "],
    },
    { step: 1, phase: "CONFIRM", validationEvidence: ["x".repeat(4001)] },
    {
      step: 1,
      phase: "CONFIRM",
      validationEvidence,
      validationChange: "ACCEPTED",
    },
    { step: 1, phase: "REVIEW", findings, validationEvidence },
    {
      step: 1,
      phase: "FINALIZE",
      summary: "Accepted report.",
      validationEvidence,
    },
  ])
    assert.throws(() => retainWorkReport([], invalid), {
      code: "ERR_INVALID_PLAN_EXECUTION_STATE",
    });
});

test("resolution report context keeps normalized mixed decisions and rejects malformed facts", () => {
  const decisions = [
    {
      id: "R1",
      decision: "FIX",
      reason: "Retained historical disclosure.",
      evidence: [],
    },
    {
      id: "R2",
      decision: "DISPUTE",
      reason: "No prohibited execution established.",
      evidence: ["Source observation alone supplies no execution proof."],
    },
  ];
  const report = { step: 1, phase: "RESOLVE_FINDINGS", decisions };
  const reports = retainWorkReport([], report);
  assert.deepEqual(reports, [report]);
  assert.deepEqual(retainWorkReport(reports, report), reports);
  for (const invalid of [
    [],
    [decisions[0], decisions[0]],
    [{ ...decisions[0], id: "unknown" }],
    [{ ...decisions[0], id: ["R1"] }],
    [{ ...decisions[0], decision: "CLEAN" }],
    [{ ...decisions[0], reason: "" }],
    [{ ...decisions[0], reason: "  Noncanonical text.  " }],
    [{ ...decisions[0], evidence: ["x".repeat(4001)] }],
    [{ ...decisions[0], checks: [] }],
    [{ ...decisions[1], evidence: [] }],
  ])
    assert.throws(
      () => retainWorkReport([], { ...report, decisions: invalid }),
      { code: "ERR_INVALID_PLAN_EXECUTION_STATE" },
    );
});

test("Worker report context is bounded, strict, deduplicated and cannot carry check credit", () => {
  const report = {
    step: 1,
    phase: "IMPLEMENT",
    summary: "Retained disclosure.",
  };
  const reports = retainWorkReport([], report);
  assert.deepEqual(retainWorkReport(reports, report), reports);
  const issueReport = {
    ...report,
    phase: "FINALIZE",
    issues: finalizationFailed("F1").issues,
  };
  assert.deepEqual(retainWorkReport([], issueReport), [issueReport]);
  for (const malformed of [
    { ...report, checks: [] },
    { ...report, step: 0 },
    { ...report, phase: "COMMIT" },
    { ...report, summary: "" },
    { step: 1, phase: "CLEAN_CONFIRM", findings: [] },
    { ...issueReport, phase: "IMPLEMENT" },
    { ...issueReport, issues: [] },
    { ...issueReport, issues: [{ ...issueReport.issues[0], evidence: [] }] },
    {
      ...issueReport,
      issues: [
        { ...issueReport.issues[0], problem: "  Noncanonical issue.  " },
      ],
    },
    { ...issueReport, checks: [] },
  ])
    assert.throws(() => retainWorkReport([], malformed), {
      code: "ERR_INVALID_PLAN_EXECUTION_STATE",
    });
  assert.throws(
    () =>
      retainWorkReport(
        Array.from({ length: 256 }, (_, i) => ({
          ...report,
          summary: `Report ${i}`,
        })),
        report,
      ),
    /bounded context capacity/u,
  );
  const oversized = Array.from({ length: 106 }, (_, i) => ({
    ...report,
    summary: `${i}:` + "x".repeat(19_990),
  }));
  assert.throws(
    () => retainWorkReport(oversized, report),
    /bounded context capacity/u,
  );
  assert.deepEqual(reports, [report]);
});

test("historical finalization check reports are strict context without executor authority", () => {
  const checks = finalizationPassed().checks;
  const report = {
    step: 1,
    phase: "FINALIZE",
    summary: "Accepted report.",
    checks,
  };
  assert.deepEqual(retainWorkReport([], report), [report]);
  for (const invalid of [
    [],
    [checks[0], checks[0]],
    [{ ...checks[0], checkId: "unknown" }],
    [{ ...checks[0], command: " invalid command " }],
    [{ ...checks[0], status: "APPROVED" }],
    [{ ...checks[0], evidence: [] }],
    [{ ...checks[0], evidence: ["  Noncanonical evidence.  "] }],
    [{ ...checks[0], evidence: ["x".repeat(4001)] }],
    [{ ...checks[0], executor: "runner" }],
  ])
    assert.throws(() => retainWorkReport([], { ...report, checks: invalid }), {
      code: "ERR_INVALID_PLAN_EXECUTION_STATE",
    });
  assert.throws(() => retainWorkReport([], { ...report, evidence: [] }), {
    code: "ERR_INVALID_PLAN_EXECUTION_STATE",
  });
});
