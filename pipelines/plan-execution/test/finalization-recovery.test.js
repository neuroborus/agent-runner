import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { candidateGatePassed } from "../src/gate-evidence.js";
import { findingOverrideApplies } from "../src/replacement-findings.js";
import {
  migratePlanExecutionStateV14,
  planExecutionPipeline,
} from "../src/index.js";
import {
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  REVIEW_SCHEMA,
} from "../src/schemas.js";
import {
  assertRun,
  normalizeCandidateReviewResult,
  normalizeCleanConfirmationResult,
  normalizeReviewResult,
} from "../src/workflow-contract.js";
import {
  EXPANDED,
  assertInventoryOrderRecovery,
  calls,
  checkAndFix,
  cleanConfirmation,
  createFixture,
  finalizationPassed,
  finalized,
  hash,
  inventoryChange,
  matchesSchemaSubset,
  recoveryFixture,
  rejected,
  rejectionTransitions,
  resolution,
  reviewApproved,
} from "./support/index.js";

// The slow correction-recovery suite owns the independent and combined rows.
test("lazy recovers inventory order while Runner executes after Worker return", (t) =>
  assertInventoryOrderRecovery(t, "lazy"));

// The slow finalization-recovery suite owns the lazy row.
for (const mode of ["independent"]) {
  test(`${mode} exhausts semantic retries at FINALIZE and null retry authorizes exactly one replacement`, async (t) => {
    const fixture = await recoveryFixture(t, {
      mode,
      replacements: [finalized(EXPANDED), finalized(EXPANDED), finalized()],
      rejections: [rejected(), rejected(), rejected()],
    });
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "finalization_evidence_rejected");
    assert.equal(paused.pause.resumeState, "FINALIZE");
    assert.equal(paused.pipelineState.finalizationRecovery.attempts, 2);
    assert.equal(paused.pipelineState.finalizationRecovery.pending, false);
    assert.equal(paused.pipelineState.finalizationResult, null);
    assert.equal(paused.pipelineState.pendingCommit, null);
    assert.deepEqual(
      paused.counters,
      rejectionTransitions(fixture)[0].patch.counters,
    );
    assert.equal(
      fixture.calls.worker.filter(({ access }) => access === "local-commit")
        .length,
      0,
    );
    const projection = planExecutionPipeline.projections.pause(paused);
    assert.deepEqual(projection.nextActions[0], {
      type: "resume",
      action: null,
    });
    assert.deepEqual(projection.evidence, [
      "Finalization evidence finding R1 remains unresolved.",
    ]);
    assert.equal(projection.resumeState, "FINALIZE");
    assert.deepEqual(
      planExecutionPipeline.projections.status(paused).findings,
      [{ id: "R1", summary: rejected().findings[0].problem }],
    );
    assert.doesNotThrow(() =>
      planExecutionPipeline.validateResumeAction(paused, null),
    );
    assert.throws(() =>
      planExecutionPipeline.validateResumeAction(paused, {
        type: "extra-fix-rounds",
        amount: 1,
      }),
    );
    const resumed = await fixture.run({}, null);
    assert.equal(resumed.pipelineState.workflowState, "DONE");
    assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 4);
    assert.deepEqual(resumed.counters, paused.counters);
  });
}

test("semantic pending attempt survives provider unavailability without recounting", async (t) => {
  let unavailable = false;
  const fixture = await recoveryFixture(t, {
    onRoleRun(role, request) {
      if (
        request.schema === FINALIZATION_SCHEMA &&
        request.prompt.includes("Accepted evidence findings:") &&
        !unavailable
      ) {
        unavailable = true;
        throw Object.assign(new Error("DO_NOT_PERSIST_PROVIDER_OUTPUT"), {
          code: "ERR_TEST_BACKEND_UNAVAILABLE",
          recoverable: true,
        });
      }
    },
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.resumeState, "FINALIZE");
  assert.equal(paused.pipelineState.finalizationRecovery.pending, true);
  assert.equal(paused.pipelineState.finalizationRecovery.attempts, 1);
  assert.doesNotMatch(JSON.stringify(paused), /DO_NOT_PERSIST/u);
  const resumed = await fixture.run({}, null);
  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.transitions.filter(
      ({ options }) => options.activity?.kind === "evidence-retry",
    ).length,
    1,
  );
});

test("terminal evidence classification is structured, bounded, and absent from candidate review", () => {
  const valid = rejected({ mixed: true });
  for (const normalize of [
    normalizeReviewResult,
    normalizeCleanConfirmationResult,
  ]) {
    assert.deepEqual(normalize(valid).finalizationFindingIds, ["R1"]);
    for (const finalizationFindingIds of [
      ["R1", "R1"],
      ["R404"],
      Array(33).fill("R1"),
      null,
    ]) {
      assert.throws(() => normalize({ ...valid, finalizationFindingIds }));
    }
    assert.throws(() => normalize({ ...valid, validationChange: "UNCHANGED" }));
  }
  assert.throws(() =>
    normalizeReviewResult({
      ...reviewApproved(),
      finalizationFindingIds: ["R1"],
    }),
  );
  assert.throws(() =>
    normalizeCleanConfirmationResult({
      ...cleanConfirmation(),
      finalizationFindingIds: ["R1"],
    }),
  );
  const {
    validationChange,
    validationEvidence,
    finalizationFindingIds,
    ...candidate
  } = reviewApproved();
  assert.equal(normalizeCandidateReviewResult(candidate).status, "APPROVED");
  assert.throws(() =>
    normalizeCandidateReviewResult({
      ...candidate,
      finalizationFindingIds: [],
    }),
  );
});

test("candidate-review rejections carry bounded source-defined diagnostics", () => {
  const sentinel = "sentinel-value";
  const finding = (fields = {}) => ({
    id: "R1",
    file: "source.js",
    problem: `Problem ${sentinel}.`,
    reason: "Reason.",
    suggestedAction: "Fix it.",
    ...fields,
  });
  const result = (status, fields = {}) => ({
    status,
    findings: [],
    question: "",
    options: [],
    whyBlocked: "",
    evidence: [],
    ...fields,
  });
  const decision = { whyBlocked: "Blocked.", evidence: ["Evidence."] };
  const text = "nonempty-plain-text-up-to-4000-characters";
  for (const clean of [true, false]) {
    const accepted = clean ? "CLEAN" : "APPROVED";
    const schema = clean
      ? CANDIDATE_CLEAN_CONFIRM_SCHEMA
      : CANDIDATE_REVIEW_SCHEMA;
    const semantic = [
      [
        result(accepted, { findings: [finding()] }),
        "findings",
        clean ? "empty-when-clean" : "empty-when-approved",
      ],
      [result("FINDINGS"), "findings", "nonempty-when-findings"],
      [
        result(accepted, { question: sentinel }),
        "question",
        "empty-for-review",
      ],
      [
        result(accepted, { evidence: [sentinel] }),
        "evidence",
        "empty-for-review",
      ],
      [
        result(accepted, { options: [sentinel], whyBlocked: sentinel }),
        "whyBlocked",
        "empty-for-review",
      ],
      [
        result("PRODUCT_DECISION_REQUIRED", {
          ...decision,
          question: "Choose?",
          findings: [finding()],
        }),
        "findings",
        "empty-for-product-decision",
      ],
      [result("PRODUCT_DECISION_REQUIRED", decision), "question", text],
      [
        result("FINDINGS", { findings: [finding({ file: `/${sentinel}` })] }),
        "findings[0].file",
        "repository-relative-path-up-to-4000-characters",
      ],
      [
        result("FINDINGS", { findings: [finding({ suggestedAction: "" })] }),
        "findings[0].suggestedAction",
        text,
      ],
      [
        result("FINDINGS", {
          findings: [finding(), finding({ file: "other.js" })],
        }),
        "findings",
        "unique-ids",
      ],
      [
        result("FINDINGS", {
          findings: [finding({ file: "other.js" }), finding({ id: "R3" })],
        }),
        "findings[1].id",
        "stable-finding-id",
      ],
    ];
    const structural = [
      [{ ...result(accepted), extra: sentinel }, "result", "exact-field-set"],
      [result(sentinel), "status", "supported-status"],
      [result("FINDINGS", { findings: [sentinel] }), "findings[0]", "object"],
      [
        result("FINDINGS", { findings: [finding({ id: sentinel })] }),
        "findings[0].id",
        "review-finding-id",
      ],
    ];
    for (const [cases, schemaValid] of [
      [semantic, true],
      [structural, false],
    ]) {
      for (const [payload, field, constraint] of cases) {
        assert.equal(matchesSchemaSubset(schema, payload), schemaValid);
        assert.throws(
          () =>
            normalizeCandidateReviewResult(payload, [finding({ id: "R2" })], {
              clean,
            }),
          (error) => {
            assert.equal(error.code, "ERR_INVALID_PLAN_EXECUTION_OUTPUT");
            assert.deepEqual({ ...error.diagnostic }, { field, constraint });
            assert.equal(
              JSON.stringify(error.diagnostic).includes(sentinel),
              false,
            );
            return true;
          },
        );
      }
    }
    const valid = result("FINDINGS", { findings: [finding()] });
    assert.equal(matchesSchemaSubset(schema, valid), true);
    assert.deepEqual(normalizeCandidateReviewResult(valid, [], { clean }), {
      status: "FINDINGS",
      findings: [finding()],
    });
  }
});

test("version 14 migration initializes only recovery metadata and validates its durable bounds", async (t) => {
  const fixture = await recoveryFixture(t, {
    replacements: [finalized(EXPANDED), finalized(EXPANDED)],
    rejections: [rejected(), rejected(), rejected()],
  });
  const paused = await fixture.run();
  for (const state of [
    paused.pipelineState,
    { ...paused.pipelineState, finalizationRecovery: undefined },
  ]) {
    const { finalizationRecovery, ...legacy } = state;
    const migrated = migratePlanExecutionStateV14({ pipelineState: legacy });
    assert.deepEqual(
      { ...migrated, finalizationRecovery: undefined },
      { ...legacy, finalizationRecovery: undefined },
    );
    assert.deepEqual(migrated.finalizationRecovery, {
      attempts: 0,
      additionalAttempts: 0,
      required: false,
      pending: false,
      feedback: null,
    });
  }
  const recovery = paused.pipelineState.finalizationRecovery;
  for (const invalid of [
    { ...recovery, attempts: 3 },
    { ...recovery, pending: true },
    { ...recovery, additionalAttempts: -1 },
    {
      ...recovery,
      feedback: { ...recovery.feedback, nativeOutput: "not allowed" },
    },
    {
      ...recovery,
      feedback: { ...recovery.feedback, contentFingerprint: "invalid" },
    },
  ]) {
    assert.throws(() =>
      assertRun({
        ...paused,
        pipelineState: {
          ...paused.pipelineState,
          finalizationRecovery: invalid,
        },
      }),
    );
  }
});

test("whole-result overrides retain their gate while partial overrides still invalidate rejected evidence", async (t) => {
  for (const partial of [false, true]) {
    await t.test(partial ? "partial" : "whole result", async (t) => {
      let seeded = false;
      let formatted = false;
      const fixture = await recoveryFixture(t, {
        mode: "independent",
        rejections: [rejected({ mixed: partial })],
        async onRoleRun(role, request) {
          if (!formatted && request.schema === FINALIZATION_SCHEMA) {
            formatted = true;
            await writeFile(
              join(request.cwd, "formatted.txt"),
              "Formatter output.\n",
            );
          }
        },
        onTransition(run) {
          if (!seeded && run.pipelineState.workflowState === "CONFIRM") {
            seeded = true;
            assert.notEqual(
              run.pipelineState.finalizedFingerprint,
              run.pipelineState.candidateReviewedFingerprint,
            );
            run.pipelineState = {
              ...run.pipelineState,
              findingOverrides: [
                {
                  findingId: partial ? "R9" : "R1",
                  fingerprint: run.pipelineState.finalizedFingerprint,
                  ...(partial
                    ? {
                        contentFindingFingerprint: hash(
                          JSON.stringify(rejected({ mixed: true }).findings[1]),
                        ),
                      }
                    : {
                        findingFingerprint: hash(
                          JSON.stringify(rejected().findings[0]),
                        ),
                      }),
                },
              ],
            };
          }
        },
      });
      const result = await fixture.run();
      assert.equal(result.pipelineState.workflowState, "DONE");
      assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, partial ? 2 : 1);
      assert.equal(rejectionTransitions(fixture).length, partial ? 1 : 0);
      assert.equal(calls(fixture, CANDIDATE_REVIEW_SCHEMA).length, 1);
    });
  }
});

test("recovery overrides use the terminal formatter fingerprint and still require replacement finalization", async (t) => {
  let formatted = false;
  const fixture = await recoveryFixture(t, {
    mode: "independent",
    replacements: [finalized(EXPANDED), finalized(EXPANDED), finalized()],
    rejections: [rejected(), rejected(), rejected()],
    async onRoleRun(role, request) {
      if (!formatted && request.schema === FINALIZATION_SCHEMA) {
        formatted = true;
        await writeFile(
          join(request.cwd, "formatted.txt"),
          "Formatter output.\n",
        );
      }
    },
  });
  const paused = await fixture.run();
  const fingerprint =
    paused.pipelineState.finalizationRecovery.feedback.contentFingerprint;
  assert.notEqual(
    fingerprint,
    paused.pipelineState.candidateReviewedFingerprint,
  );
  assert.equal(paused.pipelineState.finalizationResult, null);
  const action = { type: "override-finding", findingId: "R1" };
  assert.doesNotThrow(() =>
    planExecutionPipeline.validateResumeAction(paused, action),
  );
  assert.ok(
    planExecutionPipeline.projections
      .pause(paused)
      .nextActions.some((next) => next.action?.findingId === "R1"),
  );
  const result = await fixture.run({}, action);
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.deepEqual(result.pipelineState.findingOverrides, [
    {
      findingId: "R1",
      fingerprint,
      findingFingerprint: hash(JSON.stringify(rejected().findings[0])),
    },
  ]);
  assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 4);
  assert.equal(calls(fixture, REVIEW_SCHEMA).length, 4);
  assert.equal(calls(fixture, CANDIDATE_REVIEW_SCHEMA).length, 1);
});

test("an evidence override in a mixed pause leaves content blocked and cannot grant candidate approval", async (t) => {
  const mixed = rejected({ mixed: true });
  const fixture = await recoveryFixture(t, {
    mode: "independent",
    rejections: [mixed, mixed],
    work: Array.from({ length: 2 }, () =>
      resolution({ id: "R9", decision: "FIX" }),
    ),
    replacements: [finalized(), finalized()],
  });
  const paused = await fixture.run({ maxFixRoundsPerStep: 1 });
  assert.equal(paused.pause?.reason, "fix_limit_reached");
  const action = { type: "override-finding", findingId: "R1" };
  const actions = (run) =>
    planExecutionPipeline.projections.pause(run).nextActions;
  assert.ok(actions(paused).some((entry) => entry.action?.findingId === "R1"));
  planExecutionPipeline.validateResumeAction(paused, action);

  const result = await fixture.run({}, action);
  const state = result.pipelineState;
  const { contentFingerprint: fingerprint } =
    state.finalizationRecovery.feedback;
  assert.deepEqual(result.pause, paused.pause);
  assert.deepEqual(result.counters, paused.counters);
  assert.deepEqual(state.findings, [mixed.findings[1]]);
  assert.deepEqual(
    state.finalizationRecovery.feedback.finalizationFindingIds,
    [],
  );
  assert.deepEqual(state.findingOverrides, [
    {
      findingId: "R1",
      fingerprint,
      findingFingerprint: hash(JSON.stringify(mixed.findings[0])),
    },
  ]);
  assert.equal(
    candidateGatePassed({
      ...state,
      candidateReviewedFingerprint: fingerprint,
      candidateReviewResult: {
        status: "FINDINGS",
        findingIds: ["R1"],
        fingerprint,
      },
    }),
    false,
  );
  assert.equal(
    findingOverrideApplies(
      { ...state, findingOverrides: [{ findingId: "R1", fingerprint }] },
      mixed.findings[0],
      fingerprint,
      true,
    ),
    false,
  );
  assert.ok(actions(result).some((entry) => entry.action?.findingId === "R9"));
  assert.throws(() =>
    planExecutionPipeline.validateResumeAction(result, action),
  );
  assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 2);
  const completed = await fixture.run({}, { ...action, findingId: "R9" });
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 3);
});

test("mixed content changes clear feedback without replenishing the step's semantic allowance", async (t) => {
  let checks = 0;
  const fixture = await recoveryFixture(t, {
    replacements: [finalized(EXPANDED), finalized(EXPANDED)],
    rejections: [rejected(), rejected({ mixed: true }), rejected()],
    work: [checkAndFix("CHANGED"), checkAndFix()],
    async onRoleRun(role, request) {
      if (request.schema === CHECK_AND_FIX_SCHEMA && ++checks === 2) {
        await writeFile(join(request.cwd, "repaired.txt"), "Content fixed.\n");
      }
    },
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "finalization_evidence_rejected");
  assert.equal(paused.pipelineState.finalizationRecovery.attempts, 2);
  const reservations = fixture.transitions.filter(
    ({ options }) => options.activity?.kind === "evidence-retry",
  );
  assert.equal(reservations.length, 2);
  assert.equal(
    reservations[1].patch.pipelineState.finalizationRecovery.feedback,
    null,
  );
  assert.equal(
    reservations[1].patch.pipelineState.finalizationRecovery.attempts,
    2,
  );
});

test("migration preserves safe workflow positions and consumed commit authority without inferring rejection", async (t) => {
  const snapshots = [];
  const fixture = await createFixture(t, {
    onTransition(run) {
      snapshots.push(structuredClone(run));
    },
  });
  const completed = await fixture.run();
  for (const run of [
    snapshots.find(
      ({ pipelineState }) => pipelineState.workflowState === "CONFIRM",
    ),
    snapshots.find(
      ({ pipelineState }) => pipelineState.pendingCommit?.status === "consumed",
    ),
    completed,
  ]) {
    const { finalizationRecovery, ...legacy } = run.pipelineState;
    const migrated = migratePlanExecutionStateV14({
      ...run,
      pipelineState: legacy,
    });
    assert.deepEqual(migrated, run.pipelineState);
    assert.doesNotThrow(() => assertRun({ ...run, pipelineState: migrated }));
  }
});

// The slow finalization-recovery suite owns the unverifiable-resource row.
for (const code of ["ERR_EXECUTION_PROCESS_UNVERIFIABLE"]) {
  test(`action-free finalization ${code} preserves its checkpoint for resume`, async (t) => {
    const failure = Object.assign(
      new Error("Unverifiable process retirement"),
      {
        code,
      },
    );
    let failOnce = true;
    const fixture = await recoveryFixture(t, {
      initialFinalization: finalized(),
      replacements: [],
      rejections: [],
      onRoleRun(_role, request) {
        if (request.schema === FINALIZATION_SCHEMA && failOnce) {
          failOnce = false;
          throw failure;
        }
      },
    });
    await assert.rejects(fixture.run(), (error) => error === failure);
    assert.equal(fixture.currentRun.pipelineState.workflowState, "FINALIZE");
    assert.deepEqual(fixture.currentRun.activeTurn, {
      role: "worker",
      phase: "finalize",
    });
    assert.equal(fixture.currentRun.pause, null);
    const completed = await fixture.run();
    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 2);
  });
}

// The slow finalization-recovery suite owns the combined row.
for (const mode of ["independent"]) {
  test(`${mode} terminal inventory change request stops before repair with its exact blocker`, async (t) => {
    const reply = inventoryChange({ disposition: "REPLACE" });
    let certified;
    const fixture = await recoveryFixture(t, {
      mode,
      initialFinalization: finalized(),
      replacements: [],
      rejections: [],
      acceptance: reply,
      onTransition(run, _patch, options) {
        if (options.kind === "inventory-change-certified") certified = run;
      },
    });
    const paused = await fixture.run();
    const state = paused.pipelineState;
    const certificate = certified.pipelineState.inventoryChangeCertificate;

    assert.deepEqual(paused.pause, {
      reason: "inventory_change_requested",
      code: "ERR_INVENTORY_CHANGE_REQUESTED",
      checkpoint: "CONFIRM",
      step: 1,
      checkId: "C1",
      disposition: "REPLACE",
      binding: paused.pause.binding,
    });
    assert.deepEqual(certified.activeTurn, {
      role: "reviewer",
      phase: "confirm",
    });
    assert.equal(certificate.reportRetention, "appended");
    assert.deepEqual(certificate.request, reply.inventoryChangeRequest[0]);
    assert.equal(paused.activeTurn, null);
    assert.equal(state.workflowState, "WAITING_FOR_USER");
    assert.equal(state.inventoryChangeCertificate, null);
    assert.deepEqual(state.requiredChecks, finalizationPassed().requiredChecks);
    assert.deepEqual(
      state.finalizationResult,
      certified.pipelineState.finalizationResult,
    );
    assert.deepEqual(state.workReports.at(-1), {
      step: 1,
      phase: "CONFIRM",
      findings: reply.findings,
      validationEvidence: reply.validationEvidence,
    });
    assert.equal(state.completedCommits.length, 0);
    assert.equal(calls(fixture, REVIEW_SCHEMA).length, 1);
    assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 1);
    assert.equal(calls(fixture, FINDING_RESOLUTION_SCHEMA).length, 0);
    assert.ok(
      fixture.calls.worker.every(({ access }) => access !== "local-commit"),
    );
    assert.doesNotThrow(() => assertRun(paused));
    assert.throws(
      () => planExecutionPipeline.validateResumeAction(paused, null),
      /fresh discovery/u,
    );
    await assert.rejects(fixture.run(), /fresh discovery/u);

    const projected = planExecutionPipeline.projections.pause(paused);
    assert.equal(projected.resumeState, null);
    assert.deepEqual(projected.nextActions, []);
    assert.match(
      projected.evidence[0],
      /Step 1 CONFIRM requested REPLACE for frozen check C1/u,
    );
    const publicText = JSON.stringify(projected);
    assert.ok(!publicText.includes(reply.inventoryChangeRequest[0].command));
    assert.ok(!publicText.includes(reply.findings[0].problem));
    const wrapped = {
      ...paused,
      pause: {
        reason: "operator_paused",
        resumeAction: null,
        operatorResume: {
          workflowState: "WAITING_FOR_USER",
          pause: paused.pause,
          activeTurn: null,
        },
      },
    };
    assert.match(
      planExecutionPipeline.projections.pause(wrapped).evidence.at(-1),
      /null resume only restores this inventory change request/u,
    );
  });
}
