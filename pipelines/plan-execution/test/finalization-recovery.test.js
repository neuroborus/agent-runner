import assert from "node:assert/strict";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { preparePipelineMigration } from "../../../src/runner/migration.js";
import { candidateGatePassed } from "../src/gate-evidence.js";
import {
  assertInventoryChangeTransition,
  certifiedProviderEpisodes,
  certifiedSettlement,
  inventoryChangeCertificateFor,
} from "../src/inventory-change.js";
import { FINALIZATION_RECOVERY_INSTRUCTIONS } from "../src/prompts.js";
import { findingOverrideApplies } from "../src/replacement-findings.js";
import {
  migratePlanExecutionStateV14,
  planExecutionPipeline,
  runPlanExecution,
} from "../src/index.js";
import {
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  CLEAN_CONFIRM_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  REVIEW_SCHEMA,
} from "../src/schemas.js";
import {
  assertRun,
  inventoryChangeBindingDigest,
  normalizeCandidateReviewResult,
  normalizeCleanConfirmationResult,
  normalizeReviewResult,
} from "../src/workflow-contract.js";
import {
  ESTABLISHED,
  EXPANDED,
  SUBSTITUTED,
  checkAndFix,
  cleanConfirmation,
  compatibilityReady,
  createFixture,
  finalizationPassed,
  finalized,
  hash,
  implementationCompleted,
  implementationProductDecision,
  matchesSchemaSubset,
  recoveryFixture,
  rejected,
  resolution,
  reviewApproved,
  reviewFindings,
  reviewRejected,
  trustedValidationSnapshot,
} from "./support/index.js";

function insufficientEvidence() {
  const rejection = rejected();
  return {
    ...rejection,
    findings: [
      {
        ...rejection.findings[0],
        problem: "The reported check evidence does not demonstrate execution.",
        reason: "An unchanged inventory does not establish that checks ran.",
        suggestedAction:
          "Run the complete gate and return direct evidence without editing content.",
      },
    ],
    validationEvidence: ["The check evidence remains insufficient."],
  };
}

function calls(fixture, schema) {
  return Object.values(fixture.calls)
    .flat()
    .filter((request) => request.schema === schema);
}

function rejectionTransitions(fixture) {
  return fixture.transitions.filter(
    ({ options }) => options.activity?.kind === "evidence-rejected",
  );
}

// Injected receipts and scripted role responses exercise the durable gate.
for (const [mode, receipt] of [
  ["independent", "matching"],
  ["lazy", "matching"],
  ["lazy", "missing"],
  ["lazy", "mismatched"],
  ["lazy", "blocked"],
]) {
  test(`${mode} terminal gate handles a ${receipt} typed trusted receipt`, async (t) => {
    const trusted = trustedValidationSnapshot();
    const { alias, command, identity } = trusted.commands[0];
    const selection = JSON.stringify([{ alias, command, identity }], null, 2);
    const incorrectIdentity = "f".repeat(64);
    const reportedIdentity =
      receipt === "matching" ? incorrectIdentity : identity;
    const reserved = {
      checkId: "C2",
      command,
      status: "NOT_RUN",
      evidence: [`Reserved for Runner as ${alias} (${reportedIdentity}).`],
    };
    const requiredChecks = [
      ...finalizationPassed().requiredChecks,
      { id: reserved.checkId, command },
    ];
    const receiptEvidence = "The injected Runner check passed.";
    let executions = 0;
    const fixture = await recoveryFixture(t, {
      mode,
      requiredChecks,
      trustedValidation: trusted,
      modeSettings: { trustedChecks: [alias] },
      initialFinalization: {
        ...finalized(),
        requiredChecks,
        checks: [...finalized().checks, reserved],
      },
      replacements: [],
      rejections: [],
      onTrustedValidation(options) {
        executions++;
        assert.equal(options.commandIdentity, identity);
        return {
          ...options.bindings,
          status: receipt === "blocked" ? "BLOCKED" : "PASS",
          ...(receipt === "missing"
            ? {}
            : {
                commandIdentity:
                  receipt === "mismatched" ? incorrectIdentity : identity,
              }),
          exitCode: receipt === "blocked" ? null : 0,
          signal: null,
          timedOut: false,
          evidence: [
            receipt === "blocked"
              ? "The executor was unavailable."
              : receiptEvidence,
          ],
        };
      },
    });

    const run = await fixture.run({ mode, trustedChecks: [alias] });
    const state = run.pipelineState;
    const finalizations = calls(fixture, FINALIZATION_SCHEMA);
    const terminals = calls(
      fixture,
      mode === "lazy" ? CLEAN_CONFIRM_SCHEMA : REVIEW_SCHEMA,
    );
    assert.equal(executions, 1);
    assert.equal(finalizations.length, 1);
    assert.equal(rejectionTransitions(fixture).length, 0);
    assert.equal(state.finalizationRecovery.attempts, 0);
    assert.deepEqual(
      state.workReports.find(({ phase }) => phase === "FINALIZE").checks[1],
      reserved,
    );

    if (receipt !== "matching") {
      assert.equal(terminals.length, 0);
      assert.equal(state.finalizationResult, null);
      assert.equal(
        run.pause.reason,
        receipt === "blocked"
          ? "environment_blocked"
          : "finalization_transition_invalid",
      );
      assert.equal(run.pause.resumeState, "FINALIZE");
      assert.equal(state.completedCommits.length, 0);
      assert.ok(
        fixture.calls.worker.every(({ access }) => access !== "local-commit"),
      );
      return;
    }

    assert.equal(state.workflowState, "DONE");
    assert.equal(terminals.length, 1);
    assert.equal(state.completedCommits.length, 1);
    const evidence = state.finalizationResult;
    assert.deepEqual(evidence.checks[1], {
      checkId: "C2",
      command,
      status: "PASS",
      evidence: [receiptEvidence],
      executor: "runner",
      commandIdentity: identity,
      exitCode: 0,
      signal: null,
      timedOut: false,
    });
    const [finalization] = finalizations;
    for (const prompt of [finalization.prompt, finalization.recoveryPrompt]) {
      assert.match(prompt, /reserved NOT_RUN entry/u);
      assert.match(prompt, /selected alias/u);
      assert.match(prompt, /authoritative digest/u);
      assert.ok(prompt.includes(selection));
    }
    const [terminal] = terminals;
    const finalizationEvidence = JSON.stringify(evidence, null, 2);
    for (const prompt of [terminal.prompt, terminal.recoveryPrompt]) {
      assert.ok(
        prompt.includes(
          `Frozen Runner-trusted selection (exact commands and identities):\n${selection}`,
        ),
      );
      assert.ok(
        prompt.includes(
          `Candidate validation tuple and finalization evidence:\n${finalizationEvidence}`,
        ),
      );
      assert.ok(prompt.includes(reserved.evidence[0]));
      assert.match(prompt, /exact check ID/u);
      assert.match(prompt, /executor: "runner"/u);
      assert.match(prompt, /typed commandIdentity/u);
      assert.match(prompt, /unavailable receipts/u);
      assert.match(prompt, /typo[^.]*reservation prose/u);
    }
  });
}

for (const mode of ["independent", "lazy", "combined"]) {
  test(`${mode} recovers inventory order while Runner executes after Worker return`, async (t) => {
    const trusted = trustedValidationSnapshot();
    const command = trusted.commands[0];
    const first = { id: "C1", command: "node scripts/first-check.js" };
    const reserved = { id: "C2", command: command.command };
    const last = { id: "C3", command: "node scripts/final-check.js" };
    const extra = { id: "C4", command: "node scripts/supplemental-check.js" };
    const established = [first, reserved, last];
    const amended = [first, reserved, extra, last];
    const result = (requiredChecks) => ({
      ...finalized(),
      requiredChecks,
      checks: requiredChecks.map(({ id, command: text }) => ({
        checkId: id,
        command: text,
        status: text === command.command ? "NOT_RUN" : "PASS",
        evidence: [
          text === command.command
            ? "Reserved for Runner execution."
            : "Controlled agent check passed.",
        ],
      })),
    });
    const rejection = rejected();
    rejection.findings[0] = {
      ...rejection.findings[0],
      problem: "The supplement follows the final check in the inventory.",
      reason: "Passing checks do not satisfy the declared inventory ordering.",
      suggestedAction:
        "Rerun finalization with the supplement before the final inventory entry; preserve execution ownership and content.",
    };
    rejection.validationEvidence = [
      "The declared inventory violates project ordering.",
    ];
    const events = [];
    const executions = [];
    const fixture = await recoveryFixture(t, {
      mode,
      requiredChecks: established,
      trustedValidation: trusted,
      modeSettings: { trustedChecks: [command.alias] },
      initialFinalization: result([...established, extra]),
      replacements: [result(amended)],
      rejections: [rejection],
      acceptance:
        mode === "lazy"
          ? cleanConfirmation("ACCEPTED")
          : reviewApproved("ACCEPTED"),
      onTrustedValidation(options) {
        assert.equal(events.at(-1), "worker-return");
        events.push("runner-execution");
        assert.deepEqual(options.snapshot, trusted);
        assert.equal(options.commandIdentity, command.identity);
        executions.push(options);
        return {
          ...options.bindings,
          status: "PASS",
          commandIdentity: options.commandIdentity,
          exitCode: 0,
          signal: null,
          timedOut: false,
          evidence: ["Controlled Runner check passed after Worker return."],
        };
      },
      async prepareProject(path) {
        await mkdir(join(path, "docs"));
        await writeFile(join(path, "package.json"), "{}\n");
        await writeFile(
          join(path, "docs/OPERATOR_GUIDE.md"),
          "Declare first-check first and final-check last in inventory and ordered evidence. Worker reports reserved checks NOT_RUN; Runner executes them after Worker return.\n",
        );
        await writeFile(
          join(path, ".agents/skills/finalization/SKILL.md"),
          "# Finalization\n\nRead mandatory repository reference docs/OPERATOR_GUIDE.md for the procedure.\n",
        );
      },
    });
    const workerRun = fixture.runtime.adapters.worker.run;
    fixture.runtime.adapters.worker.run = async (request) => {
      const response = await workerRun(request);
      if (request.schema === FINALIZATION_SCHEMA) {
        assert.equal(response.structured.checks[1].status, "NOT_RUN");
        events.push("worker-return");
      }
      return response;
    };
    // Scripted outcomes prove composition and ownership, not model compliance
    // or real check execution.
    const completed = await fixture.run({
      mode,
      trustedChecks: [command.alias],
    });
    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.deepEqual(events, [
      "worker-return",
      "runner-execution",
      "worker-return",
      "runner-execution",
    ]);
    const terminals = calls(
      fixture,
      mode === "lazy" ? CLEAN_CONFIRM_SCHEMA : REVIEW_SCHEMA,
    );
    const finalizations = calls(fixture, FINALIZATION_SCHEMA);
    assert.equal(terminals.length, 2);
    assert.equal(finalizations.length, 2);
    assert.ok(
      finalizations.every((request) => fixture.calls.worker.includes(request)),
    );
    assert.ok(
      terminals.every((request) =>
        fixture.calls[mode === "lazy" ? "worker" : "reviewer"].includes(
          request,
        ),
      ),
    );
    for (const request of [...finalizations, ...terminals]) {
      for (const prompt of [request.prompt, request.recoveryPrompt]) {
        assert.match(prompt, /declared inventory and ordered evidence/u);
        assert.match(prompt, /array order proves no execution sequence/u);
        assert.match(
          prompt,
          /separately explicit physical sequencing requirement remains binding/u,
        );
        assert.match(prompt, /Runner's serial executor is the only exception/u);
        assert.match(
          prompt,
          /such as an agent-owned check required after a Runner-trusted one, use the existing blocking outcome/u,
        );
      }
    }
    const rejectedState = rejectionTransitions(fixture)[0].patch.pipelineState;
    assert.deepEqual(
      completed.counters,
      rejectionTransitions(fixture)[0].patch.counters,
    );
    assert.equal(
      calls(fixture, CANDIDATE_REVIEW_SCHEMA).length,
      mode === "lazy" ? 0 : 1,
    );
    assert.equal(
      calls(fixture, CANDIDATE_CLEAN_CONFIRM_SCHEMA).length,
      mode === "independent" ? 0 : 1,
    );
    assert.equal(
      calls(fixture, CHECK_AND_FIX_SCHEMA).length,
      mode === "independent" ? 0 : 1,
    );
    const state = completed.pipelineState;
    const evidence = state.finalizationResult;
    assert.equal(
      state.finalizedFingerprint,
      rejectedState.finalizationRecovery.feedback.contentFingerprint,
    );
    assert.deepEqual(state.requiredChecks, amended);
    assert.deepEqual(
      state.workerValidation.requiredChecks.map(({ id, command }) => ({
        id,
        command,
      })),
      established,
    );
    assert.deepEqual(
      evidence.checks.map(({ checkId, command }) => ({ id: checkId, command })),
      amended,
    );
    assert.deepEqual(
      evidence.checks.map(({ executor }) => executor),
      ["agent", "runner", "agent", "agent"],
    );
    assert.ok(evidence.checks.every(({ status }) => status === "PASS"));
    assert.equal(evidence.checks[1].commandIdentity, command.identity);
    assert.deepEqual(evidence.checks[1].evidence, [
      "Controlled Runner check passed after Worker return.",
    ]);
    assert.deepEqual(evidence.checks.at(-1).evidence, [
      "Controlled agent check passed.",
    ]);
    assert.equal(executions.length, 2);
    for (const execution of executions) {
      assert.deepEqual(execution.bindings, {
        contentFingerprint: evidence.fingerprint,
        validationInfrastructureFingerprint:
          evidence.validationInfrastructureFingerprint,
        commandFingerprint: evidence.trustedCommandFingerprint,
        configurationFingerprint: evidence.trustedConfigurationFingerprint,
      });
    }
    assert.equal(state.reviewResult.validationChange, "ACCEPTED");
    for (const change of [
      (candidate) => {
        candidate.finalizationResult.checks.at(-1).executor = "runner";
      },
      (candidate) => {
        candidate.finalizationResult.checks[1].commandIdentity = "f".repeat(64);
      },
      (candidate) => {
        candidate.finalizationResult.fingerprint = "f".repeat(64);
      },
    ]) {
      const stale = structuredClone(completed);
      change(stale.pipelineState);
      assert.throws(() => planExecutionPipeline.workflow.validateRun(stale));
    }
  });
}

for (const mode of ["independent", "lazy"]) {
  test(`${mode} corrects the exact no-edit infrastructure rejection without candidate or code-fix cycles`, async (t) => {
    const fixture = await recoveryFixture(t, { mode });
    const result = await fixture.run();
    assert.equal(result.pipelineState.workflowState, "DONE");
    assert.deepEqual(
      result.pipelineState.validationInfrastructure,
      ESTABLISHED,
    );
    assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 2);
    for (const request of [
      ...calls(fixture, FINALIZATION_SCHEMA),
      ...calls(fixture, mode === "lazy" ? CLEAN_CONFIRM_SCHEMA : REVIEW_SCHEMA),
    ]) {
      for (const prompt of [request.prompt, request.recoveryPrompt]) {
        assert.match(prompt, /Runner owns persisted finalization properties/u);
        assert.match(
          prompt,
          /SHA256\(JSON\.stringify\(\{infrastructure, finalizationFile\}\)\)/u,
        );
        assert.match(prompt, /"finalizationGuidance":/u);
        assert.match(
          prompt,
          /Reject actual mismatches and insufficient evidence/u,
        );
      }
    }
    assert.equal(
      calls(
        fixture,
        mode === "lazy"
          ? CANDIDATE_CLEAN_CONFIRM_SCHEMA
          : CANDIDATE_REVIEW_SCHEMA,
      ).length,
      1,
    );
    assert.equal(
      calls(fixture, CHECK_AND_FIX_SCHEMA).length,
      mode === "lazy" ? 1 : 0,
    );
    const rejection = rejectionTransitions(fixture)[0].patch;
    assert.equal(rejection.pipelineState.finalizationResult, null);
    assert.equal(rejection.pipelineState.workflowState, "FINALIZE");
    assert.deepEqual(result.counters, rejection.counters);
    assert.equal(
      calls(fixture, mode === "lazy" ? CLEAN_CONFIRM_SCHEMA : REVIEW_SCHEMA)
        .length,
      2,
    );
    assert.ok(
      calls(
        fixture,
        mode === "lazy" ? CLEAN_CONFIRM_SCHEMA : REVIEW_SCHEMA,
      ).every(({ access }) => access === "read-only"),
    );
    assert.match(
      calls(fixture, FINALIZATION_SCHEMA)[1].prompt,
      /no repository edit is required/u,
    );
    for (const { prompt, recoveryPrompt } of calls(
      fixture,
      FINALIZATION_SCHEMA,
    )) {
      for (const text of [prompt, recoveryPrompt]) {
        const tuple = JSON.parse(
          /Established validation tuple:\n(\{[\s\S]*?\n\})/u.exec(text)?.[1],
        );
        assert.deepEqual(
          tuple.requiredChecks,
          rejection.pipelineState.requiredChecks,
        );
        assert.deepEqual(tuple.validationInfrastructure, ESTABLISHED);
      }
    }
    assert.equal(
      result.pipelineState.finalizedFingerprint,
      result.pipelineState.reviewedFingerprint,
    );
    if (mode === "lazy") {
      assert.equal(fixture.calls.reviewer.length, 0);
      assert.equal(fixture.calls.arbiter.length, 0);
    }
  });

  test(`${mode} invalidates mixed evidence immediately and routes only content findings to repair`, async (t) => {
    const fixture = await recoveryFixture(t, {
      mode,
      rejections: [rejected({ mixed: true })],
      work:
        mode === "lazy"
          ? [checkAndFix()]
          : [resolution({ id: "R9", decision: "FIX" })],
    });
    const result = await fixture.run();
    assert.equal(result.pipelineState.workflowState, "DONE");
    const { pipelineState } = rejectionTransitions(fixture)[0].patch;
    assert.equal(pipelineState.finalizationResult, null);
    assert.deepEqual(
      pipelineState.findings.map(({ id }) => id),
      ["R9"],
    );
    assert.equal(
      pipelineState.workflowState,
      mode === "lazy" ? "CHECK_AND_FIX" : "RESOLVE_FINDINGS",
    );
    assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 2);
    assert.equal(
      calls(
        fixture,
        mode === "lazy"
          ? CANDIDATE_CLEAN_CONFIRM_SCHEMA
          : CANDIDATE_REVIEW_SCHEMA,
      ).length,
      2,
    );
  });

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

  test(`${mode} bounds repeated evidence rejection even when validation inventories stay unchanged`, async (t) => {
    const rejection = insufficientEvidence();
    const fixture = await recoveryFixture(t, {
      mode,
      initialFinalization: finalized(),
      replacements: [finalized(), finalized(), finalized()],
      rejections: [rejection, rejection, rejection],
    });
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "finalization_evidence_rejected");
    assert.equal(paused.pause.resumeState, "FINALIZE");
    assert.equal(paused.pipelineState.finalizationRecovery.attempts, 2);
    assert.equal(paused.pipelineState.finalizationResult, null);
    assert.equal(paused.pipelineState.pendingCommit, null);
    assert.deepEqual(
      paused.counters,
      rejectionTransitions(fixture)[0].patch.counters,
    );
    assert.equal(
      fixture.transitions.filter(
        ({ options }) => options.activity?.kind === "confirmation-correction",
      ).length,
      0,
    );
    const completed = await fixture.run({}, null);
    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(
      completed.pipelineState.finalizationResult.validationChanged,
      false,
    );
    assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 4);
    assert.equal(
      calls(fixture, CHECK_AND_FIX_SCHEMA).length,
      mode === "lazy" ? 1 : 0,
    );
  });
}

const SEQUENCE_RULES = [
  /Never make an evidence-only rejection solely for missing timing telemetry/u,
  /insufficient to show that a mandatory explicit sequencing requirement was met, but does not prove it violated, the requirement stays binding: never approve it/u,
  /keeps the ordinary-finding route to VALIDATION_POLICY_BLOCKED, never an evidence-only rejection/u,
];

// Agent-owned C1 must physically precede agent-owned C3; Runner owns C2.
async function sequenceFixture(t, { evidence, rejections, work, acceptance }) {
  const trusted = trustedValidationSnapshot();
  const requiredChecks = [
    { id: "C1", command: "node scripts/first-check.js" },
    { id: "C2", command: trusted.commands[0].command },
    { id: "C3", command: "node scripts/final-check.js" },
  ];
  const result = {
    ...finalized(),
    requiredChecks,
    checks: requiredChecks.map(({ id, command }) => ({
      checkId: id,
      command,
      status: id === "C2" ? "NOT_RUN" : "PASS",
      evidence: [id === "C2" ? "Reserved for Runner execution." : evidence[id]],
    })),
  };
  let executions = 0;
  const fixture = await recoveryFixture(t, {
    mode: "independent",
    requiredChecks,
    trustedValidation: trusted,
    modeSettings: { trustedChecks: [trusted.commands[0].alias] },
    initialFinalization: result,
    replacements: rejections.slice(1).map(() => result),
    rejections,
    work,
    acceptance,
    onTrustedValidation(options) {
      executions++;
      return {
        ...options.bindings,
        status: "PASS",
        commandIdentity: options.commandIdentity,
        exitCode: 0,
        signal: null,
        timedOut: false,
        evidence: ["Controlled Runner check passed after Worker return."],
      };
    },
    async prepareProject(path) {
      await mkdir(join(path, "docs"));
      await writeFile(join(path, "docs/OPERATOR_GUIDE.md"), "Guidance.\n");
      await writeFile(
        join(path, ".agents/skills/finalization/SKILL.md"),
        "# Finalization\n\nRun C1 physically before C3.\n",
      );
      await writeFile(
        join(path, "task/task.md"),
        "Implement the requested behavior. Running C3 before C1 makes the run ineligible for acceptance; no later check can correct it.\n",
      );
    },
  });
  const paused = await fixture.run({
    trustedChecks: [trusted.commands[0].alias],
  });
  const terminals = calls(fixture, REVIEW_SCHEMA);
  assert.ok(terminals.length > 0);
  for (const request of terminals)
    for (const prompt of [request.prompt, request.recoveryPrompt])
      for (const rule of SEQUENCE_RULES) assert.match(prompt, rule);
  assert.equal(paused.pipelineState.completedCommits.length, 0);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    0,
  );
  return { executions: () => executions, fixture, paused };
}

// Scripted outcomes prove delivery and the existing stop routing, not model
// compliance.
test("independent unknown mandatory sequence is never approved and stops after bounded evidence rejection", async (t) => {
  const rejection = insufficientEvidence();
  rejection.findings[0] = {
    ...rejection.findings[0],
    problem: "Persisted evidence does not show that C1 ran before C3.",
    reason:
      "The finalization guidance requires C1 before C3; the order is unknown, not proven violated.",
    suggestedAction:
      "Rerun complete finalization with direct evidence of the required C1-before-C3 order.",
  };
  rejection.validationEvidence = [
    "The required C1-before-C3 order is unproven.",
  ];
  const { executions, fixture, paused } = await sequenceFixture(t, {
    evidence: { C1: "The check passed.", C3: "The check passed." },
    rejections: [rejection, rejection, rejection],
    work: [],
  });
  assert.equal(paused.pause.reason, "finalization_evidence_rejected");
  assert.equal(paused.pause.resumeState, "FINALIZE");
  assert.equal(paused.pipelineState.finalizationRecovery.attempts, 2);
  assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 3);
  assert.equal(executions(), 3);
  assert.equal(rejectionTransitions(fixture).length, 3);
  assert.deepEqual(planExecutionPipeline.projections.pause(paused).evidence, [
    "Finalization evidence finding R1 remains unresolved.",
  ]);
  assert.deepEqual(planExecutionPipeline.projections.status(paused).findings, [
    { id: "R1", summary: rejection.findings[0].problem },
  ]);
});

test("independent proven uncorrectable sequence violation keeps the policy stop", async (t) => {
  const finding = reviewFindings("R1");
  finding.findings[0] = {
    ...finding.findings[0],
    file: ".agents/skills/finalization/SKILL.md",
    problem: "The retained report proves C3 ran before C1.",
    reason:
      "The task makes that order irrecoverable; no corrective disposition is permitted.",
    suggestedAction:
      "Return VALIDATION_POLICY_BLOCKED with its three evidence entries.",
  };
  const policyStop = {
    status: "VALIDATION_POLICY_BLOCKED",
    decisions: [],
    reason: "The frozen task makes the proven execution order irrecoverable.",
    question: "",
    options: [],
    whyBlocked: "",
    evidence: [
      "The retained FINALIZE report discloses that C3 ran before C1.",
      "Task: running C3 before C1 makes the run ineligible for acceptance.",
      "The task states that no later check can correct that order.",
    ],
  };
  const { executions, fixture, paused } = await sequenceFixture(t, {
    evidence: {
      C1: "The check passed after C3 had already run.",
      C3: "The check passed before C1 ran.",
    },
    rejections: [],
    work: [policyStop],
    acceptance: finding,
  });
  assert.equal(paused.pause.reason, "validation_policy_blocked");
  assert.equal(paused.pause.checkpoint, "RESOLVE_FINDINGS");
  assert.equal(rejectionTransitions(fixture).length, 0);
  assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 1);
  assert.equal(executions(), 1);
  assert.equal(fixture.calls.worker.at(-1).schema, FINDING_RESOLUTION_SCHEMA);
  assert.deepEqual(
    planExecutionPipeline.projections.pause(paused).evidence,
    policyStop.evidence,
  );
});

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

test("semantic pending attempt reconstructs after interruption without a native session", async (t) => {
  const stop = new Error("simulated process loss");
  let stopped = false;
  let interrupted = false;
  const fixture = await recoveryFixture(t, {
    onRoleRun(role, request) {
      if (
        request.schema === FINALIZATION_SCHEMA &&
        request.prompt.includes("Accepted evidence findings:") &&
        !interrupted
      ) {
        interrupted = true;
        stopped = true;
        throw stop;
      }
    },
  });
  const finish = fixture.runtime.finishAgentTurn;
  const transition = fixture.runtime.transition;
  fixture.runtime.finishAgentTurn = (turn) => {
    if (stopped) throw stop;
    return finish(turn);
  };
  fixture.runtime.transition = (patch, options) => {
    if (stopped) throw stop;
    return transition(patch, options);
  };
  await assert.rejects(fixture.run(), (error) => error === stop);
  assert.equal(
    fixture.currentRun.pipelineState.finalizationRecovery.attempts,
    1,
  );
  assert.equal(
    fixture.currentRun.pipelineState.finalizationRecovery.pending,
    true,
  );
  stopped = false;
  const completed = await fixture.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.transitions.filter(
      ({ options }) => options.activity?.kind === "evidence-retry",
    ).length,
    1,
  );
  const reconstructed = calls(fixture, FINALIZATION_SCHEMA).at(-1);
  for (const prompt of [reconstructed.prompt, reconstructed.recoveryPrompt]) {
    assert.match(prompt, /project-defined first, final and relative-order/u);
    assert.match(prompt, /Additions are not automatically appended/u);
    assert.match(prompt, /Runner owns persisted finalization properties/u);
    assert.match(
      prompt,
      /SHA256\(JSON\.stringify\(\{infrastructure, finalizationFile\}\)\)/u,
    );
    assert.match(prompt, /"finalizationGuidance":/u);
  }
});

for (const mode of ["independent", "lazy"]) {
  test(`${mode} operator stop retires pending recovery after adopting partial finalization content`, async (t) => {
    const stop = new Error("simulated process loss");
    let stopped = false;
    let finalizations = 0;
    const fixture = await recoveryFixture(t, {
      mode,
      work: mode === "lazy" ? [checkAndFix()] : [],
      async onRoleRun(_role, request) {
        if (request.schema !== FINALIZATION_SCHEMA) return;
        finalizations += 1;
        if (finalizations === 1) return;
        const run = fixture.currentRun;
        assertRun(run);
        assert.deepEqual(run.activeTurn, { role: "worker", phase: "finalize" });
        assert.equal(run.pipelineState.workflowState, "FINALIZE");
        assert.equal(
          run.pipelineState.finalizationRecovery.attempts,
          finalizations - 1,
        );
        assert.equal(run.pipelineState.finalizationRecovery.pending, true);
        assert.equal(run.pipelineState.finalizationRecovery.required, true);
        assert.notEqual(run.pipelineState.candidateReviewedFingerprint, null);
        if (finalizations === 2) {
          assert.notEqual(
            run.pipelineState.finalizationRecovery.feedback,
            null,
          );
          await writeFile(
            join(request.cwd, "partial.txt"),
            "Partial finalization.\n",
          );
        } else {
          assert.equal(finalizations, 3);
          assert.equal(run.pipelineState.finalizationRecovery.feedback, null);
          assert.equal(rejectionTransitions(fixture).length, 1);
          assert.equal(
            fixture.transitions.filter(
              ({ options }) => options.activity?.kind === "evidence-retry",
            ).length,
            2,
          );
        }
        stopped = true;
        throw stop;
      },
      onCommitRun() {
        assert.fail("Recovery must not invoke a commit effect.");
      },
    });
    const finish = fixture.runtime.finishAgentTurn;
    const transition = fixture.runtime.transition;
    fixture.runtime.finishAgentTurn = (turn) => {
      if (stopped) throw stop;
      return finish(turn);
    };
    fixture.runtime.transition = (patch, options) => {
      if (stopped) throw stop;
      return transition(patch, options);
    };
    await assert.rejects(fixture.run(), (error) => error === stop);
    const interrupted = fixture.currentRun;
    assertRun(interrupted);
    const expectedBaseline = await fixture.runtime.git.snapshot({
      allowedPaths: interrupted.pipelineState.repositoryBaseline.allowedPaths,
    });
    assert.notEqual(
      expectedBaseline.contentFingerprint,
      interrupted.pipelineState.repositoryBaseline.contentFingerprint,
    );
    for (const field of [
      "head",
      "branch",
      "detached",
      "refsFingerprint",
      "indexFingerprint",
      "remoteConfigurationFingerprint",
      "identityFingerprint",
    ]) {
      assert.equal(
        expectedBaseline[field],
        interrupted.pipelineState.repositoryBaseline[field],
        field,
      );
    }
    const roleCalls = Object.values(fixture.calls).map(
      (requests) => requests.length,
    );
    const contextCalls = fixture.contextCalls.length;
    const applicabilityCalls = fixture.applicabilityCalls.length;
    stopped = false;
    const reconciled = await runPlanExecution({
      run: interrupted,
      runtime: fixture.runtime,
      operatorStop: true,
    });
    assertRun(reconciled);
    const state = reconciled.pipelineState;
    assert.equal(
      state.workflowState,
      mode === "independent" ? "REVIEW" : "CHECK_AND_FIX",
    );
    assert.equal(
      await readFile(join(fixture.projectPath, "partial.txt"), "utf8"),
      "Partial finalization.\n",
    );
    assert.deepEqual(state.repositoryBaseline, expectedBaseline);
    assert.equal(reconciled.activeTurn, null);
    for (const field of [
      "candidateReviewResult",
      "candidateReviewedFingerprint",
      "candidateConfirmationFingerprint",
      "finalizationResult",
      "finalizedFingerprint",
      "reviewResult",
      "reviewedFingerprint",
      "cleanConfirmationFingerprint",
      "pendingCommit",
    ])
      assert.equal(state[field], null, field);
    assert.deepEqual(state.finalizationRecovery, {
      attempts: 1,
      additionalAttempts: 0,
      required: true,
      pending: false,
      feedback: null,
    });
    assert.deepEqual(reconciled.counters, interrupted.counters);
    for (const field of [
      "completedCommits",
      "correctionHistory",
      "sameFindingRounds",
      "pendingCorrection",
      "availabilityCorrectionCharged",
    ])
      assert.deepEqual(state[field], interrupted.pipelineState[field], field);
    assert.deepEqual(
      await fixture.runtime.git.snapshot({
        allowedPaths: expectedBaseline.allowedPaths,
      }),
      expectedBaseline,
    );
    const repeated = await runPlanExecution({
      run: reconciled,
      runtime: fixture.runtime,
      operatorStop: true,
    });
    assertRun(repeated);
    assert.deepEqual(repeated, reconciled);
    assert.deepEqual(
      Object.values(fixture.calls).map((requests) => requests.length),
      roleCalls,
    );
    assert.equal(fixture.contextCalls.length, contextCalls);
    assert.equal(fixture.applicabilityCalls.length, applicabilityCalls);
    await assert.rejects(fixture.run(), (error) => error === stop);
    assert.equal(finalizations, 3);
    assert.equal(
      calls(
        fixture,
        mode === "independent"
          ? CANDIDATE_REVIEW_SCHEMA
          : CANDIDATE_CLEAN_CONFIRM_SCHEMA,
      ).length,
      2,
    );
    assert.equal(fixture.currentRun.pipelineState.pendingCommit, null);
    assert.deepEqual(fixture.currentRun.counters, {
      ...interrupted.counters,
      fixRounds: interrupted.counters.fixRounds + (mode === "lazy" ? 1 : 0),
    });
    assert.equal(
      Object.values(fixture.calls)
        .flat()
        .some(({ access }) => access === "local-commit"),
      false,
    );
  });
}

test("recovery rejects omitted checks and substituted infrastructure through the separate malformed-output correction", async (t) => {
  const command = "node --check source.js";
  const resultFor = (validationInfrastructure, command) => ({
    ...finalized(validationInfrastructure),
    requiredChecks: [{ id: "C1", command }],
    checks: [
      {
        checkId: "C1",
        command,
        status: "PASS",
        evidence: ["The focused syntax check exited 0."],
      },
    ],
  });
  const corrected = resultFor(ESTABLISHED, command);
  const fixture = await recoveryFixture(t, {
    requiredChecks: corrected.requiredChecks,
    initialFinalization: resultFor(SUBSTITUTED, command),
    replacements: [
      resultFor(SUBSTITUTED, "node --check ./source.js"),
      corrected,
    ],
  });
  const result = await fixture.run();
  assert.equal(result.pipelineState.workflowState, "DONE");
  const finalizations = calls(fixture, FINALIZATION_SCHEMA);
  assert.equal(finalizations.length, 3);
  assert.equal(finalizations[1].access, "workspace-write");
  assert.ok(
    finalizations[1].prompt.includes(FINALIZATION_RECOVERY_INSTRUCTIONS),
  );
  assert.equal(finalizations[2].access, "read-only");
  for (const prompt of [
    finalizations[2].prompt,
    finalizations[2].recoveryPrompt,
  ]) {
    assert.match(
      prompt,
      /preserve every established check ID, exact command and obligation, and keep project-defined first, final and relative-order constraints/u,
    );
    assert.match(
      prompt,
      /Accepted evidence findings \(reference only\):\n.*Finalization omitted or substituted established infrastructure/u,
    );
    assert.doesNotMatch(
      prompt,
      /Run the complete project finalization procedure again and return fresh evidence|preserving ordinary finalization permissions/u,
    );
    assert.match(prompt, /preserves-established-checks/u);
    assert.match(prompt, /preserves-established-infrastructure/u);
  }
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

test("unchanged-inventory rejection honors only a complete exact terminal override", async (t) => {
  const fixture = await recoveryFixture(t, {
    mode: "independent",
    initialFinalization: finalized(),
    rejections: [insufficientEvidence()],
    onTransition(run) {
      if (run.pipelineState.workflowState === "CONFIRM") {
        run.pipelineState = {
          ...run.pipelineState,
          findingOverrides: [
            {
              findingId: "R1",
              fingerprint: run.pipelineState.finalizedFingerprint,
              findingFingerprint: hash(
                JSON.stringify(insufficientEvidence().findings[0]),
              ),
            },
          ],
        };
      }
    },
  });
  const completed = await fixture.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(
    completed.pipelineState.finalizationResult.validationChanged,
    false,
  );
  assert.equal(
    completed.pipelineState.reviewResult.validationChange,
    "REJECTED",
  );
  assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 1);
  assert.equal(rejectionTransitions(fixture).length, 0);
  assert.throws(() =>
    assertRun({
      ...completed,
      pipelineState: { ...completed.pipelineState, findingOverrides: [] },
    }),
  );

  const { pipelineState } = completed;
  const { findingReview, ...reviewResult } = pipelineState.reviewResult;
  const predecessor = {
    ...completed,
    pipelineStateVersion: 49,
    pipelineState: {
      ...pipelineState,
      reviewResult,
      previousFindings: findingReview.findings,
      findingOverrides: pipelineState.findingOverrides.map(
        ({ findingId, fingerprint }) => ({ findingId, fingerprint }),
      ),
    },
  };
  const migrated = preparePipelineMigration(predecessor, planExecutionPipeline);
  const activity = { actor: "runner", phase: "runtime", kind: "migrated" };
  assert.doesNotThrow(() =>
    planExecutionPipeline.assertProposedTransition(
      predecessor,
      migrated,
      activity,
    ),
  );
  const fabricated = {
    ...migrated,
    pipelineState: {
      ...migrated.pipelineState,
      reviewResult: { ...reviewResult, findingReview },
    },
  };
  assert.throws(
    () =>
      planExecutionPipeline.assertProposedTransition(
        predecessor,
        fabricated,
        activity,
      ),
    /Legacy terminal finding evidence requires its saved predecessor/u,
  );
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

test("infrastructure scope drift discards stale feedback without losing a pending attempt", async (t) => {
  let drifted = false;
  const fixture = await recoveryFixture(t);
  const fingerprint = fixture.runtime.git.validationInfrastructureFingerprint;
  fixture.runtime.git.validationInfrastructureFingerprint = async (options) => {
    const value = await fingerprint(options);
    if (
      fixture.currentRun.pipelineState.finalizationRecovery.required &&
      options.paths.includes("package.json") &&
      !drifted
    ) {
      drifted = true;
      return "d".repeat(64);
    }
    return value;
  };
  const result = await fixture.run();
  assert.equal(drifted, true);
  assert.equal(result.pipelineState.workflowState, "DONE");
  const reservation = fixture.transitions.find(
    ({ options }) => options.activity?.kind === "evidence-retry",
  );
  assert.equal(
    reservation.patch.pipelineState.finalizationRecovery.feedback,
    null,
  );
  assert.equal(
    reservation.patch.pipelineState.finalizationRecovery.attempts,
    1,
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

test("a product decision retires the pending recovery attempt before implementation resumes", async (t) => {
  for (const mode of ["independent", "lazy"]) {
    await t.test(mode, async (t) => {
      const fixture = await recoveryFixture(t, {
        mode,
        work: mode === "lazy" ? [cleanConfirmation()] : [],
        replacements: [
          {
            ...finalized(),
            ...implementationProductDecision(),
            skillPath: "",
            requiredChecks: [],
            validationInfrastructure: [],
            checks: [],
          },
          compatibilityReady(),
          implementationCompleted(),
          ...(mode === "lazy" ? [checkAndFix(), cleanConfirmation()] : []),
          finalized(),
        ],
      });
      const paused = await fixture.run();
      assert.equal(paused.pause.reason, "product_decision_required");
      assert.equal(paused.pipelineState.finalizationRecovery.attempts, 1);
      fixture.writeClarification(`${fixture.readClarification()}Behavior A.\n`);

      const completed = await fixture.run();
      assert.equal(completed.pipelineState.workflowState, "DONE");
      assert.equal(paused.pipelineState.finalizationRecovery.pending, false);
      assert.equal(paused.pipelineState.finalizationRecovery.feedback, null);
      const reservations = fixture.transitions.filter(
        ({ options }) => options.activity?.kind === "evidence-retry",
      );
      assert.equal(reservations.length, 2);
      assert.equal(
        reservations[1].patch.pipelineState.finalizationRecovery.attempts,
        2,
      );
      assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 3);
    });
  }
});

test("repeated malformed replacement fails closed without restoring rejected evidence", async (t) => {
  const invalid = { ...finalized(), checks: [] };
  const fixture = await recoveryFixture(t, {
    replacements: [invalid, invalid],
  });
  await assert.rejects(fixture.run(), {
    code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
  });
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(fixture.currentRun.pipelineState.finalizationResult, null);
  assert.equal(
    fixture.currentRun.pipelineState.finalizationRecovery.attempts,
    1,
  );
  assert.equal(fixture.currentRun.pipelineState.pendingCommit, null);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    0,
  );
});

test("replacement confirmation remains read-only and cannot commit after mutation", async (t) => {
  let confirmations = 0;
  const fixture = await recoveryFixture(t, {
    async onRoleRun(role, request) {
      if (request.schema === CLEAN_CONFIRM_SCHEMA && ++confirmations === 2) {
        await writeFile(
          join(request.cwd, "forbidden.txt"),
          "Read-only mutation.\n",
        );
      }
    },
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "read_only_agent_mutated_repository");
  assert.equal(paused.pipelineState.reviewedFingerprint, null);
  assert.equal(paused.pipelineState.pendingCommit, null);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    0,
  );
});

test("terminal provider failure remains terminal after retained cleanup is recovered", async (t) => {
  const failure = Object.assign(new Error("Ambiguous writable outcome"), {
    code: "ERR_CLAUDE_PROCESS_INTERRUPTED",
    executionResourceRetained: true,
    failure: { retry: "terminal" },
  });
  const fixture = await recoveryFixture(t, {
    initialFinalization: finalized(),
    replacements: [],
    rejections: [],
    onRoleRun(_role, request) {
      if (request.schema === FINALIZATION_SCHEMA) throw failure;
    },
  });
  await assert.rejects(fixture.run(), (error) => error === failure);
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(fixture.currentRun.pause.code, failure.code);
  assert.deepEqual(fixture.currentRun.activeTurn, {
    role: "worker",
    phase: "finalize",
  });
  assert.equal((await fixture.run()).pipelineState.workflowState, "FAILED");
  assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 1);
});

for (const code of [
  "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
]) {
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

// The Runner-recorded terminal Reviewer attempt of a captured certified run.
function withCertifiedAttempt(run, binding = false) {
  const certificate = run.pipelineState.inventoryChangeCertificate;
  return {
    ...run,
    observations: {
      ...run.observations,
      attempts: [
        ...(run.observations?.attempts ?? []),
        {
          id: certificate.attemptId,
          role: "reviewer",
          checkpoint: certificate.checkpoint,
          status: "completed",
          ...(binding
            ? {
                responseBinding: {
                  turnStartRevision: certificate.turnStartRevision,
                  attemptId: certificate.attemptId,
                  digest: inventoryChangeBindingDigest(certificate),
                },
              }
            : {}),
        },
      ],
    },
  };
}

function inventoryChange(request = {}) {
  const [check] = finalizationPassed().requiredChecks;
  return {
    ...reviewRejected("R1"),
    inventoryChangeRequest: [
      {
        findingId: "R1",
        checkId: check.id,
        command: check.command,
        disposition: "REMOVE",
        ...request,
      },
    ],
  };
}

for (const mode of ["independent", "combined"]) {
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

for (const [name, request] of [
  ["an unknown check", { checkId: "C9" }],
  ["a different command", { command: "node scripts/other-check.js" }],
  ["a finalization finding", {}],
]) {
  test(`a terminal inventory change request naming ${name} returns to read-only correction`, async (t) => {
    const reply = inventoryChange(request);
    if (name === "a finalization finding")
      reply.finalizationFindingIds = ["R1"];
    const fixture = await recoveryFixture(t, {
      mode: "independent",
      initialFinalization: finalized(),
      replacements: [],
      rejections: [reply],
      acceptance: reviewApproved(),
    });
    const completed = await fixture.run();
    const corrections = fixture.transitions.filter(
      ({ options }) =>
        options.publicActivity?.kind === "confirmation-correction" ||
        options.activity?.kind === "confirmation-correction",
    );

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(corrections.length, 1);
    assert.equal(calls(fixture, REVIEW_SCHEMA).length, 2);
    assert.ok(
      fixture.transitions.every(
        ({ options }) => options.kind !== "inventory-change-certified",
      ),
    );
    assert.deepEqual(
      completed.pipelineState.requiredChecks,
      finalizationPassed().requiredChecks,
    );
  });
}

test("inventory change reports append whole, deduplicate, or keep only a receipt", async (t) => {
  const reply = inventoryChange();
  let certified;
  const fixture = await recoveryFixture(t, {
    mode: "independent",
    initialFinalization: finalized(),
    replacements: [],
    rejections: [],
    acceptance: reply,
    onTransition(run, _patch, options) {
      if (options.kind === "inventory-change-certified")
        certified = withCertifiedAttempt(run);
    },
  });
  await fixture.run();
  const state = certified.pipelineState;
  const report = state.workReports.at(-1);
  const reports = state.workReports.slice(0, -1);
  const reportBytes = Buffer.byteLength(JSON.stringify(report));
  const { turnStartRevision, attemptId } = state.inventoryChangeCertificate;
  const identity = { turnStartRevision, attemptId };
  const retention = (workReports) =>
    inventoryChangeCertificateFor(
      {
        ...certified,
        pipelineState: {
          ...state,
          inventoryChangeCertificate: null,
          workReports,
        },
      },
      reply,
      identity,
    ).reportRetention;
  // Size one filler so the predecessor history plus separator and report fill
  // the byte limit exactly.
  const filler = (bytes) => {
    const base = { step: 1, phase: "IMPLEMENT", padding: "" };
    return {
      ...base,
      padding: "x".repeat(bytes - Buffer.byteLength(JSON.stringify(base))),
    };
  };
  const limit = 2 * 1024 * 1024;
  const exact = [filler(limit - reportBytes - 1 - 2)];
  assert.equal(
    Buffer.byteLength(JSON.stringify(exact)) + 1 + reportBytes,
    limit,
  );

  assert.equal(retention(reports), "appended");
  assert.equal(retention([...reports, report]), "duplicate");
  assert.equal(retention(exact), "appended");
  assert.equal(retention([filler(limit - reportBytes - 1 - 1)]), "receipt");
  assert.equal(
    retention(Array.from({ length: 256 }, () => filler(64))),
    "receipt",
  );
  assert.equal(
    retention(Array.from({ length: 255 }, () => filler(64))),
    "appended",
  );
});

test("certified inventory changes clear only bound recovery before exact settlement", async (t) => {
  const reply = inventoryChange();
  let certified;
  const fixture = await recoveryFixture(t, {
    mode: "independent",
    initialFinalization: finalized(),
    replacements: [],
    rejections: [],
    acceptance: reply,
    onTransition(run, _patch, options) {
      if (options.kind === "inventory-change-certified")
        certified = withCertifiedAttempt(run);
    },
  });
  await fixture.run();
  const { turnStartRevision, attemptId, checkpoint } =
    certified.pipelineState.inventoryChangeCertificate;
  assert.equal(checkpoint, "confirm:read-only:commit:1");
  // Both episode types of this checkpoint bind; an earlier checkpoint's
  // episode and another context's source-fork marker stay untouched.
  const availability = { role: "reviewer", attempt: 1, checkpoint };
  const inactivity = { role: "reviewer", attempt: 2, checkpoint };
  const unrelated = {
    role: "reviewer",
    attempt: 1,
    checkpoint: "review:read-only:commit:1",
  };
  const marker = { role: "reviewer", contextKey: "unrelated-context" };
  const before = {
    ...certified,
    availabilityRetry: availability,
    inactivityRecovery: inactivity,
    pipelineState: {
      ...certified.pipelineState,
      inventoryChangeCertificate: null,
      authenticationSourceForkRecovery: marker,
      workReports: certified.pipelineState.workReports.slice(0, -1),
    },
  };
  const certificate = inventoryChangeCertificateFor(before, reply, {
    turnStartRevision,
    attemptId,
    contextKey: "terminal-context",
  });
  assert.deepEqual(
    certificate.providerEpisodes.map(({ field }) => field),
    ["availabilityRetry", "inactivityRecovery"],
  );
  assert.equal(certificate.sourceForkContextKey, null);
  assert.deepEqual(
    inventoryChangeCertificateFor(
      { ...before, availabilityRetry: unrelated },
      reply,
      { turnStartRevision, attemptId },
    ).providerEpisodes.map(({ field }) => field),
    ["inactivityRecovery"],
  );
  const { report: _report, ...durable } = certificate;
  const pending = {
    ...before,
    pipelineState: {
      ...before.pipelineState,
      inventoryChangeCertificate: durable,
      workReports: certified.pipelineState.workReports,
    },
  };
  assert.deepEqual(certifiedProviderEpisodes(pending), [
    "availabilityRetry",
    "inactivityRecovery",
  ]);
  assert.equal(certifiedSettlement(pending), null);

  const first = { ...pending, availabilityRetry: null };
  assert.doesNotThrow(() => assertInventoryChangeTransition(pending, first));
  for (const invalid of [
    { ...pending, availabilityRetry: null, inactivityRecovery: null },
    { ...pending, inactivityRecovery: { ...inactivity, attempt: 3 } },
    {
      ...first,
      pipelineState: { ...first.pipelineState, currentStep: 2 },
    },
    { ...first, sessionLineage: { ...first.sessionLineage, extra: true } },
  ])
    assert.throws(
      () => assertInventoryChangeTransition(pending, invalid),
      /Certified recovery/u,
    );
  const reset = { ...first, inactivityRecovery: null };
  assert.doesNotThrow(() => assertInventoryChangeTransition(first, reset));

  const settlement = certifiedSettlement(reset);
  // The unrelated source-fork marker survives settlement.
  assert.deepEqual(
    settlement.pipelineState.authenticationSourceForkRecovery,
    marker,
  );
  const settled = {
    ...reset,
    activeTurn: null,
    pipelineState: settlement.pipelineState,
    pause: settlement.pause,
  };
  assert.doesNotThrow(() => assertInventoryChangeTransition(reset, settled));
  for (const invalid of [
    { ...settled, pause: { ...settled.pause, disposition: "REPLACE" } },
    {
      ...settled,
      pipelineState: {
        ...settled.pipelineState,
        authenticationSourceForkRecovery: null,
      },
    },
    { ...settled, sessionLineage: { ...settled.sessionLineage, extra: true } },
  ])
    assert.throws(
      () => assertInventoryChangeTransition(reset, invalid),
      /settlement is inconsistent/u,
    );
  assert.throws(
    () =>
      assertInventoryChangeTransition(settled, {
        ...settled,
        pause: null,
        pipelineState: { ...settled.pipelineState, workflowState: "CONFIRM" },
      }),
    /was altered/u,
  );
  assert.throws(
    () =>
      assertInventoryChangeTransition(settled, {
        ...settled,
        sessionLineage: { ...settled.sessionLineage, extra: true },
      }),
    /was altered/u,
  );
});

const MULTI_CHECKS = Object.freeze([
  Object.freeze({ id: "C1", command: "npm test" }),
  Object.freeze({ id: "C2", command: "node --check source.js" }),
  Object.freeze({ id: "C3", command: "node --check other.js" }),
]);

function multiCheckFinalization(order = [0, 1, 2]) {
  const requiredChecks = order.map((index) => MULTI_CHECKS[index]);
  return {
    ...finalized(),
    requiredChecks,
    checks: requiredChecks.map(({ id, command }) => ({
      checkId: id,
      command,
      status: "PASS",
      evidence: ["The fixture check completed."],
    })),
  };
}

function certifiedTransitions(fixture) {
  return fixture.transitions.filter(
    ({ options }) => options.kind === "inventory-change-certified",
  );
}

test("a multi-check inventory request binds its exact check independently of position", async (t) => {
  const reordered = multiCheckFinalization([2, 0, 1]);
  const request = { checkId: "C3", command: MULTI_CHECKS[2].command };
  for (const [name, acceptance, certifies] of [
    ["exact moved check", inventoryChange(request), true],
    [
      "mismatched pairing",
      inventoryChange({ ...request, command: MULTI_CHECKS[0].command }),
      false,
    ],
    ["permitted amendment alone", reviewApproved("ACCEPTED"), false],
  ]) {
    await t.test(name, async (t) => {
      const fixture = await recoveryFixture(t, {
        mode: "independent",
        requiredChecks: MULTI_CHECKS,
        initialFinalization: reordered,
        replacements: [],
        rejections: name === "mismatched pairing" ? [acceptance] : [],
        acceptance:
          name === "mismatched pairing"
            ? reviewApproved("ACCEPTED")
            : acceptance,
      });
      const result = await fixture.run();
      assert.equal(certifiedTransitions(fixture).length, certifies ? 1 : 0);
      if (certifies) {
        assert.deepEqual(result.pipelineState.requiredChecks, MULTI_CHECKS);
        assert.equal(result.pause.reason, "inventory_change_requested");
        assert.equal(result.pause.checkId, request.checkId);
      } else {
        assert.equal(result.pipelineState.workflowState, "DONE");
        assert.deepEqual(
          result.pipelineState.requiredChecks,
          reordered.requiredChecks,
        );
      }
    });
  }
});

test("a valid inventory change request outranks an existing override and a mixed evidence retry", async (t) => {
  await t.test("existing override", async (t) => {
    const reply = inventoryChange();
    const fixture = await recoveryFixture(t, {
      mode: "independent",
      initialFinalization: finalized(),
      replacements: [],
      rejections: [],
      acceptance: reply,
      onTransition(run) {
        if (
          run.pipelineState.workflowState === "CONFIRM" &&
          run.pipelineState.findingOverrides.length === 0
        )
          run.pipelineState = {
            ...run.pipelineState,
            findingOverrides: [
              {
                findingId: "R1",
                fingerprint: run.pipelineState.finalizedFingerprint,
                findingFingerprint: hash(JSON.stringify(reply.findings[0])),
              },
            ],
          };
      },
    });
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "inventory_change_requested");
    assert.equal(certifiedTransitions(fixture).length, 1);
    assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 1);
  });
  await t.test("mixed evidence retry", async (t) => {
    const reply = {
      ...inventoryChange(),
      findings: reviewRejected("R1", "R2").findings,
      finalizationFindingIds: ["R2"],
    };
    const fixture = await recoveryFixture(t, {
      mode: "independent",
      initialFinalization: finalized(),
      replacements: [],
      rejections: [],
      acceptance: reply,
    });
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "inventory_change_requested");
    assert.equal(rejectionTransitions(fixture).length, 0);
    assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 1);
    assert.equal(calls(fixture, FINDING_RESOLUTION_SCHEMA).length, 0);
  });
});

test("a permission-only reply keeps its ordinary evidence retry", async (t) => {
  await t.test("permission-only reply", async (t) => {
    // Prose asking for permission is not a typed request; the evidence
    // rejection keeps its ordinary FINALIZE retry.
    const permission = {
      ...insufficientEvidence(),
      validationEvidence: [
        "Check C1 could be removed if the operator permits that change.",
      ],
    };
    const fixture = await recoveryFixture(t, {
      mode: "independent",
      initialFinalization: finalized(),
      replacements: [finalized()],
      rejections: [permission],
      acceptance: reviewApproved(),
    });
    const completed = await fixture.run();
    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(certifiedTransitions(fixture).length, 0);
    assert.equal(rejectionTransitions(fixture).length, 1);
    assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 2);
  });
});

// The live certification event and its predecessor, with the Runner's
// completed-response binding on the terminal Reviewer attempt.
async function certificationPair(t, reply = inventoryChange()) {
  let certified;
  const fixture = await recoveryFixture(t, {
    mode: "independent",
    initialFinalization: finalized(),
    replacements: [],
    rejections: [],
    acceptance: reply,
    onTransition(run, _patch, options) {
      if (options.kind === "inventory-change-certified")
        certified = withCertifiedAttempt(run, true);
    },
  });
  await fixture.run();
  const certificate = certified.pipelineState.inventoryChangeCertificate;
  const previous = {
    ...certified,
    pipelineState: {
      ...certified.pipelineState,
      inventoryChangeCertificate: null,
      workReports: certified.pipelineState.workReports.slice(0, -1),
    },
  };
  return {
    previous,
    next: { ...previous, pipelineState: certified.pipelineState },
    certificate,
    turnStart: { previousRevision: certificate.turnStartRevision - 1 },
  };
}

test("response bindings belong only to the current terminal Reviewer turn", async (t) => {
  const { previous, next, certificate, turnStart } = await certificationPair(t);
  assert.doesNotThrow(() =>
    assertInventoryChangeTransition(previous, next, turnStart),
  );
  const attempt = previous.observations.attempts.at(-1);
  const { responseBinding, ...open } = attempt;
  const unbound = (fields) => ({
    ...previous,
    observations: {
      ...previous.observations,
      attempts: [
        ...previous.observations.attempts.slice(0, -1),
        { ...open, ...fields },
      ],
    },
  });
  const bound = (before) => ({
    ...before,
    observations: {
      ...before.observations,
      attempts: [
        ...before.observations.attempts.slice(0, -1),
        { ...before.observations.attempts.at(-1), responseBinding },
      ],
    },
  });
  // The completion itself records the binding only for this checkpoint.
  assert.doesNotThrow(() =>
    assertInventoryChangeTransition(unbound({}), bound(unbound({})), turnStart),
  );
  for (const [name, before, start] of [
    ["worker completion", unbound({ role: "worker" }), turnStart],
    [
      "candidate review checkpoint",
      unbound({ checkpoint: "review:read-only:commit:1" }),
      turnStart,
    ],
    ["missing turn start", unbound({}), null],
    [
      "later turn",
      unbound({}),
      { previousRevision: turnStart.previousRevision + 2 },
    ],
  ])
    assert.throws(
      () => assertInventoryChangeTransition(before, bound(before), start),
      /requires the active terminal Reviewer/u,
      name,
    );
  // A reply from an earlier turn cannot certify after a new turn starts.
  for (const start of [
    null,
    { previousRevision: certificate.attemptId },
    { previousRevision: turnStart.previousRevision + 1 },
  ])
    assert.throws(
      () => assertInventoryChangeTransition(previous, next, start),
      /certification is inconsistent/u,
    );
  const workerReply = unbound({ role: "worker", responseBinding });
  assert.throws(
    () =>
      assertInventoryChangeTransition(
        workerReply,
        { ...next, observations: workerReply.observations },
        turnStart,
      ),
    /certification is inconsistent/u,
  );
});

test("the journal rejects a substituted, resized or silently omitted certified report", async (t) => {
  const { previous, next, certificate, turnStart } = await certificationPair(t);
  const state = next.pipelineState;
  const report = state.workReports.at(-1);
  const withState = (pipelineState) => ({ ...next, pipelineState });
  const withReports = (workReports) => withState({ ...state, workReports });
  const withCertificate = (fields) =>
    withState({
      ...state,
      inventoryChangeCertificate: { ...certificate, ...fields },
    });
  for (const [name, invalid] of [
    [
      "substituted report",
      withReports([
        ...state.workReports.slice(0, -1),
        {
          ...report,
          findings: [{ ...report.findings[0], problem: "Substituted." }],
        },
      ]),
    ],
    [
      "reordered history",
      withReports([report, ...state.workReports.slice(0, -1)]),
    ],
    ["silent omission", withReports(state.workReports.slice(0, -1))],
    [
      "receipt for a fitting report",
      withState({
        ...state,
        workReports: state.workReports.slice(0, -1),
        inventoryChangeCertificate: {
          ...certificate,
          reportRetention: "receipt",
        },
      }),
    ],
    [
      "inflated length",
      withCertificate({ reportBytes: certificate.reportBytes + 1 }),
    ],
    ["substituted digest", withCertificate({ reportDigest: "f".repeat(64) })],
  ]) {
    assert.throws(
      () => assertInventoryChangeTransition(previous, invalid, turnStart),
      /certification (?:report )?is inconsistent|changed retained reports/u,
      name,
    );
    assert.throws(
      () =>
        planExecutionPipeline.assertProposedTransition(
          previous,
          invalid,
          {
            actor: "runner",
            phase: "confirmation",
            kind: "inventory-change-certified",
          },
          undefined,
          undefined,
          undefined,
          turnStart,
        ),
      /inconsistent|changed retained reports/u,
      name,
    );
  }
});

for (const kind of ["inventory-change-certified", "inventory-change-settled"]) {
  test(`unacknowledged ${kind} publication propagates without ordinary retirement`, async (t) => {
    const lost = new Error("Acknowledgement lost after the journal append.");
    const fixture = await recoveryFixture(t, {
      mode: "independent",
      initialFinalization: finalized(),
      replacements: [],
      rejections: [],
      acceptance: inventoryChange(),
      onTransition(_run, _patch, options) {
        if (options.kind === kind) throw lost;
      },
    });
    await assert.rejects(fixture.run(), (error) => error === lost);
    const durable = fixture.currentRun;
    // No retirement or failure transition competes with the durable write.
    assert.equal(
      fixture.transitions.findIndex(({ options }) => options?.kind === kind),
      fixture.transitions.length - 1,
    );
    if (kind === "inventory-change-certified") {
      assert.notEqual(durable.pipelineState.inventoryChangeCertificate, null);
      assert.deepEqual(durable.activeTurn, {
        role: "reviewer",
        phase: "confirm",
      });
    } else {
      assert.equal(durable.pause.reason, "inventory_change_requested");
      assert.equal(durable.activeTurn, null);
    }
  });
}
