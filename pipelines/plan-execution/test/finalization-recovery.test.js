import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { RUN_STATE_SCHEMA_VERSION } from "../../../src/state/index.js";
import {
  createRunStore,
  migratePipelineState,
} from "../../../src/pipeline-registry.js";
import { preparePipelineMigration } from "../../../src/runner/migration.js";
import {
  candidateGatePassed,
  clearedCandidateAndTerminalGate,
} from "../src/gate-evidence.js";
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
  PLAN_COMPATIBILITY_SCHEMA,
  REVIEW_SCHEMA,
} from "../src/schemas.js";
import {
  appendCheckpointFingerprint,
  assertRun,
  normalizeCandidateReviewResult,
  normalizeCleanConfirmationResult,
  normalizeReviewResult,
} from "../src/workflow-contract.js";
import {
  bootstrapReady,
  checkAndFix,
  clarificationReady,
  cleanConfirmation,
  compatibilityReady,
  createFixture,
  finalizationPassed,
  hash,
  implementationCompleted,
  implementationProductDecision,
  matchesSchemaSubset,
  reconciliationResolved,
  resolution,
  reviewApproved,
  reviewFindings,
  terminalConfirmation,
  terminalLazyConfirmation,
  trustedValidationSnapshot,
} from "./support/index.js";

const ESTABLISHED = [
  "package.json",
  ".agents/skills/finalization/SKILL.md",
  "docs/OPERATOR_GUIDE.md",
];
const SUBSTITUTED = [
  "package.json",
  ".agents/skills/finalization/SKILL.md",
  "docs/ARCHITECTURE.md",
];
const EXPANDED = [...ESTABLISHED, "docs/ARCHITECTURE.md"];

function finalized(infrastructure = ESTABLISHED) {
  return { ...finalizationPassed(), validationInfrastructure: infrastructure };
}

function rejected({ mixed = false, ids = ["R1"] } = {}) {
  const findings = reviewFindings(...ids).findings.map((finding) => ({
    ...finding,
    file: "docs/OPERATOR_GUIDE.md",
    problem: "Finalization omitted or substituted established infrastructure.",
    reason: "The reported inventory does not match the established inventory.",
    suggestedAction:
      "Return corrected finalization evidence; no repository edit is required.",
  }));
  return {
    ...reviewFindings(),
    findings: mixed
      ? [...findings, ...reviewFindings("R9").findings]
      : findings,
    validationChange: "REJECTED",
    validationEvidence: ["The inventory change is not authorized."],
    finalizationFindingIds: ids,
  };
}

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

async function recoveryFixture(
  t,
  {
    mode = "lazy",
    initialFinalization = finalized(SUBSTITUTED),
    replacements = [finalized()],
    rejections = [rejected()],
    work = [],
    requiredChecks = finalizationPassed().requiredChecks,
    acceptance = mode === "lazy" ? cleanConfirmation() : reviewApproved(),
    ...options
  } = {},
) {
  const terminal =
    mode === "lazy" ? terminalLazyConfirmation : terminalConfirmation;
  const confirms = [...rejections.map(terminal), terminal(acceptance)];
  return createFixture(t, {
    mode,
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        requiredChecks,
        validationInfrastructure: ESTABLISHED,
      },
      ...(mode === "lazy" ? [] : [reconciliationResolved()]),
    ],
    reviewer: [
      {
        ...bootstrapReady("Reviewer"),
        requiredChecks,
        validationInfrastructure: ESTABLISHED,
      },
    ],
    workWorker: [
      implementationCompleted(),
      ...(mode === "independent" ? [] : [checkAndFix()]),
      initialFinalization,
      ...work,
      ...replacements,
      ...(mode === "lazy" ? confirms : []),
    ],
    workReviewer: mode === "lazy" ? [] : confirms,
    async prepareProject(path) {
      await mkdir(join(path, "docs"));
      await writeFile(
        join(path, "docs/OPERATOR_GUIDE.md"),
        "Established guidance.\n",
      );
      await writeFile(join(path, "docs/ARCHITECTURE.md"), "Architecture.\n");
    },
    ...options,
  });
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
  const invalid = {
    ...finalized(SUBSTITUTED),
    requiredChecks: [{ id: "C1", command: "node --version" }],
    checks: [
      {
        checkId: "C1",
        command: "node --version",
        status: "PASS",
        evidence: ["Completed."],
      },
    ],
  };
  const fixture = await recoveryFixture(t, {
    replacements: [invalid, finalized()],
  });
  const result = await fixture.run();
  assert.equal(result.pipelineState.workflowState, "DONE");
  const finalizations = calls(fixture, FINALIZATION_SCHEMA);
  assert.equal(finalizations.length, 3);
  assert.equal(finalizations[2].access, "read-only");
  assert.match(finalizations[2].prompt, /preserves-established-checks/u);
  for (const prompt of [
    finalizations[2].prompt,
    finalizations[2].recoveryPrompt,
  ]) {
    assert.match(prompt, /project-defined first, final and relative-order/u);
    assert.match(prompt, /Additions are not automatically appended/u);
  }
  assert.match(
    finalizations[2].prompt,
    /preserves-established-infrastructure/u,
  );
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

async function migratePartialEvidenceOverride(
  t,
  before,
  after,
  findings,
  { pending, predecessorVersion = 49, retainCandidate = false } = {},
) {
  const stateRoot = await mkdtemp(join(tmpdir(), "legacy-evidence-"));
  t.after(() => rm(stateRoot, { recursive: true, force: true }));
  const open = () => createRunStore({ stateRoot });
  const store = open();
  const { directoryPath, lease, state } = await store.createRun({
    runId: before.runId,
    pipelineId: before.pipelineId,
    pipelineStateVersion: predecessorVersion,
    projectPath: before.projectPath,
    taskPath: before.taskPath,
    roles: before.roles,
    hashes: before.hashes,
    counters: before.counters,
    childSessions: (pending ?? before).sessionLineage.children,
    pipelineState: {
      ...before.pipelineState,
      workflowState: "FINALIZE",
      previousFindings: findings,
    },
  });
  t.after(() => lease.release().catch(() => {}));
  const statePath = join(directoryPath, "state.json");
  const eventsPath = join(directoryPath, "events.jsonl");
  const envelope = predecessorVersion === 46 ? 31 : 33;
  const predecessor = {
    ...state,
    schemaVersion: envelope,
    runtimeCompatibility: {
      ...state.runtimeCompatibility,
      runStateVersion: envelope,
    },
  };
  const first = {
    ...JSON.parse(await readFile(eventsPath, "utf8")),
    schemaVersion: envelope,
    state: predecessor,
  };
  await writeFile(eventsPath, `${JSON.stringify(first)}\n`);
  await writeFile(statePath, JSON.stringify(predecessor));

  await store.transitionRun(lease, {
    pipelineState: { ...before.pipelineState, previousFindings: findings },
    pause: before.pause,
  });
  let overridden = await store.transitionRun(
    lease,
    {
      pipelineState: {
        ...after.pipelineState,
        previousFindings: findings,
        findingOverrides: after.pipelineState.findingOverrides.map(
          ({ findingId, fingerprint }) => ({ findingId, fingerprint }),
        ),
      },
      pause: after.pause,
    },
    {
      activity: {
        actor: "runner",
        phase: "finalization",
        kind: "finding-overridden",
        message: "Finalization finding R1 explicitly overridden.",
      },
    },
  );
  if (retainCandidate) {
    // A subsequent predecessor review used the same ID-bound grant as the
    // terminal path. Preserve the accepted result across migration.
    const { pipelineState } = overridden;
    overridden = await store.transitionRun(lease, {
      pipelineState: {
        ...pipelineState,
        candidateReviewResult: {
          ...pipelineState.candidateReviewResult,
          status: "FINDINGS",
          findingIds: ["R1"],
        },
      },
    });
    const historical = preparePipelineMigration(
      overridden,
      planExecutionPipeline,
    );
    assert.equal(candidateGatePassed(historical.pipelineState), true);
  }
  if (pending !== undefined) {
    const pipelineState = {
      ...pending.pipelineState,
      previousFindings: findings,
      findingOverrides: overridden.pipelineState.findingOverrides,
    };
    const append = pipelineState.pendingClarificationAppend;
    if (append !== null) {
      pipelineState.pendingClarificationAppend = {
        ...append,
        checkpoint: {
          ...append.checkpoint,
          fingerprint: appendCheckpointFingerprint(
            {
              ...overridden,
              hashes: pending.hashes,
              counters: pending.counters,
              pipelineState,
            },
            append.checkpoint.workflowState,
          ),
        },
      };
    }
    await store.transitionRun(lease, {
      pipelineState,
      pause: pending.pause,
      hashes: pending.hashes,
      counters: pending.counters,
    });
  }
  await lease.release();

  if (predecessorVersion === 46) {
    // Reproduce the historical identity migration before the new reader opens
    // the journal. Keep the override disposition at its original version.
    const saved = {
      ...overridden,
      revision: overridden.revision + 1,
      pipelineStateVersion: 47,
      pipelineState: migratePipelineState(overridden, 47),
    };
    const event = {
      schemaVersion: envelope,
      revision: saved.revision,
      runId: saved.runId,
      recordedAt: saved.updatedAt,
      state: saved,
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Upgrade execution state.",
      },
    };
    const prefix = await readFile(eventsPath, "utf8");
    await writeFile(eventsPath, prefix + JSON.stringify(event) + "\n");
    await writeFile(statePath, JSON.stringify(saved));
  }

  const cold = open();
  const saved = await cold.loadRun(state.runId);
  assert.equal(saved.schemaVersion, envelope);
  assert.equal(saved.pipelineStateVersion, predecessorVersion === 46 ? 47 : 49);
  const compatible = preparePipelineMigration(saved, planExecutionPipeline);
  assert.equal(
    compatible.pipelineState.findingOverrides[0].findingFingerprint,
    undefined,
  );
  const coldLease = await cold.acquireRunLease(state.runId);
  try {
    const prefix = await readFile(eventsPath, "utf8");
    const migrated = await cold.migrateRun(coldLease, compatible, {
      activity: {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Upgrade terminal finding evidence.",
      },
    });
    assert.deepEqual(await open().loadRun(state.runId), migrated);
    assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
    const history = await cold.loadRunHistory(state.runId, {
      includeMigrationProof: true,
    });
    assert.deepEqual(
      migratePipelineState(saved, 50, history.events.at(-1).migrationProof),
      migrated.pipelineState,
    );
    assert.deepEqual(migrated.pause, saved.pause);
    assert.deepEqual(
      migrated.pipelineState.pendingEdit,
      saved.pipelineState.pendingEdit,
    );
    const append = saved.pipelineState.pendingClarificationAppend;
    if (append !== null) {
      const rebound = migrated.pipelineState.pendingClarificationAppend;
      assert.notEqual(
        rebound.checkpoint.fingerprint,
        append.checkpoint.fingerprint,
      );
      assert.deepEqual(rebound, {
        ...append,
        checkpoint: {
          ...append.checkpoint,
          fingerprint: appendCheckpointFingerprint(
            migrated,
            append.checkpoint.workflowState,
          ),
        },
      });
    }
    const migratedJournal = await readFile(eventsPath, "utf8");
    assert.ok(migratedJournal.startsWith(prefix));
    const withoutDisposition = migratedJournal
      .trimEnd()
      .split("\n")
      .map((line) => {
        const event = JSON.parse(line);
        return event.activity?.kind === "finding-overridden"
          ? JSON.stringify({ ...event, activity: null })
          : line;
      });
    await writeFile(eventsPath, `${withoutDisposition.join("\n")}\n`);
    try {
      await assert.rejects(
        open().loadRun(state.runId),
        (error) =>
          error.cause?.message ===
          "Migrated finding authority must match the predecessor and its journaled dispositions.",
      );
    } finally {
      await writeFile(eventsPath, migratedJournal);
    }
    return migrated;
  } finally {
    await coldLease.release();
  }
}

test("a state-46 terminal override survives cold migration through 31/47", async (t) => {
  const finding = rejected({ ids: ["R1", "R2"] });
  // Distinct stable concerns must not share the same problem text.
  finding.findings[1] = {
    ...finding.findings[1],
    problem: "Finalization added unauthorized infrastructure.",
  };
  const fixture = await recoveryFixture(t, {
    runId: "11111111-1111-4111-8111-111111111111",
    mode: "independent",
    replacements: [finalized(EXPANDED), finalized(EXPANDED), finalized()],
    rejections: [finding, finding, finding, finding],
  });
  const before = await fixture.run();
  const paused = await fixture.run(
    {},
    { type: "override-finding", findingId: "R1" },
  );
  assert.equal(paused.pause.reason, "finalization_evidence_rejected");
  assert.deepEqual(planExecutionPipeline.projections.pause(paused).evidence, [
    "Finalization evidence finding R2 remains unresolved.",
  ]);
  assert.equal(paused.pipelineState.finalizationRecovery.attempts, 2);
  assert.equal(paused.pipelineState.finalizationRecovery.additionalAttempts, 0);
  assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 3);
  assert.throws(() =>
    planExecutionPipeline.validateResumeAction(paused, {
      type: "override-finding",
      findingId: "R1",
    }),
  );
  const migrated = await migratePartialEvidenceOverride(
    t,
    before,
    paused,
    finding.findings,
    { predecessorVersion: 46, retainCandidate: true },
  );
  assert.deepEqual(
    migrated.pipelineState.findingOverrides,
    paused.pipelineState.findingOverrides,
  );
  assert.deepEqual(
    migrated.pipelineState.finalizationRecovery,
    paused.pipelineState.finalizationRecovery,
  );
  const [terminal] = finding.findings;
  const { pipelineState } = migrated;
  const fingerprint = pipelineState.findingOverrides[0].fingerprint;
  assert.deepEqual(
    pipelineState.candidateReviewResult.legacyOverrideFindingIds,
    ["R1"],
  );
  assert.equal(candidateGatePassed(pipelineState), true);
  assert.equal(
    findingOverrideApplies(migrated.pipelineState, terminal, fingerprint),
    false,
  );
  assert.equal(
    findingOverrideApplies(pipelineState, terminal, fingerprint, true),
    true,
  );
  const fresh = { ...pipelineState, ...clearedCandidateAndTerminalGate() };
  assert.equal(findingOverrideApplies(fresh, terminal, fingerprint), false);
  assert.equal(
    candidateGatePassed({
      ...fresh,
      candidateReviewedFingerprint: fingerprint,
      candidateReviewResult: {
        status: "FINDINGS",
        findingIds: ["R1"],
        fingerprint,
      },
    }),
    false,
  );
  assert.throws(
    () =>
      planExecutionPipeline.assertProposedTransition(
        { ...migrated, pipelineState: fresh },
        migrated,
        null,
        null,
      ),
    /Legacy candidate approval requires its saved predecessor/u,
  );
  fixture.persistPipelineState(migrated.pipelineState, {
    pause: migrated.pause,
  });
  const completed = await fixture.run(
    {},
    { type: "override-finding", findingId: "R2" },
  );
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 4);
  assert.equal(
    completed.pipelineState.reviewResult.validationChange,
    "REJECTED",
  );
  assert.deepEqual(
    completed.pipelineState.reviewResult.findingReview.findings,
    finding.findings,
  );
});

for (const checkpoint of ["append", "answer"]) {
  test(`cold migration carries a terminal override through the pending clarification ${checkpoint}`, async (t) => {
    const finding = rejected({ ids: ["R1", "R2"] });
    finding.findings[1] = {
      ...finding.findings[1],
      problem: "A different evidence requirement remains.",
    };
    const decision = {
      ...implementationProductDecision(),
      skillPath: "",
      issues: [],
      requiredChecks: [],
      validationInfrastructure: [],
      checks: [],
    };
    const fixture = await recoveryFixture(t, {
      runId: "11111111-1111-4111-8111-111111111111",
      mode: "independent",
      replacements: [
        finalized(EXPANDED),
        finalized(EXPANDED),
        decision,
        compatibilityReady(),
        implementationCompleted(),
        finalized(),
      ],
      rejections: [
        finding,
        finding,
        finding,
        {
          ...finding,
          findings: [finding.findings[0]],
          finalizationFindingIds: ["R1"],
        },
      ],
    });
    const before = await fixture.run();
    const overridden = await fixture.run(
      {},
      { type: "override-finding", findingId: "R1" },
    );
    const clarifications = fixture.runtime.clarifications;
    if (checkpoint === "append") {
      const interruption = new Error(
        "Interrupted after clarification replacement.",
      );
      fixture.runtime.clarifications = {
        ...clarifications,
        async appendProductDecision(options) {
          await clarifications.appendProductDecision(options);
          throw interruption;
        },
      };
      await assert.rejects(fixture.run(), (cause) => cause === interruption);
      fixture.runtime.clarifications = clarifications;
      assert.ok(fixture.currentRun.pipelineState.pendingClarificationAppend);
    } else {
      assert.equal(
        (await fixture.run()).pause?.reason,
        "product_decision_required",
      );
    }
    const pending = fixture.currentRun;
    const migrated = await migratePartialEvidenceOverride(
      t,
      before,
      overridden,
      finding.findings,
      { pending },
    );
    assert.deepEqual(
      migrated.pipelineState.findingOverrides,
      overridden.pipelineState.findingOverrides,
    );
    await fixture.runtime.transition(
      { sessionLineage: migrated.sessionLineage },
      {},
    );
    fixture.persistPipelineState(migrated.pipelineState, {
      pause: migrated.pause,
    });
    if (checkpoint === "append")
      assert.equal(
        (await fixture.run()).pause?.reason,
        "product_decision_required",
      );
    fixture.writeClarification(`${fixture.readClarification()}Behavior A.\n`);
    const exhausted = await fixture.run();
    assert.equal(exhausted.pause?.reason, "finalization_evidence_rejected");
    assert.equal(exhausted.pipelineState.finalizationRecovery.attempts, 3);
    const complete = await fixture.run();
    assert.equal(
      complete.pipelineState.workflowState,
      "DONE",
      JSON.stringify(complete.pause),
    );
    assert.equal(calls(fixture, PLAN_COMPATIBILITY_SCHEMA).length, 1);
    assert.equal(
      complete.pipelineState.reviewResult.validationChange,
      "REJECTED",
    );
    assert.deepEqual(
      complete.pipelineState.reviewResult.findingReview.findings,
      [finding.findings[0]],
    );
    assert.deepEqual(
      complete.pipelineState.findingOverrides,
      overridden.pipelineState.findingOverrides,
    );
  });
}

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
