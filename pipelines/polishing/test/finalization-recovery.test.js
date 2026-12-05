import assert from "node:assert/strict";
import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { migratePolishingStateV10, polishingPipeline } from "../src/index.js";
import { runPolishing } from "../src/workflow.js";
import {
  BOOTSTRAP_SCHEMA,
  BOOTSTRAP_RECONCILIATION_SCHEMA,
  CLARIFICATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  POLISH_SCHEMA,
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  CLEAN_CONFIRM_SCHEMA,
  FINALIZATION_SCHEMA,
  REVIEW_SCHEMA,
} from "../src/schemas.js";
import {
  assertRun,
  normalizeCandidateReviewResult,
  normalizeReviewResult,
} from "../src/workflow-contract.js";
import {
  bootstrapReady,
  candidateApproved,
  candidateClean,
  reviewFindingBatch,
  runGit,
  trustedValidationSnapshot,
  checkAndFix,
  clarificationReady,
  cleanConfirmation,
  createFixture,
  finalizationPassed,
  polishingCompleted,
  productDecision,
  reconciliationResolved,
  resolution,
  reviewApproved,
  reviewFindings,
} from "./support/index.js";

const FINALIZATION_SKILL = ".agents/skills/finalization/SKILL.md";
const ESTABLISHED = [
  FINALIZATION_SKILL,
  "package.json",
  "docs/OPERATOR_GUIDE.md",
];
const SUBSTITUTED = [
  FINALIZATION_SKILL,
  "package.json",
  "docs/ARCHITECTURE.md",
];
const EXPANDED = [...ESTABLISHED, "docs/ARCHITECTURE.md"];

function finalized(infrastructure = ESTABLISHED) {
  return { ...finalizationPassed(), validationInfrastructure: infrastructure };
}

function rejected({ mixed = false, ids = ["R1"] } = {}) {
  const findings = reviewFindingBatch(ids).findings.map((finding) => ({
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
    capabilityRequirements = [],
    onRoleRun,
    onTransition,
    ...options
  } = {},
) {
  const fixture = await createFixture(t, {
    mode,
    async prepareProject(path) {
      await mkdir(join(path, "docs"));
      await writeFile(join(path, "package.json"), "{}\n");
      await writeFile(
        join(path, "docs/OPERATOR_GUIDE.md"),
        "Established guidance.\n",
      );
      await writeFile(join(path, "docs/ARCHITECTURE.md"), "Architecture.\n");
    },
    ...options,
  });
  const finalizations = [initialFinalization, ...replacements];
  const confirmations = [...rejections, acceptance];
  let confirmed = false;
  let turn = 0;
  for (const role of ["worker", "reviewer", "arbiter"]) {
    fixture.runtime.adapters[role].run = async (request) => {
      fixture.calls[role].push(request);
      await onRoleRun?.(role, request);
      let structured;
      switch (request.schema) {
        case CLARIFICATION_SCHEMA:
          structured = clarificationReady();
          break;
        case BOOTSTRAP_SCHEMA:
          structured = {
            ...bootstrapReady(role),
            requiredChecks,
            validationInfrastructure: ESTABLISHED,
            capabilityRequirements,
          };
          break;
        case BOOTSTRAP_RECONCILIATION_SCHEMA:
          structured = reconciliationResolved();
          break;
        case POLISH_SCHEMA:
          structured = polishingCompleted();
          break;
        case CANDIDATE_REVIEW_SCHEMA:
          structured = candidateApproved();
          break;
        case CANDIDATE_CLEAN_CONFIRM_SCHEMA:
          structured = candidateClean();
          break;
        case CHECK_AND_FIX_SCHEMA:
          structured = confirmed
            ? (work.shift() ?? checkAndFix())
            : checkAndFix();
          break;
        case FINDING_RESOLUTION_SCHEMA:
          structured = work.shift();
          break;
        case FINALIZATION_SCHEMA:
          structured = finalizations.shift();
          break;
        case CLEAN_CONFIRM_SCHEMA:
        case REVIEW_SCHEMA:
          confirmed = true;
          structured = confirmations.shift();
          break;
        default:
          assert.fail("Unexpected recovery role checkpoint.");
      }
      assert.ok(structured, `Unexpected ${role} recovery turn.`);
      return {
        output: "structured",
        structured,
        sessionId:
          request.session?.mode === "continue"
            ? request.session.id
            : `${role}-recovery-${++turn}`,
      };
    };
  }
  const transition = fixture.runtime.transition;
  fixture.runtime.transition = async (patch, options) => {
    const run = await transition(patch, options);
    await onTransition?.(run);
    return run;
  };
  fixture.handoffs = [];
  const git = fixture.runtime.git;
  fixture.runtime.git = {
    ...git,
    async stagePolishingHandoff(options, witness, scope) {
      fixture.handoffs.push(options);
      return git.stagePolishingHandoff(options, witness, scope);
    },
  };
  return fixture;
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

    if (receipt === "missing" || receipt === "mismatched") {
      await assert.rejects(fixture.run(), {
        code: "ERR_INVALID_POLISHING_STATE",
      });
    } else {
      await fixture.run();
    }
    const run = fixture.currentRun;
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
      assert.equal(fixture.handoffs.length, 0);
      if (receipt === "blocked") {
        assert.equal(run.pause.reason, "environment_blocked");
        assert.equal(run.pause.resumeState, "FINALIZE");
      } else {
        assert.equal(state.workflowState, "FAILED");
      }
      return;
    }

    assert.equal(state.workflowState, "DONE");
    assert.equal(terminals.length, 1);
    assert.equal(fixture.handoffs.length, 1);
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
    const completed = await fixture.run();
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
      assert.throws(() => polishingPipeline.workflow.validateRun(stale));
    }
    assert.equal(fixture.handoffs.length, 1);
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
      work: mode === "lazy" ? [checkAndFix()] : [resolution("FIX", "R9")],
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
    assert.equal(fixture.handoffs.length, 0);
    assert.deepEqual(
      paused.counters,
      rejectionTransitions(fixture)[0].patch.counters,
    );
    assert.equal(
      fixture.calls.worker.filter(({ access }) => access === "local-commit")
        .length,
      0,
    );
    const projection = polishingPipeline.projections.pause(paused);
    assert.deepEqual(projection.nextActions[0], {
      type: "resume",
      action: null,
    });
    assert.deepEqual(projection.evidence, [
      "Finalization evidence finding R1 remains unresolved.",
    ]);
    assert.equal(projection.resumeState, "FINALIZE");
    assert.deepEqual(polishingPipeline.projections.status(paused).findings, [
      { id: "R1", summary: rejected().findings[0].problem },
    ]);
    assert.doesNotThrow(() =>
      polishingPipeline.validateResumeAction(paused, null),
    );
    assert.throws(() =>
      polishingPipeline.validateResumeAction(paused, {
        type: "extra-fix-rounds",
        amount: 1,
      }),
    );
    const resumed = await fixture.run();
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
    assert.equal(fixture.handoffs.length, 0);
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
    const completed = await fixture.run();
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
  const resumed = await fixture.run();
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

test("operator stop retires a pending recovery attempt after adopting interrupted replacement content", async (t) => {
  for (const mode of ["independent", "lazy"]) {
    await t.test(mode, async (t) => {
      const stop = new Error("simulated process loss");
      let stopped = false;
      let finalizations = 0;
      let reserved = null;
      const fixture = await recoveryFixture(t, {
        mode,
        async onRoleRun(_role, request) {
          if (request.schema !== FINALIZATION_SCHEMA) return;
          finalizations += 1;
          if (finalizations === 2) {
            await writeFile(
              join(fixture.projectPath, "partial.txt"),
              "Partial replacement finalization.\n",
            );
            stopped = true;
            throw stop;
          }
          if (finalizations === 3) {
            reserved = structuredClone(
              fixture.currentRun.pipelineState.finalizationRecovery,
            );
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
      const before = structuredClone(fixture.currentRun);
      assert.equal(before.activeTurn.phase, "finalize");
      assert.equal(before.pipelineState.finalizationRecovery.attempts, 1);
      assert.equal(before.pipelineState.finalizationRecovery.pending, true);
      stopped = false;
      const roleCalls = Object.values(fixture.calls).flat().length;

      const reconciled = await runPolishing({
        run: fixture.currentRun,
        runtime: fixture.runtime,
        operatorStop: true,
      });
      assertRun(reconciled);
      const state = reconciled.pipelineState;
      assert.equal(
        state.workflowState,
        mode === "lazy" ? "CHECK_AND_FIX" : "REVIEW",
      );
      assert.equal(reconciled.activeTurn, null);
      assert.notEqual(
        state.repositoryBaseline.contentFingerprint,
        before.pipelineState.repositoryBaseline.contentFingerprint,
      );
      for (const field of [
        "head",
        "branch",
        "refsFingerprint",
        "indexFingerprint",
        "remoteConfigurationFingerprint",
        "identityFingerprint",
      ]) {
        assert.equal(
          state.repositoryBaseline[field],
          before.pipelineState.repositoryBaseline[field],
        );
      }
      assert.equal(
        await readFile(join(fixture.projectPath, "partial.txt"), "utf8"),
        "Partial replacement finalization.\n",
      );
      for (const field of [
        "candidateReviewedFingerprint",
        "candidateConfirmationFingerprint",
        "finalizationResult",
        "finalizedFingerprint",
        "reviewResult",
        "reviewedFingerprint",
      ]) {
        assert.equal(state[field], null);
      }
      assert.deepEqual(state.finalizationRecovery, {
        attempts: 1,
        additionalAttempts: 0,
        required: true,
        pending: false,
        feedback: null,
      });
      assert.deepEqual(reconciled.counters, before.counters);
      assert.equal(Object.values(fixture.calls).flat().length, roleCalls);
      assert.equal(fixture.handoffs.length, 0);

      const repeated = await runPolishing({
        run: reconciled,
        runtime: fixture.runtime,
        operatorStop: true,
      });
      assert.deepEqual(repeated.pipelineState, state);
      assert.deepEqual(repeated.counters, reconciled.counters);
      assert.equal(Object.values(fixture.calls).flat().length, roleCalls);
      assert.equal(fixture.handoffs.length, 0);

      await assert.rejects(fixture.run(), (error) => error === stop);
      assert.equal(finalizations, 3);
      assert.deepEqual(reserved, {
        attempts: 2,
        additionalAttempts: 0,
        required: true,
        pending: true,
        feedback: null,
      });
      assert.equal(
        calls(
          fixture,
          mode === "lazy"
            ? CANDIDATE_CLEAN_CONFIRM_SCHEMA
            : CANDIDATE_REVIEW_SCHEMA,
        ).length,
        2,
      );
      assert.equal(fixture.handoffs.length, 0);
      assert.equal(
        fixture.calls.worker.filter(({ access }) => access === "local-commit")
          .length,
        0,
      );
    });
  }
});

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
  assert.equal(
    fixture.transitions.find(
      ({ patch }) => patch.pipelineState.pendingFinalizationCorrection !== null,
    ).patch.pipelineState.pendingFinalizationCorrection.attempt,
    1,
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
  assert.deepEqual(normalizeReviewResult(valid).finalizationFindingIds, ["R1"]);
  for (const finalizationFindingIds of [
    ["R1", "R1"],
    ["R404"],
    Array(33).fill("R1"),
    null,
  ]) {
    assert.throws(() =>
      normalizeReviewResult({ ...valid, finalizationFindingIds }),
    );
  }
  assert.throws(() =>
    normalizeReviewResult({ ...valid, validationChange: "UNCHANGED" }),
  );
  assert.throws(() =>
    normalizeReviewResult({
      ...reviewApproved(),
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

test("version 10 migration initializes only recovery metadata and validates its durable bounds", async (t) => {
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
    const migrated = migratePolishingStateV10({ pipelineState: legacy });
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
    polishingPipeline.validateResumeAction(paused, action),
  );
  assert.ok(
    polishingPipeline.projections
      .pause(paused)
      .nextActions.some((next) => next.action?.findingId === "R1"),
  );
  const result = await fixture.run(action);
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.deepEqual(result.pipelineState.findingOverrides, [
    { findingId: "R1", fingerprint },
  ]);
  assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 4);
  assert.equal(calls(fixture, REVIEW_SCHEMA).length, 4);
  assert.equal(calls(fixture, CANDIDATE_REVIEW_SCHEMA).length, 1);
});

test("partial recovery override remains paused until the remaining evidence is resolved or retried", async (t) => {
  const finding = rejected({ ids: ["R1", "R2"] });
  // Distinct stable concerns must not share the same problem text.
  finding.findings[1] = {
    ...finding.findings[1],
    problem: "Finalization added unauthorized infrastructure.",
  };
  const fixture = await recoveryFixture(t, {
    mode: "independent",
    replacements: [finalized(EXPANDED), finalized(EXPANDED), finalized()],
    rejections: [finding, finding, finding],
  });
  await fixture.run();
  const paused = await fixture.run({
    type: "override-finding",
    findingId: "R1",
  });
  assert.equal(paused.pause.reason, "finalization_evidence_rejected");
  assert.deepEqual(polishingPipeline.projections.pause(paused).evidence, [
    "Finalization evidence finding R2 remains unresolved.",
  ]);
  assert.equal(paused.pipelineState.finalizationRecovery.attempts, 2);
  assert.equal(paused.pipelineState.finalizationRecovery.additionalAttempts, 0);
  assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 3);
  assert.throws(() =>
    polishingPipeline.validateResumeAction(paused, {
      type: "override-finding",
      findingId: "R1",
    }),
  );
  const completed = await fixture.run({
    type: "override-finding",
    findingId: "R2",
  });
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(calls(fixture, FINALIZATION_SCHEMA).length, 4);
});

test("mixed content changes clear feedback without replenishing the run's semantic allowance", async (t) => {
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

test("migration preserves safe workflow positions and pending handoff without inferring rejection", async (t) => {
  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const snapshots = fixture.transitions.map(({ patch }) => ({
    ...completed,
    ...patch,
  }));
  for (const run of [
    snapshots.find(
      ({ pipelineState }) => pipelineState.workflowState === "CONFIRM",
    ),
    snapshots.find(
      ({ pipelineState }) => pipelineState.workflowState === "HANDOFF",
    ),
    completed,
  ]) {
    const { finalizationRecovery, ...legacy } = run.pipelineState;
    const migrated = migratePolishingStateV10({
      ...run,
      pipelineState: legacy,
    });
    assert.deepEqual(migrated, run.pipelineState);
    assert.doesNotThrow(() => assertRun({ ...run, pipelineState: migrated }));
  }
});

test("a product decision retires the pending recovery attempt without restoring allowance", async (t) => {
  for (const mode of ["independent", "lazy"]) {
    await t.test(mode, async (t) => {
      const decision = productDecision({
        ...finalized(),
        status: "PRODUCT_DECISION_REQUIRED",
        summary: "",
        skillPath: "",
        requiredChecks: [],
        validationInfrastructure: [],
        checks: [],
      });
      const fixture = await recoveryFixture(t, {
        mode,
        replacements: [decision, finalized()],
      });
      const paused = await fixture.run();
      assert.equal(paused.pause.reason, "product_decision_required");
      assert.equal(paused.pipelineState.finalizationRecovery.attempts, 1);
      assert.equal(paused.pipelineState.finalizationRecovery.pending, false);
      assert.equal(paused.pipelineState.finalizationRecovery.feedback, null);
      assert.equal(paused.pipelineState.finalizationRecovery.required, true);
      assert.equal(fixture.handoffs.length, 0);
      const path = paused.pipelineState.clarificationPath;
      await writeFile(path, `${await readFile(path, "utf8")}Behavior A.\n`);
      const completed = await fixture.run();
      assert.equal(completed.pipelineState.workflowState, "DONE");
      assert.equal(completed.pipelineState.finalizationRecovery.attempts, 2);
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
    code: "ERR_INVALID_POLISHING_OUTPUT",
  });
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(fixture.currentRun.pipelineState.finalizationResult, null);
  assert.equal(
    fixture.currentRun.pipelineState.finalizationRecovery.attempts,
    1,
  );
  assert.equal(fixture.handoffs.length, 0);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    0,
  );
});

test("replacement confirmation remains read-only and cannot hand off after mutation", async (t) => {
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
  assert.equal(fixture.handoffs.length, 0);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    0,
  );
});

for (const kind of ["removed", "missing", "symlink"]) {
  test(`replacement finalization corrects ${kind} infrastructure without spending another semantic attempt`, async (t) => {
    const invalid = finalized(
      kind === "removed" ? SUBSTITUTED : [...ESTABLISHED, "invalid.json"],
    );
    const fixture = await recoveryFixture(t, {
      replacements: [invalid, finalized()],
    });
    if (kind === "symlink") {
      await symlink("package.json", join(fixture.projectPath, "invalid.json"));
    }
    const completed = await fixture.run();
    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(completed.pipelineState.finalizationRecovery.attempts, 1);
    const correction = calls(fixture, FINALIZATION_SCHEMA)[2];
    assert.equal(correction.access, "read-only");
    for (const prompt of [correction.prompt, correction.recoveryPrompt]) {
      assert.match(prompt, /project-defined first, final and relative-order/u);
      assert.match(prompt, /Additions are not automatically appended/u);
    }
    assert.match(
      correction.recoveryPrompt,
      kind === "removed"
        ? /preserves-established-infrastructure/u
        : /existing-canonical-repository-file/u,
    );
    assert.deepEqual(
      completed.pipelineState.validationInfrastructure,
      ESTABLISHED,
    );
  });
}

test("projected replacement evidence resumes an externally blocked attempt and binds every check before handoff", async (t) => {
  const trusted = trustedValidationSnapshot(
    "service-check",
    "npm run test:service",
    { sourceProjection: true },
  );
  const command = trusted.commands[0];
  const capabilityRequirements = [
    {
      command: command.command,
      commandIdentity: command.identity,
      capabilities: {
        scratch: false,
        cache: false,
        sourceProjection: true,
        artifacts: [],
      },
      unsupported: [],
      basis: "assigned-executor",
    },
  ];
  const requiredChecks = [
    ...finalizationPassed().requiredChecks,
    { id: "C2", command: command.command },
  ];
  const result = {
    ...finalized(),
    requiredChecks,
    checks: [
      ...finalized().checks,
      {
        checkId: "C2",
        command: command.command,
        status: "NOT_RUN",
        evidence: ["Reserved for runner execution."],
      },
    ],
  };
  const executions = [];
  const fixture = await recoveryFixture(t, {
    requiredChecks,
    capabilityRequirements,
    modeSettings: { trustedChecks: [command.alias] },
    trustedValidation: trusted,
    initialFinalization: result,
    replacements: [result, result],
    rejections: [insufficientEvidence()],
    onTrustedValidation(options) {
      executions.push(options);
      return {
        ...options.bindings,
        status: executions.length === 2 ? "BLOCKED" : "PASS",
        commandIdentity: options.commandIdentity,
        exitCode: executions.length === 2 ? null : 0,
        signal: null,
        timedOut: false,
        evidence: ["Bounded runner validation outcome."],
      };
    },
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pause.resumeState, "FINALIZE");
  assert.equal(paused.pipelineState.finalizationRecovery.pending, true);
  assert.equal(paused.pipelineState.finalizationRecovery.attempts, 1);
  assert.equal(fixture.handoffs.length, 0);
  const completed = await fixture.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.finalizationRecovery.attempts, 1);
  assert.equal(fixture.handoffs.length, 1);
  assert.equal(executions.length, 3);
  assert.ok(
    executions.every(
      ({ sourceHead }) =>
        sourceHead === completed.pipelineState.repositoryBaseline.head,
    ),
  );
  const evidence = completed.pipelineState.finalizationResult;
  assert.equal(evidence.checks[1].executor, "runner");
  assert.equal(evidence.checks[1].commandIdentity, command.identity);
  assert.equal(evidence.checks[1].status, "PASS");
  assert.deepEqual(executions[2].bindings, {
    contentFingerprint: evidence.fingerprint,
    validationInfrastructureFingerprint:
      evidence.validationInfrastructureFingerprint,
    commandFingerprint: evidence.trustedCommandFingerprint,
    configurationFingerprint: evidence.trustedConfigurationFingerprint,
  });
  assert.equal(
    completed.pipelineState.reviewedFingerprint,
    evidence.fingerprint,
  );
});

test("replacement finalization retains the Worker index restriction", async (t) => {
  const fixture = await recoveryFixture(t, {
    repository: "git",
    async onRoleRun(role, request) {
      if (
        request.schema === FINALIZATION_SCHEMA &&
        request.prompt.includes("Accepted evidence findings:")
      ) {
        await runGit(request.cwd, "add", "change.txt");
      }
    },
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "unexpected_git_index_change");
  assert.equal(paused.pipelineState.finalizationResult, null);
  assert.equal(fixture.handoffs.length, 0);
});

test("version-10 migration resumes an untouched handoff and settles completed staging without role replay", async (t) => {
  const fixture = await recoveryFixture(t, { repository: "git" });
  const { projectPath, runtime } = fixture;
  const indexPath = join(projectPath, ".git", "index");
  const originalIndex = await readFile(indexPath);
  const { stdout } = await runGit(projectPath, "rev-parse", "HEAD");
  const originalHead = stdout.trim();
  const transition = runtime.transition;

  async function interruptAt(checkpoint, { afterPersistence = false } = {}) {
    const stop = new Error(`Simulated interruption at ${checkpoint}.`);
    let stopped = false;
    runtime.transition = async (patch, options) => {
      const atCheckpoint = patch.pipelineState.workflowState === checkpoint;
      if (stopped || (atCheckpoint && !afterPersistence)) {
        stopped = true;
        throw stop;
      }
      const result = await transition(patch, options);
      if (atCheckpoint) {
        stopped = true;
        throw stop;
      }
      return result;
    };
    try {
      await assert.rejects(fixture.run(), (cause) => cause === stop);
    } finally {
      runtime.transition = transition;
    }
  }

  async function migrateHandoff() {
    const saved = fixture.currentRun.pipelineState;
    const { finalizationRecovery, ...legacy } = saved;
    assert.equal(legacy.workflowState, "HANDOFF");
    const migrated = migratePolishingStateV10({ pipelineState: legacy });
    assert.deepEqual({ ...migrated, finalizationRecovery }, saved);
    return (await fixture.persistPipelineState(migrated)).pipelineState;
  }

  await interruptAt("HANDOFF", { afterPersistence: true });
  assert.equal(fixture.handoffs.length, 0);
  assert.deepEqual(await readFile(indexPath), originalIndex);
  const roleCalls = () => Object.values(fixture.calls).flat().length;
  const acceptedRoleCalls = roleCalls();
  const inspections = [];
  const inspectHandoff = runtime.git.inspectPolishingHandoff;
  runtime.git.inspectPolishingHandoff = async (options, settings) => {
    const inspected = await inspectHandoff(options, settings);
    inspections.push(inspected);
    return inspected;
  };

  const accepted = await migrateHandoff();
  await interruptAt("DONE");
  assert.deepEqual(fixture.currentRun.pipelineState, accepted);
  assert.deepEqual(
    inspections.map(({ status }) => status),
    ["untouched"],
  );
  assert.equal(inspections[0].snapshot.head, originalHead);
  assert.equal(
    inspections[0].snapshot.contentFingerprint,
    accepted.finalizedFingerprint,
  );
  assert.equal(roleCalls(), acceptedRoleCalls);
  assert.equal(fixture.handoffs.length, 1);
  const stagedIndex = await readFile(indexPath);
  assert.notDeepEqual(stagedIndex, originalIndex);

  await migrateHandoff();
  const { pipelineState: completed } = await fixture.run();
  assert.equal(completed.workflowState, "DONE");
  assert.deepEqual(
    inspections.map(({ status }) => status),
    ["untouched", "complete"],
  );
  assert.equal(roleCalls(), acceptedRoleCalls);
  assert.equal(fixture.handoffs.length, 1);
  assert.deepEqual(await readFile(indexPath), stagedIndex);
  assert.deepEqual(completed.repositoryBaseline, inspections[1].snapshot);
  assert.equal(completed.repositoryBaseline.head, originalHead);
  assert.notEqual(
    completed.repositoryBaseline.indexFingerprint,
    accepted.repositoryBaseline.indexFingerprint,
  );
  assert.equal(completed.finalizedFingerprint, accepted.finalizedFingerprint);
  assert.equal(completed.reviewedFingerprint, accepted.reviewedFingerprint);
  assert.equal(
    completed.repositoryBaseline.contentFingerprint,
    completed.reviewedFingerprint,
  );
});
