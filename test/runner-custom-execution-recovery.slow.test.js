import assert from "node:assert/strict";
import { lstat, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { getPipeline } from "../src/index.js";
import { PROVIDER_REGISTRY } from "../src/agents/index.js";
import { customExecutionFixture } from "./support/index.js";

const fixture = (t, mode, options) =>
  customExecutionFixture(t, mode, { admit: false, ...options });

for (const decisionStep of [1, 2]) {
  test(`compatible custom product decision at step ${decisionStep} resumes without replacing earlier receipts`, async (t) => {
    let asked = false;
    let priorFingerprint;
    let compatibilityCalls = 0;
    const f = await fixture(t, "combined", {
      beforeTurn({ saved, request }) {
        if (
          saved.pipelineState.compatibilityCheckRequired &&
          saved.activeTurn.phase !== "plan-context"
        ) {
          compatibilityCalls += 1;
          assert.equal(request.access, "read-only");
          for (const field of [
            "candidateReviewResult",
            "candidateConfirmationFingerprint",
            "finalizationResult",
            "reviewResult",
          ])
            assert.equal(saved.pipelineState[field], null);
          return {
            status: "READY",
            reason: "",
            evidence: [],
            stepAssessment: {
              step: decisionStep,
              subject:
                decisionStep === 1 ? "Analyze evidence" : "Write summary",
              disposition: "CURRENT",
              evidence: [],
            },
          };
        }
        if (
          !asked &&
          saved.activeTurn.phase ===
            (decisionStep === 1 ? "implement" : "confirm") &&
          saved.pipelineState.currentStep === decisionStep
        ) {
          asked = true;
          priorFingerprint = saved.pipelineState.finalizedFingerprint;
          return {
            status: "PRODUCT_DECISION_REQUIRED",
            ...(decisionStep === 1
              ? { summary: "", reason: "", customResult: null }
              : {
                  findings: [],
                  finalizationFindingIds: [],
                  validationChange: "UNCHANGED",
                  validationEvidence: [],
                }),
            question:
              "Which supplied source should resolve conflicting evidence?",
            whyBlocked:
              "The agreed traceability criterion needs a source priority.",
            options: ["Use the catalog", "Use the appendix"],
            evidence: ["The sources disagree on the same conclusion."],
          };
        }
      },
    });
    const { run: paused } = await f.run();
    assert.equal(paused.pause.reason, "product_decision_required");
    const earlier = structuredClone(
      paused.pipelineState.customResults.accepted,
    );
    assert.equal(earlier.length, decisionStep - 1);
    const path = paused.pipelineState.clarificationPath;
    await writeFile(
      path,
      `${await readFile(path, "utf8")}\nUse the catalog.\n`,
    );
    const { run } = await f.run();
    assert.equal(
      run.pipelineState.workflowState,
      "DONE",
      JSON.stringify(run.pause),
    );
    assert.deepEqual(
      run.pipelineState.customResults.accepted.slice(0, earlier.length),
      earlier,
    );
    assert.equal(run.pipelineState.customResults.accepted.length, 2);
    assert.equal(run.counters.productDecisions, 1);
    assert.equal(compatibilityCalls, 1);
    assert.deepEqual(run.workspace.policy, paused.workspace.policy);
    assert.deepEqual(
      run.pipelineState.customResults.binding,
      paused.pipelineState.customResults.binding,
    );
    if (earlier.length) {
      assert.notEqual(
        run.pipelineState.customResults.accepted.at(-1)
          .clarificationFingerprint,
        earlier[0].clarificationFingerprint,
      );
      assert.notEqual(
        run.pipelineState.customResults.accepted.at(-1).resultFingerprint,
        priorFingerprint,
      );
      for (const phase of ["clean-confirm", "review", "finalize", "confirm"])
        assert.equal(
          f.calls.filter(
            (call) => call.step === decisionStep && call.phase === phase,
          ).length,
          2,
        );
    }
  });
}

test("unauthorized clarification drift preserves earlier custom receipts and prevents another turn", async (t) => {
  let interrupted = false;
  const f = await fixture(t, "combined", {
    beforeTurn({ saved }) {
      if (
        !interrupted &&
        saved.pipelineState.currentStep === 2 &&
        saved.activeTurn.phase === "implement"
      ) {
        interrupted = true;
        throw Object.assign(new Error("Provider unavailable"), {
          recoverable: true,
        });
      }
    },
  });
  const { run: paused } = await f.run();
  assert.equal(paused.pause.reason, "backend_unavailable");
  const earlier = structuredClone(paused.pipelineState.customResults.accepted);
  assert.equal(earlier.length, 1);
  await writeFile(
    paused.pipelineState.clarificationPath,
    "Unauthorized replacement.\n",
  );
  const calls = f.calls.length;
  const { run } = await f.run();
  assert.equal(run.pause.reason, "clarifications_changed");
  assert.equal(f.calls.length, calls);
  assert.deepEqual(run.pipelineState.customResults.accepted, earlier);
  assert.deepEqual(run.workspace.policy, paused.workspace.policy);
});

test("an authorized decision invalidating an accepted result requires revised planning", async (t) => {
  const f = await fixture(t, "combined", {
    beforeTurn({ saved }) {
      if (
        saved.pipelineState.compatibilityCheckRequired &&
        saved.activeTurn.phase !== "plan-context"
      )
        return {
          status: "PLAN_REVISION_REQUIRED",
          reason: "The answer invalidates the accepted source analysis.",
          evidence: [
            "The plan requires the accepted analysis as the summary's basis.",
          ],
          stepAssessment: {
            step: 2,
            subject: "Write summary",
            disposition: "CURRENT",
            evidence: [],
          },
        };
      if (
        saved.pipelineState.currentStep === 2 &&
        saved.activeTurn.phase === "implement"
      )
        return {
          status: "PRODUCT_DECISION_REQUIRED",
          summary: "",
          reason: "",
          customResult: null,
          question: "Which source governs the disputed conclusion?",
          whyBlocked: "The available sources support incompatible conclusions.",
          options: ["Use the accepted source", "Replace the accepted source"],
          evidence: ["The summary depends on the governing source."],
        };
    },
  });
  const { run: paused } = await f.run();
  assert.equal(paused.pause.reason, "product_decision_required");
  const earlier = structuredClone(paused.pipelineState.customResults.accepted);
  await writeFile(
    paused.pipelineState.clarificationPath,
    `${await readFile(paused.pipelineState.clarificationPath, "utf8")}\nReplace the accepted source.\n`,
  );
  const { run } = await f.run();
  assert.equal(run.pause.reason, "plan_revision_required");
  assert.deepEqual(run.pipelineState.customResults.accepted, earlier);
  assert.deepEqual(run.workspace.policy, paused.workspace.policy);
  assert.equal(
    f.calls.filter(
      (call) =>
        call.phase === "implement" &&
        call.step === 2 &&
        call.request.access === "workspace-write",
    ).length,
    1,
  );
});

test("result-only corrections restart combined convergence and count one fix", async (t) => {
  let finding = false;
  let fixed = false;
  let fixRoundsBeforeRepair = 0;
  let repairFixRounds = 0;
  const empty = { question: "", whyBlocked: "", options: [], evidence: [] };
  const f = await fixture(t, "combined", {
    afterTransition(saved) {
      if (
        fixed &&
        saved.pipelineState.currentStep === 1 &&
        saved.pipelineState.workflowState === "CHECK_AND_FIX"
      )
        repairFixRounds = saved.counters.fixRounds - fixRoundsBeforeRepair;
    },
    beforeTurn({ saved }) {
      const state = saved.pipelineState;
      if (state.currentStep !== 1) return;
      if (state.workflowState === "REVIEW" && !finding) {
        finding = true;
        return {
          status: "FINDINGS",
          findings: [
            {
              id: "R1",
              file: "source.md",
              problem: "The analysis omits a source citation.",
              reason: "The traceability criterion requires the citation.",
              suggestedAction: "Include the source citation in the analysis.",
            },
          ],
          ...empty,
        };
      }
      if (state.workflowState === "RESOLVE_FINDINGS" && !fixed) {
        fixed = true;
        fixRoundsBeforeRepair = saved.counters.fixRounds;
        return {
          status: "RESOLVED",
          reason: "",
          decisions: [
            {
              id: "R1",
              decision: "FIX",
              reason: "Cited source.md in the analysis.",
              evidence: [],
            },
          ],
          customResult: {
            ...state.customCandidate,
            analysis:
              "The conclusion follows source.md; the unavailable remote evidence remains explicit.",
          },
          ...empty,
        };
      }
    },
  });
  const { run } = await f.run();
  assert.equal(
    run.pipelineState.workflowState,
    "DONE",
    JSON.stringify(run.pause),
  );
  assert.ok(fixed);
  assert.equal(repairFixRounds, 1);
  assert.match(
    run.pipelineState.customResults.accepted[0].result.analysis,
    /source.md/u,
  );
  assert.equal(
    f.calls.filter(({ phase, step }) => phase === "review" && step === 1)
      .length,
    2,
  );
  assert.equal(
    f.calls.filter(({ phase, step }) => phase === "clean-confirm" && step === 1)
      .length,
    2,
  );
});

test("semantic-only finalization failure survives reconstruction and requires a result repair and fresh combined gates", async (t) => {
  let failed = false;
  let interrupted = false;
  let fixRoundsBeforeRepair;
  let repairFixRounds;
  let repairedContentFingerprint;
  const empty = { question: "", whyBlocked: "", options: [], evidence: [] };
  const f = await fixture(t, "combined", {
    afterTransition(saved) {
      if (
        fixRoundsBeforeRepair !== undefined &&
        saved.pipelineState.currentStep === 1 &&
        saved.pipelineState.workflowState === "CHECK_AND_FIX"
      ) {
        repairFixRounds = saved.counters.fixRounds - fixRoundsBeforeRepair;
        repairedContentFingerprint =
          saved.pipelineState.repositoryBaseline.contentFingerprint;
      }
    },
    beforeTurn({ saved }) {
      const state = saved.pipelineState;
      if (state.currentStep !== 1) return;
      if (state.workflowState === "FINALIZE" && !failed) {
        failed = true;
        return {
          status: "FAIL",
          skillPath: "",
          summary: "The analysis does not identify the cited source.",
          issues: [
            {
              id: "F1",
              command: "criterion:traceability",
              problem: "The analysis omits the source citation.",
              evidence: ["The analysis does not name source.md."],
            },
          ],
          requiredChecks: [],
          validationInfrastructure: [],
          checks: [],
          reason: "",
          ...empty,
        };
      }
      if (state.workflowState === "RESOLVE_FINDINGS") {
        if (!interrupted) {
          interrupted = true;
          throw Object.assign(new Error("Provider temporarily unavailable"), {
            recoverable: true,
          });
        }
        fixRoundsBeforeRepair = saved.counters.fixRounds;
        return {
          status: "RESOLVED",
          decisions: [
            {
              id: "F1",
              decision: "FIX",
              reason: "Cited source.md in the analysis.",
              evidence: [],
            },
          ],
          customResult: {
            ...state.customCandidate,
            analysis: "Conclusion from source.md.",
          },
          reason: "",
          ...empty,
        };
      }
    },
  });
  const { run: paused } = await f.run();
  assert.equal(paused.pause?.reason, "backend_unavailable");
  assert.equal(paused.pipelineState.finalizationResult.status, "FAIL");
  assert.deepEqual(paused.pipelineState.finalizationResult.checks, []);
  assert.equal(paused.pipelineState.customResults.accepted.length, 0);
  const failedFingerprint = paused.pipelineState.finalizationResult.fingerprint;
  const { run } = await f.run();
  assert.equal(
    run.pipelineState.workflowState,
    "DONE",
    JSON.stringify(run.pause),
  );
  assert.equal(repairFixRounds, 1);
  const accepted = run.pipelineState.customResults.accepted[0];
  assert.equal(accepted.result.analysis, "Conclusion from source.md.");
  assert.notEqual(accepted.resultFingerprint, failedFingerprint);
  assert.equal(
    repairedContentFingerprint,
    paused.pipelineState.repositoryBaseline.contentFingerprint,
  );
  for (const phase of ["check-and-fix", "clean-confirm", "review", "finalize"])
    assert.equal(
      f.calls.filter((call) => call.step === 1 && call.phase === phase).length,
      2,
    );
  assert.equal(
    f.calls.filter((call) => call.step === 1 && call.phase === "confirm")
      .length,
    1,
  );
  assert.ok(f.calls.every(({ role }) => role !== "arbiter"));
});

test("interrupted accepted-result publication advances without repeating implementation or confirmation", async (t) => {
  let interrupted = false;
  const failure = new Error("Acceptance response lost");
  const f = await fixture(t, "combined", {
    afterTransition(saved) {
      if (
        !interrupted &&
        saved.pipelineState.workflowState === "ACCEPT" &&
        saved.pipelineState.customResults.accepted.length === 1
      ) {
        interrupted = true;
        throw failure;
      }
    },
  });
  await assert.rejects(f.run(), (error) => error === failure);
  const saved = f.currentRun.pipelineState;
  assert.equal(saved.workflowState, "ACCEPT");
  assert.equal(saved.currentStep, 1);
  assert.equal(saved.customResults.pending, null);
  const [first] = saved.customResults.accepted;
  assert.equal(first.step, 1);
  const calls = f.calls.length;
  const { run } = await f.run();
  assert.equal(
    run.pipelineState.workflowState,
    "DONE",
    JSON.stringify(run.pause),
  );
  assert.ok(f.calls.slice(calls).every(({ step }) => step === 2));
  const { accepted, pending } = run.pipelineState.customResults;
  assert.equal(pending, null);
  assert.deepEqual(
    accepted.map(({ step }) => step),
    [1, 2],
  );
  assert.deepEqual(accepted[0], first);
  assert.equal(accepted[1].previous, first.receipt);
});

test("custom acceptance settles before an outage pauses the next implementation", async (t) => {
  const interruption = new Error("Output readiness interrupted acceptance");
  let interrupt = true;
  let unavailable = false;
  const preflights = [];
  let inspections = 0;
  const f = await fixture(t, "combined", {
    trusted: true,
    assertOutputReady(request) {
      if (interrupt && f.currentRun.pipelineState.workflowState === "ACCEPT") {
        interrupt = false;
        throw interruption;
      }
      return PROVIDER_REGISTRY.get("codex").assertWorkspaceReady(request);
    },
    trustedValidation: {
      async preflight() {
        if (!unavailable) return;
        const { workflowState, currentStep, customResults } =
          f.currentRun.pipelineState;
        preflights.push({
          workflowState,
          currentStep,
          accepted: customResults.accepted,
        });
        assert.equal(customResults.pending, null);
        throw Object.assign(new Error("Fixture capability unavailable"), {
          code: "ERR_TRUSTED_VALIDATION_CAPABILITY_UNAVAILABLE",
        });
      },
      async inspectRequirements() {
        inspections += 1;
        return { status: "READY", blockers: [] };
      },
    },
  });
  await assert.rejects(f.run(), (error) => error === interruption);
  const saved = f.currentRun;
  assert.equal(saved.pipelineState.workflowState, "ACCEPT");
  assert.equal(saved.pipelineState.currentStep, 1);
  assert.equal(saved.pipelineState.customResults.pending, null);
  assert.deepEqual(saved.pipelineState.customResults.accepted, []);
  const calls = f.calls.length;
  const checked = inspections;
  assert.equal(f.trustedCalls.length, 1);

  unavailable = true;
  const { run: paused } = await f.run();
  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pipelineState.currentStep, 2);
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(
    paused.pause.code,
    "ERR_TRUSTED_VALIDATION_CAPABILITY_UNAVAILABLE",
  );
  assert.equal(paused.pause.resumeState, "IMPLEMENT");
  assert.equal(paused.pipelineState.customResults.pending, null);
  assert.deepEqual(
    paused.pipelineState.customResults.accepted.map(({ step }) => step),
    [1],
  );
  assert.deepEqual(preflights, [
    {
      workflowState: "IMPLEMENT",
      currentStep: 2,
      accepted: paused.pipelineState.customResults.accepted,
    },
  ]);
  assert.equal(f.calls.length, calls);
  assert.equal(inspections, checked);
  assert.equal(f.trustedCalls.length, 1);
  assert.deepEqual(paused.counters, {
    ...saved.counters,
    fixRounds: 0,
    correctionRounds: 0,
  });

  const { validateRun } = getPipeline("plan-execution").workflow;
  validateRun(paused);
  assert.throws(
    () =>
      validateRun({
        ...paused,
        pause: { ...paused.pause, resumeState: "ACCEPT" },
      }),
    { message: "Plan-execution pause resume state is invalid." },
  );

  unavailable = false;
  const { run: completed } = await f.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.ok(f.calls.slice(calls).every(({ step }) => step === 2));
  assert.deepEqual(
    completed.pipelineState.customResults.accepted.map(({ step }) => step),
    [1, 2],
  );
  assert.deepEqual(
    completed.pipelineState.customResults.accepted[0],
    paused.pipelineState.customResults.accepted[0],
  );
});

test("output preparation saves its verified baseline with the identity before interrupted recovery", async (t) => {
  let interrupted = false;
  const failure = new Error("Prepared identity response lost");
  const f = await fixture(t, "combined", {
    missingOutputRoot: true,
    afterTransition(saved) {
      if (
        !interrupted &&
        saved.pipelineState.customResults?.preparation?.prepared
      ) {
        interrupted = true;
        throw failure;
      }
    },
    beforeTurn({ saved }) {
      const state = saved.pipelineState;
      if (state.currentStep !== 1 || saved.activeTurn.phase !== "implement")
        return;
      assert.deepEqual(state.customResults.preparedRoots, [prepared]);
      assert.deepEqual(
        state.repositoryBaseline.outputs[0].entry.identity,
        prepared.identity,
      );
    },
  });
  await assert.rejects(f.run(), (error) => error === failure);
  const state = f.currentRun.pipelineState;
  const prepared = state.customResults.preparation.prepared;
  assert.equal(Object.hasOwn(state.repositoryBaseline, "entries"), false);
  const record = state.repositoryBaseline.outputs.find(
    ({ path }) => path === prepared.path,
  );
  assert.equal(record.entry.kind, "directory");
  assert.deepEqual(record.entry.identity, prepared.identity);
  assert.equal(record.descendantCount, 0);
  assert.equal(
    f.calls.some(({ phase }) => phase === "implement"),
    false,
  );
  const { run } = await f.run();
  assert.equal(
    run.pipelineState.workflowState,
    "DONE",
    JSON.stringify(run.pause),
  );
  assert.equal(run.pipelineState.customResults.accepted.length, 2);
  assert.equal(f.calls.filter(({ phase }) => phase === "implement").length, 2);
});

test("existing output preparation after an authorized clarification edit survives reconstruction", async (t) => {
  let asked = false;
  let interrupted = false;
  const failure = new Error("Prepared identity response lost");
  const f = await fixture(t, "combined", {
    beforeTurn({ saved }) {
      if (asked || saved.pipelineState.workflowState !== "CLARIFY") return;
      asked = true;
      return {
        status: "QUESTIONS",
        questions: [
          {
            question: "Which source governs conflicting evidence?",
            whyItMatters: "It decides the summary basis.",
          },
        ],
        reason: "",
        stepAssessment: {
          step: 1,
          subject: "Analyze evidence",
          disposition: "CURRENT",
          evidence: [],
        },
        question: "",
        options: [],
        whyBlocked: "",
        evidence: [],
      };
    },
    afterTransition(saved) {
      if (
        !interrupted &&
        saved.pipelineState.customResults?.preparation?.prepared
      ) {
        interrupted = true;
        throw failure;
      }
    },
  });
  const { run: waiting } = await f.run();
  assert.equal(waiting.pause.reason, "clarification_answers_required");
  const baseline = waiting.pipelineState.repositoryBaseline;
  const path = waiting.pipelineState.clarificationPath;
  await writeFile(path, `${await readFile(path, "utf8")}\nUse source.md.\n`);
  await assert.rejects(f.run(), (error) => error === failure);
  const state = f.currentRun.pipelineState;
  assert.equal(state.customResults.preparation.intent.before.exists, true);
  assert.notEqual(
    state.repositoryBaseline.identityFingerprint,
    baseline.identityFingerprint,
  );
  assert.deepEqual(state.repositoryBaseline.outputs, baseline.outputs);
  const { run } = await f.run();
  assert.equal(
    run.pipelineState.workflowState,
    "DONE",
    JSON.stringify(run.pause),
  );
  assert.equal(run.pipelineState.customResults.accepted.length, 2);
});

test("custom resume prepares missing outputs after ledger initialization was interrupted", async (t) => {
  let interrupted = false;
  const failure = new Error("Ledger initialization response lost");
  const phases = [];
  const f = await fixture(t, "combined", {
    missingOutputRoot: true,
    afterTransition(saved) {
      const ledger = saved.pipelineState.customResults;
      if (
        !interrupted &&
        ledger !== null &&
        ledger.preparation === null &&
        ledger.preparedRoots.length === 0
      ) {
        interrupted = true;
        throw failure;
      }
      if (ledger?.preparedRoots.length && phases.length === 0)
        phases.push("prepared");
    },
    async beforeTurn({ saved }) {
      if (saved.activeTurn.phase !== "implement") return;
      const { preparation, preparedRoots } = saved.pipelineState.customResults;
      assert.equal(preparation, null);
      assert.equal(preparedRoots.length, 1);
      assert.ok((await lstat(preparedRoots[0].path)).isDirectory());
      phases.push(`implement-${saved.pipelineState.currentStep}`);
    },
  });
  await assert.rejects(f.run(), (error) => error === failure);
  await assert.rejects(lstat(join(f.projectPath, "reports")), {
    code: "ENOENT",
  });
  assert.deepEqual(phases, []);
  const { run } = await f.run();
  assert.equal(
    run.pipelineState.workflowState,
    "DONE",
    JSON.stringify(run.pause),
  );
  assert.deepEqual(phases, ["prepared", "implement-1", "implement-2"]);
  assert.equal(run.pipelineState.customResults.accepted.length, 2);
});
