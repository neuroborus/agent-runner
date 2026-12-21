import assert from "node:assert/strict";
import {
  lstat,
  open,
  readFile,
  realpath,
  rename,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { hostname } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import {
  createMcpControlPlane,
  createRunStore,
  getPipeline,
  main,
} from "../src/index.js";
import { PROVIDER_REGISTRY } from "../src/agents/index.js";
import { readProcessIdentity } from "../src/platform/index.js";
import { availabilityActivity } from "../src/state/availability.js";
import { reviewRejected } from "../pipelines/plan-execution/test/support/index.js";
import { availabilityFailure } from "./support/availability.js";
import {
  customExecutionFixture,
  publishExecution52Fixture,
} from "./support/index.js";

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

async function statusText(runner, runId) {
  let output = "";
  assert.equal(
    await main(["status", "--run", runId], {
      runner,
      stdout: { write: (chunk) => (output += chunk) },
      stderr: { write: (chunk) => assert.fail(chunk) },
    }),
    0,
  );
  return output;
}

test("custom terminal correction can request a frozen-check change", async (t) => {
  const prompts = [];
  const f = await fixture(t, "independent", {
    durable: true,
    trusted: true,
    beforeTurn({ saved, request }) {
      if (saved.activeTurn.phase !== "confirm") return;
      prompts.push(request.prompt);
      const { requiredChecks, pendingConfirmationCorrection } =
        saved.pipelineState;
      const [check] = requiredChecks;
      return {
        ...reviewRejected("R1"),
        inventoryChangeRequest: [
          {
            findingId: "R1",
            checkId: check.id,
            command:
              pendingConfirmationCorrection === null
                ? "node --check obsolete.js"
                : check.command,
            disposition: "REMOVE",
          },
        ],
      };
    },
  });
  const { run } = await f.run();
  assert.equal(run.pause.reason, "inventory_change_requested");
  assert.equal(prompts.length, 2);
  for (const prompt of prompts) {
    assert.match(
      prompt,
      /the current execution step requires a specific change/u,
    );
    assert.doesNotMatch(
      prompt,
      /this planned commit requires a specific change/u,
    );
  }
});

test("a durable inventory change request settles from its bound attempt and keeps its blocker", async (t) => {
  let privateValues = [];
  let confirmations = 0;
  const interrupted = new Error("Interrupted after durable publication.");
  let interruptMigration = true;
  let interruptReset = true;
  let interruptSettlement = true;
  let interruptRestoration = true;
  const f = await fixture(t, "independent", {
    durable: true,
    trusted: true,
    availabilityClock: () => Date.now() + 60_000,
    wrapRunStore: (store) => ({
      ...store,
      async recordInventoryChangeCertificate(...args) {
        await store.recordInventoryChangeCertificate(...args);
        throw interrupted;
      },
      async migrateRun(...args) {
        const run = await store.migrateRun(...args);
        if (interruptMigration) {
          interruptMigration = false;
          assert.equal(run.pipelineStateVersion, 53);
          assert.notEqual(run.pipelineState.inventoryChangeCertificate, null);
          throw interrupted;
        }
        return run;
      },
      async completeCertifiedInventoryChangeRecovery(...args) {
        const run = await store.completeCertifiedInventoryChangeRecovery(
          ...args,
        );
        if (interruptReset) {
          interruptReset = false;
          assert.equal(run.availabilityRetry, null);
          await assert.rejects(store.acquireRunLease(run.runId), {
            code: "ERR_RUN_LEASED",
          });
          throw interrupted;
        }
        return run;
      },
      async settleCheckpoint(...args) {
        const run = await store.settleCheckpoint(...args);
        if (
          interruptRestoration &&
          args[2]?.dispatch &&
          !interruptSettlement &&
          run.pause?.reason === "inventory_change_requested"
        ) {
          interruptRestoration = false;
          throw interrupted;
        }
        if (
          interruptSettlement &&
          run.pause?.reason === "inventory_change_requested"
        ) {
          interruptSettlement = false;
          throw interrupted;
        }
        return run;
      },
    }),
    beforeTurn({ saved }) {
      if (saved.activeTurn.phase !== "confirm") return;
      if (++confirmations === 1) throw availabilityFailure();
      const [check] = saved.pipelineState.requiredChecks;
      privateValues = [check.command, reviewRejected("R1").findings[0].problem];
      return {
        ...reviewRejected("R1"),
        inventoryChangeRequest: [
          {
            findingId: "R1",
            checkId: check.id,
            command: check.command,
            disposition: "REMOVE",
          },
        ],
      };
    },
  });
  await assert.rejects(f.run(), (error) => error === interrupted);
  const predecessor = await publishExecution52Fixture(f.store, f.runId);
  const pending = await createRunStore({ stateRoot: f.store.rootPath }).loadRun(
    f.runId,
  );
  assert.deepEqual(pending, predecessor);
  assert.notEqual(pending.pipelineState.inventoryChangeCertificate, null);
  assert.equal(pending.availabilityRetry.role, "reviewer");
  const counts = [f.calls.length, f.probes.length, f.trustedCalls.length];
  const lease = await f.store.acquireRunLease(f.runId);
  try {
    await assert.rejects(
      f.store.transitionRun(
        lease,
        { availabilityRetry: null },
        {
          activity: availabilityActivity(
            pending.availabilityRetry,
            "recovered",
          ),
        },
      ),
      { code: "ERR_INVALID_RUN_TRANSITION" },
    );
  } finally {
    await lease.release();
  }
  const outputParent = dirname(f.output);
  const movedParent = outputParent + "-moved";
  await rename(outputParent, movedParent);
  await symlink(movedParent, outputParent);
  try {
    await assert.rejects(f.run({ cold: true }));
    assert.deepEqual(await f.store.loadRun(f.runId), pending);
  } finally {
    await unlink(outputParent);
    await rename(movedParent, outputParent);
  }
  // Content drift after certification cannot substitute the saved evidence.
  await writeFile(
    join(f.projectPath, "source.md"),
    "Source changed after review.\n",
  );
  const processIdentity = await readProcessIdentity(process.pid);
  const stopSyncFailure = Object.assign(
    new Error("Stop settlement sync failed."),
    { code: "EIO" },
  );
  let launches = 0;
  let failReceipt = true;
  let hosted = false;
  const dispatches = [];
  const detached = createMcpControlPlane({
    runner: f.runner,
    runStore: {
      ...f.store,
      // The in-process child is a live dispatcher until onExit.
      async inspectDispatchOwner(owner) {
        return hosted ? "live" : f.store.inspectDispatchOwner(owner);
      },
      async beginAction(...args) {
        const action = await f.store.beginAction(...args);
        return {
          get record() {
            return action.record;
          },
          created: action.created,
          updateContext: action.updateContext,
          release: action.release,
          async complete(result) {
            if (failReceipt) {
              failReceipt = false;
              throw interrupted;
            }
            return action.complete(result);
          },
        };
      },
    },
    async launchRun(
      _runId,
      action,
      {
        dispatch,
        expectedRuntimeCompatibility,
        stopCheckpointRevision,
        onSpawn,
        onExit,
      },
    ) {
      launches += 1;
      dispatches.push(dispatch);
      // The fixture hosts the child in process. Its recorded predecessor
      // identity proves that no detached process remains after onExit.
      hosted = true;
      await onSpawn({
        pid: process.pid,
        hostname: hostname(),
        processIdentity: {
          ...processIdentity,
          startTicks: processIdentity.startTicks + "0",
        },
      });
      await assert.rejects(
        f.run({
          cold: true,
          action,
          dispatch,
          expectedRuntimeCompatibility,
          ...(stopCheckpointRevision === null
            ? {}
            : { stopCheckpointRevision }),
        }),
        (error) =>
          error ===
          (stopCheckpointRevision === null ? interrupted : stopSyncFailure),
      );
      hosted = false;
      onExit(1, null);
    },
  });
  const request = {
    runId: f.runId,
    expectedRevision: pending.revision,
    idempotencyKey: "continue-certified-inventory",
    action: null,
  };
  await assert.rejects(detached.runResume(request), {
    code: "ERR_DETACHED_START_FAILED",
  });
  assert.deepEqual(
    await f.store.inspectRecoveryDispatch(f.runId, dispatches[0]),
    {
      started: true,
      ready: false,
      retryable: true,
    },
  );
  await assert.rejects(detached.runResume(request), {
    code: "ERR_DETACHED_START_FAILED",
  });
  assert.deepEqual(
    await f.store.inspectRecoveryDispatch(f.runId, dispatches[1]),
    { started: true, ready: false, retryable: true },
  );
  await assert.rejects(
    detached.runResume(request),
    (error) => error === interrupted,
  );
  const paused = await f.store.loadRun(f.runId);
  assert.deepEqual(await detached.runResume(request), { runId: f.runId });
  assert.deepEqual(await detached.runResume(request), { runId: f.runId });
  assert.equal(launches, 3);
  assert.deepEqual(
    await f.store.inspectRecoveryDispatch(f.runId, dispatches[2]),
    { started: true, ready: true, retryable: false },
  );
  assert.deepEqual(
    [f.calls.length, f.probes.length, f.trustedCalls.length],
    counts,
  );
  assert.deepEqual(
    await f.store.inspectRecoveryDispatch(f.runId, dispatches[0]),
    {
      started: true,
      ready: false,
      retryable: false,
    },
  );
  const blocker = paused.pause;
  // CLI and MCP show the same bounded guidance and keep command and finding
  // prose private through wrapping, restoration and cancellation.
  const control = createMcpControlPlane({
    runner: f.runner,
    runStore: f.store,
  });
  async function surfaces(reason) {
    const status = await control.runStatus({ runId: f.runId });
    const text = await statusText(f.runner, f.runId);
    assert.equal(status.pause.reason, reason);
    assert.ok(status.pause.evidence.length <= 6);
    for (const line of [status.pause.explanation, ...status.pause.evidence]) {
      assert.ok(Buffer.byteLength(line) <= 512, line);
      assert.ok(text.includes(line), line);
    }
    for (const value of privateValues)
      assert.ok(!`${JSON.stringify(status)}${text}`.includes(value), value);
    return status.pause.evidence.join("\n");
  }
  assert.equal(privateValues.length, 2);
  const direct = await surfaces("inventory_change_requested");
  assert.match(direct, /Step 1 CONFIRM requested REMOVE for frozen check/u);
  assert.match(direct, /Next: cancel this run/u);
  assert.equal(blocker.reason, "inventory_change_requested");
  assert.equal(blocker.disposition, "REMOVE");
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pipelineState.inventoryChangeCertificate, null);
  assert.deepEqual(paused.runtimeCompatibility.runnerVersion, 6);

  const history = await f.store.loadRunHistory(f.runId);
  const index = history.events.findIndex(
    ({ state }) => state.pipelineState.inventoryChangeCertificate != null,
  );
  const certified = history.events[index];
  const attempt = certified.state.observations.attempts.at(-1);
  assert.equal(certified.activity.kind, "inventory-change-certified");
  assert.deepEqual(certified.state.activeTurn, {
    role: "reviewer",
    phase: "confirm",
  });
  assert.equal(attempt.status, "completed");
  assert.equal(attempt.responseBinding.attemptId, attempt.id);
  assert.equal(
    certified.state.pipelineState.inventoryChangeCertificate.attemptId,
    attempt.id,
  );
  assert.deepEqual(
    history.events.slice(index + 1).map(({ activity }) => activity.kind),
    [
      "dispatch-started",
      "migrated",
      "dispatch-started",
      "recovered",
      "dispatch-started",
      "certified-dispatch-ready",
    ],
  );
  assert.deepEqual(history.events.at(-1).state.pause, blocker);
  const migrated = history.events[index + 2];
  const admitted = history.events[index + 1].state;
  assert.deepEqual(migrated.state, {
    ...admitted,
    pipelineStateVersion: 53,
    runtimeCompatibility: { runnerVersion: 6, runStateVersion: 35 },
    revision: migrated.revision,
    updatedAt: migrated.state.updatedAt,
  });
  const reset = history.events[index + 4];
  assert.equal(reset.certifiedProviderReset, "availabilityRetry");
  const directory = await f.store.getRunDirectory(f.runId);
  const path = join(directory, "events.jsonl");
  const journal = await readFile(path, "utf8");
  const lines = journal.split("\n");
  const resetEvent = JSON.parse(lines[reset.revision - 1]);
  delete resetEvent.certifiedProviderReset;
  lines[reset.revision - 1] = JSON.stringify(resetEvent);
  await writeFile(path, lines.join("\n"));
  try {
    const coldStore = createRunStore({ stateRoot: f.store.rootPath });
    await assert.rejects(coldStore.loadRun(f.runId), {
      code: "ERR_INVALID_EVENT_LOG",
    });
  } finally {
    await writeFile(path, journal);
  }
  const { activities } = await f.store.readPublicActivity(f.runId, {
    afterRevision: pending.revision,
  });
  assert.equal(activities.at(-1).kind, "dispatch-ready");
  assert.ok(
    dispatches.every(({ id }) => !JSON.stringify(activities).includes(id)),
  );

  await assert.rejects(f.run({ cold: true }), {
    code: "ERR_INAPPLICABLE_RESUME_ACTION",
  });
  await f.runner.requestOperatorStop({
    runId: f.runId,
    kind: "pause_requested",
    expectedRevision: paused.revision,
    idempotencyKey: "pause-inventory-change",
  });
  const stopPending = await f.store.loadRun(f.runId);
  const stopRecovery = {
    ...request,
    expectedRevision: stopPending.revision,
    idempotencyKey: "recover-stop-inventory-change",
  };
  const handle = await open(path, "r");
  const prototype = Object.getPrototypeOf(handle);
  const sync = prototype.sync;
  await handle.close();
  let wrapped;
  const failedSync = t.mock.method(prototype, "sync", async function () {
    if (
      (await realpath(`/proc/self/fd/${this.fd}`)) === path &&
      (await readFile(path, "utf8")).includes('"reason":"operator_paused"')
    )
      throw stopSyncFailure;
    await sync.call(this);
  });
  try {
    await assert.rejects(detached.runResume(stopRecovery), {
      code: "ERR_DETACHED_START_FAILED",
    });
    wrapped = await f.store.loadRun(f.runId);
    assert.equal(wrapped.stopRequest.reconciledRevision, wrapped.revision);
    const { idempotencyKey, ...args } = stopRecovery;
    const action = await f.store.readAction({
      key: idempotencyKey,
      tool: "run_resume",
      arguments: args,
    });
    assert.equal(action.status, "intent");
  } finally {
    failedSync.mock.restore();
  }
  assert.deepEqual(await detached.runResume(stopRecovery), { runId: f.runId });
  assert.equal(launches, 4);
  assert.equal(wrapped.pause.reason, "operator_paused");
  assert.deepEqual(wrapped.pause.operatorResume.pause, blocker);
  assert.match(
    await surfaces("operator_paused"),
    /Next: cancel this run[^]*null resume only restores/u,
  );
  const restore = {
    ...request,
    expectedRevision: wrapped.revision,
    idempotencyKey: "restore-certified-inventory",
  };
  failReceipt = true;
  await assert.rejects(
    detached.runResume(restore),
    (error) => error === interrupted,
  );
  const restored = await f.store.loadRun(f.runId);
  assert.deepEqual(await detached.runResume(restore), { runId: f.runId });
  assert.equal(launches, 5);
  await assert.rejects(f.run({ cold: true }), {
    code: "ERR_INAPPLICABLE_RESUME_ACTION",
  });
  assert.deepEqual(restored.pause, blocker);
  assert.equal(restored.activeTurn, null);
  assert.equal(await surfaces("inventory_change_requested"), direct);

  await f.runner.requestOperatorStop({
    runId: f.runId,
    kind: "cancel_requested",
    expectedRevision: restored.revision,
    idempotencyKey: "cancel-inventory-change",
  });
  const { run: canceled } = await f.run({ cold: true });
  assert.equal(canceled.pipelineState.workflowState, "CANCELED");
  assert.equal(canceled.pause.reason, "operator_canceled");
  assert.deepEqual(canceled.pause.operatorResume.pause, blocker);
  const pauseCheckpoint = stopPending.stopRequest.checkpoint.revision;
  assert.equal(
    await f.store.inspectStopRecovery(f.runId, pauseCheckpoint),
    true,
  );
  assert.equal(
    await f.store.inspectStopRecovery(f.runId, pauseCheckpoint + 1),
    false,
  );
  const settled = await surfaces("operator_canceled");
  assert.doesNotMatch(settled, /Next: cancel this run|null resume/u);
  assert.match(
    settled,
    /this run is canceled; verify that its execution ownership retired[^]*fresh discovery/u,
  );
  assert.deepEqual(
    canceled.pipelineState.requiredChecks,
    paused.pipelineState.requiredChecks,
  );
});
