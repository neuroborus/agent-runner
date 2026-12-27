import assert from "node:assert/strict";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { normalizeAdapterFailure } from "../../../src/agents/index.js";
import { planExecutionPipeline, runPlanExecution } from "../src/index.js";
import {
  CLEAN_CONFIRM_SCHEMA,
  FINALIZATION_SCHEMA,
  REVIEW_SCHEMA,
} from "../src/schemas.js";
import {
  PLAN,
  SOURCE_SESSION,
  arbitrationResolved,
  bootstrapReady,
  checkAndFix,
  clarificationReady,
  clarificationQuestions,
  cleanConfirmation,
  createFixture,
  createRevision55Fixture,
  environmentBlocked,
  finalizationFailed,
  finalizationPassed,
  implementationBlocked,
  implementationCompleted,
  reconciliationDisagreement,
  reconciliationResolved,
  resolution,
  reviewApproved,
  reviewFindings,
  reviewProductDecision,
} from "./support/index.js";

function exhaustedCodexTurnFailure(diagnosticClass = "turn_other") {
  return normalizeAdapterFailure(
    "codex",
    Object.assign(new Error("DO_NOT_RETAIN_NATIVE_MESSAGE"), {
      code: "ERR_CODEX_TURN_FAILED",
      diagnosticClass,
      recoverable: true,
      additionalDetails: "DO_NOT_RETAIN_ADDITIONAL_DETAILS",
    }),
  );
}

test("local Codex schema and structured bad-request failures stay terminal at CONFIRM", async (t) => {
  for (const mode of ["independent", "lazy"]) {
    for (const [code, diagnosticClass] of [
      ["ERR_INVALID_CODEX_SCHEMA", undefined],
      ["ERR_CODEX_TURN_FAILED", "turn_bad_request"],
    ]) {
      await t.test(`${mode}/${code}`, async (t) => {
        let failures = 0;
        const fixture = await createFixture(t, {
          mode,
          workWorker: [
            implementationCompleted(),
            checkAndFix(),
            cleanConfirmation(),
            finalizationPassed(),
          ],
          onRoleRun(_role, request) {
            if (
              [REVIEW_SCHEMA, CLEAN_CONFIRM_SCHEMA].includes(request.schema)
            ) {
              failures += 1;
              throw normalizeAdapterFailure(
                "codex",
                Object.assign(new Error("DO_NOT_RETAIN_NATIVE_MESSAGE"), {
                  code,
                  diagnosticClass,
                  recoverable: false,
                  additionalDetails: "DO_NOT_RETAIN_ADDITIONAL_DETAILS",
                }),
              );
            }
          },
        });

        await assert.rejects(fixture.run(), (error) => {
          assert.equal(error.code, code);
          assert.equal(error.diagnosticClass, diagnosticClass);
          assert.equal(error.recoverable, false);
          assert.equal(error.failureClass, undefined);
          assert.equal(error.cause, undefined);
          return true;
        });
        assert.equal(failures, 1);
        assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
        assert.deepEqual(fixture.currentRun.pause, {
          reason: "internal_failure",
          code,
          ...(diagnosticClass === undefined ? {} : { diagnosticClass }),
        });
        assert.equal(fixture.currentRun.activeTurn, null);
        assert.equal(fixture.currentRun.counters.correctionRounds, 0);
        assert.equal(fixture.currentRun.pipelineState.pendingCommit, null);
        assert.equal(
          fixture.calls.worker.filter(({ access }) => access === "local-commit")
            .length,
          0,
        );
        assert.equal(
          fixture.calls.worker.filter(
            ({ schema }) => schema === FINALIZATION_SCHEMA,
          ).length,
          1,
        );
        assert.doesNotMatch(
          JSON.stringify({
            run: fixture.currentRun,
            transitions: fixture.transitions,
          }),
          /DO_NOT_RETAIN|backend_unavailable|provider-structured-output/u,
        );
        if (mode === "lazy") {
          assert.equal(fixture.calls.reviewer.length, 0);
          assert.equal(fixture.calls.arbiter.length, 0);
        }
      });
    }
  }
});

test("repeated recoverable Codex failures pause at terminal CONFIRM without replaying finalized work", async (t) => {
  for (const mode of ["independent", "lazy"]) {
    for (const diagnosticClass of ["turn_other", "turn_server_overloaded"]) {
      await t.test(`${mode}/${diagnosticClass}`, async (t) => {
        let failures = 0;
        const fixture = await createFixture(t, {
          mode,
          workWorker: [
            implementationCompleted(),
            checkAndFix(),
            cleanConfirmation(),
            finalizationPassed(),
          ],
          onRoleRun(_role, request) {
            if (
              [REVIEW_SCHEMA, CLEAN_CONFIRM_SCHEMA].includes(request.schema) &&
              failures < 2
            ) {
              failures += 1;
              throw exhaustedCodexTurnFailure(diagnosticClass);
            }
          },
        });

        const firstPause = await fixture.run();
        const secondPause = await fixture.run();
        for (const paused of [firstPause, secondPause]) {
          assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
          assert.deepEqual(paused.pause, {
            code: "ERR_CODEX_TURN_FAILED",
            resumeState: "CONFIRM",
            reason: "backend_unavailable",
          });
          assert.equal(paused.activeTurn, null);
          assert.equal(paused.pipelineState.finalizationResult.status, "PASS");
          assert.equal(
            paused.pipelineState.finalizedFingerprint,
            paused.pipelineState.repositoryBaseline.contentFingerprint,
          );
          assert.equal(paused.pipelineState.reviewedFingerprint, null);
          assert.equal(paused.pipelineState.pendingCommit, null);
          assert.deepEqual(paused.counters, firstPause.counters);
          assert.deepEqual(
            paused.pipelineState.finalizationResult,
            firstPause.pipelineState.finalizationResult,
          );
        }
        assert.equal(failures, 2);
        assert.equal(
          fixture.calls.worker.filter(({ access }) => access === "local-commit")
            .length,
          0,
        );
        const completed = await fixture.run();
        assert.equal(completed.pipelineState.workflowState, "DONE");
        assert.equal(
          fixture.calls.worker.filter(({ prompt }) =>
            prompt.includes("Implement the changes"),
          ).length,
          1,
        );
        assert.equal(
          fixture.calls.worker.filter(
            ({ schema }) => schema === FINALIZATION_SCHEMA,
          ).length,
          1,
        );
        assert.equal(
          fixture.calls.worker.filter(({ access }) => access === "local-commit")
            .length,
          1,
        );
        assert.doesNotMatch(
          JSON.stringify(fixture.transitions),
          /DO_NOT_RETAIN/u,
        );
        if (mode === "lazy") {
          assert.equal(fixture.calls.reviewer.length, 0);
          assert.equal(fixture.calls.arbiter.length, 0);
        }
      });
    }
  }
});

test("reconciles safe writable content before pausing an opaque Codex failure", async (t) => {
  let rejected = false;
  const fixture = await createFixture(t, {
    async onRoleRun(_role, request) {
      if (request.prompt.includes("Implement the changes") && !rejected) {
        rejected = true;
        await writeFile(
          join(request.cwd, "partial.txt"),
          "safe partial progress\n",
        );
        throw exhaustedCodexTurnFailure();
      }
    },
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.resumeState, "IMPLEMENT");
  assert.equal(paused.pipelineState.repositoryBaseline.clean, false);
  assert.equal(
    await readFile(join(fixture.projectPath, "partial.txt"), "utf8"),
    "safe partial progress\n",
  );
  assert.equal((await fixture.run()).pipelineState.workflowState, "DONE");
  assert.equal(
    await readFile(join(fixture.projectPath, "partial.txt"), "utf8"),
    "safe partial progress\n",
  );
  assert.doesNotMatch(JSON.stringify(fixture.transitions), /DO_NOT_RETAIN/u);
});

test("repository safety violations take precedence over opaque Codex failures", async (t) => {
  for (const violation of ["read-only-content", "refs", "remote", "identity"]) {
    await t.test(violation, async (t) => {
      const fixture = await createFixture(t, {
        async onRoleRun(_role, request, _count, repository) {
          const applies =
            violation === "read-only-content"
              ? request.schema === REVIEW_SCHEMA
              : request.prompt.includes("Implement the changes");
          if (!applies) {
            return;
          }
          if (violation === "read-only-content") {
            await writeFile(
              join(request.cwd, "unexpected.txt"),
              "unsafe mutation\n",
            );
          } else if (violation === "refs") {
            repository.changeRefs();
          } else if (violation === "remote") {
            repository.changeRemote();
          } else {
            repository.changeIdentity();
          }
          throw exhaustedCodexTurnFailure();
        },
      });
      const paused = await fixture.run();
      assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(
        paused.pause.reason,
        {
          "read-only-content": "read_only_agent_mutated_repository",
          refs: "unexpected_git_ref_change",
          remote: "unexpected_remote_configuration_change",
          identity: "unexpected_git_identity_change",
        }[violation],
      );
      assert.equal(
        fixture.calls.worker.filter(({ access }) => access === "local-commit")
          .length,
        0,
      );
      assert.equal(
        fixture.transitions.some(
          ({ patch }) => patch?.pause?.reason === "backend_unavailable",
        ),
        false,
      );
      assert.doesNotMatch(
        JSON.stringify(fixture.transitions),
        /DO_NOT_RETAIN/u,
      );
    });
  }
});

test("rejects task and Git-control drift before interrupted writable recovery", async (t) => {
  for (const drift of ["plan", "identity"]) {
    await t.test(drift, async (t) => {
      let interrupt = true;
      const fixture = await createFixture(t, {
        onRoleRun(role, request) {
          if (
            role === "worker" &&
            request.prompt.includes("Implement the changes") &&
            interrupt
          ) {
            interrupt = false;
            const error = new Error("Provider interrupted.");
            error.recoverable = true;
            throw error;
          }
        },
      });
      const paused = await fixture.run();
      Object.assign(fixture.currentRun, {
        activeTurn: { role: "worker", phase: "implement" },
        pause: null,
        pipelineState: {
          ...paused.pipelineState,
          workflowState: "IMPLEMENT",
        },
      });
      if (drift === "plan") {
        await writeFile(join(fixture.taskPath, "plan.md"), `${PLAN}\nDrift.\n`);
      } else {
        fixture.repository.changeIdentity();
      }

      const rejected = await fixture.run();
      assert.equal(
        rejected.pause.reason,
        drift === "plan"
          ? "task_input_changed"
          : "unexpected_git_identity_change",
      );
      assert.deepEqual(rejected.activeTurn, {
        role: "worker",
        phase: "implement",
      });
    });
  }
});

test("counts a recovered correction that removes partial content", async (t) => {
  let interrupt = true;
  const fixture = await createFixture(t, {
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("For each finding below") &&
        interrupt
      ) {
        interrupt = false;
        const error = new Error("Provider interrupted.");
        error.recoverable = true;
        throw error;
      }
      if (
        role === "worker" &&
        request.prompt.includes("For each finding below")
      ) {
        await rm(join(request.cwd, "partial-fix.txt"));
      }
    },
    workReviewer: [reviewFindings("R1"), reviewApproved()],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
    ],
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.resumeState, "RESOLVE_FINDINGS");
  await writeFile(
    join(fixture.projectPath, "partial-fix.txt"),
    "partial fix\n",
  );
  Object.assign(fixture.currentRun, {
    activeTurn: { role: "worker", phase: "resolve-findings" },
    pause: null,
    pipelineState: {
      ...paused.pipelineState,
      workflowState: "RESOLVE_FINDINGS",
    },
  });

  const completed = await fixture.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.counters.fixRounds, 1);
  await assert.rejects(readFile(join(fixture.projectPath, "partial-fix.txt")), {
    code: "ENOENT",
  });
});

test("clears a reconciled correction marker without replaying the turn", async (t) => {
  const processLoss = new Error(
    "Process stopped after correction reconciliation.",
  );
  const fixture = await createFixture(t, {
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("For each finding below")
      ) {
        await writeFile(
          join(fixture.projectPath, "reconciled-fix.txt"),
          "reconciled fix\n",
        );
      }
    },
    workReviewer: [reviewFindings("R1"), reviewApproved()],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
    ],
  });
  const transition = fixture.runtime.transition;
  const finishAgentTurn = fixture.runtime.finishAgentTurn;
  let processStopped = false;
  fixture.runtime.transition = async (patch, options) => {
    if (processStopped) {
      throw processLoss;
    }
    const next = await transition(patch, options);
    if (
      next.activeTurn?.phase === "resolve-findings" &&
      next.pipelineState.writableResult?.stage === "ready" &&
      next.pipelineState.pendingCorrection
    ) {
      processStopped = true;
    }
    return next;
  };
  fixture.runtime.finishAgentTurn = async (turn) => {
    if (processStopped) {
      throw processLoss;
    }
    return finishAgentTurn(turn);
  };

  await assert.rejects(fixture.run(), (error) => error === processLoss);
  assert.deepEqual(fixture.currentRun.activeTurn, {
    role: "worker",
    phase: "resolve-findings",
  });
  assert.equal(
    fixture.currentRun.pipelineState.workflowState,
    "RESOLVE_FINDINGS",
  );
  assert.equal(fixture.currentRun.pipelineState.pendingCorrection, true);
  assert.equal(fixture.currentRun.counters.fixRounds, 1);
  const resolutionTurns = fixture.calls.worker.filter(({ prompt }) =>
    prompt.includes("For each finding below"),
  ).length;

  processStopped = false;
  fixture.runtime.transition = transition;
  fixture.runtime.finishAgentTurn = finishAgentTurn;
  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.activeTurn, null);
  assert.equal(completed.counters.fixRounds, 1);
  assert.equal(
    fixture.calls.worker.filter(({ prompt }) =>
      prompt.includes("For each finding below"),
    ).length,
    resolutionTurns,
  );
});

test("treats emptied required inputs as drift on resume", async (t) => {
  for (const file of ["task.md", "plan.md"]) {
    await t.test(file, async (t) => {
      let changed = false;
      const fixture = await createFixture(t, {
        async onTransition(run) {
          if (!changed && run.pipelineState.workflowState === "IMPLEMENT") {
            changed = true;
            await writeFile(join(run.taskPath, file), "");
          }
        },
      });

      const result = await fixture.run();

      assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(result.pause.reason, "task_input_changed");
      assert.equal(result.pipelineState.currentStep, null);
      assert.equal(result.pipelineState.resolvedSummary, null);
    });
  }
});

test("pauses when the repository changes at the implementation boundary", async (t) => {
  let changed = false;
  const fixture = await createFixture(t, {
    async onTransition(run) {
      if (!changed && run.pipelineState.workflowState === "IMPLEMENT") {
        changed = true;
        await writeFile(
          join(run.projectPath, "source.js"),
          "externally changed\n",
        );
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "unsafe_git_state");
  assert.equal(result.pause.code, "ERR_READ_ONLY_REPOSITORY_CHANGED");
  assert.notEqual(result.pipelineState.resolvedSummary, null);
});

test("retries an unavailable bootstrap Arbiter without repeating bootstrap", async (t) => {
  const arbiterCapabilities = { readOnly: false };
  const fixture = await createFixture(t, {
    arbiter: [arbitrationResolved()],
    capabilities: { arbiter: arbiterCapabilities },
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationDisagreement(),
    ],
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.resumeState, "BOOTSTRAP");
  assert.equal(
    paused.pipelineState.bootstrapDisagreement.description.length > 0,
    true,
  );
  assert.equal(fixture.calls.worker.length, 3);
  arbiterCapabilities.readOnly = true;

  const resumed = await fixture.run();

  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(fixture.calls.worker.length, 6);
  assert.equal(fixture.calls.reviewer.length, 3);
  assert.equal(fixture.calls.arbiter.length, 1);
  assert.equal(fixture.probeCalls.arbiter, 2);
  assert.equal(
    fixture.calls.worker.filter(({ prompt }) =>
      prompt.includes("Provide a concise bootstrap summary"),
    ).length,
    1,
  );
});

test("pauses and explicitly resumes an exhausted lazy correction without recounting", async (t) => {
  const invalid = { ...checkAndFix(), DO_NOT_PERSIST: "private output" };
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      invalid,
      invalid,
      checkAndFix(),
      cleanConfirmation(),
    ],
  });

  const paused = await fixture.run();
  const projected = planExecutionPipeline.projections.pause(paused);

  assert.equal(paused.pause.reason, "lazy_output_invalid");
  assert.equal(paused.pause.resumeState, "CHECK_AND_FIX");
  assert.equal(paused.pipelineState.pendingLazyCorrection.attempt, 1);
  assert.equal(paused.pipelineState.lazyCorrections.length, 1);
  assert.equal(paused.counters.fixRounds, 0);
  assert.doesNotMatch(JSON.stringify(paused), /private output/u);
  assert.doesNotMatch(
    JSON.stringify(projected),
    /DO_NOT_PERSIST|private output/u,
  );
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.counters.fixRounds, 1);
  assert.equal(
    fixture.calls.worker.filter(({ prompt }) =>
      prompt.includes("Pending correction diagnostic batch"),
    ).length,
    2,
  );
});

test("reconstructs an interrupted pending lazy correction without recounting", async (t) => {
  const processLoss = new Error("Process stopped during lazy correction.");
  let interrupted = false;
  let processStopped = false;
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      { ...checkAndFix(), unexpected: "rejected" },
      checkAndFix(),
      cleanConfirmation(),
    ],
    onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Pending correction diagnostic batch") &&
        !interrupted
      ) {
        interrupted = true;
        processStopped = true;
        throw processLoss;
      }
    },
  });
  const finishAgentTurn = fixture.runtime.finishAgentTurn;
  const transition = fixture.runtime.transition;
  fixture.runtime.finishAgentTurn = async (turn) => {
    if (processStopped) {
      throw processLoss;
    }
    return finishAgentTurn(turn);
  };
  fixture.runtime.transition = async (patch, options) => {
    if (processStopped) {
      throw processLoss;
    }
    return transition(patch, options);
  };

  await assert.rejects(fixture.run(), (cause) => cause === processLoss);
  assert.deepEqual(fixture.currentRun.activeTurn, {
    role: "worker",
    phase: "check-and-fix",
  });
  assert.equal(fixture.currentRun.pipelineState.lazyCorrections.length, 1);
  assert.equal(
    fixture.currentRun.pipelineState.pendingLazyCorrection.attempt,
    1,
  );
  assert.equal(fixture.currentRun.counters.fixRounds ?? 0, 0);

  processStopped = false;
  fixture.runtime.finishAgentTurn = finishAgentTurn;
  fixture.runtime.transition = transition;
  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.counters.fixRounds, 1);
  const correctionCalls = fixture.calls.worker.filter(({ prompt }) =>
    prompt.includes("Pending correction diagnostic batch"),
  );
  assert.equal(correctionCalls.length, 2);
  assert.ok(correctionCalls.every(({ session }) => session === undefined));
});

test("resumes repeated lazy finalization after an interrupted evidence transition", async (t) => {
  const processLoss = new Error(
    "Process stopped before finalization advancement.",
  );
  const { fixture, trustedOutcomes } = await createRevision55Fixture(t, {
    resumeFinalization: true,
    trustedOutcomes: ["PASS", "PASS", "PASS"],
  });
  const transition = fixture.runtime.transition;
  let interrupted = false;
  let stopped = false;
  fixture.runtime.transition = async (patch, options) => {
    if (stopped) {
      throw processLoss;
    }
    if (
      !interrupted &&
      options.activity?.phase === "finalization" &&
      patch.pipelineState.workflowState === "CONFIRM" &&
      patch.pipelineState.finalizationCorrections.length === 1 &&
      patch.pipelineState.finalizationResult !== null
    ) {
      interrupted = true;
      stopped = true;
      throw processLoss;
    }
    return transition(patch, options);
  };

  await assert.rejects(
    fixture.run({ trustedChecks: ["service-check"] }),
    (cause) => cause === processLoss,
  );
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FINALIZE");
  assert.equal(fixture.currentRun.pipelineState.finalizationResult, null);
  assert.equal(
    fixture.currentRun.pipelineState.pendingFinalizationCorrection,
    null,
  );
  assert.equal(
    fixture.currentRun.pipelineState.finalizationCorrections.length,
    1,
  );

  stopped = false;
  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(trustedOutcomes.length, 3);
  assert.equal(
    fixture.transitions.filter(
      ({ options }) => options.activity?.kind === "finalization-correction",
    ).length,
    1,
  );
});

test("resumes a reconciled lazy check/fix without replay or recounting", async (t) => {
  const processLoss = new Error(
    "Process stopped after lazy fix reconciliation.",
  );
  let changed = false;
  const fixture = await createFixture(t, {
    mode: "lazy",
    sourceSession: SOURCE_SESSION,
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      checkAndFix("CHANGED"),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("If you find any problems, fix them") &&
        !changed
      ) {
        changed = true;
        await writeFile(
          join(request.cwd, "reconciled-lazy-fix.txt"),
          "fixed\n",
        );
      }
    },
  });
  const snapshot = fixture.runtime.git.snapshot;
  const transition = fixture.runtime.transition;
  const finishAgentTurn = fixture.runtime.finishAgentTurn;
  let processStopped = false;
  fixture.runtime.git.snapshot = async (options) => {
    if (
      changed &&
      !processStopped &&
      fixture.currentRun.activeTurn?.phase === "check-and-fix"
    ) {
      processStopped = true;
      throw processLoss;
    }
    return snapshot(options);
  };
  fixture.runtime.transition = async (patch, options) => {
    if (processStopped) {
      throw processLoss;
    }
    return transition(patch, options);
  };
  fixture.runtime.finishAgentTurn = async (turn) => {
    if (processStopped) {
      throw processLoss;
    }
    return finishAgentTurn(turn);
  };

  await assert.rejects(fixture.run(), (error) => error === processLoss);
  assert.deepEqual(fixture.currentRun.activeTurn, {
    role: "worker",
    phase: "check-and-fix",
  });
  assert.equal(fixture.currentRun.pipelineState.workflowState, "CHECK_AND_FIX");
  assert.equal(fixture.currentRun.counters.fixRounds, 0);
  const callsBeforeResume = fixture.calls.worker.length;

  processStopped = false;
  fixture.runtime.git.snapshot = snapshot;
  fixture.runtime.transition = transition;
  fixture.runtime.finishAgentTurn = finishAgentTurn;
  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.activeTurn, null);
  assert.equal(result.counters.fixRounds, 2);
  assert.equal(
    fixture.calls.worker.filter(({ prompt }) =>
      prompt.includes("If you find any problems, fix them"),
    ).length,
    2,
  );
  assert.ok(fixture.calls.worker.length > callsBeforeResume);
  assert.equal(
    fixture.calls.worker.filter(({ session }) => session?.mode === "fork")
      .length,
    1,
  );
});

test("resumes a checkpointed unchanged lazy check without replay", async (t) => {
  const processLoss = new Error("Process stopped after lazy check checkpoint.");
  const fixture = await createFixture(t, {
    mode: "lazy",
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
    ],
  });
  const transition = fixture.runtime.transition;
  const finishAgentTurn = fixture.runtime.finishAgentTurn;
  let processStopped = false;
  fixture.runtime.transition = async (patch, options) => {
    if (processStopped) {
      throw processLoss;
    }
    const next = await transition(patch, options);
    if (next.pipelineState.workflowState === "CLEAN_CONFIRM") {
      processStopped = true;
      throw processLoss;
    }
    return next;
  };
  fixture.runtime.finishAgentTurn = async (turn) => {
    if (processStopped) {
      throw processLoss;
    }
    return finishAgentTurn(turn);
  };

  await assert.rejects(fixture.run(), (error) => error === processLoss);
  assert.equal(fixture.currentRun.activeTurn, null);
  assert.equal(fixture.currentRun.pipelineState.workflowState, "CLEAN_CONFIRM");
  assert.equal(fixture.currentRun.counters.fixRounds, 1);

  processStopped = false;
  fixture.runtime.transition = transition;
  fixture.runtime.finishAgentTurn = finishAgentTurn;
  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 1);
  assert.equal(
    fixture.calls.worker.filter(({ prompt }) =>
      prompt.includes("If you find any problems, fix them"),
    ).length,
    1,
  );
});

test("reconstructs an ownerless lazy candidate confirmation without recounting", async (t) => {
  let interrupted = false;
  const fixture = await createFixture(t, {
    mode: "lazy",
    sourceSession: SOURCE_SESSION,
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
    ],
    onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Return CLEAN only") &&
        !interrupted
      ) {
        interrupted = true;
        const error = new Error("Provider interrupted during confirmation.");
        error.recoverable = true;
        throw error;
      }
    },
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.resumeState, "CLEAN_CONFIRM");
  Object.assign(fixture.currentRun, {
    activeTurn: { role: "worker", phase: "clean-confirm" },
    pause: null,
    pipelineState: {
      ...paused.pipelineState,
      workflowState: "CLEAN_CONFIRM",
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.fixRounds, 1);
  assert.equal(result.counters.correctionRounds, 0);
  const confirmationCalls = fixture.calls.worker.filter(({ prompt }) =>
    prompt.includes("Return CLEAN only"),
  );
  assert.equal(confirmationCalls.length, 3);
  assert.equal(confirmationCalls[1].session, undefined);
  assert.equal(
    fixture.calls.worker.filter(({ session }) => session?.mode === "fork")
      .length,
    1,
  );
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("restores an eligible lazy source fork before resumable launch recovery", async (t) => {
  let rejectBeforeSpawn = true;
  let successfulForks = 0;
  const fixture = await createFixture(t, {
    mode: "lazy",
    sourceSession: SOURCE_SESSION,
    worker: [clarificationReady(), bootstrapReady("Worker")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      checkAndFix(),
      cleanConfirmation(),
    ],
    onRoleRun(role, request) {
      if (role !== "worker" || request.session?.mode !== "fork") return;
      if (rejectBeforeSpawn) {
        rejectBeforeSpawn = false;
        throw Object.assign(
          new Error("Provider process exited before spawn."),
          {
            code: "ERR_BACKEND_UNAVAILABLE",
            recoverable: true,
            launchRecovery: Object.freeze({
              failureClass: "launch_process_exited",
              checkpoint: "spawn",
            }),
          },
        );
      }
      successfulForks += 1;
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.deepEqual(paused.pause, {
    code: "ERR_BACKEND_UNAVAILABLE",
    resumeState: "CLARIFY",
    launchRecovery: {
      failureClass: "launch_process_exited",
      checkpoint: "spawn",
    },
    reason: "backend_unavailable",
  });
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.pipelineState.lazySourceForkConsumed, false);
  assert.deepEqual(paused.sessionLineage.children, []);
  assert.equal(paused.counters.fixRounds, 0);
  assert.equal(paused.counters.correctionRounds, 0);
  assert.equal(paused.pipelineState.pendingCommit, null);
  assert.deepEqual(paused.pipelineState.completedCommits, []);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    0,
  );

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(successfulForks, 1);
  assert.equal(
    fixture.calls.worker.filter(({ session }) => session?.mode === "fork")
      .length,
    2,
  );
  assert.equal(completed.pipelineState.lazySourceForkConsumed, true);
  assert.equal(completed.sessionLineage.children.length, 1);
  assert.equal(completed.counters.fixRounds, 1);
  assert.equal(completed.counters.correctionRounds, 0);
  assert.equal(completed.pipelineState.completedCommits.length, 1);
  assert.equal(
    fixture.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
});

test("preserves workspace changes after a Claude usage rejection", async (t) => {
  let interruptImplementation = true;
  const fixture = await createFixture(t, {
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Implement the changes") &&
        interruptImplementation
      ) {
        interruptImplementation = false;
        await writeFile(
          join(request.cwd, "source.js"),
          "export const value = 2;\n",
        );
        const error = new Error("Claude usage capacity is unavailable.");
        error.code = "ERR_CLAUDE_USAGE_LIMIT";
        error.recoverable = true;
        throw error;
      }
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.code, "ERR_CLAUDE_USAGE_LIMIT");
  assert.equal(paused.pause.resumeState, "IMPLEMENT");

  const resumed = await fixture.run();

  assert.equal(resumed.pipelineState.workflowState, "DONE");
  assert.equal(
    await readFile(join(fixture.projectPath, "source.js"), "utf8"),
    "export const value = 2;\n",
  );
});

test("fails closed after an ambiguous writable Claude process failure", async (t) => {
  let interrupted = false;
  const fixture = await createFixture(t, {
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Implement the changes") &&
        !interrupted
      ) {
        interrupted = true;
        await writeFile(
          join(request.cwd, "source.js"),
          "export const value = 2;\n",
        );
        const error = new Error("provider-native secret text");
        error.code = "ERR_CLAUDE_PROCESS_INTERRUPTED";
        error.ambiguous = true;
        throw error;
      }
    },
  });

  await assert.rejects(
    fixture.run(),
    (error) => error.code === "ERR_CLAUDE_PROCESS_INTERRUPTED",
  );

  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(fixture.currentRun.pause.reason, "internal_failure");
  assert.equal(fixture.currentRun.pause.code, "ERR_CLAUDE_PROCESS_INTERRUPTED");
  assert.equal(
    await readFile(join(fixture.projectPath, "source.js"), "utf8"),
    "export const value = 2;\n",
  );
  assert.doesNotMatch(JSON.stringify(fixture.transitions), /provider-native/u);
});

test("retries implementation after an environment blocker clears", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [
      implementationBlocked(),
      implementationCompleted(),
      finalizationPassed(),
    ],
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pause.resumeState, "IMPLEMENT");

  const resumed = await fixture.run();

  assert.equal(resumed.pipelineState.workflowState, "DONE");
});

test("retries unchanged loopback-blocked finding resolution", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [
      implementationCompleted(),
      finalizationFailed("F1"),
      environmentBlocked(
        "The required loopback endpoint is unavailable.",
        "The validation client could not connect to its loopback service.",
      ),
      resolution({ id: "F1", decision: "FIX" }),
      finalizationPassed(),
    ],
  });

  const paused = await fixture.run();

  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pause.resumeState, "RESOLVE_FINDINGS");
  assert.equal(paused.pipelineState.finalizationResult.status, "FAIL");
  assert.deepEqual(paused.pause.evidence, [
    "The validation client could not connect to its loopback service.",
  ]);

  const resumed = await fixture.run();
  assert.equal(resumed.pipelineState.workflowState, "DONE");
});

test("preserves a partial fix before sandbox-blocked validation", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [
      implementationCompleted(),
      finalizationFailed("F1"),
      environmentBlocked(
        "The validation sandbox rejected a required operation.",
        "The sandbox denied the validation subprocess before it could run.",
      ),
      finalizationPassed(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("For each finding below")
      ) {
        await writeFile(
          join(request.cwd, "source.js"),
          "export const value = 2;\n",
        );
      }
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pause.resumeState, "REVIEW");
  assert.equal(paused.pipelineState.finalizationResult, null);
  assert.equal(paused.pipelineState.finalizedFingerprint, null);
  assert.equal(paused.pipelineState.reviewedFingerprint, null);
  assert.equal(
    await readFile(join(fixture.projectPath, "source.js"), "utf8"),
    "export const value = 2;\n",
  );

  const resumed = await fixture.run();
  assert.equal(resumed.pipelineState.workflowState, "DONE");
});

for (const change of [
  "prior-bytes",
  "result-bytes",
  "protected-input",
  "controls",
]) {
  test(`pending clarification append rejects ${change} drift before replay`, async (t) => {
    const interruption = new Error("Retained append intent");
    const fixture = await createFixture(t, {
      worker: [clarificationQuestions()],
    });
    const service = fixture.runtime.clarifications;
    fixture.runtime.clarifications = {
      ...service,
      async appendQuestionRound(options) {
        if (change === "prior-bytes")
          return service.appendQuestionRound({
            ...options,
            async persistAppend(proof) {
              await options.persistAppend(proof);
              throw interruption;
            },
          });
        await service.appendQuestionRound(options);
        throw interruption;
      },
    };
    await assert.rejects(fixture.run(), (cause) => cause === interruption);
    const intent = structuredClone(
      fixture.currentRun.pipelineState.pendingClarificationAppend,
    );
    const calls = fixture.calls.worker.length;
    if (change === "protected-input")
      await writeFile(
        join(fixture.taskPath, "context.md"),
        "Changed protected context.\n",
      );
    else if (change === "controls") fixture.repository.changeRemote();
    else
      fixture.writeClarification(
        `${fixture.readClarification()}Unauthorized bytes.\n`,
      );
    const rejectedBytes = fixture.readClarification();
    fixture.runtime.clarifications = service;
    const rejected = await fixture.run();
    assert.equal(
      rejected.pause.reason,
      change === "protected-input"
        ? "task_input_changed"
        : change === "controls"
          ? "unsafe_git_state"
          : "clarifications_changed",
    );
    assert.equal(fixture.readClarification(), rejectedBytes);
    assert.deepEqual(rejected.pipelineState.pendingClarificationAppend, intent);
    assert.equal(rejected.pipelineState.pendingEdit, null);
    assert.equal(rejected.counters.clarificationRounds, 0);
    assert.equal(fixture.calls.worker.length, calls);
    // A later read failure or stop cannot erase the proven rejection.
    fixture.runtime.clarifications = {
      ...service,
      async inspectTranscript() {
        throw Object.assign(new Error("Private read failure"), {
          code: "ERR_CLARIFICATION_READ",
        });
      },
    };
    const repeated = await runPlanExecution({
      run: rejected,
      runtime: fixture.runtime,
      operatorStop: true,
    });
    assert.deepEqual(repeated.pause, rejected.pause);
    assert.deepEqual(repeated.pipelineState.pendingClarificationAppend, intent);
  });
}

for (const missing of [false, true]) {
  test(`post-start decision recovery rejects ${missing ? "missing" : "changed"} ignored validation infrastructure`, async (t) => {
    const interruption = new Error("Retained review decision");
    const infrastructure = [
      ...bootstrapReady("Worker").validationInfrastructure,
      "LOCAL_ARTIFACTS/check.json",
    ];
    const fixture = await createFixture(t, {
      async prepareProject(projectPath) {
        await mkdir(join(projectPath, "LOCAL_ARTIFACTS"));
        await writeFile(
          join(projectPath, "LOCAL_ARTIFACTS/check.json"),
          "{}\n",
        );
      },
      worker: [
        clarificationReady(),
        {
          ...bootstrapReady("Worker"),
          validationInfrastructure: infrastructure,
        },
        reconciliationResolved(),
      ],
      reviewer: [
        {
          ...bootstrapReady("Reviewer"),
          validationInfrastructure: infrastructure,
        },
      ],
      workReviewer: [reviewProductDecision()],
    });
    const service = fixture.runtime.clarifications;
    fixture.runtime.clarifications = {
      ...service,
      async appendProductDecision(options) {
        await service.appendProductDecision(options);
        throw interruption;
      },
    };
    await assert.rejects(fixture.run(), (cause) => cause === interruption);
    const intent = structuredClone(
      fixture.currentRun.pipelineState.pendingClarificationAppend,
    );
    assert.equal(intent.checkpoint.workflowState, "REVIEW");
    assert.match(
      intent.checkpoint.infrastructureFingerprint,
      /^[a-f0-9]{64}$/u,
    );
    if (missing)
      await rm(join(fixture.projectPath, "LOCAL_ARTIFACTS/check.json"));
    else
      await writeFile(
        join(fixture.projectPath, "LOCAL_ARTIFACTS/check.json"),
        '{"changed":true}\n',
      );
    const bytes = fixture.readClarification();
    const calls = fixture.calls.reviewer.length;
    fixture.runtime.clarifications = service;
    const rejected = await fixture.run();
    assert.equal(rejected.pause.reason, "unsafe_git_state");
    assert.equal(
      rejected.pause.code,
      "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
    );
    assert.equal(rejected.counters.productDecisions, 0);
    assert.equal(rejected.pipelineState.pendingEdit, null);
    assert.deepEqual(rejected.pipelineState.pendingClarificationAppend, intent);
    assert.equal(fixture.readClarification(), bytes);
    assert.equal(fixture.calls.reviewer.length, calls);
  });
}
