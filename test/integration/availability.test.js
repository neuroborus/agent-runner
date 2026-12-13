import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  planExecutionPipeline,
  runPlanExecution,
} from "@agent-runner/plan-execution";
import { runPolishing } from "@agent-runner/polishing";

import {
  CodexAdapterError,
  normalizeAdapterFailure,
  PROVIDER_REGISTRY,
} from "../../src/agents/index.js";
import { createMcpControlPlane, main } from "../../src/index.js";
import { createModelCatalogRecovery } from "../../src/runner/model-catalog.js";
import { nextCatalogResume } from "../../src/state/model-completion.js";
import {
  attachAuthentication,
  authenticationFailure,
} from "../support/authentication.js";
import { attachInactivity } from "../support/inactivity.js";
import { modelCatalogMiss } from "../support/model-catalog.js";
import {
  attachOutputExhaustion,
  outputExhaustion,
} from "../support/output-exhaustion.js";

import * as execution from "../../pipelines/plan-execution/test/support/index.js";
import * as polishing from "../../pipelines/polishing/test/support/index.js";
import {
  attachAvailability,
  availabilityFailure,
} from "../support/availability.js";

test("catalog-paused initial implementation retries the same reservation", async (t) => {
  const miss = modelCatalogMiss();
  let attempts = 0;
  const fixture = await execution.createFixture(t, {
    onRoleRun(role, request) {
      if (
        role === "worker" &&
        request.prompt.includes("Implement the changes") &&
        ++attempts === 1
      )
        throw miss;
    },
  });
  const code = "ERR_MODEL_CATALOG_RETRY";
  fixture.runtime.catalogRetry = {
    code,
    eligible: (cause) => cause === miss,
    hasWritableNoEffect: ({ phase }) => phase === "implement",
    hasPossibleEffect: () => false,
    details: (role, checkpoint) => ({ code, role, checkpoint }),
    resuming: () => false,
    claimResume: () => false,
  };
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pipelineState.writableResult.stage, "prepared");
  assert.equal(paused.activeTurn, null);
  assert.equal(
    fixture.transitions.find(({ patch }) => patch?.pause?.code === code)
      ?.options.activity.kind,
    "catalog-no-effect-verified",
  );
  const done = await fixture.run();
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(done.counters.fixRounds, 0);
  assert.equal(attempts, 2);
});

test("a catalog miss alongside a newly journaled expiry retains read-only recovery", async (t) => {
  const miss = modelCatalogMiss();
  let writes = 0;
  const fixture = await execution.createFixture(t, {
    async onRoleRun(role, request) {
      if (role !== "worker") return;
      if (request.prompt.includes("Implement the changes")) {
        assert.equal(request.access, "workspace-write");
        writes++;
        await assert.rejects(inactivity.expire(request), {
          code: "ERR_PROVIDER_INACTIVE",
        });
        throw miss;
      }
    },
  });
  const inactivity = await attachInactivity(fixture);
  const code = "ERR_MODEL_CATALOG_RETRY";
  fixture.runtime.catalogRetry = {
    code,
    eligible: (cause) => cause === miss,
    hasWritableNoEffect: ({ phase }) => phase === "implement",
    hasPossibleEffect: () => false,
    details: (role, checkpoint) => ({ code, role, checkpoint }),
    resuming: () => false,
    claimResume: () => false,
  };
  const paused = await fixture.run();
  assert.equal(paused.pause.checkpoint, "writable-result:read-only:commit:1");
  assert.equal(paused.pipelineState.writableResult.stage, "ready");
  assert.equal(paused.inactivityRecovery.status, "expired");
  assert.equal(paused.counters.fixRounds, 0);
  assert.equal(paused.activeTurn, null);
  assert.equal(writes, 1);
});

test("a lost environment resume acknowledgement preserves the bound catalog review", async (t) => {
  for (const support of [execution, polishing]) {
    const miss = modelCatalogMiss();
    const code = "ERR_MODEL_CATALOG_RETRY";
    let reviewCalls = 0;
    const fixture = await support.createFixture(t, {
      onRoleRun(role, request) {
        if (
          role === "reviewer" &&
          fixture.currentRun.pipelineState.workflowState === "REVIEW"
        ) {
          assert.equal(request.access, "read-only");
          if (++reviewCalls === 1) throw miss;
        }
      },
    });
    fixture.runtime.catalogRetry = {
      code,
      eligible: (cause) => cause === miss,
      hasWritableNoEffect: () => false,
      hasPossibleEffect: () => false,
      details: (role, checkpoint) => ({ code, role, checkpoint }),
      resuming: () => false,
      claimResume(role, checkpoint) {
        const binding = fixture.currentRun.modelCatalogResume;
        if (binding == null) return false;
        assert.equal(role, binding.role);
        assert.equal(checkpoint, binding.checkpoint);
        return true;
      },
    };
    const paused = await fixture.run();
    assert.equal(paused.pause.code, code);
    const { role, checkpoint, resumeState } = paused.pause;
    const binding = { role, checkpoint, resumeState };
    // The common journal retains the accepted binding through this pause.
    const { transition, startAgentTurn } = fixture.runtime;
    await transition({
      modelCatalogResume: binding,
      pause: { reason: "environment_blocked", resumeState },
    });
    const loss = new Error("Environment resume acknowledgement lost.");
    fixture.runtime.transition = async (patch, options) => {
      const next = await transition(patch, options);
      if (patch.pause === null) {
        fixture.runtime.transition = transition;
        throw loss;
      }
      return next;
    };
    await assert.rejects(fixture.run(), (cause) => cause === loss);
    assert.equal(reviewCalls, 1);
    assert.equal(fixture.currentRun.activeTurn, null);
    assert.equal(fixture.currentRun.pause, null);
    assert.deepEqual(fixture.currentRun.modelCatalogResume, binding);

    fixture.runtime.startAgentTurn = async (turn, options) => {
      if (fixture.currentRun.modelCatalogResume != null) {
        assert.equal(turn.role, role);
        assert.equal(options.catalogCheckpoint, checkpoint);
        await transition({ modelCatalogResume: null });
      }
      return startAgentTurn(turn, options);
    };
    const done = await fixture.run();
    assert.equal(done.pipelineState.workflowState, "DONE");
    assert.equal(done.modelCatalogResume, null);
    assert.equal(reviewCalls, 2);
    assert.equal(done.counters.fixRounds, paused.counters.fixRounds);
  }
});

test("validation-migration arbitration resumes its correction after a catalog miss", async (t) => {
  const miss = modelCatalogMiss();
  const disagreement = execution.reconciliationDisagreement();
  const code = "ERR_MODEL_CATALOG_RETRY";
  const checkpoint = "validation-migration:read-only:validation-migration";
  let reconciliationCalls = 0;
  let arbitrationCalls = 0;
  const fixture = await execution.prepareValidationMigration(t, {
    workWorker: [
      execution.implementationCompleted(),
      execution.finalizationPassed(),
      execution.bootstrapReady("Migrating Worker"),
      disagreement,
      execution.finalizationPassed(),
    ],
    workReviewer: [
      execution.bootstrapReady("Migrating Reviewer"),
      execution.reviewApproved(),
    ],
    arbiter: [
      execution.arbitrationProductDecision(),
      execution.arbitrationResolved(),
    ],
    onRoleRun(role, request) {
      if (
        request.prompt.includes("Reconcile the independently re-established")
      ) {
        assert.equal(role, "worker");
        reconciliationCalls++;
      }
      if (role === "arbiter") {
        assert.equal(request.access, "read-only");
        if (++arbitrationCalls === 2) throw miss;
      }
    },
  });
  fixture.runtime.catalogRetry = {
    code,
    eligible: (cause) => cause === miss,
    hasWritableNoEffect: () => false,
    hasPossibleEffect: () => false,
    details: (role, checkpoint) => ({ code, role, checkpoint }),
    resuming: () => false,
    claimResume: () => false,
  };

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.code, code);
  assert.equal(paused.pause.role, "arbiter");
  assert.equal(paused.pause.checkpoint, checkpoint);
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.pipelineState.pendingBootstrapCorrection.attempt, 1);
  assert.deepEqual(paused.pipelineState.validationMigrationDisagreement, {
    description: disagreement.disagreement,
    evidence: disagreement.evidence,
  });

  const { validationMigrationDisagreement: _disagreement, ...legacyState } =
    paused.pipelineState;
  const legacy = {
    ...paused,
    pipelineStateVersion: 45,
    pipelineState: legacyState,
  };
  const migrated = {
    ...legacy,
    pipelineStateVersion: planExecutionPipeline.stateVersion,
    pipelineState: planExecutionPipeline.migrations[45](legacy),
  };
  assert.equal(migrated.pipelineState.validationMigrationDisagreement, null);
  assert.deepEqual(
    planExecutionPipeline.projections.pause(legacy).nextActions,
    [],
  );
  assert.deepEqual(
    planExecutionPipeline.projections.pause(migrated).nextActions,
    [],
  );
  assert.throws(() =>
    planExecutionPipeline.validateResumeAction(migrated, null),
  );

  const reloaded = JSON.parse(JSON.stringify(paused));
  fixture.persistPipelineState(reloaded.pipelineState, {
    pause: reloaded.pause,
  });
  fixture.runtime.catalogRetry = createModelCatalogRecovery({
    run: reloaded,
    providers: PROVIDER_REGISTRY,
  });
  const done = await fixture.run();

  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(reconciliationCalls, 1);
  assert.equal(arbitrationCalls, 3);
  const [, correction, retry] = fixture.calls.arbiter;
  assert.equal(retry.prompt, correction.prompt);
  assert.ok(retry.prompt.includes(disagreement.disagreement));
  assert.ok(retry.prompt.includes("validation-migration-direction"));
  assert.deepEqual(
    done.pipelineState.bootstrapCorrections,
    paused.pipelineState.bootstrapCorrections,
  );
  assert.equal(done.pipelineState.pendingBootstrapCorrection, null);
  assert.equal(done.pipelineState.validationMigrationDisagreement, null);
  assert.equal(done.counters.fixRounds, paused.counters.fixRounds);
});

test("polishing retains validation-migration arbitration after resume acknowledgement loss", async (t) => {
  const miss = modelCatalogMiss();
  const code = "ERR_MODEL_CATALOG_RETRY";
  const checkpoint = "finalize:read-only:validation-migration";
  let arbitrationCalls = 0;
  const fixture = await polishing.createFixture(t, {
    worker: [
      polishing.clarificationReady(),
      polishing.bootstrapReady("Worker"),
      polishing.reconciliationResolved(),
      polishing.polishingCompleted(),
      polishing.finalizationBlocked(
        "Unavailable.",
        "Service refused connection.",
      ),
      polishing.bootstrapReady("Migrating Worker"),
      polishing.reconciliationDisagreement(),
    ],
    reviewer: [
      polishing.bootstrapReady("Reviewer"),
      polishing.candidateApproved(),
      polishing.bootstrapReady("Migrating Reviewer"),
    ],
    arbiter: [{}, polishing.arbitrationResolved()],
    onRoleRun(role, request) {
      if (role !== "arbiter") return;
      assert.equal(request.access, "read-only");
      if (++arbitrationCalls === 2) throw miss;
    },
  });
  const initialPause = await fixture.run();
  const finalizing = fixture.transitions.findLast(
    ({ patch }) => patch.pipelineState?.workflowState === "FINALIZE",
  ).patch.pipelineState;
  await fixture.persistPipelineState(
    {
      ...finalizing,
      validationMigrationPending: true,
      workerValidation: null,
      reviewerValidation: null,
    },
    initialPause.counters,
    null,
  );
  fixture.runtime.catalogRetry = {
    code,
    eligible: (cause) => cause === miss,
    hasWritableNoEffect: () => false,
    hasPossibleEffect: () => false,
    details: (role, checkpoint) => ({ code, role, checkpoint }),
    resuming: () => false,
    claimResume: () => false,
  };
  const paused = await fixture.run();
  assert.equal(paused.pause.code, code);
  assert.equal(paused.pause.checkpoint, checkpoint);
  assert.equal(paused.pipelineState.pendingBootstrapCorrection.attempt, 1);

  const loss = new Error("Resume acknowledgement lost.");
  const transition = fixture.runtime.transition;
  fixture.runtime.transition = async (patch, options) => {
    assert.equal(patch.pause, null);
    const next = { ...paused, ...patch };
    assert.equal(next.pipelineState.workflowState, "FINALIZE");
    await transition(
      { ...patch, modelCatalogResume: nextCatalogResume(paused, next) },
      options,
    );
    throw loss;
  };
  await assert.rejects(fixture.run(), (cause) => cause === loss);
  const recovered = await fixture.recover();
  assert.deepEqual(recovered.modelCatalogResume, {
    role: "arbiter",
    checkpoint,
    resumeState: "FINALIZE",
  });
  assert.equal(recovered.activeTurn, null);
  assert.equal(arbitrationCalls, 2);
  assert.deepEqual(
    recovered.pipelineState.validationMigrationDisagreement,
    paused.pipelineState.validationMigrationDisagreement,
  );
  assert.deepEqual(
    recovered.pipelineState.pendingBootstrapCorrection,
    paused.pipelineState.pendingBootstrapCorrection,
  );
  fixture.runtime.catalogRetry = createModelCatalogRecovery({
    run: recovered,
    providers: PROVIDER_REGISTRY,
  });
  const stopAtDispatch = new Error("Arbiter retry reached dispatch.");
  fixture.runtime.startAgentTurn = async (turn, options) => {
    assert.deepEqual(turn, { role: "arbiter", phase: "finalize" });
    assert.equal(options.catalogCheckpoint, checkpoint);
    throw stopAtDispatch;
  };
  await assert.rejects(fixture.run(), (cause) => cause === stopAtDispatch);
});

test("a first-use no-effect catalog miss preserves the baseline and reservation on drift", async (t) => {
  for (const support of [execution, polishing]) {
    const implementing = support === execution;
    const miss = modelCatalogMiss();
    let before;
    const fixture = await support.createFixture(t, {
      ...(implementing
        ? {}
        : {
            reviewer: [
              polishing.bootstrapReady("Reviewer"),
              polishing.reviewFindings("R1"),
            ],
          }),
      async onRoleRun(role, request) {
        if (
          role !== "worker" ||
          request.access !== "workspace-write" ||
          fixture.currentRun.activeTurn.phase !==
            (implementing ? "implement" : "resolve-findings")
        )
          return;
        before = fixture.currentRun;
        await writeFile(join(request.cwd, "concurrent.txt"), "foreign bytes\n");
        throw miss;
      },
    });
    fixture.runtime.catalogRetry = {
      code: "ERR_MODEL_CATALOG_RETRY",
      eligible: () => false,
      hasWritableNoEffect: (turn) => turn.phase === before?.activeTurn.phase,
      hasPossibleEffect: () => false,
      resuming: () => false,
      claimResume: () => false,
    };
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "unsafe_git_state");
    assert.equal(paused.activeTurn, null);
    const field = implementing ? "writableResult" : "resolutionCorrection";
    for (const key of [field, "repositoryBaseline", "candidateReviewResult"]) {
      assert.deepEqual(paused.pipelineState[key], before.pipelineState[key]);
    }
    assert.equal(paused.counters.fixRounds, before.counters.fixRounds);
    assert.equal((await fixture.run()).revision, paused.revision);
    const stop = implementing ? runPlanExecution : runPolishing;
    const stopped = await stop({
      run: fixture.currentRun,
      runtime: fixture.runtime,
      operatorStop: true,
    });
    assert.deepEqual(stopped.pause, paused.pause);
    assert.deepEqual(stopped.pipelineState, paused.pipelineState);
    assert.deepEqual(stopped.counters, paused.counters);
  }
});

for (const disposition of [
  "output_exhausted",
  "authentication_required",
  "authentication with stale expiry",
  "availability backoff",
  "inactivity limit",
  "lost invocation",
]) {
  test(`a read-only catalog retry settles correctly after ${disposition}`, async (t) => {
    const lost = modelCatalogMiss({ recovery: true });
    const miss = modelCatalogMiss();
    let writes = 0;
    let restatements = 0;
    const authentication = disposition === "authentication_required";
    const staleExpiry = disposition === "authentication with stale expiry";
    const backoff = disposition === "availability backoff";
    const inactivityLimit = disposition === "inactivity limit";
    const lostInvocation = disposition === "lost invocation";
    const fixture = await execution.createFixture(t, {
      async onRoleRun(role, request) {
        if (role !== "worker") return;
        if (
          request.access === "workspace-write" &&
          request.prompt.includes("Implement the changes")
        ) {
          writes++;
          await writeFile(join(request.cwd, "repair.txt"), "preserved bytes\n");
          if (!inactivityLimit && !staleExpiry)
            assert.equal(await request.onFreshSession(), true);
          throw lost;
        }
        if (request.prompt.includes("Original turn facts (runner data)")) {
          assert.equal(request.access, "read-only");
          restatements++;
          if (restatements === 1) {
            if (staleExpiry)
              await assert.rejects(inactivity.expire(request), {
                code: "ERR_PROVIDER_INACTIVE",
              });
            throw miss;
          }
          if (inactivityLimit && restatements <= 3)
            return inactivity.expire(request);
          if (restatements === 2) {
            if (staleExpiry) throw authenticationFailure();
            if (disposition === "output_exhausted") throw outputExhaustion();
            if (authentication || backoff) throw availabilityFailure();
            throw Object.assign(
              new Error("Owner lost during the invocation."),
              {
                code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
              },
            );
          }
          if (authentication && restatements === 3)
            throw authenticationFailure();
          if (staleExpiry && restatements === 3)
            return inactivity.expire(request);
        }
      },
    });
    const code = "ERR_MODEL_CATALOG_RETRY";
    let catalogBinding;
    fixture.runtime.catalogRetry = {
      code,
      eligible: (cause) => cause === miss,
      hasWritableNoEffect: () => false,
      hasPossibleEffect: (cause) => cause === lost,
      details: (role, checkpoint) => ({ code, role, checkpoint }),
      resuming: (role, checkpoint) =>
        catalogBinding?.role === role &&
        catalogBinding.checkpoint === checkpoint,
      claimResume(role, checkpoint) {
        if (catalogBinding === undefined) return false;
        assert.equal(this.resuming(role, checkpoint), true);
        catalogBinding = undefined;
        return true;
      },
    };
    const inactivity = await attachInactivity(fixture);
    if (disposition === "output_exhausted") attachOutputExhaustion(fixture);
    if (authentication || staleExpiry) attachAuthentication(fixture);
    const availability =
      backoff || authentication
        ? attachAvailability(fixture, {
            onWait() {
              if (backoff) throw new Error("Owner lost during backoff.");
            },
          })
        : null;
    const paused = await fixture.run();
    assert.equal(paused.pause.code, code);
    assert.equal(paused.pipelineState.writableResult.attempts, 1);
    assert.equal(
      paused.inactivityRecovery?.attempt,
      inactivityLimit ? undefined : staleExpiry ? 1 : 2,
    );
    assert.equal(paused.activeTurn, null);
    catalogBinding = paused.pause;
    inactivity.restart();
    if (backoff || lostInvocation) {
      await assert.rejects(fixture.run(), {
        code: lostInvocation
          ? "ERR_EXECUTION_PROCESS_UNVERIFIABLE"
          : "ERR_AVAILABILITY_RECOVERY",
      });
      assert.equal(
        fixture.currentRun.activeTurn?.phase ?? null,
        lostInvocation ? "writable-result" : null,
      );
      if (availability !== null) {
        assert.equal(availability.scheduled.length, 1);
        assert.equal(
          availability.scheduled[0].availabilityRetry.checkpoint,
          paused.inactivityRecovery.checkpoint,
        );
      }
    } else {
      const providerPause = await fixture.run();
      if (inactivityLimit) {
        assert.equal(providerPause.pause.reason, "backend_unavailable");
        assert.equal(providerPause.pause.code, "ERR_PROVIDER_INACTIVE");
        assert.equal(
          providerPause.pipelineState.writableResult.stage,
          "retry-ready",
        );
      } else
        assert.equal(
          providerPause.pause.reason,
          staleExpiry ? "authentication_required" : disposition,
        );
      assert.equal(providerPause.activeTurn, null);
      if (authentication) {
        assert.equal(availability.scheduled.length, 1);
        assert.equal(providerPause.availabilityRetry, null);
      }
      if (disposition === "output_exhausted")
        assert.equal(
          providerPause.pause.checkpoint,
          "writable-result:read-only:commit:1",
        );
    }
    assert.equal(fixture.currentRun.pipelineState.writableResult.attempts, 1);
    assert.equal(
      fixture.currentRun.inactivityRecovery.attempt,
      staleExpiry ? 1 : 2,
    );
    inactivity.restart();
    const done = await fixture.run();
    assert.equal(writes, 1);
    if (lostInvocation) {
      assert.equal(done.pause.reason, "writable_output_invalid");
      assert.equal(restatements, 2);
      return;
    }
    assert.equal(done.pipelineState.workflowState, "DONE");
    assert.equal(done.inactivityRecovery, null);
    assert.equal(done.counters.fixRounds, 0);
    assert.equal(
      restatements,
      authentication || inactivityLimit || staleExpiry ? 4 : 3,
    );
    assert.equal(
      inactivity.events.filter(({ kind }) => kind === "reconstructing").length,
      1,
    );
  });
}

for (const legacyMiss of [true, false]) {
  test(`${legacyMiss ? "Legacy catalog miss" : "Invalid catalog response"} offers no fresh COMMIT through CLI, MCP or dispatch`, async (t) => {
    const fixture = await execution.createFixture(t, {
      onCommitRun() {
        if (!legacyMiss)
          throw normalizeAdapterFailure(
            "codex",
            new CodexAdapterError("Codex model catalog response is invalid.", {
              code: "ERR_CODEX_PROTOCOL",
              diagnosticClass: "model_catalog_invalid",
              effectStarted: false,
            }),
          );
        // Retire through the existing pre-effect branch before substituting the legacy pause.
        throw Object.assign(new Error("Readiness rejected."), {
          effectStarted: false,
          code: "ERR_PRE_EFFECT_REJECTED",
        });
      },
    });
    const paused = await fixture.run();
    assert.equal(paused.pipelineState.pendingCommit, null);
    const saved = legacyMiss
      ? fixture.persistPipelineState(paused.pipelineState, {
          pause: { ...paused.pause, code: "ERR_CODEX_MODEL_UNAVAILABLE" },
        })
      : paused;
    const runner = {
      async status() {
        return { run: saved, directoryPath: fixture.projectPath };
      },
    };
    const control = createMcpControlPlane({
      runner,
      runStore: {
        async inspectRunLeaseOwner() {
          return null;
        },
      },
    });
    const status = await control.runStatus({ runId: saved.runId });
    assert.deepEqual(status.pause.nextActions, []);
    assert.equal(status.pause.resumeState, null);
    let output = "";
    assert.equal(
      await main(["status", "--run", saved.runId], {
        runner,
        stdout: {
          write: (chunk) => {
            output += chunk;
          },
        },
        stderr: { write: assert.fail },
      }),
      0,
    );
    assert.match(
      output,
      legacyMiss ? /model catalog miss/u : /model_catalog_invalid/u,
    );
    assert.doesNotMatch(output, /Retry with:/u);
    assert.throws(() =>
      planExecutionPipeline.validateResumeAction(saved, null),
    );
    assert.equal((await fixture.run()).revision, saved.revision);
    assert.equal(
      fixture.calls.worker.filter(({ access }) => access === "local-commit")
        .length,
      1,
    );
  });
}

test("lost publication acknowledgement preserves a verified catalog COMMIT pause", async (t) => {
  const miss = modelCatalogMiss({ access: "local-commit" });
  const fixture = await execution.createFixture(t, {
    models: { worker: "test-model" },
    onRoleRun(_role, request) {
      if (request.access === "local-commit") throw miss;
    },
  });
  const code = "ERR_MODEL_CATALOG_RETRY";
  fixture.runtime.catalogRetry = {
    code,
    eligible: (cause) => cause === miss,
    hasWritableNoEffect: () => false,
    hasPossibleEffect: () => false,
    details: (role, checkpoint) => ({ code, role, checkpoint }),
    resuming: () => false,
    claimResume: () => false,
  };
  const transition = fixture.runtime.transition;
  await transition({ modelCompletionReceipts: { worker: "a".repeat(64) } });
  const lost = new Error("Commit pause publication acknowledgement was lost.");
  fixture.runtime.transition = async (patch, options) => {
    const next = await transition(patch, options);
    if (patch.pause?.code === code) throw lost;
    return next;
  };

  await assert.rejects(fixture.run(), (cause) => cause === lost);
  assert.equal(fixture.currentRun.pause.code, code);
  assert.equal(fixture.currentRun.pipelineState.pendingCommit, null);
  assert.equal(fixture.currentRun.pipelineState.completedCommits.length, 0);
});

test("commit readiness proof survives interrupted verification and retires one authorization before retry", async (t) => {
  let reject = true;
  let interruptVerification = true;
  const fixture = await execution.createFixture(t, {
    onRoleRun(_role, request) {
      if (request.access === "local-commit" && reject) {
        reject = false;
        throw availabilityFailure({ commit: true });
      }
    },
    onCommitVerify() {
      if (interruptVerification) {
        interruptVerification = false;
        throw Object.assign(new Error("Interrupted verification"), {
          code: "ERR_TEST_VERIFICATION",
        });
      }
    },
  });
  const retry = attachAvailability(fixture);
  const paused = await fixture.run();
  assert.equal(paused.pipelineState.pendingCommit.status, "consumed");
  assert.deepEqual(
    paused.pipelineState.pendingCommit.preEffectRejection.availability,
    { reason: "temporarily_overloaded", commitExecutor: "not_started" },
  );
  for (const proof of [
    { reason: "transport_unavailable", commitExecutor: "started" },
    { reason: "unknown", commitExecutor: "not_started" },
    {
      reason: "model_busy",
      commitExecutor: "not_started",
      privatePayload: "discard",
    },
  ]) {
    const invalid = structuredClone(paused);
    invalid.pipelineState.pendingCommit.preEffectRejection.availability = proof;
    assert.throws(() => planExecutionPipeline.workflow.validateRun(invalid));
  }
  assert.equal(retry.scheduled.length, 0);
  const result = await fixture.run();
  assert.equal(
    result.pipelineState.workflowState,
    "DONE",
    JSON.stringify(result.pause),
  );
  assert.equal(retry.scheduled[0].pipelineState.pendingCommit, null);
  assert.deepEqual(retry.delays, [5000]);
  assert.deepEqual(
    fixture.calls.worker
      .filter(({ access }) => access === "local-commit")
      .map(({ authorizationId }) => authorizationId),
    ["commit-1", "commit-2"],
  );
});

test("availability without a new partial write does not reuse an earlier check/fix charge", async (t) => {
  for (const support of [execution, polishing]) {
    let attempts = 0;
    const fixture = await support.createFixture(t, {
      mode: "lazy",
      workWorker: [
        execution.implementationCompleted(),
        execution.checkAndFix("CHANGED"),
        execution.checkAndFix(),
        execution.finalizationPassed(),
      ],
      ...(support === polishing
        ? {
            worker: [
              polishing.clarificationReady(),
              polishing.bootstrapReady("Worker"),
              polishing.polishingCompleted(),
              polishing.finalizationPassed(),
              polishing.checkAndFix("CHANGED"),
              polishing.finalizationPassed(),
              polishing.checkAndFix(),
              polishing.cleanConfirmation(),
            ],
          }
        : {}),
      async onRoleRun(role, request) {
        if (
          role !== "worker" ||
          fixture.currentRun.activeTurn.phase !== "check-and-fix"
        )
          return;
        if (++attempts === 1)
          await writeFile(join(request.cwd, "first-fix.js"), "fixed\n");
        if (attempts === 2) throw availabilityFailure();
      },
    });
    const retry = attachAvailability(fixture);
    const result = await fixture.run();
    assert.equal(
      result.pipelineState.workflowState,
      "DONE",
      JSON.stringify(result.pause),
    );
    assert.equal(retry.scheduled.length, 1);
    assert.equal(
      retry.scheduled[0].pipelineState.availabilityCorrectionCharged,
      false,
    );
    assert.equal(result.counters.fixRounds, 2);
    assert.equal(result.pipelineState.availabilityCorrectionCharged, false);
  }
});

test("an exhausted read-only dispute retry never regains write access", async (t) => {
  for (const support of [execution, polishing]) {
    const requests = [];
    const fixture = await support.createFixture(t, {
      modeSettings:
        support === execution
          ? { maxFixRoundsPerStep: 1 }
          : { maxFixRounds: 1 },
      workReviewer: [execution.reviewFindings("R1")],
      ...(support === polishing
        ? {
            reviewer: [
              polishing.bootstrapReady("Reviewer"),
              polishing.reviewFindings("R1"),
            ],
          }
        : {}),
      onRoleRun(role, request) {
        if (
          role !== "worker" ||
          fixture.currentRun.activeTurn.phase !== "resolve-findings"
        )
          return;
        requests.push(request);
        if (requests.length === 1) throw availabilityFailure();
        throw Object.assign(new Error("Separate usage blocker"), {
          code: "ERR_BACKEND_UNAVAILABLE",
          recoverable: true,
        });
      },
    });
    const transition = fixture.runtime.transition;
    fixture.runtime.transition = (patch, options) =>
      transition(
        {
          ...patch,
          ...(patch.pipelineState?.workflowState === "RESOLVE_FINDINGS"
            ? {
                counters: {
                  ...fixture.currentRun.counters,
                  ...patch.counters,
                  fixRounds:
                    patch.pipelineState.settings.maxFixRoundsPerStep ??
                    patch.pipelineState.settings.maxFixRounds,
                },
              }
            : {}),
        },
        options,
      );
    let interrupt = true;
    attachAvailability(fixture, {
      onWait() {
        if (interrupt) {
          interrupt = false;
          throw new Error("Owner lost");
        }
      },
    });
    await assert.rejects(fixture.run(), { code: "ERR_AVAILABILITY_RECOVERY" });
    const result = await fixture.run();
    assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.deepEqual(
      requests.map(({ access }) => access),
      ["read-only", "read-only"],
    );
    assert.equal(
      result.counters.fixRounds,
      result.pipelineState.settings.maxFixRoundsPerStep ??
        result.pipelineState.settings.maxFixRounds,
    );
  }
});

test("partial availability recovery retains blockers without preserving stale approvals or recounting", async (t) => {
  for (const support of [execution, polishing]) {
    for (const finalization of [false, true]) {
      const id = finalization ? "F1" : "R1";
      let fail = true;
      const fixture = await support.createFixture(t, {
        workReviewer: finalization ? undefined : [execution.reviewFindings(id)],
        workWorker: [
          execution.implementationCompleted(),
          ...(finalization ? [execution.finalizationFailed(id)] : []),
          execution.resolution({ id, decision: "FIX" }),
          execution.finalizationPassed(),
        ],
        ...(support === polishing
          ? {
              ...(finalization
                ? {}
                : {
                    reviewer: [
                      polishing.bootstrapReady("Reviewer"),
                      polishing.reviewFindings(id),
                    ],
                  }),
              worker: [
                polishing.clarificationReady(),
                polishing.bootstrapReady("Worker"),
                polishing.reconciliationResolved(),
                polishing.polishingCompleted(),
                ...(finalization ? [polishing.finalizationFailed()] : []),
                polishing.resolution("FIX", id),
                polishing.finalizationPassed(),
              ],
            }
          : {}),
        async onRoleRun(role, request) {
          if (
            role === "worker" &&
            fixture.currentRun.activeTurn.phase === "resolve-findings" &&
            fail
          ) {
            fail = false;
            await writeFile(join(request.cwd, "partial-fix.js"), "fixed\n");
            throw availabilityFailure();
          }
        },
      });
      const retry = attachAvailability(fixture);
      const result = await fixture.run();
      assert.equal(
        result.pipelineState.workflowState,
        "DONE",
        JSON.stringify(result.pause),
      );
      const pending = retry.scheduled[0].pipelineState;
      assert.equal(pending.workflowState, "RESOLVE_FINDINGS");
      assert.equal(
        pending.finalizationResult?.status ?? null,
        finalization ? "FAIL" : null,
      );
      assert.equal(pending.candidateReviewResult, null);
      assert.equal(pending.reviewResult, null);
      assert.equal(pending.pendingCorrection, true);
      assert.equal(result.counters.fixRounds, 1);
    }
  }
});

test("lazy execution retains confirmation findings across a partial availability retry", async (t) => {
  let fail = true;
  const fixture = await execution.createFixture(t, {
    mode: "lazy",
    workWorker: [
      execution.implementationCompleted(),
      execution.checkAndFix(),
      execution.cleanConfirmationFindings("R1"),
      execution.checkAndFix(),
      execution.finalizationPassed(),
    ],
    async onRoleRun(role, request) {
      if (
        role === "worker" &&
        fixture.currentRun.activeTurn.phase === "check-and-fix" &&
        fixture.currentRun.pipelineState.findings.length > 0 &&
        fail
      ) {
        fail = false;
        await writeFile(join(request.cwd, "partial-fix.js"), "fixed\n");
        throw availabilityFailure();
      }
    },
  });
  const retry = attachAvailability(fixture);
  const result = await fixture.run();
  assert.equal(
    result.pipelineState.workflowState,
    "DONE",
    JSON.stringify(result.pause),
  );
  const pending = retry.scheduled[0].pipelineState;
  assert.equal(pending.workflowState, "CHECK_AND_FIX");
  assert.deepEqual(
    pending.findings.map(({ id }) => id),
    ["R1"],
  );
  assert.equal(pending.candidateReviewResult, null);
  assert.equal(pending.candidateReviewedFingerprint, null);
  assert.equal(pending.availabilityCorrectionCharged, true);
  const uncharged = structuredClone(retry.scheduled[0]);
  uncharged.pipelineState.availabilityCorrectionCharged = false;
  assert.throws(() => planExecutionPipeline.workflow.validateRun(uncharged), {
    code: "ERR_INVALID_PLAN_EXECUTION_STATE",
  });
  assert.equal(result.counters.fixRounds, 2);
});
