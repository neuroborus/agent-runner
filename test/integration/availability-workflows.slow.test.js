import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  planExecutionPipeline,
  runPlanExecution,
} from "@agent-runner/plan-execution";
import { runPolishing } from "@agent-runner/polishing";

import { PROVIDER_REGISTRY } from "../../src/agents/index.js";
import { createModelCatalogRecovery } from "../../src/runner/model-catalog.js";
import {
  attachAuthentication,
  authenticationFailure,
} from "../support/authentication.js";
import { attachInactivity } from "../support/inactivity.js";
import { modelCatalogMiss } from "../support/model-catalog.js";

import * as execution from "../../pipelines/plan-execution/test/support/index.js";
import * as polishing from "../../pipelines/polishing/test/support/index.js";
import {
  attachAvailability,
  availabilityFailure,
} from "../support/availability.js";

for (const [support, pipeline] of [
  [execution, "plan execution"],
  [polishing, "polishing"],
]) {
  for (const [review, when] of [
    ["initial review", "before resume"],
    ["initial review", "before dispatch"],
    ["initial review", "during dispatch"],
    ["initial review", "after owner loss"],
    ["review correction", "before resume"],
    ["review correction", "during dispatch"],
  ]) {
    test(`${pipeline} rejects drift ${when} on catalog retry of ${review}`, async (t) => {
      const miss = modelCatalogMiss();
      const code = "ERR_MODEL_CATALOG_RETRY";
      const missAt = review === "initial review" ? 1 : 2;
      let reviewCalls = 0;
      const changedInfrastructure = () => "c".repeat(64);
      const fixture = await support.createFixture(t, {
        ...(missAt === 1
          ? {}
          : support === execution
            ? {
                workReviewer: [
                  { ...execution.reviewApproved(), status: "FINDINGS" },
                  execution.reviewApproved(),
                ],
              }
            : {
                reviewer: [
                  polishing.bootstrapReady("Reviewer"),
                  { ...polishing.candidateApproved(), status: "FINDINGS" },
                  polishing.candidateApproved(),
                ],
              }),
        onRoleRun(role, request) {
          if (
            role !== "reviewer" ||
            fixture.currentRun.pipelineState.workflowState !== "REVIEW"
          )
            return;
          assert.equal(request.access, "read-only");
          if (++reviewCalls === missAt) throw miss;
          if (reviewCalls !== missAt + 1) return;
          if (when === "after owner loss")
            throw Object.assign(new Error("Review owner lost."), {
              code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
            });
          if (when === "during dispatch") {
            assert.equal(
              fixture.runtime.catalogRetry.resuming(role, checkpoint),
              false,
            );
            fixture.runtime.git.validationInfrastructureFingerprint =
              changedInfrastructure;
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
      const checkpoint = `review:read-only:${
        missAt === 2
          ? `candidate-review-correction${support === execution ? ":1" : ""}`
          : support === execution
            ? "commit:1"
            : "review"
      }`;
      if (missAt === 1)
        assert.equal(paused.pipelineState.pendingReviewCorrection, null);
      assert.equal(paused.pause.checkpoint, checkpoint);
      const reloaded = JSON.parse(JSON.stringify(paused));
      if (support === polishing)
        await fixture.persistPipelineState(
          reloaded.pipelineState,
          reloaded.counters,
          reloaded.pause,
        );
      else
        fixture.persistPipelineState(reloaded.pipelineState, {
          pause: reloaded.pause,
        });
      fixture.runtime.catalogRetry = createModelCatalogRecovery({
        run: reloaded,
        providers: PROVIDER_REGISTRY,
      });
      if (when === "after owner loss") {
        await assert.rejects(fixture.run(), {
          code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
        });
        const interrupted = JSON.parse(JSON.stringify(fixture.currentRun));
        assert.deepEqual(interrupted.activeTurn, {
          role: "reviewer",
          phase: "review",
        });
        fixture.runtime.catalogRetry = createModelCatalogRecovery({
          run: interrupted,
          providers: PROVIDER_REGISTRY,
        });
      }
      if (when === "before dispatch") {
        const startAgentTurn = fixture.runtime.startAgentTurn;
        fixture.runtime.startAgentTurn = async (turn, options) => {
          const started = await startAgentTurn(turn, options);
          if (options.catalogCheckpoint === checkpoint)
            fixture.runtime.git.validationInfrastructureFingerprint =
              changedInfrastructure;
          return started;
        };
      } else if (when !== "during dispatch") {
        fixture.runtime.git.validationInfrastructureFingerprint =
          changedInfrastructure;
      }

      const drifted = await fixture.run();
      assert.equal(drifted.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(drifted.pause.reason, "unsafe_git_state");
      assert.equal(
        drifted.pause.code,
        "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
      );
      for (const field of [
        "repositoryBaseline",
        "catalogReviewInfrastructureFingerprint",
        "reviewCorrection",
        "pendingReviewCorrection",
        "candidateReviewResult",
      ]) {
        assert.deepEqual(
          drifted.pipelineState[field],
          paused.pipelineState[field],
        );
      }
      assert.deepEqual(drifted.counters, paused.counters);
      assert.equal(drifted.activeTurn, null);
      assert.equal(
        reviewCalls,
        ["during dispatch", "after owner loss"].includes(when)
          ? missAt + 1
          : missAt,
      );
    });
  }
}

for (const [support, workflow, pipelineId] of [
  [execution, runPlanExecution, "plan-execution"],
  [polishing, runPolishing, "polishing"],
]) {
  for (const when of [
    "before resume",
    "before dispatch",
    "during dispatch",
    "after settlement",
  ]) {
    const settled = when === "after settlement";
    test(`${pipelineId} ${settled ? "allows" : "rejects"} ignored infrastructure drift ${when} on catalog retry of initial CLEAN_CONFIRM`, async (t) => {
      const miss = modelCatalogMiss();
      const stopAtReview = Object.assign(
        new Error("Stop at candidate review dispatch."),
        {
          code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
        },
      );
      const infrastructure = "LOCAL_ARTIFACTS/validation.json";
      const withInfrastructure = (output) => ({
        ...output,
        validationInfrastructure: [
          ...output.validationInfrastructure,
          infrastructure,
        ],
      });
      let confirmations = 0;
      const fixture = await support.createFixture(t, {
        mode: "combined",
        async prepareProject(projectPath) {
          await mkdir(join(projectPath, "LOCAL_ARTIFACTS"), {
            recursive: true,
          });
          await writeFile(join(projectPath, infrastructure), "{}\n");
        },
        worker: [
          support.clarificationReady(),
          withInfrastructure(support.bootstrapReady("Worker")),
          support.reconciliationResolved(),
          ...(support === polishing
            ? [
                polishing.polishingCompleted(),
                polishing.checkAndFix(),
                polishing.candidateClean(),
              ]
            : []),
        ],
        reviewer: [withInfrastructure(support.bootstrapReady("Reviewer"))],
        workWorker: [
          execution.implementationCompleted(),
          execution.checkAndFix(),
        ],
        async onRoleRun(role, request) {
          const { phase } = fixture.currentRun.activeTurn;
          if (phase === "review" && settled) throw stopAtReview;
          assert.notEqual(
            phase,
            "review",
            "Drift must halt before candidate review.",
          );
          if (phase !== "clean-confirm") return;
          assert.equal(role, "worker");
          assert.equal(request.access, "read-only");
          if (++confirmations === 1) throw miss;
          if (when === "during dispatch") await changeInfrastructure();
        },
      });
      const changeInfrastructure = () =>
        writeFile(
          join(fixture.projectPath, infrastructure),
          '{"changed":true}\n',
        );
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
      const paused = await fixture.run();
      assert.equal(paused.pause.code, code);
      assert.equal(paused.pause.resumeState, "CLEAN_CONFIRM");
      assert.equal(paused.pipelineState.pendingLazyCorrection, null);
      assert.match(
        paused.pipelineState.catalogReviewInfrastructureFingerprint,
        /^[a-f0-9]{64}$/u,
      );
      const reloaded = JSON.parse(JSON.stringify(paused));
      fixture.runtime.catalogRetry = createModelCatalogRecovery({
        run: reloaded,
        providers: PROVIDER_REGISTRY,
      });
      if (when === "before resume") await changeInfrastructure();
      if (when === "before dispatch") {
        const startAgentTurn = fixture.runtime.startAgentTurn;
        fixture.runtime.startAgentTurn = async (turn, options) => {
          const started = await startAgentTurn(turn, options);
          if (options.catalogCheckpoint === paused.pause.checkpoint)
            await changeInfrastructure();
          return started;
        };
      }
      if (settled) {
        const transition = fixture.runtime.transition;
        fixture.runtime.transition = async (patch, options) => {
          const next = await transition(patch, options);
          if (
            options?.activity?.phase === "clean-confirm" &&
            options.activity.kind === "clean"
          )
            await changeInfrastructure();
          return next;
        };
      }

      const resumed = workflow({
        run: reloaded,
        runtime: fixture.runtime,
        settings: reloaded.pipelineState.settings,
      });
      if (settled) {
        await assert.rejects(resumed, stopAtReview);
        assert.equal(confirmations, 2);
        assert.equal(
          fixture.currentRun.pipelineState
            .catalogReviewInfrastructureFingerprint,
          undefined,
        );
        await fixture.runtime.git.assertUnchanged(
          paused.pipelineState.repositoryBaseline,
        );
        return;
      }
      const drifted = await resumed;
      assert.equal(drifted.pause.reason, "unsafe_git_state");
      assert.equal(
        drifted.pause.code,
        "ERR_REVIEW_VALIDATION_INFRASTRUCTURE_CHANGED",
      );
      assert.equal(
        drifted.pipelineState.candidateConfirmationFingerprint,
        null,
      );
      assert.deepEqual(
        drifted.pipelineState.repositoryBaseline,
        paused.pipelineState.repositoryBaseline,
      );
      assert.deepEqual(drifted.counters, paused.counters);
      assert.equal(drifted.activeTurn, null);
      assert.equal(confirmations, when === "during dispatch" ? 2 : 1);
      await fixture.runtime.git.assertUnchanged(
        paused.pipelineState.repositoryBaseline,
      );
    });
  }
}

for (const scenario of [
  "first",
  "second",
  "stale",
  "mismatched",
  "first at stop",
  "second at stop",
  "retained at stop",
  "stale at stop",
  "legacy first",
  "legacy first at stop",
  "legacy stale",
  "legacy mismatched",
]) {
  const stopping = scenario.endsWith(" at stop");
  const legacy = scenario.startsWith("legacy ");
  const expiry = scenario.replace(/^legacy /u, "").split(" ")[0];
  test(`plan-execution restatement recovery handles ${scenario} expiry evidence`, async (t) => {
    const miss = modelCatalogMiss({ recovery: true });
    let writes = 0;
    let restatements = 0;
    let inactivity;
    const events = [];
    const loseAt = ["first", "mismatched", "retained"].includes(expiry) ? 1 : 2;
    const lost = new Error("Owner lost before publishing the continuation.");
    const fixture = await execution.createFixture(t, {
      onTransition(run, patch) {
        if (!legacy || run.activeTurn?.phase !== "writable-result") return;
        if (patch.observations?.attempts.at(-1)?.status === "active")
          events.push({ state: run, activity: null });
        if (patch.inactivityRecovery?.expiryRevision === run.revision)
          events.push({
            state: run,
            activity: { actor: "worker", phase: "inactivity", kind: "expired" },
          });
      },
      async onRoleRun(role, request) {
        if (role !== "worker") return;
        if (request.prompt.includes("Implement the changes")) {
          assert.equal(request.access, "workspace-write");
          writes++;
          await writeFile(join(request.cwd, "repair.txt"), "preserved bytes\n");
          if (expiry === "retained")
            assert.equal(await request.onFreshSession(), true);
          throw miss;
        }
        if (!request.prompt.includes("Original turn facts (runner data)"))
          return;
        assert.equal(request.access, "read-only");
        restatements++;
        if (restatements <= loseAt) return inactivity.expire(request);
        if (expiry === "stale")
          throw Object.assign(new Error("Owner lost during the invocation."), {
            code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
          });
      },
    });
    fixture.runtime.catalogRetry = {
      eligible: () => false,
      hasWritableNoEffect: () => false,
      hasPossibleEffect: (cause) => cause === miss,
      resuming: () => false,
      claimResume: () => false,
    };
    let reconstructionAcknowledged = stopping || expiry !== "first";
    inactivity = await attachInactivity(fixture, {
      onRecord(run) {
        if (
          !reconstructionAcknowledged &&
          run.inactivityRecovery.status === "reconstructing"
        ) {
          reconstructionAcknowledged = true;
          throw lost;
        }
      },
    });
    if (legacy) {
      const { startAgentTurn } = fixture.runtime;
      fixture.runtime.startAgentTurn = async (turn, options) => {
        const before = fixture.currentRun;
        const state = await startAgentTurn(turn, options);
        if (turn.phase === "writable-result")
          events.push(
            { state: before, activity: null },
            {
              state,
              activity: {
                actor: turn.role,
                phase: turn.phase,
                kind: "turn-started",
              },
            },
          );
        return state;
      };
    }
    if (expiry !== "stale") {
      const { transition } = fixture.runtime;
      fixture.runtime.transition = async (patch, options) => {
        if (
          restatements === loseAt &&
          patch.activeTurn === null &&
          ["inactivity-ready", "retry-ready"].includes(
            patch.pipelineState?.writableResult?.stage,
          )
        ) {
          fixture.runtime.transition = transition;
          throw lost;
        }
        return transition(patch, options);
      };
    }
    if (expiry === "stale") {
      const paused = await fixture.run();
      assert.equal(paused.pause.code, "ERR_PROVIDER_INACTIVE");
      inactivity.restart();
      await assert.rejects(fixture.run(), {
        code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
      });
    } else {
      await assert.rejects(fixture.run(), (cause) => cause === lost);
    }
    const interrupted = fixture.currentRun;
    assert.equal(interrupted.activeTurn.phase, "writable-result");
    assert.equal(interrupted.inactivityRecovery.status, "expired");
    if (expiry === "retained") {
      assert.equal(
        interrupted.inactivityRecovery.checkpoint,
        "implement:workspace-write:commit:1",
      );
      assert.equal(interrupted.inactivityRecovery.attempt, 2);
    }
    assert.equal(
      interrupted.inactivityRecovery.expiryRevision >
        interrupted.pipelineState.writableResult.restatementStartedAfter,
      expiry !== "stale",
    );
    if (expiry === "mismatched")
      await fixture.runtime.transition({
        inactivityRecovery: {
          ...interrupted.inactivityRecovery,
          checkpoint: "implement:workspace-write:commit:1",
        },
      });
    const prepareLegacyRecovery = async (run) => {
      if (!legacy) return;
      const history = events.map(({ state, activity }) => {
        const {
          restatementStartedAfter,
          restatementValidationFingerprint,
          repair,
          ...writableResult
        } = state.pipelineState.writableResult;
        return {
          activity,
          state: {
            ...state,
            schemaVersion: 27,
            pipelineStateVersion: 44,
            ...(activity?.kind === "expired" && expiry === "mismatched"
              ? { inactivityRecovery: fixture.currentRun.inactivityRecovery }
              : {}),
            pipelineState: {
              ...state.pipelineState,
              writableResult: { ...writableResult, schemaVersion: 1 },
            },
          },
        };
      });
      await planExecutionPipeline.prepareRecovery(run, { events: history });
    };
    if (legacy) {
      const {
        restatementStartedAfter,
        restatementValidationFingerprint,
        ...writableResult
      } = fixture.currentRun.pipelineState.writableResult;
      await fixture.runtime.transition({
        pipelineState: { ...fixture.currentRun.pipelineState, writableResult },
      });
    }
    inactivity.restart();
    if (stopping) {
      const requested = await fixture.runtime.transition({
        stopRequest: { acceptedRevision: fixture.currentRun.revision + 1 },
      });
      await prepareLegacyRecovery(requested);
      const stopped = await runPlanExecution({
        run: requested,
        runtime: fixture.runtime,
        operatorStop: true,
      });
      assert.equal(stopped.activeTurn, null);
      assert.equal(stopped.pause, null);
      assert.equal(stopped.pipelineState.writableResult.attempts, 1);
      assert.equal(
        stopped.pipelineState.writableResult.stage,
        {
          first: "inactivity-ready",
          second: "retry-ready",
          retained: "retry-ready",
          stale: "correcting",
        }[expiry],
      );
      assert.deepEqual(stopped.counters, interrupted.counters);
      if (legacy)
        assert.equal(
          stopped.pipelineState.writableResult.restatementStartedAfter,
          interrupted.pipelineState.writableResult.restatementStartedAfter,
        );
      assert.equal(restatements, expiry === "stale" ? 3 : loseAt);
      inactivity.restart();
      await prepareLegacyRecovery(fixture.currentRun);
      const resumed = await fixture.run();
      assert.equal(writes, 1);
      assert.equal(restatements, expiry === "stale" ? 3 : loseAt + 1);
      if (expiry === "stale") {
        assert.equal(resumed.pause.reason, "writable_output_invalid");
      } else {
        assert.equal(resumed.pipelineState.workflowState, "DONE");
        assert.equal(resumed.inactivityRecovery, null);
      }
      return;
    }
    await prepareLegacyRecovery(fixture.currentRun);
    if (expiry === "first") {
      await assert.rejects(fixture.run(), { code: "ERR_INACTIVITY_RECOVERY" });
      assert.equal(restatements, 1);
      assert.equal(fixture.currentRun.inactivityRecovery.attempt, 2);
      assert.equal(fixture.currentRun.activeTurn, null);
      assert.equal(
        fixture.currentRun.pipelineState.writableResult.restatementStartedAfter,
        interrupted.pipelineState.writableResult.restatementStartedAfter,
      );
      inactivity.restart();
    }
    const recovered = await fixture.run();
    assert.equal(writes, 1);
    assert.equal(recovered.counters.fixRounds, 0);
    if (expiry === "mismatched") {
      assert.equal(recovered.pause.reason, "writable_output_invalid");
      assert.equal(restatements, 1);
      assert.equal(recovered.pipelineState.writableResult.attempts, 1);
    } else if (expiry === "stale") {
      assert.equal(recovered.pause.reason, "writable_output_invalid");
      assert.equal(restatements, 3);
    } else if (expiry === "second") {
      assert.equal(recovered.pause.code, "ERR_PROVIDER_INACTIVE");
      assert.equal(recovered.pipelineState.writableResult.stage, "retry-ready");
      assert.equal(recovered.pipelineState.writableResult.attempts, 1);
      assert.equal(recovered.activeTurn, null);
      assert.equal(restatements, 2);
      inactivity.restart();
      assert.equal((await fixture.run()).pipelineState.workflowState, "DONE");
      assert.equal(restatements, 3);
    } else {
      assert.equal(recovered.pipelineState.workflowState, "DONE");
      assert.equal(restatements, 2);
    }
    assert.equal(writes, 1);
    assert.equal(
      fixture.transitions.filter(
        ({ patch }) => patch?.inactivityRecovery?.status === "reconstructing",
      ).length,
      expiry === "mismatched" ? 0 : 1,
    );
  });
}

for (const disposition of [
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

test("writable pipelines retry exact partial-write checkpoints without recounting lazy corrections", async (t) => {
  for (const support of [execution, polishing]) {
    for (const mode of ["independent", "lazy", "combined"]) {
      let failures = 0;
      const turns = [];
      const fixture = await support.createFixture(t, {
        mode,
        sourceSession: support.SOURCE_SESSION,
        workWorker:
          support === execution
            ? [
                execution.implementationCompleted(),
                execution.checkAndFix(),
                execution.finalizationPassed(),
              ]
            : undefined,
        ...(support === polishing && mode !== "independent"
          ? {
              worker: [
                polishing.clarificationReady(),
                polishing.bootstrapReady("Worker"),
                ...(mode === "combined"
                  ? [polishing.reconciliationResolved()]
                  : []),
                polishing.polishingCompleted(),
                polishing.finalizationPassed(),
                polishing.checkAndFix(),
                polishing.cleanConfirmation(),
              ],
            }
          : {}),
        async onRoleRun(role, request) {
          if (role !== "worker" || request.access !== "workspace-write") return;
          const phase = fixture.currentRun.activeTurn.phase;
          if (
            phase !==
            (mode === "independent"
              ? support === execution
                ? "implement"
                : "polish"
              : "check-and-fix")
          )
            return;
          turns.push(request);
          if (failures++ < 2) {
            await writeFile(
              join(request.cwd, "partial.js"),
              `export const partial = ${failures};\n`,
            );
            throw availabilityFailure();
          }
        },
      });
      const retry = attachAvailability(fixture);
      const result = await fixture.run().catch((error) => {
        error.message += ` (${support === execution ? "execution" : "polishing"}/${mode})`;
        throw error;
      });
      assert.equal(
        result.pipelineState.workflowState,
        "DONE",
        JSON.stringify(result.pause),
      );
      assert.equal(retry.scheduled.length, 2);
      assert.deepEqual(retry.delays, [5000, 7000]);
      assert.equal(
        retry.scheduled[1].availabilityRetry.checkpoint,
        retry.scheduled[0].availabilityRetry.checkpoint,
      );
      assert.equal(
        retry.scheduled[1].counters.fixRounds,
        mode === "independent" ? 0 : 1,
      );
      assert.equal(
        retry.scheduled[1].pipelineState.repositoryBaseline.contentFingerprint,
        retry.scheduled[1].availabilityRetry.contentFingerprint,
      );
      assert.equal(result.availabilityRetry, null);
      assert.equal(result.counters.fixRounds, mode === "independent" ? 0 : 1);
      assert.equal(turns[1].session, undefined);
      assert.equal(turns[2].session, undefined);
      if (mode === "lazy")
        assert.equal(
          fixture.calls.worker.filter(({ session }) => session?.mode === "fork")
            .length,
          1,
        );
    }
  }
});

test("owner loss during a delay or response reset preserves the charged correction", async (t) => {
  for (const support of [execution, polishing]) {
    for (const interruption of ["wait", "response"]) {
      let fail = true;
      let interrupt = true;
      const fixture = await support.createFixture(t, {
        mode: "lazy",
        modeSettings:
          support === execution
            ? { maxFixRoundsPerStep: 1 }
            : { maxFixRounds: 1 },
        workWorker: [
          execution.implementationCompleted(),
          ...(interruption === "response" ? [execution.checkAndFix()] : []),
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
                ...(interruption === "response"
                  ? [polishing.checkAndFix()]
                  : []),
                polishing.checkAndFix(),
                polishing.cleanConfirmation(),
              ],
            }
          : {}),
        async onRoleRun(role, request) {
          if (
            role === "worker" &&
            fixture.currentRun.activeTurn.phase === "check-and-fix" &&
            fail
          ) {
            fail = false;
            await writeFile(join(request.cwd, "partial.js"), "preserved\n");
            throw availabilityFailure();
          }
        },
      });
      attachAvailability(fixture, {
        onCompleted() {
          if (interrupt && interruption === "response") {
            interrupt = false;
            throw new Error("Owner lost after response reset");
          }
        },
        onWait() {
          if (interrupt && interruption === "wait") {
            interrupt = false;
            throw new Error("Owner lost");
          }
        },
      });
      await assert.rejects(fixture.run(), {
        code: "ERR_AVAILABILITY_RECOVERY",
      });
      assert.equal(fixture.currentRun.counters.fixRounds, 1);
      assert.equal(
        fixture.currentRun.pipelineState.availabilityCorrectionCharged,
        true,
      );
      if (interruption === "response")
        assert.equal(fixture.currentRun.availabilityRetry, null);
      assert.equal(
        fixture.currentRun.pipelineState.workflowState,
        "CHECK_AND_FIX",
      );
      const result = await fixture.run();
      assert.equal(
        result.pipelineState.workflowState,
        "DONE",
        JSON.stringify(result.pause),
      );
      assert.equal(result.counters.fixRounds, 1);
    }
  }
});
