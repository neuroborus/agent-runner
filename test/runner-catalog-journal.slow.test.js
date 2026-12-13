import assert from "node:assert/strict";
import test from "node:test";

import { planExecutionPipeline } from "@agent-runner/plan-execution";

import { createFinalizationGuidanceDecision } from "../pipelines/plan-execution/src/workflow-contract.js";
import { normalizeAdapterFailure } from "../src/agents/index.js";
import {
  modelCatalogMiss,
  recordCompletedModelTurn,
  recordReadOnlyCatalogMiss,
} from "./support/model-catalog.js";
import {
  assertRejectedJournalTransition,
  createAvailabilityStoreFixture as fixture,
  executionCheckpoints,
  fingerprint,
  recordCatalogAttempt,
  writableCatalogFailure,
} from "./support/runner-availability.js";
import { migratePipelineState } from "../src/pipeline-registry.js";
import { stopSettlement } from "../src/runner/stops.js";

for (const scenario of [
  "discovery",
  "commit",
  "commit stop",
  "commit stop after verification interruption",
  "review",
  "review correction",
  "polishing review correction",
  "clean confirmation",
  "polishing clean confirmation",
  "terminal confirmation",
  "polishing terminal confirmation",
  "finalization",
  "polishing finalization",
]) {
  const stop = scenario.startsWith("commit stop");
  const verificationInterrupted = scenario.endsWith(
    "verification interruption",
  );
  const name = stop
    ? `${scenario} journals a catalog retry after proof publication`
    : `${scenario} catalog resume rejects replacement of its reservation in admission and replay`;
  test(name, async (t) => {
    const audit = scenario === "discovery";
    const commit = scenario === "commit" || stop;
    const polishing = scenario.startsWith("polishing");
    const fixRoundLimit = polishing ? "maxFixRounds" : "maxFixRoundsPerStep";
    const correction = scenario.endsWith("review correction");
    const clean = scenario.endsWith("clean confirmation");
    const terminal = scenario.endsWith("terminal confirmation");
    const finalization = scenario.endsWith("finalization");
    const pipelineId = audit
      ? "audit"
      : polishing
        ? "polishing"
        : "plan-execution";
    const role = audit
      ? "auditor"
      : commit || clean || finalization
        ? "worker"
        : "reviewer";
    const workflowState = audit
      ? "DISCOVER"
      : commit
        ? "COMMIT"
        : clean
          ? "CLEAN_CONFIRM"
          : terminal
            ? "CONFIRM"
            : finalization
              ? "FINALIZE"
              : "REVIEW";
    const review = workflowState === "REVIEW";
    // Review and writable finalization retain spent rounds and their limit.
    const accounted = review || finalization;
    const checkpoint = audit
      ? "discovery:read-only:1"
      : commit
        ? "commit:1"
        : clean
          ? polishing
            ? "clean-confirm:read-only:primary-clean"
            : "clean-confirm:read-only:candidate:1"
          : terminal
            ? polishing
              ? "confirm:read-only:review"
              : "confirm:read-only:commit:1"
            : finalization
              ? polishing
                ? "finalize:workspace-write:work"
                : "finalize:workspace-write:commit:1"
              : polishing
                ? "review:read-only:candidate-review-correction"
                : correction
                  ? "review:read-only:candidate-review-correction:1"
                  : "review:read-only:commit:1";
    const pass = {
      number: 1,
      contextKey: fingerprint,
      outcome: "running",
      reportFingerprint: fingerprint,
      candidateIds: [],
    };
    const reviewCorrection = correction
      ? {
          ...(polishing ? {} : { step: 1 }),
          attempt: 1,
          contentFingerprint: fingerprint,
          validationInfrastructureFingerprint: fingerprint,
          diagnostics: [
            {
              role: "reviewer",
              phase: "review",
              contract: "candidate-review",
              field: "status",
              constraint: "semantic-contract",
            },
          ],
        }
      : null;
    const selectedGuidance = {
      configuredPolicy: "finalize.md",
      selection: "file",
      skillPath: "finalize.md",
      selectedFileFingerprint: fingerprint,
    };
    const saved =
      scenario === "commit"
        ? (await executionCheckpoints(t)).COMMIT
        : undefined;
    let pipelineState = audit
      ? {
          workflowState,
          history: [pass],
          settings: { mode: "combined", maxDiscoveryPasses: 4 },
        }
      : {
          workflowState,
          ...(polishing ? {} : { currentStep: 1, pendingCommit: null }),
          ...(clean
            ? { pendingLazyCorrection: null, settings: { mode: "combined" } }
            : {}),
          ...(accounted
            ? {
                additionalFixRounds: 2,
                settings: { mode: "combined", [fixRoundLimit]: 4 },
              }
            : {}),
          ...(terminal || finalization
            ? { validationInfrastructure: ["checks.json"] }
            : {}),
          ...(finalization ? { pendingFinalizationCorrection: null } : {}),
          ...(correction
            ? {
                finalizationGuidance:
                  createFinalizationGuidanceDecision(selectedGuidance),
              }
            : {}),
          reviewCorrection,
          pendingReviewCorrection: reviewCorrection,
        };
    if (saved !== undefined) {
      const { validationMigrationDisagreement: _, ...legacy } =
        saved.pipelineState;
      pipelineState = legacy;
    }
    const model = "test-model";
    const f = await fixture(t, "codex", model, {
      pipelineId,
      ...(scenario === "commit" ? { pipelineStateVersion: 45 } : {}),
      pipelineState,
      role,
      checkpoint: saved,
    });
    const turn = {
      role,
      phase: audit
        ? "discovery"
        : workflowState.toLowerCase().replaceAll("_", "-"),
    };
    const activity = {
      actor: role,
      phase: turn.phase,
      kind: "turn-started",
      message: "Turn started.",
    };
    if (accounted || terminal)
      await f.store.transitionRun(f.lease, {
        hashes: { context: fingerprint },
        ...(accounted ? { counters: { fixRounds: 3 } } : {}),
      });
    await f.store.startAgentTurn(f.lease, turn, { activity });
    await recordCompletedModelTurn(f.store, f.lease, turn, { model });
    let writableCatalogRejection;
    if (review || clean)
      pipelineState = {
        ...pipelineState,
        catalogReviewInfrastructureFingerprint: fingerprint,
      };
    const pausePatch = {
      pipelineState: { ...pipelineState, workflowState: "WAITING_FOR_USER" },
      activeTurn: null,
      pause: {
        reason: "backend_unavailable",
        code: "ERR_MODEL_CATALOG_RETRY",
        resumeState: workflowState,
        role,
        checkpoint,
      },
    };
    const prepared = {
      status: "prepared",
      authorization: {
        schemaVersion: 1,
        id: "commit-1",
        projectPath: f.run.projectPath,
        expectedHead: "a".repeat(40),
        expectedBranch: "refs/heads/main",
        expectedRefsFingerprint: fingerprint,
        expectedOtherRefsFingerprint: fingerprint,
        expectedContentFingerprint: fingerprint,
        expectedIndexFingerprint: fingerprint,
        expectedRemoteConfigurationFingerprint: fingerprint,
        expectedIdentityFingerprint: fingerprint,
        expectedAuthorIdentityFingerprint: fingerprint,
        expectedCommitterIdentityFingerprint: fingerprint,
        subject: "fix(test): bind commit retries",
      },
      preEffectRejection: null,
    };
    const consumed = { ...prepared, status: "consumed" };
    const retired = {
      actor: "runner",
      phase: "commit",
      kind: "authorization-retired",
      message: "Unused authorization retired.",
    };
    if (commit) {
      // An earlier failure at the same checkpoint cannot prove a later turn.
      await recordCatalogAttempt(f, role, checkpoint);
      await f.store.finishAgentTurn(f.lease, turn);
      if (!stop) {
        const before = await f.store.loadRun(f.run.runId);
        await assert.rejects(
          f.store.transitionRun(f.lease, pausePatch, { activity: retired }),
          { code: "ERR_INVALID_EVENT_LOG" },
        );
        await assertRejectedJournalTransition(f, before, pausePatch, retired);
      }
      for (const pendingCommit of [prepared, consumed]) {
        await f.store.transitionRun(f.lease, {
          pipelineState: { ...pipelineState, pendingCommit },
        });
      }
      if (!stop) {
        await assert.rejects(
          f.store.transitionRun(f.lease, pausePatch, { activity: retired }),
          { code: "ERR_INVALID_EVENT_LOG" },
        );
      }
      await f.store.startAgentTurn(f.lease, turn, { activity });
      const proofPatch = {
        pipelineState: {
          ...pipelineState,
          pendingCommit: {
            ...consumed,
            preEffectRejection: {
              code: "ERR_CODEX_MODEL_UNAVAILABLE",
              recoverable: false,
              catalog: { effect: "none", commitExecutor: "not_started" },
            },
          },
        },
      };
      const proofActivity = {
        ...retired,
        kind: "pre-effect-rejection-recorded",
      };
      const commitFailure = normalizeAdapterFailure(
        "codex",
        modelCatalogMiss({ access: "local-commit" }),
      ).failure;
      const assertRejectedProof = async (commitCatalogRejection) => {
        const before = await f.store.loadRun(f.run.runId);
        await assert.rejects(
          f.store.transitionRun(f.lease, proofPatch, {
            activity: proofActivity,
            commitCatalogRejection,
          }),
          { code: "ERR_INVALID_EVENT_LOG" },
        );
        await assertRejectedJournalTransition(
          f,
          before,
          proofPatch,
          proofActivity,
          undefined,
          undefined,
          commitCatalogRejection,
        );
      };
      // Only a failed attempt of this consumed turn at its checkpoint proves it.
      for (const attempt of [
        null,
        [checkpoint, "completed"],
        ["commit:2", "failed"],
      ]) {
        if (attempt !== null) await recordCatalogAttempt(f, role, ...attempt);
        const latest = await f.store.loadRun(f.run.runId);
        await assertRejectedProof({
          attemptId: latest.observations.attempts.at(-1).id,
          failure: commitFailure,
        });
      }
      // A generic failure at the exact checkpoint cannot adopt a later claim.
      for (const [status, rejection] of [
        ["completed", commitFailure],
        ["failed", { ...commitFailure, effect: "possible" }],
      ])
        await assert.rejects(
          recordCatalogAttempt(f, role, checkpoint, status, {
            commitRejection: rejection,
          }),
          { message: "Run observations are invalid." },
        );
      const generic = await recordCatalogAttempt(f, role, checkpoint);
      await assertRejectedProof({
        attemptId: generic.attemptId,
        failure: commitFailure,
      });
      const { attemptId } = await recordCatalogAttempt(
        f,
        role,
        checkpoint,
        "failed",
        { commitRejection: commitFailure },
      );
      const commitCatalogRejection = { attemptId, failure: commitFailure };
      const { commitExecutor: _, ...startedFailure } = commitFailure;
      for (const evidence of [
        undefined,
        { attemptId, failure: { ...startedFailure, effect: "possible" } },
        { attemptId, failure: { ...commitFailure, failureClass: "other" } },
        { ...commitCatalogRejection, attemptId: attemptId - 1 },
      ])
        await assertRejectedProof(evidence);
      const proof = await f.store.transitionRun(f.lease, proofPatch, {
        activity: proofActivity,
        commitCatalogRejection,
      });
      if (stop) {
        const stoppingFrom = verificationInterrupted
          ? await f.store.transitionRun(f.lease, {
              pipelineState: {
                ...proof.pipelineState,
                workflowState: "WAITING_FOR_USER",
              },
              pause: {
                reason: "commit_failed",
                code: "ERR_COMMIT_VERIFICATION_FAILED",
              },
            })
          : proof;
        await f.store.requestOperatorStop({
          runId: f.run.runId,
          kind: "pause_requested",
          expectedRevision: stoppingFrom.revision,
          idempotencyKey: "catalog-commit-stop",
        });
        const stopped = await f.store.settleCheckpoint(f.lease, (latest) =>
          stopSettlement(latest, pausePatch, retired),
        );
        const recovered = await f.reopen().loadRun(f.run.runId);
        assert.deepEqual(
          recovered.pause.operatorResume.pause,
          pausePatch.pause,
        );
        assert.equal(recovered.pipelineState.pendingCommit, null);
        assert.equal(
          stopped.stopRequest.reconciledRevision,
          recovered.revision,
        );
        return;
      }
      await f.store.finishAgentTurn(f.lease, turn);
      await assert.rejects(
        f.store.transitionRun(f.lease, {
          pipelineState: { ...proof.pipelineState, currentStep: 2 },
        }),
        { code: "ERR_INVALID_EVENT_LOG" },
      );
      await assert.rejects(f.store.transitionRun(f.lease, pausePatch), {
        code: "ERR_INVALID_EVENT_LOG",
      });
      // The proof belongs only to the transition that records the rejection.
      await assert.rejects(
        f.store.transitionRun(f.lease, pausePatch, {
          activity: retired,
          commitCatalogRejection,
        }),
        { code: "ERR_INVALID_EVENT_LOG" },
      );
    }
    if (finalization) {
      // The rejected pause uses the sole failed attempt of a later invocation.
      await f.store.finishAgentTurn(f.lease, turn);
      await f.store.startAgentTurn(f.lease, turn, { activity });
      const genericFailure = await recordCatalogAttempt(f, role, checkpoint);
      const generic = await f.store.loadRun(f.run.runId);
      await assert.rejects(
        f.store.transitionRun(f.lease, pausePatch, {
          writableCatalogRejection: genericFailure,
        }),
        { code: "ERR_INVALID_EVENT_LOG" },
      );
      await assertRejectedJournalTransition(
        f,
        generic,
        pausePatch,
        null,
        undefined,
        genericFailure,
      );
      await f.store.finishAgentTurn(f.lease, turn);
      await f.store.startAgentTurn(f.lease, turn, { activity });
      const started = await f.store.startObservationAttempt(f.lease, {
        role,
        checkpoint,
      });
      const attempt = started.observations.attempts.at(-1);
      const identity = { id: attempt.id, role, checkpoint };
      const possible = { ...writableCatalogFailure, effect: "possible" };
      await assert.rejects(
        f.store.recordObservationBatch(f.lease, identity, [], {
          status: "failed",
          writableRejection: possible,
        }),
        { message: "Run observations are invalid." },
      );
      await assertRejectedJournalTransition(f, started, {
        observations: {
          ...started.observations,
          attempts: [
            ...started.observations.attempts.slice(0, -1),
            { ...attempt, status: "failed", writableRejection: possible },
          ],
        },
      });
      await f.store.recordObservationBatch(f.lease, identity, [], {
        status: "failed",
        writableRejection: writableCatalogFailure,
        writableRetryEligible: true,
      });
      writableCatalogRejection = {
        attemptId: attempt.id,
        failure: writableCatalogFailure,
      };
      // The first pause already publishes the reservation resume preserves.
      const before = await f.store.loadRun(f.run.runId);
      const { pipelineState: waiting } = pausePatch;
      for (const change of [
        { pipelineState: { ...waiting, validationInfrastructure: ["b.json"] } },
        {
          pipelineState: {
            ...waiting,
            pendingFinalizationCorrection: { attempt: 1 },
          },
        },
        { pipelineState: { ...waiting, additionalFixRounds: 3 } },
        {
          pipelineState: {
            ...waiting,
            settings: { ...waiting.settings, [fixRoundLimit]: 5 },
          },
        },
        { counters: { ...before.counters, fixRounds: 0 } },
        { hashes: { ...before.hashes, task: "b".repeat(64) } },
      ]) {
        const patch = { ...pausePatch, ...change };
        await assert.rejects(
          f.store.transitionRun(f.lease, patch, { writableCatalogRejection }),
          { code: "ERR_INVALID_EVENT_LOG" },
        );
        await assertRejectedJournalTransition(
          f,
          before,
          patch,
          null,
          undefined,
          writableCatalogRejection,
        );
      }
    }
    if (review || clean || terminal) {
      // Only this invocation's own recorded rejection retires a read-only gate.
      const assertRejectedReadOnlyPause = async (patch = pausePatch) => {
        const before = await f.store.loadRun(f.run.runId);
        await assert.rejects(f.store.transitionRun(f.lease, patch), {
          code: "ERR_INVALID_EVENT_LOG",
        });
        await assertRejectedJournalTransition(f, before, patch);
      };
      await assertRejectedReadOnlyPause();
      await f.store.finishAgentTurn(f.lease, turn);
      await f.store.startAgentTurn(f.lease, turn, { activity });
      await recordCatalogAttempt(f, role, checkpoint);
      await assertRejectedReadOnlyPause();
      await recordReadOnlyCatalogMiss(f.store, f.lease, turn, {
        activity,
        checkpoint: `${checkpoint}:other`,
      });
      await assertRejectedReadOnlyPause();
      // The same label recorded under another phase cannot retire the gate.
      const otherTurn = { role, phase: "validation-migration" };
      await recordReadOnlyCatalogMiss(f.store, f.lease, turn, {
        activity,
        checkpoint,
        nextTurn: otherTurn,
      });
      await assertRejectedReadOnlyPause();
      await recordReadOnlyCatalogMiss(f.store, f.lease, otherTurn, {
        activity,
        checkpoint,
        nextTurn: turn,
      });
      // The first pause keeps the inputs and reservation resume preserves.
      const before = await f.store.loadRun(f.run.runId);
      for (const change of [
        { hashes: { ...before.hashes, task: "b".repeat(64) } },
        { counters: { ...before.counters, fixRounds: 7 } },
        {
          pipelineState: {
            ...pausePatch.pipelineState,
            previousFindings: [{ id: "R9" }],
          },
        },
      ])
        await assertRejectedReadOnlyPause({ ...pausePatch, ...change });
    }
    if (audit) {
      // Discovery needs its own failed attempt at the observed audit checkpoint.
      const assertRejectedAuditPause = async () => {
        const before = await f.store.loadRun(f.run.runId);
        await assert.rejects(f.store.transitionRun(f.lease, pausePatch), {
          code: "ERR_INVALID_EVENT_LOG",
        });
        await assertRejectedJournalTransition(f, before, pausePatch);
      };
      await assertRejectedAuditPause();
      await recordReadOnlyCatalogMiss(f.store, f.lease, turn, {
        activity,
        checkpoint,
      });
      await assertRejectedAuditPause();
      await recordReadOnlyCatalogMiss(f.store, f.lease, turn, {
        activity,
        checkpoint: `audit:${checkpoint}`,
      });
    }
    const paused = await f.store.transitionRun(
      f.lease,
      pausePatch,
      commit ? { activity: retired } : { writableCatalogRejection },
    );
    if (scenario === "commit") {
      const migrated = await f.store.migrateRun(
        f.lease,
        {
          pipelineState: migratePipelineState(
            paused,
            planExecutionPipeline.stateVersion,
          ),
          pipelineStateVersion: planExecutionPipeline.stateVersion,
        },
        {
          activity: {
            actor: "runner",
            phase: "runtime",
            kind: "migrated",
            message: "Migrated the paused COMMIT checkpoint.",
          },
        },
      );
      assert.deepEqual(migrated.pause, paused.pause);
      pipelineState = {
        ...pipelineState,
        validationMigrationDisagreement: null,
      };
    }
    if (correction) {
      const changedCorrection = {
        ...reviewCorrection,
        validationInfrastructureFingerprint: "b".repeat(64),
      };
      const patch = {
        pipelineState: {
          ...paused.pipelineState,
          reviewCorrection: changedCorrection,
          pendingReviewCorrection: changedCorrection,
        },
      };
      await assert.rejects(f.store.transitionRun(f.lease, patch), {
        code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED",
      });
      await assertRejectedJournalTransition(f, paused, patch);
      const changedGuidance = {
        pipelineState: {
          ...paused.pipelineState,
          finalizationGuidance: createFinalizationGuidanceDecision({
            ...selectedGuidance,
            selectedFileFingerprint: "b".repeat(64),
          }),
        },
      };
      await assert.rejects(f.store.transitionRun(f.lease, changedGuidance), {
        code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED",
      });
      await assertRejectedJournalTransition(f, paused, changedGuidance);
    }
    if (review || clean) {
      const changedScope = {
        pipelineState: {
          ...paused.pipelineState,
          catalogReviewInfrastructureFingerprint: "b".repeat(64),
        },
      };
      await assert.rejects(f.store.transitionRun(f.lease, changedScope), {
        code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED",
      });
      await assertRejectedJournalTransition(f, paused, changedScope);
    }
    const resumePatch = { pipelineState, pause: null };
    const binding = { role, checkpoint, resumeState: workflowState };
    const changedReservation = [];
    if (accounted || terminal) {
      changedReservation.push({
        hashes: { ...paused.hashes, context: "b".repeat(64) },
      });
    }
    if (finalization) {
      changedReservation.push(
        {
          pipelineState: {
            ...pipelineState,
            validationInfrastructure: ["changed.json"],
          },
        },
        {
          pipelineState: {
            ...pipelineState,
            pendingFinalizationCorrection: { attempt: 1 },
          },
        },
      );
    }
    if (accounted) {
      changedReservation.push(
        { counters: { ...paused.counters, fixRounds: 0 } },
        { pipelineState: { ...pipelineState, additionalFixRounds: 3 } },
        {
          pipelineState: {
            ...pipelineState,
            settings: { ...pipelineState.settings, [fixRoundLimit]: 5 },
          },
        },
      );
    }
    if (audit) {
      changedReservation.push({
        pipelineState: {
          ...pipelineState,
          settings: { ...pipelineState.settings, maxDiscoveryPasses: 5 },
        },
      });
    }
    for (const change of changedReservation) {
      const patch = { ...resumePatch, ...change };
      await assert.rejects(f.store.transitionRun(f.lease, patch), {
        code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED",
      });
      await assertRejectedJournalTransition(f, paused, {
        ...patch,
        modelCatalogResume: binding,
      });
    }
    const resumed = await f.store.transitionRun(f.lease, resumePatch);
    for (const change of changedReservation) {
      const patch = { activeTurn: turn, ...change };
      await assert.rejects(
        f.store.transitionRun(f.lease, patch, {
          activity,
          catalogCheckpoint: checkpoint,
        }),
        { code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED" },
      );
      await assertRejectedJournalTransition(
        f,
        resumed,
        { ...patch, modelCatalogResume: null },
        activity,
        checkpoint,
      );
    }
    const replacement = audit
      ? {
          ...pipelineState,
          history: [
            { ...pass, outcome: "interrupted" },
            { ...pass, number: 2, contextKey: "b".repeat(64) },
          ],
        }
      : clean || terminal || finalization
        ? {
            ...pipelineState,
            validationInfrastructure: ["changed.json"],
          }
        : polishing
          ? {
              ...pipelineState,
              reviewCorrection: null,
              pendingReviewCorrection: null,
            }
          : { ...pipelineState, currentStep: 2 };
    await assert.rejects(
      f.store.transitionRun(f.lease, { pipelineState: replacement }),
      { code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED" },
    );
    await assertRejectedJournalTransition(f, resumed, {
      pipelineState: replacement,
    });

    if (!audit && !commit) {
      await assert.rejects(
        f.store.startAgentTurn(f.lease, turn, {
          activity,
          catalogCheckpoint: checkpoint,
          pipelineState: replacement,
        }),
        { code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED" },
      );
    }
    if (correction) {
      await assert.rejects(
        f.store.transitionRun(f.lease, {
          pipelineState: { ...pipelineState, pendingReviewCorrection: null },
        }),
        { code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED" },
      );
    }
    if (commit) {
      const authorization = { ...prepared.authorization, id: "commit-retry" };
      for (const pendingCommit of [prepared, consumed]) {
        await f.store.transitionRun(f.lease, {
          pipelineState: {
            ...pipelineState,
            pendingCommit: { ...pendingCommit, authorization },
          },
        });
      }
      await assert.rejects(
        f.store.startAgentTurn(f.lease, turn, {
          activity,
          catalogCheckpoint: checkpoint,
          pipelineState: {
            ...pipelineState,
            pendingCommit: {
              ...consumed,
              authorization: { ...consumed.authorization, id: "other" },
            },
          },
        }),
        { code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED" },
      );
    }

    const started = await f.store.startAgentTurn(f.lease, turn, {
      activity,
      catalogCheckpoint: checkpoint,
    });
    assert.equal(started.modelCatalogResume, null);
    const recovered = await f.reopen().loadRun(resumed.runId);
    assert.deepEqual(recovered.activeTurn, turn);
    if (accounted || terminal)
      assert.deepEqual(recovered.hashes, paused.hashes);
    if (accounted) {
      assert.deepEqual(recovered.counters, paused.counters);
      assert.equal(recovered.pipelineState.additionalFixRounds, 2);
      assert.deepEqual(
        recovered.pipelineState.settings,
        pipelineState.settings,
      );
    }
  });
}

// A narrative review observes `plan-context` but resumes its producing turn.
for (const [checkpoint, observed, reviewPhase] of [
  [
    "validation-migration:read-only:validation-migration",
    "validation-migration:read-only:validation-migration",
    "validation-migration",
  ],
  [
    "validation-migration:read-only:plan-context:validation-migration",
    "plan-context:read-only:validation-migration",
    "plan-context",
  ],
]) {
  test(`validation migration catalog retry at ${checkpoint} binds the saved disagreement and correction in the journal`, async (t) => {
    const model = "test-model";
    const role = "arbiter";
    const phase = "validation-migration";
    const saved = (await executionCheckpoints(t)).REVIEW;
    const correction = {
      attempt: 1,
      diagnostics: [
        {
          role,
          phase,
          contract: "bootstrap-arbitration",
          field: "direction",
          constraint: "validation-migration-direction",
        },
      ],
    };
    const pipelineState = {
      ...saved.pipelineState,
      validationMigrationPending: true,
      validationMigrationDisagreement: {
        description: "Validation requirements differ.",
        evidence: ["The roles assigned different steps to a check."],
      },
      bootstrapCorrections: [correction],
      pendingBootstrapCorrection: correction,
    };
    const f = await fixture(t, "codex", model, {
      pipelineState,
      pipelineStateVersion:
        reviewPhase === phase ? 46 : planExecutionPipeline.stateVersion,
      role,
      checkpoint: saved,
    });
    const turn = { role, phase };
    const activity = {
      actor: role,
      phase,
      kind: "turn-started",
      message: "Validation migration arbitration started.",
    };
    await f.store.startAgentTurn(f.lease, turn, { activity });
    await recordCompletedModelTurn(f.store, f.lease, turn, { model });
    const pausePatch = {
      pipelineState: { ...pipelineState, workflowState: "WAITING_FOR_USER" },
      activeTurn: null,
      pause: {
        reason: "backend_unavailable",
        code: "ERR_MODEL_CATALOG_RETRY",
        resumeState: pipelineState.workflowState,
        role,
        checkpoint,
      },
    };
    // Completion alone is no proof of the failed invocation's rejection.
    const assertRejectedPause = async (patch = pausePatch) => {
      const before = await f.store.loadRun(f.run.runId);
      await assert.rejects(f.store.transitionRun(f.lease, patch), {
        code: "ERR_INVALID_EVENT_LOG",
      });
      await assertRejectedJournalTransition(f, before, patch);
    };
    await assertRejectedPause();
    const reviewTurn = { role, phase: reviewPhase };
    await recordReadOnlyCatalogMiss(f.store, f.lease, turn, {
      activity,
      checkpoint: `${observed}:other`,
      nextTurn: reviewTurn,
    });
    await assertRejectedPause();
    await recordReadOnlyCatalogMiss(f.store, f.lease, reviewTurn, {
      activity,
      checkpoint: observed,
    });
    const failed = await f.store.loadRun(f.run.runId);
    for (const change of [
      { hashes: { ...failed.hashes, task: "b".repeat(64) } },
      { counters: { ...failed.counters, fixRounds: 2 } },
      ...[
        { validationMigrationPending: false },
        { validationMigrationDisagreement: null },
        { pendingBootstrapCorrection: null },
      ].map((change) => ({
        pipelineState: { ...pausePatch.pipelineState, ...change },
      })),
      { pause: { ...pausePatch.pause, resumeState: "FINALIZE" } },
    ])
      await assertRejectedPause({ ...pausePatch, ...change });
    const paused = await f.store.transitionRun(f.lease, pausePatch);
    if (paused.pipelineStateVersion === 46) {
      const activity = {
        actor: "runner",
        phase: "runtime",
        kind: "migrated",
        message: "Migrated the arbitration checkpoint.",
      };
      const migrated = migratePipelineState(
        paused,
        planExecutionPipeline.stateVersion,
      );
      const migrate = (pipelineState) =>
        f.store.migrateRun(
          f.lease,
          {
            pipelineState,
            pipelineStateVersion: planExecutionPipeline.stateVersion,
          },
          { activity },
        );
      await assert.rejects(
        migrate({
          ...migrated,
          validationMigrationDisagreement: {
            ...migrated.validationMigrationDisagreement,
            evidence: ["A different disagreement."],
          },
        }),
        /Execution migration must preserve its predecessor checkpoint/u,
      );
      await migrate(migrated);
      await f.restart();
      const reloaded = await f.store.loadRun(paused.runId);
      assert.equal(
        reloaded.pipelineStateVersion,
        planExecutionPipeline.stateVersion,
      );
      assert.deepEqual(reloaded.pipelineState, paused.pipelineState);
      assert.deepEqual(reloaded.pause, paused.pause);
      assert.deepEqual(reloaded.counters, paused.counters);
    }
    const replacement = {
      pipelineState: {
        ...pipelineState,
        validationMigrationDisagreement: null,
      },
      pause: null,
    };
    await assert.rejects(f.store.transitionRun(f.lease, replacement), {
      code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED",
    });
    const predecessor = await f.store.loadRun(paused.runId);
    await assertRejectedJournalTransition(f, predecessor, {
      ...replacement,
      modelCatalogResume: {
        role,
        checkpoint,
        resumeState: pipelineState.workflowState,
      },
    });
    const resumed = await f.store.transitionRun(f.lease, {
      pipelineState,
      pause: null,
    });
    const redirectedPause = {
      pipelineState: paused.pipelineState,
      pause: { ...paused.pause, resumeState: "FINALIZE" },
    };
    await assert.rejects(f.store.transitionRun(f.lease, redirectedPause), {
      code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED",
    });
    await assertRejectedJournalTransition(f, resumed, {
      ...redirectedPause,
      modelCatalogResume: null,
    });
    await f.restart();
    assert.deepEqual(
      (await f.store.loadRun(resumed.runId)).pipelineState,
      pipelineState,
    );
    await assert.rejects(
      f.store.startAgentTurn(f.lease, turn, {
        activity,
        catalogCheckpoint: checkpoint,
        pipelineState: { ...pipelineState, pendingBootstrapCorrection: null },
      }),
      { code: "ERR_MODEL_CATALOG_CHECKPOINT_CHANGED" },
    );
    await f.store.startAgentTurn(f.lease, turn, {
      activity,
      catalogCheckpoint: checkpoint,
    });
    assert.deepEqual(
      (await f.reopen().loadRun(resumed.runId)).activeTurn,
      turn,
    );
    if (reviewPhase === "plan-context") {
      // A miss while rebuilding the prerequisite still observes plan-context.
      await recordCatalogAttempt(f, role, observed, "failed", {
        readOnlyRejection: writableCatalogFailure,
      });
      const pausedAgain = await f.store.transitionRun(f.lease, pausePatch);
      assert.deepEqual(
        (await f.reopen().loadRun(resumed.runId)).pause,
        pausedAgain.pause,
      );
    }
  });
}
