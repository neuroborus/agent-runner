import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { inspectFinalizationFile } from "../../../src/config/index.js";

import { planExecutionPipeline, runPlanExecution } from "../src/index.js";
import { normalizeExecutionState } from "../src/bootstrap-progress.js";
import {
  resolveStopBoundary,
  verifiedCommitCheckpoint,
} from "../src/commit-checkpoint.js";
import { effectivePlanAuthority } from "../src/plan-position.js";
import {
  retainReplacementCorrections,
  replacementCorrectionConsumed,
} from "../src/replacement-execution.js";
import { IMPLEMENTATION_SCHEMA } from "../src/schemas.js";
import {
  createReplacementWorkflowFixture as fixture,
  hash,
  SETTINGS,
} from "./support/index.js";

test("restore admission rejects oversized and inaccessible sources at one restore intent", async (t) => {
  const binary = Buffer.from([0, 255, 128, 13, 10]);
  const { f, captured, restored, commits } = await fixture(t, {
    futureContent: binary,
  });
  const requests = [];
  f.runtime.adapters.worker.canReadFiles = async (request) => {
    requests.push(request);
    return false;
  };
  const read = f.runtime.preservation.read;
  f.runtime.preservation.read = async (id) => {
    const saved = await read(id);
    return {
      ...saved,
      source: { ...saved.source, manifestPath: "x".repeat(64 * 1024) },
    };
  };
  let intent;
  let authority;
  // Every stop keeps the same recorded intent and leaves the candidate intact.
  const assertRestoreStop = async (paused, code) => {
    assert.equal(paused.pause.reason, "environment_blocked");
    assert.equal(paused.pause.code, code);
    assert.deepEqual(
      paused.pipelineState.replacementExecution.separations[0],
      intent,
    );
    assert.deepEqual(effectivePlanAuthority(paused.pipelineState), authority);
    for (const { after } of captured.get(intent.preservationId).changes)
      assert.equal(
        hash(await readFile(join(f.projectPath, after.path))),
        after.hash,
      );
    assert.deepEqual(await readFile(join(f.projectPath, "future.txt")), binary);
    assert.equal(captured.size, 1);
    assert.equal(restored.size, 0);
    assert.equal(commits(), 0);
  };
  const capacity = await f.run();
  const separation = capacity.pipelineState.replacementExecution.separations[0];
  assert.equal(separation.phase, "restore");
  intent = structuredClone(separation);
  authority = structuredClone(effectivePlanAuthority(capacity.pipelineState));
  const capacityCode = "ERR_REPLACEMENT_CONTEXT_CAPACITY_EXHAUSTED";
  await assertRestoreStop(capacity, capacityCode);
  // Capacity is checked before any exact-file admission request.
  assert.equal(requests.length, 0);
  await assertRestoreStop(await f.run(), capacityCode);
  f.runtime.preservation.read = read;
  const unavailable = "ERR_REPLACEMENT_SOURCE_UNAVAILABLE";
  await assertRestoreStop(await f.run(), unavailable);
  const saved = await read(intent.preservationId);
  assert.equal(saved.changes[0].after.hash, hash(binary));
  const request = {
    access: "workspace-write",
    paths: [
      saved.source.manifestPath,
      ...saved.changes.map(({ after }) =>
        join(saved.source.blobDirectory, after.hash),
      ),
    ],
  };
  assert.deepEqual(requests, [request]);
  await assertRestoreStop(await f.run(), unavailable);
  assert.deepEqual(requests, [request, request]);
  // An adapter without exact-file admission cannot authorize separation.
  delete f.runtime.adapters.worker.canReadFiles;
  await assertRestoreStop(await f.run(), unavailable);
  f.runtime.adapters.worker.canReadFiles = async () => true;
  assert.equal((await f.run()).pipelineState.workflowState, "DONE");
  assert.equal(captured.size, 1);
  assert.deepEqual([...restored.keys()], [intent.operationId]);
});

test("combined reconstructs a correction-grown split after interrupted restoration without renewing accounting", async (t) => {
  const { f, restored, commits } = await fixture(t, {
    mode: "combined",
    boundaryLines: 2700,
    repairGrowth: true,
    crash: "restore",
    reuseFinalizationReceipt: true,
  });
  await assert.rejects(f.run(), /Interrupted restoration/u);
  const before = structuredClone(f.currentRun);
  assert.equal(before.pipelineState.pendingCorrection, true);
  assert.equal(before.counters.fixRounds, 1);
  const result = await f.run();
  assert.equal(
    result.pipelineState.workflowState,
    "DONE",
    JSON.stringify(result.pause),
  );
  assert.equal(commits(), 2);
  assert.equal(restored.size, 1);
  const ready = f.transitions.find(
    ({ patch }) =>
      patch?.pipelineState?.replacementExecution.separations[0]?.phase ===
      "ready",
  );
  assert.equal(ready.patch.pipelineState.pendingCorrection, false);
  assert.equal(ready.patch.counters.fixRounds, before.counters.fixRounds);
  assert.deepEqual(
    ready.patch.pipelineState.effectivePlanRevisions,
    before.pipelineState.effectivePlanRevisions,
  );
  assert.doesNotThrow(() =>
    normalizeExecutionState(structuredClone(result.pipelineState)),
  );
});

test("reconstruction after ordered interruptions retains saved work and does not replay commits", async (t) => {
  const { f, captured, restored, commits } = await fixture(t, {
    crash: ["assessment", "acceptance", "restore", "commit"],
    reuseFinalizationReceipt: true,
  });
  const assertNoEffects = () => {
    assert.equal(captured.size, 0);
    assert.equal(restored.size, 0);
    assert.equal(commits(), 0);
  };

  await assert.rejects(f.run(), /Interrupted assessment publication/u);
  let state = f.currentRun.pipelineState;
  const [lineage] = state.commitSizeAssessment.lineages;
  assert.equal(lineage.attempts.length, 1);
  assert.equal(lineage.attempts[0].result.decision, "SPLIT");
  assert.deepEqual(state.effectivePlanRevisions.revisions, []);
  assertNoEffects();
  const attempts = structuredClone(lineage.attempts);

  await assert.rejects(f.run(), /Interrupted acceptance publication/u);
  state = f.currentRun.pipelineState;
  assert.deepEqual(state.commitSizeAssessment.lineages[0].attempts, attempts);
  assert.ok(state.effectivePlanRevisions.revisions.at(-1).accepted);
  assertNoEffects();
  const accepted = structuredClone(state.effectivePlanRevisions);

  await assert.rejects(f.run(), /Interrupted restoration publication/u);
  state = f.currentRun.pipelineState;
  assert.deepEqual(state.effectivePlanRevisions, accepted);
  assert.deepEqual(state.commitSizeAssessment.lineages[0].attempts, attempts);
  const separation = structuredClone(state.replacementExecution.separations[0]);
  assert.equal(separation.phase, "restore");
  const capture = captured.get(separation.preservationId);
  const receipt = restored.get(separation.operationId);
  assert.ok(capture);
  assert.ok(receipt);
  assert.equal(captured.size, 1);
  assert.equal(restored.size, 1);
  assert.equal(commits(), 0);

  const stopped = await f.run();
  assert.equal(stopped.pause.reason, "commit_failed");
  assert.equal(stopped.pause.code, "ERR_TEST_INTERRUPTED_VERIFICATION");
  assert.equal(stopped.pipelineState.pendingCommit.status, "consumed");
  assert.equal(commits(), 1);
  assert.deepEqual(stopped.pipelineState.effectivePlanRevisions, accepted);
  assert.deepEqual(
    stopped.pipelineState.commitSizeAssessment.lineages[0].attempts,
    attempts,
  );
  const ready = f.transitions.find(
    ({ patch }) =>
      patch?.pipelineState?.replacementExecution.separations[0]?.phase ===
      "ready",
  ).patch.pipelineState;
  assert.deepEqual(ready.replacementExecution.separations[0], {
    ...separation,
    phase: "ready",
  });
  assert.equal(captured.get(separation.preservationId), capture);
  assert.equal(restored.get(separation.operationId), receipt);
  assert.equal(captured.size, 1);
  assert.equal(restored.size, 1);

  const result = await f.run();
  assert.equal(
    result.pipelineState.workflowState,
    "DONE",
    JSON.stringify(result.pause),
  );
  assert.equal(commits(), 2);
  assert.equal(captured.size, 1);
  assert.equal(restored.size, 1);
  assert.equal(result.pipelineState.completedCommits.length, 2);
  assert.deepEqual(
    result.pipelineState.commitSizeAssessment.lineages[0].attempts,
    attempts,
  );
  assert.deepEqual(
    result.pipelineState.effectivePlanRevisions.revisions,
    accepted.revisions,
  );
  assert.equal(captured.get(separation.preservationId), capture);
  assert.equal(restored.get(separation.operationId), receipt);
});

const candidatePackageJson = ' {"scripts":{"test":"node --test"}}\n';

test("ready binds restored validation before reconstruction and confirmation detects later edits", async (t) => {
  const { f, commits } = await fixture(t, {
    crash: "restore",
    candidatePackageJson,
  });
  await assert.rejects(f.run(), /Interrupted restoration/u);
  const before = f.currentRun.pipelineState;
  const bootstrap = f.transitions.find(
    ({ patch }) => patch?.pipelineState?.validationInfrastructureFingerprint,
  ).patch.pipelineState;
  const { validationInfrastructureFingerprint: restoredFingerprint } =
    bootstrap;
  assert.deepEqual(
    bootstrap.validationInfrastructure,
    before.validationInfrastructure,
  );
  assert.notEqual(
    before.validationInfrastructureFingerprint,
    restoredFingerprint,
  );
  const restoredBaseline = await f.runtime.git.snapshot({
    allowedPaths: before.repositoryBaseline.allowedPaths,
  });
  assert.equal(restoredBaseline.clean, true);
  assert.equal(
    restoredBaseline.head,
    before.replacementExecution.separations[0].snapshot.head,
  );

  const worker = f.runtime.adapters.worker;
  const run = worker.run;
  worker.run = async (request) => {
    if (request.schema === IMPLEMENTATION_SCHEMA) {
      const ready = f.transitions.find(
        ({ patch }) =>
          patch?.pipelineState?.replacementExecution.separations[0]?.phase ===
          "ready",
      ).patch.pipelineState;
      assert.deepEqual(ready.repositoryBaseline, restoredBaseline);
      assert.equal(
        ready.validationInfrastructureFingerprint,
        restoredFingerprint,
      );
      for (const field of [
        "validationInfrastructure",
        "validationSchedule",
        "requiredChecks",
        "effectiveValidation",
        "commitSizeAssessment",
      ])
        assert.deepEqual(ready[field], before[field]);
      await writeFile(join(request.cwd, "package.json"), candidatePackageJson);
    }
    return run(request);
  };

  const result = await f.run();
  assert.equal(result.pipelineState.finalizationResult.validationChanged, true);
  assert.equal(
    result.pipelineState.finalizationResult.validationInfrastructureFingerprint,
    before.validationInfrastructureFingerprint,
  );
  assert.equal(result.pause.reason, "confirmation_output_invalid");
  assert.deepEqual(result.pause.evidence, [
    "Reviewer field validationChange violated matches-finalization-change.",
  ]);
  assert.equal(commits(), 0);
});

for (const failure of ["receipt", "fingerprint read", "snapshot recheck"]) {
  test(`failed ${failure} leaves the prior validation binding at restore`, async (t) => {
    const { f, commits } = await fixture(t, {
      crash: "restore",
      candidatePackageJson,
    });
    await assert.rejects(f.run(), /Interrupted restoration/u);
    const before = f.currentRun.pipelineState;
    const packagePath = join(f.projectPath, "package.json");
    if (failure === "receipt")
      await writeFile(packagePath, candidatePackageJson);

    const git = f.runtime.git;
    const fingerprint = git.validationInfrastructureFingerprint;
    let reads = 0;
    git.validationInfrastructureFingerprint = async (options) => {
      reads++;
      if (failure === "fingerprint read")
        throw new Error("Interrupted validation fingerprint read");
      const digest = await fingerprint(options);
      await writeFile(packagePath, candidatePackageJson);
      return digest;
    };

    if (failure === "fingerprint read") {
      await assert.rejects(f.run(), /Interrupted validation fingerprint read/u);
    } else {
      const paused = await f.run();
      assert.equal(paused.pause.reason, "unsafe_git_state");
      assert.equal(paused.pause.code, "ERR_READ_ONLY_REPOSITORY_CHANGED");
    }
    const after = f.currentRun.pipelineState;
    assert.equal(reads, failure === "receipt" ? 0 : 1);
    assert.equal(after.replacementExecution.separations[0].phase, "restore");
    assert.deepEqual(after.repositoryBaseline, before.repositoryBaseline);
    assert.equal(
      after.validationInfrastructureFingerprint,
      before.validationInfrastructureFingerprint,
    );
    assert.equal(commits(), 0);
  });
}

async function restoreWithGuidanceDrift(t, guidanceProblem) {
  const infrastructureRoot = await mkdtemp(join(tmpdir(), "finalization-"));
  t.after(() => rm(infrastructureRoot, { recursive: true, force: true }));
  const finalization = "finalization.md";
  const guidancePath = join(infrastructureRoot, finalization);
  await writeFile(guidancePath, "# Finalization\n");
  const { f, captured, restored, turns } = await fixture(t, {
    crash: "restore",
    modeSettings: { finalization },
    candidatePackageJson,
  });
  f.runtime.finalization.inspectFile = ({ path }) =>
    inspectFinalizationFile({
      path,
      projectPath: f.projectPath,
      infrastructureRoot,
    });
  await assert.rejects(f.run(), /Interrupted restoration/u);
  const before = f.currentRun;
  assert.ok(
    before.pipelineState.validationInfrastructure.includes(
      `finalization://${finalization}`,
    ),
  );
  const { operationId, preservationId, phase } =
    before.pipelineState.replacementExecution.separations[0];
  assert.equal(phase, "restore");
  const saved = structuredClone(captured.get(preservationId));
  const receipt = restored.get(operationId);
  assert.notEqual(
    before.pipelineState.repositoryBaseline.contentFingerprint,
    receipt.result.contentFingerprint,
  );
  const turnCount = turns.length;
  await rm(guidancePath);
  if (guidanceProblem === "invalid") await mkdir(guidancePath);
  return {
    f,
    before,
    async assertRestorationRetained() {
      assert.equal(turns.length, turnCount);
      assert.deepEqual(captured.get(preservationId), saved);
      assert.equal(restored.get(operationId), receipt);
      await f.runtime.git.assertUnchanged(receipt.result);
    },
  };
}

test("operator stop reconciles verified restoration with missing external finalization guidance", async (t) => {
  const { f, before, assertRestorationRetained } =
    await restoreWithGuidanceDrift(t, "missing");

  const reconciled = await runPlanExecution({
    run: before,
    runtime: f.runtime,
    settings: SETTINGS,
    operatorStop: true,
  });

  assert.deepEqual(reconciled.pipelineState, before.pipelineState);
  assert.equal(reconciled.pause, before.pause);
  assert.equal(reconciled.activeTurn, null);
  await assertRestorationRetained();
});

for (const [guidanceProblem, code] of [
  ["missing", "ERR_FINALIZATION_GUIDANCE_MISSING"],
  ["invalid", "ERR_FINALIZATION_FILE_INVALID"],
]) {
  test(`ordinary resume pauses at verified restoration with ${guidanceProblem} external finalization guidance`, async (t) => {
    const { f, before, assertRestorationRetained } =
      await restoreWithGuidanceDrift(t, guidanceProblem);

    const result = await f.run();

    assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.equal(result.pause.reason, `finalization_skill_${guidanceProblem}`);
    assert.equal(result.pause.code, code);
    assert.equal(
      result.pause.skillPath,
      before.pipelineState.finalizationGuidance.skillPath,
    );
    assert.match(result.pause.explanation, /start a new run/u);
    assert.throws(() =>
      planExecutionPipeline.validateResumeAction(result, null),
    );
    assert.deepEqual(result.pipelineState, {
      ...before.pipelineState,
      workflowState: "WAITING_FOR_USER",
    });
    assert.equal(result.activeTurn, null);
    await assertRestorationRetained();
  });
}

// The fast replacement-execution suite owns the default independent row.
for (const mode of ["lazy", "combined"]) {
  test(`${mode} executes preserved replacements through separate complete gates and retains frozen inputs`, async (t) => {
    const { f, turns, captured, commits } = await fixture(t, {
      mode,
      amendment: mode === "combined",
    });
    const originalPlan = await readFile(join(f.taskPath, "plan.md"), "utf8");
    const result = await f.run();
    assert.equal(
      result.pipelineState.workflowState,
      "DONE",
      JSON.stringify(result.pause),
    );
    assert.equal(commits(), 2);
    assert.equal(captured.size, 1);
    assert.equal(
      await readFile(join(f.taskPath, "plan.md"), "utf8"),
      originalPlan,
    );
    assert.equal(result.pipelineState.completedCommits.length, 2);
    assert.equal(result.pipelineState.commitSizeAssessment.eligible, true);
    assert.equal(
      result.pipelineState.commitSizeAssessment.lineages[0].attempts.length,
      1,
    );
    assert.equal(
      result.pipelineState.replacementExecution.separations[0].phase,
      "ready",
    );
    assert.equal(
      result.pipelineState.canonicalPlan.includes("feat(test): add behavior"),
      true,
    );
    assert.deepEqual(
      effectivePlanAuthority(result.pipelineState).steps.map(
        ({ subject }) => subject,
      ),
      ["feat(reader): add the reader", "feat(runtime): use the reader"],
    );
    const assessment = turns.find(([, phase]) => phase === "commit-size");
    assert.equal(assessment[0], mode === "lazy" ? "worker" : "reviewer");
    assert.equal(
      turns.filter(([, phase]) => phase === "effective-plan").length,
      mode === "combined" ? 3 : mode === "lazy" ? 2 : 1,
    );
    assert.equal(turns.filter(([, phase]) => phase === "finalize").length, 2);
    assert.equal(turns.filter(([, phase]) => phase === "confirm").length, 2);
    assert.equal(
      turns.filter(([, phase]) => phase === "review").length,
      mode === "lazy" ? 0 : 2,
    );
    assert.equal(
      await readFile(join(f.projectPath, "future.txt"), "utf8"),
      "retained future work\n",
    );
    const checkpoints = f.transitions.filter(
      ({ patch }) =>
        patch?.pipelineState?.currentStep === 1 &&
        patch.pipelineState.effectivePlanRevisions.revisions.at(-1)?.accepted,
    );
    const target = resolveStopBoundary({
      pipelineState: checkpoints[0].patch.pipelineState,
    });
    const second = f.transitions.find(
      ({ patch }) => patch?.pipelineState?.currentStep === 2,
    ).patch.pipelineState;
    assert.deepEqual(resolveStopBoundary({ pipelineState: second }), target);
    const authorized = f.transitions.find(
      ({ patch }) =>
        patch?.pipelineState?.currentStep === 1 &&
        patch.pipelineState.pendingCommit?.status === "consumed",
    ).patch.pipelineState;
    const charged = retainReplacementCorrections({
      ...authorized,
      reviewCorrection: { attempt: 1 },
      additionalFixRounds: 4,
    });
    const settled = verifiedCommitCheckpoint({
      current: charged,
      counters: { fixRounds: 3, correctionRounds: 2 },
      hashes: result.hashes,
      pause: null,
      verified: { head: second.repositoryBaseline.head },
      nextRepositoryBaseline: second.repositoryBaseline,
      configurationChanged: false,
    });
    assert.deepEqual(settled.patch.counters, {
      fixRounds: 3,
      correctionRounds: 2,
    });
    assert.equal(settled.patch.pipelineState.additionalFixRounds, 4);
    assert.equal(settled.patch.pipelineState.stepImplementation, null);
    assert.equal(
      settled.patch.pipelineState.candidateReviewedFingerprint,
      null,
    );
    assert.equal(
      replacementCorrectionConsumed(settled.patch.pipelineState, "review"),
      true,
    );

    assert.doesNotThrow(() =>
      normalizeExecutionState(JSON.parse(JSON.stringify(result.pipelineState))),
    );
    if (mode === "combined") {
      const state = result.pipelineState;
      assert.equal(
        state.effectiveValidation[0].amendment.confirmationFingerprint,
        hash("accepted amendment"),
      );
      assert.equal(state.bootstrapProgress.worker.work, null);
      assert.equal(state.bootstrapProgress.reviewer.work, null);
      assert.equal(state.inventoryChangeCertificate, null);
      assert.ok(
        f.transitions.every(
          ({ options }) => options?.kind !== "inventory-change-certified",
        ),
      );

      // Every saved enabled checkpoint migrates with unchanged authority.
      for (const { patch } of f.transitions) {
        if (!patch?.pipelineState?.settings) continue;
        const { automaticCommitSplitting, ...saved } =
          patch.pipelineState.settings;
        assert.equal(automaticCommitSplitting, true);
        const migrated = planExecutionPipeline.migrations[38]({
          pipelineState: { ...patch.pipelineState, settings: saved },
        });
        assert.deepEqual(migrated, patch.pipelineState);
      }
      const unprepared = structuredClone(result.pipelineState);
      unprepared.replacementExecution.separations = [];
      assert.throws(
        () => normalizeExecutionState(unprepared),
        /prepared revision authority/u,
      );
      for (const patch of [
        { captureRevision: 0 },
        { revision: 999 },
        { phase: "unknown" },
        {
          operationId:
            result.pipelineState.replacementExecution.separations[0]
              .preservationId,
        },
      ]) {
        const forged = structuredClone(result.pipelineState);
        Object.assign(forged.replacementExecution.separations[0], patch);
        assert.throws(() => normalizeExecutionState(forged));
      }
    }
  });
}

for (const [change, checkpoint] of [
  ["frozen input", "ready"],
  ["frozen input", "restore"],
  ["frozen clarification", "restore"],
  ["read-only content", "ready"],
]) {
  test(`${change} drift at replacement ${checkpoint} persists a blocking outcome and historical inventories`, async (t) => {
    const { f, captured, commits } = await fixture(t, {
      stopAfterPreparation: checkpoint === "ready",
      crash: checkpoint === "restore" ? "restore" : undefined,
    });
    await assert.rejects(
      f.run(),
      /Interrupted (prepared replacement|restoration)/u,
    );
    const before = structuredClone(f.currentRun.pipelineState);
    const original = f.runtime.adapters.worker.run;
    if (change === "frozen input")
      await writeFile(join(f.taskPath, "task.md"), "Changed frozen task.\n");
    else if (change === "frozen clarification")
      f.writeClarification("Changed frozen clarification.\n");
    else
      f.runtime.adapters.worker.run = async (request) => {
        if (request.access === "read-only")
          await writeFile(
            join(f.projectPath, "source.js"),
            "Unexpected edit.\n",
          );
        return original(request);
      };
    const result = await f.run();
    assert.equal(
      result.pause.reason,
      change === "frozen input"
        ? "task_input_changed"
        : change === "frozen clarification"
          ? "clarifications_changed"
          : "read_only_agent_mutated_repository",
    );
    assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
    for (const field of [
      "workerValidation",
      "reviewerValidation",
      "effectiveValidation",
    ])
      assert.deepEqual(result.pipelineState[field], before[field]);
    assert.equal(result.pipelineState.resolvedSummary, null);
    assert.equal(result.pipelineState.currentStep, null);
    assert.equal(result.pipelineState.validationSchedule, null);
    assert.equal(result.pipelineState.stepImplementation, null);
    assert.equal(result.pipelineState.candidateReviewedFingerprint, null);
    assert.equal(result.pipelineState.finalizedFingerprint, null);
    assert.doesNotThrow(() => normalizeExecutionState(result.pipelineState));
    assert.throws(() =>
      planExecutionPipeline.validateResumeAction(result, null),
    );
    assert.equal(captured.size, 1);
    assert.equal(commits(), 0);
    if (change === "frozen clarification") {
      const stopped = await runPlanExecution({
        run: result,
        runtime: f.runtime,
        settings: SETTINGS,
        operatorStop: true,
      });
      assert.equal(
        stopped.pause.reason,
        result.pause.reason,
        JSON.stringify(stopped.pause),
      );
      assert.equal(stopped.pipelineState.resolvedSummary, null);
      assert.equal(stopped.pipelineState.validationInfrastructure, null);
      assert.equal(
        stopped.pipelineState.validationInfrastructureFingerprint,
        null,
      );
      assert.equal(stopped.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(
        stopped.pipelineState.replacementExecution.separations[0].phase,
        "ready",
      );
    }
  });
}
