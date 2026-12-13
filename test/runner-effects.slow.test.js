import assert from "node:assert/strict";
import {
  cp,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { after, before } from "node:test";

import {
  createClarificationService,
  createGitService,
  createMcpControlPlane,
  createRunner,
  createRunStore,
  main,
} from "../src/index.js";
import { ClaudeAdapterError } from "../src/agents/index.js";
import { createRunStore as createEnvelopeStore } from "../src/state/index.js";
import {
  BOOTSTRAP_ARBITRATION_SCHEMA as POLISHING_BOOTSTRAP_ARBITRATION,
  CANDIDATE_REVIEW_SCHEMA as POLISHING_CANDIDATE_REVIEW,
  FINDING_ARBITRATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA as POLISHING_RESOLUTION,
  STAGNATION_SCHEMA,
} from "../pipelines/polishing/src/schemas.js";
import { polishingPipeline } from "../pipelines/polishing/src/index.js";
import {
  appendCheckpointFingerprint,
  assertStagnationTransition,
  LEGACY_ARBITRATION_CHECKPOINT,
  STAGNATION_CHECKPOINT,
} from "../pipelines/polishing/src/workflow-contract.js";
import {
  arbitrationResolved,
  candidateFindings,
  productDecision,
  resolution,
  stagnationDirection,
} from "../pipelines/polishing/test/support/index.js";
import { resolveStopBoundary } from "../src/pipeline-registry.js";
import { normalizeExecutionState } from "../pipelines/plan-execution/src/bootstrap-progress.js";
import { REPOSITORY_DISCOVERY_SCHEMA } from "../pipelines/plan-execution/src/bootstrap-unit-schemas.js";
import { COMMIT_SIZE_ASSESSMENT_SCHEMA } from "../pipelines/plan-execution/src/commit-size-assessment.js";
import { effectivePlanAuthority } from "../pipelines/plan-execution/src/plan-position.js";
import {
  CHECK_AND_FIX_SCHEMA,
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA as EXECUTION_RESOLUTION,
  IMPLEMENTATION_SCHEMA,
  PLAN_COMPATIBILITY_SCHEMA,
  REVIEW_SCHEMA,
  STAGNATION_SCHEMA as EXECUTION_STAGNATION,
} from "../pipelines/plan-execution/src/schemas.js";
import {
  ACTIVE_STAGNATION_OUTPUT_EVIDENCE,
  STAGNATION_TEXT_RULE,
  checkAndFix,
  cleanConfirmation,
  cleanConfirmationFindings,
  resolution as executionResolution,
  reviewFindings,
  reviewProductDecision,
  stagnation as executionStagnation,
} from "../pipelines/plan-execution/test/support/index.js";
import {
  appendReadFailure,
  clarificationAppendFixture,
  configurationLoader,
  createArbiterAdapter,
  createExecutionAdapter,
  createFixture,
  executeFile,
  operatorFixture,
  PLAN,
  requestedStepAssessment,
  runnerFor,
  RUNNER_CONFIGURATION,
  transcriptHash,
} from "./support/index.js";

import { availabilityFailure } from "./support/availability.js";
import {
  modelCatalogMiss,
  recordCompletedModelTurn,
  recordReadOnlyCatalogMiss,
  withModelCompletion,
} from "./support/model-catalog.js";
import { outputExhaustion } from "./support/output-exhaustion.js";

test("configuration drift after a proven no-effect miss preserves writable reservations", async (t) => {
  for (const pipelineId of ["plan-execution", "polishing"]) {
    const implementing = pipelineId === "plan-execution";
    const fixture = await operatorFixture(t, pipelineId);
    const configurationDirectory = join(fixture.projectPath, "LOCAL_ARTIFACTS");
    const configurationPath = join(configurationDirectory, "agent-runner.json");
    await mkdir(configurationDirectory);
    await writeFile(configurationPath, '{"schemaVersion":1}\n');
    const store = createRunStore({ stateRoot: fixture.stateRoot });
    const git = createGitService();
    const adapter = createExecutionAdapter();
    let configuredPathAvailable = true;
    let before;
    let runId;
    const runner = runnerFor(
      fixture,
      {
        codex: {
          ...adapter,
          async run(request) {
            if (
              request.access === "workspace-write" &&
              request.prompt.includes(
                implementing
                  ? "Implement the changes described"
                  : "Resolve every current blocker",
              )
            ) {
              before = await store.loadRun(runId);
              assert.ok(before.modelCompletionReceipts.worker);
              await writeFile(join(request.cwd, "concurrent.txt"), "drift\n");
              configuredPathAvailable = false;
              throw modelCatalogMiss(request);
            }
            const response = await adapter.run(request);
            if (
              !implementing &&
              request.prompt.includes("semantic candidate")
            ) {
              return {
                ...response,
                structured: {
                  ...response.structured,
                  status: "FINDINGS",
                  findings: [
                    {
                      id: "R1",
                      file: "source.js",
                      problem: "The candidate needs a repair.",
                      reason: "The repair is required by the task.",
                      suggestedAction: "Add the repair.",
                    },
                  ],
                },
              };
            }
            return withModelCompletion(response, request);
          },
        },
      },
      {
        git: {
          ...git,
          async inspectPath(input) {
            const inspected = await git.inspectPath(input);
            return input.path === configurationPath && !configuredPathAvailable
              ? { ...inspected, exists: false }
              : inspected;
          },
        },
        runStore: store,
      },
    );
    const { run: created } = await runner.create({
      pipelineId,
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      roleOverrides: { worker: { model: "test-model" } },
    });
    runId = created.runId;
    const { run: paused } = await runner.resume({ runId });
    assert.ok(before, pipelineId);
    assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
    assert.deepEqual(paused.pause, {
      reason: "project_configuration_changed",
      code: "ERR_PROJECT_CONFIGURATION_CHANGED",
    });
    assert.equal(paused.activeTurn, null);
    assert.equal(paused.modelCatalogResume, null);
    const field = implementing ? "writableResult" : "resolutionCorrection";
    assert.equal(before.pipelineState[field].stage, "invoking");
    for (const key of [field, "repositoryBaseline", "findings"]) {
      assert.deepEqual(paused.pipelineState[key], before.pipelineState[key]);
    }
    assert.deepEqual(paused.counters, before.counters);
  }
});

test("catalog resume retains narrative availability through the rebuilt prerequisite", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  let now = Date.parse("2026-09-29T10:00:00.000Z");
  const store = createRunStore({
    stateRoot: fixture.stateRoot,
    clock: () => new Date(now),
  });
  const adapter = createExecutionAdapter();
  const runRole = adapter.run.bind(adapter);
  let reviews = 0;
  let runId;
  let retriedEpisode;
  adapter.run = async (request) => {
    if (request.prompt.startsWith("Validate the proposed context")) {
      reviews++;
      assert.ok(reviews <= 4, "The fourth narrative attempt must pause.");
      if (reviews === 2) throw modelCatalogMiss(request);
      if (reviews === 4) {
        retriedEpisode = (await store.loadRun(runId)).availabilityRetry;
        throw outputExhaustion();
      }
      throw availabilityFailure();
    }
    return withModelCompletion(await runRole(request), request);
  };
  const runner = () =>
    createRunner({
      adapters: { codex: adapter },
      clarifications: createClarificationService({ interactive: false }),
      loadConfiguration: configurationLoader(),
      runStore: store,
      availabilityClock: () => now,
      availabilityWait: async (delay) => {
        now += delay;
      },
    });
  const { run: paused } = await runner().run({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    roleOverrides: { worker: { model: "worker-model" } },
  });
  assert.equal(paused.pause.code, "ERR_MODEL_CATALOG_RETRY");
  assert.equal(paused.availabilityRetry.attempt, 1);
  runId = paused.runId;
  const { run: exhausted } = await runner().resume({ runId });
  assert.equal(exhausted.pause.reason, "output_exhausted");
  assert.equal(reviews, 4);
  assert.equal(retriedEpisode.id, paused.availabilityRetry.id);
  assert.equal(retriedEpisode.attempt, 2);
});

for (const published of [true, false]) {
  test(`a ${published ? "journaled" : "missing"} model receipt preserves completed writable work`, async (t) => {
    const fixture = await operatorFixture(t, "plan-execution");
    const lost = new Error("Model receipt publication was interrupted.");
    let runId;
    let interrupted = false;
    const store = createRunStore({
      stateRoot: fixture.stateRoot,
      async onTransitionBoundary(point) {
        if (
          published &&
          !interrupted &&
          point === "event-appended" &&
          runId !== undefined &&
          (await store.loadRun(runId)).modelCompletionReceipts.worker != null
        ) {
          interrupted = true;
          throw lost;
        }
      },
    });
    const candidateReached = Object.assign(new Error("Candidate reached."), {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    });
    const delegate = createExecutionAdapter();
    let implementation;
    let writes = 0;
    let restatements = 0;
    const adapters = {
      codex: {
        ...delegate,
        async run(request) {
          if (request.prompt.includes("Original turn facts (runner data)")) {
            assert.equal(request.access, "read-only");
            restatements++;
            return { ...implementation, sessionId: "restated-worker" };
          }
          if (request.prompt.includes("Implement the changes described")) {
            assert.equal(request.access, "workspace-write");
            writes++;
            implementation = await delegate.run(request);
            return withModelCompletion(implementation, request);
          }
          if (writes > 0) throw candidateReached;
          return delegate.run(request);
        },
      },
    };
    const runner = runnerFor(fixture, adapters, {
      runStore: published
        ? store
        : {
            ...store,
            async recordModelCompletion() {
              interrupted = true;
              throw lost;
            },
          },
    });
    const { run } = await runner.create({
      pipelineId: "plan-execution",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      roleOverrides: { worker: { model: "test-model" } },
    });
    runId = run.runId;
    if (!published) {
      await assert.rejects(runner.resume({ runId }), {
        code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
        cause: lost,
      });
      const pending = await store.loadRun(runId);
      assert.equal(pending.pipelineState.writableResult.stage, "invoking");
      assert.equal(pending.activeTurn.phase, "implement");
    }
    const reopened = runnerFor(fixture, adapters);
    await assert.rejects((published ? runner : reopened).resume({ runId }), {
      code: candidateReached.code,
    });
    const candidate = await store.loadRun(runId);
    assert.equal(interrupted, true);
    assert.equal(
      Object.hasOwn(candidate.modelCompletionReceipts, "worker"),
      published,
    );
    assert.equal(candidate.pipelineState.writableResult, null);
    assert.equal(writes, 1);
    assert.equal(restatements, published ? 0 : 1);
  });
}

test("cold coding restatements retain the consumed attempt across a catalog pause", async (t) => {
  for (const pipelineId of ["plan-execution", "polishing"]) {
    const execution = pipelineId === "plan-execution";
    const fixture = await operatorFixture(t, pipelineId);
    const adapter = createExecutionAdapter();
    const runRole = adapter.run.bind(adapter);
    let findings = !execution;
    let writes = 0;
    let restatements = 0;
    adapter.run = async (request) => {
      const respond = (result) =>
        withModelCompletion(
          {
            structured:
              request.schema.properties.result === undefined
                ? result
                : { result },
            sessionId: `catalog-${writes}-${restatements}`,
          },
          request,
        );
      if (
        findings &&
        request.prompt.includes("Confirm the finalized change set")
      ) {
        findings = false;
        return respond({
          status: "FINDINGS",
          findings: [
            {
              id: "R1",
              file: "source.js",
              problem: "The candidate needs a repair.",
              reason: "The repair is required by the task.",
              suggestedAction: "Add the repair.",
            },
          ],
          validationChange: "UNCHANGED",
          validationEvidence: [],
          finalizationFindingIds: [],
          question: "",
          options: [],
          whyBlocked: "",
          evidence: [],
        });
      }
      const original =
        request.access === "workspace-write" &&
        request.prompt.includes(
          execution
            ? "Implement the changes described"
            : "Resolve every current blocker",
        );
      if (original) {
        writes++;
        await writeFile(
          join(fixture.projectPath, "repair.txt"),
          "preserved bytes\n",
        );
        if (execution) assert.equal(await request.onFreshSession(), true);
        throw modelCatalogMiss({ recovery: true });
      }
      if (
        request.access === "read-only" &&
        (request.prompt.includes("Original turn facts (runner data)") ||
          request.prompt.includes("Finding-resolution report diagnostic batch"))
      ) {
        if (++restatements === 1) throw modelCatalogMiss();
        const inactiveFields = {
          reason: "",
          question: "",
          options: [],
          whyBlocked: "",
          evidence: [],
        };
        return respond(
          execution
            ? {
                ...inactiveFields,
                status: "COMPLETED",
                summary: "Implemented the candidate.",
              }
            : {
                ...inactiveFields,
                status: "RESOLVED",
                decisions: [
                  {
                    id: "R1",
                    decision: "FIX",
                    reason: "Added the repair.",
                    evidence: [],
                  },
                ],
              },
        );
      }
      return withModelCompletion(await runRole(request), request);
    };
    const adapters = { codex: adapter };
    const runner = runnerFor(fixture, adapters);
    const { run: created } = await runner.create({
      pipelineId,
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      roleOverrides: { worker: { model: "worker-model" } },
    });
    const { run: paused } = await runner.resume({ runId: created.runId });
    const field = execution ? "writableResult" : "resolutionCorrection";
    assert.equal(paused.pause?.reason, "backend_unavailable", pipelineId);
    assert.equal(paused.pipelineState[field].attempts, 1);
    assert.equal(paused.activeTurn, null);
    if (execution) assert.equal(paused.inactivityRecovery.attempt, 2);
    const store = createRunStore({ stateRoot: fixture.stateRoot });
    const interrupted = Object.assign(
      new Error("Resume acknowledgement was lost."),
      {
        code: "ERR_RUN_REVISION_CHANGED",
      },
    );
    const interruptedStore = {
      ...store,
      async transitionRun(lease, patch, options) {
        const next = await store.transitionRun(lease, patch, options);
        if (
          patch.pause === null &&
          patch.pipelineState?.workflowState === paused.pause.resumeState
        )
          throw interrupted;
        return next;
      },
    };
    await assert.rejects(
      runnerFor(fixture, adapters, { runStore: interruptedStore }).resume({
        runId: created.runId,
      }),
      (cause) => cause === interrupted,
    );
    assert.equal(restatements, 1);
    const resumed = await store.loadRun(created.runId);
    assert.equal(resumed.activeTurn, null);
    assert.equal(resumed.pause, null);
    assert.equal(resumed.pipelineState[field].attempts, 1);
    const { run: done } = await runnerFor(fixture, adapters, {
      runStore: createRunStore({ stateRoot: fixture.stateRoot }),
    }).resume({ runId: created.runId });
    assert.equal(done.pipelineState.workflowState, "DONE");
    assert.equal(writes, 1);
    assert.equal(restatements, 2);
    assert.equal(done.counters.fixRounds, execution ? 0 : 1);
    assert.equal(done.inactivityRecovery, null);
    assert.equal(
      await readFile(join(fixture.projectPath, "repair.txt"), "utf8"),
      "preserved bytes\n",
    );
    const history = await store.loadRunHistory(created.runId);
    assert.ok(
      history.events.every(
        ({ state }) => (state.pipelineState[field]?.attempts ?? 0) <= 1,
      ),
    );
    if (execution)
      assert.equal(
        history.events.filter(
          ({ activity }) => activity?.kind === "reconstructing",
        ).length,
        1,
      );
  }
});

for (const [pipelineId, kind, boundary, mode] of [
  ["plan-execution", "questions", "readback", "independent"],
  ["polishing", "questions", "publication", "combined"],
  ["plan-execution", "product-decision", "replacement", "combined"],
]) {
  test(`cold clarification append ${pipelineId} ${kind} survives ${boundary} loss`, async (t) => {
    const external =
      pipelineId === "plan-execution" && kind === "product-decision";
    const f = await clarificationAppendFixture(t, pipelineId, {
      kind,
      mode,
      external,
      questionFirst: external,
    });
    const service = createClarificationService({ interactive: false });
    const operation =
      kind === "questions" ? "appendQuestionRound" : "appendProductDecision";
    const failure = new Error("Controlled atomic editor publication loss.");
    let lost = false;
    const store = createRunStore({ stateRoot: f.stateRoot });
    const initial = f.open({
      store: {
        ...store,
        async transitionRun(lease, patch, options) {
          if (
            !lost &&
            boundary === "publication" &&
            patch.pipelineState?.pendingEdit != null &&
            patch.pipelineState.pendingClarificationAppend === null
          ) {
            lost = true;
            throw failure;
          }
          return store.transitionRun(lease, patch, options);
        },
      },
      clarifications: {
        ...service,
        async [operation](options) {
          if (boundary === "replacement") {
            return service[operation]({
              ...options,
              async persistAppend(proof) {
                await options.persistAppend(proof);
                lost = true;
                throw appendReadFailure();
              },
            });
          }
          const result = await service[operation](options);
          if (boundary === "readback") {
            lost = true;
            throw appendReadFailure();
          }
          return result;
        },
        openEditor(...args) {
          if (external && !lost) return service.openEditor(...args);
          assert.fail("No editor before atomic publication");
        },
      },
    });
    const runId = (await initial.runner.create(f.input)).run.runId;
    let answeredHash;
    if (external) {
      const questions = (await initial.runner.resume({ runId })).run;
      assert.equal(questions.pause.reason, "clarification_answers_required");
      const response = {
        runId,
        requestId: questions.pause.inputRequest.id,
        expectedRevision: questions.revision,
        answers: [{ questionId: "q1", answer: "Use behavior A." }],
      };
      const cold = f.open();
      const preview = await cold.runner.previewInput(response);
      const submitted = (
        await cold.runner.submitInput({
          ...response,
          responseHash: preview.responseHash,
        })
      ).run;
      answeredHash = submitted.pause.inputResponse.transcriptHash;
      assert.equal(answeredHash, preview.responseHash);
    }
    if (boundary === "publication")
      await assert.rejects(
        initial.runner.resume({ runId }),
        (error) => error === failure,
      );
    else
      assert.equal(
        (await initial.runner.resume({ runId })).run.pause.reason,
        "clarification_append_interrupted",
      );
    assert.equal(lost, true);
    const cold = f.open();
    const retained = await cold.store.loadRun(runId);
    const intent = retained.pipelineState.pendingClarificationAppend;
    assert.ok(intent);
    if (external) {
      assert.equal(retained.pipelineState.clarificationRoot, f.rootPath);
      assert.equal(
        retained.pipelineState.clarificationPath,
        join(
          f.rootPath,
          "LOCAL_ARTIFACTS",
          "agent-runner",
          runId,
          "clarifications.md",
        ),
      );
      assert.deepEqual(
        retained.pipelineState.repositoryBaseline.allowedPaths,
        [],
      );
      assert.equal(retained.hashes.executionClarifications, answeredHash);
      assert.equal(retained.pipelineState.clarificationFrozen, true);
      assert.equal(retained.counters.clarificationRounds, 1);
      assert.equal(
        (await readdir(f.projectPath)).includes("LOCAL_ARTIFACTS"),
        false,
      );
    }
    assert.equal(retained.pipelineState.pendingEdit, null);
    const counter =
      kind === "questions" ? "clarificationRounds" : "productDecisions";
    assert.equal(retained.counters[counter], 0);
    const priorBytes = await f.transcript(retained);
    assert.equal(
      transcriptHash(priorBytes),
      boundary === "replacement" ? intent.expectedHash : intent.resultHash,
    );
    const calls = f.calls.length;
    const waiting = (await cold.runner.resume({ runId })).run;
    assert.equal(
      waiting.pause.reason,
      kind === "questions"
        ? "clarification_answers_required"
        : "product_decision_required",
    );
    assert.equal(waiting.pipelineState.pendingClarificationAppend, null);
    assert.equal(waiting.counters[counter], 1);
    assert.equal(
      waiting.pipelineState.pendingEdit.preEditorHash,
      intent.resultHash,
    );
    assert.equal(
      waiting.pause.inputRequest.id,
      waiting.pipelineState.pendingEdit.id,
    );
    assert.equal(
      transcriptHash(await f.transcript(waiting)),
      intent.resultHash,
    );
    const repeated = (await f.open().runner.resume({ runId })).run;
    assert.equal(repeated.counters[counter], 1);
    assert.equal(
      transcriptHash(await f.transcript(repeated)),
      intent.resultHash,
    );
    assert.deepEqual(
      repeated.pipelineState.workReports,
      waiting.pipelineState.workReports,
    );
    assert.deepEqual(repeated.sessionLineage, waiting.sessionLineage);
    assert.equal(f.calls.length, calls);
    const history = await cold.store.loadRunHistory(runId);
    const publications = history.events.filter(
      ({ state }, index, events) =>
        index > 0 &&
        events[index - 1].state.pipelineState.pendingClarificationAppend
          ?.expectedHash === intent.expectedHash &&
        state.pipelineState.pendingClarificationAppend === null,
    );
    assert.equal(
      publications.length,
      1,
      "Only one transition may settle the append",
    );
    const published = publications[0].state;
    assert.equal(published.counters[counter], 1);
    assert.equal(
      published.pause.inputRequest.id,
      published.pipelineState.pendingEdit.id,
    );
    assert.equal(
      published.pipelineState.pendingEdit.preEditorHash,
      intent.resultHash,
    );
  });
}

const SECOND_PLAN = `${PLAN}

## Commit 2: fix(test): refine behavior

Refine the behavior.
`;

test("combined changed BLOCKED pauses atomically and cold-resumes without replaying accepted work", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  await writeFile(join(fixture.taskPath, "plan.md"), SECOND_PLAN);
  const adapter = createExecutionAdapter();
  const original = adapter.run.bind(adapter);
  let step = 0;
  let repairs = 0;
  let confirmations = 0;
  let sessions = 0;
  let beforeRepair;
  let runId;
  const runStore = createRunStore({ stateRoot: fixture.stateRoot });
  const turns = [];
  adapter.run = async (request) => {
    if (request.prompt.includes("Implement the changes described"))
      step = requestedStepAssessment(request).step;
    turns.push([step, request.schema, request.access]);
    const respond = (result) => ({
      structured: result,
      sessionId: request.session?.id ?? `combined-${++sessions}`,
    });
    if (request.schema === CHECK_AND_FIX_SCHEMA) {
      if (step === 2 && confirmations === 1 && repairs === 0) {
        beforeRepair = await runStore.loadRun(runId);
        repairs++;
        await writeFile(
          join(fixture.projectPath, "candidate.txt"),
          "candidate repair\n",
        );
        return respond({
          status: "BLOCKED",
          summary: "",
          reason: "A required external resource is unavailable.",
          question: "",
          options: [],
          whyBlocked: "",
          evidence: ["The synthetic resource is offline."],
        });
      }
      return respond(checkAndFix());
    }
    if (request.schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA) {
      assert.equal(request.access, "read-only");
      const {
        validationChange,
        validationEvidence,
        finalizationFindingIds,
        ...candidate
      } =
        step === 2 && ++confirmations === 1
          ? cleanConfirmationFindings("R1", "R2")
          : cleanConfirmation();
      return respond(candidate);
    }
    const response = await original(request);
    if (
      step === 2 &&
      request.prompt.includes("Implement the changes described")
    )
      await writeFile(
        join(fixture.projectPath, "feature.js"),
        "export const value = 2;\n",
      );
    return response;
  };
  const configuration = {
    ...RUNNER_CONFIGURATION,
    pipelines: { "plan-execution": { mode: "combined" } },
  };
  const runner = runnerFor(
    fixture,
    { codex: adapter },
    { configuration, runStore },
  );
  const { run: created } = await runner.create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
  });
  runId = created.runId;
  const paused = (await runner.resume({ runId: created.runId })).run;
  assert.equal(
    paused.pause.reason,
    "environment_blocked",
    JSON.stringify(paused.pause),
  );
  assert.equal(paused.pause.resumeState, "CHECK_AND_FIX");
  assert.equal(paused.pipelineState.completedCommits.length, 1);
  const [accepted] = paused.pipelineState.completedCommits;
  assert.equal(paused.pipelineState.repositoryBaseline.head, accepted);
  assert.equal(beforeRepair.counters.fixRounds, 1);
  assert.equal(paused.pipelineState.pendingCorrection, true);
  for (const field of [
    "completedCommits",
    "stepImplementation",
    "correctionHistory",
    "primaryFindings",
    "sameFindingRounds",
    "disputeHistory",
    "findingArbitrations",
    "replacementExecution",
    "settings",
  ])
    assert.deepEqual(
      paused.pipelineState[field],
      beforeRepair.pipelineState[field],
      field,
    );
  assert.notEqual(
    paused.pipelineState.repositoryBaseline.contentFingerprint,
    beforeRepair.pipelineState.repositoryBaseline.contentFingerprint,
  );
  assert.equal(paused.counters.fixRounds, beforeRepair.counters.fixRounds + 1);
  assert.equal(
    paused.counters.correctionRounds,
    beforeRepair.counters.correctionRounds,
  );
  const findingReport = paused.pipelineState.workReports.findLast(
    ({ phase }) => phase === "CLEAN_CONFIRM",
  );
  assert.deepEqual(
    findingReport.findings.map(({ id }) => id),
    ["R1", "R2"],
  );
  assert.deepEqual(
    paused.pipelineState.primaryFindings,
    findingReport.findings,
  );
  for (const field of [
    "candidateConfirmationFingerprint",
    "candidateReviewResult",
    "finalizationResult",
    "reviewResult",
  ])
    assert.equal(paused.pipelineState[field], null, field);
  const blockedReport = paused.pipelineState.workReports.at(-1);
  assert.equal(blockedReport.phase, "CHECK_AND_FIX");
  assert.equal(blockedReport.status, "BLOCKED");
  assert.equal(blockedReport.reason, paused.pause.explanation);
  assert.deepEqual(blockedReport.evidence, paused.pause.evidence);
  assert.equal(
    await readFile(join(fixture.projectPath, "candidate.txt"), "utf8"),
    "candidate repair\n",
  );

  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const saved = await store.loadRun(created.runId);
  assert.equal(saved.activeTurn, null);
  assert.equal(await store.runIsLeased(saved.runId), false);
  assert.deepEqual(saved, paused);
  const history = await store.loadRunHistory(saved.runId);
  const publication = history.events.find(
    ({ state }) => state.pause?.reason === "environment_blocked",
  );
  assert.deepEqual(
    publication.state.pipelineState.workReports.at(-1),
    blockedReport,
  );
  const beforeResume = turns.length;
  const cold = runnerFor(
    fixture,
    { codex: adapter },
    { configuration, runStore: store },
  );
  const done = (await cold.resume({ runId: saved.runId, action: null })).run;
  assert.equal(
    done.pipelineState.workflowState,
    "DONE",
    JSON.stringify(done.pause),
  );
  assert.deepEqual(done.roles, saved.roles);
  assert.deepEqual(done.hashes, saved.hashes);
  assert.deepEqual(done.pipelineState.settings, saved.pipelineState.settings);
  assert.deepEqual(
    done.pipelineState.correctionHistory.slice(
      0,
      saved.pipelineState.correctionHistory.length,
    ),
    saved.pipelineState.correctionHistory,
  );
  assert.deepEqual(
    done.pipelineState.workReports.find(({ status }) => status === "BLOCKED"),
    blockedReport,
  );
  assert.equal(done.pipelineState.completedCommits.length, 2);
  assert.equal(done.pipelineState.completedCommits[0], accepted);
  // A renewed unchanged check/fix is a new round; recovery never recharges the repair.
  assert.equal(done.counters.fixRounds, saved.counters.fixRounds + 1);
  assert.equal(done.counters.correctionRounds, saved.counters.correctionRounds);
  assert.equal(repairs, 1);
  const resumedGates = turns
    .slice(beforeResume)
    .filter(
      ([, schema, access]) =>
        access === "local-commit" ||
        [
          CHECK_AND_FIX_SCHEMA,
          CANDIDATE_CLEAN_CONFIRM_SCHEMA,
          CANDIDATE_REVIEW_SCHEMA,
          FINALIZATION_SCHEMA,
          REVIEW_SCHEMA,
        ].includes(schema),
    );
  assert.deepEqual(
    resumedGates.map(([, schema, access]) =>
      access === "local-commit" ? "commit" : schema,
    ),
    [
      CHECK_AND_FIX_SCHEMA,
      CANDIDATE_CLEAN_CONFIRM_SCHEMA,
      CANDIDATE_REVIEW_SCHEMA,
      FINALIZATION_SCHEMA,
      REVIEW_SCHEMA,
      "commit",
    ],
  );
  const completedHistory = await store.loadRunHistory(saved.runId);
  const commitGate = completedHistory.events.findLast(
    ({ state }) => state.pipelineState.workflowState === "COMMIT",
  ).state;
  assert.deepEqual(
    commitGate.pipelineState.stepImplementation,
    saved.pipelineState.stepImplementation,
  );
  assert.equal(
    commitGate.pipelineState.candidateConfirmationFingerprint,
    saved.pipelineState.repositoryBaseline.contentFingerprint,
  );
  assert.equal(
    commitGate.pipelineState.candidateReviewedFingerprint,
    commitGate.pipelineState.candidateConfirmationFingerprint,
  );
  assert.equal(
    commitGate.pipelineState.reviewedFingerprint,
    commitGate.pipelineState.finalizedFingerprint,
  );
  assert.equal(
    turns.filter(([, , access]) => access === "local-commit").length,
    2,
  );
  const git = (...args) =>
    executeFile("git", ["-C", fixture.projectPath, ...args]);
  assert.equal((await git("rev-parse", "HEAD^")).stdout.trim(), accepted);
  assert.equal((await git("rev-list", "--count", "HEAD")).stdout.trim(), "3");
  assert.equal(
    await readFile(join(fixture.projectPath, "candidate.txt"), "utf8"),
    "candidate repair\n",
  );
});

test("reconstructed readiness rejection preserves work and agrees across CLI and MCP", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const git = createGitService();
  const before = await git.snapshot({ projectPath: fixture.projectPath });
  const adapter = createExecutionAdapter();
  const run = adapter.run.bind(adapter);
  let readinessTurns = 0;
  adapter.run = async (request) => {
    if (request.access !== "local-commit") return run(request);
    readinessTurns += 1;
    throw new ClaudeAdapterError("PRIVATE_READINESS_VALUE", {
      code: "ERR_CLAUDE_LOCAL_COMMIT_POLICY",
      diagnosticClass: "commit_readiness_extra_fields",
      effectStarted: false,
    });
  };
  let verifications = 0;
  const runtimeGit = {
    ...git,
    async verifyCommit(authorization) {
      if (++verifications === 1)
        throw Object.assign(new Error("Verification interrupted."), {
          code: "ERR_TEST_COMMIT_VERIFICATION",
        });
      return git.verifyCommit(authorization);
    },
  };
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const openRunner = () =>
    runnerFor(
      fixture,
      { claude: adapter },
      {
        configuration: { schemaVersion: 1, defaultBackend: "claude" },
        git: runtimeGit,
        runStore: store,
      },
    );
  const runner = openRunner();
  const { run: created } = await runner.create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
  });
  const runId = created.runId;
  const interrupted = (await runner.resume({ runId })).run;
  assert.equal(interrupted.pause.code, "ERR_TEST_COMMIT_VERIFICATION");
  assert.equal(interrupted.pipelineState.pendingCommit.status, "consumed");
  const candidate = await git.snapshot({ projectPath: fixture.projectPath });
  const paused = (await openRunner().resume({ runId })).run;
  assert.equal(paused.pause.diagnosticClass, "commit_readiness_extra_fields");
  assert.equal(paused.pipelineState.pendingCommit, null);
  for (const field of ["finalizedFingerprint", "reviewedFingerprint"]) {
    assert.equal(paused.pipelineState[field], interrupted.pipelineState[field]);
  }
  assert.deepEqual(paused.counters, interrupted.counters);
  assert.equal(candidate.head, before.head);
  assert.deepEqual(
    await git.snapshot({ projectPath: fixture.projectPath }),
    candidate,
  );

  const control = createMcpControlPlane({
    runner: openRunner(),
    runStore: store,
  });
  const status = await control.runStatus({ runId });
  const waited = await control.runWait({ runId, cursor: 0, timeoutMs: 0 });
  assert.deepEqual(waited.pause, status.pause);
  assert.deepEqual(status.pause.nextActions, [
    { type: "start-new-run", requirement: "resolved-commit-readiness" },
  ]);
  assert.equal(status.pause.resumeState, null);
  let output = "";
  assert.equal(
    await main(["status", "--run", runId], {
      runner: openRunner(),
      stdout: {
        write(chunk) {
          output += chunk;
        },
      },
      stderr: {
        write(chunk) {
          assert.fail(chunk);
        },
      },
    }),
    0,
  );
  assert.ok(output.includes(status.pause.explanation));
  assert.match(output, /This run cannot retry COMMIT/u);
  assert.doesNotMatch(
    output,
    /Retry with:|uncontaminated worktree|PRIVATE_READINESS/u,
  );
  const activity = await control.runActivity({ runId, cursor: 0, limit: 100 });
  assert.ok(
    activity.activities.some(
      ({ kind, message }) =>
        kind === "authorization-retired" &&
        message.includes("commit_readiness_extra_fields"),
    ),
  );
  const saved = JSON.stringify(await store.loadRunHistory(runId));
  assert.doesNotMatch(saved, /PRIVATE_READINESS/u);
  const turns = adapter.calls.length;
  const probes = adapter.probes.length;
  await assert.rejects(openRunner().resume({ runId }), {
    code: "ERR_INAPPLICABLE_RESUME_ACTION",
  });
  assert.equal(adapter.calls.length, turns);
  assert.equal(adapter.probes.length, probes);
  assert.equal(readinessTurns, 1);
  assert.equal(verifications, 2);
  assert.equal((await store.loadRun(runId)).revision, paused.revision);
});

test("settings-capacity readiness rejection survives interrupted pause publication across CLI and MCP", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const git = createGitService();
  const before = await git.snapshot({ projectPath: fixture.projectPath });
  const adapter = createExecutionAdapter();
  const run = adapter.run.bind(adapter);
  let readinessTurns = 0;
  adapter.run = async (request) => {
    if (request.access !== "local-commit") return run(request);
    readinessTurns += 1;
    throw new ClaudeAdapterError("PRIVATE_SETTINGS_VALUE", {
      code: "ERR_CLAUDE_SETTINGS_CAPACITY",
      diagnosticClass: "operation_settings_capacity",
      effectStarted: false,
    });
  };
  let runId;
  let interrupt = true;
  // The pause write lands, then its acknowledgement is lost.
  const store = createRunStore({
    stateRoot: fixture.stateRoot,
    onTransitionBoundary: async (point) => {
      if (
        interrupt &&
        runId !== undefined &&
        point === "event-appended" &&
        (await store.loadRun(runId)).pause?.diagnosticClass ===
          "operation_settings_capacity"
      ) {
        interrupt = false;
        throw new Error("pause publication interrupted");
      }
    },
  });
  const openRunner = () =>
    runnerFor(
      fixture,
      { claude: adapter },
      {
        configuration: { schemaVersion: 1, defaultBackend: "claude" },
        runStore: store,
      },
    );
  const { run: created } = await openRunner().create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
  });
  runId = created.runId;
  await assert.rejects(
    openRunner().resume({ runId }),
    /pause publication interrupted/u,
  );
  const paused = await store.loadRun(runId);
  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pipelineState.pendingCommit, null);
  assert.deepEqual(paused.pause, {
    reason: "commit_failed",
    code: "ERR_CLAUDE_SETTINGS_CAPACITY",
    resumeState: "COMMIT",
    diagnosticClass: "operation_settings_capacity",
  });
  assert.equal(typeof paused.pipelineState.reviewedFingerprint, "string");
  const candidate = await git.snapshot({ projectPath: fixture.projectPath });
  assert.equal(candidate.head, before.head);

  const control = createMcpControlPlane({
    runner: openRunner(),
    runStore: store,
  });
  const status = await control.runStatus({ runId });
  const waited = await control.runWait({ runId, cursor: 0, timeoutMs: 0 });
  assert.deepEqual(waited.pause, status.pause);
  assert.deepEqual(status.pause.nextActions, []);
  assert.equal(status.pause.resumeState, null);
  assert.deepEqual(status.pause.evidence, [
    "Adapter diagnostic: operation_settings_capacity.",
  ]);
  let output = "";
  assert.equal(
    await main(["status", "--run", runId], {
      runner: openRunner(),
      stdout: {
        write(chunk) {
          output += chunk;
        },
      },
      stderr: {
        write(chunk) {
          assert.fail(chunk);
        },
      },
    }),
    0,
  );
  assert.ok(output.includes(status.pause.explanation));
  assert.match(output, /Adapter diagnostic: operation_settings_capacity\./u);
  assert.doesNotMatch(output, /Retry with:|PRIVATE_SETTINGS/u);
  const saved = JSON.stringify(await store.loadRunHistory(runId));
  assert.doesNotMatch(saved, /PRIVATE_SETTINGS/u);

  // Cold recovery refuses the pause without another readiness turn.
  const turns = adapter.calls.length;
  await assert.rejects(openRunner().resume({ runId }), {
    code: "ERR_INAPPLICABLE_RESUME_ACTION",
  });
  assert.equal(adapter.calls.length, turns);
  assert.equal(readinessTurns, 1);
  assert.equal((await store.loadRun(runId)).revision, paused.revision);
  assert.deepEqual(
    await git.snapshot({ projectPath: fixture.projectPath }),
    candidate,
  );
});

test("durable writable-result recovery preserves an accepted commit and candidate without replay", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  await writeFile(join(fixture.taskPath, "plan.md"), SECOND_PLAN);
  const adapter = createExecutionAdapter();
  const run = adapter.run.bind(adapter);
  let writes = 0;
  let restatements = 0;
  adapter.run = async (request) => {
    const writableSchema = request.schema?.properties?.result?.anyOf?.some(
      (branch) => branch.properties.status?.enum?.includes("COMPLETED"),
    );
    if (!writableSchema || requestedStepAssessment(request)?.step !== 2)
      return run(request);
    const result = {
      status: "COMPLETED",
      summary: "Implemented the second step.",
      reason: "",
      question: "",
      options: [],
      whyBlocked: "",
      evidence: [],
    };
    if (request.access === "workspace-write") {
      writes++;
      await writeFile(
        join(fixture.projectPath, "candidate.txt"),
        "preserved candidate bytes\n",
      );
      result.reason = "PRIVATE_REJECTED_VALUE";
    } else {
      restatements++;
      if (restatements === 1) result.reason = "PRIVATE_REJECTED_VALUE";
    }
    return {
      structured: { result },
      sessionId: `result-${writes}-${restatements}`,
    };
  };
  const adapters = { codex: adapter };
  const runner = runnerFor(fixture, adapters);
  const runId = (
    await runner.create({
      pipelineId: "plan-execution",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
    })
  ).run.runId;
  const paused = (await runner.resume({ runId })).run;
  assert.equal(paused.pause.reason, "writable_output_invalid");
  assert.equal(paused.pipelineState.completedCommits.length, 1);
  const [accepted] = paused.pipelineState.completedCommits;
  assert.equal(
    (
      await executeFile("git", ["-C", fixture.projectPath, "rev-parse", "HEAD"])
    ).stdout.trim(),
    accepted,
  );
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const saved = await store.loadRun(runId);
  assert.equal(saved.pipelineState.writableResult.attempts, 1);
  assert.equal(saved.pipelineState.writableResult.additionalAttempts, 0);
  assert.equal(saved.activeTurn, null);
  assert.equal(saved.pipelineState.pendingCommit, null);
  assert.equal(
    await readFile(join(fixture.projectPath, "candidate.txt"), "utf8"),
    "preserved candidate bytes\n",
  );
  assert.doesNotMatch(JSON.stringify(saved), /PRIVATE_REJECTED_VALUE/u);
  const reconstructed = runnerFor(fixture, adapters, { runStore: store });
  const done = (
    await reconstructed.resume({ runId, expectedRevision: saved.revision })
  ).run;
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(done.pipelineState.completedCommits.length, 2);
  assert.equal(done.pipelineState.completedCommits[0], accepted);
  assert.equal(done.counters.fixRounds, 0);
  assert.equal(done.pipelineState.writableResult, null);
  assert.equal(writes, 1);
  assert.equal(restatements, 2);
  assert.equal(
    (
      await executeFile("git", [
        "-C",
        fixture.projectPath,
        "rev-list",
        "--count",
        "HEAD",
      ])
    ).stdout.trim(),
    "3",
  );
});

test("durable finding-resolution recovery restates a lost writable report without replay", async (t) => {
  const fixture = await operatorFixture(t, "polishing");
  const git = (...args) =>
    executeFile("git", ["-C", fixture.projectPath, ...args]);
  const initialHead = (await git("rev-parse", "HEAD")).stdout.trim();
  const snapshot = join(fixture.workspace, "captured-state");
  const original = createRunStore({ stateRoot: fixture.stateRoot });
  const adapter = createExecutionAdapter();
  const run = adapter.run.bind(adapter);
  const decision = (reason) => ({
    status: "RESOLVED",
    decisions: [{ id: "R1", decision: "FIX", reason, evidence: [] }],
    reason: "",
    question: "",
    options: [],
    whyBlocked: "",
    evidence: [],
  });
  let runId;
  let terminalReviews = 0;
  let writes = 0;
  let restatements = 0;
  adapter.run = async (request) => {
    const respond = (result) => ({
      structured:
        request.schema?.properties?.result?.anyOf === undefined
          ? result
          : { result },
      sessionId: `resolution-${writes}-${restatements}`,
    });
    if (
      request.prompt.includes("Confirm the finalized change set") &&
      ++terminalReviews === 1
    )
      return respond({
        status: "FINDINGS",
        findings: [
          {
            id: "R1",
            file: "source.js",
            problem: "The change lacks a required repair.",
            reason: "The repair keeps the change complete.",
            suggestedAction: "Add the repair.",
          },
        ],
        validationChange: "UNCHANGED",
        validationEvidence: [],
        finalizationFindingIds: [],
        question: "",
        options: [],
        whyBlocked: "",
        evidence: [],
      });
    if (!request.prompt.includes("Resolve every current blocker"))
      return run(request);
    if (request.access === "read-only") {
      restatements++;
      return respond(
        decision(
          restatements === 1
            ? "First line PRIVATE_RESTATED_VALUE.\nSecond line."
            : "Added the repair.",
        ),
      );
    }
    assert.equal(request.access, "workspace-write");
    writes++;
    await writeFile(
      join(fixture.projectPath, "repair.txt"),
      "repaired candidate bytes\n",
    );
    const stopped = new Promise((resolve, reject) =>
      request.signal.addEventListener(
        "abort",
        () => reject(request.signal.reason),
        { once: true },
      ),
    );
    // Attach rejection handling before the stop can abort this call.
    stopped.catch(() => {});
    // Capture the journal while the writable original is still in progress.
    await cp(fixture.stateRoot, snapshot, { recursive: true });
    await removeCopiedLeases(snapshot);
    await original.requestOperatorStop({
      runId,
      kind: "pause_requested",
      expectedRevision: (await original.loadRun(runId)).revision,
      idempotencyKey: "resolution-capture",
    });
    return stopped;
  };
  const adapters = { codex: adapter };
  const runner = runnerFor(fixture, adapters, { runStore: original });
  runId = (
    await runner.create({
      pipelineId: "polishing",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
    })
  ).run.runId;
  const stopped = (await runner.resume({ runId, action: null })).run;
  assert.equal(stopped.pause.reason, "operator_paused");
  assert.equal(writes, 1);
  assert.equal(restatements, 0);

  await rm(fixture.stateRoot, { recursive: true, force: true });
  await cp(snapshot, fixture.stateRoot, { recursive: true });
  const store = createRunStore({
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
  });
  const restored = await store.loadRun(runId);
  assert.equal(restored.pipelineState.workflowState, "RESOLVE_FINDINGS");
  assert.notEqual(restored.activeTurn, null);
  assert.equal(await store.runIsLeased(runId), false);
  assert.equal(restored.pipelineState.resolutionCorrection.stage, "invoking");
  assert.equal(restored.counters.fixRounds, 0);
  const reconstructed = runnerFor(fixture, adapters, { runStore: store });
  const paused = (await reconstructed.resume({ runId, action: null })).run;
  assert.equal(paused.pause.reason, "resolution_output_invalid");
  assert.equal(writes, 1);
  assert.equal(restatements, 1);
  const saved = await store.loadRun(runId);
  assert.equal(saved.pipelineState.resolutionCorrection.attempts, 1);
  assert.equal(saved.counters.fixRounds, 1);
  assert.equal(saved.activeTurn, null);
  assert.equal(
    await readFile(join(fixture.projectPath, "repair.txt"), "utf8"),
    "repaired candidate bytes\n",
  );
  assert.doesNotMatch(JSON.stringify(saved), /PRIVATE_RESTATED_VALUE/u);

  const done = (
    await reconstructed.resume({
      runId,
      action: null,
      expectedRevision: saved.revision,
    })
  ).run;
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(done.pipelineState.resolutionCorrection, null);
  assert.equal(done.counters.fixRounds, 1);
  assert.equal(writes, 1);
  assert.equal(restatements, 2);
  assert.equal((await git("rev-parse", "HEAD")).stdout.trim(), initialHead);
  assert.equal(
    (await git("diff", "--cached", "--name-only")).stdout,
    "feature.js\nrepair.txt\nsource.js\n",
  );
  assert.equal((await git("diff", "--name-only")).stdout, "");
});

const checkpointWorkspaces = [];
let oneStepCheckpoint;
let twoStepCheckpoint;
let trustedSecondStepCheckpoint;

const checkpointCheck = { id: "C1", command: "node verify-result.js" };
const checkpointTrustedValidation = {
  async preflight() {},
  async inspectRequirements() {
    return { status: "READY", blockers: [] };
  },
  async execute({ commandIdentity }) {
    return {
      status: "PASS",
      commandIdentity,
      exitCode: 0,
      signal: null,
      timedOut: false,
      evidence: ["The selected fixture check passed."],
    };
  },
};

async function restoreTrustedSecondStep() {
  trustedSecondStepCheckpoint ??= createCommitCheckpoint(SECOND_PLAN, 2);
  return (await trustedSecondStepCheckpoint).restore();
}

async function removeCopiedLeases(directoryPath) {
  const entries = await readdir(directoryPath, { withFileTypes: true });
  await Promise.all(
    entries.map(async (entry) => {
      const path = join(directoryPath, entry.name);
      if (entry.isDirectory()) {
        await removeCopiedLeases(path);
      } else if ([".lease", ".lease-reclaiming"].includes(entry.name)) {
        await rm(path, { force: true });
      }
    }),
  );
}

async function createCommitCheckpoint(plan, step = 1) {
  const workspace = await mkdtemp(
    join(tmpdir(), "agent-runner-effect-checkpoint-"),
  );
  checkpointWorkspaces.push(workspace);
  const fixture = {
    projectPath: join(workspace, "project"),
    stateRoot: join(workspace, "state"),
    taskPath: join(workspace, "task"),
    workspace,
  };
  const stateSnapshot = join(workspace, "prepared-state");
  const configPath = join(
    fixture.projectPath,
    "LOCAL_ARTIFACTS",
    "agent-runner.json",
  );
  await Promise.all([
    mkdir(join(fixture.projectPath, "LOCAL_ARTIFACTS"), { recursive: true }),
    mkdir(fixture.taskPath),
  ]);
  await executeFile("git", ["init", "-q", fixture.projectPath]);
  await Promise.all([
    writeFile(join(fixture.projectPath, ".gitignore"), "/LOCAL_ARTIFACTS/\n"),
    writeFile(
      join(fixture.projectPath, "source.js"),
      "export const value = 0;\n",
    ),
    writeFile(configPath, '{"schemaVersion":1}\n'),
    writeFile(join(fixture.taskPath, "task.md"), "Implement the behavior.\n"),
    writeFile(join(fixture.taskPath, "plan.md"), plan),
  ]);
  for (const args of [
    ["config", "user.name", "Test"],
    ["config", "user.email", "test@example.com"],
    ["add", ".gitignore", "source.js"],
    ["commit", "-qm", "chore(test): initialize"],
  ]) {
    await executeFile("git", ["-C", fixture.projectPath, ...args]);
  }
  const git = createGitService();
  const store = createRunStore({
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
  });
  const secondStep = step === 2;
  const candidatePath = join(
    fixture.projectPath,
    secondStep ? "refinement.js" : "feature.js",
  );
  const candidateContent = `export const value = ${step};\n`;
  const configuration = secondStep
    ? {
        ...RUNNER_CONFIGURATION,
        trustedCommands: {
          verify: {
            command: checkpointCheck.command,
            executable: "node",
            arguments: ["verify-result.js"],
          },
        },
        pipelines: { "plan-execution": { trustedChecks: ["verify"] } },
      }
    : RUNNER_CONFIGURATION;
  const delegate = createExecutionAdapter();
  const adapter = secondStep
    ? {
        ...delegate,
        async run(request) {
          const response = await delegate.run(request);
          if (request.schema === REPOSITORY_DISCOVERY_SCHEMA) {
            response.structured.result.requiredChecks = [checkpointCheck];
          }
          if (request.schema === FINALIZATION_SCHEMA) {
            response.structured.requiredChecks = [checkpointCheck];
            response.structured.checks = [
              {
                checkId: checkpointCheck.id,
                command: checkpointCheck.command,
                status: "NOT_RUN",
                evidence: ["Reserved for the runner-trusted executor."],
              },
            ];
          }
          if (
            request.prompt.includes("Implement the changes described") &&
            requestedStepAssessment(request)?.step === step
          )
            await writeFile(candidatePath, candidateContent);
          return response;
        },
      }
    : delegate;
  let captured;
  const runner = runnerFor(
    fixture,
    { codex: adapter },
    {
      configuration,
      runStore: store,
      trustedValidation: secondStep ? checkpointTrustedValidation : undefined,
      git: {
        ...git,
        async prepareCommit(options) {
          return git.prepareCommit({
            ...options,
            persistPendingCommit: async (authorization) => {
              await options.persistPendingCommit(authorization);
              const current = await store.loadRun(runId);
              if (!captured && current.pipelineState.currentStep === step) {
                captured = current.pipelineState;
                // Reuse the real workflow's durable commit boundary without
                // replaying its clarification, bootstrap, and review turns.
                await cp(fixture.stateRoot, stateSnapshot, {
                  recursive: true,
                });
                await store.requestOperatorStop({
                  runId,
                  kind: "pause_requested",
                  timing: "after-current-commit",
                  expectedRevision: current.revision,
                  idempotencyKey: "checkpoint-capture",
                });
              }
            },
          });
        },
      },
    },
  );
  const runId = (
    await runner.create({
      pipelineId: "plan-execution",
      projectPath: fixture.projectPath,
      taskPath: fixture.taskPath,
      proactiveClarification: false,
      roleOverrides: {},
      sourceSession: null,
    })
  ).run.runId;
  const completed = (await runner.resume({ runId, action: null })).run;
  assert.equal(completed.pause.reason, "operator_paused");
  assert.equal(completed.pipelineState.completedCommits.length, step);
  assert.ok(captured);
  await removeCopiedLeases(stateSnapshot);

  return {
    async restore() {
      await executeFile("git", [
        "-C",
        fixture.projectPath,
        "reset",
        "--hard",
        captured.repositoryBaseline.head,
      ]);
      await writeFile(candidatePath, candidateContent);
      await rm(fixture.stateRoot, { recursive: true, force: true });
      await cp(stateSnapshot, fixture.stateRoot, { recursive: true });
      const restored = await createRunStore({
        stateRoot: fixture.stateRoot,
        resolveStopBoundary,
      }).loadRun(runId);
      assert.equal(restored.pipelineState.workflowState, "COMMIT");
      assert.equal(restored.pipelineState.pendingCommit.status, "prepared");
      assert.equal(restored.pipelineState.currentStep, step);
      assert.deepEqual(
        restored.pipelineState.completedCommits,
        completed.pipelineState.completedCommits.slice(0, step - 1),
      );
      if (secondStep) {
        const { trustedValidation, finalizationResult } =
          restored.pipelineState;
        assert.equal(trustedValidation.commands.length, 1);
        assert.equal(finalizationResult.checks[0].executor, "runner");
      }
      assert.equal(restored.stopRequest, null);
      assert.equal(restored.activeTurn, null);
      assert.equal(restored.executionProcess, null);
      assert.equal(restored.executionResource, null);
      return { ...fixture, configPath, runId, configuration };
    },
  };
}

before(async () => {
  oneStepCheckpoint = await createCommitCheckpoint(PLAN);
  twoStepCheckpoint = await createCommitCheckpoint(SECOND_PLAN);
});

after(async () => {
  await Promise.all(
    checkpointWorkspaces.map((workspace) =>
      rm(workspace, { recursive: true, force: true }),
    ),
  );
});

test("dispatches plan execution through the root Git and state services", async (t) => {
  const fixture = await createFixture(t);
  await Promise.all([
    writeFile(join(fixture.projectPath, ".gitignore"), "/LOCAL_ARTIFACTS/\n"),
    writeFile(
      join(fixture.projectPath, "source.js"),
      "export const value = 0;\n",
    ),
    writeFile(join(fixture.taskPath, "plan.md"), PLAN),
  ]);
  await executeFile("git", [
    "-C",
    fixture.projectPath,
    "config",
    "user.name",
    "Test User",
  ]);
  await executeFile("git", [
    "-C",
    fixture.projectPath,
    "config",
    "user.email",
    "test@example.com",
  ]);
  await executeFile("git", [
    "-C",
    fixture.projectPath,
    "add",
    ".gitignore",
    "source.js",
  ]);
  await executeFile("git", [
    "-C",
    fixture.projectPath,
    "commit",
    "-qm",
    "chore(test): initialize",
  ]);
  const adapter = createExecutionAdapter({ bootstrapDisagreement: true });
  const arbiter = createArbiterAdapter();
  const activities = [];
  const runner = runnerFor(
    fixture,
    { codex: adapter, claude: arbiter },
    {
      activities,
      configuration: {
        ...RUNNER_CONFIGURATION,
        profiles: {
          "codex-work": { backend: "codex", profile: "work" },
        },
        pipelines: {
          "plan-execution": {
            roles: { arbiter: { backend: "claude" } },
          },
        },
      },
    },
  );

  const result = await runner.run({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    roleOverrides: { arbiter: { profile: "current" } },
    executionOverrides: {
      profile: "codex-work",
      model: "execution-model",
      contextSize: "200000",
    },
    sourceSession: null,
  });
  const { stdout } = await executeFile("git", [
    "-C",
    fixture.projectPath,
    "log",
    "-1",
    "--pretty=%s",
  ]);

  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.equal(result.run.pipelineState.completedCommits.length, 1);
  assert.equal(stdout.trim(), "feat(test): add behavior");
  assert.equal(arbiter.probeCalls, 1);
  assert.equal(arbiter.calls.length, 1);
  assert.ok(adapter.calls.some(({ access }) => access === "local-commit"));
  assert.deepEqual(
    adapter.probes,
    Array.from({ length: 3 }, () => ({
      profile: "work",
      model: "execution-model",
      contextSize: "200000",
      effort: "current",
    })),
  );
  assert.ok(
    activities.some(
      ({ actor, phase, kind }) =>
        actor === "worker" && phase === "commit" && kind === "created",
    ),
  );
});

async function assertVerifiedCommitSettlement(t) {
  for (const drift of [false, true]) {
    await t.test(drift ? "configuration drift" : "next step", async () => {
      const checkpoint = drift ? oneStepCheckpoint : twoStepCheckpoint;
      const fixture = await checkpoint.restore();
      const store = createRunStore({
        stateRoot: fixture.stateRoot,
        resolveStopBoundary,
      });
      const git = createGitService();
      const delegate = createExecutionAdapter();
      let verifiedCalls = 0,
        commits = 0,
        callsAfterVerification = 0;
      let control, stopInput, receipt;
      const runner = runnerFor(
        fixture,
        {
          codex: {
            ...delegate,
            async run(request) {
              if (verifiedCalls > 0) callsAfterVerification += 1;
              if (request.access === "local-commit") {
                assert.equal(request.signal.aborted, false);
                commits += 1;
              }
              return delegate.run(request);
            },
          },
        },
        {
          runStore: store,
          git: {
            ...git,
            async consumeCommit(authorization, options) {
              const current = await store.loadRun(fixture.runId);
              stopInput = {
                runId: fixture.runId,
                timing: "after-current-commit",
                expectedRevision: current.revision,
                idempotencyKey: `deferred-stop-${drift}`,
              };
              receipt = await control.runPause(stopInput);
              return git.consumeCommit(authorization, options);
            },
            async verifyCommit(authorization) {
              const verified = await git.verifyCommit(authorization);
              verifiedCalls += 1;
              if (drift)
                await writeFile(
                  fixture.configPath,
                  '{"schemaVersion":1,"artifactRoot":"changed"}\n',
                );
              return verified;
            },
          },
        },
      );
      control = createMcpControlPlane({ runner, runStore: store });

      const stopped = (
        await runner.resume({ runId: fixture.runId, action: null })
      ).run;
      assert.deepEqual(await control.runPause(stopInput), receipt);
      assert.equal(stopped.pause.reason, "operator_paused");
      assert.equal(
        stopped.pause.operatorResume.workflowState,
        drift ? "WAITING_FOR_USER" : "IMPLEMENT",
      );
      if (drift)
        assert.equal(
          stopped.pause.operatorResume.pause.reason,
          "project_configuration_changed",
        );
      assert.equal(stopped.pipelineState.currentStep, drift ? null : 2);
      assert.equal(stopped.pipelineState.completedCommits.length, 1);
      assert.equal(
        stopped.pipelineState.repositoryBaseline.head,
        stopped.pipelineState.completedCommits[0],
      );
      assert.equal(stopped.pipelineState.pendingCommit, null);
      assert.equal(stopped.activeTurn, null);
      assert.equal(stopped.stopRequest.targetBoundary.step, 1);
      assert.equal(stopped.stopRequest.effectiveTiming, "after-current-commit");
      assert.equal(stopped.stopRequest.reconciledRevision, stopped.revision);
      assert.deepEqual(stopped.stopRequest.settlement, {
        kind: "commit",
        commit: stopped.pipelineState.completedCommits[0],
      });
      const status = await control.runStatus({ runId: fixture.runId });
      assert.equal(status.stop.state, "settled");
      assert.deepEqual(status.stop.settlement, stopped.stopRequest.settlement);
      const waited = await control.runWait({
        runId: fixture.runId,
        cursor: 0,
        timeoutMs: 0,
      });
      assert.deepEqual(waited.stop, status.stop);
      const activity = await control.runActivity({
        runId: fixture.runId,
        cursor: 0,
        limit: 100,
      });
      assert.ok(
        activity.activities.some((entry) => entry.stop?.state === "settled"),
      );
      assert.equal(verifiedCalls, 1);
      assert.equal(commits, 1);
      assert.equal(callsAfterVerification, 0);
      const history = await store.loadRunHistory(fixture.runId);
      const progress = history.events.filter(
        (event) => event.state.pipelineState.completedCommits.length > 0,
      );
      assert.ok(progress.length > 0);
      assert.equal(
        progress[0].state.stopRequest.reconciledRevision,
        progress[0].revision,
      );
    });
  }
}

async function recoverSecondCommit(fixture, saved, { published }) {
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const unexpected = [];
  const recovered = await runnerFor(
    fixture,
    {
      codex: {
        ...createExecutionAdapter(),
        async run() {
          unexpected.push("provider turn");
          assert.fail("Recovery must only verify the effect.");
        },
      },
    },
    {
      configuration: fixture.configuration,
      runStore: store,
      trustedValidation: {
        async preflight() {
          unexpected.push("preflight");
          throw Object.assign(new Error("Fixture capability unavailable"), {
            code: "ERR_TRUSTED_VALIDATION_CAPABILITY_UNAVAILABLE",
          });
        },
        async inspectRequirements() {
          unexpected.push("inspect");
          assert.fail("Recovery must not inspect check requirements.");
        },
        async execute() {
          unexpected.push("execute");
          assert.fail("Recovery must not execute a trusted check.");
        },
      },
    },
  ).resume({ runId: fixture.runId, action: null });
  const { run } = recovered;
  assert.deepEqual(unexpected, []);
  const { pipelineState: state } = run;
  assert.equal(state.workflowState, "DONE");
  assert.equal(state.currentStep, null);
  assert.equal(state.pendingCommit, null);
  assert.deepEqual(run.counters, saved.counters);
  const git = (...args) =>
    executeFile("git", ["-C", fixture.projectPath, ...args]);
  const head = (await git("rev-parse", "HEAD")).stdout.trim();
  const parent = (await git("rev-parse", "HEAD^")).stdout.trim();
  assert.deepEqual(state.completedCommits, [
    saved.pipelineState.completedCommits[0],
    head,
  ]);
  assert.equal(state.completedCommits[0], parent);
  assert.deepEqual(
    effectivePlanAuthority(state).mapping.map(
      ({ originalStep }) => originalStep,
    ),
    [1, 2],
  );
  const { events } = await store.loadRunHistory(fixture.runId);
  const completions = events.filter(({ state }, index) => {
    const previous = events[index - 1]?.state.pipelineState;
    return (
      previous?.completedCommits.length === 1 &&
      state.pipelineState.completedCommits.length === 2
    );
  });
  assert.equal(completions.length, 1);
  const [completion] = completions;
  assert.equal(completion.revision > saved.revision, !published);
  assert.equal(completion.state.pipelineState.workflowState, "DONE");
  assert.equal(completion.state.pipelineState.currentStep, null);
  assert.deepEqual(
    completion.state.pipelineState.completedCommits,
    state.completedCommits,
  );
  assert.equal(
    events.filter(
      ({ state }, index) =>
        events[index - 1]?.state.pipelineState.currentStep === 2 &&
        state.pipelineState.currentStep === null,
    ).length,
    1,
  );
  return recovered;
}

test("interrupted verified checkpoint publication preserves second-step progress during a trusted outage", async () => {
  const fixture = await restoreTrustedSecondStep();
  let interrupt = true;
  const store = createRunStore({
    stateRoot: fixture.stateRoot,
    onTransitionBoundary: async (point) => {
      if (
        interrupt &&
        point === "event-appended" &&
        (await store.loadRun(fixture.runId)).pipelineState.completedCommits
          .length === 2
      ) {
        interrupt = false;
        throw new Error("verified publication interrupted");
      }
    },
  });
  const delegate = createExecutionAdapter();
  let commits = 0;
  const runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          if (request.access === "local-commit") commits += 1;
          return delegate.run(request);
        },
      },
    },
    {
      configuration: fixture.configuration,
      runStore: store,
      trustedValidation: checkpointTrustedValidation,
    },
  );
  await assert.rejects(
    runner.resume({ runId: fixture.runId, action: null }),
    /verified publication interrupted/u,
  );
  const persisted = await store.loadRun(fixture.runId);
  assert.equal(persisted.pipelineState.workflowState, "DONE");
  assert.equal(persisted.pipelineState.completedCommits.length, 2);
  assert.equal(persisted.pipelineState.pendingCommit, null);
  const { run: recovered } = await recoverSecondCommit(fixture, persisted, {
    published: true,
  });
  assert.deepEqual(
    recovered.pipelineState.completedCommits,
    persisted.pipelineState.completedCommits,
  );
  assert.equal(commits, 1);
});

test("version-18 consumed-commit recovery retires interrupted observations without another provider turn", async () => {
  const fixture = await restoreTrustedSecondStep();
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const directoryPath = await store.getRunDirectory(fixture.runId);
  const eventsPath = join(directoryPath, "events.jsonl");
  const delegate = createExecutionAdapter();
  let interruptedEvents;
  let commits = 0;
  const completed = await runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          if (request.access === "local-commit") commits += 1;
          const response = await delegate.run(request);
          // Capture a crash after the effect but before observation settlement.
          interruptedEvents = (await readFile(eventsPath, "utf8"))
            .trimEnd()
            .split("\n")
            .map(JSON.parse);
          return response;
        },
      },
    },
    {
      configuration: fixture.configuration,
      runStore: store,
      trustedValidation: checkpointTrustedValidation,
    },
  ).resume({ runId: fixture.runId, action: null });
  assert.equal(completed.run.pipelineState.workflowState, "DONE");
  assert.equal(commits, 1);
  for (const event of interruptedEvents) {
    event.schemaVersion = event.state.schemaVersion = 18;
    event.state.runtimeCompatibility = {
      runnerVersion: 1,
      runStateVersion: 18,
    };
    // Keep the synthetic execution shape readable under the legacy envelope.
    event.state.pipelineStateVersion = 49;
    delete event.writableLossCheckpoint;
    if (event.state.observations !== null) {
      event.state.observations.schemaVersion = 1;
      for (const attempt of event.state.observations.attempts)
        delete attempt.ownershipDiagnostic;
    }
    delete event.state.workspace;
    for (const attempt of event.state.observations?.attempts ?? [])
      delete attempt.measurements;
  }
  const interrupted = interruptedEvents.at(-1).state;
  const attempt = interrupted.observations.attempts.at(-1);
  assert.equal(interrupted.pipelineState.currentStep, 2);
  assert.equal(interrupted.pipelineState.completedCommits.length, 1);
  assert.equal(interrupted.pipelineState.pendingCommit.status, "consumed");
  assert.deepEqual(interrupted.activeTurn, { role: "worker", phase: "commit" });
  assert.equal(attempt.status, "active");
  const source = interruptedEvents.map(JSON.stringify).join("\n") + "\n";
  await writeFile(eventsPath, source);
  await writeFile(
    join(directoryPath, "state.json"),
    JSON.stringify(interrupted),
  );

  const { run: recovered, observations } = await recoverSecondCommit(
    fixture,
    interrupted,
    { published: false },
  );
  assert.deepEqual(
    recovered.pipelineState.completedCommits,
    completed.run.pipelineState.completedCommits,
  );
  assert.equal(recovered.activeTurn, null);
  assert.deepEqual(recovered.observations, {
    ...interrupted.observations,
    attempts: [
      ...interrupted.observations.attempts.slice(0, -1),
      { ...attempt, status: "interrupted", accounting: "incomplete" },
    ],
  });
  assert.equal(observations.attempts.at(-1).status, "interrupted");
  assert.equal(observations.attempts.at(-1).measurements, null);
  assert.ok((await readFile(eventsPath, "utf8")).startsWith(source));
});

test("commit-boundary capability requires a selected plan-execution step", async () => {
  // State-store coverage owns the stop kind, timing, rejection, and quiescent
  // matrix; runner stop coverage owns writable-content reconstruction.
  // Keep the pipeline-owned boundary policy at its direct deterministic seam.
  const fixture = await oneStepCheckpoint.restore();
  const run = await createRunStore({
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
  }).loadRun(fixture.runId);
  assert.deepEqual(resolveStopBoundary(run), {
    capability: "verified-commit-v1",
    step: 1,
    completedCommits: 0,
    baselineHead: run.pipelineState.repositoryBaseline.head,
  });
  assert.equal(
    resolveStopBoundary({
      ...run,
      pipelineState: { ...run.pipelineState, currentStep: null },
    }),
    null,
  );
  assert.equal(resolveStopBoundary({ ...run, pipelineId: "polishing" }), null);
});

test("deferred settlement publication recovers the final checkpoint without another commit", async () => {
  // The state-store suite owns the equivalent publication-boundary products.
  const fixture = await oneStepCheckpoint.restore();
  let interrupt = true;
  const store = createRunStore({
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
    onTransitionBoundary: async (point) => {
      if (
        interrupt &&
        point === "event-appended" &&
        (await store.loadRun(fixture.runId)).pipelineState.completedCommits
          .length === 1
      ) {
        interrupt = false;
        throw new Error("verified publication interrupted");
      }
    },
  });
  const git = createGitService();
  const delegate = createExecutionAdapter();
  let commits = 0,
    stopInput,
    receipt;
  const runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          if (request.access === "local-commit") commits += 1;
          return delegate.run(request);
        },
      },
    },
    {
      runStore: store,
      git: {
        ...git,
        async consumeCommit(authorization, options) {
          const current = await store.loadRun(fixture.runId);
          stopInput = {
            runId: fixture.runId,
            kind: "pause_requested",
            timing: "after-current-commit",
            expectedRevision: current.revision,
            idempotencyKey: "publish-stop",
          };
          receipt = await store.requestOperatorStop(stopInput);
          return git.consumeCommit(authorization, options);
        },
      },
    },
  );
  await assert.rejects(
    runner.resume({ runId: fixture.runId, action: null }),
    /verified publication interrupted/u,
  );
  const persisted = await store.loadRun(fixture.runId);
  assert.deepEqual(await store.requestOperatorStop(stopInput), receipt);
  assert.equal(persisted.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(persisted.pause.operatorResume.workflowState, "DONE");
  assert.deepEqual(persisted.stopRequest.settlement, {
    kind: "commit",
    commit: persisted.pipelineState.completedCommits[0],
  });
  assert.equal(persisted.pipelineState.completedCommits.length, 1);
  assert.equal(persisted.pipelineState.pendingCommit, null);
  assert.equal(
    (await runner.resume({ runId: fixture.runId, action: null })).run
      .pipelineState.workflowState,
    "DONE",
  );
  assert.equal(commits, 1);
});

test("deferred cancellation recovers interrupted commit verification without invoking another effect", async () => {
  const fixture = await oneStepCheckpoint.restore();
  const store = createRunStore({
    stateRoot: fixture.stateRoot,
    resolveStopBoundary,
  });
  const git = createGitService();
  let verifications = 0;
  const delegate = createExecutionAdapter();
  let commits = 0;
  const runner = runnerFor(
    fixture,
    {
      codex: {
        ...delegate,
        async run(request) {
          if (request.access === "local-commit") commits += 1;
          return delegate.run(request);
        },
      },
    },
    {
      runStore: store,
      git: {
        ...git,
        async consumeCommit(authorization, options) {
          const current = await store.loadRun(fixture.runId);
          await store.requestOperatorStop({
            runId: fixture.runId,
            kind: "cancel_requested",
            timing: "after-current-commit",
            expectedRevision: current.revision,
            idempotencyKey: "cancel-commit",
          });
          return git.consumeCommit(authorization, options);
        },
        async verifyCommit(authorization) {
          verifications += 1;
          if (verifications === 1)
            throw new Error("Verification interrupted after effect");
          return git.verifyCommit(authorization);
        },
      },
    },
  );
  const stopped = (await runner.resume({ runId: fixture.runId, action: null }))
    .run;
  assert.equal(stopped.pipelineState.workflowState, "CANCELED");
  assert.equal(stopped.pipelineState.completedCommits.length, 1);
  assert.equal(stopped.pipelineState.pendingCommit, null);
  assert.equal(stopped.pause.operatorResume.workflowState, "DONE");
  assert.equal(
    (
      await executeFile("git", ["-C", fixture.projectPath, "rev-parse", "HEAD"])
    ).stdout.trim(),
    stopped.pipelineState.completedCommits[0],
  );
  await assert.rejects(runner.resume({ runId: fixture.runId, action: null }), {
    code: "ERR_RUN_CANCELED",
  });
  assert.equal(commits, 1);
  assert.equal(verifications, 2);
  assert.deepEqual(stopped.stopRequest.settlement, {
    kind: "commit",
    commit: stopped.pipelineState.completedCommits[0],
  });
});

test("deferred commit faults preserve authorization and account for effects exactly once", async (t) => {
  for (const [kind, fault] of [
    ["cancel_requested", "consumed"],
    ["pause_requested", "absent"],
    ["cancel_requested", "invalid"],
    ["pause_requested", "verification"],
  ]) {
    await t.test(`${kind}/${fault}`, async () => {
      const fixture = await oneStepCheckpoint.restore();
      const git = createGitService();
      const before = await git.snapshot({ projectPath: fixture.projectPath });
      let stopInput, receipt, retainedAuthorization;
      let publicationInterrupted = false,
        commits = 0,
        verifications = 0,
        forbidTurns = false;
      const store = createRunStore({
        stateRoot: fixture.stateRoot,
        resolveStopBoundary,
        async onTransitionBoundary(point) {
          if (
            publicationInterrupted ||
            point !== "event-appended" ||
            fault !== "consumed"
          )
            return;
          const current = await store.loadRun(fixture.runId);
          if (current.pipelineState.pendingCommit?.status === fault) {
            publicationInterrupted = true;
            retainedAuthorization =
              current.pipelineState.pendingCommit.authorization;
            throw new Error(`Interrupted ${fault} publication`);
          }
        },
      });
      const delegate = createExecutionAdapter();
      const adapter = {
        ...delegate,
        async run(request) {
          assert.equal(
            forbidTurns,
            false,
            "Recovery must not invoke another provider turn.",
          );
          if (request.access === "local-commit") {
            commits += 1;
            const current = await store.loadRun(fixture.runId);
            assert.equal(
              current.pipelineState.pendingCommit.status,
              "consumed",
            );
            if (fault === "absent")
              return {
                output: "No effect",
                structured: { ready: true },
                sessionId: request.session.id,
              };
            if (fault === "invalid")
              return delegate.run({
                ...request,
                commit: {
                  ...request.commit,
                  message: "fix(test): wrong authorized subject",
                },
              });
          }
          return delegate.run(request);
        },
      };
      const runtimeGit = {
        ...git,
        async consumeCommit(authorization, options) {
          if (stopInput === undefined) {
            const current = await store.loadRun(fixture.runId);
            stopInput = {
              runId: fixture.runId,
              kind,
              timing: "after-current-commit",
              expectedRevision: current.revision,
              idempotencyKey: "fault-stop",
            };
            receipt = await store.requestOperatorStop(stopInput);
          }
          return git.consumeCommit(authorization, options);
        },
        async verifyCommit(authorization) {
          verifications += 1;
          if (fault === "verification" && verifications === 1)
            throw new Error("Interrupted verification after effect");
          return git.verifyCommit(authorization);
        },
      };
      const openRunner = () =>
        runnerFor(
          fixture,
          { codex: adapter },
          {
            runStore: store,
            git: runtimeGit,
          },
        );
      const runner = openRunner();
      const stopped = (
        await runner.resume({ runId: fixture.runId, action: null })
      ).run;
      forbidTurns = true;
      const canceled = kind === "cancel_requested";
      assert.equal(
        stopped.pause.reason,
        canceled ? "operator_canceled" : "operator_paused",
      );
      assert.equal(stopped.stopRequest.reconciledRevision, stopped.revision);
      assert.deepEqual(await store.requestOperatorStop(stopInput), receipt);
      assert.equal(stopped.activeTurn, null);
      assert.equal(stopped.executionProcess, null);
      const after = await git.snapshot({ projectPath: fixture.projectPath });
      assert.equal(
        after.remoteConfigurationFingerprint,
        before.remoteConfigurationFingerprint,
      );
      assert.equal(after.identityFingerprint, before.identityFingerprint);
      if (fault === "consumed") {
        assert.equal(publicationInterrupted, true);
        assert.equal(commits, 0);
        assert.equal(after.head, before.head);
        assert.equal(stopped.pipelineState.pendingCommit.status, fault);
        assert.deepEqual(
          stopped.pipelineState.pendingCommit.authorization,
          retainedAuthorization,
        );
      } else {
        assert.equal(commits, 1);
        assert.equal(after.head === before.head, fault === "absent");
      }
      const verified = fault === "verification";
      assert.equal(
        stopped.pipelineState.completedCommits.length,
        verified ? 1 : 0,
      );
      assert.deepEqual(stopped.stopRequest.settlement, {
        kind: verified ? "commit" : "quiescent",
        commit: verified ? after.head : null,
      });
      if (verified) {
        assert.equal(verifications, 2);
        assert.equal(stopped.pipelineState.pendingCommit, null);
        assert.equal(stopped.pause.operatorResume.workflowState, "DONE");
      } else {
        assert.equal(stopped.pipelineState.pendingCommit.status, "consumed");
        assert.equal(
          stopped.pause.operatorResume.pause.reason,
          fault === "invalid" ? "commit_contract_violated" : "commit_failed",
        );
      }
      const history = await store.loadRunHistory(fixture.runId);
      const completed = history.events.filter(
        (event) => event.state.pipelineState.completedCommits.length > 0,
      );
      if (verified)
        assert.equal(
          completed[0].state.stopRequest.reconciledRevision,
          completed[0].revision,
        );
      const control = createMcpControlPlane({
        runner: openRunner(),
        runStore: store,
      });
      const publicState = await control.runStatus({ runId: fixture.runId });
      assert.doesNotMatch(
        JSON.stringify(publicState),
        /requestId|fault-stop|startTicks|bootId/u,
      );
      if (canceled) {
        await assert.rejects(
          openRunner().resume({ runId: fixture.runId, action: null }),
          {
            code: "ERR_RUN_CANCELED",
          },
        );
      } else {
        const restored = (
          await openRunner().resume({ runId: fixture.runId, action: null })
        ).run;
        if (verified)
          assert.equal(restored.pipelineState.workflowState, "DONE");
        else
          assert.deepEqual(restored.pause, stopped.pause.operatorResume.pause);
      }
      assert.equal(commits, fault === "consumed" ? 0 : 1);
    });
  }
});

// Configuration drift changes protected file identity, so this shared
// checkpoint is intentionally consumed only after every other restore.
test(
  "verified commit settlement stops before the next Worker and retains configuration blockers",
  assertVerifiedCommitSettlement,
);

const STAGNATION_DECISION = productDecision(
  stagnationDirection("PRODUCT_DECISION_REQUIRED"),
);
const STAGNATION_TURN = { role: "arbiter", phase: "resolve-findings" };

async function polishingStagnationEffects(
  t,
  outcomes = [],
  { inactivityTimers, projectConfiguration = false } = {},
) {
  const fixture = await operatorFixture(t, "polishing");
  const configurationPath = join(
    fixture.projectPath,
    "LOCAL_ARTIFACTS",
    "agent-runner.json",
  );
  if (projectConfiguration) {
    await mkdir(join(fixture.projectPath, "LOCAL_ARTIFACTS"));
    await writeFile(configurationPath, '{"schemaVersion":1}\n');
  }
  const adapter = createExecutionAdapter({ bootstrapDisagreement: true });
  const fallback = adapter.run.bind(adapter);
  const configuration = {
    ...RUNNER_CONFIGURATION,
    pipelines: {
      polishing: {
        finalization: "none",
        maxDisputesPerFinding: 1,
        maxSameFindingRounds: 5,
        stagnationWindowRounds: 1,
      },
    },
  };
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const invocations = [];
  let replies = 0;
  let perFinding = 0;
  adapter.run = async (request) => {
    const respond = (structured) =>
      withModelCompletion(
        {
          sessionId: `polishing-stagnation-${++replies}`,
          structured,
        },
        request,
      );
    if (request.schema === STAGNATION_SCHEMA) {
      assert.equal(request.access, "read-only");
      assert.equal(request.session, undefined);
      invocations.push(request);
      const outcome = outcomes.shift() ?? STAGNATION_DECISION;
      if (outcome instanceof Error) throw outcome;
      if (typeof outcome === "function") return outcome(request);
      return respond(outcome);
    }
    if (request.schema === FINDING_ARBITRATION_SCHEMA) {
      perFinding++;
      throw Object.assign(new Error("Observed per-finding dispatch."), {
        code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
      });
    }
    if (request.schema === POLISHING_CANDIDATE_REVIEW) {
      const result = candidateFindings("R1");
      return respond({
        ...result,
        findings: result.findings.map((finding) => ({
          ...finding,
          file: "source.js",
        })),
      });
    }
    if (request.schema === POLISHING_RESOLUTION)
      return respond(resolution("FIX", "R1"));
    if (request.schema === POLISHING_BOOTSTRAP_ARBITRATION)
      return respond(arbitrationResolved());
    return withModelCompletion(await fallback(request), request);
  };
  const open = (
    runStore = createRunStore({ stateRoot: fixture.stateRoot }),
    {
      clarifications = createClarificationService({ interactive: false }),
    } = {},
  ) =>
    createRunner({
      adapters: { codex: adapter },
      clarifications,
      git: createGitService(),
      loadConfiguration: configurationLoader(configuration),
      runStore,
      availabilityClock: () => Number.MAX_SAFE_INTEGER,
      ...(inactivityTimers === undefined ? {} : { inactivityTimers }),
    });
  const runner = open(store);
  const { run } = await runner.create({
    pipelineId: "polishing",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
    roleOverrides: { arbiter: { model: "arbiter-model" } },
  });
  return {
    fixture,
    configurationPath,
    store,
    open,
    run,
    invocations,
    perFinding: () => perFinding,
  };
}

function lostStagnationEffect() {
  return Object.assign(new Error("Interrupted stagnation effect."), {
    code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
  });
}

for (const boundary of [
  "cold loss",
  "turn start",
  "retirement",
  "operator stop",
  "configuration drift stop",
]) {
  test(`cold stagnation recovery after ${boundary} preserves the reservation and charge`, async (t) => {
    const failure = lostStagnationEffect();
    const stopping = boundary.endsWith("stop");
    const drifting = boundary === "configuration drift stop";
    const f = await polishingStagnationEffects(
      t,
      boundary === "cold loss" || stopping ? [failure] : [],
      { projectConfiguration: drifting },
    );

    const { runId } = f.run;
    const interrupted = {
      ...f.store,
      async startAgentTurn(lease, turn, options) {
        const result = await f.store.startAgentTurn(lease, turn, options);
        if (
          boundary === "turn start" &&
          turn.role === "arbiter" &&
          turn.phase === "resolve-findings"
        )
          throw failure;
        return result;
      },
      async finishAgentTurn(lease, turn) {
        const result = await f.store.finishAgentTurn(lease, turn);
        if (
          boundary === "retirement" &&
          turn.role === "arbiter" &&
          turn.phase === "resolve-findings"
        )
          throw failure;
        return result;
      },
    };
    await assert.rejects(
      f.open(interrupted).resume({ runId }),
      (cause) => cause.code === failure.code,
    );
    const durable = await f.store.loadRun(runId);
    const reservation = durable.pipelineState.stagnationCorrection;
    assert.equal(reservation.attempts, 1);
    assert.equal(reservation.stage, "invoked");
    assert.equal(Boolean(durable.activeTurn), boundary !== "retirement");
    assert.equal(
      Boolean(reservation.decisionIntent),
      boundary === "retirement",
    );
    const history = await f.store.loadRunHistory(runId);
    assert.ok(
      history.events.some(
        ({ state, activity }) =>
          activity?.kind === "turn-started" &&
          state.revision === reservation.startedAfter + 1 &&
          state.activeTurn.role === "arbiter",
      ),
    );
    if (stopping) {
      await f.store.requestOperatorStop({
        runId,
        kind: "pause_requested",
        expectedRevision: durable.revision,
        idempotencyKey: "lost-stagnation-stop",
      });
    }
    if (drifting)
      await writeFile(
        f.configurationPath,
        '{"schemaVersion":1,"artifactRoot":"changed"}\n',
      );
    let { run: recovered } = await f.open().resume({ runId });
    if (drifting) {
      // Drift supersedes the correction pause; the charge stays consumed.
      assert.equal(recovered.pause.reason, "operator_paused");
      assert.deepEqual(recovered.pause.operatorResume.pause, {
        reason: "project_configuration_changed",
        code: "ERR_PROJECT_CONFIGURATION_CHANGED",
      });
      assert.equal(recovered.activeTurn, null);
      const correction = recovered.pipelineState.stagnationCorrection;
      assert.equal(correction.stage, "exhausted");
      assert.equal(correction.attempts, 1);
      assert.equal(
        correction.outputDiagnostics[0].constraint,
        "interrupted-response",
      );
      assert.equal(f.invocations.length, 1);
      const { run: replayed, events } = await f.store.loadRunHistory(runId);
      assert.deepEqual(replayed, await f.store.loadRun(runId));
      // Only the reconciled stop may exhaust the attempt under drift.
      const index = events.findLastIndex(
        ({ activity }) =>
          activity?.phase === "stop" && activity.kind === "reconciled",
      );
      const { state: previous } = events[index - 1];
      assert.equal(
        previous.pipelineState.stagnationCorrection.stage,
        "invoked",
      );
      const plain = {
        ...events[index].state,
        stopRequest: previous.stopRequest,
        pause: recovered.pause.operatorResume.pause,
      };
      assert.throws(
        () =>
          assertStagnationTransition(previous, plain, {
            actor: "runner",
            phase: "configuration",
            kind: "changed",
            message: "Resolved project configuration changed.",
          }),
        /Stagnation attempt history is inconsistent/u,
      );
      return;
    }
    if (stopping) {
      assert.equal(recovered.pause.reason, "operator_paused");
      assert.equal(
        recovered.pause.operatorResume.pause.reason,
        "arbitration_output_invalid",
      );
      ({ run: recovered } = await f.open().resume({ runId }));
    }
    assert.equal(recovered.activeTurn, null);
    assert.equal(f.invocations.length, boundary === "turn start" ? 0 : 1);
    if (boundary === "retirement") {
      assert.equal(recovered.pause.reason, "product_decision_required");
      assert.equal(recovered.counters.productDecisions, 1);
    } else {
      assert.equal(recovered.pause.reason, "arbitration_output_invalid");
      assert.equal(recovered.pipelineState.stagnationCorrection.attempts, 1);
      assert.equal(
        recovered.pipelineState.stagnationCorrection.outputDiagnostics[0]
          .constraint,
        "interrupted-response",
      );
    }
  });
}

for (const boundary of ["durable", "undurable", "older"]) {
  test(`stagnation availability recovery honors only the ${boundary === "durable" ? "exact" : boundary} backoff boundary`, async (t) => {
    const failure = lostStagnationEffect();
    const f = await polishingStagnationEffects(t, [
      availabilityFailure(),
      ...(boundary === "older" ? [failure] : []),
    ]);
    const { runId } = f.run;
    const interrupted = {
      ...f.store,
      async scheduleAvailabilityRetry(lease, value, options) {
        assert.deepEqual(options.reconciledTurn, STAGNATION_TURN);
        assert.equal(value.reason, "temporarily_overloaded");
        if (boundary === "undurable") throw failure;
        const result = await f.store.scheduleAvailabilityRetry(
          lease,
          value,
          options,
        );
        if (boundary === "durable") throw failure;
        return result;
      },
    };
    await assert.rejects(f.open(interrupted).resume({ runId }), (cause) => {
      if (boundary === "older") return cause.code === failure.code;
      assert.equal(cause.code, "ERR_AVAILABILITY_RECOVERY", cause.stack);
      assert.equal(cause.cause, failure);
      return true;
    });
    const saved = await f.store.loadRun(runId);
    const correction = saved.pipelineState.stagnationCorrection;
    assert.equal(correction.attempts, 1);
    assert.equal(Boolean(saved.activeTurn), boundary !== "durable");
    if (boundary === "undurable") {
      assert.equal(saved.availabilityRetry, null);
      const attempt = saved.observations.attempts.at(-1);
      assert.equal(attempt.status, "failed");
      assert.equal(attempt.checkpoint, correction.checkpoint);
      assert.ok(attempt.id > correction.startedAfter + 1);
    } else if (boundary === "older") {
      assert.ok(
        saved.availabilityRetry.reconciledRevision < correction.startedAfter,
      );
    }
    const { run: recovered } = await f.open().resume({ runId });
    assert.equal(f.invocations.length, boundary === "undurable" ? 1 : 2);
    if (boundary === "durable") {
      assert.equal(recovered.pause.reason, "product_decision_required");
      const history = await f.store.loadRunHistory(runId);
      assert.deepEqual(
        history.events.flatMap(({ state, activity }) =>
          activity?.kind === "turn-started" &&
          state.activeTurn?.role === "arbiter" &&
          state.activeTurn.phase === "resolve-findings"
            ? [state.pipelineState.stagnationCorrection.attempts]
            : [],
        ),
        [1, 1],
      );
    } else {
      assert.equal(recovered.pause.reason, "arbitration_output_invalid");
      assert.equal(recovered.pipelineState.stagnationCorrection.attempts, 1);
    }
  });
}

test("a backoff scheduled after separate stagnation retirement is invalid on cold replay", async (t) => {
  const f = await polishingStagnationEffects(t, [availabilityFailure()]);
  const { runId } = f.run;
  const rawStore = createEnvelopeStore({ stateRoot: f.fixture.stateRoot });
  const interruption = lostStagnationEffect();
  const store = {
    ...rawStore,
    async scheduleAvailabilityRetry(lease, value) {
      const retired = await rawStore.finishAgentTurn(lease, STAGNATION_TURN);
      // Construct a historically well-shaped envelope with the backoff in a
      // separate event. The owning descriptor must reject that replay.
      await rawStore.scheduleAvailabilityRetry(lease, {
        ...value,
        expectedRevision: retired.revision,
      });
      throw interruption;
    },
  };
  await assert.rejects(
    f.open(store).resume({ runId }),
    (cause) =>
      cause.code === "ERR_AVAILABILITY_RECOVERY" &&
      cause.cause === interruption,
  );
  const untrusted = await rawStore.loadRun(runId);
  assert.equal(untrusted.activeTurn, null);
  assert.equal(untrusted.availabilityRetry.checkpoint, STAGNATION_CHECKPOINT);
  assert.ok(
    untrusted.availabilityRetry.reconciledRevision >
      untrusted.pipelineState.stagnationCorrection.startedAfter + 1,
  );
  await assert.rejects(f.open().resume({ runId }), {
    code: "ERR_INVALID_EVENT_LOG",
  });
  assert.equal(f.invocations.length, 1);
});

test("first stagnation catalog pause cold-resumes the same consumed attempt", async (t) => {
  const f = await polishingStagnationEffects(t, [
    modelCatalogMiss(),
    STAGNATION_DECISION,
  ]);
  const { runId } = f.run;
  const { run: paused } = await f.open().resume({ runId });
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.checkpoint, STAGNATION_CHECKPOINT);
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.pipelineState.stagnationCorrection.attempts, 1);
  const { run: resumed } = await f.open().resume({ runId });
  assert.equal(resumed.pause.reason, "product_decision_required");
  assert.equal(f.invocations.length, 2);
  const history = await f.store.loadRunHistory(runId);
  assert.deepEqual(
    history.events.flatMap(({ state, activity }) =>
      activity?.kind === "turn-started" &&
      state.activeTurn?.role === "arbiter" &&
      state.activeTurn.phase === "resolve-findings"
        ? [state.pipelineState.stagnationCorrection.attempts]
        : [],
    ),
    [1, 1],
  );
});

async function legacyPolishingStagnation(t) {
  const f = await polishingStagnationEffects(t);
  const failure = new Error("Stopped before the v26 reservation.");
  const { runId } = f.run;
  await assert.rejects(
    f
      .open({
        ...f.store,
        async startAgentTurn(lease, turn, options) {
          if (turn.role === "arbiter" && turn.phase === "resolve-findings")
            throw failure;
          return f.store.startAgentTurn(lease, turn, options);
        },
      })
      .resume({ runId }),
    (cause) => cause === failure,
  );
  const base = await f.store.loadRun(runId);
  const stateRoot = join(f.fixture.workspace, "legacy-state");
  const store = createRunStore({ stateRoot });
  const omitCurrentFields = ({
    stagnationCorrection: _stagnation,
    polishStarted: _started,
    polishReportRestatement: _restatement,
    indexByteBaseline: _indexBytes,
    priorStaging: _priorStaging,
    noChangeCompletion: _noChange,
    ...state
  }) => state;
  const initial = omitCurrentFields(f.run.pipelineState);
  const legacy = omitCurrentFields(base.pipelineState);
  const { lease } = await store.createRun({
    runId,
    pipelineId: "polishing",
    pipelineStateVersion: 25,
    projectPath: base.projectPath,
    taskPath: base.taskPath,
    projectConfigurationProtection: base.projectConfigurationProtection,
    workspace: base.workspace,
    roles: base.roles,
    providerPolicies: base.providerPolicies,
    pipelineState: initial,
  });
  t.after(() => lease.release().catch(() => {}));
  for (const child of base.sessionLineage.children)
    await store.recordChildSession(lease, child);
  await store.transitionRun(lease, {
    counters: base.counters,
    hashes: base.hashes,
    pipelineState: legacy,
  });
  return {
    ...f,
    base,
    lease,
    legacy,
    store,
    cold: () => createRunStore({ stateRoot }),
  };
}

test("a v25 interrupted stagnation turn pauses after migration without dispatch", async (t) => {
  const f = await legacyPolishingStagnation(t);
  const { runId } = f.base;
  const started = await f.store.startAgentTurn(f.lease, STAGNATION_TURN, {
    activity: {
      actor: "arbiter",
      phase: "resolve-findings",
      kind: "turn-started",
      message: "Started legacy Arbiter turn.",
    },
  });
  await f.lease.release();

  const { run: paused } = await f.open(f.cold()).resume({ runId });
  assert.equal(paused.pipelineStateVersion, polishingPipeline.stateVersion);
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  const correction = paused.pipelineState.stagnationCorrection;
  assert.equal(correction.startedAfter, started.revision - 1);
  assert.equal(correction.attempts, 1);
  assert.equal(
    correction.outputDiagnostics[0].constraint,
    "interrupted-response",
  );
  assert.deepEqual(paused.counters, started.counters);
  assert.deepEqual(
    paused.pipelineState.findings,
    started.pipelineState.findings,
  );
  assert.equal(f.invocations.length, 0);
  assert.equal(f.perFinding(), 0);
  assert.equal((await f.cold().loadRun(runId)).revision, paused.revision);
});

test("v25 operator-paused stagnation restores its recorded start before reconciling loss", async (t) => {
  const f = await legacyPolishingStagnation(t);
  const { runId } = f.base;
  const started = await f.store.startAgentTurn(f.lease, STAGNATION_TURN, {
    activity: {
      actor: "arbiter",
      phase: "resolve-findings",
      kind: "turn-started",
      message: "Started legacy Arbiter turn.",
    },
  });
  const stop = await f.store.requestOperatorStop({
    runId,
    kind: "pause_requested",
    expectedRevision: started.revision,
    idempotencyKey: "legacy-stagnation-operator-pause",
  });
  await f.store.completeOperatorStop(f.lease, {
    requestId: stop.requestId,
    patch: {
      pipelineState: { ...f.legacy, workflowState: "WAITING_FOR_USER" },
      activeTurn: null,
      pause: {
        reason: "operator_paused",
        resumeAction: null,
        operatorResume: {
          workflowState: "RESOLVE_FINDINGS",
          pause: null,
          activeTurn: STAGNATION_TURN,
        },
      },
    },
  });
  await f.lease.release();

  const { run: paused } = await f.open(f.cold()).resume({ runId });
  assert.equal(paused.pipelineStateVersion, polishingPipeline.stateVersion);
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  assert.equal(paused.activeTurn, null);
  assert.equal(
    paused.pipelineState.stagnationCorrection.startedAfter,
    started.revision - 1,
  );
  assert.equal(paused.pipelineState.stagnationCorrection.attempts, 1);
  assert.deepEqual(paused.counters, started.counters);
  assert.deepEqual(
    paused.pipelineState.findings,
    started.pipelineState.findings,
  );
  assert.equal(f.invocations.length, 0);
  assert.equal(f.perFinding(), 0);
});

test("a durable v25 stagnation backoff requires explicit correction after migration", async (t) => {
  const f = await legacyPolishingStagnation(t);
  const { runId } = f.base;
  await f.store.startAgentTurn(f.lease, STAGNATION_TURN, {
    activity: {
      actor: "arbiter",
      phase: "resolve-findings",
      kind: "turn-started",
      message: "Started legacy Arbiter turn.",
    },
  });
  const retired = await f.store.finishAgentTurn(f.lease, STAGNATION_TURN);
  const scheduled = await f.store.scheduleAvailabilityRetry(f.lease, {
    role: "arbiter",
    checkpoint: LEGACY_ARBITRATION_CHECKPOINT,
    reason: "temporarily_overloaded",
    contentFingerprint: f.legacy.repositoryBaseline.contentFingerprint,
    expectedRevision: retired.revision,
  });
  await f.lease.release();

  const { run: paused } = await f.open(f.cold()).resume({ runId });
  assert.equal(paused.pipelineStateVersion, polishingPipeline.stateVersion);
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  assert.equal(paused.activeTurn, null);
  assert.deepEqual(paused.availabilityRetry, scheduled.availabilityRetry);
  assert.equal(paused.pipelineState.stagnationCorrection.attempts, 1);
  assert.equal(f.invocations.length, 0);
  const { run: corrected } = await f.open(f.cold()).resume({ runId });
  assert.equal(corrected.pause.reason, "product_decision_required");
  assert.equal(f.invocations.length, 1);
});

test("a retired v25 stagnation inactivity expiry requires explicit correction after migration", async (t) => {
  const f = await legacyPolishingStagnation(t);
  const { runId } = f.base;
  const started = await f.store.startAgentTurn(f.lease, STAGNATION_TURN, {
    activity: {
      actor: "arbiter",
      phase: "resolve-findings",
      kind: "turn-started",
      message: "Started legacy Arbiter turn.",
    },
  });
  const role = "arbiter";
  const checkpoint = LEGACY_ARBITRATION_CHECKPOINT;
  const observed = await f.store.startObservationAttempt(f.lease, {
    role,
    checkpoint,
  });
  const expired = await f.store.recordInactivity(
    f.lease,
    {
      role,
      checkpoint,
      attempt: 1,
      status: "expired",
      configurationFingerprint: started.providerInactivityFingerprint,
      contentFingerprint: f.legacy.repositoryBaseline.contentFingerprint,
    },
    "expired",
  );
  await f.store.recordObservationBatch(
    f.lease,
    { id: observed.observations.attempts.at(-1).id, role, checkpoint },
    [],
    { status: "interrupted" },
  );
  await f.store.finishAgentTurn(f.lease, STAGNATION_TURN);
  await f.lease.release();

  const { run: paused } = await f.open(f.cold()).resume({ runId });
  assert.equal(paused.pipelineStateVersion, polishingPipeline.stateVersion);
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  assert.deepEqual(paused.inactivityRecovery, expired.inactivityRecovery);
  assert.deepEqual(paused.counters, started.counters);
  assert.equal(paused.pipelineState.stagnationCorrection.attempts, 1);
  assert.equal(f.invocations.length, 0);

  const { run: corrected } = await f.open(f.cold()).resume({ runId });
  assert.equal(corrected.pause.reason, "product_decision_required");
  assert.equal(f.invocations.length, 1);
  const history = await f.cold().loadRunHistory(runId);
  const correction = history.events.find(
    ({ state, activity }) =>
      state.pipelineStateVersion === polishingPipeline.stateVersion &&
      activity?.kind === "turn-started" &&
      state.activeTurn?.role === "arbiter",
  );
  assert.equal(
    correction.state.pipelineState.stagnationCorrection.checkpoint,
    checkpoint,
  );
  assert.equal(correction.state.pipelineState.stagnationCorrection.attempts, 2);
});

for (const route of ["stagnation", "per-finding", "ineligible"]) {
  test(`v25 catalog recovery preserves the shared checkpoint for the ${route} route`, async (t) => {
    const f = await legacyPolishingStagnation(t);
    const { runId } = f.base;
    const state =
      route === "per-finding"
        ? {
            ...f.legacy,
            pendingDisputes: [
              {
                findingId: "R1",
                reason: "The existing behavior is intentional.",
                evidence: ["The fixture has one supported behavior."],
              },
            ],
            disputeCounts: { R1: 1 },
            disputeHistory: [
              {
                findingId: "R1",
                attempt: 1,
                direction: "UPHOLD",
                workerReason: "The existing behavior is intentional.",
                workerEvidence: ["The fixture has one supported behavior."],
                reviewerReason: "The required correction is still missing.",
                reviewerEvidence: [],
              },
            ],
          }
        : {
            ...f.legacy,
            blockedSinceStagnation:
              route === "ineligible" ? 0 : f.legacy.blockedSinceStagnation,
          };
    if (route !== "stagnation")
      await f.store.transitionRun(f.lease, { pipelineState: state });
    const activity = {
      actor: "arbiter",
      phase: STAGNATION_TURN.phase,
      kind: "turn-started",
      message: "Arbiter turn started.",
    };
    const checkpoint = LEGACY_ARBITRATION_CHECKPOINT;
    await f.store.startAgentTurn(f.lease, STAGNATION_TURN, { activity });
    await recordCompletedModelTurn(f.store, f.lease, STAGNATION_TURN, {
      model: f.base.roles.arbiter.model,
    });
    await recordReadOnlyCatalogMiss(f.store, f.lease, STAGNATION_TURN, {
      activity,
      checkpoint,
    });
    await f.store.transitionRun(f.lease, {
      activeTurn: null,
      pipelineState: { ...state, workflowState: "WAITING_FOR_USER" },
      pause: {
        reason: "backend_unavailable",
        code: "ERR_MODEL_CATALOG_RETRY",
        role: "arbiter",
        checkpoint,
        resumeState: "RESOLVE_FINDINGS",
      },
    });
    if (route === "per-finding")
      await f.store.transitionRun(f.lease, {
        pipelineState: state,
        pause: null,
      });
    await f.lease.release();

    const runner = f.open(f.cold());
    if (route === "ineligible") {
      await assert.rejects(runner.resume({ runId }), {
        code: "ERR_INAPPLICABLE_RESUME_ACTION",
      });
      assert.equal(f.invocations.length, 0);
      assert.equal(f.perFinding(), 0);
    } else if (route === "per-finding") {
      await assert.rejects(runner.resume({ runId }), {
        code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
      });
      assert.equal(f.perFinding(), 1);
      assert.equal(f.invocations.length, 0);
    } else {
      const { run } = await runner.resume({ runId });
      assert.equal(run.pause.reason, "product_decision_required");
      assert.equal(f.invocations.length, 1);
    }
    const history = await f.cold().loadRunHistory(runId);
    assert.equal(
      history.run.pipelineStateVersion,
      polishingPipeline.stateVersion,
    );
    const consumed = history.events.find(
      ({ state: eventState, catalogCheckpoint }) =>
        eventState.pipelineStateVersion === polishingPipeline.stateVersion &&
        catalogCheckpoint === checkpoint,
    );
    assert.equal(Boolean(consumed), route !== "ineligible");
    if (route === "stagnation")
      assert.equal(
        consumed.state.pipelineState.stagnationCorrection.checkpoint,
        checkpoint,
      );
    if (route === "per-finding")
      assert.equal(consumed.state.pipelineState.stagnationCorrection, null);
  });
}

for (const mismatched of [false, true]) {
  test(`v25 stagnation decision append ${mismatched ? "rejects substituted payload" : "recovers exact published bytes"}`, async (t) => {
    const f = await legacyPolishingStagnation(t);
    const { runId } = f.base;
    const service = createClarificationService({ interactive: false });
    const legacyArbiter = {
      role: "arbiter",
      sessionId: "legacy-stagnation-arbitration",
    };
    await f.store.recordChildSession(f.lease, legacyArbiter);
    const run = await f.store.loadRun(runId);
    const { question, options, whyBlocked, evidence, rationale } =
      STAGNATION_DECISION;
    const decision = { question, options, whyBlocked, evidence };
    const expectedHash = run.hashes.executionClarifications;
    const { clarificationRoot, clarificationPath } = run.pipelineState;
    const infrastructureFingerprint =
      await createGitService().validationInfrastructureFingerprint({
        paths: run.pipelineState.validationInfrastructure,
        projectPath: run.projectPath,
      });
    await service.appendProductDecision({
      artifactRoot: clarificationRoot,
      transcriptPath: clarificationPath,
      expectedHash,
      number: 1,
      ...decision,
      async persistAppend({ hash }) {
        await f.store.transitionRun(f.lease, {
          pipelineState: {
            ...run.pipelineState,
            pendingClarificationAppend: {
              kind: "product-decision",
              questions: [],
              decision: mismatched
                ? { ...decision, question: "Which other behavior applies?" }
                : decision,
              number: 1,
              expectedHash,
              resultHash: hash,
              checkpoint: {
                workflowState: "RESOLVE_FINDINGS",
                suspendedState: "BOOTSTRAP",
                infrastructureFingerprint,
                fingerprint: appendCheckpointFingerprint(
                  run,
                  "RESOLVE_FINDINGS",
                ),
                workReport: {
                  phase: "ARBITRATE_STAGNATION",
                  arbitration: {
                    direction: "PRODUCT_DECISION_REQUIRED",
                    rationale,
                  },
                },
              },
            },
          },
        });
      },
    });
    await f.lease.release();
    const { run: recovered } = await f.open(f.cold()).resume({ runId });
    assert.equal(
      recovered.pipelineStateVersion,
      polishingPipeline.stateVersion,
    );
    assert.equal(f.invocations.length, 0);
    if (mismatched) {
      assert.equal(recovered.pause.reason, "clarifications_changed");
      assert.equal(recovered.pipelineState.pendingEdit, null);
      assert.equal(recovered.counters.productDecisions, 0);
    } else {
      assert.equal(recovered.pause.reason, "product_decision_required");
      assert.equal(recovered.pipelineState.pendingClarificationAppend, null);
      assert.equal(
        recovered.pipelineState.pendingEdit.action,
        "product-decision",
      );
      assert.equal(recovered.counters.productDecisions, 1);
    }
  });
}

test("interrupted stagnation decision settlement publishes one editor authorization", async (t) => {
  const f = await polishingStagnationEffects(t);
  const { runId } = f.run;
  const service = createClarificationService({ interactive: false });
  const interruption = appendReadFailure();
  const store = {
    ...f.store,
    async startAgentTurn(lease, turn, options) {
      if (turn.role === "arbiter" && turn.phase === "resolve-findings") {
        const run = await f.store.loadRun(runId);
        const state = run.pipelineState;
        const {
          question,
          options: choices,
          whyBlocked,
          evidence,
          rationale,
        } = STAGNATION_DECISION;
        await assert.rejects(
          f.store.transitionRun(lease, {
            pipelineState: {
              ...state,
              pendingClarificationAppend: {
                kind: "product-decision",
                questions: [],
                decision: { question, options: choices, whyBlocked, evidence },
                number: 1,
                expectedHash: run.hashes.executionClarifications,
                resultHash: transcriptHash("Unproved append"),
                checkpoint: {
                  workflowState: "RESOLVE_FINDINGS",
                  suspendedState: "BOOTSTRAP",
                  fingerprint: appendCheckpointFingerprint(
                    run,
                    "RESOLVE_FINDINGS",
                  ),
                  infrastructureFingerprint:
                    state.validationInfrastructureFingerprint,
                  workReport: {
                    phase: "ARBITRATE_STAGNATION",
                    arbitration: {
                      direction: "PRODUCT_DECISION_REQUIRED",
                      rationale,
                    },
                  },
                },
              },
            },
          }),
          { code: "ERR_INVALID_EVENT_LOG" },
        );
      }
      return f.store.startAgentTurn(lease, turn, options);
    },
  };
  const { run: paused } = await f
    .open(store, {
      clarifications: {
        ...service,
        async appendProductDecision(options) {
          await service.appendProductDecision(options);
          throw interruption;
        },
      },
    })
    .resume({ runId });
  assert.equal(paused.pause.reason, "clarification_append_interrupted");
  assert.equal(paused.counters.productDecisions, 0);
  assert.equal(paused.pipelineState.pendingEdit, null);
  const pending = paused.pipelineState.pendingClarificationAppend;
  assert.equal(
    pending.resultHash,
    transcriptHash(await readFile(paused.pipelineState.clarificationPath)),
  );
  const lease = await f.store.acquireRunLease(runId);
  try {
    // Retain the actual result hash but substitute the saved append payload.
    await assert.rejects(
      f.store.transitionRun(lease, {
        pipelineState: {
          ...paused.pipelineState,
          pendingClarificationAppend: {
            ...pending,
            decision: {
              ...pending.decision,
              question: "Which other behavior applies?",
            },
          },
        },
      }),
      { code: "ERR_INVALID_EVENT_LOG" },
    );
  } finally {
    await lease.release();
  }
  const substituted = {
    ...f.store,
    async transitionRun(lease, patch, options) {
      if (patch.pause?.reason === "product_decision_required") {
        const request = patch.pause.inputRequest;
        for (const variant of [
          {
            pause: {
              ...patch.pause,
              inputRequest: {
                ...request,
                questions: [
                  {
                    ...request.questions[0],
                    question: "Which substituted question applies?",
                  },
                ],
              },
            },
          },
          {
            pipelineState: {
              ...patch.pipelineState,
              pendingEdit: {
                ...patch.pipelineState.pendingEdit,
                suspendedState: "POLISH",
              },
            },
          },
        ]) {
          await assert.rejects(
            f.store.transitionRun(lease, { ...patch, ...variant }, options),
            { code: "ERR_INVALID_EVENT_LOG" },
          );
        }
      }
      return f.store.transitionRun(lease, patch, options);
    },
  };
  const { run: recovered } = await f.open(substituted).resume({ runId });
  assert.equal(recovered.pause.reason, "product_decision_required");
  assert.equal(recovered.counters.productDecisions, 1);
  assert.equal(recovered.pipelineState.stagnationCorrection, null);
  assert.equal(recovered.pipelineState.pendingClarificationAppend, null);
  assert.equal(f.invocations.length, 1);
  const history = await f.store.loadRunHistory(runId);
  const authorizations = new Set(
    history.events.flatMap(({ state }) =>
      state.pipelineState.pendingEdit?.action === "product-decision"
        ? [state.pipelineState.pendingEdit.id]
        : [],
    ),
  );
  assert.deepEqual(
    [...authorizations],
    [recovered.pipelineState.pendingEdit.id],
  );
  const directory = await f.store.getRunDirectory(runId);
  const eventsPath = join(directory, "events.jsonl");
  const events = (await readFile(eventsPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map(JSON.parse);
  const last = events.at(-1);
  assert.equal(last.state.revision, recovered.revision);
  last.state.pause.inputRequest.rationale = "Substituted editor rationale.";
  last.state.pause.inputRequest.questions[0].options = ["Substituted option"];
  await writeFile(
    eventsPath,
    `${events.map((event) => JSON.stringify(event)).join("\n")}\n`,
  );
  await writeFile(
    join(directory, "state.json"),
    `${JSON.stringify(last.state)}\n`,
  );
  await assert.rejects(f.open().resume({ runId }), {
    code: "ERR_INVALID_EVENT_LOG",
  });
  assert.equal(
    pending.resultHash,
    transcriptHash(await readFile(paused.pipelineState.clarificationPath)),
  );
  assert.equal(f.invocations.length, 1);
});

test("cold stagnation correction reuses the journaled pre-dispatch inactivity record", async (t) => {
  let fire;
  const f = await polishingStagnationEffects(
    t,
    [
      (request) =>
        new Promise((_resolve, reject) => {
          request.signal.addEventListener(
            "abort",
            () => reject(request.signal.reason),
            { once: true },
          );
          fire();
        }),
    ],
    {
      inactivityTimers: {
        setTimeout(callback) {
          fire = callback;
          return callback;
        },
        clearTimeout(handle) {
          if (fire === handle) fire = undefined;
        },
      },
    },
  );
  const { runId } = f.run;
  const { run: paused } = await f.open().resume({ runId });
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  assert.equal(paused.inactivityRecovery.status, "expired");

  const interruption = new Error(
    "Inactivity reconstruction acknowledgement lost.",
  );
  const interrupted = {
    ...f.store,
    async recordInactivity(lease, recovery, kind) {
      const saved = await f.store.recordInactivity(lease, recovery, kind);
      if (kind === "reconstructing") throw interruption;
      return saved;
    },
  };
  await assert.rejects(
    f.open(interrupted).resume({ runId }),
    (cause) =>
      cause.code === "ERR_INACTIVITY_RECOVERY" && cause.cause === interruption,
  );
  const saved = await f.store.loadRun(runId);
  const correction = saved.pipelineState.stagnationCorrection;
  assert.equal(saved.pause, null);
  assert.equal(saved.activeTurn, null);
  assert.equal(correction.stage, "ready");
  assert.equal(correction.attempts, 1);
  assert.equal(saved.inactivityRecovery.attempt, 2);
  assert.ok(
    saved.inactivityRecovery.reconstructionRevision > correction.retryReadyAt,
  );
  assert.equal(f.invocations.length, 1);

  const { run: recovered } = await f.open().resume({ runId });
  assert.equal(recovered.pause.reason, "product_decision_required");
  assert.equal(f.invocations.length, 2);
  const history = await f.store.loadRunHistory(runId);
  assert.equal(
    history.events.filter(
      ({ activity }) =>
        activity?.actor === "arbiter" &&
        activity.phase === "inactivity" &&
        activity.kind === "reconstructing",
    ).length,
    1,
  );
});

test("cold replay rejects a stagnation rework settlement that omits its workflow effect", async (t) => {
  const f = await polishingStagnationEffects(t, [
    stagnationDirection("REWORK_IMPLEMENTATION"),
  ]);
  const { runId } = f.run;
  const interruption = lostStagnationEffect();
  let previous;
  const store = {
    ...f.store,
    async transitionRun(lease, patch, options) {
      if (
        patch.pipelineState?.stagnationDirection?.direction ===
        "REWORK_IMPLEMENTATION"
      ) {
        previous = await f.store.loadRun(runId);
        await f.store.transitionRun(lease, patch, options);
        throw interruption;
      }
      return f.store.transitionRun(lease, patch, options);
    },
  };
  await assert.rejects(
    f.open(store).resume({ runId }),
    (cause) => cause === interruption,
  );
  const settled = await f.store.loadRun(runId);
  assert.equal(settled.pipelineState.workflowState, "POLISH");
  assert.deepEqual(settled.pipelineState.findings, []);
  assert.equal(settled.pipelineState.candidateReviewResult, null);
  assert.equal(settled.pipelineState.stagnationCorrection, null);

  const directory = await f.store.getRunDirectory(runId);
  const eventsPath = join(directory, "events.jsonl");
  const events = (await readFile(eventsPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map(JSON.parse);
  const last = events.at(-1);
  assert.equal(last.revision, settled.revision);
  last.state.pipelineState = {
    ...previous.pipelineState,
    stagnationArbitrationUsed: true,
    stagnationDirection: settled.pipelineState.stagnationDirection,
    stagnationCorrection: null,
  };
  await writeFile(
    eventsPath,
    `${events.map((event) => JSON.stringify(event)).join("\n")}\n`,
  );
  await writeFile(
    join(directory, "state.json"),
    `${JSON.stringify(last.state)}\n`,
  );
  await assert.rejects(f.open().resume({ runId }), {
    code: "ERR_INVALID_EVENT_LOG",
  });
  assert.equal(f.invocations.length, 1);
});

async function executionStagnationEffects(t, outcomes) {
  const fixture = await operatorFixture(t, "plan-execution");
  const adapter = createExecutionAdapter();
  const fallback = adapter.run.bind(adapter);
  const configuration = {
    ...RUNNER_CONFIGURATION,
    pipelines: {
      "plan-execution": { maxSameFindingRounds: 10, stagnationWindowRounds: 1 },
    },
  };
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const invocations = [];
  let reviews = 0;
  adapter.run = async (request) => {
    if (request.schema === EXECUTION_STAGNATION) {
      assert.equal(request.access, "read-only");
      invocations.push(request);
      return {
        output: "structured",
        structured: {
          ...outcomes.shift(),
          stepAssessment: requestedStepAssessment(request),
        },
        sessionId: `execution-stagnation-${invocations.length}`,
      };
    }
    if (request.schema === EXECUTION_RESOLUTION)
      return {
        output: "structured",
        structured: {
          result: executionResolution({ id: `R${reviews}`, decision: "FIX" }),
        },
        sessionId: request.session?.id ?? `execution-resolution-${reviews}`,
      };
    const response = await fallback(request);
    if (request.schema === CANDIDATE_REVIEW_SCHEMA) {
      const {
        validationChange: _,
        finalizationFindingIds: __,
        validationEvidence: ___,
        ...review
      } = reviewFindings(`R${++reviews}`);
      const result = response.structured.result ?? response.structured;
      Object.assign(result, review);
    }
    return response;
  };
  const open = (runStore = createRunStore({ stateRoot: fixture.stateRoot })) =>
    createRunner({
      adapters: { codex: adapter },
      clarifications: createClarificationService({ interactive: false }),
      git: createGitService(),
      loadConfiguration: configurationLoader(configuration),
      runStore,
    });
  const { run } = await open(store).create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
  });
  const git = async (...args) =>
    (await executeFile("git", ["-C", fixture.projectPath, ...args])).stdout;
  const repository = async () => ({
    head: await git("rev-parse", "HEAD"),
    log: await git("log", "--format=%H %s"),
    refs: await git("for-each-ref"),
  });
  const before = await repository();
  const { run: paused } = await open(store).resume({ runId: run.runId });
  return { fixture, store, open, paused, invocations, before, repository };
}

const executionStagnationRejected = () =>
  executionStagnation("RECONSIDER_FINDINGS", []);
const executionStagnationDecision = () => ({
  ...executionStagnation("PRODUCT_DECISION_REQUIRED"),
  question: "Which behavior should the step keep?",
  options: ["Keep the current behavior", "Adopt the reviewed behavior"],
  whyBlocked: "Both behaviors satisfy the plan but are incompatible.",
  evidence: ["The plan does not select either behavior."],
});

test("Runner consumes a product answer with unowned reconsideration before read-only compatibility", async (t) => {
  const fixture = await operatorFixture(t, "plan-execution");
  const store = createRunStore({ stateRoot: fixture.stateRoot });
  const git = createGitService();
  const configuration = {
    ...RUNNER_CONFIGURATION,
    pipelines: {
      "plan-execution": {
        automaticCommitSplitting: true,
        preferredCommitLineLimit: 1,
        commitSizeAssessmentMultiplier: 1,
        stagnationWindowRounds: 1,
      },
    },
  };
  const adapter = createExecutionAdapter();
  const fallback = adapter.run;
  let reviewCount = 0;
  let compatibilityTurns = 0;
  adapter.run = async (request) => {
    if (request.schema === COMMIT_SIZE_ASSESSMENT_SCHEMA) {
      assert.equal(request.access, "read-only");
      const { bindingFingerprint } = JSON.parse(
        /Assessment binding \(data\):\n([^\n]+)/u.exec(request.prompt)[1],
      );
      return {
        structured: {
          bindingFingerprint,
          decision: "ATOMIC",
          reason: "Both declarations implement the same behavior.",
          replacementPlan: "",
        },
        sessionId: "atomic-assessment",
      };
    }
    if (request.schema === EXECUTION_RESOLUTION)
      return {
        structured: {
          result: executionResolution({ id: "R1", decision: "FIX" }),
        },
        sessionId: request.session?.id ?? "resolve-first-finding",
      };
    if (request.schema === EXECUTION_STAGNATION) {
      assert.equal(request.access, "read-only");
      return {
        structured: {
          ...executionStagnation("RECONSIDER_FINDINGS", ["R2"]),
          stepAssessment: requestedStepAssessment(request),
        },
        sessionId: "reconsideration",
      };
    }
    if (request.schema === PLAN_COMPATIBILITY_SCHEMA) {
      assert.equal(request.access, "read-only");
      compatibilityTurns++;
      return {
        structured: {
          stepAssessment: requestedStepAssessment(request),
          status: "READY",
          reason: "",
          evidence: [],
        },
        sessionId: request.session?.id ?? "answer-compatibility",
      };
    }
    assert.ok(
      request.schema !== FINALIZATION_SCHEMA &&
        request.access !== "local-commit",
    );
    const response = await fallback(request);
    if (request.schema === IMPLEMENTATION_SCHEMA)
      await writeFile(
        join(request.cwd, "feature.js"),
        "export const value = 1;\nexport const enabled = true;\n",
      );
    if (request.schema === CANDIDATE_REVIEW_SCHEMA) {
      assert.ok(++reviewCount <= 3);
      if (reviewCount === 3)
        assert.match(request.prompt, /as requested by the Arbiter:\nR2/u);
      const {
        validationChange: _,
        finalizationFindingIds: __,
        validationEvidence: ___,
        ...review
      } = reviewCount === 3
        ? reviewProductDecision()
        : reviewFindings(`R${reviewCount}`);
      Object.assign(response.structured.result ?? response.structured, review);
    }
    return response;
  };
  const lost = Object.assign(new Error("Lost clarification acknowledgement."), {
    code: "ERR_RUN_REVISION_CHANGED",
  });
  const open = (runStore) =>
    runnerFor(fixture, { codex: adapter }, { configuration, git, runStore });
  const interruptAfter = (kind) =>
    open({
      ...store,
      async transitionRun(lease, patch, options) {
        const next = await store.transitionRun(lease, patch, options);
        if (
          options?.activity?.phase === "clarification" &&
          options.activity.kind === kind
        )
          throw lost;
        return next;
      },
    });
  const { run: created } = await open().create({
    pipelineId: "plan-execution",
    projectPath: fixture.projectPath,
    taskPath: fixture.taskPath,
  });
  const { runId } = created;
  const { run: paused } = await open().resume({ runId });
  const { run: saved } = await open().status(runId);
  assert.deepEqual(saved, paused);
  assert.equal(saved.pause.reason, "product_decision_required");
  assert.deepEqual(saved.pipelineState.reviewReconsideration, ["R2"]);
  const assessment = saved.pipelineState.commitSizeAssessment;
  assert.equal(assessment.lineages[0].attempts[0].result.decision, "ATOMIC");
  assert.deepEqual(saved.pipelineState.effectivePlanRevisions.revisions, []);
  const [change] = saved.pipelineState.replacementExecution.inputChanges;
  assert.equal(change.checkpoint, "REVIEW");
  assert.equal(change.after, null);

  const input = {
    runId,
    requestId: saved.pause.inputRequest.id,
    expectedRevision: saved.revision,
    answers: [{ questionId: "decision", answer: "Use behavior A." }],
  };
  const responder = open();
  const { responseHash } = await responder.previewInput(input);
  const { run: submitted } = await responder.submitInput({
    ...input,
    responseHash,
  });
  assert.equal(submitted.pause.inputResponse.transcriptHash, responseHash);
  await assert.rejects(
    interruptAfter("accepted").resume({ runId }),
    (error) => error === lost,
  );

  const cold = open();
  const { run: consumed } = await cold.status(runId);
  assert.equal(consumed.pipelineState.workflowState, "IMPLEMENT");
  assert.equal(consumed.pipelineState.compatibilityCheckRequired, true);
  assert.equal(consumed.pipelineState.clarificationFrozen, false);
  assert.equal(consumed.pipelineState.pendingEdit, null);
  assert.equal(consumed.pause, null);
  assert.equal(consumed.hashes.executionClarifications, responseHash);
  assert.deepEqual(consumed.pipelineState.reviewReconsideration, []);
  assert.deepEqual(
    consumed.pipelineState.replacementExecution.findingAccounting,
    [],
  );
  assert.deepEqual(consumed.pipelineState.commitSizeAssessment, assessment);
  assert.deepEqual(consumed.counters, saved.counters);
  for (const field of [
    "previousFindings",
    "stagnationDirection",
    "disputeHistory",
    "correctionHistory",
    "additionalFixRounds",
  ])
    assert.deepEqual(consumed.pipelineState[field], saved.pipelineState[field]);
  const [acceptedChange] =
    consumed.pipelineState.replacementExecution.inputChanges;
  assert.deepEqual(acceptedChange, { ...change, after: acceptedChange.after });
  assert.match(acceptedChange.after, /^[a-f0-9]{64}$/u);
  assert.equal(compatibilityTurns, 0);
  const history = await store.loadRunHistory(runId);
  const previous = history.events.at(-2).state;
  assert.deepEqual(
    previous.pipelineState.pendingEdit,
    submitted.pipelineState.pendingEdit,
  );
  assert.deepEqual(previous.pause, submitted.pause);
  assert.equal(
    previous.hashes.executionClarifications,
    saved.hashes.executionClarifications,
  );
  assert.equal(history.events.at(-1).activity.kind, "accepted");

  const directory = await store.getRunDirectory(runId);
  const paths = [
    join(directory, "state.json"),
    join(directory, "events.jsonl"),
    consumed.pipelineState.clarificationPath,
  ];
  const readBytes = () => Promise.all(paths.map((path) => readFile(path)));
  const bytes = await readBytes();
  assert.equal(transcriptHash(bytes[2]), responseHash);
  await assert.rejects(
    cold.submitInput({
      ...input,
      responseHash,
      expectedRevision: consumed.revision,
    }),
    { code: "ERR_STALE_INPUT_REQUEST" },
  );
  assert.deepEqual(await readBytes(), bytes);

  const before = await git.snapshot({ projectPath: fixture.projectPath });
  await assert.rejects(
    interruptAfter("compatible").resume({ runId }),
    (error) => error === lost,
  );
  const { run: frozen } = await open().status(runId);
  assert.equal(compatibilityTurns, 1);
  assert.equal(frozen.pipelineState.workflowState, "IMPLEMENT");
  assert.equal(frozen.pipelineState.compatibilityCheckRequired, false);
  assert.equal(frozen.pipelineState.clarificationFrozen, true);
  assert.equal(frozen.hashes.executionClarifications, responseHash);
  assert.deepEqual(await readFile(paths[2]), bytes[2]);
  assert.deepEqual(
    await git.snapshot({ projectPath: fixture.projectPath }),
    before,
  );
  await store.requestOperatorStop({
    runId,
    kind: "cancel_requested",
    expectedRevision: frozen.revision,
    idempotencyKey: "cancel-after-unowned-reconsideration",
  });
  const { run: canceled } = await open().resume({ runId, action: null });
  const reopened = createRunStore({ stateRoot: fixture.stateRoot });
  const reloaded = await reopened.loadRun(runId);
  assert.deepEqual(reloaded, canceled);
  assert.equal(reloaded.pipelineState.workflowState, "CANCELED");
  assert.equal(reloaded.pause.reason, "operator_canceled");
  assert.equal(reloaded.pause.operatorResume.workflowState, "IMPLEMENT");
  assert.equal(reloaded.stopRequest.reconciledRevision, reloaded.revision);
  assert.deepEqual(reloaded.hashes, frozen.hashes);
  const state = normalizeExecutionState(reloaded.pipelineState);
  assert.equal(state.stagnationArbitrationUsed, true);
  assert.equal(state.stagnationDirection.direction, "RECONSIDER_FINDINGS");
  assert.deepEqual(
    state.stagnationDirection,
    frozen.pipelineState.stagnationDirection,
  );
  assert.deepEqual(state.reviewReconsideration, []);
  assert.equal(compatibilityTurns, 1);
  assert.deepEqual(await readFile(paths[2]), bytes[2]);
  assert.deepEqual(
    await git.snapshot({ projectPath: fixture.projectPath }),
    before,
  );
});

test("execution stagnation-output pause retries its spent correction from a fresh Runner", async (t) => {
  const rationale = "Synthetic single-line rationale.";
  for (const retry of ["product decision", "rejected retry"])
    await t.test(retry, async (t) => {
      const f = await executionStagnationEffects(t, [
        executionStagnationRejected(),
        {
          ...executionStagnation("CONTINUE_FIXES"),
          rationale: "Synthetic-tab-marker first.\tSecond part.",
        },
        retry === "product decision"
          ? { ...executionStagnationDecision(), rationale }
          : executionStagnationRejected(),
      ]);
      const { runId } = f.paused;

      assert.deepEqual(f.paused.pause, {
        reason: "arbitration_output_invalid",
        code: "ERR_INVALID_PLAN_EXECUTION_OUTPUT",
        resumeState: "RESOLVE_FINDINGS",
      });
      assert.equal(f.invocations.length, 2);
      assert.ok(f.invocations[1].prompt.includes(STAGNATION_TEXT_RULE));
      assert.ok(
        f.invocations[1].prompt.includes(
          "Latest Runner-validated rejection: findingIds (nonempty-for-reconsider-findings).",
        ),
      );
      assert.deepEqual(await f.repository(), f.before);
      assert.equal(
        await readFile(join(f.fixture.projectPath, "feature.js"), "utf8"),
        "export const value = 1;\n",
      );
      const control = createMcpControlPlane({
        runner: f.open(),
        runStore: f.store,
      });
      const status = await control.runStatus({ runId });
      assert.equal(
        status.pause.explanation,
        "The bounded automatic stagnation-Arbiter correction remains invalid. Resume retries the same read-only correction; the candidate, findings and budgets are preserved.",
      );
      assert.deepEqual(
        status.pause.evidence,
        ACTIVE_STAGNATION_OUTPUT_EVIDENCE,
      );
      assert.deepEqual(status.pause.nextActions, [
        { type: "resume", action: null },
      ]);
      assert.ok(!JSON.stringify(status.pause).includes("Synthetic-tab-marker"));
      await assert.rejects(
        f.open().resume({
          runId,
          action: { type: "extra-fix-rounds", amount: 1 },
        }),
        /Stagnation arbitration retry is not applicable/u,
      );
      const snapshot = () =>
        createGitService().snapshot({ projectPath: f.fixture.projectPath });
      const beforeResume = await snapshot();

      const { run: resumed } = await f.open().resume({ runId });

      assert.equal(resumed.runId, runId);
      assert.equal(f.invocations.length, 3);
      assert.match(
        f.invocations[2].prompt,
        /Correction diagnostic batch:[\s\S]*stagnation-semantic-contract/u,
      );
      // The cold retry relies on the static rule, not an old rejection.
      assert.ok(f.invocations[2].prompt.includes(STAGNATION_TEXT_RULE));
      assert.ok(
        !f.invocations[2].prompt.includes("Latest Runner-validated rejection"),
      );
      for (const { prompt } of f.invocations)
        assert.ok(!prompt.includes("Synthetic-tab-marker"));
      assert.deepEqual(await snapshot(), beforeResume);
      assert.deepEqual(await f.repository(), f.before);
      assert.equal(
        await readFile(join(f.fixture.projectPath, "feature.js"), "utf8"),
        "export const value = 1;\n",
      );
      if (retry === "product decision") {
        assert.equal(resumed.pause.reason, "product_decision_required");
        assert.equal(resumed.pipelineState.pendingBootstrapCorrection, null);
        assert.deepEqual(
          resumed.pipelineState.workReports
            .filter(({ phase }) => phase === "ARBITRATE_STAGNATION")
            .map(({ arbitration }) => arbitration),
          [{ direction: "PRODUCT_DECISION_REQUIRED", rationale }],
        );
      } else {
        assert.deepEqual(resumed.pause, f.paused.pause);
        assert.deepEqual(
          resumed.pipelineState.pendingBootstrapCorrection,
          f.paused.pipelineState.pendingBootstrapCorrection,
        );
      }
      // Bind each published rejection to the revision that saved its pause.
      const { events } = await f.store.loadRunHistory(runId);
      const pauseRevision = (after, through) =>
        events.find(
          ({ revision, state }, index) =>
            revision > after &&
            revision <= through &&
            state.pause?.reason === "arbitration_output_invalid" &&
            events[index - 1]?.state.pause === null,
        ).revision;
      for (const [revision, rejection] of [
        [
          pauseRevision(0, f.paused.revision),
          "rationale (single-line-without-control-characters)",
        ],
        ...(retry === "rejected retry"
          ? [
              [
                pauseRevision(f.paused.revision, resumed.revision),
                "findingIds (nonempty-for-reconsider-findings)",
              ],
            ]
          : []),
      ]) {
        const { activities } = await control.runActivity({
          runId,
          cursor: revision - 1,
          limit: 1,
        });
        assert.equal(activities.length, 1);
        const [entry] = activities;
        assert.equal(entry.revision, revision);
        assert.deepEqual(
          [entry.actor, entry.phase, entry.kind],
          ["runner", "resolution", "paused"],
        );
        assert.equal(
          entry.message,
          `Plan execution paused: arbitration_output_invalid. Latest Arbiter rejection: ${rejection}.`,
        );
        assert.doesNotMatch(entry.message, /stagnation-semantic-contract/u);
      }
      for (let cursor = 0, more = true; more;) {
        const page = await control.runActivity({ runId, cursor, limit: 100 });
        for (const { message } of page.activities)
          assert.ok(!message.includes("Synthetic-tab-marker"));
        more = page.activities.length === 100;
        cursor = page.cursor;
      }
      assert.deepEqual(
        resumed.pipelineState.bootstrapCorrections,
        f.paused.pipelineState.bootstrapCorrections,
      );
    });
});

test("a lost execution stagnation resume acknowledgement continues durably", async (t) => {
  const f = await executionStagnationEffects(t, [
    executionStagnationRejected(),
    executionStagnationRejected(),
    executionStagnationDecision(),
  ]);
  const { runId } = f.paused;
  const lost = Object.assign(new Error("Lost resume acknowledgement."), {
    code: "ERR_TEST_LOST_ACKNOWLEDGEMENT",
  });
  let acknowledged = false;
  const interrupted = {
    ...f.store,
    async transitionRun(lease, patch, options) {
      const result = await f.store.transitionRun(lease, patch, options);
      if (
        !acknowledged &&
        patch.pause === null &&
        patch.pipelineState?.workflowState === "RESOLVE_FINDINGS"
      ) {
        acknowledged = true;
        throw lost;
      }
      return result;
    },
  };

  await assert.rejects(
    f.open(interrupted).resume({ runId }),
    (cause) => cause === lost,
  );

  const durable = await f.store.loadRun(runId);
  assert.equal(durable.pipelineState.workflowState, "RESOLVE_FINDINGS");
  assert.equal(durable.pause, null);
  assert.deepEqual(
    durable.pipelineState.pendingBootstrapCorrection,
    f.paused.pipelineState.pendingBootstrapCorrection,
  );
  assert.deepEqual(
    durable.pipelineState.bootstrapCorrections,
    f.paused.pipelineState.bootstrapCorrections,
  );
  assert.equal(f.invocations.length, 2);

  const { run: resumed } = await f.open().resume({ runId });

  assert.equal(f.invocations.length, 3);
  assert.match(
    f.invocations[2].prompt,
    /Correction diagnostic batch:[\s\S]*stagnation-semantic-contract/u,
  );
  assert.equal(resumed.pause.reason, "product_decision_required");
  assert.deepEqual(await f.repository(), f.before);
});
