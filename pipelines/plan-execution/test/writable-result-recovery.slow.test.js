import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  attachOutputExhaustion,
  outputExhaustion,
} from "../../../test/support/output-exhaustion.js";
import { createClarificationService } from "../../../src/clarifications/index.js";
import { planExecutionPipeline } from "../src/index.js";
import {
  IMPLEMENTATION_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  FINDING_RECOVERY_SCHEMA,
} from "../src/schemas.js";
import {
  createFixture,
  finalizationPassed,
  implementationCompleted,
  implementationProductDecision,
  malformed,
  resolution,
  resultCalls,
  reviewApproved,
  reviewFindings,
} from "./support/index.js";

for (const [phase, restatement, boundary] of [
  ["IMPLEMENT", false, "intent"],
  ["IMPLEMENT", true, "append-reserved"],
  ["IMPLEMENT", true, "appended"],
  ["RESOLVE_FINDINGS", false, "before-suspension"],
  ["RESOLVE_FINDINGS", true, "suspended"],
]) {
  test(`${phase} product decision survives ${boundary} interruption without writable replay`, async (t) => {
    const schema =
      phase === "IMPLEMENT" ? IMPLEMENTATION_SCHEMA : FINDING_RESOLUTION_SCHEMA;
    const product = implementationProductDecision();
    const { summary: _summary, ...decisionFields } = product;
    const reported =
      phase === "IMPLEMENT" ? product : { ...decisionFields, decisions: [] };
    const invalid =
      phase === "IMPLEMENT"
        ? malformed()
        : {
            ...resolution({ id: "R1", decision: "FIX" }),
            reason: "PRIVATE_REJECTED_VALUE",
          };
    const interruption = new Error("Decision settlement response interrupted");
    let stopped = false;
    const fixture = await createFixture(t, {
      workWorker: [
        ...(phase === "IMPLEMENT" ? [] : [implementationCompleted()]),
        ...(restatement ? [invalid] : []),
        reported,
      ],
      workReviewer: phase === "IMPLEMENT" ? [] : [reviewFindings("R1")],
      async onRoleRun(_role, request) {
        if (request.schema === schema && request.access === "workspace-write")
          await writeFile(
            join(request.cwd, "candidate.txt"),
            "preserved candidate\n",
          );
      },
      onTransition(run) {
        const pending = run.pipelineState.writableResult?.productDecision;
        const reached =
          boundary === "intent"
            ? pending?.resultHash === null
            : boundary === "append-reserved"
              ? pending?.resultHash != null
              : boundary === "suspended" &&
                run.pause?.reason === "product_decision_required";
        if (!stopped && reached) {
          stopped = true;
          throw interruption;
        }
      },
    });
    // The real confined service proves journaled append replay against actual
    // bytes; the remaining cases use its existing lightweight capability fixture.
    const clarifications =
      boundary === "appended"
        ? createClarificationService({ interactive: false })
        : fixture.runtime.clarifications;
    fixture.runtime.clarifications = {
      ...clarifications,
      async appendProductDecision(options) {
        const result = await clarifications.appendProductDecision(options);
        if (!stopped && boundary === "appended") {
          stopped = true;
          throw interruption;
        }
        return result;
      },
      async prepareEdit(options) {
        if (
          !stopped &&
          boundary === "before-suspension" &&
          options.action === "product-decision"
        ) {
          stopped = true;
          throw interruption;
        }
        return clarifications.prepareEdit(options);
      },
    };
    await assert.rejects(fixture.run(), (cause) => cause === interruption);
    assert.ok(stopped);
    const saved = fixture.currentRun;
    if (boundary === "suspended") {
      assert.equal(saved.pipelineState.writableResult, null);
      assert.equal(
        saved.pause.inputRequest.questions[0].question,
        product.question,
      );
    } else {
      assert.equal(
        saved.pipelineState.writableResult.productDecision.decision.question,
        product.question,
      );
      assert.equal(
        saved.pipelineState.writableResult.attempts,
        restatement ? 1 : 0,
      );
      assert.equal(saved.counters.productDecisions, 0);
    }
    if (boundary === "intent") {
      for (const mutate of [
        (intent) => {
          intent.number += 1;
        },
        (intent) => {
          intent.expectedHash = "0".repeat(64);
        },
        (intent) => {
          intent.resultHash = intent.expectedHash;
        },
        (intent) => {
          intent.decision.evidence = [];
        },
        (intent) => {
          intent.decision.response = "PRIVATE_REJECTED_VALUE";
        },
      ]) {
        const rejected = structuredClone(saved);
        mutate(rejected.pipelineState.writableResult.productDecision);
        assert.throws(
          () => planExecutionPipeline.workflow.validateRun(rejected),
          { code: "ERR_INVALID_PLAN_EXECUTION_STATE" },
        );
      }
    }
    const calls = fixture.calls.worker.length;
    const fingerprint =
      saved.pipelineState.repositoryBaseline.contentFingerprint;
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "product_decision_required");
    assert.equal(paused.pipelineState.writableResult, null);
    assert.equal(paused.pipelineState.pendingEdit.action, "product-decision");
    assert.equal(
      paused.pause.inputRequest.questions[0].question,
      product.question,
    );
    assert.equal(paused.counters.productDecisions, 1);
    assert.equal(paused.counters.fixRounds, phase === "IMPLEMENT" ? 0 : 1);
    assert.equal(
      paused.pipelineState.repositoryBaseline.contentFingerprint,
      fingerprint,
    );
    assert.equal(fixture.calls.worker.length, calls);
    assert.deepEqual(paused.pipelineState.completedCommits, []);
    assert.equal(
      await readFile(join(fixture.projectPath, "candidate.txt"), "utf8"),
      "preserved candidate\n",
    );
    const transcript = await fixture.runtime.clarifications.inspectTranscript({
      artifactRoot: paused.pipelineState.repositoryBaseline.projectPath,
      transcriptPath: paused.pipelineState.clarificationPath,
    });
    assert.equal(transcript.content.split(product.question).length - 1, 1);
    assert.equal(transcript.hash, paused.hashes.executionClarifications);
    assert.doesNotMatch(
      JSON.stringify(fixture.transitions),
      /PRIVATE_REJECTED_VALUE/u,
    );
  });
}

for (const phase of ["IMPLEMENT", "RESOLVE_FINDINGS"]) {
  test(`${phase} restatement output exhaustion preserves its consumed read-only checkpoint`, async (t) => {
    const schema =
      phase === "IMPLEMENT" ? IMPLEMENTATION_SCHEMA : FINDING_RESOLUTION_SCHEMA;
    const valid =
      phase === "IMPLEMENT"
        ? implementationCompleted()
        : resolution({ id: "R1", decision: "FIX" });
    const invalid = { ...valid, reason: "PRIVATE_REJECTED_VALUE" };
    let exhausted = false;
    let publicationInterrupted = false;
    let resumeInterrupted = false;
    let activeRestatement;
    let retryCheckpoint;
    const fixture = await createFixture(t, {
      workWorker: [
        ...(phase === "IMPLEMENT" ? [] : [implementationCompleted()]),
        invalid,
        valid,
        finalizationPassed(),
      ],
      workReviewer:
        phase === "IMPLEMENT"
          ? [reviewApproved()]
          : [reviewFindings("R1"), reviewApproved()],
      async onRoleRun(_role, request) {
        if (
          request.schema !== schema &&
          !(
            schema === FINDING_RESOLUTION_SCHEMA &&
            request.schema === FINDING_RECOVERY_SCHEMA
          )
        )
          return;
        if (request.access === "workspace-write")
          await writeFile(
            join(request.cwd, "candidate.txt"),
            "preserved candidate\n",
          );
        else if (!exhausted) {
          if (phase === "RESOLVE_FINDINGS" && request.access === "read-only")
            activeRestatement = fixture.currentRun;
          exhausted = true;
          throw outputExhaustion();
        } else {
          retryCheckpoint = fixture.currentRun.pipelineState.writableResult;
        }
      },
      onTransition(run) {
        if (
          phase === "IMPLEMENT" &&
          run.pause?.reason === "output_exhausted" &&
          !publicationInterrupted
        ) {
          publicationInterrupted = true;
          throw new Error("Exhaustion publication response interrupted");
        }
        if (
          phase === "RESOLVE_FINDINGS" &&
          run.pipelineState.writableResult?.stage === "retry-ready" &&
          !resumeInterrupted
        ) {
          resumeInterrupted = true;
          throw Object.assign(
            new Error("Resume publication response interrupted"),
            {
              code: "ERR_RUN_REVISION_CHANGED",
            },
          );
        }
      },
    });
    attachOutputExhaustion(fixture);
    if (phase === "IMPLEMENT")
      await assert.rejects(
        fixture.run(),
        /Exhaustion publication response interrupted/u,
      );
    else await fixture.run();
    const saved = fixture.currentRun;
    assert.equal(saved.pause.reason, "output_exhausted");
    assert.equal(saved.pause.resumeState, phase);
    assert.equal(saved.pause.checkpoint, "writable-result:read-only:commit:1");
    assert.equal(saved.pause.role, "worker");
    assert.equal(saved.activeTurn, null);
    assert.equal(saved.pipelineState.writableResult.attempts, 1);
    assert.equal(saved.pipelineState.writableResult.additionalAttempts, 0);
    assert.doesNotThrow(() =>
      planExecutionPipeline.workflow.validateRun(saved),
    );
    for (const mutate of [
      (run) => {
        run.pause.role = "reviewer";
      },
      (run) => {
        run.pause.resumeState =
          phase === "IMPLEMENT" ? "RESOLVE_FINDINGS" : "IMPLEMENT";
      },
      (run) => {
        run.pause.checkpoint = "writable-result:read-only:commit:2";
      },
      (run) => {
        run.pause.checkpoint = "writable-result:workspace-write:commit:1";
      },
      (run) => {
        run.pause.checkpoint = `${phase.toLowerCase().replaceAll("_", "-")}:read-only:commit:1`;
      },
      (run) => {
        run.pipelineState.writableResult.attempts = 0;
      },
      (run) => {
        run.pipelineState.writableResult = null;
      },
    ]) {
      const rejected = structuredClone(saved);
      mutate(rejected);
      assert.throws(
        () => planExecutionPipeline.workflow.validateRun(rejected),
        { code: "ERR_INVALID_PLAN_EXECUTION_STATE" },
      );
    }
    if (phase === "RESOLVE_FINDINGS") {
      assert.ok(activeRestatement);
      assert.doesNotThrow(() =>
        planExecutionPipeline.workflow.validateRun(activeRestatement),
      );
      assert.equal(activeRestatement.pause, null);
      assert.deepEqual(activeRestatement.activeTurn, {
        role: "worker",
        phase: "writable-result",
      });
      assert.equal(activeRestatement.pipelineState.workflowState, phase);
      assert.equal(activeRestatement.pipelineState.pendingCommit, null);
      assert.equal(activeRestatement.pipelineState.pendingEdit, null);
      assert.equal(
        activeRestatement.pipelineState.pendingClarificationAppend,
        null,
      );
      assert.equal(
        activeRestatement.pipelineState.writableResult.stage,
        "correcting",
      );
      assert.equal(
        planExecutionPipeline.quiescentCheckpoint(activeRestatement),
        false,
      );
      await assert.rejects(
        fixture.run(),
        /Resume publication response interrupted/u,
      );
      assert.equal(retryCheckpoint, undefined);
      assert.equal(fixture.currentRun.activeTurn, null);
    }
    const done = await fixture.run();
    assert.equal(retryCheckpoint.attempts, 1);
    assert.equal(retryCheckpoint.additionalAttempts, 0);
    assert.equal(
      retryCheckpoint.candidateFingerprint,
      saved.pipelineState.writableResult.candidateFingerprint,
    );
    assert.equal(done.pipelineState.workflowState, "DONE");
    assert.equal(done.counters.fixRounds, phase === "IMPLEMENT" ? 0 : 1);
    assert.equal(done.pipelineState.completedCommits.length, 1);
    assert.deepEqual(
      resultCalls(fixture, schema).map(({ access }) => access),
      ["workspace-write", "read-only", "read-only"],
    );
    assert.equal(
      await readFile(join(fixture.projectPath, "candidate.txt"), "utf8"),
      "preserved candidate\n",
    );
  });
}

for (const boundary of ["invoking", "ready", "correcting", "accepted"]) {
  test(`interruption at ${boundary} neither replays a writable turn nor renews correction accounting`, async (t) => {
    let interrupted = false;
    let observedWritable = false;
    const fixture = await createFixture(t, {
      workWorker: [
        malformed(),
        implementationCompleted(),
        finalizationPassed(),
      ],
      onTransition(run, patch) {
        const stage = run.pipelineState.writableResult?.stage;
        const matches =
          boundary === "accepted"
            ? observedWritable &&
              run.pipelineState.writableResult === null &&
              run.pipelineState.workflowState === "REVIEW"
            : stage === boundary;
        if (stage !== undefined) observedWritable = true;
        if (matches && !interrupted) {
          interrupted = true;
          throw Object.assign(new Error("Publication response interrupted"), {
            code: "ERR_RUN_REVISION_CHANGED",
          });
        }
      },
    });
    if (boundary === "invoking") {
      // startAgentTurn owns this boundary rather than ordinary transitions.
      const start = fixture.runtime.startAgentTurn.bind(fixture.runtime);
      fixture.runtime.startAgentTurn = async (...args) => {
        const run = await start(...args);
        if (
          !interrupted &&
          run.pipelineState.writableResult?.stage === "invoking"
        ) {
          interrupted = true;
          await writeFile(
            join(fixture.projectPath, "partial.txt"),
            "partial work\n",
          );
          throw Object.assign(new Error("Turn response interrupted"), {
            code: "ERR_RUN_REVISION_CHANGED",
          });
        }
        return run;
      };
      // The interrupted native turn yielded no output; restatement supplies
      // the first queued response, then the explicitly authorized replacement.
    }
    await assert.rejects(fixture.run(), { code: "ERR_RUN_REVISION_CHANGED" });
    assert.ok(interrupted);
    let resumed = await fixture.run();
    if (boundary === "correcting") {
      assert.equal(resumed.pause.reason, "writable_output_invalid");
      assert.equal(resumed.pipelineState.writableResult.attempts, 1);
      resumed = await fixture.run();
    } else if (
      boundary === "invoking" &&
      resumed.pause?.reason === "writable_output_invalid"
    ) {
      resumed = await fixture.run();
    }
    assert.equal(resumed.pipelineState.workflowState, "DONE");
    assert.ok(
      resultCalls(fixture).filter(({ access }) => access === "workspace-write")
        .length <= 1,
    );
    assert.equal(resumed.pipelineState.completedCommits.length, 1);
    assert.equal(
      fixture.calls.worker.filter(({ access }) => access === "local-commit")
        .length,
      1,
    );
  });
}

test("lost session publication preserves the retired writable checkpoint for restatement", async (t) => {
  const interrupted = new Error("Session publication response interrupted");
  const fixture = await createFixture(t, {
    workWorker: [malformed(), implementationCompleted(), finalizationPassed()],
  });
  const record = fixture.runtime.recordChildSession.bind(fixture.runtime);
  let stopped = false;
  fixture.runtime.recordChildSession = async (...args) => {
    const run = await record(...args);
    if (!stopped && run.pipelineState.writableResult?.stage === "ready") {
      stopped = true;
      throw interrupted;
    }
    return run;
  };
  await assert.rejects(fixture.run(), (cause) => cause === interrupted);
  assert.equal(fixture.currentRun.pipelineState.workflowState, "IMPLEMENT");
  assert.equal(fixture.currentRun.pipelineState.writableResult.stage, "ready");
  assert.equal(fixture.currentRun.activeTurn, null);
  const done = await fixture.run();
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.deepEqual(
    resultCalls(fixture).map(({ access }) => access),
    ["workspace-write", "read-only"],
  );
});
