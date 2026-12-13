import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { initPipeline } from "@agent-runner/init";
import {
  ClarificationError,
  createClarificationService,
} from "../src/clarifications/index.js";
import { main } from "../src/index.js";
import { createMcpControlPlane } from "../src/mcp/index.js";
import { createRunner } from "../src/runner/index.js";
import { createRunStore } from "../src/state/index.js";
import { WorkspaceSafetyError } from "../src/workspace/index.js";
import {
  hash,
  initFixture as fixture,
  materialDecision,
  assertInspectionStop,
} from "./support/runner-init.js";

test("init resumes exact question publication before append, after replacement and before editor authorization", async (t) => {
  for (const checkpoint of [
    "before-append",
    "after-replacement",
    "before-editor",
  ])
    await t.test(checkpoint, async (t) => {
      const service = createClarificationService({ interactive: false });
      let interrupted = false;
      let asked = false;
      const f = await fixture(t, "external", "lazy", {
        transformResult(result) {
          if (!asked && result.status === "READY") {
            asked = true;
            return {
              status: "QUESTIONS",
              questions: [
                {
                  question: "Which checks define acceptance?",
                  whyItMatters: "The setup must preserve the agreed checks.",
                },
              ],
              reason: "",
            };
          }
          return result;
        },
        clarificationService: service,
        clarificationHooks: {
          async appendQuestionRound(request) {
            if (checkpoint === "before-append" && !interrupted) {
              interrupted = true;
              throw new Error("Interrupted question publication");
            }
            const appended = await service.appendQuestionRound(request);
            if (checkpoint === "after-replacement" && !interrupted) {
              interrupted = true;
              throw new ClarificationError("Interrupted question publication", {
                code: "ERR_CLARIFICATION_WRITE",
              });
            }
            return appended;
          },
          async prepareEdit(request) {
            if (checkpoint === "before-editor" && !interrupted) {
              interrupted = true;
              throw new Error("Interrupted question publication");
            }
            return service.prepareEdit(request);
          },
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
      });
      await assert.rejects(
        f.runner.resume({ runId: run.runId }),
        /Interrupted question publication/u,
      );
      const calls = f.calls.length;
      const waiting = await f.runner.resume({ runId: run.runId });
      assert.ok(waiting.run.pipelineState.pendingEdit);
      assert.equal(f.calls.length, calls);
      const path = waiting.run.pipelineState.pendingEdit.transcriptPath;
      assert.equal(
        (await fs.readFile(path, "utf8")).split("## Round 1").length,
        2,
      );
      const submitted = await answer(f, waiting.run, "Preserve node --test.");
      assert.equal(
        (await f.runner.resume({ runId: submitted.runId })).run.pipelineState
          .workflowState,
        "DONE",
      );
      assert.equal(
        (await fs.readFile(path, "utf8")).split("## Round 1").length,
        2,
      );
    });
});

async function answer(f, run, text) {
  const request = {
    runId: run.runId,
    requestId: run.pause.inputRequest.id,
    expectedRevision: run.revision,
    answers: run.pause.inputRequest.questions.map(({ id }) => ({
      questionId: id,
      answer: text,
    })),
  };
  const preview = await f.runner.previewInput(request);
  return (
    await f.runner.submitInput({
      ...request,
      responseHash: preview.responseHash,
    })
  ).run;
}

test("init product decisions survive append interruption and renew complete gates without changing frozen selections", async (t) => {
  for (const phase of ["proposal", "terminal"])
    await t.test(phase, async (t) => {
      const service = createClarificationService({ interactive: false });
      let requested = false;
      let interrupted = false;
      const f = await fixture(t, "external", "combined", {
        transformResult(result, request) {
          if (
            !requested &&
            (phase === "proposal"
              ? result.status === "PROPOSAL"
              : request.prompt.includes("Distinct terminal confirmation:"))
          ) {
            requested = true;
            return {
              status: "PRODUCT_DECISION_REQUIRED",
              ...materialDecision,
              ...(phase === "proposal"
                ? { summary: "", checks: [], resources: [] }
                : { proposalHash: "", findings: [] }),
            };
          }
          return result;
        },
        clarificationService: service,
        clarificationHooks: {
          async appendProductDecision(request) {
            const appended = await service.appendProductDecision(request);
            if (!interrupted) {
              interrupted = true;
              throw new ClarificationError("Interrupted decision append", {
                code: "ERR_CLARIFICATION_WRITE",
              });
            }
            return appended;
          },
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
      });
      await assert.rejects(
        f.runner.resume({ runId: run.runId }),
        /Interrupted decision append/u,
      );
      const saved = await f.runStore.loadRun(run.runId);
      const waiting = (await f.runner.resume({ runId: run.runId })).run;
      assert.equal(waiting.pause.reason, "product_decision_required");
      assert.equal(waiting.pause.inputRequest.kind, "product-decision");
      assert.deepEqual(
        waiting.pipelineState.selection,
        saved.pipelineState.selection,
      );
      assert.equal(waiting.pipelineState.productDecisions, 1);
      assert.equal(waiting.pipelineState.revisionRounds, 0);
      const path = waiting.pipelineState.pendingEdit.transcriptPath;
      const unchanged = (await f.runner.resume({ runId: run.runId })).run;
      assert.ok(unchanged.pipelineState.pendingEdit);
      assert.equal(
        (await fs.readFile(path, "utf8")).split("## Product Decision 1").length,
        2,
      );
      const answered = await answer(
        f,
        unchanged,
        "Retain the existing check.\nplacement: integrated",
      );
      const calls = f.calls.length;
      const result = await f.runner.resume({ runId: answered.runId });
      assert.equal(result.run.pipelineState.workflowState, "DONE");
      assert.equal(result.run.pipelineState.selection.placement, "external");
      assert.equal(f.calls.length, calls + 5);
      assert.equal(result.run.pipelineState.productDecisions, 1);
      assert.equal(result.run.pipelineState.revisionRounds, 0);
      assert.equal(result.run.pipelineState.pendingEdit, null);
    });
});

test("init exposes concrete blocking and exhausted findings through CLI and MCP status", async (t) => {
  for (const outcome of ["blocked", "revision-limit"])
    await t.test(outcome, async (t) => {
      const explanation =
        "The required acceptance check is missing from the inspected setup.";
      let rejectRecovery = false;
      const f = await fixture(t, "external", "combined", {
        maxRevisionRounds: 1,
        async beforeInspect() {
          if (rejectRecovery)
            throw new WorkspaceSafetyError("Private rejected evidence", {
              code: "ERR_WORKSPACE_INSPECTION",
              cause: Object.assign(new Error(), { code: "EMFILE" }),
            });
        },
        transformResult(result) {
          if (outcome === "blocked" && result.status === "READY")
            return { status: "BLOCKED", questions: [], reason: explanation };
          return result.status === "CLEAN"
            ? { ...result, status: "FINDINGS", findings: [explanation] }
            : result;
        },
      });
      const result = await f.start();
      assert.equal(
        result.run.pause.reason,
        outcome === "blocked" ? "setup_blocked" : "revision_limit",
      );
      const control = createMcpControlPlane({
        runner: f.runner,
        runStore: f.runStore,
      });
      const status = await control.runStatus({ runId: result.run.runId });
      assert.equal(status.findings[0].summary, explanation);
      assert.deepEqual(status.pause.evidence, [explanation]);
      assert.notEqual(
        status.pause.explanation,
        "Init is paused at its saved setup checkpoint.",
      );
      let output = "";
      assert.equal(
        await main(["status", "--run", result.run.runId], {
          runner: f.runner,
          stdout: {
            write: (text) => {
              output += text;
            },
          },
          stderr: { write: assert.fail },
        }),
        0,
      );
      assert.ok(output.includes(explanation));
      const calls = f.calls.length;
      assert.deepEqual(status.pause.nextActions, []);
      rejectRecovery = true;
      await assert.rejects(f.runner.resume({ runId: result.run.runId }), {
        code: "ERR_WORKSPACE_INSPECTION",
      });
      const reloaded = await createRunStore({
        stateRoot: join(f.root, "state"),
      }).loadRun(result.run.runId);
      initPipeline.workflow.validateRun(reloaded);
      assert.deepEqual(reloaded.pause, result.run.pause);
      assert.deepEqual(reloaded.pipelineState, result.run.pipelineState);
      assert.deepEqual(
        (await control.runStatus({ runId: reloaded.runId })).pause,
        status.pause,
      );
      rejectRecovery = false;
      await assert.rejects(f.runner.resume({ runId: reloaded.runId }), {
        code: "ERR_INAPPLICABLE_RESUME_ACTION",
      });
      assert.equal(f.calls.length, calls);
    });
});

test("placement-conflict clarification exhaustion rejects null resume before any further setup work", async (t) => {
  let probes = 0;
  let asked = 0;
  let rejectRecovery = false;
  const f = await fixture(t, "external", "lazy", {
    probeVersion() {
      probes += 1;
      return "fixture";
    },
    async beforeInspect() {
      if (rejectRecovery)
        throw new WorkspaceSafetyError("Private rejected evidence", {
          code: "ERR_WORKSPACE_INSPECTION",
          cause: Object.assign(new Error(), { code: "EMFILE" }),
        });
    },
    transformResult(result) {
      if (result.status !== "READY" || asked === 3) return result;
      asked += 1;
      return {
        status: "QUESTIONS",
        questions: [
          {
            question: "Which checks define acceptance?",
            whyItMatters: "The setup must preserve the agreed checks.",
          },
        ],
        reason: "",
      };
    },
  });
  let { run } = await f.start();
  for (let round = 1; round < 3; round += 1) {
    const answered = await answer(f, run, "Preserve node --test.");
    ({ run } = await f.runner.resume({ runId: answered.runId }));
  }
  assert.equal(run.pipelineState.clarificationRounds, 3);
  assert.equal(run.pause.reason, "clarification_required");
  const transcriptPath = join(f.taskPath, "clarifications.md");
  const transcript = await fs.readFile(transcriptPath, "utf8");
  // Seed the valid READY placement checkpoint directly; this fixture's discovery
  // binds at most one candidate without an explicit configuration selector.
  const roots = ["setup-a", "setup-b"].map((name) => join(f.root, name));
  const state = run.pipelineState;
  const lease = await f.runStore.acquireRunLease(run.runId);
  try {
    run = await f.runStore.transitionRun(lease, {
      pipelineState: {
        ...state,
        pendingEdit: null,
        answerRound: null,
        selectorBaseline: null,
        pauseReason: "placement_conflict",
        clarificationReady: true,
        questions: [],
        inspection: {
          ...state.inspection,
          roots: [...state.inspection.roots, ...roots],
          entries: [
            ...state.inspection.entries,
            ...roots.map((path) => ({ path, kind: "missing", hash: null })),
          ],
          scopeBindings: [
            ...state.inspection.scopeBindings,
            ...roots.map((path) => ({ path, hash: hash(path) })),
          ],
          candidates: roots.map((rootPath) => ({
            configurationPath: join(rootPath, "agent-runner.json"),
            placement: "external",
            rootPath,
            artifactPath: join(rootPath, "artifacts"),
            protectionHash: hash(rootPath),
          })),
        },
      },
      pause: { reason: "placement_conflict", resumeState: "CLARIFY" },
    });
  } finally {
    await lease.release();
  }
  initPipeline.workflow.validateRun(run);
  const calls = f.calls.length;
  const exhausted = (await f.runner.resume({ runId: run.runId })).run;
  assert.deepEqual(exhausted.pipelineState, {
    ...run.pipelineState,
    pauseReason: "clarification_limit",
  });
  assert.deepEqual(exhausted.pause, {
    reason: "clarification_limit",
    resumeState: "CLARIFY",
  });
  assert.deepEqual(exhausted.hashes, run.hashes);
  assert.equal(await fs.readFile(transcriptPath, "utf8"), transcript);
  assert.equal(f.calls.length, calls);

  const control = createMcpControlPlane({
    runner: f.runner,
    runStore: f.runStore,
  });
  const assertBlocked = async (saved) => {
    const status = await control.runStatus({ runId: saved.runId });
    const waited = await control.runWait({
      runId: saved.runId,
      cursor: saved.revision,
      timeoutMs: 0,
    });
    for (const value of [status, waited]) {
      assert.equal(value.status, "WAITING_FOR_USER");
      assert.equal(value.pause.reason, "clarification_limit");
      assert.equal(value.pause.resumeState, null);
      assert.deepEqual(value.pause.nextActions, []);
    }
    let output = "";
    assert.equal(
      await main(["status", "--run", saved.runId], {
        runner: f.runner,
        stdout: {
          write: (text) => {
            output += text;
          },
        },
        stderr: { write: assert.fail },
      }),
      0,
    );
    assert.ok(output.includes(status.pause.explanation));
    assert.match(output, /^Pause: clarification_limit$/mu);
    assert.doesNotMatch(output, /^(Resume state:|Next actions:)/mu);
    assert.doesNotMatch(output, /Private rejected evidence/u);
    const used = probes;
    rejectRecovery = true;
    await assert.rejects(f.runner.resume({ runId: saved.runId }), {
      code: "ERR_WORKSPACE_INSPECTION",
    });
    rejectRecovery = false;
    await assert.rejects(f.runner.resume({ runId: saved.runId }), {
      code: "ERR_INAPPLICABLE_RESUME_ACTION",
    });
    const reloaded = await f.runStore.loadRun(saved.runId);
    initPipeline.workflow.validateRun(reloaded);
    assert.equal(reloaded.revision, saved.revision);
    assert.deepEqual(reloaded.pause, saved.pause);
    assert.deepEqual(reloaded.pipelineState, saved.pipelineState);
    assert.deepEqual(reloaded.hashes, saved.hashes);
    assert.equal(reloaded.pipelineState.clarificationRounds, 3);
    assert.equal(reloaded.pipelineState.revisionRounds, 0);
    assert.equal(reloaded.pipelineState.pendingEdit, null);
    assert.equal(reloaded.pipelineState.publication, null);
    assert.equal(reloaded.pipelineState.guidanceIntent, null);
    assert.equal(reloaded.pipelineState.completion, null);
    assert.equal(probes, used);
    assert.equal(f.calls.length, calls);
    assert.equal(await fs.readFile(transcriptPath, "utf8"), transcript);
    for (const root of roots)
      await assert.rejects(fs.lstat(root), { code: "ENOENT" });
  };
  await assertBlocked(exhausted);

  // Earlier releases kept the input reason beneath the root blocker.
  const legacyLease = await f.runStore.acquireRunLease(run.runId);
  let legacy;
  try {
    legacy = await f.runStore.transitionRun(legacyLease, {
      pipelineState: {
        ...exhausted.pipelineState,
        pauseReason: "placement_conflict",
      },
      pause: { reason: "clarification_limit", resumeState: "WAITING_FOR_USER" },
    });
  } finally {
    await legacyLease.release();
  }
  await assertBlocked(legacy);
});

const SELECTOR_FIELDS = [
  "answerRound",
  "selectorBaseline",
  "selectorCorrection",
];
const ROUND_DELIMITERS =
  /<!-- agent-runner:round [^>]+ -->\n\n|\n\n<!-- agent-runner:round-end [^>]+ -->/gu;

function asking(...rounds) {
  let asked = 0;
  return (result) => {
    if (result.status !== "READY" || asked === rounds.length) return result;
    return {
      status: "QUESTIONS",
      questions: rounds[asked++],
      reason: "",
    };
  };
}
const ACCEPTANCE = [
  {
    question: "Which checks define acceptance?",
    whyItMatters: "The setup must preserve the agreed checks.",
  },
];

function initControl(f) {
  return createMcpControlPlane({
    runner: f.runner,
    runStore: f.runStore,
    // The synthetic child completes inline. Readiness and child exit, rather
    // than elapsed fixture I/O, decide whether dispatch was acknowledged.
    dispatchClock: () => 0,
    async launchRun(
      runId,
      action,
      { dispatch, expectedRuntimeCompatibility, onExit },
    ) {
      await f.runner.resume({
        runId,
        action,
        dispatch,
        expectedRuntimeCompatibility,
        expectedRevision: dispatch.expectedRevision,
      });
      onExit(0);
    },
  });
}

async function cliStatus(f, runId) {
  let output = "";
  assert.equal(
    await main(["status", "--run", runId], {
      runner: f.runner,
      stdout: {
        write: (text) => {
          output += text;
        },
      },
      stderr: { write: assert.fail },
    }),
    0,
  );
  return output;
}

// Persist the saved run as an authentic legacy record: unmarked rounds, no
// selector provenance and the same journal history with legacy hashes. An
// optional checkpoint rewinds to the last earlier event that matches it.
async function legacyRecord(
  f,
  run,
  { patch = (state) => state, checkpoint = () => true, version = 3 } = {},
) {
  const directory = await f.runStore.getRunDirectory(run.runId);
  const transcriptPath = join(f.taskPath, "clarifications.md");
  const marked = await fs.readFile(transcriptPath, "utf8");
  const unmarked = marked.replace(ROUND_DELIMITERS, "");
  await fs.writeFile(transcriptPath, unmarked);
  const rewrite = (text) =>
    JSON.parse(text.replaceAll(hash(marked), hash(unmarked)));
  const statePath = join(directory, "state.json");
  const eventsPath = join(directory, "events.jsonl");
  let events = (await fs.readFile(eventsPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map(rewrite);
  events = events.slice(
    0,
    events.findLastIndex(({ state }) => checkpoint(state)) + 1,
  );
  for (const { state: value } of events) {
    value.pipelineStateVersion = version;
    for (const key of SELECTOR_FIELDS) delete value.pipelineState[key];
    if (version === 2) delete value.pipelineState.correctiveFeedback;
  }
  const state = patch(structuredClone(events.at(-1).state), unmarked);
  events.at(-1).state = structuredClone(state);
  await fs.writeFile(statePath, `${JSON.stringify(state)}\n`);
  await fs.writeFile(
    eventsPath,
    `${events.map((event) => JSON.stringify(event)).join("\n")}\n`,
  );
  f.restart();
  return { state, unmarked };
}

test("selector provenance adopts only operator slots and new Context selectors", async (t) => {
  await t.test(
    "selector-shaped questions and a large durable baseline",
    async (t) => {
      const f = await fixture(t, "integrated", "lazy", {
        transformResult: asking([
          {
            question: "placement: external",
            whyItMatters: "A selector-shaped question is not operator input.",
          },
          {
            question: "configurationPath: /missing/agent-runner.json",
            whyItMatters: "A selector-shaped question is not operator input.",
          },
        ]),
      });
      const first = (
        await f.start({
          proactiveClarification: true,
          settingOverrides: { placement: null },
        })
      ).run;
      const context = "placement: integrated\n".repeat(20_000);
      await fs.appendFile(
        first.pipelineState.pendingEdit.transcriptPath,
        context,
      );
      const waiting = (await f.runner.resume({ runId: first.runId })).run;
      assert.equal(
        waiting.pipelineState.clarificationSelection.placement,
        "integrated",
      );
      const baseline = waiting.pipelineState.selectorBaseline;
      // Neither summary counts selector-shaped questions.
      assert.equal(baseline.transcript.placement.count, 20_000);
      assert.equal(baseline.outside.placement.count, 20_000);
      assert.equal(baseline.transcript.configurationPath.count, 0);
      assert.ok(JSON.stringify(baseline).length < 512);
      // A cold runtime reloads the same bounded binding from durable state.
      const reloaded = createRunner({
        runStore: f.runStore,
        clarifications: createClarificationService({ interactive: false }),
      });
      assert.deepEqual(
        (await reloaded.status(first.runId)).run.pipelineState.selectorBaseline,
        baseline,
      );
      const transcript = await fs.readFile(
        waiting.pipelineState.pendingEdit.transcriptPath,
        "utf8",
      );
      assert.match(transcript, /^placement: external$/mu);
      assert.match(
        transcript,
        /^configurationPath: \/missing\/agent-runner.json$/mu,
      );
      const submitted = await answer(f, waiting, "Preserve node --test.");
      const done = (await f.runner.resume({ runId: submitted.runId })).run;
      assert.equal(done.pipelineState.workflowState, "DONE");
      assert.deepEqual(done.pipelineState.clarificationSelection, {
        placement: "integrated",
        configurationPath: null,
      });
      assert.equal(done.pipelineState.clarificationRounds, 1);
    },
  );
  for (const route of ["slot", "context with a malformed historical marker"])
    await t.test(route, async (t) => {
      const f = await fixture(t, "external", "lazy", {
        transformResult: asking(ACCEPTANCE),
      });
      const waiting = (await f.start({ settingOverrides: { placement: null } }))
        .run;
      assert.equal(
        waiting.pipelineState.clarificationSelection.placement,
        null,
      );
      let submitted = waiting;
      if (route === "slot")
        submitted = await answer(
          f,
          waiting,
          "Preserve node --test.\nplacement: external",
        );
      else {
        const path = waiting.pipelineState.pendingEdit.transcriptPath;
        const content = await fs.readFile(path, "utf8");
        const edited = content.replace(
          "<!-- Optional user context. -->",
          "<!-- Optional user context. -->\n\nplacement: external",
        );
        await fs.writeFile(
          path,
          `${edited}\n<!-- agent-runner:round unclosed -->\n`,
        );
        f.restart();
      }
      const done = (await f.runner.resume({ runId: submitted.runId })).run;
      assert.equal(done.pipelineState.workflowState, "DONE");
      assert.equal(done.pipelineState.selection.placement, "external");
      assert.equal(done.pipelineState.clarificationRounds, 1);
    });
});

test("explicit conflicts and unattributed selectors reopen fresh slots without charging rounds", async (t) => {
  const f = await fixture(t, "integrated", "lazy", {
    transformResult: asking(ACCEPTANCE),
  });
  const control = initControl(f);
  const waiting = (await f.start()).run;
  const conflicted = await answer(f, waiting, "placement: external");
  const corrected = (await f.runner.resume({ runId: conflicted.runId })).run;
  assert.equal(corrected.pause.reason, "selector_correction");
  assert.deepEqual(corrected.pipelineState.selectorCorrection, {
    action: "clarification-answers",
    reason: "explicit_conflict",
  });
  assert.notEqual(
    corrected.pause.inputRequest.id,
    waiting.pause.inputRequest.id,
  );
  assert.notEqual(
    corrected.pipelineState.answerRound.instance,
    waiting.pipelineState.answerRound.instance,
  );
  assert.equal(corrected.pipelineState.clarificationRounds, 1);
  assert.equal(
    corrected.pipelineState.clarificationSelection.placement,
    "integrated",
  );
  const status = await control.runStatus({ runId: corrected.runId });
  assert.match(
    status.pause.explanation,
    /conflicts with the explicit CLI\/MCP placement/u,
  );
  assert.equal(status.pause.resumeState, "CLARIFY");
  assert.equal(status.pendingInput.id, corrected.pause.inputRequest.id);
  assert.match(
    await cliStatus(f, corrected.runId),
    /^Pause: selector_correction$/mu,
  );
  // The earlier request is stale and the old answered round is now baseline.
  await assert.rejects(
    f.runner.previewInput({
      runId: corrected.runId,
      requestId: waiting.pause.inputRequest.id,
      expectedRevision: corrected.revision,
      answers: [{ questionId: "q1", answer: "Preserve node --test." }],
    }),
    { code: "ERR_STALE_INPUT_REQUEST" },
  );
  const calls = f.calls.length;
  const path = corrected.pipelineState.pendingEdit.transcriptPath;
  const content = await fs.readFile(path, "utf8");
  const activeQuestion = content.lastIndexOf("\n### Q1\n\n");
  assert.ok(activeQuestion >= 0);
  // A whitespace-only change to the fresh presentation invalidates its slots.
  await fs.writeFile(
    path,
    content.slice(0, activeQuestion) +
      content.slice(activeQuestion).replace("\n### Q1\n\n", "\n### Q1\n\n\n"),
  );
  const unattributed = (await f.runner.resume({ runId: corrected.runId })).run;
  assert.equal(
    unattributed.pipelineState.selectorCorrection.reason,
    "unattributed",
  );
  assert.equal(
    unattributed.pipelineState.clarificationSelection.placement,
    "integrated",
  );
  assert.equal(f.calls.length, calls);
  await fs.writeFile(path, content);
  // Restoring the accepted bytes is an unchanged close: the correction stays.
  const restored = (await f.runner.resume({ runId: unattributed.runId })).run;
  assert.equal(restored.pause.reason, "selector_correction");
  assert.equal(restored.pipelineState.clarificationRounds, 1);
  const done = (
    await f.runner.resume({
      runId: (await answer(f, restored, "Preserve node --test.")).runId,
    })
  ).run;
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(done.pipelineState.selection.placement, "integrated");
  assert.equal(done.pipelineState.clarificationRounds, 1);
  assert.equal(done.pipelineState.selectorCorrection, null);
});

test("authorized shortening near the transcript limit retries the same presentation", async (t) => {
  const f = await fixture(t, "external", "lazy", {
    transformResult: asking(ACCEPTANCE),
  });
  const first = (await f.start({ proactiveClarification: true })).run;
  const path = first.pipelineState.pendingEdit.transcriptPath;
  const template = await fs.readFile(path, "utf8");
  const padding = "x".repeat(1024 * 1024 - Buffer.byteLength(template) - 200);
  await fs.writeFile(path, `${template}${padding}\n`);
  const blocked = (await f.runner.resume({ runId: first.runId })).run;
  const control = initControl(f);
  const assertShortening = async (run) => {
    assert.equal(run.pipelineState.pendingEdit.action, "transcript-shortening");
    assert.equal(run.pause.inputRequest, undefined);
    assert.equal(run.pipelineState.questionAppendPending, true);
    assert.equal(run.pipelineState.clarificationRounds, 1);
    const status = await control.runStatus({ runId: run.runId });
    assert.match(status.pause.explanation, /cannot fit the next question/u);
    assert.deepEqual(status.pause.nextActions, [
      { type: "resume", action: null },
    ]);
    assert.equal(status.pendingInput, null);
  };
  await assertShortening(blocked);
  const instance = blocked.pipelineState.answerRound.instance;
  const calls = f.calls.length;
  for (const content of [
    `${template}${padding}\n`,
    `${template}${padding.slice(10)}\n`,
  ]) {
    await fs.writeFile(path, content);
    const retried = (await f.runner.resume({ runId: blocked.runId })).run;
    await assertShortening(retried);
    assert.equal(retried.pipelineState.answerRound.instance, instance);
    assert.equal(retried.pipelineState.transcriptHash, hash(content));
    assert.equal(f.calls.length, calls);
  }
  await fs.writeFile(path, `${template}${padding.slice(1_000)}\n`);
  const waiting = (await f.runner.resume({ runId: blocked.runId })).run;
  assert.equal(waiting.pipelineState.answerRound.instance, instance);
  assert.equal(waiting.pipelineState.clarificationRounds, 1);
  assert.ok(waiting.pause.inputRequest);
  const done = (
    await f.runner.resume({
      runId: (await answer(f, waiting, "Preserve node --test.")).runId,
    })
  ).run;
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(done.pipelineState.clarificationRounds, 1);
});

test("transient inspection failure keeps the submitted transcript bound on resume", async (t) => {
  for (const [name, changed] of [
    ["unchanged transcript", false],
    ["changed transcript", true],
  ])
    await t.test(name, async (t) => {
      const service = createClarificationService({ interactive: false });
      const closeHashes = [];
      const f = await fixture(t, "external", "lazy", {
        transformResult: asking(ACCEPTANCE),
        clarificationHooks: {
          async acceptEdit(edit, options) {
            closeHashes.push(options.expectedHash);
            if (closeHashes.length === 1)
              throw new ClarificationError("Private rejected evidence", {
                code: "ERR_CLARIFICATION_READ",
                cause: Object.assign(new Error(), { code: "EMFILE" }),
              });
            return service.acceptEdit(edit, options);
          },
        },
      });
      const waiting = (await f.start({ settingOverrides: { placement: null } }))
        .run;
      const submitted = await answer(
        f,
        waiting,
        "Preserve node --test.\nplacement: external",
      );
      const { runId } = submitted;
      await f.runner.resume({ runId });
      const { saved, status } = await assertInspectionStop(
        f,
        runId,
        "preparation",
        "inspection_unavailable",
      );
      const { inputRequest, inputResponse } = submitted.pause;
      assert.deepEqual(saved.pause.inputRequest, inputRequest);
      assert.deepEqual(saved.pause.inputResponse, inputResponse);
      assert.deepEqual(
        saved.pipelineState.pendingEdit,
        submitted.pipelineState.pendingEdit,
      );
      assert.deepEqual(status.pause.nextActions, [
        { type: "resume", action: null },
      ]);
      assert.equal(status.pendingInput, null);
      assert.match(
        await cliStatus(f, runId),
        /^Next actions:\n  Retry with: agent-run resume --run /mu,
      );
      const waited = await initControl(f).runWait({
        runId,
        cursor: saved.revision,
        timeoutMs: 0,
      });
      assert.equal(waited.timedOut, false);
      assert.equal(waited.pendingInput, null);
      if (changed) {
        const path = saved.pipelineState.pendingEdit.transcriptPath;
        const content = await fs.readFile(path, "utf8");
        await fs.writeFile(
          path,
          content.replace("placement: external", "placement: integrated"),
        );
      }
      const calls = f.calls.length;
      f.restart();
      await initControl(f).runResume({
        runId,
        expectedRevision: saved.revision,
        action: null,
        idempotencyKey: "retry-inspection",
      });
      const resumed = await f.runStore.loadRun(runId);
      assert.deepEqual(closeHashes, [
        inputResponse.transcriptHash,
        inputResponse.transcriptHash,
      ]);
      if (changed) {
        assert.deepEqual(resumed.pause, {
          ...submitted.pause,
          reason: "workspace_changed",
          code: "ERR_CLARIFICATIONS_CHANGED",
        });
        assert.deepEqual(resumed.pipelineState, submitted.pipelineState);
        assert.equal(f.calls.length, calls);
      } else {
        assert.equal(resumed.pipelineState.workflowState, "DONE");
        assert.equal(resumed.pipelineState.pendingEdit, null);
        assert.equal(resumed.pipelineState.selection.placement, "external");
        assert.equal(
          resumed.hashes.clarifications,
          inputResponse.transcriptHash,
        );
      }
    });
});

test("post-submission transcript drift is a settled blocker that retains the receipt", async (t) => {
  for (const drift of [
    "appended",
    "removed",
    "oversized",
    "invalid-utf8",
    "directory",
  ])
    await t.test(drift, (t) => submittedDrift(t, drift));
});

async function submittedDrift(t, drift) {
  const f = await fixture(t, "external", "lazy", {
    transformResult: asking(ACCEPTANCE),
  });
  const waiting = (await f.start({ settingOverrides: { placement: null } }))
    .run;
  const submitted = await answer(f, waiting, "Preserve node --test.");
  const path = waiting.pipelineState.pendingEdit.transcriptPath;
  if (drift === "appended")
    await fs.appendFile(path, "\nplacement: integrated\n");
  else if (drift === "removed") await fs.rm(path);
  else if (drift === "invalid-utf8")
    await fs.writeFile(path, Buffer.from([0x23, 0x20, 0xff, 0xfe, 0x0a]));
  else if (drift === "directory") {
    await fs.rm(path);
    await fs.mkdir(path);
  } else await fs.writeFile(path, Buffer.alloc(1024 * 1024 + 1, "x"));
  const calls = f.calls.length;
  const blocked = (await f.runner.resume({ runId: submitted.runId })).run;
  assert.equal(await f.runStore.runLeaseOwnerIsLive(blocked.runId), false);
  assert.deepEqual(blocked.pause, {
    ...submitted.pause,
    reason: "workspace_changed",
    code: "ERR_CLARIFICATIONS_CHANGED",
  });
  assert.deepEqual(blocked.pipelineState, submitted.pipelineState);
  assert.equal(blocked.pipelineState.clarificationSelection.placement, null);
  assert.equal(blocked.pipelineState.publication, null);
  assert.equal(f.calls.length, calls);
  await assertDriftProjections(f, blocked);
  const settled = (await f.runner.resume({ runId: blocked.runId })).run;
  assert.equal(settled.revision, blocked.revision);
  assert.equal(f.calls.length, calls);
}

async function assertDriftProjections(f, blocked) {
  const control = initControl(f);
  const status = await control.runStatus({ runId: blocked.runId });
  const waited = await control.runWait({
    runId: blocked.runId,
    cursor: blocked.revision,
    timeoutMs: 5_000,
  });
  for (const value of [status, waited]) {
    assert.equal(value.pause.reason, "workspace_changed");
    assert.equal(value.pause.code, "ERR_CLARIFICATIONS_CHANGED");
    assert.match(
      value.pause.explanation,
      /differs from the submitted response/u,
    );
    assert.equal(value.pause.resumeState, null);
    assert.deepEqual(value.pause.nextActions, []);
    assert.equal(value.pendingInput, null);
    assert.equal(value.execution.state, "idle");
  }
  assert.equal(waited.timedOut, false);
  const output = await cliStatus(f, blocked.runId);
  assert.match(output, /^Pause: workspace_changed$/mu);
  assert.match(output, /^Pause code: ERR_CLARIFICATIONS_CHANGED$/mu);
  assert.doesNotMatch(output, /^(Resume state:|Next actions:)/mu);
}

test("Init stops retain the submitted receipt after isolation, configuration and inspection failures", async (t) => {
  for (const drift of ["hard link", "earlier alias", "symlink"])
    await t.test(drift, (t) => submittedIsolationDrift(t, drift));
});

async function submittedIsolationDrift(t, drift) {
  let failBoundary = false;
  const f = await fixture(t, "external", "lazy", {
    transformResult: asking(ACCEPTANCE),
    beforeInspect(request) {
      if (!failBoundary || request.artifactPaths !== undefined) return;
      failBoundary = false;
      throw new WorkspaceSafetyError("Private rejected evidence", {
        code: "ERR_WORKSPACE_INSPECTION",
        cause: Object.assign(new Error(), { code: "EMFILE" }),
      });
    },
    clarificationHooks: {
      acceptEdit: () =>
        assert.fail("Workspace guard must stop before closing the edit"),
    },
  });
  const rootPath = join(f.root, "selected-infrastructure");
  await fs.mkdir(rootPath);
  const configurationPath = join(rootPath, "agent-runner.json");
  const configuration = {
    schemaVersion: 1,
    artifactRoot: "artifacts",
    infrastructure: {
      schemaVersion: 1,
      placement: "external",
      projectPath: f.projectPath,
      rootPath,
    },
  };
  await fs.writeFile(configurationPath, JSON.stringify(configuration));
  const waiting = (
    await f.start({ projectConfigurationPath: configurationPath })
  ).run;
  assert.equal(waiting.projectConfigurationProtection.path, configurationPath);
  const submitted = await answer(f, waiting, "Preserve node --test.");
  const path = waiting.pipelineState.pendingEdit.transcriptPath;
  const bytes = await fs.readFile(path);
  const alias = join(
    drift === "earlier alias" ? f.taskPath : f.root,
    "answer-alias.md",
  );
  if (drift === "symlink") {
    await fs.rename(path, alias);
    await fs.symlink(alias, path);
  } else {
    // In the task scope, answer-alias.md sorts before clarifications.md.
    await fs.link(path, alias);
  }
  const calls = f.calls.length;
  const blocked = (await f.runner.resume({ runId: submitted.runId })).run;
  assert.deepEqual(blocked.pause, {
    ...submitted.pause,
    reason: "workspace_changed",
    code: "ERR_CLARIFICATIONS_CHANGED",
  });
  assert.deepEqual(blocked.pipelineState, submitted.pipelineState);
  assert.equal(await f.runStore.runLeaseOwnerIsLive(blocked.runId), false);
  await assertDriftProjections(f, blocked);
  await fs.writeFile(
    configurationPath,
    JSON.stringify({ ...configuration, artifactRoot: "changed" }),
  );
  const retained = (await f.runner.resume({ runId: blocked.runId })).run;
  assert.equal(retained.revision, blocked.revision);
  assert.deepEqual(retained.pause, blocked.pause);
  assert.deepEqual(retained.pipelineState, submitted.pipelineState);
  assert.equal(retained.pipelineState.publication, null);
  assert.equal(f.calls.length, calls);
  await assertDriftProjections(f, retained);
  const cancel = drift === "symlink";
  await f.runner.requestOperatorStop({
    runId: blocked.runId,
    kind: cancel ? "cancel_requested" : "pause_requested",
    expectedRevision: retained.revision,
    idempotencyKey: "stop-after-clarification-drift",
  });
  failBoundary = drift !== "earlier alias";
  const stopped = (await f.runner.resume({ runId: blocked.runId })).run;
  assert.equal(failBoundary, false);
  assert.equal(
    stopped.pause.reason,
    cancel ? "operator_canceled" : "operator_paused",
  );
  assert.deepEqual(stopped.pause.operatorResume.pause, blocked.pause);
  assert.deepEqual(
    stopped.pipelineState.pendingEdit,
    submitted.pipelineState.pendingEdit,
  );
  if (!cancel) {
    failBoundary = drift === "hard link";
    const restored = (await f.runner.resume({ runId: blocked.runId })).run;
    assert.equal(failBoundary, false);
    assert.deepEqual(restored.pause, blocked.pause);
    assert.deepEqual(restored.pipelineState, blocked.pipelineState);
  }
  assert.equal(f.calls.length, calls);
  assert.deepEqual(await fs.readFile(alias), bytes);
  if (drift === "symlink") assert.equal(await fs.readlink(path), alias);
  else assert.equal((await fs.stat(path)).ino, (await fs.stat(alias)).ino);
}

test("malformed structured input cannot write through a different init authorization", async (t) => {
  const f = await fixture(t, "external", "lazy", {
    transformResult: asking([
      ...ACCEPTANCE,
      {
        question: "Which setup scope applies?",
        whyItMatters: "The scope determines the inspected resources.",
      },
    ]),
  });
  const waiting = (await f.start()).run;
  const request = waiting.pause.inputRequest;
  const path = waiting.pipelineState.pendingEdit.transcriptPath;
  const bytes = await fs.readFile(path);
  const answers = request.questions.map(({ id }) => ({
    questionId: id,
    answer: "Retain the inspected setup.",
  }));
  const input = {
    runId: waiting.runId,
    requestId: request.id,
    expectedRevision: waiting.revision,
    answers,
  };
  const { responseHash } = await f.runner.previewInput(input);
  const control = initControl(f);
  const invalid = /Init input request does not match its editor authorization/u;
  for (const mismatch of [
    { id: "another-request" },
    { artifactPath: join(f.taskPath, "another.md") },
    { kind: "product-decision" },
    { questions: [...request.questions].reverse() },
  ]) {
    const lease = await f.runStore.acquireRunLease(waiting.runId);
    let malformed;
    try {
      malformed = await f.runStore.transitionRun(lease, {
        pause: { ...waiting.pause, inputRequest: { ...request, ...mismatch } },
      });
    } finally {
      await lease.release();
    }
    const submitted = {
      ...input,
      requestId: malformed.pause.inputRequest.id,
      expectedRevision: malformed.revision,
    };
    await assert.rejects(control.runStatus({ runId: waiting.runId }), invalid);
    await assert.rejects(f.runner.previewInput(submitted), invalid);
    await assert.rejects(
      f.runner.submitInput({ ...submitted, responseHash }),
      invalid,
    );
    const observed = await f.runStore.loadRun(waiting.runId);
    assert.equal(observed.revision, malformed.revision);
    assert.equal(observed.pause.inputResponse, undefined);
    assert.deepEqual(await fs.readFile(path), bytes);
  }
});

test("init rejects a saved transcript jointly redirected to another task", async (t) => {
  let foreignPath;
  const service = createClarificationService({ interactive: false });
  const clarificationHooks = Object.fromEntries(
    [
      "previewEditAnswers",
      "writeEditAnswers",
      "acceptEdit",
      "inspectTranscript",
    ].map((operation) => [
      operation,
      (request, ...args) => {
        if (foreignPath !== undefined)
          assert.notEqual(request.transcriptPath, foreignPath);
        return service[operation](request, ...args);
      },
    ]),
  );
  const f = await fixture(t, "external", "lazy", {
    transformResult: asking(ACCEPTANCE),
    clarificationService: service,
    clarificationHooks,
  });
  const waiting = (await f.start()).run;
  assert.throws(
    () =>
      initPipeline.workflow.validateRun({
        ...waiting,
        workspace: {
          ...waiting.workspace,
          policy: { ...waiting.workspace.policy, artifactPaths: [] },
        },
      }),
    /Init editor authorization does not match the declared clarification path/u,
  );
  const { inspection, pendingEdit } = waiting.pipelineState;
  const request = waiting.pause.inputRequest;
  const input = {
    runId: waiting.runId,
    requestId: request.id,
    expectedRevision: waiting.revision,
    answers: [
      { questionId: request.questions[0].id, answer: "Retain the setup." },
    ],
  };
  const { responseHash } = await f.runner.previewInput(input);
  const foreignTask = join(f.root, "another-task");
  foreignPath = join(foreignTask, "clarifications.md");
  const bytes = await fs.readFile(pendingEdit.transcriptPath);
  await fs.mkdir(foreignTask);
  await fs.writeFile(foreignPath, bytes);
  const lease = await f.runStore.acquireRunLease(waiting.runId);
  let malformed;
  try {
    malformed = await f.runStore.transitionRun(lease, {
      pipelineState: {
        ...waiting.pipelineState,
        inspection: {
          ...inspection,
          taskPath: foreignTask,
          scopeBindings: inspection.scopeBindings.map((binding) =>
            binding.path === f.taskPath
              ? { ...binding, path: foreignTask }
              : binding,
          ),
        },
        pendingEdit: {
          ...pendingEdit,
          artifactRoot: foreignTask,
          transcriptPath: foreignPath,
        },
      },
      pause: {
        ...waiting.pause,
        inputRequest: { ...request, artifactPath: foreignPath },
      },
    });
  } finally {
    await lease.release();
  }
  const invalid = /Init inspection does not match the run task/u;
  const submitted = { ...input, expectedRevision: malformed.revision };
  await assert.rejects(
    initControl(f).runStatus({ runId: waiting.runId }),
    invalid,
  );
  await assert.rejects(f.runner.previewInput(submitted), invalid);
  await assert.rejects(
    f.runner.submitInput({ ...submitted, responseHash }),
    invalid,
  );
  await assert.rejects(f.runner.resume({ runId: waiting.runId }), invalid);
  const observed = await f.runStore.loadRun(waiting.runId);
  assert.equal(observed.revision, malformed.revision);
  assert.equal(observed.pause.inputResponse, undefined);
  assert.deepEqual(await fs.readFile(foreignPath), bytes);
  assert.deepEqual(await fs.readFile(pendingEdit.transcriptPath), bytes);
});

test("legacy response receipts recover only on the same journaled action across migration", async (t) => {
  for (const history of ["migrations", "relabelled", "envelope"])
    await t.test(history, (t) => legacyResponseRecovery(t, history));
});

async function legacyResponseRecovery(t, history) {
  const service = createClarificationService({ interactive: false });
  const f = await fixture(t, "external", "lazy", {
    transformResult: asking([
      {
        question: "placement: integrated",
        whyItMatters:
          "Selector-shaped questions remain outside legacy answers.",
      },
    ]),
  });
  const bound = (await f.start()).run;
  const version = history === "migrations" ? 2 : 3;
  const { state: legacy } = await legacyRecord(f, bound, { version });
  const path = legacy.pipelineState.pendingEdit.transcriptPath;
  const input = {
    idempotencyKey: "legacy-response",
    runId: bound.runId,
    requestId: legacy.pause.inputRequest.id,
    expectedRevision: legacy.revision,
    answers: [{ questionId: "q1", answer: "Preserve node --test." }],
  };
  // The earlier runtime journaled its preview and replaced the transcript, then
  // stopped before persisting the receipt.
  const interrupted = createMcpControlPlane({
    runStore: f.runStore,
    launchRun: assert.fail,
    runner: {
      ...f.runner,
      async previewInput(request) {
        const run = await f.runStore.loadRun(request.runId);
        const preview = await service.previewEditAnswers(
          run.pipelineState.pendingEdit,
          request.answers.map(({ answer }) => answer),
        );
        return { responseHash: preview.hash };
      },
      async submitInput(request) {
        const run = await f.runStore.loadRun(request.runId);
        await service.writeEditAnswers(
          run.pipelineState.pendingEdit,
          request.answers.map(({ answer }) => answer),
          { expectedHash: request.responseHash },
        );
        throw new Error("Interrupted before receipt persistence");
      },
    },
  });
  await assert.rejects(interrupted.runRespond(input), /before receipt/u);
  const answered = await fs.readFile(path);
  const identity = (await fs.stat(path)).ino;
  assert.equal(
    (await f.runStore.loadRun(bound.runId)).pipelineStateVersion,
    version,
  );

  const control = initControl(f);
  const migrationActivity = {
    actor: "runner",
    phase: "runtime",
    kind: "migrated",
    message: "Migrated run state.",
  };
  if (history === "migrations") {
    const lease = await f.runStore.acquireRunLease(bound.runId);
    try {
      await f.runStore.migrateRun(
        lease,
        {
          pipelineStateVersion: 3,
          pipelineState: initPipeline.migrations[2](legacy),
        },
        { activity: migrationActivity },
      );
    } finally {
      await lease.release();
    }
  } else if (history === "relabelled") {
    // A migration label on an ordinary transition grants no replay authority.
    const lease = await f.runStore.acquireRunLease(bound.runId);
    try {
      const saved = await f.runStore.loadRun(bound.runId);
      await f.runStore.transitionRun(
        lease,
        { pipelineState: { ...saved.pipelineState, revisionRounds: 1 } },
        { activity: migrationActivity },
      );
    } finally {
      await lease.release();
    }
  } else if (history === "envelope") {
    // A real version advance cannot carry an unrelated envelope change.
    const directory = await f.runStore.getRunDirectory(bound.runId);
    const saved = await f.runStore.loadRun(bound.runId);
    const updatedAt = new Date(Date.parse(saved.updatedAt) + 1).toISOString();
    const forged = {
      ...structuredClone(saved),
      revision: saved.revision + 1,
      updatedAt,
      pipelineStateVersion: initPipeline.stateVersion,
      pipelineState: {
        ...saved.pipelineState,
        answerRound: null,
        selectorBaseline: null,
        selectorCorrection: null,
      },
      sessionLineage: {
        ...saved.sessionLineage,
        children: [
          ...saved.sessionLineage.children,
          {
            ...saved.sessionLineage.children.at(-1),
            sessionId: "forged-child",
          },
        ],
      },
    };
    await fs.appendFile(
      join(directory, "events.jsonl"),
      `${JSON.stringify({
        schemaVersion: forged.schemaVersion,
        revision: forged.revision,
        runId: forged.runId,
        recordedAt: updatedAt,
        state: forged,
        activity: migrationActivity,
      })}\n`,
    );
    await fs.writeFile(
      join(directory, "state.json"),
      `${JSON.stringify(forged)}\n`,
    );
    assert.equal(
      (await f.runStore.loadRun(bound.runId)).revision,
      forged.revision,
    );
  }
  if (history !== "migrations") {
    await assert.rejects(control.runRespond(input), {
      code: "ERR_STALE_INPUT_REQUEST",
    });
    const rejected = await f.runStore.loadRun(bound.runId);
    assert.equal(rejected.pause.inputResponse, undefined);
    assert.ok(rejected.pipelineState.pendingEdit);
    assert.deepEqual(await fs.readFile(path), answered);
    return;
  }
  // Direct Runner callers cannot claim the journaled action without owning
  // its lease, even while another invocation holds it.
  const direct = {
    runId: input.runId,
    requestId: input.requestId,
    expectedRevision: input.expectedRevision,
    answers: input.answers,
    responseHash: hash(answered),
  };
  await assert.rejects(f.runner.submitInput(direct), {
    code: "ERR_STALE_INPUT_REQUEST",
  });
  const action = {
    key: input.idempotencyKey,
    tool: "run_respond",
    arguments: {
      runId: input.runId,
      requestId: input.requestId,
      expectedRevision: input.expectedRevision,
      answers: input.answers,
    },
  };
  const holder = await f.runStore.beginAction({ ...action, context: {} });
  try {
    assert.equal(holder.created, false);
    for (const handle of [undefined, { lease: {} }, { ...holder }])
      await assert.rejects(
        f.runner.submitInput(direct, {
          respondAction: { key: input.idempotencyKey, handle },
        }),
        { code: "ERR_STALE_INPUT_REQUEST" },
      );
  } finally {
    await holder.release();
  }
  // A genuine handle for a freshly created intent grants no replay authority,
  // even when its caller populated the response hash.
  const fresh = await f.runStore.beginAction({
    ...action,
    key: "fresh-direct-response",
    context: {
      runId: input.runId,
      requestId: input.requestId,
      expectedRevision: input.expectedRevision,
      responseHash: hash(answered),
      submittedRevision: null,
    },
  });
  try {
    assert.equal(fresh.created, true);
    await f.runStore.holdActionIntent(
      fresh,
      { ...action, key: "fresh-direct-response" },
      (_record, acquired) => {
        assert.equal(acquired.reopened, false);
        assert.throws(() => {
          acquired.reopened = true;
        }, TypeError);
        assert.throws(() => {
          acquired.context.responseHash = null;
        }, TypeError);
      },
    );
    await assert.rejects(
      f.runner.submitInput(direct, {
        respondAction: { key: "fresh-direct-response", handle: fresh },
      }),
      { code: "ERR_STALE_INPUT_REQUEST" },
    );
  } finally {
    await fresh.release();
  }
  assert.equal(
    (await f.runStore.loadRun(bound.runId)).pause.inputResponse,
    undefined,
  );
  await assert.rejects(
    control.runRespond({ ...input, idempotencyKey: "fresh-legacy-response" }),
    { code: "ERR_STALE_INPUT_REQUEST" },
  );
  await fs.writeFile(path, Buffer.concat([answered, Buffer.from("\n")]));
  await assert.rejects(control.runRespond(input), {
    code: "ERR_STALE_INPUT_REQUEST",
  });
  const migrated = await f.runStore.loadRun(bound.runId);
  assert.equal(migrated.pipelineStateVersion, initPipeline.stateVersion);
  assert.ok(migrated.revision > input.expectedRevision);
  assert.equal(migrated.pause.inputResponse, undefined);
  await fs.writeFile(path, answered);
  assert.deepEqual(await control.runRespond(input), {
    runId: bound.runId,
    requestId: input.requestId,
  });
  assert.deepEqual(await control.runRespond(input), {
    runId: bound.runId,
    requestId: input.requestId,
  });
  const done = await f.runStore.loadRunHistory(bound.runId);
  assert.equal(done.run.pipelineState.workflowState, "DONE");
  assert.equal(done.run.hashes.clarifications, hash(answered));
  assert.equal(
    done.events.filter(({ activity }) => activity?.kind === "submitted").length,
    1,
  );
  assert.deepEqual(await fs.readFile(path), answered);
  assert.equal((await fs.stat(path)).ino, identity);
}

test("the same MCP action recovers an interrupted legacy no-op receipt without replacing the transcript", async (t) => {
  for (const [name, receiptVersion, migrateAfterReceipt] of [
    ["read-only migration projection", 3, false],
    ["persisted migration after submission", 3, true],
    ["persisted migration before submission", initPipeline.stateVersion, false],
  ])
    await t.test(name, (t) =>
      legacyNoopReceiptRecovery(t, receiptVersion, migrateAfterReceipt),
    );
});

async function legacyNoopReceiptRecovery(
  t,
  receiptVersion,
  migrateAfterReceipt,
) {
  const f = await fixture(t, "external", "lazy");
  const path = join(f.taskPath, "clarifications.md");
  const text = "# Clarifications\n\n## Context\n";
  const bytes = Buffer.from(`\uFEFF${text}`);
  await fs.writeFile(path, bytes);
  const { dev, ino } = await fs.stat(path, { bigint: true });
  const bound = (await f.start({ proactiveClarification: true })).run;
  const { state: waiting } = await legacyRecord(f, bound);
  const before = await fs.stat(path, { bigint: true });
  const args = {
    runId: waiting.runId,
    requestId: waiting.pause.inputRequest.id,
    expectedRevision: waiting.revision,
    answers: [],
  };
  const input = { ...args, idempotencyKey: "legacy-noop" };
  const identity = {
    key: input.idempotencyKey,
    tool: "run_respond",
    arguments: args,
  };
  const legacyHash = hash(text);
  const pendingContext = {
    runId: args.runId,
    requestId: args.requestId,
    expectedRevision: args.expectedRevision,
    responseHash: legacyHash,
    submittedRevision: null,
  };
  const interrupted = createMcpControlPlane({
    runStore: f.runStore,
    launchRun: assert.fail,
    runner: {
      ...f.runner,
      async previewInput(request) {
        assert.deepEqual(request, args);
        assert.equal(
          (await f.runner.previewInput(request)).responseHash,
          hash(bytes),
        );
        return { responseHash: legacyHash };
      },
      async submitInput(...submission) {
        if (receiptVersion === 3) {
          // Reproduce the installed runtime's receipt boundary without running
          // current Runner admission, which would first persist v4.
          assert.deepEqual(submission[0], {
            ...args,
            responseHash: legacyHash,
          });
          const lease = await f.runStore.acquireRunLease(waiting.runId);
          try {
            const transcript =
              await createClarificationService().writeEditAnswers(
                waiting.pipelineState.pendingEdit,
                [],
                { expectedHash: legacyHash },
              );
            await f.runStore.transitionRun(
              lease,
              {
                pause: {
                  ...waiting.pause,
                  inputResponse: {
                    requestId: args.requestId,
                    transcriptHash: transcript.hash,
                  },
                },
              },
              {
                expectedRevision: waiting.revision,
                activity: {
                  actor: "runner",
                  phase: "clarification",
                  kind: "submitted",
                  message: "Pending user input was recorded.",
                },
              },
            );
          } finally {
            await lease.release();
          }
        } else {
          await f.runner.submitInput(...submission);
        }
        throw new Error("Interrupted after run receipt");
      },
    },
  });
  await assert.rejects(interrupted.runRespond(input), /after run receipt/u);
  assert.deepEqual(await fs.readFile(path), bytes);
  const submittedFile = await fs.stat(path, { bigint: true });
  assert.equal(submittedFile.mtimeNs, before.mtimeNs);
  assert.equal(submittedFile.ctimeNs, before.ctimeNs);
  assert.deepEqual(
    (await f.runStore.readAction(identity)).context,
    pendingContext,
  );
  const saved = await f.runStore.loadRun(args.runId);
  assert.equal(
    saved.revision,
    waiting.revision + (receiptVersion === 3 ? 1 : 2),
  );
  assert.equal(saved.pipelineStateVersion, receiptVersion);
  assert.deepEqual(saved.pause.inputResponse, {
    requestId: args.requestId,
    transcriptHash: hash(bytes),
  });
  assert.deepEqual(
    saved.pipelineState.pendingEdit,
    waiting.pipelineState.pendingEdit,
  );
  if (migrateAfterReceipt) {
    const lease = await f.runStore.acquireRunLease(saved.runId);
    try {
      await f.runStore.migrateRun(
        lease,
        {
          pipelineStateVersion: initPipeline.stateVersion,
          pipelineState: initPipeline.migrations[3](saved),
        },
        {
          activity: {
            actor: "runner",
            phase: "runtime",
            kind: "migrated",
            message: "Migrated run state.",
          },
        },
      );
    } finally {
      await lease.release();
    }
  }
  f.restart();
  const control = initControl(f);
  assert.equal(
    (await f.runner.status(args.runId)).run.pipelineStateVersion,
    initPipeline.stateVersion,
  );
  await assert.rejects(
    control.runRespond({ ...input, requestId: "another-request" }),
    { code: "ERR_MCP_IDEMPOTENCY_CONFLICT" },
  );
  await assert.rejects(
    control.runRespond({ ...input, idempotencyKey: "fresh-noop" }),
    { code: "ERR_STALE_INPUT_REQUEST" },
  );
  const wrongHash = await f.runStore.beginAction({
    ...identity,
    key: "bad-digest",
    context: { ...pendingContext, responseHash: hash("Unrelated response") },
  });
  await wrongHash.release();
  await assert.rejects(
    control.runRespond({ ...input, idempotencyKey: "bad-digest" }),
    /Pending input request is stale/u,
  );
  await fs.appendFile(path, "\n");
  await assert.rejects(
    control.runRespond(input),
    /Pending input request is stale/u,
  );
  await fs.truncate(path, bytes.length);
  const { mtimeNs, ctimeNs } = await fs.stat(path, { bigint: true });
  const beforeRetry = await f.runStore.loadRun(args.runId);
  assert.equal(
    beforeRetry.revision,
    saved.revision + (migrateAfterReceipt ? 1 : 0),
  );
  assert.equal(
    beforeRetry.pipelineStateVersion,
    migrateAfterReceipt ? initPipeline.stateVersion : receiptVersion,
  );
  const receipt = { runId: args.runId, requestId: args.requestId };
  assert.deepEqual(await control.runRespond(input), receipt);
  assert.deepEqual(await control.runRespond(input), receipt);
  const action = await f.runStore.readAction(identity);
  assert.equal(action.context.responseHash, hash(bytes));
  assert.equal(action.context.submittedRevision, beforeRetry.revision);
  const done = await f.runStore.loadRunHistory(args.runId);
  assert.equal(done.run.pipelineState.workflowState, "DONE");
  assert.equal(done.run.hashes.clarifications, hash(bytes));
  assert.equal(
    done.events.filter(({ activity }) => activity?.kind === "submitted").length,
    1,
  );
  assert.deepEqual(await fs.readFile(path), bytes);
  const observed = await fs.stat(path, { bigint: true });
  assert.equal(observed.dev, dev);
  assert.equal(observed.ino, ino);
  assert.equal(observed.mtimeNs, mtimeNs);
  assert.equal(observed.ctimeNs, ctimeNs);
}

test("legacy settled and journaled appends present one fresh bound request without charging rounds", async (t) => {
  for (const shape of ["settled", "journaled"])
    await t.test(shape, async (t) => {
      const f = await fixture(t, "external", "lazy", {
        transformResult: asking(ACCEPTANCE),
      });
      const bound = (await f.start()).run;
      const path = bound.pipelineState.pendingEdit.transcriptPath;
      const before = (content) =>
        content.slice(0, content.indexOf("\n## Round 1"));
      // Settled: the append receipt before authorization. Journaled: the exact
      // result hash recorded before the original unmarked replacement.
      const { unmarked } = await legacyRecord(f, bound, {
        checkpoint: ({ pipelineState }) =>
          shape === "journaled"
            ? pipelineState.transcriptAppendHash !== null
            : pipelineState.questions.length > 0 &&
              !pipelineState.questionAppendPending &&
              pipelineState.pendingEdit === null,
      });
      if (shape === "journaled") await fs.writeFile(path, before(unmarked));
      const waiting = (await f.runner.resume({ runId: bound.runId })).run;
      assert.equal(waiting.pipelineState.clarificationRounds, 1);
      assert.notEqual(
        waiting.pause.inputRequest.id,
        bound.pause.inputRequest.id,
      );
      const content = await fs.readFile(path, "utf8");
      assert.ok(content.startsWith(unmarked));
      assert.equal(content.split("## Round 1").length, 3);
      assert.equal(content.split("<!-- agent-runner:round ").length, 2);
      const done = (
        await f.runner.resume({
          runId: (await answer(f, waiting, "Preserve node --test.")).runId,
        })
      ).run;
      assert.equal(done.pipelineState.workflowState, "DONE");
      assert.equal(done.pipelineState.clarificationRounds, 1);
    });
});

test("a copied older round cannot hide the selector in a cold legacy answer close", async (t) => {
  const f = await fixture(t, "integrated", "lazy", {
    transformResult: asking(
      [
        {
          question: "Which project is in scope?",
          whyItMatters: "Setup uses the inspected workspace.",
        },
      ],
      ACCEPTANCE,
    ),
  });
  const first = (await f.start({ settingOverrides: { placement: null } })).run;
  const firstAnswer = await answer(f, first, "Use the inspected workspace.");
  const bound = (await f.runner.resume({ runId: firstAnswer.runId })).run;
  const { state: legacy, unmarked } = await legacyRecord(f, bound);
  assert.equal(legacy.pipelineStateVersion, 3);
  assert.equal(legacy.pipelineState.clarificationRounds, 2);
  const path = legacy.pipelineState.pendingEdit.transcriptPath;
  const precedingRound = unmarked.slice(
    unmarked.indexOf("## Round 1"),
    unmarked.indexOf("## Round 2"),
  );
  assert.match(precedingRound, /^## Round 1\n/u);
  const answered = unmarked.replace(
    "<!-- Write the answer here. -->",
    "Preserve node --test.\nplacement: external",
  );
  assert.notEqual(answered, unmarked);
  const edited = `${answered}\n${precedingRound}`;
  await fs.writeFile(path, edited);
  const calls = f.calls.length;

  const corrected = (await f.runner.resume({ runId: legacy.runId })).run;
  assert.equal(corrected.pause?.reason, "selector_correction");
  assert.deepEqual(corrected.pipelineState.selectorCorrection, {
    action: "clarification-answers",
    reason: "unattributed",
  });
  assert.deepEqual(
    corrected.pipelineState.clarificationSelection,
    legacy.pipelineState.clarificationSelection,
  );
  assert.equal(
    corrected.pipelineState.clarificationRounds,
    legacy.pipelineState.clarificationRounds,
  );
  assert.deepEqual(
    corrected.pipelineState.questions,
    legacy.pipelineState.questions,
  );
  assert.notEqual(
    corrected.pause.inputRequest.id,
    legacy.pause.inputRequest.id,
  );
  assert.ok(corrected.pipelineState.answerRound);
  assert.equal(f.calls.length, calls);
  assert.equal(corrected.pipelineState.publication, null);
  const content = await fs.readFile(path);
  assert.deepEqual(
    content.subarray(0, Buffer.byteLength(edited)),
    Buffer.from(edited),
  );
  assert.equal(
    corrected.pipelineState.pendingEdit.preEditorHash,
    hash(content),
  );
});

test("legacy placement windows without an answer marker present fresh slots without charging rounds", async (t) => {
  const f = await fixture(t, "external", "lazy");
  const first = (await f.start({ proactiveClarification: true })).run;
  const roots = ["setup-a", "setup-b"].map((name) => join(f.root, name));
  const state = first.pipelineState;
  await legacyRecord(f, first, {
    patch: (saved) => {
      saved.pipelineState = {
        ...saved.pipelineState,
        pendingEdit: {
          ...state.pendingEdit,
          id: "legacy-placement-window",
          action: "clarification-answers",
        },
        pauseReason: "placement_conflict",
        clarificationReady: true,
        inspection: {
          ...state.inspection,
          roots: [...state.inspection.roots, ...roots],
          entries: [
            ...state.inspection.entries,
            ...roots.map((path) => ({ path, kind: "missing", hash: null })),
          ],
          scopeBindings: [
            ...state.inspection.scopeBindings,
            ...roots.map((path) => ({ path, hash: hash(path) })),
          ],
          candidates: roots.map((rootPath) => ({
            configurationPath: join(rootPath, "agent-runner.json"),
            placement: "external",
            rootPath,
            artifactPath: join(rootPath, "artifacts"),
            protectionHash: hash(rootPath),
          })),
        },
      };
      saved.pause = {
        reason: "placement_conflict",
        resumeState: "CLARIFY",
        inputRequest: {
          ...saved.pause.inputRequest,
          id: "legacy-placement-window",
          questions: [
            {
              id: "q1",
              question:
                "Select the infrastructure placement and exact configuration path from the inspected candidates.",
              rationale:
                "Competing setups cannot be merged or selected implicitly.",
              options: [],
            },
          ],
        },
      };
      return saved;
    },
  });
  const control = initControl(f);
  const legacy = await control.runStatus({ runId: first.runId });
  assert.equal(legacy.pendingInput, null);
  assert.deepEqual(legacy.pause.nextActions, [
    { type: "resume", action: null },
  ]);
  await assert.rejects(
    f.runner.previewInput({
      runId: first.runId,
      requestId: "legacy-placement-window",
      expectedRevision: first.revision,
      answers: [{ questionId: "q1", answer: "placement: external" }],
    }),
    { code: "ERR_STALE_INPUT_REQUEST" },
  );
  const presented = (await f.runner.resume({ runId: first.runId })).run;
  assert.equal(presented.pipelineState.clarificationRounds, 0);
  assert.equal(presented.pipelineState.answerRound.number, 1);
  assert.equal(presented.pipelineState.pauseReason, "clarification_required");
  assert.notEqual(presented.pause.inputRequest.id, "legacy-placement-window");
  const content = await fs.readFile(
    presented.pipelineState.pendingEdit.transcriptPath,
    "utf8",
  );
  assert.match(content, /^## Round 1$/mu);
  assert.match(content, /^<!-- Write the answer here\. -->$/mu);
  const status = await control.runStatus({ runId: first.runId });
  assert.equal(status.pendingInput.id, presented.pause.inputRequest.id);
  const preview = await f.runner.previewInput({
    runId: first.runId,
    requestId: presented.pause.inputRequest.id,
    expectedRevision: presented.revision,
    answers: [{ questionId: "q1", answer: "Retain the explicit selection." }],
  });
  assert.match(preview.responseHash, /^[a-f0-9]{64}$/u);
  assert.equal(f.calls.length, 0);
});
