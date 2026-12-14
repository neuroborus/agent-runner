import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { createClarificationService } from "../../../src/clarifications/index.js";

import {
  acceptInitEdit,
  acceptInitQuestionAppend,
  acceptInitResult,
  assertInitState,
  authorizeInitEdit,
  correctInitSelection,
  createInitState,
  evaluateInitSelectors,
  initPipeline,
  prepareInitTurn,
  summarizeSelectors,
} from "../src/index.js";
import { selectorBaseline } from "../src/selectors.js";

const sha256 = (value) => createHash("sha256").update(value).digest("hex");
const HASH = "a".repeat(64);
const OTHER = "b".repeat(64);
const TEMPLATE =
  "# Clarifications\n\n## Context\n\n<!-- Optional user context. -->\n";
const QUESTION = {
  question: "Which checks define acceptance?",
  whyItMatters: "The setup must preserve the agreed checks.",
};
const setup = {
  schemaVersion: 1,
  projectPath: "/work/project",
  taskPath: "/state/task",
  artifactRoot: "artifacts",
  configurationPaths: [],
  candidates: [],
  documents: { instructions: [], checks: [], skills: [], guidance: [] },
  controlPaths: [],
  roots: ["/work/project"],
  scopeBindings: ["/work/project", "/state/task"].map((path) => ({
    path,
    hash: HASH,
  })),
  entries: [],
  snapshotHash: HASH,
};
const current = { placement: null, configurationPath: null };
const unbound = { placement: null, configurationPath: null };
const baseline = (transcript, outside = null) => ({
  transcript: summarizeSelectors(transcript),
  outside: outside === null ? null : summarizeSelectors(outside),
});
const evaluate = (evidence, known, options = {}) =>
  evaluateInitSelectors({
    baseline: known,
    evidence: { slots: null, outside: null, pristine: false, ...evidence },
    current: options.current ?? current,
    explicit: options.explicit ?? unbound,
    candidates: options.candidates,
  });

test("selector summaries stay fixed-size and attribution respects per-kind count bounds", () => {
  assert.deepEqual(
    summarizeSelectors(
      "placement: external\nplacement: integrated\n placement: external\n",
    ),
    {
      placement: { count: 2, valueHash: null },
      configurationPath: { count: 0, valueHash: null },
    },
  );
  assert.deepEqual(
    summarizeSelectors("configurationPath: /a.json\nconfigurationPath: /a.json")
      .configurationPath,
    { count: 2, valueHash: sha256("/a.json") },
  );
  const context = `${TEMPLATE}placement: external\n`;
  const known = baseline(context, context);
  const adopted = (outcome) => outcome.selection;
  // Bound operator slots win; selector-shaped question text is never evidence.
  assert.deepEqual(
    adopted(
      evaluate(
        {
          content: `${context}placement: external\n### A1\n\nplacement: integrated`,
          slots: ["placement: integrated"],
          outside: context,
        },
        known,
      ),
    ),
    { placement: "integrated", configurationPath: null },
  );
  assert.deepEqual(
    adopted(
      evaluate(
        {
          content: `${context}placement: integrated\n`,
          slots: [null],
          outside: context,
        },
        known,
      ),
    ),
    current,
  );
  // New outside Context selectors compare per kind with their own baseline.
  const path = "configurationPath: /work/selected/agent-runner.json";
  assert.deepEqual(
    adopted(
      evaluate(
        { content: "", slots: [null], outside: `${context}${path}\n` },
        known,
      ),
    ),
    { placement: null, configurationPath: "/work/selected/agent-runner.json" },
  );
  for (const [outside, outcome] of [
    [`${context}placement: external\n`, { placement: "external" }],
    [TEMPLATE.concat("placement: integrated\n"), { placement: "integrated" }],
    [`${context}placement: integrated\n`, { correction: "unattributed" }],
    [
      `${context}placement: integrated\nplacement: integrated\n`,
      { correction: "unattributed" },
    ],
  ]) {
    const result = evaluate({ content: "", slots: [null], outside }, known);
    if (outcome.correction) assert.deepEqual(result, outcome);
    else assert.equal(result.selection.placement, outcome.placement);
  }
  // Proactive windows compare their available text with the transcript baseline.
  const proactive = { content: `${TEMPLATE}placement: external\n` };
  assert.equal(
    evaluate(proactive, baseline(TEMPLATE)).selection.placement,
    "external",
  );
  assert.deepEqual(evaluate(proactive, null), { correction: "unattributed" });
  assert.equal(
    evaluate({ ...proactive, pristine: true }, null).selection.placement,
    "external",
  );
  assert.deepEqual(
    evaluate(proactive, null, {
      current: { placement: "external", configurationPath: null },
    }).selection,
    { placement: "external", configurationPath: null },
  );
  assert.deepEqual(
    evaluate({ content: "", slots: ["placement: external"] }, known, {
      current: { placement: "integrated", configurationPath: null },
      explicit: { placement: "integrated", configurationPath: null },
    }),
    { correction: "explicit_conflict" },
  );
});

test("attribution rejects non-canonical paths and cross-kind conflicts with explicit input", () => {
  const known = baseline(TEMPLATE, TEMPLATE);
  for (const path of [
    "/work/../escape.json",
    "/work/./a.json",
    "/work//a.json",
  ])
    assert.deepEqual(
      evaluate(
        {
          content: "",
          slots: [`configurationPath: ${path}`],
          outside: TEMPLATE,
        },
        known,
      ),
      { correction: "unattributed" },
    );
  const integrated = {
    placement: "integrated",
    rootPath: "/work/project",
    configurationPath: "/work/project/artifacts/agent-runner.json",
    artifactPath: "/work/project/artifacts",
    protectionHash: HASH,
  };
  const external = {
    ...integrated,
    placement: "external",
    rootPath: "/work/setup",
    configurationPath: "/work/setup/agent-runner.json",
  };
  const pinned = {
    placement: null,
    configurationPath: integrated.configurationPath,
  };
  const slot = (line) => ({ content: "", slots: [line], outside: TEMPLATE });
  // The saved inspection proves an attributed placement contradicts the
  // explicitly selected configuration, so the explicit selection is retained.
  assert.deepEqual(
    evaluate(slot("placement: external"), known, {
      current: pinned,
      explicit: pinned,
      candidates: [integrated, external],
    }),
    { correction: "explicit_conflict" },
  );
  assert.deepEqual(
    evaluate(
      slot(`configurationPath: ${integrated.configurationPath}`),
      known,
      {
        current: { placement: "external", configurationPath: null },
        explicit: { placement: "external", configurationPath: null },
        candidates: [integrated, external],
      },
    ),
    { correction: "explicit_conflict" },
  );
  assert.deepEqual(
    evaluate(slot("placement: integrated"), known, {
      current: pinned,
      explicit: pinned,
      candidates: [integrated, external],
    }).selection,
    {
      placement: "integrated",
      configurationPath: integrated.configurationPath,
    },
  );
  // Without explicit input of the other kind, reinspection still decides.
  assert.deepEqual(
    evaluate(slot("placement: external"), known, {
      current: pinned,
      candidates: [integrated, external],
    }).selection,
    { placement: "external", configurationPath: integrated.configurationPath },
  );
});

test("correction guidance matches the window and the attribution rule", () => {
  const known = baseline(
    `${TEMPLATE}placement: external\nplacement: integrated\n`,
  );
  // Making mixed lines agree without adding one is still withheld.
  assert.deepEqual(
    evaluate(
      { content: `${TEMPLATE}placement: external\nplacement: external\n` },
      known,
    ),
    { correction: "unattributed" },
  );
  assert.equal(
    evaluate(
      {
        content: `${TEMPLATE}placement: external\nplacement: external\nplacement: external\n`,
      },
      known,
    ).selection.placement,
    "external",
  );
  const explanation = (action, reason) =>
    initPipeline.projections.pause({
      pipelineId: "init",
      pipelineState: {
        ...createInitState(),
        workflowState: "WAITING_FOR_USER",
        selectorCorrection: { action, reason },
      },
      pause: { reason: "selector_correction", resumeState: "CLARIFY" },
    }).explanation;
  const proactive = explanation("proactive-clarification", "unattributed");
  assert.match(proactive, /has no answer slot/u);
  assert.match(proactive, /more of them than before/u);
  assert.doesNotMatch(proactive, /fresh answer slot/u);
  assert.match(
    explanation("clarification-answers", "unattributed"),
    /fresh answer slot/u,
  );
  assert.match(
    explanation("proactive-clarification", "explicit_conflict"),
    /conflicts with the explicit CLI\/MCP placement or configuration/u,
  );
});

test("copied answered rounds and ambiguous slots supply no selectors", async (t) => {
  const artifactRoot = await mkdtemp(join(tmpdir(), "agent-runner-relocated-"));
  t.after(() => rm(artifactRoot, { recursive: true, force: true }));
  const location = {
    artifactRoot,
    transcriptPath: join(artifactRoot, "clarifications.md"),
  };
  const service = createClarificationService({ env: {}, interactive: false });
  const questions = [
    { question: "placement: external", whyItMatters: "Placement is material." },
  ];
  const initial = await service.ensureTranscript(location);
  const older = await service.appendQuestionRound({
    ...location,
    expectedHash: initial.hash,
    round: 1,
    instance: "round-a",
    questions: [
      {
        question: "configurationPath: /work/older/agent-runner.json",
        whyItMatters: "The setup uses a configuration.",
      },
      ...questions,
    ],
  });
  const olderWithCrlf = older.content
    .replace(
      "<!-- Write the answer here. -->",
      "configurationPath: /work/older/agent-runner.json",
    )
    .replace(
      "<!-- Write the answer here. -->",
      "## Context\n\nplacement: external",
    )
    .replace(/\n/gu, "\r\n");
  await writeFile(location.transcriptPath, olderWithCrlf);
  const presented = await service.appendQuestionRound({
    ...location,
    expectedHash: sha256(olderWithCrlf),
    round: 1,
    questions,
    instance: "round-b",
  });
  const answerRound = { instance: "round-b", number: 1, questions };
  async function prepare(binding) {
    let known;
    const authorization = await service.prepareEdit({
      ...location,
      expectedHash: presented.hash,
      suspendedState: "CLARIFY",
      action: binding ? "clarification-answers" : "proactive-clarification",
      answerRound: binding,
      persistPendingEdit: (_authorization, evidence) => {
        known = selectorBaseline(evidence);
      },
    });
    return { authorization, binding, known };
  }
  const bound = await prepare(answerRound);
  const proactive = await prepare(null);
  const read = async (content, window = bound) => {
    await writeFile(location.transcriptPath, content);
    const evidence = await service.readEditAnswers(window.authorization, {
      expectedHash: sha256(content),
      answerRound: window.binding,
      contextAnchor: window.known.contextAnchor,
    });
    assert.equal(evidence.hash, sha256(content));
    assert.equal(await readFile(location.transcriptPath, "utf8"), content);
    return evidence;
  };
  const context =
    "placement: integrated\nconfigurationPath: /work/selected/agent-runner.json";
  const olderOpen = "<!-- agent-runner:round round-a -->";
  const olderClose = "<!-- agent-runner:round-end round-a -->";
  const block = olderWithCrlf.slice(olderWithCrlf.indexOf(olderOpen)).trimEnd();
  const legacy = block
    .slice(block.indexOf("## Round 1"), block.indexOf(olderClose))
    .trimEnd();
  for (const copy of [legacy, block]) {
    const copied = `${presented.content}\n\n${copy}\n`;
    const withContext = copied.replace(
      "<!-- Optional user context. -->",
      context,
    );
    for (const window of [bound, proactive]) {
      const copiedEvidence = await read(copied, window);
      assert.deepEqual(copiedEvidence.slots, window.binding ? [null] : null);
      assert.deepEqual(evaluate(copiedEvidence, window.known), {
        selection: current,
      });
      assert.deepEqual(
        evaluate(await read(withContext, window), window.known),
        {
          selection: {
            placement: "integrated",
            configurationPath: "/work/selected/agent-runner.json",
          },
        },
      );
    }
  }
  const spaced = presented.content.replace(
    "### Q1\n\nplacement: external",
    "### Q1\n\n\nplacement: external",
  );
  const relocated = presented.content
    .replace(block, "")
    .replace(
      "<!-- Write the answer here. -->\n\n<!-- agent-runner:round-end",
      `${block}\n\n<!-- agent-runner:round-end`,
    );
  // A relocated round with different questions is equally ambiguous.
  const other = `## Round 1\n\n### Q1\n\nplacement: integrated\n\nWhy it matters: Another question.\n\n### A1\n\n<!-- Write the answer here. -->`;
  const foreign = presented.content.replace(
    "<!-- Write the answer here. -->\n\n<!-- agent-runner:round-end",
    `${other}\n\n<!-- agent-runner:round-end`,
  );
  for (const edited of [spaced, relocated, foreign]) {
    assert.notEqual(edited, presented.content);
    const evidence = await read(edited);
    assert.equal(evidence.slots, null);
    assert.equal(evidence.outside, null);
    assert.equal(evidence.content, null);
    assert.deepEqual(evaluate(evidence, bound.known), {
      correction: "unattributed",
    });
  }
  // Moving only an older closing marker leaves its answers unverifiable.
  const moved = presented.content
    .replace(`${olderClose}\r\n`, "")
    .replace(
      "## Context\r\n\r\nplacement: external",
      `## Context\r\n\r\n${olderClose}\r\nplacement: external`,
    );
  assert.notEqual(moved, presented.content);
  const movedEvidence = await read(moved);
  assert.deepEqual(movedEvidence.slots, [null]);
  assert.equal(movedEvidence.content, null);
  assert.deepEqual(evaluate(movedEvidence, bound.known), {
    correction: "unattributed",
  });

  const unclosed = await read(
    `${presented.content}\n<!-- agent-runner:round round-c -->\n\n${context}\n`,
  );
  assert.deepEqual(unclosed.slots, [null]);
  assert.deepEqual(evaluate(unclosed, bound.known), {
    correction: "unattributed",
  });
});

function waiting() {
  const reserved = prepareInitTurn(createInitState(), setup, HASH);
  return acceptInitResult(reserved.state, {
    turnId: reserved.request.id,
    inspection: setup,
    transcriptHash: HASH,
    result: { status: "QUESTIONS", questions: [QUESTION], reason: "" },
  });
}
const authorization = (action, preEditorHash = OTHER) => ({
  schemaVersion: 1,
  id: `${action}-edit`,
  artifactRoot: setup.taskPath,
  transcriptPath: `${setup.taskPath}/clarifications.md`,
  suspendedState: "CLARIFY",
  action,
  preEditorHash,
});
const close = (edit, hash) => ({
  ...edit,
  authorizationId: edit.id,
  hash,
  changed: hash !== edit.preEditorHash,
});

test("answer bindings, baselines and corrections stay bounded and retain accounting", () => {
  const round = { instance: "round-1", number: 1 };
  let state = { ...waiting(), answerRound: round };
  for (const answerRound of [
    { ...round, number: 2 },
    { ...round, instance: "round 1" },
    { ...round, extra: true },
  ])
    assert.throws(() => assertInitState({ ...state, answerRound }));
  const receipt = {
    round: 1,
    instance: round.instance,
    expectedHash: HASH,
    transcript: {
      artifactRoot: setup.taskPath,
      transcriptPath: `${setup.taskPath}/clarifications.md`,
      hash: OTHER,
    },
  };
  assert.throws(
    () => acceptInitQuestionAppend(state, { ...receipt, instance: "other" }),
    /does not match/u,
  );
  state = acceptInitQuestionAppend(state, receipt);
  const answers = authorization("clarification-answers");
  const known = baseline(TEMPLATE, TEMPLATE);
  assert.throws(
    () =>
      authorizeInitEdit(state, answers, {
        ...known,
        outside: { ...known.outside, placement: { count: 0, valueHash: HASH } },
      }),
    /summary is invalid/u,
  );
  assert.throws(
    () =>
      authorizeInitEdit(state, answers, {
        ...known,
        contextAnchor: { length: 1024 * 1024 + 1, hash: HASH },
      }),
    /context anchor is invalid/u,
  );
  const authorized = authorizeInitEdit(state, answers, known);
  assert.deepEqual(authorized.selectorBaseline, known);
  assert.deepEqual(
    initPipeline.structuredInput({ pipelineState: authorized }),
    {
      answerRound: { ...round, questions: [QUESTION] },
    },
  );
  // Unbound legacy slots accept only an authorized editor close.
  assert.equal(
    initPipeline.structuredInput({
      pipelineState: {
        ...authorized,
        answerRound: null,
        selectorBaseline: baseline(TEMPLATE),
      },
    }),
    null,
  );
  const changed = sha256("changed");
  assert.throws(
    () =>
      correctInitSelection(
        authorized,
        { ...close(answers, changed), authorizationId: "stale" },
        "unattributed",
      ),
    /does not match/u,
  );
  assert.throws(
    () =>
      correctInitSelection(authorized, close(answers, OTHER), "unattributed"),
    /does not match its window/u,
  );
  const corrected = correctInitSelection(
    authorized,
    close(answers, changed),
    "unattributed",
  );
  assert.deepEqual(corrected, {
    ...authorized,
    pendingEdit: null,
    selectorBaseline: null,
    answerRound: null,
    transcriptHash: changed,
    selectorCorrection: {
      action: "clarification-answers",
      reason: "unattributed",
    },
  });
  // Transient inspection recovery validates the saved correction checkpoint.
  const run = {
    pipelineId: "init",
    taskPath: setup.taskPath,
    pipelineState: corrected,
    activeTurn: null,
    pause: {
      reason: "init_inspection_failed",
      code: "ERR_INIT_INSPECTION",
      resumeState: "CLARIFY",
      inspectionFailure: {
        phase: "preparation",
        constraint: "inspection_unavailable",
      },
    },
  };
  initPipeline.workflow.validateRun(run);
  const paused = {
    ...run,
    pause: { reason: "selector_correction", resumeState: "CLARIFY" },
  };
  initPipeline.workflow.validateRun(paused);
  initPipeline.validateResumeAction(paused, null);
  const projected = initPipeline.projections.pause(paused);
  assert.match(projected.explanation, /not attributable to operator input/u);
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);

  const retry = authorizeInitEdit(
    { ...corrected, answerRound: { ...round, instance: "round-2" } },
    authorization("clarification-answers", changed),
    known,
  );
  const unchanged = acceptInitEdit(
    retry,
    close(retry.pendingEdit, retry.pendingEdit.preEditorHash),
  );
  assert.deepEqual(unchanged.selectorCorrection, corrected.selectorCorrection);
  assert.equal(unchanged.clarificationRounds, 1);
  const accepted = acceptInitEdit(retry, close(retry.pendingEdit, HASH));
  assert.equal(accepted.selectorCorrection, null);
  assert.equal(accepted.answerRound, null);
  assert.equal(accepted.clarificationRounds, 1);
});

test("transcript shortening changes only transcript identity before the same presentation retries", () => {
  const round = { instance: "round-1", number: 1 };
  const pending = { ...waiting(), answerRound: round };
  const shortening = authorization("transcript-shortening", HASH);
  assert.throws(
    () => authorizeInitEdit(pending, shortening, baseline(TEMPLATE)),
    /cannot authorize/u,
  );
  assert.throws(
    () =>
      authorizeInitEdit(
        { ...pending, questionAppendPending: false },
        shortening,
      ),
    /cannot authorize/u,
  );
  const authorized = authorizeInitEdit(pending, shortening);
  assert.equal(
    initPipeline.structuredInput({ pipelineState: authorized }),
    null,
  );
  const projected = initPipeline.projections.pause({
    pipelineId: "init",
    pipelineState: authorized,
    pause: { reason: "clarification_required", resumeState: "CLARIFY" },
  });
  assert.match(projected.explanation, /cannot fit the next question/u);
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);
  const shortened = acceptInitEdit(authorized, close(shortening, OTHER));
  assert.deepEqual(shortened, {
    ...pending,
    transcriptHash: OTHER,
  });
  assert.deepEqual(
    acceptInitEdit(authorized, close(shortening, HASH)),
    pending,
  );
  // A pending answer correction keeps its evidence through shortening.
  const correction = {
    action: "clarification-answers",
    reason: "unattributed",
  };
  const correcting = authorizeInitEdit(
    { ...pending, selectorCorrection: correction },
    shortening,
  );
  assert.deepEqual(
    acceptInitEdit(correcting, close(shortening, OTHER)).selectorCorrection,
    correction,
  );
});
