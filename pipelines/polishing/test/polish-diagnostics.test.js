import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import test from "node:test";

import { main } from "../../../src/index.js";
import { createMcpControlPlane } from "../../../src/mcp/index.js";
import { createRunner } from "../../../src/runner/index.js";
import { createRunStore } from "../../../src/state/index.js";
import { polishingPipeline } from "../src/index.js";
import { POLISH_SCHEMA } from "../src/schemas.js";
import {
  assertRun,
  normalizePolishResult,
  polishDiagnostic,
} from "../src/workflow-contract.js";
import {
  bootstrapReady,
  clarificationReady,
  createFixture,
  createIntegrationFixture,
  matchesSchemaSubset,
  polishingBlocked,
  polishingCompleted,
  productDecision,
  reconciliationResolved,
} from "./support/index.js";

const SENTINEL = "SENTINEL_POLISH_EVIDENCE_VALUE";
const SENTINEL_PATTERN = /SENTINEL_POLISH_EVIDENCE_VALUE/u;
const PLAIN = "^[^\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029]";
const contextual = (field, constraint) => ({
  role: "worker",
  phase: "polishing",
  contract: "polishing",
  field,
  constraint,
});
const blocked = (patch) => ({ ...polishingBlocked(), ...patch });
const completed = (patch) => ({ ...polishingCompleted(), ...patch });
const policyBlocked = () => ({
  ...polishingBlocked(),
  status: "VALIDATION_POLICY_BLOCKED",
  evidence: ["Execution proof.", "Governing requirement.", "No disposition."],
});
const decision = () =>
  productDecision({
    status: "PRODUCT_DECISION_REQUIRED",
    summary: "",
    reason: "",
  });
const invalidCompletion = () => completed({ evidence: [SENTINEL] });
// A BLOCKED rejection is never eligible for the completion-report restatement.
const invalidBlocked = () => blocked({ options: [SENTINEL] });
const polishTurns = (fixture) =>
  fixture.calls.worker.filter(({ schema }) => schema === POLISH_SCHEMA);
const assertRejected = (report, field, constraint) =>
  assert.throws(
    () => normalizePolishResult(report),
    (error) => {
      assert.equal(error.code, "ERR_INVALID_POLISHING_OUTPUT");
      assert.deepEqual(error.diagnostic, { field, constraint });
      assert.doesNotMatch(
        error.message + JSON.stringify(error.diagnostic),
        SENTINEL_PATTERN,
      );
      return true;
    },
  );

test("initial POLISH schema adds only portable patterns to its own fields", () => {
  const text = { type: "string", maxLength: 4_000, pattern: `${PLAIN}*$` };
  const item = { type: "string", maxLength: 4_000, pattern: `${PLAIN}+$` };
  assert.deepEqual(POLISH_SCHEMA.properties.summary, {
    type: "string",
    maxLength: 20_000,
    pattern: "^[^\\u0000\\u2028\\u2029]*$",
  });
  for (const field of ["reason", "question", "whyBlocked"])
    assert.deepEqual(POLISH_SCHEMA.properties[field], text);
  assert.deepEqual(POLISH_SCHEMA.properties.options, {
    type: "array",
    maxItems: 16,
    items: item,
  });
  assert.deepEqual(POLISH_SCHEMA.properties.evidence, {
    type: "array",
    maxItems: 32,
    items: item,
  });
  const keywords = new Set();
  const collect = (value) => {
    if (value === null || typeof value !== "object") return;
    for (const [key, child] of Object.entries(value)) {
      keywords.add(key);
      collect(child);
    }
  };
  collect(POLISH_SCHEMA);
  for (const keyword of [
    "minLength",
    "minItems",
    "anyOf",
    "oneOf",
    "allOf",
    "not",
    "if",
    "then",
    "else",
    "dependentRequired",
    "dependentSchemas",
  ])
    assert.equal(keywords.has(keyword), false, keyword);
});

test("valid initial POLISH outcomes keep their normalized results", () => {
  const markdown = "## Result\n\n- Polished the change.\n- Reviewed it.";
  for (const [report, expected] of [
    [
      polishingCompleted(),
      { status: "COMPLETED", summary: polishingCompleted().summary },
    ],
    [
      completed({ summary: markdown }),
      { status: "COMPLETED", summary: markdown },
    ],
    [
      polishingBlocked(),
      {
        status: "BLOCKED",
        reason: polishingBlocked().reason,
        evidence: polishingBlocked().evidence,
      },
    ],
    [
      policyBlocked(),
      {
        status: "VALIDATION_POLICY_BLOCKED",
        reason: policyBlocked().reason,
        evidence: policyBlocked().evidence,
      },
    ],
    [
      decision(),
      {
        status: "PRODUCT_DECISION_REQUIRED",
        decision: {
          question: decision().question,
          options: decision().options,
          whyBlocked: decision().whyBlocked,
          evidence: decision().evidence,
        },
      },
    ],
  ]) {
    assert.equal(matchesSchemaSubset(POLISH_SCHEMA, report), true);
    assert.deepEqual(normalizePolishResult(report), expected);
  }
});

test("initial POLISH rejections carry one fixed field and constraint", () => {
  // Synthetic subset conformance only; it makes no provider-support claim.
  for (const [report, schemaAccepts, field, constraint] of [
    [
      completed({ summary: "" }),
      true,
      "summary",
      "concise-markdown-up-to-20000-characters",
    ],
    [invalidCompletion(), true, "evidence", "empty-array"],
    [
      completed({ summary: "Polished\u0000change." }),
      false,
      "summary",
      "concise-markdown-up-to-20000-characters",
    ],
    [
      blocked({ reason: "Line one.\nLine two." }),
      false,
      "reason",
      "nonempty-plain-text-up-to-4000-characters",
    ],
    [
      blocked({ evidence: ["Line one.\nLine two."] }),
      false,
      "evidence[0]",
      "nonempty-plain-text-up-to-4000-characters",
    ],
    [
      blocked({ evidence: [""] }),
      false,
      "evidence[0]",
      "nonempty-plain-text-up-to-4000-characters",
    ],
    [
      blocked({ evidence: ["   "] }),
      true,
      "evidence[0]",
      "nonempty-plain-text-up-to-4000-characters",
    ],
    [
      blocked({ evidence: [] }),
      true,
      "evidence",
      "nonempty-array-up-to-32-items",
    ],
    [blocked({ summary: "Done." }), true, "summary", "empty-string"],
    [blocked({ options: ["Variant A"] }), true, "options", "empty-array"],
    [completed({ reason: "Blocked." }), true, "reason", "empty-string"],
    [completed({ options: ["Variant A"] }), true, "options", "empty-array"],
    [
      completed({ whyBlocked: "Blocked.", evidence: [SENTINEL] }),
      true,
      "whyBlocked",
      "empty-string",
    ],
    [
      { ...policyBlocked(), options: ["Variant A"], whyBlocked: "Blocked." },
      true,
      "options",
      "empty-array",
    ],
    [{ ...decision(), summary: "Done." }, true, "summary", "empty-string"],
    [{ ...decision(), reason: "Blocked." }, true, "reason", "empty-string"],
    [completed({ status: "DONE" }), false, "status", "supported-status"],
    [
      { ...polishingCompleted(), extra: "" },
      false,
      "result",
      "exact-field-set",
    ],
    [null, false, "result", "exact-field-set"],
  ]) {
    assert.equal(matchesSchemaSubset(POLISH_SCHEMA, report), schemaAccepts);
    assertRejected(report, field, constraint);
  }
});

test("unknown initial POLISH diagnostic identities reduce to the generic contract", () => {
  for (const value of [
    {
      field: "options[15]",
      constraint: "nonempty-plain-text-up-to-4000-characters",
    },
    {
      field: "evidence[31]",
      constraint: "nonempty-plain-text-up-to-4000-characters",
    },
    { field: "evidence", constraint: "exactly-three-policy-evidence-items" },
  ])
    assert.deepEqual(polishDiagnostic(value), value);
  for (const value of [
    null,
    {
      field: "evidence[31]",
      constraint: "exactly-three-policy-evidence-items",
    },
    { field: "status", constraint: "empty-string" },
    {
      field: "summary",
      constraint: "nonempty-plain-text-up-to-4000-characters",
    },
    { field: SENTINEL, constraint: "empty-array" },
    { field: "options[16]", constraint: "empty-array" },
    { field: "evidence[32]", constraint: "empty-array" },
    { field: "checks", constraint: "empty-array" },
    { field: "evidence", constraint: SENTINEL },
    { field: "evidence", constraint: "empty-array\n" },
  ])
    assert.deepEqual(polishDiagnostic(value), {
      field: "result",
      constraint: "semantic-contract",
    });
});

test("a rejected initial report fails durably with bounded evidence and retained safe edits", async (t) => {
  let atPolish;
  const fixture = await createIntegrationFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      invalidBlocked(),
    ],
    reviewer: [bootstrapReady("Reviewer")],
    async onRoleRun(role, request, _count, { projectPath }) {
      if (role !== "worker" || request.schema !== POLISH_SCHEMA) return;
      assert.equal(request.access, "workspace-write");
      atPolish = structuredClone(fixture.currentRun);
      await writeFile(join(projectPath, "polished.txt"), "polished change\n");
    },
  });
  const { projectPath } = fixture;
  const before = await fixture.runtime.git.snapshot({ projectPath });
  await assert.rejects(fixture.run(), (error) => {
    assert.equal(error.code, "ERR_INVALID_POLISHING_OUTPUT");
    assert.equal(
      error.message,
      "Structured polishing result violates its contract.",
    );
    assert.deepEqual(error.diagnostic, contextual("options", "empty-array"));
    assert.doesNotMatch(
      String(error) + JSON.stringify(error),
      SENTINEL_PATTERN,
    );
    return true;
  });
  const after = await fixture.runtime.git.snapshot({ projectPath });
  const failed = structuredClone(fixture.currentRun);
  assertRun(failed);
  assert.equal(failed.pipelineState.workflowState, "FAILED");
  assert.deepEqual(failed.pause, {
    reason: "internal_failure",
    code: "ERR_INVALID_POLISHING_OUTPUT",
    diagnostic: contextual("options", "empty-array"),
  });
  assert.equal(failed.activeTurn, null);
  assert.equal(
    await readFile(join(projectPath, "polished.txt"), "utf8"),
    "polished change\n",
  );
  assert.equal(
    failed.pipelineState.repositoryBaseline.contentFingerprint,
    after.contentFingerprint,
  );
  assert.equal(after.indexFingerprint, before.indexFingerprint);
  assert.equal(after.head, before.head);
  assert.equal(
    failed.pipelineState.polishSummary,
    atPolish.pipelineState.polishSummary,
  );
  assert.deepEqual(
    failed.pipelineState.workReports,
    atPolish.pipelineState.workReports,
  );
  assert.equal(
    failed.pipelineState.workReports.some(({ phase }) => phase === "POLISH"),
    false,
  );
  assert.deepEqual(failed.counters, atPolish.counters);
  assert.equal(fixture.calls.worker.length, 4);
  assert.equal(polishTurns(fixture).length, 1);
  const [request] = polishTurns(fixture);
  for (const prompt of [request.prompt, request.recoveryPrompt])
    for (const rule of [
      /4000 UTF-16/u,
      /U\+0000–U\+001F/u,
      /U\+007F–U\+009F/u,
      /U\+2028/u,
      /COMPLETED[^\n]*20000 UTF-16[^\n]*newlines are allowed/u,
      /BLOCKED[^\n]*1–32 plain-text evidence/u,
      /VALIDATION_POLICY_BLOCKED[^\n]*exactly three/u,
      /PRODUCT_DECISION_REQUIRED[^\n]*at most 16 plain-text/u,
    ])
      assert.match(prompt, rule);
  assert.ok(
    fixture.transitions.every(
      ({ patch }) => patch.pipelineState?.workflowState !== "HANDOFF",
    ),
  );

  const recovered = await fixture.recover();
  assert.deepEqual(recovered, failed);
  const projection = polishingPipeline.projections.pause(recovered);
  assert.deepEqual(projection.evidence, ["polishing: options (empty-array)."]);
  assert.deepEqual(projection.nextActions, []);
  assert.equal(projection.resumeState, null);
  const status = { run: recovered, directoryPath: fixture.directoryPath };
  const control = createMcpControlPlane({
    runner: { status: async () => status },
    runStore: { inspectRunLeaseOwner: async () => ({ status: "none" }) },
  });
  assert.deepEqual(
    (await control.runStatus({ runId: recovered.runId })).pause,
    projection,
  );
  let output = "";
  assert.equal(
    await main(["status", "--run", recovered.runId], {
      runner: { status: async () => status },
      stdout: {
        write: (value) => {
          output += value;
        },
      },
      stderr: { write: (value) => assert.fail(value) },
    }),
    0,
  );
  assert.match(output, /polishing: options \(empty-array\)\./u);
  const journal = await readFile(
    join(fixture.directoryPath, "events.jsonl"),
    "utf8",
  );
  assert.ok(
    journal.includes(
      "Polishing failed: ERR_INVALID_POLISHING_OUTPUT (worker/polishing options: empty-array).",
    ),
  );
  assert.doesNotMatch(
    JSON.stringify(recovered) + journal + JSON.stringify(projection) + output,
    SENTINEL_PATTERN,
  );
});

test("saved unknown initial POLISH pairs stay readable with generic public evidence", async (t) => {
  const fixture = await createIntegrationFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      invalidBlocked(),
    ],
    reviewer: [bootstrapReady("Reviewer")],
  });
  await assert.rejects(fixture.run(), {
    code: "ERR_INVALID_POLISHING_OUTPUT",
  });
  const failed = await fixture.recover();
  const tampered = await fixture.persistPipelineState(
    failed.pipelineState,
    failed.counters,
    {
      ...failed.pause,
      diagnostic: contextual(
        "evidence[31]",
        "exactly-three-policy-evidence-items",
      ),
    },
  );
  const journalPath = join(fixture.directoryPath, "events.jsonl");
  const journal = await readFile(journalPath);
  const runStore = createRunStore({
    stateRoot: dirname(dirname(fixture.directoryPath)),
  });
  const runner = createRunner({ runStore });
  const { run } = await runner.status(tampered.runId);
  assert.equal(run.pipelineState.workflowState, "FAILED");
  assert.equal(run.pause.reason, "internal_failure");
  assert.equal(run.pause.code, "ERR_INVALID_POLISHING_OUTPUT");
  assert.deepEqual(run.pause, tampered.pause);
  const control = createMcpControlPlane({ runner, runStore });
  const { pause } = await control.runStatus({ runId: run.runId });
  assert.deepEqual(pause.evidence, ["polishing: result (semantic-contract)."]);
  assert.deepEqual(pause.nextActions, []);
  assert.equal(pause.resumeState, null);
  let output = "";
  assert.equal(
    await main(["status", "--run", run.runId], {
      runner,
      stdout: {
        write: (value) => {
          output += value;
        },
      },
      stderr: { write: (value) => assert.fail(value) },
    }),
    0,
  );
  assert.match(output, /polishing: result \(semantic-contract\)\./u);
  assert.doesNotMatch(output, /exactly-three-policy-evidence-items/u);
  assert.deepEqual(await readFile(journalPath), journal);
});

test("persisted initial POLISH failures project redacted or legacy evidence", async (t) => {
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      invalidBlocked(),
    ],
    reviewer: [bootstrapReady("Reviewer")],
  });
  await assert.rejects(fixture.run(), {
    code: "ERR_INVALID_POLISHING_OUTPUT",
  });
  for (const diagnostic of [
    contextual("legacyField", "legacyConstraint"),
    contextual("evidence[31]", "exactly-three-policy-evidence-items"),
  ]) {
    const unknown = structuredClone(fixture.currentRun);
    unknown.pause.diagnostic = diagnostic;
    assertRun(unknown);
    const projection = polishingPipeline.projections.pause(unknown);
    assert.deepEqual(projection.evidence, [
      "polishing: result (semantic-contract).",
    ]);
    assert.deepEqual(projection.nextActions, []);
    assert.equal(projection.resumeState, null);
  }
  const legacy = structuredClone(fixture.currentRun);
  delete legacy.pause.diagnostic;
  assertRun(legacy);
  assert.deepEqual(polishingPipeline.projections.pause(legacy).evidence, []);
});
