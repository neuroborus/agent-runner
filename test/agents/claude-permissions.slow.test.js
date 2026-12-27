import assert from "node:assert/strict";
import test from "node:test";

import { CLAUDE_PERMISSION_REASON_CODES } from "../../src/agents/claude/stream.js";
import { normalizeAdapterFailure } from "../../src/agents/index.js";

import {
  CHILD_SESSION,
  FRESH_SESSION,
  SOURCE_SESSION,
  request,
  result,
  turnCalls,
} from "./claude-fixture.js";
import {
  createSerialTurnFixture,
  hasDiagnostic,
} from "./claude-turn-fixture.js";

test("classifies Claude permission denials by uniquely matched native reasons", async (t) => {
  const fixture = createSerialTurnFixture();
  const bash = (command, id) => ({
    tool_name: "Bash",
    tool_use_id: id,
    tool_input: { command },
  });
  const unknown = bash("touch generated.txt", "call-1");
  const reason = (fields = {}) => ({
    type: "system",
    subtype: "permission_denied",
    session_id: FRESH_SESSION,
    tool_name: "Bash",
    tool_use_id: "call-1",
    decision_reason_type: "classifier",
    decision_reason_code: "memory_paused",
    decision_reason: "PRIVATE_REASON",
    message: "PRIVATE_MESSAGE",
    uuid: "private-uuid",
    ...fields,
  });
  const init = (sessionId = FRESH_SESSION) => ({
    type: "system",
    subtype: "init",
    session_id: sessionId,
  });
  const fallback = "permission_bash_unclassified";
  for (const [name, records, denials, diagnosticClass, options = {}] of [
    ...CLAUDE_PERMISSION_REASON_CODES.filter(
      (code) => code !== "memory_paused",
    ).map((code) => [
      `matched ${code}`,
      [reason({ decision_reason_code: code })],
      [unknown],
      `permission_reason_${code}`,
    ]),
    [
      "conflicting initialization",
      [reason(), init(CHILD_SESSION)],
      [unknown],
      fallback,
    ],
    ["protocol corruption", [reason(), "bad-json"], [unknown], fallback],
    [
      "mismatched continuation",
      [reason()],
      [unknown],
      fallback,
      { session: { id: SOURCE_SESSION, mode: "continue" } },
    ],
    [
      "mismatched fork lineage",
      [reason()],
      [unknown],
      fallback,
      { session: { id: FRESH_SESSION, mode: "fork" } },
    ],
    [
      "shared id, first command matched",
      [reason()],
      [unknown, bash("touch other.txt", "call-1")],
      fallback,
    ],
    [
      "id shared with another tool",
      [reason()],
      [unknown, { tool_name: "Edit", tool_use_id: "call-1", tool_input: {} }],
      fallback,
    ],
    [
      "missing id",
      [reason()],
      [unknown, { tool_name: "Edit", tool_input: {} }],
      fallback,
    ],
    [
      "invalid id",
      [reason()],
      [unknown, { tool_name: "Edit", tool_use_id: "", tool_input: {} }],
      fallback,
    ],
  ])
    await t.test(`${name} (completed)`, async () => {
      const progress = [];
      const observations = [];
      const payload = result({
        permission_denials: denials,
      });
      const stdout = [init(), ...records, payload]
        .map((record) =>
          typeof record === "string" ? record : JSON.stringify(record),
        )
        .join("\n");
      await assert.rejects(
        fixture.run(
          request({
            access: "workspace-write",
            onProgress: (event) => progress.push(event),
            onObservation: (...args) => observations.push(args),
            ...(options.session === undefined
              ? {}
              : { session: options.session }),
          }),
          () => ({ stdout, stderr: "" }),
        ),
        (error) => {
          assert.ok(
            hasDiagnostic(
              "ERR_CLAUDE_PERMISSION_DENIED",
              diagnosticClass,
            )(error),
          );
          assert.equal(error.recoverable, false);
          assert.deepEqual(error.failure, {
            failureClass: diagnosticClass,
            checkpoint: "turn",
            outcome: "rejected",
            effect: "possible",
            retry: "terminal",
          });
          const normalized = normalizeAdapterFailure("claude", error);
          assert.equal(normalized.diagnosticClass, diagnosticClass);
          assert.equal(normalized.recoverable, false);
          const privateText =
            /PRIVATE_|private-uuid|touch|generated|synthetic|call-|agent-1/u;
          assert.doesNotMatch(error.message, privateText);
          assert.doesNotMatch(normalized.message, privateText);
          assert.doesNotMatch(
            JSON.stringify({ normalized, progress, observations }),
            privateText,
          );
          return true;
        },
      );
      assert.equal(turnCalls(fixture).length, 1);
    });
});
