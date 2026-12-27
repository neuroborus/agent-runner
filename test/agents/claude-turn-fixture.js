import assert from "node:assert/strict";

import { claudeArguments, createFixture, hasCode } from "./claude-fixture.js";

export function hasDiagnostic(code, diagnosticClass) {
  return (error) =>
    hasCode(code)(error) && error.diagnosticClass === diagnosticClass;
}

export function createSerialTurnFixture() {
  let respondToTurn;
  const { adapter, calls } = createFixture({
    handle({ call }) {
      if (claudeArguments(call)?.includes("-p")) return respondToTurn(call);
    },
  });
  return {
    calls,
    probe: adapter.probe,
    async run(turnRequest, respond) {
      assert.equal(respondToTurn, undefined);
      calls.length = 0;
      respondToTurn = respond;
      try {
        return await adapter.run(turnRequest);
      } finally {
        respondToTurn = undefined;
      }
    },
  };
}
