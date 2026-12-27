import assert from "node:assert/strict";
import test from "node:test";

import { normalizePipelineState } from "../src/workflow-contract.js";
import {
  REQUIRED_CHECKS,
  checkAndFix,
  bootstrapReady,
  clarificationReady,
  reconciliationResolved,
  createFixture,
  implementationCompleted,
  finalizationPassed,
  finalizationFailed,
  resolution,
} from "./support/index.js";

const command = REQUIRED_CHECKS[0].command;
const blocked = (target = command) => ({
  status: "BLOCKED",
  blockers: [
    { command: target, reason: "unavailable", evidence: ["Unavailable."] },
  ],
});
const ready = { status: "READY", blockers: [] };

const bootstrapTurns = (mode, worker = bootstrapReady("Worker")) => [
  clarificationReady(),
  worker,
  ...(mode === "lazy" ? [] : [reconciliationResolved()]),
];

for (const [mode, checkpoint] of [
  ["lazy", "CHECK_AND_FIX"],
  ["combined", "RESOLVE_FINDINGS"],
]) {
  test(`${mode} availability loss blocks ${checkpoint} in the same invocation and retries`, async (t) => {
    let unavailable = true;
    const fixture = await createFixture(t, {
      mode,
      worker: bootstrapTurns(mode),
      workWorker: [
        implementationCompleted(),
        ...(mode === "independent" ? [] : [checkAndFix()]),
        ...(checkpoint === "RESOLVE_FINDINGS"
          ? [
              finalizationFailed("F1"),
              resolution({ id: "F1", decision: "FIX" }),
              checkAndFix(),
            ]
          : []),
        finalizationPassed(),
      ],
      onRequirementInspection() {
        return unavailable &&
          fixture.currentRun.pipelineState.workflowState === checkpoint
          ? blocked()
          : ready;
      },
    });
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "environment_blocked");
    assert.equal(paused.pause.resumeState, checkpoint);
    assert.deepEqual(paused.pipelineState.completedCommits, []);
    const turns = Object.values(fixture.calls).flat().length;
    await fixture.run();
    assert.equal(Object.values(fixture.calls).flat().length, turns);
    unavailable = false;
    assert.equal((await fixture.run()).pipelineState.workflowState, "DONE");
    assert.doesNotThrow(() =>
      normalizePipelineState(fixture.currentRun.pipelineState),
    );
  });
}
