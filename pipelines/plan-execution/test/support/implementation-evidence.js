import assert from "node:assert/strict";

import { migratePlanExecutionStateV19 } from "../../src/index.js";
import {
  checkAndFix,
  cleanConfirmation,
  finalizationPassed,
  implementationCompleted,
} from "./runtime.js";

const calls = (fixture) => Object.values(fixture.calls).flat();

export const afterImplementation = (mode) => [
  ...(mode === "independent" ? [] : [checkAndFix(), cleanConfirmation()]),
  finalizationPassed(),
];

export async function assertConsumedLegacyCommitSettles(
  t,
  mode,
  createMigrationFixture,
) {
  const subjects = ["feat(test): add behavior", "feat(test): extend behavior"];
  let interrupted = true;
  const fixture = await createMigrationFixture(t, {
    mode,
    plan: `## Commit 1: ${subjects[0]}\n\nFirst.\n\n## Commit 2: ${subjects[1]}\n\nSecond.`,
    workWorker: [
      implementationCompleted(),
      ...afterImplementation(mode),
      implementationCompleted(),
      ...afterImplementation(mode),
    ],
    onCommitVerify() {
      if (interrupted) {
        interrupted = false;
        throw Object.assign(new Error("Verification interrupted"), {
          code: "ERR_FAKE_COMMIT_VERIFICATION",
        });
      }
    },
  });
  const paused = await fixture.run();
  assert.equal(paused.pipelineState.pendingCommit.status, "consumed");
  assert.deepEqual(paused.pipelineState.completedCommits, []);
  fixture.persistPipelineState(migratePlanExecutionStateV19(paused));
  const done = await fixture.run();
  assert.equal(
    done.pipelineState.workflowState,
    "DONE",
    JSON.stringify(done.pause),
  );
  assert.equal(done.pipelineState.completedCommits.length, 2);
  assert.deepEqual(
    calls(fixture)
      .filter(({ access }) => access === "local-commit")
      .map(({ commit }) => commit.message),
    subjects,
  );
  const [firstCommit] = done.pipelineState.completedCommits;
  const settlementIndex = fixture.transitions.findIndex(
    ({ options }) => options?.verifiedCommit === firstCommit,
  );
  const secondEvidenceIndex = fixture.transitions.findIndex(
    ({ patch }) => patch?.pipelineState?.stepImplementation?.step === 2,
  );
  assert.ok(settlementIndex >= 0, "The consumed first commit must settle.");
  assert.ok(
    secondEvidenceIndex > settlementIndex,
    "Step 2 evidence must be recorded after the first commit settles.",
  );
  const { patch } = fixture.transitions[secondEvidenceIndex];
  assert.equal(patch.pipelineState.stepImplementation.head, firstCommit);
}
