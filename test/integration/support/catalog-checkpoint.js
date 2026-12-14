import assert from "node:assert/strict";

import { polishingPipeline } from "@agent-runner/polishing";

export async function createCatalogCheckpointRun(store, fixture, input) {
  if (input.pipelineId !== polishingPipeline.id)
    return (await store.createRun(input)).lease;

  const { pipelineState } = input;
  const { clarificationPath, repositoryBaseline } = pipelineState;
  const initialCheckpoint = fixture.transitions.find(
    ({ patch }) => patch.pipelineState?.workflowState === "POLISH",
  );
  assert.ok(initialCheckpoint, "Expected an initial POLISH checkpoint.");
  const { lease } = await store.createRun({
    ...input,
    pipelineState: {
      ...initialCheckpoint.patch.pipelineState,
      clarificationPath,
      repositoryBaseline,
    },
  });
  try {
    const turn = { role: "worker", phase: "polish" };
    await store.startAgentTurn(lease, turn, {
      activity: {
        actor: turn.role,
        phase: turn.phase,
        kind: "turn-started",
        message: "Started ordinary polishing.",
      },
      preparePipelineState: (state) => ({ ...state, polishStarted: true }),
    });
    // Ordinary retirement leaves completion-report offers uncertified.
    await store.finishAgentTurn(lease, turn);
    if (pipelineState.workflowState === "CONFIRM") {
      // Record the prerequisite that owns publication of the finalization proof.
      const finalizationCheckpoint = fixture.transitions.find(
        ({ patch }) => patch.pipelineState?.workflowState === "FINALIZE",
      );
      assert.ok(finalizationCheckpoint, "Expected a FINALIZE checkpoint.");
      await store.transitionRun(lease, {
        pipelineState: {
          ...finalizationCheckpoint.patch.pipelineState,
          clarificationPath,
          repositoryBaseline,
        },
      });
    }
    await store.transitionRun(lease, { pipelineState });
    return lease;
  } catch (cause) {
    await lease.release();
    throw cause;
  }
}
