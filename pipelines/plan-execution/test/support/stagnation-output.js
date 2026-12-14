import {
  createFixture,
  finalizationPassed,
  implementationCompleted,
  resolution,
  reviewFindings,
  stagnation,
} from "./runtime.js";

export const STAGNATION_OUTPUT_SETTINGS = Object.freeze({
  maxSameFindingRounds: 10,
  stagnationWindowRounds: 1,
});
export const STAGNATION_SEMANTIC = Object.freeze({
  role: "arbiter",
  phase: "stagnation",
  contract: "stagnation",
  field: "result",
  constraint: "stagnation-semantic-contract",
});
export const STAGNATION_FALLBACK = Object.freeze({
  ...STAGNATION_SEMANTIC,
  constraint: "semantic-contract",
});

// An exact-shape reconsideration that names no finding fails only the
// stagnation normalizer's semantic contract.
export const rejectedStagnation = () => stagnation("RECONSIDER_FINDINGS", []);

export function stagnationOutputFixture(t, arbiter, options = {}) {
  return createFixture(t, {
    arbiter,
    workReviewer: [reviewFindings("R1"), reviewFindings("R2")],
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      finalizationPassed(),
      resolution({ id: "R2", decision: "FIX" }),
      finalizationPassed(),
    ],
    ...options,
  });
}

export function stagnationCorrections(run) {
  return run.pipelineState.bootstrapCorrections.filter(({ diagnostics }) =>
    diagnostics.every(({ phase }) => phase === "stagnation"),
  );
}
