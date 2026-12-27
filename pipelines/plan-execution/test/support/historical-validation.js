import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";

import { planExecutionPipeline } from "../../src/index.js";
import { HISTORICAL_VALIDATION_INSTRUCTIONS } from "../../src/prompts.js";
import {
  CHECK_AND_FIX_SCHEMA,
  FINDING_RECOVERY_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
} from "../../src/schemas.js";
import { normalizePipelineState } from "../../src/workflow-contract.js";
import {
  bootstrapReady,
  checkAndFix,
  clarificationReady,
  createFixture,
  finalizationFailed,
  finalizationPassed,
  finalizationWithTrustedCheck,
  implementationCompleted,
  reconciliationResolved,
  resolution,
  reviewFindings,
  trustedValidationSnapshot,
} from "./runtime.js";

export const stop = (base = implementationCompleted()) => ({
  ...base,
  status: "VALIDATION_POLICY_BLOCKED",
  ...Object.fromEntries(
    Object.entries(base)
      .filter(([key]) => key !== "status")
      .map(([key, value]) => [key, Array.isArray(value) ? [] : ""]),
  ),
  reason: "The frozen task makes the proven execution irrecoverable.",
  evidence: [
    "The Worker disclosed executing the reserved synthetic check before FINALIZE.",
    "Task policy: execution before FINALIZE makes this run ineligible for acceptance.",
    "Disclosure and later checks cannot satisfy that explicit ineligibility rule.",
  ],
});

export async function assertBlockedDisclosureRetention(t, mode, phase) {
  const base =
    phase === "RESOLVE_FINDINGS"
      ? resolution({ id: "F1", decision: "FIX" })
      : implementationCompleted();
  const blocked = {
    ...base,
    status: "BLOCKED",
    reason: "A synthetic prerequisite is temporarily unavailable.",
    evidence: [
      "Historical disclosure solely in blocked evidence: the reserved synthetic check ran early without acceptance credit.",
    ],
  };
  if (phase === "RESOLVE_FINDINGS") blocked.decisions = [];
  else blocked.summary = "";
  const convergence = mode === "independent" ? [] : [checkAndFix()];
  const restated = mode === "combined" && phase === "RESOLVE_FINDINGS";
  const invalid = resolution({ id: "F1", decision: "FIX" });
  invalid.decisions[0].reason = "";
  const fixture = await createFixture(t, {
    mode,
    workWorker: [
      ...(phase === "IMPLEMENT" ? [blocked] : []),
      implementationCompleted(),
      ...(phase === "CHECK_AND_FIX" ? [blocked] : []),
      ...convergence,
      ...(phase === "RESOLVE_FINDINGS"
        ? [
            finalizationFailed("F1"),
            ...(restated ? [invalid] : []),
            blocked,
            resolution({ id: "F1", decision: "FIX" }),
            ...convergence,
          ]
        : []),
      finalizationPassed(),
    ],
    async onRoleRun(_role, request) {
      if (
        restated &&
        request.schema === FINDING_RESOLUTION_SCHEMA &&
        request.access === "workspace-write"
      )
        await writeFile(join(request.cwd, "safe-repair.txt"), "safe repair\n");
    },
  });
  const paused = await fixture.run();
  assert.equal(
    paused.pause?.reason,
    "environment_blocked",
    JSON.stringify(paused.pause),
  );
  assert.deepEqual(
    paused.pipelineState.workReports.find(
      (entry) => entry.status === "BLOCKED",
    ),
    {
      step: 1,
      phase,
      status: "BLOCKED",
      reason: blocked.reason,
      evidence: blocked.evidence,
    },
  );
  assert.equal(
    paused.pipelineState.finalizationResult?.status === "PASS",
    false,
  );
  fixture.persistPipelineState(
    JSON.parse(JSON.stringify(paused.pipelineState)),
  );
  const before = Object.fromEntries(
    Object.entries(fixture.calls).map(([role, calls]) => [role, calls.length]),
  );
  const done = await fixture.run();
  assert.equal(
    done.pipelineState.workflowState,
    "DONE",
    JSON.stringify(done.pause),
  );
  for (const role of ["worker", "reviewer"])
    for (const request of fixture.calls[role].slice(before[role])) {
      if (request.access === "local-commit") continue;
      for (const prompt of [request.prompt, request.recoveryPrompt])
        for (const fact of [blocked.reason, blocked.evidence[0]])
          assert.ok(prompt.includes(fact));
    }
  assert.deepEqual(
    done.pipelineState.requiredChecks,
    finalizationPassed().requiredChecks,
  );
  if (restated)
    assert.deepEqual(
      fixture.calls.worker
        .filter(({ schema }) =>
          [FINDING_RESOLUTION_SCHEMA, FINDING_RECOVERY_SCHEMA].includes(schema),
        )
        .map(({ access }) => access),
      ["workspace-write", "read-only", "read-only"],
    );
  assert.doesNotThrow(() =>
    normalizePipelineState(JSON.parse(JSON.stringify(done.pipelineState))),
  );
}

export async function assertPolicyStopPrecedence(t, mode, phase) {
  const base =
    phase === "FINALIZE"
      ? finalizationPassed()
      : phase === "CHECK_AND_FIX"
        ? checkAndFix()
        : phase === "RESOLVE_FINDINGS"
          ? resolution({ id: "R1", decision: "FIX" })
          : implementationCompleted();
  const worker =
    phase === "IMPLEMENT"
      ? [stop(base)]
      : [
          implementationCompleted(),
          ...(phase === "CHECK_AND_FIX"
            ? []
            : mode === "independent"
              ? []
              : [checkAndFix()]),
          stop(base),
        ];
  let trustedRuns = 0;
  const trustedValidation = trustedValidationSnapshot();
  const bootstrap = (role) => ({
    ...bootstrapReady(role),
    requiredChecks:
      finalizationWithTrustedCheck(trustedValidation).requiredChecks,
  });
  const fixture = await createFixture(t, {
    worker: [
      clarificationReady(),
      bootstrap("Worker"),
      ...(mode === "lazy" ? [] : [reconciliationResolved()]),
    ],
    reviewer: [bootstrap("Reviewer")],
    mode,
    workWorker: worker,
    ...(phase === "RESOLVE_FINDINGS"
      ? { workReviewer: [reviewFindings("R1")] }
      : {}),
    modeSettings: { trustedChecks: ["service-check"] },
    trustedValidation,
    async onRoleRun(_role, request) {
      if (
        mode === "combined" &&
        phase === "CHECK_AND_FIX" &&
        request.schema === CHECK_AND_FIX_SCHEMA
      )
        await writeFile(join(request.cwd, "safe-repair.txt"), "safe repair\n");
    },
    onTrustedValidation() {
      trustedRuns++;
      throw new Error("No checks may launch after a policy stop");
    },
  });
  const paused = await fixture.run({ trustedChecks: ["service-check"] });
  assert.equal(
    paused.pause?.reason,
    "validation_policy_blocked",
    JSON.stringify(paused.pause),
  );
  assert.equal(paused.pause.checkpoint, phase);
  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pipelineState.completedCommits.length, 0);
  assert.equal(trustedRuns, 0);
  if (phase === "CHECK_AND_FIX" && mode === "combined")
    assert.equal(paused.counters.fixRounds, 1);
  assert.equal(paused.pipelineState.finalizationResult, null);
  const projection = planExecutionPipeline.projections.pause(paused);
  assert.deepEqual(projection.nextActions, []);
  assert.deepEqual(projection.evidence, stop().evidence);
  assert.match(projection.explanation, /cannot waive/u);
  for (const action of [
    null,
    { type: "extra-fix-rounds", amount: 1 },
    { type: "override-finding", findingId: "R1" },
  ])
    assert.throws(
      () => planExecutionPipeline.validateResumeAction(paused, action),
      /no retry or override/u,
    );
  const request = fixture.calls.worker.at(-1);
  assert.ok(request.prompt.includes(HISTORICAL_VALIDATION_INSTRUCTIONS));
  assert.ok(
    request.recoveryPrompt.includes(HISTORICAL_VALIDATION_INSTRUCTIONS),
  );
  assert.deepEqual(
    planExecutionPipeline.migrations[40](paused),
    paused.pipelineState,
  );
}
