import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { planExecutionPipeline } from "../../src/index.js";
import {
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  CLEAN_CONFIRM_SCHEMA,
  FINALIZATION_SCHEMA,
  REVIEW_SCHEMA,
} from "../../src/schemas.js";
import {
  bootstrapReady,
  checkAndFix,
  clarificationReady,
  cleanConfirmation,
  createFixture,
  finalizationPassed,
  implementationCompleted,
  reconciliationResolved,
  reviewApproved,
  reviewFindings,
  reviewRejected,
  terminalConfirmation,
  terminalLazyConfirmation,
  trustedValidationSnapshot,
} from "./runtime.js";

export const ESTABLISHED = [
  "package.json",
  ".agents/skills/finalization/SKILL.md",
  "docs/OPERATOR_GUIDE.md",
];
export const SUBSTITUTED = [
  "package.json",
  ".agents/skills/finalization/SKILL.md",
  "docs/ARCHITECTURE.md",
];
export const EXPANDED = [...ESTABLISHED, "docs/ARCHITECTURE.md"];

export function finalized(infrastructure = ESTABLISHED) {
  return { ...finalizationPassed(), validationInfrastructure: infrastructure };
}

export function rejected({ mixed = false, ids = ["R1"] } = {}) {
  const findings = reviewFindings(...ids).findings.map((finding) => ({
    ...finding,
    file: "docs/OPERATOR_GUIDE.md",
    problem: "Finalization omitted or substituted established infrastructure.",
    reason: "The reported inventory does not match the established inventory.",
    suggestedAction:
      "Return corrected finalization evidence; no repository edit is required.",
  }));
  return {
    ...reviewFindings(),
    findings: mixed
      ? [...findings, ...reviewFindings("R9").findings]
      : findings,
    validationChange: "REJECTED",
    validationEvidence: ["The inventory change is not authorized."],
    finalizationFindingIds: ids,
  };
}

export function inventoryChange(request = {}) {
  const [check] = finalizationPassed().requiredChecks;
  return {
    ...reviewRejected("R1"),
    inventoryChangeRequest: [
      {
        findingId: "R1",
        checkId: check.id,
        command: check.command,
        disposition: "REMOVE",
        ...request,
      },
    ],
  };
}

export async function recoveryFixture(
  t,
  {
    mode = "lazy",
    initialFinalization = finalized(SUBSTITUTED),
    replacements = [finalized()],
    rejections = [rejected()],
    work = [],
    requiredChecks = finalizationPassed().requiredChecks,
    acceptance = mode === "lazy" ? cleanConfirmation() : reviewApproved(),
    ...options
  } = {},
) {
  const terminal =
    mode === "lazy" ? terminalLazyConfirmation : terminalConfirmation;
  const confirms = [...rejections.map(terminal), terminal(acceptance)];
  return createFixture(t, {
    mode,
    worker: [
      clarificationReady(),
      {
        ...bootstrapReady("Worker"),
        requiredChecks,
        validationInfrastructure: ESTABLISHED,
      },
      ...(mode === "lazy" ? [] : [reconciliationResolved()]),
    ],
    reviewer: [
      {
        ...bootstrapReady("Reviewer"),
        requiredChecks,
        validationInfrastructure: ESTABLISHED,
      },
    ],
    workWorker: [
      implementationCompleted(),
      ...(mode === "independent" ? [] : [checkAndFix()]),
      initialFinalization,
      ...work,
      ...replacements,
      ...(mode === "lazy" ? confirms : []),
    ],
    workReviewer: mode === "lazy" ? [] : confirms,
    async prepareProject(path) {
      await mkdir(join(path, "docs"));
      await writeFile(
        join(path, "docs/OPERATOR_GUIDE.md"),
        "Established guidance.\n",
      );
      await writeFile(join(path, "docs/ARCHITECTURE.md"), "Architecture.\n");
    },
    ...options,
  });
}

export function calls(fixture, schema) {
  return Object.values(fixture.calls)
    .flat()
    .filter((request) => request.schema === schema);
}

export function rejectionTransitions(fixture) {
  return fixture.transitions.filter(
    ({ options }) => options.activity?.kind === "evidence-rejected",
  );
}

export async function assertInventoryOrderRecovery(t, mode) {
  const trusted = trustedValidationSnapshot();
  const command = trusted.commands[0];
  const first = { id: "C1", command: "node scripts/first-check.js" };
  const reserved = { id: "C2", command: command.command };
  const last = { id: "C3", command: "node scripts/final-check.js" };
  const extra = { id: "C4", command: "node scripts/supplemental-check.js" };
  const established = [first, reserved, last];
  const amended = [first, reserved, extra, last];
  const result = (requiredChecks) => ({
    ...finalized(),
    requiredChecks,
    checks: requiredChecks.map(({ id, command: text }) => ({
      checkId: id,
      command: text,
      status: text === command.command ? "NOT_RUN" : "PASS",
      evidence: [
        text === command.command
          ? "Reserved for Runner execution."
          : "Controlled agent check passed.",
      ],
    })),
  });
  const rejection = rejected();
  rejection.findings[0] = {
    ...rejection.findings[0],
    problem: "The supplement follows the final check in the inventory.",
    reason: "Passing checks do not satisfy the declared inventory ordering.",
    suggestedAction:
      "Rerun finalization with the supplement before the final inventory entry; preserve execution ownership and content.",
  };
  rejection.validationEvidence = [
    "The declared inventory violates project ordering.",
  ];
  const events = [];
  const executions = [];
  const fixture = await recoveryFixture(t, {
    mode,
    requiredChecks: established,
    trustedValidation: trusted,
    modeSettings: { trustedChecks: [command.alias] },
    initialFinalization: result([...established, extra]),
    replacements: [result(amended)],
    rejections: [rejection],
    acceptance:
      mode === "lazy"
        ? cleanConfirmation("ACCEPTED")
        : reviewApproved("ACCEPTED"),
    onTrustedValidation(options) {
      assert.equal(events.at(-1), "worker-return");
      events.push("runner-execution");
      assert.deepEqual(options.snapshot, trusted);
      assert.equal(options.commandIdentity, command.identity);
      executions.push(options);
      return {
        ...options.bindings,
        status: "PASS",
        commandIdentity: options.commandIdentity,
        exitCode: 0,
        signal: null,
        timedOut: false,
        evidence: ["Controlled Runner check passed after Worker return."],
      };
    },
    async prepareProject(path) {
      await mkdir(join(path, "docs"));
      await writeFile(join(path, "package.json"), "{}\n");
      await writeFile(
        join(path, "docs/OPERATOR_GUIDE.md"),
        "Declare first-check first and final-check last in inventory and ordered evidence. Worker reports reserved checks NOT_RUN; Runner executes them after Worker return.\n",
      );
      await writeFile(
        join(path, ".agents/skills/finalization/SKILL.md"),
        "# Finalization\n\nRead mandatory repository reference docs/OPERATOR_GUIDE.md for the procedure.\n",
      );
    },
  });
  const workerRun = fixture.runtime.adapters.worker.run;
  fixture.runtime.adapters.worker.run = async (request) => {
    const response = await workerRun(request);
    if (request.schema === FINALIZATION_SCHEMA) {
      assert.equal(response.structured.checks[1].status, "NOT_RUN");
      events.push("worker-return");
    }
    return response;
  };
  // Scripted outcomes prove composition and ownership, not model compliance
  // or real check execution.
  const completed = await fixture.run({
    mode,
    trustedChecks: [command.alias],
  });
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.deepEqual(events, [
    "worker-return",
    "runner-execution",
    "worker-return",
    "runner-execution",
  ]);
  const terminals = calls(
    fixture,
    mode === "lazy" ? CLEAN_CONFIRM_SCHEMA : REVIEW_SCHEMA,
  );
  const finalizations = calls(fixture, FINALIZATION_SCHEMA);
  assert.equal(terminals.length, 2);
  assert.equal(finalizations.length, 2);
  assert.ok(
    finalizations.every((request) => fixture.calls.worker.includes(request)),
  );
  assert.ok(
    terminals.every((request) =>
      fixture.calls[mode === "lazy" ? "worker" : "reviewer"].includes(request),
    ),
  );
  for (const request of [...finalizations, ...terminals]) {
    for (const prompt of [request.prompt, request.recoveryPrompt]) {
      assert.match(prompt, /declared inventory and ordered evidence/u);
      assert.match(prompt, /array order proves no execution sequence/u);
      assert.match(
        prompt,
        /separately explicit physical sequencing requirement remains binding/u,
      );
      assert.match(prompt, /Runner's serial executor is the only exception/u);
      assert.match(
        prompt,
        /such as an agent-owned check required after a Runner-trusted one, use the existing blocking outcome/u,
      );
    }
  }
  const rejectedState = rejectionTransitions(fixture)[0].patch.pipelineState;
  assert.deepEqual(
    completed.counters,
    rejectionTransitions(fixture)[0].patch.counters,
  );
  assert.equal(
    calls(fixture, CANDIDATE_REVIEW_SCHEMA).length,
    mode === "lazy" ? 0 : 1,
  );
  assert.equal(
    calls(fixture, CANDIDATE_CLEAN_CONFIRM_SCHEMA).length,
    mode === "independent" ? 0 : 1,
  );
  assert.equal(
    calls(fixture, CHECK_AND_FIX_SCHEMA).length,
    mode === "independent" ? 0 : 1,
  );
  const state = completed.pipelineState;
  const evidence = state.finalizationResult;
  assert.equal(
    state.finalizedFingerprint,
    rejectedState.finalizationRecovery.feedback.contentFingerprint,
  );
  assert.deepEqual(state.requiredChecks, amended);
  assert.deepEqual(
    state.workerValidation.requiredChecks.map(({ id, command }) => ({
      id,
      command,
    })),
    established,
  );
  assert.deepEqual(
    evidence.checks.map(({ checkId, command }) => ({ id: checkId, command })),
    amended,
  );
  assert.deepEqual(
    evidence.checks.map(({ executor }) => executor),
    ["agent", "runner", "agent", "agent"],
  );
  assert.ok(evidence.checks.every(({ status }) => status === "PASS"));
  assert.equal(evidence.checks[1].commandIdentity, command.identity);
  assert.deepEqual(evidence.checks[1].evidence, [
    "Controlled Runner check passed after Worker return.",
  ]);
  assert.deepEqual(evidence.checks.at(-1).evidence, [
    "Controlled agent check passed.",
  ]);
  assert.equal(executions.length, 2);
  for (const execution of executions) {
    assert.deepEqual(execution.bindings, {
      contentFingerprint: evidence.fingerprint,
      validationInfrastructureFingerprint:
        evidence.validationInfrastructureFingerprint,
      commandFingerprint: evidence.trustedCommandFingerprint,
      configurationFingerprint: evidence.trustedConfigurationFingerprint,
    });
  }
  assert.equal(state.reviewResult.validationChange, "ACCEPTED");
  for (const change of [
    (candidate) => {
      candidate.finalizationResult.checks.at(-1).executor = "runner";
    },
    (candidate) => {
      candidate.finalizationResult.checks[1].commandIdentity = "f".repeat(64);
    },
    (candidate) => {
      candidate.finalizationResult.fingerprint = "f".repeat(64);
    },
  ]) {
    const stale = structuredClone(completed);
    change(stale.pipelineState);
    assert.throws(() => planExecutionPipeline.workflow.validateRun(stale));
  }
}
