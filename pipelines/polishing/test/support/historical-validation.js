import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";

import { normalizePipelineState } from "../../src/workflow-contract.js";
import {
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  CLEAN_CONFIRM_SCHEMA,
  FINALIZATION_SCHEMA,
  FINDING_RECOVERY_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  REVIEW_SCHEMA,
} from "../../src/schemas.js";
import {
  bootstrapReady,
  candidateApproved,
  candidateClean,
  checkAndFix,
  clarificationReady,
  cleanConfirmation,
  createFixture,
  finalizationFailed,
  finalizationPassed,
  polishingCompleted,
  reconciliationResolved,
  resolution,
  reviewApproved,
  reviewFindings,
} from "./runtime.js";

export const validationPolicyStop = (base = polishingCompleted()) => ({
  ...Object.fromEntries(
    Object.entries(base).map(([key, value]) => [
      key,
      Array.isArray(value) ? [] : "",
    ]),
  ),
  status: "VALIDATION_POLICY_BLOCKED",
  reason: "The frozen task makes the proven execution irrecoverable.",
  evidence: [
    "The Worker disclosed executing the reserved synthetic check before FINALIZE.",
    "Task policy: execution before FINALIZE makes this run ineligible for acceptance.",
    "Disclosure and later checks cannot satisfy that explicit ineligibility rule.",
  ],
});

export async function blockedOnlyDisclosureCase(t, mode, phase) {
  const base =
    phase === "RESOLVE_FINDINGS" ? resolution("FIX") : polishingCompleted();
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
  const convergence =
    mode === "independent" ? [] : [checkAndFix(), candidateClean()];
  const restated = mode === "combined" && phase === "RESOLVE_FINDINGS";
  const invalid = resolution("FIX");
  invalid.decisions[0].reason = "";
  const fixture = await createFixture(t, {
    mode,
    stateStore: restated ? "disk" : "memory",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      ...(mode === "lazy" ? [] : [reconciliationResolved()]),
      ...(phase === "POLISH"
        ? [blocked, polishingCompleted()]
        : [polishingCompleted()]),
      ...(phase === "CHECK_AND_FIX" ? [blocked] : []),
      ...convergence,
      ...(phase === "RESOLVE_FINDINGS"
        ? [
            finalizationFailed(),
            ...(restated ? [invalid] : []),
            blocked,
            resolution("FIX"),
            ...convergence,
          ]
        : []),
      finalizationPassed(),
      ...(mode === "lazy" ? [cleanConfirmation()] : []),
    ],
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      candidateApproved(),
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
  const report = {
    phase,
    status: "BLOCKED",
    reason: blocked.reason,
    evidence: blocked.evidence,
  };
  assert.deepEqual(
    paused.pipelineState.workReports.find(
      (entry) => entry.status === "BLOCKED",
    ),
    report,
  );
  assert.equal(
    paused.pipelineState.finalizationResult?.status === "PASS",
    false,
  );
  assert.deepEqual(await fixture.recover(), paused);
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
    for (const request of fixture.calls[role].slice(before[role]))
      for (const prompt of [request.prompt, request.recoveryPrompt])
        for (const fact of [blocked.reason, blocked.evidence[0]])
          assert.ok(prompt.includes(fact));
  assert.deepEqual(
    done.pipelineState.requiredChecks,
    bootstrapReady("Worker").requiredChecks,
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
  assert.deepEqual(
    (await fixture.recover()).pipelineState.workReports,
    done.pipelineState.workReports,
  );
}

export async function finalizeOnlyDisclosureCase(t, mode) {
  const failed = finalizationFailed();
  failed.summary =
    "Historical disclosure: the synthetic reserved check ran early; no acceptance credit is granted and all later checks remain required.";
  failed.issues[0].evidence = [
    "A separate historical disclosure appears only in the accepted finalization issue evidence.",
  ];
  failed.checks[0].evidence = [
    "A check-only disclosure: the synthetic reserved command ran early, without acceptance credit.",
  ];
  const convergence =
    mode === "independent" ? [] : [checkAndFix(), candidateClean()];
  let repaired = false;
  let reconstructed = false;
  const fixture = await createFixture(t, {
    mode,
    stateStore: mode === "combined" ? "disk" : "memory",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      ...(mode === "lazy" ? [] : [reconciliationResolved()]),
      polishingCompleted(),
      ...convergence,
      failed,
      resolution("FIX"),
      ...convergence,
      finalizationPassed(),
      ...(mode === "lazy" ? [cleanConfirmation()] : []),
    ],
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      candidateApproved(),
    ],
    async onRoleRun(_role, request) {
      if (request.schema === FINDING_RESOLUTION_SCHEMA) {
        await writeFile(join(request.cwd, "safe-repair.txt"), "safe repair\n");
        repaired = true;
      } else if (
        repaired &&
        [CHECK_AND_FIX_SCHEMA, CANDIDATE_REVIEW_SCHEMA].includes(request.schema)
      ) {
        const current = fixture.currentRun.pipelineState;
        assert.equal(current.finalizationResult, null);
        assert.equal(current.finalizedFingerprint, null);
        assert.deepEqual(current.requiredChecks, failed.requiredChecks);
        for (const prompt of [request.prompt, request.recoveryPrompt]) {
          assert.ok(prompt.includes(failed.summary));
          assert.ok(prompt.includes(failed.issues[0].evidence[0]));
          assert.ok(prompt.includes(failed.checks[0].evidence[0]));
        }
        reconstructed = true;
      }
    },
  });
  const done = await fixture.run();
  assert.equal(
    done.pipelineState.workflowState,
    "DONE",
    JSON.stringify(done.pause),
  );
  assert.ok(reconstructed);
  const report = {
    phase: "FINALIZE",
    summary: failed.summary,
    issues: failed.issues,
    checks: failed.checks,
  };
  assert.deepEqual(
    done.pipelineState.workReports.find(({ phase }) => phase === "FINALIZE"),
    report,
  );
  if (mode === "combined")
    assert.deepEqual(
      (await fixture.recover()).pipelineState.workReports,
      done.pipelineState.workReports,
    );
}

export async function fixReasonDisclosureCase(t, mode) {
  const disposition = resolution("FIX");
  disposition.decisions[0].reason =
    "Historical disclosure: the reserved synthetic check ran before FINALIZE.";
  disposition.decisions[0].evidence = [
    "The early execution grants no credit; the complete inventory remains pending with its assigned FINALIZE owners.",
  ];
  const convergence =
    mode === "independent" ? [] : [checkAndFix(), candidateClean()];
  let resolved = false;
  let inspected = false;
  const fixture = await createFixture(t, {
    mode,
    stateStore: mode === "combined" ? "disk" : "memory",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      ...(mode === "lazy" ? [] : [reconciliationResolved()]),
      polishingCompleted(),
      ...convergence,
      finalizationFailed(),
      disposition,
      ...convergence,
      finalizationPassed(),
      ...(mode === "lazy" ? [cleanConfirmation()] : []),
    ],
    reviewer: [
      bootstrapReady("Reviewer"),
      candidateApproved(),
      candidateApproved(),
    ],
    async onRoleRun(_role, request) {
      if (request.schema === FINDING_RESOLUTION_SCHEMA) {
        await writeFile(join(request.cwd, "safe-repair.txt"), "safe repair\n");
        resolved = true;
      } else if (
        resolved &&
        [CHECK_AND_FIX_SCHEMA, CANDIDATE_REVIEW_SCHEMA, REVIEW_SCHEMA].includes(
          request.schema,
        )
      ) {
        assert.deepEqual(fixture.currentRun.pipelineState.findings, []);
        for (const prompt of [request.prompt, request.recoveryPrompt]) {
          assert.ok(prompt.includes(disposition.decisions[0].reason));
          assert.ok(prompt.includes(disposition.decisions[0].evidence[0]));
        }
        inspected = true;
      }
    },
  });
  if (mode === "combined") {
    // Lose the acknowledgement after acceptance, then discard the hot store.
    // The next requests must rebuild their context from the published record.
    const loss = new Error("Synthetic acceptance acknowledgement loss");
    const transition = fixture.runtime.transition;
    let lost = false;
    fixture.runtime.transition = async (...args) => {
      const next = await transition(...args);
      if (
        !lost &&
        next.pipelineState.workReports.some(
          ({ phase }) => phase === "RESOLVE_FINDINGS",
        )
      ) {
        lost = true;
        throw loss;
      }
      return next;
    };
    await assert.rejects(fixture.run(), (cause) => cause === loss);
    const accepted = structuredClone(fixture.currentRun);
    assert.deepEqual(await fixture.recover(), accepted);
  }
  const done = await fixture.run();
  assert.equal(
    done.pipelineState.workflowState,
    "DONE",
    JSON.stringify(done.pause),
  );
  assert.ok(inspected);
  assert.equal(
    fixture.calls.worker.filter(({ schema }) =>
      [FINDING_RESOLUTION_SCHEMA, FINDING_RECOVERY_SCHEMA].includes(schema),
    ).length,
    1,
  );
  assert.deepEqual(
    done.pipelineState.workReports.find(
      ({ phase }) => phase === "RESOLVE_FINDINGS",
    ),
    { phase: "RESOLVE_FINDINGS", decisions: disposition.decisions },
  );
  assert.deepEqual(
    done.pipelineState.requiredChecks,
    finalizationPassed().requiredChecks,
  );
  assert.deepEqual(
    (await fixture.recover()).pipelineState.workReports,
    done.pipelineState.workReports,
  );
}

export async function terminalValidationEvidenceCase(t, mode) {
  const disclosures = [
    "Evidence-only disclosure: the reserved synthetic check ran before FINALIZE.",
    "Evidence-only disclosure: that early run grants no acceptance credit.",
    "Evidence-only disclosure: FINALIZE still owns every established check.",
  ];
  const rejection = {
    ...reviewFindings("R1"),
    validationChange: "REJECTED",
    validationEvidence: [disclosures[0]],
    finalizationFindingIds: ["R1"],
  };
  const content = {
    ...reviewFindings("R2"),
    validationEvidence: [disclosures[1]],
  };
  const clean = {
    ...(mode === "lazy" ? cleanConfirmation() : reviewApproved()),
    validationEvidence: [disclosures[2]],
  };
  const terminalSchema = mode === "lazy" ? CLEAN_CONFIRM_SCHEMA : REVIEW_SCHEMA;
  const converge =
    mode === "independent" ? [] : [checkAndFix(), candidateClean()];
  const confirmationsBefore = new Map();
  let confirmations = 0;
  const fixture = await createFixture(t, {
    mode,
    stateStore: mode === "combined" ? "disk" : "memory",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      ...(mode === "lazy" ? [] : [reconciliationResolved()]),
      polishingCompleted(),
      ...converge,
      ...(mode === "lazy"
        ? [
            finalizationPassed(),
            rejection,
            finalizationPassed(),
            content,
            checkAndFix("CHANGED"),
            candidateClean(),
            finalizationPassed(),
            clean,
          ]
        : [
            finalizationPassed(),
            finalizationPassed(),
            resolution("FIX", "R2"),
            ...converge,
            finalizationPassed(),
          ]),
    ],
    reviewer:
      mode === "lazy"
        ? []
        : [
            bootstrapReady("Reviewer"),
            candidateApproved(),
            rejection,
            content,
            candidateApproved(),
            clean,
          ],
    async onRoleRun(_role, request) {
      confirmationsBefore.set(request, confirmations);
      if (request.schema === terminalSchema) confirmations++;
      // Repair the content finding so no gate evidence survives into later requests.
      if (
        request.access === "workspace-write" &&
        fixture.currentRun.pipelineState.findings.some(({ id }) => id === "R2")
      )
        await writeFile(join(request.cwd, "safe-repair.txt"), "safe repair\n");
    },
  });
  for (const reportCount of [1, 2]) {
    const loss = new Error(
      "Synthetic terminal acceptance acknowledgement loss",
    );
    const transition = fixture.runtime.transition;
    let published = null;
    fixture.runtime.transition = async (...args) => {
      // Fail only the acknowledgement; subsequent publications remain available.
      const next = await transition(...args);
      if (
        published === null &&
        next.pipelineState.workReports.filter(
          ({ phase }) => phase === "CONFIRM",
        ).length === reportCount
      ) {
        published = structuredClone(next);
        throw loss;
      }
      return next;
    };
    await assert.rejects(fixture.run(), (cause) => cause === loss);
    assert.notEqual(published, null);
    assert.deepEqual(fixture.currentRun, published);
    assert.deepEqual(await fixture.recover(), published);
    assert.equal(
      published.pipelineState.workflowState,
      reportCount === 1
        ? "FINALIZE"
        : mode === "lazy"
          ? "CHECK_AND_FIX"
          : "RESOLVE_FINDINGS",
    );
    assert.equal(published.pipelineState.reviewResult, null);
    assert.equal(
      published.pipelineState.workReports.filter(
        ({ phase }) => phase === "CONFIRM",
      ).length,
      reportCount,
    );
  }
  const done = await fixture.run();
  assert.equal(
    done.pipelineState.workflowState,
    "DONE",
    JSON.stringify(done.pause),
  );
  assert.equal(confirmations, 3);
  assert.deepEqual(
    done.pipelineState.workReports.filter(({ phase }) => phase === "CONFIRM"),
    [
      {
        phase: "CONFIRM",
        findings: rejection.findings,
        validationEvidence: rejection.validationEvidence,
      },
      {
        phase: "CONFIRM",
        findings: content.findings,
        validationEvidence: content.validationEvidence,
      },
      { phase: "CONFIRM", validationEvidence: clean.validationEvidence },
    ],
  );
  // Retained evidence is no gate credit: rejection and repair each rerun FINALIZE.
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    3,
  );
  assert.deepEqual(
    done.pipelineState.requiredChecks,
    bootstrapReady("Worker").requiredChecks,
  );
  for (const request of Object.values(fixture.calls).flat())
    for (const prompt of [request.prompt, request.recoveryPrompt])
      for (const disclosure of disclosures.slice(
        0,
        confirmationsBefore.get(request),
      ))
        assert.ok(prompt.includes(disclosure));
  assert.deepEqual(
    normalizePipelineState(JSON.parse(JSON.stringify(done.pipelineState)))
      .workReports,
    done.pipelineState.workReports,
  );
}
