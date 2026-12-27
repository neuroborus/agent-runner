import assert from "node:assert/strict";
import test from "node:test";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";

import { planExecutionPipeline } from "../src/index.js";
import { normalizePipelineState } from "../src/workflow-contract.js";
import {
  CANDIDATE_REVIEW_SCHEMA,
  CLEAN_CONFIRM_SCHEMA,
  REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  FINALIZATION_SCHEMA,
} from "../src/schemas.js";
import {
  PLAN,
  assertBlockedDisclosureRetention,
  assertPolicyStopPrecedence,
  cleanConfirmation,
  cleanConfirmationFindings,
  createFixture,
  implementationCompleted,
  checkAndFix,
  finalizationPassed,
  finalizationFailed,
  resolution,
  reviewApproved,
  reviewFindings,
  terminalConfirmation,
  terminalLazyConfirmation,
  trustedValidationSnapshot,
  finalizationWithTrustedCheck,
  bootstrapReady,
  clarificationReady,
  reconciliationResolved,
  prepareValidationMigration,
} from "./support/index.js";

test("combined primary history survives unchanged containment and independent reconstruction", async (t) => {
  const historical = cleanConfirmationFindings("R1");
  historical.findings[0].problem =
    "A synthetic reserved check was disclosed as executed before FINALIZE.";
  const containment = checkAndFix();
  containment.summary =
    "The historical execution remains disclosed; no check credit is granted and FINALIZE retains every pending check.";
  const fixture = await createFixture(t, {
    mode: "combined",
    workWorker: [
      implementationCompleted(),
      checkAndFix(),
      historical,
      containment,
      cleanConfirmation(),
      finalizationPassed(),
    ],
  });
  const done = await fixture.run();
  assert.equal(
    done.pipelineState.workflowState,
    "DONE",
    JSON.stringify(done.pause),
  );
  assert.deepEqual(done.pipelineState.primaryFindings, []);
  assert.deepEqual(
    done.pipelineState.workReports.find(
      ({ phase }) => phase === "CLEAN_CONFIRM",
    ).findings,
    historical.findings,
  );
  for (const request of fixture.calls.reviewer.filter(({ schema }) =>
    [CANDIDATE_REVIEW_SCHEMA, REVIEW_SCHEMA].includes(schema),
  )) {
    for (const prompt of [request.prompt, request.recoveryPrompt]) {
      assert.ok(prompt.includes(historical.findings[0].problem));
      assert.ok(prompt.includes(containment.summary));
    }
  }
});

for (const mode of ["independent", "lazy", "combined"]) {
  test(`${mode} carries summary-only disclosure into subsequent and reconstructed requests`, async (t) => {
    const implementation = implementationCompleted();
    implementation.summary =
      "Historical disclosure: the synthetic reserved command ran early. It grants no acceptance credit; the complete checks remain pending with FINALIZE.";
    const changed = checkAndFix("CHANGED");
    changed.summary =
      "A second historical disclosure exists only in this check/fix summary; it grants no credit and leaves the full checks with FINALIZE.";
    const containment = checkAndFix();
    containment.summary =
      "Containment preserves the disclosure and the pending FINALIZE checks without content changes.";
    let repaired = false;
    const fixture = await createFixture(t, {
      mode,
      workWorker: [
        implementation,
        ...(mode === "independent" ? [] : [changed, containment]),
        finalizationPassed(),
      ],
      async onRoleRun(_role, request) {
        if (request.schema === CHECK_AND_FIX_SCHEMA && !repaired) {
          repaired = true;
          await writeFile(
            join(request.cwd, "safe-repair.txt"),
            "safe repair\n",
          );
        }
      },
    });
    const done = await fixture.run();
    assert.equal(
      done.pipelineState.workflowState,
      "DONE",
      JSON.stringify(done.pause),
    );
    const candidate =
      mode === "lazy"
        ? fixture.calls.worker.find(
            ({ schema }) => schema === FINALIZATION_SCHEMA,
          )
        : fixture.calls.reviewer.find(
            ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
          );
    for (const prompt of [candidate.prompt, candidate.recoveryPrompt]) {
      assert.ok(prompt.includes(implementation.summary));
      if (mode !== "independent") {
        assert.ok(prompt.includes(changed.summary));
        assert.ok(prompt.includes(containment.summary));
      }
    }
    assert.equal(
      done.pipelineState.workReports[0].summary,
      implementation.summary,
    );
    const legacy = structuredClone(done);
    delete legacy.pipelineState.workReports;
    const migrated = planExecutionPipeline.migrations[40](legacy);
    assert.deepEqual(migrated, { ...legacy.pipelineState, workReports: [] });
    assert.doesNotThrow(() => normalizePipelineState(migrated));
  });
}

for (const mode of ["independent", "lazy", "combined"]) {
  test(`${mode} retains a FINALIZE-only disclosure after content repair without retaining check credit`, async (t) => {
    const failed = finalizationFailed("F1");
    failed.summary =
      "Historical disclosure: the synthetic reserved check ran early; no acceptance credit is granted and all later checks remain required.";
    failed.issues[0].evidence = [
      "A separate historical disclosure appears only in the accepted finalization issue evidence.",
    ];
    failed.checks[0].evidence = [
      "A check-only disclosure: the synthetic reserved command ran early, without acceptance credit.",
    ];
    let repaired = false;
    let reconstructed = false;
    const fixture = await createFixture(t, {
      mode,
      workWorker: [
        implementationCompleted(),
        ...(mode === "independent" ? [] : [checkAndFix()]),
        failed,
        resolution({ id: "F1", decision: "FIX" }),
        ...(mode === "independent" ? [] : [checkAndFix()]),
        finalizationPassed(),
      ],
      async onRoleRun(_role, request) {
        if (request.schema === FINDING_RESOLUTION_SCHEMA) {
          await writeFile(
            join(request.cwd, "safe-repair.txt"),
            "safe repair\n",
          );
          repaired = true;
        } else if (
          repaired &&
          [CHECK_AND_FIX_SCHEMA, CANDIDATE_REVIEW_SCHEMA].includes(
            request.schema,
          )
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
    assert.deepEqual(
      done.pipelineState.workReports.find(({ phase }) => phase === "FINALIZE"),
      {
        step: 1,
        phase: "FINALIZE",
        summary: failed.summary,
        issues: failed.issues,
        checks: failed.checks,
      },
    );
    assert.doesNotThrow(() => normalizePipelineState(done.pipelineState));
  });
}

for (const mode of ["independent", "lazy", "combined"]) {
  test(`${mode} retains disclosures solely in an accepted FIX reason and evidence`, async (t) => {
    const disposition = resolution({ id: "F1", decision: "FIX" });
    disposition.decisions[0].reason =
      "Historical disclosure: the reserved synthetic check ran before FINALIZE.";
    disposition.decisions[0].evidence = [
      "The early execution grants no credit; the complete inventory remains pending with its assigned FINALIZE owners.",
    ];
    let resolved = false;
    let inspected = false;
    const fixture = await createFixture(t, {
      mode,
      workWorker: [
        implementationCompleted(),
        ...(mode === "independent" ? [] : [checkAndFix()]),
        finalizationFailed("F1"),
        disposition,
        ...(mode === "independent" ? [] : [checkAndFix()]),
        finalizationPassed(),
      ],
      async onRoleRun(_role, request) {
        if (request.schema === FINDING_RESOLUTION_SCHEMA) {
          // Force gate invalidation so neither native history nor old finalization
          // evidence can supply the disclosure to the next review.
          await writeFile(
            join(request.cwd, "safe-repair.txt"),
            "safe repair\n",
          );
          resolved = true;
        } else if (
          resolved &&
          [
            CHECK_AND_FIX_SCHEMA,
            CANDIDATE_REVIEW_SCHEMA,
            REVIEW_SCHEMA,
          ].includes(request.schema)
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
    const done = await fixture.run();
    assert.equal(
      done.pipelineState.workflowState,
      "DONE",
      JSON.stringify(done.pause),
    );
    assert.ok(inspected);
    assert.deepEqual(
      done.pipelineState.workReports.find(
        ({ phase }) => phase === "RESOLVE_FINDINGS",
      ),
      { step: 1, phase: "RESOLVE_FINDINGS", decisions: disposition.decisions },
    );
    assert.deepEqual(
      done.pipelineState.requiredChecks,
      finalizationPassed().requiredChecks,
    );
    assert.doesNotThrow(() =>
      normalizePipelineState(JSON.parse(JSON.stringify(done.pipelineState))),
    );
  });
}

for (const mode of ["independent", "lazy", "combined"]) {
  test(`${mode} retains terminal validation evidence through rejection, repair and later steps`, async (t) => {
    const disclosures = [
      "Evidence-only disclosure: the reserved synthetic check ran before FINALIZE.",
      "Evidence-only disclosure: that early run grants no acceptance credit.",
      "Evidence-only disclosure: FINALIZE still owns every established check.",
    ];
    const terminal =
      mode === "lazy" ? terminalLazyConfirmation : terminalConfirmation;
    const rejection = terminal({
      ...reviewFindings("R1"),
      validationChange: "REJECTED",
      validationEvidence: [disclosures[0]],
      finalizationFindingIds: ["R1"],
    });
    const content = terminal({
      ...reviewFindings("R2"),
      validationEvidence: [disclosures[1]],
    });
    const clean = terminal({
      ...(mode === "lazy" ? cleanConfirmation() : reviewApproved()),
      validationEvidence: [disclosures[2]],
    });
    const terminalSchema =
      mode === "lazy" ? CLEAN_CONFIRM_SCHEMA : REVIEW_SCHEMA;
    const converge = mode === "independent" ? [] : [checkAndFix()];
    const confirmationsBefore = new Map();
    let confirmations = 0;
    const fixture = await createFixture(t, {
      mode,
      plan: `${PLAN}\n\n## Commit 2: fix(test): finish behavior\n\nFinish the requested behavior.`,
      workWorker: [
        implementationCompleted(),
        ...converge,
        finalizationPassed(),
        finalizationPassed(),
        mode === "lazy"
          ? checkAndFix("CHANGED")
          : resolution({ id: "R2", decision: "FIX" }),
        ...converge,
        finalizationPassed(),
        implementationCompleted(),
        ...converge,
        finalizationPassed(),
        ...(mode === "lazy" ? [rejection, content, clean] : []),
      ],
      workReviewer: mode === "lazy" ? [] : [rejection, content, clean],
      async onRoleRun(_role, request) {
        confirmationsBefore.set(request, confirmations);
        if (request.schema === terminalSchema) confirmations++;
        // Repair the content finding so no gate evidence survives into later requests.
        if (
          request.access === "workspace-write" &&
          fixture.currentRun.pipelineState.findings.some(
            ({ id }) => id === "R2",
          )
        )
          await writeFile(
            join(request.cwd, "safe-repair.txt"),
            "safe repair\n",
          );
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
      fixture.runtime.transition = transition;
      fixture.persistPipelineState(
        JSON.parse(JSON.stringify(published.pipelineState)),
      );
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
    assert.equal(done.pipelineState.completedCommits.length, 2);
    assert.equal(confirmations, 4);
    assert.deepEqual(
      done.pipelineState.workReports.filter(({ phase }) => phase === "CONFIRM"),
      [
        {
          step: 1,
          phase: "CONFIRM",
          findings: rejection.findings,
          validationEvidence: rejection.validationEvidence,
        },
        {
          step: 1,
          phase: "CONFIRM",
          findings: content.findings,
          validationEvidence: content.validationEvidence,
        },
        {
          step: 1,
          phase: "CONFIRM",
          validationEvidence: clean.validationEvidence,
        },
      ],
    );
    // Retained evidence is no gate credit: rejection, repair and the next step each rerun FINALIZE.
    assert.equal(
      fixture.calls.worker.filter(
        ({ schema }) => schema === FINALIZATION_SCHEMA,
      ).length,
      4,
    );
    assert.deepEqual(
      done.pipelineState.requiredChecks,
      finalizationPassed().requiredChecks,
    );
    for (const request of Object.values(fixture.calls).flat()) {
      if (request.access === "local-commit") continue;
      for (const prompt of [request.prompt, request.recoveryPrompt])
        for (const disclosure of disclosures.slice(
          0,
          confirmationsBefore.get(request),
        ))
          assert.ok(prompt.includes(disclosure));
    }
    assert.deepEqual(
      normalizePipelineState(JSON.parse(JSON.stringify(done.pipelineState)))
        .workReports,
      done.pipelineState.workReports,
    );
  });
}

test("validation migration receives retained terminal history without a resolved-summary context", async (t) => {
  const report = {
    step: 1,
    phase: "CONFIRM",
    validationEvidence: [
      "Historical disclosure retained without validation credit.",
    ],
  };
  let inspected = 0;
  let fixture;
  fixture = await prepareValidationMigration(t, {
    workWorker: [
      implementationCompleted(),
      finalizationPassed(),
      bootstrapReady("Migrating Worker"),
      reconciliationResolved(),
      finalizationPassed(),
    ],
    workReviewer: [bootstrapReady("Migrating Reviewer"), reviewApproved()],
    onRoleRun(_role, request) {
      if (!fixture?.currentRun.pipelineState.validationMigrationPending) return;
      for (const prompt of [request.prompt, request.recoveryPrompt])
        assert.ok(prompt.includes(report.validationEvidence[0]));
      inspected++;
    },
  });
  fixture.persistPipelineState({
    ...fixture.currentRun.pipelineState,
    workReports: [report],
  });
  const done = await fixture.run();
  assert.equal(
    done.pipelineState.workflowState,
    "DONE",
    JSON.stringify(done.pause),
  );
  assert.ok(inspected > 0);
  assert.deepEqual(done.pipelineState.workReports[0], report);
});

test("trusted placeholder disclosures survive blocked execution, retry and receipt replacement", async (t) => {
  const trustedValidation = trustedValidationSnapshot();
  const first = finalizationWithTrustedCheck(trustedValidation);
  const later = finalizationWithTrustedCheck(trustedValidation);
  const disclosure =
    "Historical disclosure only in a reserved check: a synthetic command ran early and grants no credit.";
  first.checks.at(-1).evidence = [disclosure];
  const bootstrap = (role) => ({
    ...bootstrapReady(role),
    requiredChecks: first.requiredChecks,
  });
  let executions = 0;
  const fixture = await createFixture(t, {
    mode: "combined",
    modeSettings: { trustedChecks: ["service-check"] },
    trustedValidation,
    worker: [
      clarificationReady(),
      bootstrap("Worker"),
      reconciliationResolved(),
    ],
    reviewer: [bootstrap("Reviewer")],
    workWorker: [implementationCompleted(), checkAndFix(), first, later],
    onTrustedValidation(options) {
      executions++;
      assert.deepEqual(
        fixture.currentRun.pipelineState.workReports.find(
          ({ phase }) => phase === "FINALIZE",
        ).checks,
        first.checks,
      );
      return {
        ...options.bindings,
        commandIdentity: options.commandIdentity,
        status: executions === 1 ? "BLOCKED" : "PASS",
        exitCode: executions === 1 ? null : 0,
        signal: null,
        timedOut: false,
        evidence: ["Synthetic executor receipt."],
      };
    },
  });
  const paused = await fixture.run({ trustedChecks: ["service-check"] });
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pipelineState.finalizationResult, null);
  assert.deepEqual(paused.pipelineState.requiredChecks, first.requiredChecks);
  assert.doesNotThrow(() =>
    normalizePipelineState(JSON.parse(JSON.stringify(paused.pipelineState))),
  );
  const done = await fixture.run();
  assert.equal(
    done.pipelineState.workflowState,
    "DONE",
    JSON.stringify(done.pause),
  );
  assert.equal(executions, 2);
  assert.deepEqual(
    done.pipelineState.finalizationResult.checks.at(-1).evidence,
    ["Synthetic executor receipt."],
  );
  assert.equal(
    done.pipelineState.finalizationResult.checks.at(-1).executor,
    "runner",
  );
  for (const request of fixture.calls.reviewer.filter(
    ({ schema }) => schema === REVIEW_SCHEMA,
  )) {
    assert.ok(request.prompt.includes(disclosure));
    assert.ok(request.recoveryPrompt.includes(disclosure));
  }
  assert.ok(
    fixture.calls.reviewer.some(({ schema }) => schema === REVIEW_SCHEMA),
  );
  const finalizing = fixture.calls.worker.filter(
    ({ schema }) => schema === FINALIZATION_SCHEMA,
  );
  assert.equal(finalizing.length, 2);
  assert.ok(finalizing[1].prompt.includes(disclosure));
  assert.ok(finalizing[1].recoveryPrompt.includes(disclosure));
  assert.doesNotThrow(() =>
    normalizePipelineState(JSON.parse(JSON.stringify(done.pipelineState))),
  );
});

// The fast historical-validation suite owns one row per mode and per phase.
for (const [mode, phase] of [
  ["combined", "CHECK_AND_FIX"],
  ["independent", "RESOLVE_FINDINGS"],
  ["lazy", "RESOLVE_FINDINGS"],
]) {
  test(`${mode} ${phase} retains blocked-only disclosures through retry and reconstruction`, (t) =>
    assertBlockedDisclosureRetention(t, mode, phase));
}

for (const [mode, phase] of [
  ["independent", "RESOLVE_FINDINGS"],
  ["lazy", "IMPLEMENT"],
  ["lazy", "FINALIZE"],
  ["combined", "IMPLEMENT"],
  ["combined", "CHECK_AND_FIX"],
  ["combined", "FINALIZE"],
]) {
  test(`${mode} ${phase} policy stop precedes gate acceptance and trusted execution`, (t) =>
    assertPolicyStopPrecedence(t, mode, phase));
}
