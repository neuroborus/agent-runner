import assert from "node:assert/strict";
import test from "node:test";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";

import { polishingPipeline } from "../src/index.js";
import { normalizePipelineState } from "../src/workflow-contract.js";
import {
  CANDIDATE_REVIEW_SCHEMA,
  REVIEW_SCHEMA,
  FINALIZATION_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
} from "../src/schemas.js";
import {
  createFixture,
  polishingCompleted,
  checkAndFix,
  candidateClean,
  candidateApproved,
  finalizationPassed,
  candidateFindings,
  bootstrapReady,
  clarificationReady,
  reconciliationResolved,
  trustedValidationSnapshot,
  validationPolicyStop as stop,
  blockedOnlyDisclosureCase,
  finalizeOnlyDisclosureCase,
  fixReasonDisclosureCase,
  terminalValidationEvidenceCase,
} from "./support/index.js";

test("combined RESOLVE_FINDINGS retains blocked-only disclosures through retry and reconstruction", (t) =>
  blockedOnlyDisclosureCase(t, "combined", "RESOLVE_FINDINGS"));

test("loss after policy-pause publication preserves the stop without a replacement failure", async (t) => {
  const fixture = await createFixture(t, {
    stateStore: "disk",
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      stop(),
    ],
    reviewer: [bootstrapReady("Reviewer")],
  });
  const transition = fixture.runtime.transition;
  const loss = new Error("Synthetic acknowledgement loss");
  let lost = false;
  fixture.runtime.transition = async (...args) => {
    const next = await transition(...args);
    if (!lost && next.pause?.reason === "validation_policy_blocked") {
      lost = true;
      throw loss;
    }
    return next;
  };
  await assert.rejects(fixture.run(), (cause) => cause === loss);
  const published = structuredClone(fixture.currentRun);
  assert.equal(published.pause.reason, "validation_policy_blocked");
  assert.deepEqual(await fixture.recover(), published);
  const calls = fixture.calls.worker.length;
  await assert.rejects(fixture.run(), /no retry or override/u);
  assert.equal(fixture.calls.worker.length, calls);
  assert.deepEqual(fixture.currentRun, published);
});

test("combined polishing retains primary history and summary-only disclosures after containment", async (t) => {
  const historical = candidateFindings("R1");
  historical.findings[0].problem =
    "A synthetic reserved check was disclosed as executed before FINALIZE.";
  const polish = polishingCompleted();
  polish.summary =
    "Historical disclosure: an early reserved execution grants no credit; FINALIZE still owns all pending checks.";
  const containment = checkAndFix();
  containment.summary =
    "Preserve the historical disclosure with no check credit and the full pending FINALIZE inventory.";
  const changed = checkAndFix("CHANGED");
  changed.summary =
    "A check/fix-only historical disclosure grants no credit and leaves the checks pending.";
  let repaired = false;
  const fixture = await createFixture(t, {
    mode: "combined",
    stateStore: "disk",
    async onRoleRun(_role, request) {
      if (request.schema === CHECK_AND_FIX_SCHEMA && !repaired) {
        repaired = true;
        await writeFile(join(request.cwd, "safe-repair.txt"), "safe repair\n");
      }
    },
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationResolved(),
      polish,
      changed,
      checkAndFix(),
      historical,
      containment,
      candidateClean(),
      finalizationPassed(),
    ],
    reviewer: [bootstrapReady("Reviewer"), candidateApproved()],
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
      assert.ok(prompt.includes(polish.summary));
      assert.ok(prompt.includes(changed.summary));
      assert.ok(prompt.includes(containment.summary));
    }
  }
  assert.deepEqual(
    (await fixture.recover()).pipelineState.workReports,
    done.pipelineState.workReports,
  );
  const legacy = structuredClone(done);
  delete legacy.pipelineState.workReports;
  const migrated = polishingPipeline.migrations[21](legacy);
  assert.deepEqual(migrated, { ...legacy.pipelineState, workReports: [] });
  assert.doesNotThrow(() => normalizePipelineState(migrated));
});

test("combined retains a FINALIZE-only disclosure after content repair without retaining check credit", (t) =>
  finalizeOnlyDisclosureCase(t, "combined"));

test("combined retains disclosures solely in an accepted FIX reason and evidence", (t) =>
  fixReasonDisclosureCase(t, "combined"));

test("combined retains terminal validation evidence through rejection, repair and reconstruction", (t) =>
  terminalValidationEvidenceCase(t, "combined"));

test("trusted placeholder disclosures survive blocked execution, retry and receipt replacement", async (t) => {
  const trustedValidation = trustedValidationSnapshot();
  const withTrusted = () => ({
    ...finalizationPassed(),
    requiredChecks: [
      ...finalizationPassed().requiredChecks,
      { id: "C2", command: trustedValidation.commands[0].command },
    ],
    checks: [
      ...finalizationPassed().checks,
      {
        checkId: "C2",
        command: trustedValidation.commands[0].command,
        status: "NOT_RUN",
        evidence: ["Reserved for Runner."],
      },
    ],
  });
  const first = withTrusted();
  const later = withTrusted();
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
    stateStore: "disk",
    worker: [
      clarificationReady(),
      bootstrap("Worker"),
      reconciliationResolved(),
      polishingCompleted(),
      checkAndFix(),
      candidateClean(),
      first,
      later,
    ],
    reviewer: [bootstrap("Reviewer"), candidateApproved()],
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
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "environment_blocked");
  assert.equal(paused.pipelineState.finalizationResult, null);
  assert.deepEqual(paused.pipelineState.requiredChecks, first.requiredChecks);
  assert.deepEqual(await fixture.recover(), paused);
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
  assert.deepEqual(
    (await fixture.recover()).pipelineState.workReports,
    done.pipelineState.workReports,
  );
});
