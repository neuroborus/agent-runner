import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  planExecutionPipeline,
  migratePlanExecutionStateV16,
} from "../src/index.js";
import { normalizePipelineState } from "../src/workflow-contract.js";
import { candidateGatePassed, commitGatePassed } from "../src/gate-evidence.js";
import { createContentFindingOverride } from "../src/replacement-findings.js";
import {
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
  CHECK_AND_FIX_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  FINALIZATION_SCHEMA,
  REVIEW_SCHEMA,
} from "../src/schemas.js";
import {
  findingArbitration,
  reconsideration,
  terminalConfirmation,
  SOURCE_SESSION,
  bootstrapReady,
  clarificationReady,
  checkAndFix,
  cleanConfirmation,
  cleanConfirmationFindings,
  createFixture,
  finalizationPassed,
  hash,
  implementationCompleted,
  reconciliationDisagreement,
  reconciliationResolved,
  resolution,
  reviewFindings,
} from "./support/index.js";

const work = () => [
  implementationCompleted(),
  checkAndFix(),
  finalizationPassed(),
];

async function createFindingCountFixture(t, options) {
  const fixture = await createFixture(t, {
    mode: "combined",
    modeSettings: {
      maxFixRoundsPerStep: 10,
      maxSameFindingRounds: 2,
      stagnationWindowRounds: 8,
    },
    ...options,
  });
  const runWorker = fixture.runtime.adapters.worker.run;
  let repairs = 0;
  fixture.runtime.adapters.worker.run = async (request) => {
    const response = await runWorker(request);
    if (
      request.schema === CHECK_AND_FIX_SCHEMA &&
      response.structured.status === "CHANGED"
    )
      await writeFile(join(request.cwd, "repair.txt"), `Repair ${++repairs}\n`);
    return response;
  };
  return fixture;
}

function assertPrimaryFindingPause(fixture, paused, finding, checkTurns) {
  assert.equal(paused.pause.reason, "no_progress");
  assert.equal(paused.pause.resumeState, "CHECK_AND_FIX");
  assert.deepEqual(paused.pause.findingIds, [finding.id]);
  assert.deepEqual(paused.pipelineState.primaryFindings, [finding]);
  assert.deepEqual(paused.pipelineState.sameFindingRounds, { [finding.id]: 2 });
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === CHECK_AND_FIX_SCHEMA)
      .length,
    checkTurns,
  );
}

test("combined binds both candidate gates before formatting and Reviewer terminal confirmation", async (t) => {
  const turns = [];
  const fixture = await createFixture(t, {
    mode: "combined",
    sourceSession: SOURCE_SESSION,
    workWorker: work(),
    async onRoleRun(role, request) {
      turns.push([role, fixture.currentRun.activeTurn.phase, request.access]);
      if (request.schema === FINALIZATION_SCHEMA)
        await writeFile(join(request.cwd, "formatted.txt"), "formatted\n");
    },
  });
  const result = await fixture.run();
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.deepEqual(
    turns.slice(turns.findIndex(([, phase]) => phase === "implement")),
    [
      ["worker", "implement", "workspace-write"],
      ["worker", "check-and-fix", "workspace-write"],
      ["worker", "clean-confirm", "read-only"],
      ["reviewer", "review", "read-only"],
      ["worker", "finalize", "workspace-write"],
      ["reviewer", "confirm", "read-only"],
      ["worker", "commit", "local-commit"],
    ],
  );
  const primary = fixture.transitions.find(
    ({ patch }) => patch?.pipelineState.workflowState === "REVIEW",
  ).patch.pipelineState;
  assert.equal(primary.candidateReviewResult, null);
  assert.equal(candidateGatePassed(primary), false);
  const finalized = fixture.transitions.find(
    ({ patch }) => patch?.pipelineState.workflowState === "CONFIRM",
  ).patch.pipelineState;
  assert.equal(candidateGatePassed(finalized), true);
  assert.equal(
    finalized.candidateConfirmationFingerprint,
    finalized.candidateReviewedFingerprint,
  );
  assert.notEqual(
    finalized.finalizedFingerprint,
    finalized.candidateReviewedFingerprint,
  );
  assert.equal(commitGatePassed(finalized), false);
  const authorized = fixture.transitions.find(
    ({ patch }) => patch?.pipelineState.workflowState === "COMMIT",
  ).patch.pipelineState;
  assert.equal(commitGatePassed(authorized), true);
  for (const field of [
    "candidateReviewResult",
    "candidateReviewedFingerprint",
    "candidateConfirmationFingerprint",
  ]) {
    assert.equal(
      commitGatePassed({ ...authorized, [field]: null }),
      false,
      field,
    );
    assert.throws(() =>
      normalizePipelineState({ ...authorized, [field]: null }),
    );
  }
  assert.equal(fixture.calls.arbiter.length, 0);
  const workerForks = fixture.calls.worker.filter(
    ({ session }) => session?.mode === "fork",
  );
  assert.ok(workerForks.length >= 3);
  assert.equal(
    fixture.calls.reviewer.filter(({ session }) => session?.mode === "fork")
      .length,
    2,
  );
  assert.equal(fixture.calls.reviewer.at(-1).session.mode, "continue");
});

test("combined self findings go directly to fixing; independent repairs reconverge both gates", async (t) => {
  const fixture = await createFindingCountFixture(t, {
    modeSettings: {},
    workWorker: [
      implementationCompleted(),
      checkAndFix(),
      cleanConfirmationFindings("R1"),
      checkAndFix("CHANGED"),
      checkAndFix(),
      cleanConfirmation(),
      resolution({ id: "R2", decision: "FIX" }),
      checkAndFix(),
      finalizationPassed(),
    ],
    workReviewer: [reviewFindings("R2")],
    async onRoleRun(role, request) {
      if (
        request.schema === CHECK_AND_FIX_SCHEMA &&
        fixture.currentRun.pipelineState.primaryFindings.length > 0
      )
        assert.deepEqual(fixture.currentRun.pipelineState.findings, []);
      if (request.schema === FINDING_RESOLUTION_SCHEMA) {
        assert.match(request.prompt, /R2/u);
        await writeFile(join(request.cwd, "review-fix.txt"), "fixed\n");
      }
    },
  });
  const result = await fixture.run();
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.transitions.filter(
      ({ options }) =>
        options.activity?.phase === "check-and-fix" &&
        options.activity.kind === "changed",
    ).length,
    1,
  );
  assert.equal(
    fixture.calls.worker.filter(
      ({ schema }) => schema === FINDING_RESOLUTION_SCHEMA,
    ).length,
    1,
  );
  assert.equal(
    fixture.calls.reviewer.filter(
      ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
    ).length,
    2,
  );
  assert.equal(fixture.calls.arbiter.length, 0);
  const repair = fixture.transitions.find(
    ({ patch }) =>
      patch?.pipelineState.previousFindings.some(({ id }) => id === "R2") &&
      patch.pipelineState.workflowState === "CHECK_AND_FIX",
  ).patch.pipelineState;
  assert.equal(repair.candidateConfirmationFingerprint, null);
  assert.equal(repair.candidateReviewResult, null);
  assert.equal(repair.finalizationResult, null);
});

test("combined bootstrap disagreement blocks without arbitration and resumes reconciliation", async (t) => {
  const fixture = await createFixture(t, {
    mode: "combined",
    workWorker: work(),
    worker: [
      clarificationReady(),
      bootstrapReady("Worker"),
      reconciliationDisagreement(),
      reconciliationResolved(),
    ],
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "bootstrap_disagreement");
  assert.equal(paused.pause.resumeState, "BOOTSTRAP");
  assert.doesNotThrow(() =>
    planExecutionPipeline.validateResumeAction(paused, null),
  );
  assert.deepEqual(
    planExecutionPipeline.projections.pause(paused).nextActions,
    [{ type: "resume", action: null }],
  );
  assert.equal(fixture.calls.arbiter.length, 0);
  assert.equal(
    fixture.calls.worker.some(({ access }) => access === "workspace-write"),
    false,
  );
  const completed = await fixture.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("combined primary exhaustion cannot be overridden or arbitrated", async (t) => {
  const fixture = await createFixture(t, {
    mode: "combined",
    modeSettings: { maxFixRoundsPerStep: 1 },
    workWorker: [
      implementationCompleted(),
      checkAndFix(),
      cleanConfirmationFindings("R1"),
    ],
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "fix_limit_reached");
  assert.equal(paused.pause.resumeState, "CHECK_AND_FIX");
  assert.equal(fixture.calls.arbiter.length, 0);
  assert.equal(
    fixture.calls.reviewer.filter(
      ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
    ).length,
    0,
  );
  assert.throws(() =>
    planExecutionPipeline.validateResumeAction(paused, {
      type: "override-finding",
      findingId: "R1",
    }),
  );
});

test("combined fixes a new payload under the same ID and pauses on its exact repeat", async (t) => {
  const first = cleanConfirmationFindings("R1");
  const next = {
    ...first,
    findings: [
      { ...first.findings[0], reason: "A different condition fails." },
    ],
  };
  const fixture = await createFindingCountFixture(t, {
    workWorker: [
      implementationCompleted(),
      checkAndFix("CHANGED"),
      checkAndFix(),
      first,
      checkAndFix("CHANGED"),
      checkAndFix(),
      next,
      checkAndFix("CHANGED"),
      checkAndFix(),
      next,
    ],
  });

  assertPrimaryFindingPause(fixture, await fixture.run(), next.findings[0], 6);
});

const blockedCheckAndFix = () => ({
  ...checkAndFix(),
  status: "BLOCKED",
  summary: "",
  reason: "The external resource is unavailable.",
  evidence: ["The synthetic resource is offline."],
});

for (const hasReport of [true, false]) {
  test(`combined resumes a saved Worker count ${hasReport ? "with a matching report" : "without finding reports"}`, async (t) => {
    const confirmation = cleanConfirmationFindings("R1");
    const fixture = await createFindingCountFixture(t, {
      workWorker: [
        implementationCompleted(),
        checkAndFix("CHANGED"),
        checkAndFix(),
        confirmation,
        checkAndFix("CHANGED"),
        blockedCheckAndFix(),
        checkAndFix(),
        confirmation,
      ],
    });

    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "environment_blocked");
    const saved = paused.pipelineState;
    assert.equal(saved.pendingCorrection, true);
    assert.deepEqual(saved.sameFindingRounds, { R1: 1 });
    // Older repairs could publish the count without the active payload.
    fixture.persistPipelineState({
      ...saved,
      primaryFindings: [],
      workReports: hasReport
        ? saved.workReports
        : saved.workReports.filter(({ findings }) => findings === undefined),
    });

    assertPrimaryFindingPause(
      fixture,
      await fixture.run(),
      confirmation.findings[0],
      5,
    );
  });
}

test("combined retains a versioned Worker count across a blocked partial repair", async (t) => {
  const confirmation = cleanConfirmationFindings("R1");
  let writePartialRepair = false;
  const fixture = await createFindingCountFixture(t, {
    workWorker: [
      implementationCompleted(),
      checkAndFix("CHANGED"),
      checkAndFix(),
      confirmation,
      blockedCheckAndFix(),
      blockedCheckAndFix(),
      checkAndFix(),
      confirmation,
    ],
    async onRoleRun(role, request) {
      if (request.schema === CHECK_AND_FIX_SCHEMA && writePartialRepair) {
        writePartialRepair = false;
        await writeFile(join(request.cwd, "partial.txt"), "Partial repair\n");
      }
    },
  });
  const saved = await fixture.run();
  assert.equal(saved.pause.reason, "environment_blocked");
  const state = saved.pipelineState;
  fixture.persistPipelineState({
    ...state,
    replacementExecution: {
      ...state.replacementExecution,
      inputChanges: [
        {
          before: hash("pre-answer inputs"),
          after: hash("accepted inputs"),
          checkpoint: "CHECK_AND_FIX",
          revision: 0,
          validation: null,
          reports: [],
        },
      ],
    },
  });

  writePartialRepair = true;
  const blocked = await fixture.run();
  assert.equal(blocked.pause.reason, "environment_blocked");
  assert.equal(blocked.counters.fixRounds, saved.counters.fixRounds + 1);
  assert.deepEqual(
    blocked.pipelineState.primaryFindings,
    confirmation.findings,
  );
  assert.deepEqual(blocked.pipelineState.sameFindingRounds, { R1: 1 });
  assertPrimaryFindingPause(
    fixture,
    await fixture.run(),
    confirmation.findings[0],
    5,
  );
});

for (const hasReport of [true, false]) {
  test(`combined keeps a Reviewer's same-ID count out of primary convergence ${hasReport ? "with an earlier Worker report" : "without finding reports"}`, async (t) => {
    const confirmation = cleanConfirmationFindings("R1");
    const reviewer = reviewFindings("R1");
    reviewer.findings[0].problem = "A separate Reviewer blocker remains.";
    const fixture = await createFindingCountFixture(t, {
      workWorker: [
        implementationCompleted(),
        checkAndFix("CHANGED"),
        checkAndFix(),
        confirmation,
        checkAndFix("CHANGED"),
        checkAndFix(),
        cleanConfirmation(),
        resolution({ id: "R1", decision: "FIX" }),
        blockedCheckAndFix(),
        checkAndFix(),
        confirmation,
        checkAndFix("CHANGED"),
        checkAndFix(),
        cleanConfirmation(),
        finalizationPassed(),
      ],
      workReviewer: [reviewer],
    });

    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "environment_blocked");
    const saved = paused.pipelineState;
    assert.equal(saved.pendingCorrection, true);
    assert.deepEqual(saved.sameFindingRounds, { R1: 1 });
    assert.deepEqual(saved.previousFindings, reviewer.findings);
    if (!hasReport)
      fixture.persistPipelineState({
        ...saved,
        workReports: saved.workReports.filter(
          ({ findings }) => findings === undefined,
        ),
      });

    const completed = await fixture.run();
    assert.equal(completed.pipelineState.workflowState, "DONE");
    const states = fixture.transitions.flatMap(({ patch }) =>
      patch?.pipelineState ? [patch.pipelineState] : [],
    );
    const reviewedCandidates = states.filter(
      ({ workflowState }) => workflowState === "REVIEW",
    );
    for (const candidate of reviewedCandidates)
      assert.deepEqual(candidate.sameFindingRounds, {});
    const finalized = states.find(
      ({ workflowState }) => workflowState === "CONFIRM",
    );
    assert.equal(candidateGatePassed(finalized), true);
    assert.equal(
      finalized.candidateConfirmationFingerprint,
      finalized.candidateReviewedFingerprint,
    );
    assert.deepEqual(
      fixture.calls.reviewer
        .filter(({ schema }) =>
          [CANDIDATE_REVIEW_SCHEMA, REVIEW_SCHEMA].includes(schema),
        )
        .map(({ schema }) => schema),
      [CANDIDATE_REVIEW_SCHEMA, CANDIDATE_REVIEW_SCHEMA, REVIEW_SCHEMA],
    );
  });
}

test("combined clean resume retires a Worker count with conflicting payload reports", async (t) => {
  const first = cleanConfirmationFindings("R1");
  const next = cleanConfirmationFindings("R1");
  next.findings[0].reason = "A different condition fails.";
  const fixture = await createFindingCountFixture(t, {
    workWorker: [
      implementationCompleted(),
      checkAndFix("CHANGED"),
      checkAndFix(),
      first,
      checkAndFix("CHANGED"),
      checkAndFix(),
      next,
      blockedCheckAndFix(),
      checkAndFix(),
      cleanConfirmation(),
      finalizationPassed(),
    ],
    async onRoleRun(role, request) {
      if (
        request.schema === CHECK_AND_FIX_SCHEMA &&
        fixture.currentRun.pipelineState.primaryFindings[0]?.reason ===
          next.findings[0].reason
      )
        await writeFile(join(request.cwd, "partial.txt"), "Partial repair\n");
    },
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "environment_blocked");
  const saved = paused.pipelineState;
  assert.deepEqual(saved.sameFindingRounds, { R1: 1 });
  assert.deepEqual(
    saved.workReports
      .filter(({ phase }) => phase === "CLEAN_CONFIRM")
      .map(({ findings }) => findings),
    [first.findings, next.findings],
  );
  // Older checkpoints could retain only the count and conflicting reports.
  fixture.persistPipelineState({ ...saved, primaryFindings: [] });

  assert.equal((await fixture.run()).pipelineState.workflowState, "DONE");
  const review = fixture.transitions.find(
    ({ patch }) => patch?.pipelineState.workflowState === "REVIEW",
  ).patch.pipelineState;
  assert.deepEqual(review.sameFindingRounds, {});
});

for (const outcome of ["CHANGED", "BLOCKED"]) {
  test(`combined journals a ${outcome} repair without charging its Worker count to the Reviewer`, async (t) => {
    const confirmation = cleanConfirmationFindings("R1");
    const reviewer = reviewFindings("R1");
    reviewer.findings[0].problem = "A separate Reviewer blocker remains.";
    let beforeRepair;
    const fixture = await createFindingCountFixture(t, {
      modeSettings: {
        maxFixRoundsPerStep: 10,
        maxSameFindingRounds: 3,
        stagnationWindowRounds: 8,
      },
      workWorker: [
        implementationCompleted(),
        checkAndFix("CHANGED"),
        checkAndFix(),
        cleanConfirmation(),
        resolution({ id: "R1", decision: "FIX" }),
        checkAndFix(),
        confirmation,
        checkAndFix("CHANGED"),
        checkAndFix(),
        confirmation,
        outcome === "CHANGED" ? checkAndFix("CHANGED") : blockedCheckAndFix(),
        ...(outcome === "CHANGED" ? [blockedCheckAndFix()] : []),
        checkAndFix(),
        confirmation,
      ],
      workReviewer: [reviewer],
      async onRoleRun(role, request) {
        if (
          request.schema !== CHECK_AND_FIX_SCHEMA ||
          fixture.currentRun.pipelineState.sameFindingRounds.R1 !== 2 ||
          beforeRepair !== undefined
        )
          return;
        beforeRepair = fixture.currentRun;
        if (outcome === "BLOCKED")
          await writeFile(join(request.cwd, "partial.txt"), "Partial repair\n");
      },
    });
    const transition = fixture.runtime.transition.bind(fixture.runtime);
    fixture.runtime.transition = (patch, options) => {
      const before = fixture.currentRun;
      planExecutionPipeline.assertProposedTransition(
        before,
        { ...before, ...patch },
        options.activity,
      );
      return transition(patch, options);
    };

    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "environment_blocked");
    assert.deepEqual(
      beforeRepair.pipelineState.primaryFindings,
      confirmation.findings,
    );
    assert.deepEqual(beforeRepair.pipelineState.sameFindingRounds, { R1: 2 });
    assert.equal(
      paused.counters.fixRounds,
      beforeRepair.counters.fixRounds + 1,
    );
    assert.equal(
      paused.counters.correctionRounds,
      beforeRepair.counters.correctionRounds,
    );
    const decisions = paused.pipelineState.findingHistory.decisions;
    assert.deepEqual(
      decisions,
      beforeRepair.pipelineState.findingHistory.decisions,
    );
    assert.deepEqual(decisions[0].sameFindingRounds, { R1: 1 });
    assert.equal(paused.pipelineState.workReports.at(-1).status, "BLOCKED");
    assert.deepEqual(
      paused.pipelineState.primaryFindings,
      confirmation.findings,
    );
    assert.deepEqual(paused.pipelineState.sameFindingRounds, { R1: 2 });
    assert.equal(paused.pipelineState.candidateConfirmationFingerprint, null);
    assert.equal(paused.pipelineState.candidateReviewResult, null);
    assert.equal(paused.pipelineState.finalizationResult, null);
    const reconciled = fixture.transitions.find(
      ({ patch }) =>
        patch?.pipelineState.repositoryBaseline?.contentFingerprint ===
        paused.pipelineState.repositoryBaseline.contentFingerprint,
    ).patch.pipelineState;
    assert.deepEqual(reconciled.primaryFindings, confirmation.findings);
    assert.deepEqual(reconciled.sameFindingRounds, { R1: 2 });

    const resumed = await fixture.run();
    assert.equal(resumed.pause.reason, "no_progress");
    assert.equal(resumed.pause.resumeState, "CHECK_AND_FIX");
    assert.deepEqual(resumed.pause.findingIds, ["R1"]);
    assert.equal(
      resumed.counters.correctionRounds,
      paused.counters.correctionRounds + 1,
    );
    assert.deepEqual(resumed.pipelineState.sameFindingRounds, { R1: 3 });
    assert.deepEqual(resumed.pipelineState.findingHistory.decisions, decisions);
  });
}

for (const correcting of [false, true]) {
  test(`combined unchanged BLOCKED ${correcting ? "clears pending output correction atomically" : "retains its candidate without charging a repair"}`, async (t) => {
    const blocked = blockedCheckAndFix();
    const fixture = await createFixture(t, {
      mode: "combined",
      workWorker: [
        implementationCompleted(),
        ...(correcting ? [{ ...checkAndFix(), unexpected: true }] : []),
        blocked,
      ],
    });
    const paused = await fixture.run();
    assert.equal(paused.pause.reason, "environment_blocked");
    assert.equal(paused.pause.resumeState, "CHECK_AND_FIX");
    assert.equal(paused.pipelineState.pendingLazyCorrection, null);
    assert.equal(paused.pipelineState.availabilityCorrectionCharged, false);
    assert.equal(paused.counters.fixRounds, 0);
    assert.equal(paused.counters.correctionRounds, 0);
    const report = paused.pipelineState.workReports.at(-1);
    assert.equal(report.status, "BLOCKED");
    assert.equal(report.reason, blocked.reason);
    const publicationIndex = fixture.transitions.findIndex(
      ({ patch }) => patch?.pause?.reason === "environment_blocked",
    );
    assert.deepEqual(
      fixture.transitions[publicationIndex].patch.pipelineState.workReports.at(
        -1,
      ),
      report,
    );
    if (correcting) {
      const preceding = fixture.transitions
        .slice(0, publicationIndex)
        .findLast(({ patch }) => patch?.pipelineState).patch.pipelineState;
      assert.notEqual(preceding.pendingLazyCorrection, null);
      assert.equal(paused.pipelineState.lazyCorrections.length, 1);
    }
  });
}

for (const schema of [
  CANDIDATE_CLEAN_CONFIRM_SCHEMA,
  CANDIDATE_REVIEW_SCHEMA,
]) {
  test(`combined rejects repository mutation during ${schema === CANDIDATE_REVIEW_SCHEMA ? "Reviewer" : "Worker"} confirmation`, async (t) => {
    const fixture = await createFixture(t, {
      mode: "combined",
      workWorker: work(),
      async onRoleRun(role, request) {
        if (request.schema === schema)
          await writeFile(join(request.cwd, "forbidden.txt"), "mutation\n");
      },
    });
    const result = await fixture.run();
    assert.notEqual(result.pipelineState.workflowState, "DONE");
    assert.equal(
      fixture.calls.worker.some(({ access }) => access === "local-commit"),
      false,
    );
  });
}

test("version sixteen migration preserves saved mode, counters and consumed authorization", async (t) => {
  const fixture = await createFixture(t, {
    workWorker: [implementationCompleted(), finalizationPassed()],
    onCommitVerify() {
      throw new Error("interrupted verification");
    },
  });
  const paused = await fixture.run();
  const { primaryFindings, ...legacy } = paused.pipelineState;
  const migrated = migratePlanExecutionStateV16({
    ...paused,
    pipelineStateVersion: 16,
    pipelineState: legacy,
  });
  assert.deepEqual(migrated, { ...legacy, primaryFindings: [] });
  assert.equal(migrated.settings.mode, "independent");
  assert.equal(migrated.pendingCommit.status, "consumed");
  assert.doesNotThrow(() => normalizePipelineState(migrated));
});

test("combined retains mixed disputes across primary reconvergence and uses fresh finding arbitration", async (t) => {
  const fixture = await createFixture(t, {
    mode: "combined",
    sourceSession: SOURCE_SESSION,
    modeSettings: { maxDisputesPerFinding: 1 },
    workWorker: [
      implementationCompleted(),
      checkAndFix(),
      resolution(
        { id: "R1", decision: "FIX" },
        { id: "R2", decision: "DISPUTE" },
      ),
      checkAndFix(),
      checkAndFix(),
      finalizationPassed(),
    ],
    workReviewer: [
      reviewFindings("R1", "R2"),
      reviewFindings("R2"),
      reconsideration("UPHOLD", "R2"),
    ],
    arbiter: [findingArbitration("WORKER_CORRECT")],
    async onRoleRun(role, request) {
      if (request.schema === FINDING_RESOLUTION_SCHEMA)
        await writeFile(join(request.cwd, "mixed-repair.txt"), "fixed R1\n");
    },
  });
  const result = await fixture.run();
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.disputeCounts.R2, 1);
  assert.equal(result.pipelineState.findingArbitrations.at(-1).findingId, "R2");
  assert.equal(fixture.calls.arbiter.length, 1);
  assert.equal(fixture.calls.arbiter[0].session, undefined);
  assert.ok(
    fixture.transitions.some(
      ({ patch }) =>
        patch?.pipelineState.workflowState === "CHECK_AND_FIX" &&
        patch.pipelineState.pendingDisputes.some(
          ({ findingId }) => findingId === "R2",
        ),
    ),
  );
});

test("combined unchanged terminal repair reuses finalization only after both candidate gates", async (t) => {
  const fixture = await createFixture(t, {
    mode: "combined",
    workWorker: [
      implementationCompleted(),
      checkAndFix(),
      finalizationPassed(),
      resolution({ id: "R1", decision: "FIX" }),
      checkAndFix(),
    ],
    workReviewer: [terminalConfirmation(reviewFindings("R1"))],
  });
  const result = await fixture.run();
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.calls.worker.filter(({ schema }) => schema === FINALIZATION_SCHEMA)
      .length,
    1,
  );
  assert.equal(
    fixture.calls.worker.filter(
      ({ schema }) => schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA,
    ).length,
    2,
  );
  assert.equal(
    fixture.calls.reviewer.filter(
      ({ schema }) => schema === CANDIDATE_REVIEW_SCHEMA,
    ).length,
    2,
  );
});

test("combined exact finding override still requires both candidate gates", async (t) => {
  const fixture = await createFixture(t, {
    mode: "combined",
    modeSettings: { maxSameFindingRounds: 1 },
    workWorker: [
      implementationCompleted(),
      checkAndFix(),
      resolution({ id: "R1", decision: "FIX" }),
      checkAndFix(),
      checkAndFix(),
      finalizationPassed(),
    ],
    workReviewer: [
      reviewFindings("R1"),
      reviewFindings("R1"),
      reviewFindings("R1"),
    ],
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "no_progress");
  const counters = structuredClone(paused.counters);
  const result = await fixture.run(
    {},
    { type: "override-finding", findingId: "R1" },
  );
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.deepEqual(result.pipelineState.findingOverrides, [
    createContentFindingOverride(
      paused.pipelineState.findings[0],
      result.pipelineState.reviewedFingerprint,
    ),
  ]);
  assert.equal(result.pipelineState.candidateReviewResult.status, "FINDINGS");
  assert.equal(candidateGatePassed(result.pipelineState), true);
  assert.equal(
    candidateGatePassed({
      ...result.pipelineState,
      findingOverrides: [
        createContentFindingOverride(
          {
            ...paused.pipelineState.findings[0],
            problem: "A different finding.",
          },
          result.pipelineState.reviewedFingerprint,
        ),
      ],
    }),
    false,
  );
  assert.ok(result.counters.fixRounds >= counters.fixRounds);
  assert.equal(
    fixture.calls.worker.filter(
      ({ schema }) => schema === CANDIDATE_CLEAN_CONFIRM_SCHEMA,
    ).length,
    3,
  );
});
