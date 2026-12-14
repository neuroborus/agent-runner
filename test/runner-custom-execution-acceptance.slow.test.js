import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { lstat, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { createMcpControlPlane, createRunStore } from "../src/index.js";
import { RUN_STATE_SCHEMA_VERSION } from "../src/state/index.js";
import { customExecutionFixture, statusText } from "./support/index.js";
import {
  resolution,
  reviewFindings,
  reviewRejected,
} from "../pipelines/plan-execution/test/support/index.js";

test("cold custom acceptance settles pending then accepted receipts during a trusted outage", async (t) => {
  const interruption = new Error("Custom acceptance acknowledgement lost");
  let interruptAt = "pending";
  let unavailable = false;
  const calls = [];
  const f = await customExecutionFixture(t, "combined", {
    durable: true,
    trusted: true,
    wrapRunStore: (store) => ({
      ...store,
      async transitionRun(...args) {
        const saved = await store.transitionRun(...args);
        const state = saved.pipelineState;
        const ledger = state.customResults;
        if (
          state.workflowState === "ACCEPT" &&
          state.currentStep === 2 &&
          ((interruptAt === "pending" && ledger.pending?.step === 2) ||
            (interruptAt === "accepted" &&
              ledger.accepted.length === 2 &&
              ledger.pending === null))
        ) {
          interruptAt = null;
          throw interruption;
        }
        return saved;
      },
    }),
    trustedValidation: {
      async preflight() {
        if (!unavailable) return;
        calls.push("preflight");
        throw Object.assign(new Error("Fixture capability unavailable"), {
          code: "ERR_TRUSTED_VALIDATION_CAPABILITY_UNAVAILABLE",
        });
      },
      async inspectRequirements() {
        if (unavailable) calls.push("inspect");
        return { status: "READY", blockers: [] };
      },
    },
  });
  await assert.rejects(f.run(), (error) => error === interruption);
  const saved = await f.store.loadRun(f.runId);
  const ledger = saved.pipelineState.customResults;
  const [first] = ledger.accepted;
  const record = ledger.pending;
  assert.equal(saved.pipelineState.workflowState, "ACCEPT");
  assert.equal(saved.pipelineState.currentStep, 2);
  assert.equal(ledger.accepted.length, 1);
  assert.ok(record);
  assert.equal(first.step, 1);
  assert.equal(record.step, 2);
  assert.equal(record.previous, first.receipt);
  const providerCalls = f.calls.length;
  assert.equal(f.trustedCalls.length, 2);
  const { events: before } = await f.store.loadRunHistory(f.runId);
  assert.equal(before.at(-1).revision, saved.revision);
  const assertColdInterval = async (run, prefix) => {
    assert.equal(run.pipelineState.customResults.pending, null);
    assert.equal(
      JSON.stringify(run.pipelineState.customResults.accepted),
      JSON.stringify([first, record]),
    );
    assert.deepEqual(run.counters, saved.counters);
    assert.deepEqual(calls, []);
    assert.equal(f.calls.length, providerCalls);
    assert.equal(f.trustedCalls.length, 2);
    const { events } = await f.store.loadRunHistory(f.runId);
    assert.deepEqual(events.slice(0, prefix.length), prefix);
    return events;
  };

  unavailable = true;
  interruptAt = "accepted";
  await assert.rejects(
    f.run({ cold: true }),
    (error) => error === interruption,
  );
  const promoted = await f.store.loadRun(f.runId);
  assert.equal(promoted.pipelineState.workflowState, "ACCEPT");
  assert.equal(promoted.pipelineState.currentStep, 2);
  const mid = await assertColdInterval(promoted, before);
  assert.equal(mid.at(-1).revision, promoted.revision);

  const { run } = await f.run({ cold: true });
  assert.equal(run.pipelineState.workflowState, "DONE");
  assert.equal(run.pipelineState.currentStep, null);
  const events = await assertColdInterval(run, mid);
  const settlement = events.flatMap(({ revision, state }, index) => {
    const previous = events[index - 1]?.state.pipelineState;
    const current = state.pipelineState;
    const priorLedger = previous?.customResults;
    const nextLedger = current.customResults;
    if (nextLedger?.pending?.step === 2 && priorLedger?.pending === null) {
      assert.deepEqual(nextLedger.pending, record);
      return [{ kind: "pending", revision }];
    }
    if (
      priorLedger?.accepted.length === 1 &&
      nextLedger?.accepted.length === 2
    ) {
      assert.deepEqual(priorLedger.pending, record);
      assert.equal(nextLedger.pending, null);
      assert.deepEqual(nextLedger.accepted, [first, record]);
      assert.equal(current.workflowState, "ACCEPT");
      assert.equal(current.currentStep, 2);
      return [{ kind: "accepted", revision }];
    }
    if (
      previous?.workflowState === "ACCEPT" &&
      current.workflowState === "DONE"
    ) {
      assert.deepEqual(priorLedger.accepted, [first, record]);
      assert.deepEqual(nextLedger, priorLedger);
      return [{ kind: "advanced", revision }];
    }
    return [];
  });
  const [pending, accepted, advanced] = settlement;
  assert.deepEqual(
    settlement.map(({ kind }) => kind),
    ["pending", "accepted", "advanced"],
  );
  assert.ok(pending.revision <= saved.revision);
  assert.ok(accepted.revision > saved.revision);
  assert.ok(accepted.revision <= promoted.revision);
  assert.ok(advanced.revision > promoted.revision);

  const again = await f.run({ cold: true });
  assert.deepEqual(again.run, run);
  assert.deepEqual((await f.store.loadRunHistory(f.runId)).events, events);
  assert.deepEqual(calls, []);
  assert.equal(f.calls.length, providerCalls);
  assert.equal(f.trustedCalls.length, 2);
});

test("analysis-only repair retires stale terminal feedback before a candidate override", async (t) => {
  const action = { type: "override-finding", findingId: "R3" };
  const rejection = {
    ...reviewRejected("R1", "R2"),
    finalizationFindingIds: ["R2"],
  };
  let firstConfirmation = true;
  let original;
  let newCandidateReviewed = false;
  let overrideSaved;
  const f = await customExecutionFixture(t, "independent", {
    durable: true,
    maxFixRoundsPerStep: 1,
    beforeTurn({ saved }) {
      const state = saved.pipelineState;
      if (state.currentStep !== 1) return;
      switch (saved.activeTurn.phase) {
        case "confirm":
          if (firstConfirmation) {
            firstConfirmation = false;
            return { ...rejection, findings: [rejection.findings[1]] };
          }
          if (original) return;
          original = state;
          return rejection;
        case "review":
          if (!original || newCandidateReviewed) return;
          newCandidateReviewed = true;
          const {
            validationChange,
            validationEvidence,
            finalizationFindingIds,
            ...candidateReview
          } = reviewFindings("R3");
          return candidateReview;
        case "resolve-findings":
          return {
            ...resolution({
              id: state.findings[0].id,
              decision: "FIX",
            }),
            customResult: newCandidateReviewed
              ? state.customCandidate
              : {
                  ...state.customCandidate,
                  analysis: "Revised source analysis.",
                },
          };
      }
    },
    afterTransition({ pipelineState: state }) {
      if (state.findingOverrides.some(({ findingId }) => findingId === "R3"))
        overrideSaved ??= state.findingOverrides;
    },
  });
  const { run: paused } = await f.run();
  assert.equal(paused.pause?.reason, "fix_limit_reached");
  const state = paused.pipelineState;
  assert.equal(
    state.repositoryBaseline.contentFingerprint,
    original.repositoryBaseline.contentFingerprint,
  );
  assert.notEqual(
    state.candidateReviewedFingerprint,
    original.finalizedFingerprint,
  );
  assert.equal(original.finalizationRecovery.attempts, 1);
  assert.deepEqual(state.finalizationRecovery, {
    ...original.finalizationRecovery,
    required: true,
  });
  assert.ok(
    state.workReports.some(
      ({ phase, findings }) =>
        phase === "CONFIRM" && findings?.some(({ id }) => id === "R2"),
    ),
  );
  const control = createMcpControlPlane({
    runner: f.runner,
    runStore: f.store,
  });
  const { pause } = await control.runStatus({ runId: f.runId });
  assert.deepEqual(
    pause.nextActions.filter(
      (entry) => entry.action?.type === "override-finding",
    ),
    [{ type: "resume", action }],
  );
  assert.match(await statusText(f.runner, f.runId), /--override-finding R3/u);
  const { run: completed } = await f.runner.resume({ runId: f.runId, action });
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.deepEqual(overrideSaved, [
    {
      findingId: "R3",
      fingerprint: state.candidateReviewedFingerprint,
      contentFindingFingerprint: createHash("sha256")
        .update(JSON.stringify(state.findings[0]))
        .digest("hex"),
    },
  ]);
});

test("cold custom acceptance settles the original receipt after a legacy gate migration", async (t) => {
  const interrupted = new Error("Pending receipt acknowledged late");
  const f = await customExecutionFixture(t, "independent", {
    durable: true,
    afterTransition({ pipelineState }) {
      if (pipelineState.customResults?.pending?.step === 2) throw interrupted;
    },
  });
  await assert.rejects(f.run(), (error) => error === interrupted);
  const directory = await f.store.getRunDirectory(f.runId);
  const journalPath = join(directory, "events.jsonl");
  const events = (await readFile(journalPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map(JSON.parse);
  const digest = (value) =>
    createHash("sha256").update(JSON.stringify(value)).digest("hex");
  const { findings } = reviewFindings("R1");
  for (const event of events) {
    event.schemaVersion = event.state.schemaVersion = 33;
    event.state.runtimeCompatibility = {
      runnerVersion: 1,
      runStateVersion: 33,
    };
    event.state.pipelineStateVersion = 49;
    const state = event.state.pipelineState;
    if (state.workflowState !== "ACCEPT" || state.currentStep !== 2) continue;
    state.reviewResult = {
      ...state.reviewResult,
      status: "FINDINGS",
      validationChange: "REJECTED",
      validationEvidence: ["The legacy terminal concern required disposition."],
    };
    state.previousFindings = findings;
    state.findingOverrides = [
      { findingId: "R1", fingerprint: state.reviewedFingerprint },
    ];
    if (event.activity?.phase === "confirmation") {
      event.activity.kind = "overrides-applied";
      event.activity.message =
        "Legacy terminal review used an explicit override.";
    }
    if (state.customResults.pending === null) continue;
    const { receipt: _, ...body } = state.customResults.pending;
    body.gateFingerprint = digest({
      mode: state.settings.mode,
      candidate: state.candidateReviewResult,
      primary: state.candidateConfirmationFingerprint,
      finalization: state.finalizationResult,
      confirmation: state.reviewResult,
    });
    state.customResults.pending = { ...body, receipt: digest(body) };
  }
  const predecessor = events.at(-1).state;
  const record = predecessor.pipelineState.customResults.pending;
  assert.equal(record.step, 2);
  const prefix = events.map(JSON.stringify).join("\n") + "\n";
  await writeFile(journalPath, prefix);
  await writeFile(join(directory, "state.json"), JSON.stringify(predecessor));

  const providerCalls = f.calls.length;
  const { run } = await f.run({ cold: true });
  assert.equal(run.pipelineState.workflowState, "DONE");
  assert.equal(run.pipelineStateVersion, 52);
  assert.deepEqual(run.runtimeCompatibility, {
    runnerVersion: 4,
    runStateVersion: RUN_STATE_SCHEMA_VERSION,
  });
  assert.equal(run.pipelineState.inventoryChangeCertificate, null);
  assert.deepEqual(run.pipelineState.reviewResult.findingReview, {
    legacy: true,
  });
  assert.deepEqual(run.pipelineState.customResults.accepted, [
    predecessor.pipelineState.customResults.accepted[0],
    record,
  ]);
  assert.equal(run.pipelineState.customResults.pending, null);
  assert.equal(f.calls.length, providerCalls);
  const migratedJournal = await readFile(journalPath, "utf8");
  assert.ok(migratedJournal.startsWith(prefix));
  const forgedJournal = migratedJournal
    .trimEnd()
    .split("\n")
    .map((line) => {
      const event = JSON.parse(line);
      if (event.activity?.kind !== "migrated") return line;
      const ledger = event.state.pipelineState.customResults;
      assert.deepEqual(ledger.pending, record);
      const { receipt: _, ...body } = ledger.pending;
      body.gateFingerprint = digest("changed receipt");
      ledger.pending = { ...body, receipt: digest(body) };
      return JSON.stringify(event);
    })
    .join("\n");
  await writeFile(journalPath, forgedJournal + "\n");
  await assert.rejects(
    createRunStore({ stateRoot: f.store.rootPath }).loadRun(f.runId),
    (error) =>
      error.cause?.message ===
      "Migration changed the pending custom acceptance receipt.",
  );
  await writeFile(journalPath, migratedJournal);
});

test("durable custom authoring and execution settle reviewed steps across interrupted confirmation", async (t) => {
  let interrupt = true;
  let preparationInterrupted = false;
  let interrupted;
  let implementationRevision;
  const lostPreparation = new Error("Prepared identity response lost");
  const f = await customExecutionFixture(t, "combined", {
    durable: true,
    author: true,
    missingOutputRoot: true,
    afterTransition(saved) {
      if (
        !preparationInterrupted &&
        saved.pipelineState.customResults?.preparation?.prepared
      ) {
        preparationInterrupted = true;
        throw lostPreparation;
      }
    },
    beforeTurn({ saved }) {
      if (
        interrupted &&
        saved.pipelineState.currentStep === 1 &&
        saved.activeTurn.phase === "implement"
      ) {
        const { prepared } =
          interrupted.pipelineState.customResults.preparation;
        assert.deepEqual(saved.counters, interrupted.counters);
        assert.deepEqual(saved.providerPolicies, interrupted.providerPolicies);
        assert.equal(saved.pipelineState.customResults.preparation, null);
        assert.deepEqual(saved.pipelineState.customResults.preparedRoots, [
          prepared,
        ]);
        assert.deepEqual(
          saved.pipelineState.repositoryBaseline.outputs,
          interrupted.pipelineState.repositoryBaseline.outputs,
        );
        implementationRevision = saved.revision;
      }
      if (
        interrupt &&
        saved.pipelineState.currentStep === 2 &&
        saved.activeTurn.phase === "confirm"
      ) {
        interrupt = false;
        throw Object.assign(new Error("Provider temporarily unavailable"), {
          recoverable: true,
        });
      }
    },
  });
  await assert.rejects(f.run(), (error) => error === lostPreparation);
  interrupted = await f.store.loadRun(f.runId);
  const { customResults, repositoryBaseline, customWritePolicy } =
    interrupted.pipelineState;
  const { prepared } = customResults.preparation;
  assert.deepEqual(customResults.preparedRoots, []);
  assert.equal(Object.hasOwn(repositoryBaseline, "entries"), false);
  const [output] = repositoryBaseline.outputs;
  assert.equal(output.path, prepared.path);
  assert.equal(output.entry.kind, "directory");
  assert.deepEqual(output.entry.identity, prepared.identity);
  assert.equal(output.descendantCount, 0);
  const stat = await lstat(prepared.path, { bigint: true });
  assert.deepEqual(prepared.identity, {
    device: String(stat.dev),
    inode: String(stat.ino),
    mode: String(stat.mode),
  });
  assert.equal(customWritePolicy, null);
  assert.equal(
    f.calls.some(({ request }) => request.access === "workspace-write"),
    false,
  );
  const paused = await f.run({ cold: true });
  assert.equal(paused.run.pause.reason, "backend_unavailable");
  assert.equal(paused.run.pipelineState.customResults.preparation, null);
  assert.deepEqual(paused.run.pipelineState.customResults.preparedRoots, [
    prepared,
  ]);
  assert.deepEqual(paused.run.providerPolicies, interrupted.providerPolicies);
  const { events } = await f.store.loadRunHistory(f.runId);
  const promotion = events.find(
    ({ revision, state }) =>
      revision > interrupted.revision &&
      state.pipelineState.customResults.preparedRoots.length === 1,
  );
  assert.ok(promotion);
  assert.ok(promotion.revision < implementationRevision);
  assert.equal(promotion.state.pipelineState.customResults.preparation, null);
  assert.deepEqual(promotion.state.pipelineState.customResults.preparedRoots, [
    prepared,
  ]);
  assert.deepEqual(promotion.state.pipelineState.repositoryBaseline.outputs, [
    output,
  ]);
  assert.equal(paused.run.pipelineState.customResults.accepted.length, 1);
  const writePolicy = paused.run.pipelineState.customWritePolicy;
  assert.deepEqual(writePolicy.supportedAccess, ["workspace-write"]);
  const [receipt] = paused.run.pipelineState.customResults.accepted;
  const calls = f.calls.length;
  const resumed = await f.run({ cold: true });
  assert.equal(
    resumed.run.pipelineState.workflowState,
    "DONE",
    JSON.stringify(resumed.run.pause),
  );
  assert.deepEqual(
    resumed.run.pipelineState.customResults.accepted[0],
    receipt,
  );
  assert.equal(resumed.run.pipelineState.customResults.accepted.length, 2);
  assert.deepEqual(resumed.run.pipelineState.customWritePolicy, writePolicy);
  assert.deepEqual(resumed.run.pipelineState.customResults.preparedRoots, [
    prepared,
  ]);
  assert.deepEqual(resumed.run.counters, paused.run.counters);
  assert.deepEqual(resumed.run.pipelineState.completedCommits, []);
  assert.equal(f.calls.filter(({ phase }) => phase === "implement").length, 2);
  const retried = f.calls.slice(calls);
  assert.deepEqual(
    retried.map(({ phase, step }) => [phase, step]),
    [["confirm", 2]],
  );
  const { prompt, recoveryPrompt } = retried[0].request;
  for (const value of [prompt, recoveryPrompt])
    if (value !== undefined)
      assert.match(
        value,
        /Source observation or overlap alone is not a violation/u,
      );
  assert.match(await readFile(f.output, "utf8"), /source.md/u);
  assert.ok(f.probes.some(({ access }) => access === "workspace-write"));
  assert.ok(
    f.calls.every(
      ({ request }) => request.workspacePolicy.kind === "directory",
    ),
  );
});
