import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { lstat, mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { hostname } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import * as fs from "node:fs/promises";

import { planExecutionPipeline } from "@agent-runner/plan-execution";
import {
  createMcpControlPlane,
  createRunStore,
  getPipeline,
  main,
} from "../src/index.js";
import { createStateJournal } from "../src/state/journal.js";
import {
  RUN_STATE_SCHEMA_VERSION,
  runRuntimeCompatibility,
} from "../src/state/index.js";
import { createTrustedValidationSnapshot } from "../src/trusted-validation/index.js";
import {
  createWorkspaceService,
  SNAPSHOT_RACE_CODE,
  WorkspaceSafetyError,
} from "../src/workspace/index.js";
import { customExecutionFixture } from "./support/index.js";
import {
  resolution,
  reviewFindings,
  reviewRejected,
} from "../pipelines/plan-execution/test/support/index.js";
import {
  recordCompletedModelTurn,
  recordReadOnlyCatalogMiss,
} from "./support/model-catalog.js";

async function statusText(runner, runId) {
  let output = "";
  assert.equal(
    await main(["status", "--run", runId], {
      runner,
      stdout: {
        write(chunk) {
          output += chunk;
        },
      },
      stderr: { write: (chunk) => assert.fail(chunk) },
    }),
    0,
  );
  return output;
}

async function useVersion46Journal(store, runId) {
  // Version 46 used the same pipeline state shape for these checkpoints.
  const directory = await store.getRunDirectory(runId);
  const path = join(directory, "events.jsonl");
  const events = (await readFile(path, "utf8"))
    .trimEnd()
    .split("\n")
    .map(JSON.parse);
  for (const { state } of events) {
    state.pipelineStateVersion = 46;
    state.runtimeCompatibility.runnerVersion = 1;
  }
  await writeFile(
    path,
    events.map((event) => JSON.stringify(event)).join("\n") + "\n",
  );
  await writeFile(
    join(directory, "state.json"),
    JSON.stringify(events.at(-1).state),
  );
}

test("cold workspace races block journaled turns, recorded custody, and accepted catalog retries", async (t) => {
  function rejectsChangedMigration(error) {
    assert.equal(error.code, "ERR_INVALID_EVENT_LOG");
    assert.equal(error.message, "Pipeline transition history is inconsistent.");
    assert.equal(error.cause?.code, "ERR_INVALID_PLAN_EXECUTION_STATE");
    assert.equal(
      error.cause.message,
      "Execution migration must preserve its predecessor checkpoint.",
    );
    return true;
  }

  for (const scenario of [
    "journaled turn",
    "journaled turn with changed configuration",
    "recorded custody",
    "predecessor recorded custody",
    "predecessor recorded custody with later configuration drift",
    "stop with recorded custody",
    "predecessor stop with recorded custody",
    "predecessor clean stop with recorded custody",
    "historically migrated clean stop with recorded custody",
    "changed custody boundary",
    "accepted retry",
  ]) {
    await t.test(scenario, async (t) => {
      const catalogRetry = scenario === "accepted retry";
      const configurationChanged =
        scenario === "journaled turn with changed configuration";
      const laterConfigurationDrift =
        scenario ===
        "predecessor recorded custody with later configuration drift";
      const historicalMigration = scenario.startsWith("historically migrated");
      const predecessor =
        scenario.startsWith("predecessor") || historicalMigration;
      const stopping = scenario.endsWith("stop with recorded custody");
      const boundaryMismatch = scenario === "changed custody boundary";
      const withResource =
        stopping ||
        boundaryMismatch ||
        laterConfigurationDrift ||
        scenario.endsWith("recorded custody");
      // A predecessor's process retirement fails before it is durable, so
      // its clean retry still finds the complete custody record.
      const custodyIntact = predecessor;
      let holdRetirement = false;
      const service = createWorkspaceService();
      const interruption = Object.assign(
        new Error("Turn start acknowledgment lost."),
        { code: "ERR_RUN_REVISION_CHANGED" },
      );
      const model = "fixture-model";
      let injectRace = false;
      let skipFirstInspection = configurationChanged;
      let loseAcknowledgement = false;
      const lostAcknowledgement = new Error(
        "Workspace settlement acknowledgement lost.",
      );
      let turnStarts = 0;
      let resource;
      let retirementAttempted = false;
      let exclusionChanged = false;
      let allowStopSettlement = false;
      const originalBoot = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
      const replacementBoot = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff";
      const ownedPid = 2_000_000_000;
      let bootId = originalBoot;
      const custodyStoreOptions = {
        processId: 100,
        processIsAlive: (pid) => pid === 100,
        processIdentity: (pid) => ({ bootId, startTicks: String(pid) }),
      };
      const f = await customExecutionFixture(t, "lazy", {
        durable: true,
        executionOverrides: { model },
        ...(configurationChanged || laterConfigurationDrift
          ? { projectConfiguration: { schemaVersion: 1 } }
          : {}),
        workspace: {
          ...service,
          inspect(request) {
            // Reach the metadata recheck under the workspace lease.
            if (injectRace && skipFirstInspection) {
              skipFirstInspection = false;
              return service.inspect(request);
            }
            if (injectRace) {
              injectRace = false;
              exclusionChanged = boundaryMismatch;
              throw new WorkspaceSafetyError("Private boundary detail.", {
                code: SNAPSHOT_RACE_CODE,
              });
            }
            return service.inspect(request);
          },
          exclusionPath(request) {
            return exclusionChanged
              ? resource.root.path
              : service.exclusionPath(request);
          },
        },
        wrapRunStore(store) {
          const journal = createRunStore({
            stateRoot: store.rootPath,
            ...(withResource ? custodyStoreOptions : {}),
            onTransitionBoundary(boundary) {
              if (
                !withResource &&
                loseAcknowledgement &&
                boundary === "event-appended"
              ) {
                loseAcknowledgement = false;
                throw lostAcknowledgement;
              }
            },
          });
          return {
            ...journal,
            async settleCheckpoint(...args) {
              // Keep lease-release recovery from hiding the interruption. A
              // fresh owner below reconciles the still-pending durable stop.
              if (stopping && retirementAttempted && !allowStopSettlement)
                throw lostAcknowledgement;
              return journal.settleCheckpoint(...args);
            },
            async startAgentTurn(...args) {
              if (++turnStarts === 1) {
                await journal.startAgentTurn(...args);
                throw interruption;
              }
              assert.fail("A workspace blocker cannot dispatch an agent turn.");
            },
            async recordExecutionProcess(lease, pid, ...rest) {
              if (holdRetirement && pid === null) {
                retirementAttempted = true;
                throw lostAcknowledgement;
              }
              return journal.recordExecutionProcess(lease, pid, ...rest);
            },
            async recordExecutionResource(lease, value) {
              if (withResource && value === null && loseAcknowledgement) {
                const before = await journal.loadRun(f.runId);
                assert.deepEqual(before.executionResource, resource);
                assert.equal(before.pause.code, SNAPSHOT_RACE_CODE);
                assert.equal(before.executionProcess, null);
                if (stopping)
                  assert.equal(before.stopRequest.reconciledRevision, null);
                assert.equal(
                  before.observations.attempts.at(-1).status,
                  "active",
                );
                retirementAttempted = true;
                await journal.recordExecutionResource(lease, value);
                loseAcknowledgement = false;
                throw lostAcknowledgement;
              }
              return journal.recordExecutionResource(lease, value);
            },
          };
        },
      });
      await assert.rejects(f.run(), (error) => error === interruption);
      const journal = createRunStore({
        stateRoot: f.store.rootPath,
        ...(withResource ? custodyStoreOptions : {}),
      });
      const started = await journal.loadRun(f.runId);
      const turn = { role: "worker", phase: "clarify" };
      const checkpoint = "clarify:read-only:clarification";
      assert.deepEqual(started.activeTurn, turn);
      assert.equal(started.executionProcess, null);
      assert.equal(started.executionResource, null);
      assert.equal(f.calls.length, 0);
      if (catalogRetry) {
        const lease = await journal.acquireRunLease(f.runId);
        try {
          await recordCompletedModelTurn(journal, lease, turn, { model });
          await recordReadOnlyCatalogMiss(journal, lease, turn, {
            checkpoint,
            activity: {
              actor: turn.role,
              phase: turn.phase,
              kind: "turn-started",
              message: "Started a read-only clarification attempt.",
            },
          });
          await journal.transitionRun(lease, {
            activeTurn: null,
            pipelineState: {
              ...started.pipelineState,
              workflowState: "WAITING_FOR_USER",
            },
            pause: {
              reason: "backend_unavailable",
              code: "ERR_MODEL_CATALOG_RETRY",
              role: turn.role,
              checkpoint,
              resumeState: "CLARIFY",
            },
          });
          const accepted = await journal.transitionRun(lease, {
            pipelineState: started.pipelineState,
            pause: null,
          });
          assert.equal(accepted.modelCatalogResume.checkpoint, checkpoint);
        } finally {
          await lease.release();
        }
        await useVersion46Journal(journal, f.runId);
      } else {
        const lease = await journal.acquireRunLease(f.runId);
        try {
          await journal.startObservationAttempt(lease, {
            role: turn.role,
            checkpoint,
          });
          if (withResource) {
            const path = join(dirname(f.projectPath), "storage");
            const id = "11111111-1111-4111-8111-111111111111";
            await mkdir(path, { mode: 0o700 });
            const root = await lstat(path, { bigint: true });
            const intent = {
              id,
              hostname: hostname(),
              commandIdentity: "a".repeat(64),
              phase: "allocating",
              root: { path, device: String(root.dev), inode: String(root.ino) },
              directory: null,
            };
            await journal.recordExecutionResource(lease, intent);
            await mkdir(join(path, id), { mode: 0o700 });
            const directory = await lstat(join(path, id), { bigint: true });
            resource = {
              ...intent,
              phase: "allocated",
              directory: {
                device: String(directory.dev),
                inode: String(directory.ino),
              },
            };
            await journal.recordExecutionResource(lease, resource);
            await journal.recordExecutionProcess(lease, ownedPid, {
              processIdentity: { bootId, startTicks: String(ownedPid) },
              namespaceId: "pid:[1234]",
            });
          }
        } finally {
          if (withResource)
            await assert.rejects(lease.release(), {
              code: "ERR_EXECUTION_PROCESS_ACTIVE",
            });
          else await lease.release();
        }
      }
      const coldJournal = createRunStore({ stateRoot: journal.rootPath });
      if (stopping) {
        const current = await coldJournal.loadRun(f.runId);
        await coldJournal.requestOperatorStop({
          runId: f.runId,
          kind: "pause_requested",
          expectedRevision: current.revision,
          idempotencyKey: "pause-with-owned-execution",
        });
      }
      if (predecessor) {
        const directory = await coldJournal.getRunDirectory(f.runId);
        const events = usePredecessorVersions(await readJournal(directory), {
          envelope: !historicalMigration,
        });
        if (historicalMigration) {
          // A version-46 writer could migrate while process and resource
          // custody remained, then retire them in later events.
          const previous = events.at(-1);
          const revision = previous.revision + 1;
          events.push({
            ...previous,
            revision,
            state: {
              ...previous.state,
              revision,
              pipelineStateVersion: 46,
              runtimeCompatibility: { ...previous.state.runtimeCompatibility },
              pipelineState: {
                ...previous.state.pipelineState,
                validationMigrationDisagreement: null,
              },
            },
            activity: {
              actor: "runner",
              phase: "runtime",
              kind: "migrated",
              message: "Migrated the saved checkpoint to version 46.",
            },
          });
          const migration = events.at(-1);
          const historicalCompatibility = migration.state.runtimeCompatibility;
          migration.state.pipelineStateVersion =
            planExecutionPipeline.stateVersion;
          migration.state.runtimeCompatibility = runRuntimeCompatibility(
            migration.state,
          );
          await writeJournal(directory, events);
          await assert.rejects(coldJournal.loadRun(f.runId), {
            code: "ERR_INVALID_EVENT_LOG",
            message: "Custody blocker history is inconsistent.",
          });
          migration.state.pipelineStateVersion = 46;
          migration.state.runtimeCompatibility = historicalCompatibility;
        }
        await writeJournal(directory, events);
      }
      const before = await coldJournal.loadRun(f.runId);
      assert.equal(
        before.schemaVersion,
        predecessor && !historicalMigration ? 27 : RUN_STATE_SCHEMA_VERSION,
      );
      assert.equal(
        before.pipelineStateVersion,
        catalogRetry || historicalMigration
          ? 46
          : predecessor
            ? 45
            : planExecutionPipeline.stateVersion,
      );
      if (configurationChanged)
        await writeFile(
          before.projectConfigurationProtection.path,
          '{ "schemaVersion": 1 }\n',
        );
      if (
        scenario === "predecessor clean stop with recorded custody" ||
        historicalMigration
      ) {
        assert.deepEqual(before.executionResource, resource);
        assert.equal(before.executionProcess.pid, ownedPid);
        bootId = replacementBoot;
        const stopped = (await f.run({ cold: true })).run;
        assert.equal(stopped.pause.reason, "operator_paused");
        assert.equal(
          stopped.stopRequest.requestId,
          before.stopRequest.requestId,
        );
        assert.equal(stopped.stopRequest.reconciledRevision, stopped.revision);
        assert.equal(
          stopped.pipelineStateVersion,
          planExecutionPipeline.stateVersion,
        );
        assert.equal(stopped.executionProcess, null);
        assert.equal(stopped.executionResource, null);
        const replay = createRunStore({ stateRoot: coldJournal.rootPath });
        const { events, run } = await replay.loadRunHistory(f.runId);
        assert.deepEqual(run, stopped);
        assert.deepEqual(
          events
            .slice(before.revision, before.revision + 3)
            .map(({ activity }) => [activity.phase, activity.kind]),
          [
            ["execution", "stopped"],
            ["execution", "resource-cleaned"],
            ["runtime", "migrated"],
          ],
        );
        assert.equal(f.calls.length, 0);
        return;
      }
      injectRace = true;
      if (boundaryMismatch) {
        bootId = replacementBoot;
        await assert.rejects(f.run({ cold: true }), {
          code: "ERR_RUN_PATH_CHANGED",
        });
        const blocked = await coldJournal.loadRun(f.runId);
        assert.equal(blocked.pause.code, SNAPSHOT_RACE_CODE);
        assert.equal(blocked.revision, before.revision + 1);
        assert.deepEqual(blocked.executionProcess, before.executionProcess);
        assert.deepEqual(blocked.executionResource, before.executionResource);
        assert.ok(
          (await lstat(join(resource.root.path, resource.id))).isDirectory(),
        );
        assert.equal(turnStarts, 1);
        assert.equal(f.calls.length, 0);
        exclusionChanged = false;
        bootId = "cccccccc-dddd-eeee-ffff-aaaaaaaaaaaa";
        const recovered = (await f.run({ cold: true })).run;
        assert.deepEqual(recovered.pause, blocked.pause);
        assert.equal(recovered.executionProcess, null);
        assert.equal(recovered.executionResource, null);
        assert.equal(f.calls.length, 0);
        return;
      }
      if (catalogRetry || configurationChanged) await f.run({ cold: true });
      else {
        bootId = replacementBoot;
        loseAcknowledgement = !custodyIntact;
        holdRetirement = custodyIntact;
        await assert.rejects(f.run({ cold: true }), (cause) =>
          // The live owner keeps its run lease while custody remains.
          custodyIntact && !stopping
            ? cause.code === "ERR_EXECUTION_PROCESS_ACTIVE"
            : withResource && !stopping
              ? cause.code === "ERR_TRUSTED_VALIDATION_RESOURCE_UNVERIFIABLE" &&
                cause.cause === lostAcknowledgement
              : cause === lostAcknowledgement,
        );
      }
      holdRetirement = false;
      const blocked = await coldJournal.loadRun(f.runId);
      if (!withResource)
        assert.equal(
          blocked.revision,
          before.revision + (configurationChanged ? 2 : 1),
        );
      assert.deepEqual(
        blocked.executionResource,
        custodyIntact ? before.executionResource : null,
      );
      assert.deepEqual(
        blocked.executionProcess,
        custodyIntact ? before.executionProcess : null,
      );
      if (withResource) assert.equal(retirementAttempted, true);
      if (custodyIntact)
        assert.ok(
          (await lstat(join(resource.root.path, resource.id))).isDirectory(),
        );
      else if (withResource)
        await assert.rejects(lstat(join(resource.root.path, resource.id)), {
          code: "ENOENT",
        });
      // Custody keeps the saved checkpoint until stop reconciliation migrates it.
      assert.equal(
        blocked.pipelineStateVersion,
        predecessor ? 45 : planExecutionPipeline.stateVersion,
      );
      assert.equal(blocked.activeTurn, null);
      assert.equal(blocked.modelCatalogResume, null);
      assert.deepEqual(
        blocked.modelCompletionReceipts,
        before.modelCompletionReceipts,
      );
      assert.deepEqual(blocked.pipelineState, {
        ...before.pipelineState,
        workflowState: "WAITING_FOR_USER",
      });
      const control = createMcpControlPlane({
        runner: f.runner,
        runStore: coldJournal,
      });
      const activitiesAfter = async (cursor) =>
        (await control.runActivity({ runId: f.runId, cursor })).activities.map(
          ({ phase, kind }) => [phase, kind],
        );
      if (withResource)
        assert.deepEqual(
          await activitiesAfter(before.revision),
          custodyIntact
            ? [["workspace", "blocked"]]
            : [
                ["workspace", "blocked"],
                ["execution", "stopped"],
                ["execution", "resource-cleaned"],
              ],
        );
      // Migration follows verified retirement of the complete custody record.
      const retiredThenMigrated = [
        ["execution", "stopped"],
        ["execution", "resource-cleaned"],
        ["runtime", "migrated"],
      ];
      const { pause } = await control.runStatus({ runId: f.runId });
      const labels =
        "Snapshot guard persisted-boundary. Checkpoint resume-boundary.";
      if (configurationChanged) {
        assert.equal(pause.reason, "project_configuration_changed");
        assert.equal(pause.code, "ERR_PROJECT_CONFIGURATION_CHANGED");
        assert.deepEqual(pause.evidence, [
          `Secondary diagnosis: ${SNAPSHOT_RACE_CODE} prevented a valid workspace snapshot. ${labels}`,
        ]);
      } else {
        assert.equal(pause.code, SNAPSHOT_RACE_CODE);
        assert.deepEqual(pause.evidence, [labels]);
      }
      if (!stopping) assert.deepEqual(pause.nextActions, []);
      assert.equal(
        blocked.observations.attempts.at(-1).status,
        catalogRetry ? "failed" : withResource ? "active" : "interrupted",
      );
      let settledRevision = blocked.revision;
      let stopReceipt = before.stopRequest;
      let settledStop;
      if (stopping) {
        assert.deepEqual(blocked.stopRequest, before.stopRequest);
        allowStopSettlement = true;
        bootId = "cccccccc-dddd-eeee-ffff-aaaaaaaaaaaa";
        const stopped = (await f.run({ cold: true })).run;
        assert.equal(stopped.pause.reason, "operator_paused");
        assert.deepEqual(stopped.pause.operatorResume.pause, blocked.pause);
        assert.equal(stopped.stopRequest.reconciledRevision, stopped.revision);
        assert.deepEqual(
          {
            ...stopped.stopRequest,
            reconciledRevision: null,
            settlement: null,
          },
          { ...before.stopRequest, settlement: null },
        );
        assert.equal(
          stopped.pipelineStateVersion,
          planExecutionPipeline.stateVersion,
        );
        if (custodyIntact)
          assert.deepEqual(await activitiesAfter(blocked.revision), [
            ...retiredThenMigrated,
            ["stop", "reconciled"],
          ]);
        settledRevision = stopped.revision;
        stopReceipt = stopped.stopRequest;
        settledStop = stopped;
      }
      // A restarted owner retires custody left by the failed attempt.
      if (custodyIntact) bootId = "cccccccc-dddd-eeee-ffff-aaaaaaaaaaaa";
      if (laterConfigurationDrift)
        await writeFile(
          before.projectConfigurationProtection.path,
          '{ "schemaVersion": 1 }\n',
        );
      const reopened = (await f.run({ cold: true })).run;
      assert.deepEqual(
        reopened.pause,
        laterConfigurationDrift
          ? {
              reason: "project_configuration_changed",
              code: "ERR_PROJECT_CONFIGURATION_CHANGED",
              snapshotRace: blocked.pause.snapshotRace,
            }
          : blocked.pause,
      );
      assert.deepEqual(reopened.stopRequest, stopReceipt);
      if (configurationChanged || laterConfigurationDrift) {
        const current = (await control.runStatus({ runId: f.runId })).pause;
        assert.equal(current.code, "ERR_PROJECT_CONFIGURATION_CHANGED");
        assert.deepEqual(current.evidence, [
          `Secondary diagnosis: ${SNAPSHOT_RACE_CODE} prevented a valid workspace snapshot. ${labels}`,
        ]);
        if (configurationChanged) assert.deepEqual(current, pause);
        const output = await statusText(f.runner, f.runId);
        for (const entry of [
          current.explanation,
          current.code,
          ...current.evidence,
        ])
          assert.ok(output.includes(entry));
      }
      if (custodyIntact && !stopping)
        assert.deepEqual(await activitiesAfter(settledRevision), [
          ...retiredThenMigrated,
          ["runtime", "observations-interrupted"],
          ...(laterConfigurationDrift ? [["configuration", "changed"]] : []),
        ]);
      else
        assert.equal(
          reopened.revision,
          settledRevision + (withResource ? 1 : 0),
        );
      assert.equal(
        reopened.pipelineStateVersion,
        planExecutionPipeline.stateVersion,
      );
      if (withResource) {
        assert.equal(reopened.executionProcess, null);
        assert.equal(reopened.executionResource, null);
        assert.equal(
          reopened.observations.attempts.at(-1).status,
          "interrupted",
        );
        await assert.rejects(lstat(join(resource.root.path, resource.id)), {
          code: "ENOENT",
        });
      }
      assert.equal(turnStarts, 1);
      assert.equal(f.calls.length, 0);
      if (predecessor && stopping) {
        const directory = await coldJournal.getRunDirectory(f.runId);
        const prefix = (await readJournal(directory)).filter(
          ({ revision }) => revision <= blocked.revision,
        );
        // Use the identity migration so no unrelated change masks bad custody.
        for (const { state } of prefix) {
          state.pipelineStateVersion = 46;
          state.runtimeCompatibility.runnerVersion = 1;
          state.pipelineState.validationMigrationDisagreement = null;
        }
        const previous = prefix.at(-1);
        const state = {
          ...previous.state,
          revision: previous.revision + 1,
          pause: settledStop.pause,
          stopRequest: {
            ...settledStop.stopRequest,
            reconciledRevision: previous.revision + 1,
          },
        };
        const settlement = {
          ...previous,
          revision: state.revision,
          state,
          activity: {
            actor: "runner",
            phase: "stop",
            kind: "reconciled",
            message: "Operator pause reconciled.",
          },
        };
        const replay = () =>
          createRunStore({ stateRoot: coldJournal.rootPath }).loadRun(f.runId);
        await writeJournal(directory, prefix);
        assert.deepEqual((await replay()).stopRequest, blocked.stopRequest);
        await writeJournal(directory, [...prefix, settlement]);
        await assert.rejects(replay(), {
          code: "ERR_INVALID_EVENT_LOG",
          message: "Custody blocker history is inconsistent.",
        });
        // Pair the current versions to exercise the exact migration guard.
        settlement.schemaVersion = settledStop.schemaVersion;
        settlement.state = {
          ...state,
          schemaVersion: settledStop.schemaVersion,
          runtimeCompatibility: settledStop.runtimeCompatibility,
          pipelineStateVersion: settledStop.pipelineStateVersion,
        };
        settlement.activity = {
          ...settlement.activity,
          phase: "runtime",
          kind: "migrated",
        };
        await writeJournal(directory, [...prefix, settlement]);
        await assert.rejects(replay(), rejectsChangedMigration);
        return;
      }
      if (scenario === "journaled turn") {
        // Replay also rejects a quiescent blocker that changes progress.
        const directory = await coldJournal.getRunDirectory(f.runId);
        const prefix = (await readJournal(directory)).filter(
          ({ revision }) => revision <= blocked.revision,
        );
        assert.equal(prefix.at(-1).activity.kind, "blocked");
        assert.equal(prefix.at(-1).state.executionProcess, null);
        const replay = () =>
          createRunStore({ stateRoot: coldJournal.rootPath }).loadRun(f.runId);
        await writeJournal(directory, prefix);
        assert.deepEqual((await replay()).pause, blocked.pause);
        prefix.at(-1).state.counters = {
          ...prefix.at(-1).state.counters,
          fixRounds: prefix.at(-1).state.counters.fixRounds + 1,
        };
        await writeJournal(directory, prefix);
        await assert.rejects(replay(), { code: "ERR_INVALID_EVENT_LOG" });
        return;
      }
      if (scenario !== "recorded custody") return;
      const directory = await coldJournal.getRunDirectory(f.runId);
      const replay = () =>
        createRunStore({ stateRoot: coldJournal.rootPath }).loadRun(f.runId);
      // A quiescent predecessor's blocker cannot introduce execution custody.
      const history = await readJournal(directory);
      const allocated = history.find(
        ({ state }) => state.executionResource !== null,
      ).revision;
      const quiescent = history.filter(({ revision }) => revision < allocated);
      const custodial = history.find(
        ({ revision }) => revision === before.revision + 1,
      );
      assert.equal(custodial.activity.kind, "blocked");
      assert.notEqual(custodial.state.executionResource, null);
      const revision = quiescent.at(-1).revision + 1;
      await writeJournal(directory, [
        ...quiescent,
        { ...custodial, revision, state: { ...custodial.state, revision } },
      ]);
      await assert.rejects(replay(), {
        code: "ERR_INVALID_EVENT_LOG",
        message: "Workspace blocker history is inconsistent.",
      });
      await writeJournal(directory, history);
      // Replay rejects a custody blocker that also migrates the checkpoint.
      const prefix = (await readJournal(directory)).filter(
        ({ revision }) => revision <= before.revision + 1,
      );
      assert.equal(prefix.at(-1).activity.kind, "blocked");
      assert.notEqual(prefix.at(-1).state.executionProcess, null);
      for (const { state } of prefix) {
        state.pipelineStateVersion = 46;
        state.runtimeCompatibility.runnerVersion = 1;
      }
      await writeJournal(directory, prefix);
      const replayed = await replay();
      assert.equal(replayed.pipelineStateVersion, 46);
      assert.deepEqual(replayed.pause, blocked.pause);
      prefix.at(-1).state.pipelineStateVersion =
        planExecutionPipeline.stateVersion;
      prefix.at(-1).state.runtimeCompatibility = runRuntimeCompatibility(
        prefix.at(-1).state,
      );
      prefix.at(-1).activity = {
        ...prefix.at(-1).activity,
        phase: "runtime",
        kind: "migrated",
      };
      await writeJournal(directory, prefix);
      await assert.rejects(replay(), rejectsChangedMigration);
    });
  }
});

async function readJournal(directory) {
  return (await readFile(join(directory, "events.jsonl"), "utf8"))
    .trimEnd()
    .split("\n")
    .map(JSON.parse);
}

async function writeJournal(directory, events) {
  await writeFile(
    join(directory, "events.jsonl"),
    events.map((event) => JSON.stringify(event)).join("\n") + "\n",
  );
  await writeFile(
    join(directory, "state.json"),
    JSON.stringify(events.at(-1).state),
  );
}

function usePredecessorVersions(events, { envelope = true } = {}) {
  // Envelope 27 and pipeline state 45 used the same shapes for these runs.
  for (const event of events) {
    const { state } = event;
    if (envelope) {
      event.schemaVersion = state.schemaVersion = 27;
      state.runtimeCompatibility.runStateVersion = 27;
    }
    state.pipelineStateVersion = 45;
    state.runtimeCompatibility.runnerVersion = 1;
    delete state.pipelineState.validationMigrationDisagreement;
  }
  return events;
}

async function usePredecessorPreparation(directory, runId) {
  // Rebuild the issued certificate so custody's exact original-prefix proof
  // matches the predecessor history.
  const events = usePredecessorVersions(await readJournal(directory));
  const first = events.findIndex(({ state }) => state.preparation !== null);
  await writeJournal(directory, events.slice(0, first));
  const { certificate } = await createStateJournal({
    onTransitionBoundary: async () => {},
  }).loadSnapshot(directory, runId);
  const {
    digest: _digest,
    settlement,
    ...issued
  } = events[first].state.preparation;
  const reservation = { ...issued, certificate };
  const { settlement: _none, ...authority } = { ...reservation, settlement };
  reservation.digest = createHash("sha256")
    .update(JSON.stringify(authority))
    .digest("hex");
  const custodyPath = join(directory, ".preparation-custody.jsonl");
  const records = (await readFile(custodyPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map(JSON.parse);
  records[0].value.digest = reservation.digest;
  let endpoint = null;
  for (const record of records) {
    record.previous = endpoint;
    endpoint = createHash("sha256")
      .update(JSON.stringify(record))
      .digest("hex");
  }
  await writeFile(custodyPath, records.map(JSON.stringify).join("\n") + "\n");
  for (const { state } of events.slice(first))
    state.preparation = { ...reservation, settlement: null };
  await writeJournal(directory, events);
}

test("a cold workspace race retains trusted preparation custody without a stop", async (t) => {
  for (const [name, predecessor, raceAt] of [
    ["current envelope", false, 1],
    ["predecessor envelope", true, 1],
    // The initial inspection passes and the leased custody recheck races.
    ["predecessor leased custody recheck", true, 2],
  ]) {
    await t.test(name, async (t) => {
      const service = createWorkspaceService();
      const interruption = Object.assign(
        new Error("Turn start acknowledgment lost."),
        { code: "ERR_RUN_REVISION_CHANGED" },
      );
      let injectRace = false;
      let inspections = 0;
      let races = 0;
      let turnStarts = 0;
      let bootId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
      const custodyStoreOptions = {
        processId: 100,
        processIsAlive: (pid) => pid === 100,
        processIdentity: (pid) => ({ bootId, startTicks: String(pid) }),
      };
      const f = await customExecutionFixture(t, "lazy", {
        durable: true,
        workspace: {
          ...service,
          inspect(request) {
            if (injectRace && ++inspections === raceAt) {
              injectRace = false;
              races += 1;
              throw new WorkspaceSafetyError("Private boundary detail.", {
                code: SNAPSHOT_RACE_CODE,
              });
            }
            return service.inspect(request);
          },
        },
        wrapRunStore(store) {
          const journal = createRunStore({
            stateRoot: store.rootPath,
            ...custodyStoreOptions,
          });
          return {
            ...journal,
            async startAgentTurn() {
              if (++turnStarts === 1) throw interruption;
              assert.fail("A workspace blocker cannot dispatch an agent turn.");
            },
          };
        },
      });
      await assert.rejects(f.run(), (error) => error === interruption);
      // Select one trusted check before custody, as configuration would.
      const trusted = createTrustedValidationSnapshot(
        {
          verify: {
            command: "node verify.js",
            executable: "node",
            arguments: ["verify.js"],
          },
        },
        ["verify"],
      );
      const directory = await f.store.getRunDirectory(f.runId);
      const events = await readJournal(directory);
      for (const { state } of events) {
        state.pipelineState.trustedValidation = trusted;
        if (state.pipelineState.settings !== null)
          state.pipelineState.settings.trustedChecks = ["verify"];
      }
      await writeJournal(directory, events);
      const journal = createRunStore({
        stateRoot: f.store.rootPath,
        ...custodyStoreOptions,
      });
      const lease = await journal.acquireRunLease(f.runId);
      try {
        const authority = await journal.reservePreparation(lease, {
          commandIdentity: trusted.commands[0].identity,
          commandFingerprint: trusted.commandFingerprint,
          configurationFingerprint: trusted.configurationFingerprint,
          contentFingerprint: "c".repeat(64),
        });
        const identity = custodyStoreOptions.processIdentity(4242);
        await journal.recordPreparationProcess(
          lease,
          authority,
          4242,
          {
            processIdentity: identity,
            launchCutoff: identity,
            namespaceId: "pid:[1234]",
            ancestryBaseline: [{ ...identity, pid: 4242 }],
            controlGroup: "a".repeat(64),
          },
          { canRelease: () => false },
        );
      } finally {
        await assert.rejects(lease.release(), {
          code: "ERR_EXECUTION_PROCESS_ACTIVE",
        });
      }
      if (predecessor) await usePredecessorPreparation(directory, f.runId);
      const before = await journal.loadRun(f.runId);
      assert.equal(
        before.schemaVersion,
        predecessor ? 27 : RUN_STATE_SCHEMA_VERSION,
      );
      assert.equal(
        before.pipelineStateVersion,
        predecessor ? 45 : planExecutionPipeline.stateVersion,
      );
      assert.equal(before.stopRequest, null);
      assert.equal(before.activeTurn, null);
      assert.notEqual(before.preparation, null);
      // A cold owner after restart finds the reservation's process gone.
      bootId = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff";
      injectRace = true;
      const blocked = (await f.run({ cold: true })).run;
      assert.equal(races, 1);
      assert.deepEqual(blocked.pause, {
        reason: "workspace_changed",
        code: SNAPSHOT_RACE_CODE,
        snapshotRace: {
          guard: "persisted-boundary",
          checkpoint: "resume-boundary",
        },
      });
      assert.equal(blocked.preparation, null);
      assert.equal(blocked.stopRequest, null);
      assert.equal(blocked.schemaVersion, before.schemaVersion);
      assert.equal(blocked.pipelineStateVersion, before.pipelineStateVersion);
      assert.deepEqual(blocked.pipelineState, {
        ...before.pipelineState,
        workflowState: "WAITING_FOR_USER",
      });
      const history = await journal.loadRunHistory(f.runId);
      const saved = history.events.find(
        ({ revision }) => revision === before.revision + 1,
      );
      // The blocker retained the exact reservation and its journal certificate.
      assert.deepEqual(saved.state.pause, blocked.pause);
      assert.deepEqual(saved.state.preparation, before.preparation);
      assert.deepEqual(
        history.events
          .filter(({ revision }) => revision > before.revision)
          .map(({ activity }) => [activity.phase, activity.kind]),
        [
          ["workspace", "blocked"],
          ["preparation", "settled"],
          ["preparation", "cleared"],
        ],
      );
      const reopened = (await f.run({ cold: true })).run;
      assert.deepEqual(reopened.pause, blocked.pause);
      // A clean resume migrates the predecessor without lifting its blocker.
      assert.equal(reopened.revision, blocked.revision + (predecessor ? 1 : 0));
      assert.equal(
        reopened.pipelineStateVersion,
        planExecutionPipeline.stateVersion,
      );
      assert.equal(races, 1);
      assert.equal(turnStarts, 1);
      assert.equal(f.calls.length, 0);
      assert.equal(await journal.runIsLeased(f.runId), false);
      if (predecessor) return;
      // Cold replay accepts only the pure blocker transition under custody.
      const prefix = (await readJournal(directory)).filter(
        ({ revision }) => revision <= before.revision + 1,
      );
      await writeJournal(directory, prefix);
      assert.deepEqual(
        (await createRunStore({ stateRoot: journal.rootPath }).loadRun(f.runId))
          .pause,
        blocked.pause,
      );
      prefix.at(-1).state.counters = {
        ...prefix.at(-1).state.counters,
        fixRounds: prefix.at(-1).state.counters.fixRounds + 1,
      };
      await writeJournal(directory, prefix);
      await assert.rejects(
        createRunStore({ stateRoot: journal.rootPath }).loadRun(f.runId),
        { code: "ERR_INVALID_EVENT_LOG" },
      );
    });
  }
});

test("a cold workspace race preserves a settled validation-policy blocker", async (t) => {
  const service = createWorkspaceService();
  let injectRace = false;
  const explanation =
    "The governing criterion cannot be satisfied under frozen authority.";
  const evidence = [
    "The recorded command ran before its authorized phase.",
    "The task explicitly makes premature execution irreversible.",
    "The frozen task permits no corrective disposition.",
  ];
  const f = await customExecutionFixture(t, "lazy", {
    durable: true,
    workspace: {
      ...service,
      inspect(request) {
        if (injectRace) {
          injectRace = false;
          throw new WorkspaceSafetyError("Private boundary detail.", {
            code: SNAPSHOT_RACE_CODE,
          });
        }
        return service.inspect(request);
      },
    },
    beforeTurn({ saved }) {
      if (saved.activeTurn.phase !== "implement") return;
      return {
        status: "VALIDATION_POLICY_BLOCKED",
        summary: "",
        reason: explanation,
        evidence,
        question: "",
        whyBlocked: "",
        options: [],
        customResult: null,
      };
    },
  });
  const blocked = (await f.run()).run;
  assert.equal(blocked.pause.reason, "validation_policy_blocked");
  const turns = f.calls.length;
  injectRace = true;
  const reopened = (await f.run({ cold: true })).run;
  assert.equal(injectRace, false);
  assert.deepEqual(reopened, blocked);
  const control = createMcpControlPlane({
    runner: f.runner,
    runStore: f.store,
  });
  const { pause } = await control.runStatus({ runId: f.runId });
  assert.equal(pause.code, "ERR_VALIDATION_POLICY_BLOCKED");
  assert.deepEqual(pause.evidence, evidence);
  assert.deepEqual(pause.nextActions, []);
  const status = await statusText(f.runner, f.runId);
  for (const entry of [explanation, ...evidence])
    assert.ok(status.includes(entry));
  assert.equal(f.calls.length, turns);
});

test("operator stops retain cold workspace diagnoses and verified drift", async (t) => {
  for (const scenario of [
    "pending pause",
    "predecessor pause with lost migration acknowledgement",
    "settled pause",
    "settled pause with later configuration drift",
    "configuration drift",
    "workspace drift",
    "legacy blocker cancellation",
  ]) {
    await t.test(scenario, async (t) => {
      const service = createWorkspaceService();
      const configurationChanged = scenario === "configuration drift";
      const laterConfigurationDrift =
        scenario === "settled pause with later configuration drift";
      const settledPause = scenario.startsWith("settled pause");
      const workspaceChanged = scenario === "workspace drift";
      const legacyCancellation = scenario === "legacy blocker cancellation";
      const predecessorInterruption = scenario.startsWith("predecessor");
      const legacyPause = {
        reason: "workspace_changed",
        code: "ERR_WORKSPACE_DRIFT",
      };
      const interruption = new Error("Output intent acknowledgement lost.");
      const lostMigration = new Error("Migration acknowledgement lost.");
      let injectRace = false;
      let interruptMigration = false;
      let metadataInspected = false;
      let boundaryRaced = false;
      let reconciliationCaptured = false;
      const f = await customExecutionFixture(t, "lazy", {
        durable: true,
        missingOutputRoot: true,
        ...(configurationChanged || laterConfigurationDrift
          ? { projectConfiguration: { schemaVersion: 1 } }
          : {}),
        afterTransition(saved) {
          if (saved.pipelineState.customResults?.preparation?.prepared === null)
            throw interruption;
        },
        wrapRunStore(store) {
          if (!interruptMigration) return store;
          return createRunStore({
            stateRoot: store.rootPath,
            onTransitionBoundary(boundary) {
              if (!interruptMigration || boundary !== "event-appended") return;
              interruptMigration = false;
              throw lostMigration;
            },
          });
        },
        workspace: {
          ...service,
          async inspect(request) {
            if (injectRace && !settledPause) {
              injectRace = false;
              boundaryRaced = true;
              if (workspaceChanged)
                await writeFile(
                  join(request.workspacePath, "source.md"),
                  "Changed evidence.\n",
                );
              throw new WorkspaceSafetyError("Private boundary detail.", {
                code: SNAPSHOT_RACE_CODE,
              });
            }
            const inspection = await service.inspect(request);
            if (injectRace && request.inputPaths === undefined)
              metadataInspected = true;
            return inspection;
          },
          async snapshot(request) {
            if (injectRace && settledPause) {
              assert.equal(metadataInspected, true);
              injectRace = false;
              throw new WorkspaceSafetyError("Private capture detail.", {
                code: SNAPSHOT_RACE_CODE,
              });
            }
            if (boundaryRaced) reconciliationCaptured = true;
            return service.snapshot(request);
          },
        },
      });
      await assert.rejects(f.run(), (cause) => cause === interruption);
      let pending = await f.store.loadRun(f.runId);
      const preparation = pending.pipelineState.customResults.preparation;
      assert.equal(preparation.prepared, null);
      assert.equal(pending.activeTurn, null);
      const turns = f.calls.length;
      if (legacyCancellation) {
        const lease = await f.store.acquireRunLease(f.runId);
        try {
          pending = await f.store.transitionRun(lease, {
            pause: legacyPause,
            pipelineState: {
              ...pending.pipelineState,
              workflowState: "WAITING_FOR_USER",
            },
          });
        } finally {
          await lease.release();
        }
      }
      if (!settledPause && !legacyCancellation)
        await useVersion46Journal(f.store, f.runId);
      const cold = createRunStore({ stateRoot: f.store.rootPath });
      const stopInput = {
        runId: f.runId,
        kind: "pause_requested",
        expectedRevision: pending.revision,
        idempotencyKey: "pause-pending-output",
      };
      const request = await cold.requestOperatorStop(stopInput);
      if (predecessorInterruption) {
        const directory = await cold.getRunDirectory(f.runId);
        await writeJournal(
          directory,
          usePredecessorVersions(await readJournal(directory)),
        );
        const saved = await cold.loadRun(f.runId);
        assert.equal(saved.schemaVersion, 27);
        assert.equal(saved.stopRequest.reconciledRevision, null);
        assert.equal(saved.executionProcess, null);
        assert.equal(saved.executionResource, null);
        interruptMigration = true;
      }
      let predecessor = request.revision;
      let originalStop;
      if (settledPause || legacyCancellation) {
        const paused = (await f.run({ cold: true })).run;
        assert.equal(paused.pause.reason, "operator_paused");
        if (legacyCancellation) {
          assert.deepEqual(paused.pause.operatorResume.pause, legacyPause);
          await useVersion46Journal(f.store, f.runId);
          const cancel = await cold.requestOperatorStop({
            runId: f.runId,
            kind: "cancel_requested",
            expectedRevision: paused.revision,
            idempotencyKey: "cancel-legacy-workspace-blocker",
          });
          predecessor = cancel.revision;
        } else {
          assert.equal(paused.pause.operatorResume.workflowState, "IMPLEMENT");
          assert.equal(paused.pause.operatorResume.pause, null);
          originalStop = paused.stopRequest;
          predecessor = paused.revision;
        }
      }
      if (configurationChanged) {
        assert.ok(pending.projectConfigurationProtection);
        await writeFile(
          pending.projectConfigurationProtection.path,
          '{ "schemaVersion": 1 }\n',
        );
      }
      injectRace = true;
      let stopped;
      if (predecessorInterruption) {
        await assert.rejects(
          f.run({ cold: true }),
          (cause) => cause === lostMigration,
        );
        assert.equal(interruptMigration, false);
        const replay = createRunStore({ stateRoot: cold.rootPath });
        stopped = await replay.loadRun(f.runId);
        assert.equal(stopped.schemaVersion, RUN_STATE_SCHEMA_VERSION);
        assert.equal(stopped.stopRequest.reconciledRevision, stopped.revision);
        assert.deepEqual(await replay.requestOperatorStop(stopInput), request);
        assert.equal(f.calls.length, turns);
      } else {
        stopped = (await f.run({ cold: true })).run;
      }
      assert.equal(injectRace, false);
      assert.equal(reconciliationCaptured, !settledPause);
      if (originalStop !== undefined)
        assert.deepEqual(stopped.stopRequest, originalStop);
      assert.equal(
        stopped.pipelineStateVersion,
        planExecutionPipeline.stateVersion,
      );
      assert.equal(stopped.revision, predecessor + 1);
      assert.deepEqual(
        stopped.pipelineState.customResults.preparation,
        preparation,
      );
      if (legacyCancellation) {
        assert.equal(stopped.pipelineState.workflowState, "CANCELED");
        assert.equal(stopped.pause.reason, "operator_canceled");
        assert.equal(stopped.stopRequest.reconciledRevision, stopped.revision);
        assert.deepEqual(
          (await cold.loadRun(f.runId)).pause.operatorResume.pause,
          legacyPause,
        );
        assert.match(await statusText(f.runner, f.runId), /cause is unknown/u);
        assert.equal(f.calls.length, turns);
        return;
      }
      assert.equal(stopped.pause.reason, "operator_paused");
      const code = configurationChanged
        ? "ERR_PROJECT_CONFIGURATION_CHANGED"
        : SNAPSHOT_RACE_CODE;
      assert.equal(
        stopped.pause.operatorResume.workflowState,
        "WAITING_FOR_USER",
      );
      assert.equal(stopped.pause.operatorResume.activeTurn, null);
      assert.deepEqual(stopped.pause.operatorResume.pause, {
        reason: configurationChanged
          ? "project_configuration_changed"
          : "workspace_changed",
        code,
        snapshotRace: {
          guard: "persisted-boundary",
          checkpoint: "resume-boundary",
        },
        ...(workspaceChanged ? { workspaceDriftVerified: true } : {}),
      });
      const control = createMcpControlPlane({
        runner: f.runner,
        runStore: cold,
      });
      const status = await control.runStatus({ runId: f.runId });
      assert.equal(status.pause.code, code);
      const labels =
        "Snapshot guard persisted-boundary. Checkpoint resume-boundary.";
      assert.ok(status.pause.evidence.some((entry) => entry.includes(labels)));
      if (configurationChanged) {
        const output = await statusText(f.runner, f.runId);
        assert.ok(output.includes("ERR_PROJECT_CONFIGURATION_CHANGED"));
        assert.ok(output.includes(SNAPSHOT_RACE_CODE));
        assert.ok(output.includes(labels));
      }
      if (workspaceChanged) {
        const drift =
          /Reconciliation verified that frozen workspace inputs or controls changed/u;
        assert.match(status.pause.evidence.join(" "), drift);
        assert.match(await statusText(f.runner, f.runId), drift);
      }
      if (laterConfigurationDrift)
        await writeFile(
          pending.projectConfigurationProtection.path,
          '{ "schemaVersion": 1 }\n',
        );
      const blocked = (await f.run({ cold: true })).run;
      assert.deepEqual(blocked.stopRequest, stopped.stopRequest);
      assert.deepEqual(
        blocked.pipelineState.customResults.preparation,
        preparation,
      );
      const resumedCode = laterConfigurationDrift
        ? "ERR_PROJECT_CONFIGURATION_CHANGED"
        : code;
      assert.deepEqual(
        blocked.pause,
        laterConfigurationDrift
          ? {
              ...stopped.pause.operatorResume.pause,
              reason: "project_configuration_changed",
              code: resumedCode,
            }
          : stopped.pause.operatorResume.pause,
      );
      const unpaused = await control.runStatus({ runId: f.runId });
      assert.equal(unpaused.pause.code, resumedCode);
      assert.deepEqual(unpaused.pause.nextActions, []);
      assert.ok(
        unpaused.pause.evidence.some((entry) => entry.includes(labels)),
      );
      if (laterConfigurationDrift) {
        const output = await statusText(f.runner, f.runId);
        for (const entry of [resumedCode, SNAPSHOT_RACE_CODE, labels])
          assert.ok(output.includes(entry));
      }
      if (workspaceChanged)
        assert.match(
          unpaused.pause.explanation,
          /frozen workspace inputs or controls changed/u,
        );
      assert.equal(
        (await f.run({ cold: true })).run.revision,
        blocked.revision,
      );
      assert.equal(f.calls.length, turns);
      await assert.rejects(fs.stat(dirname(f.output)), { code: "ENOENT" });
      if (scenario !== "pending pause") return;
      // Replay compares the blocker with its exact identity-migrated predecessor.
      const directory = await cold.getRunDirectory(f.runId);
      const prefix = (await readJournal(directory)).filter(
        ({ revision }) => revision <= stopped.revision,
      );
      assert.equal(prefix.at(-2).state.pipelineStateVersion, 46);
      assert.equal(
        prefix.at(-1).state.pipelineStateVersion,
        planExecutionPipeline.stateVersion,
      );
      const replay = () =>
        createRunStore({ stateRoot: cold.rootPath }).loadRun(f.runId);
      await writeJournal(directory, prefix);
      assert.deepEqual((await replay()).pause, stopped.pause);
      prefix.at(-1).state.pipelineState.customResults.preparation = null;
      await writeJournal(directory, prefix);
      await assert.rejects(
        replay(),
        (error) =>
          error.code === "ERR_INVALID_EVENT_LOG" &&
          error.cause?.message ===
            "Execution migration must preserve its predecessor checkpoint.",
      );
    });
  }
});

test("cold workspace failures block pending and submitted custom clarification edits", async (t) => {
  for (const kind of ["snapshot race", "submitted transcript hard link"])
    await t.test(kind, (t) => blockedCustomClarification(t, kind));
});

async function blockedCustomClarification(t, kind) {
  const service = createWorkspaceService();
  let inject = false;
  const f = await customExecutionFixture(t, "lazy", {
    durable: true,
    workspace: {
      ...service,
      inspect(request) {
        if (inject) {
          inject = false;
          throw new WorkspaceSafetyError("Private clarification detail.", {
            code: SNAPSHOT_RACE_CODE,
          });
        }
        return service.inspect(request);
      },
    },
    beforeTurn({ saved }) {
      if (saved.activeTurn.phase !== "clarify") return;
      return {
        status: "QUESTIONS",
        questions: [
          {
            question: "Which source governs conflicting evidence?",
            whyItMatters: "It decides the summary basis.",
          },
        ],
        reason: "",
        stepAssessment: {
          step: 1,
          subject: "Analyze evidence",
          disposition: "CURRENT",
          evidence: [],
        },
        question: "",
        options: [],
        whyBlocked: "",
        evidence: [],
      };
    },
  });
  const waiting = (await f.run()).run;
  assert.equal(waiting.pause.reason, "clarification_answers_required");
  const edit = waiting.pipelineState.pendingEdit;
  const input = {
    runId: f.runId,
    expectedRevision: waiting.revision,
    requestId: waiting.pause.inputRequest.id,
    answers: [{ questionId: "q1", answer: "Use the primary source." }],
  };
  const race = kind === "snapshot race";
  let checkpoint = waiting;
  if (!race) {
    const { responseHash } = await f.runner.previewInput(input);
    checkpoint = (await f.runner.submitInput({ ...input, responseHash })).run;
    assert.equal(checkpoint.pause.inputResponse.transcriptHash, responseHash);
    await fs.link(
      edit.transcriptPath,
      join(dirname(f.taskPath), "answer-alias.md"),
    );
  }
  const original = await readFile(edit.transcriptPath, "utf8");
  const turns = f.calls.length;
  inject = race;
  const blocked = (await f.run({ cold: true })).run;
  assert.deepEqual(blocked.pipelineState, checkpoint.pipelineState);
  assert.deepEqual(blocked.hashes, checkpoint.hashes);
  assert.equal(blocked.pause.reason, "workspace_changed");
  assert.equal(blocked.pause.inputRequest, undefined);
  assert.equal(blocked.pause.inputResponse, undefined);
  const control = createMcpControlPlane({
    runner: f.runner,
    runStore: f.store,
  });
  const { pause, pendingInput } = await control.runStatus({ runId: f.runId });
  assert.equal(pause.code, race ? SNAPSHOT_RACE_CODE : "ERR_WORKSPACE_DRIFT");
  assert.deepEqual(
    pause.evidence,
    race
      ? ["Snapshot guard persisted-boundary. Checkpoint resume-boundary."]
      : [],
  );
  assert.deepEqual(pause.nextActions, []);
  assert.equal(pause.resumeState, null);
  assert.equal(pendingInput, null);
  const output = await statusText(f.runner, f.runId);
  assert.ok(output.includes(pause.code));
  if (race) assert.ok(output.includes(pause.evidence[0]));
  assert.doesNotMatch(
    output,
    /Private clarification detail|answer-alias|Next actions/u,
  );
  await assert.rejects(
    f.runner.previewInput({
      ...input,
      expectedRevision: blocked.revision,
    }),
    { code: "ERR_STALE_INPUT_REQUEST" },
  );
  assert.equal((await f.run({ cold: true })).run.revision, blocked.revision);
  assert.equal(await readFile(edit.transcriptPath, "utf8"), original);
  assert.equal(f.calls.length, turns);
}

test("custom read-only failures distinguish the Runner capture from both workflow checks", async (t) => {
  for (const [guard, checkpoint, capture] of [
    ["runner-adapter", "adapter-after-read-only", 1],
    ["execution-workflow", "role-turn-snapshot-after-invocation", 2],
    ["execution-workflow", "role-saved-baseline-after-invocation", 3],
  ]) {
    await t.test(checkpoint, async (t) => {
      const service = createWorkspaceService();
      const race = new WorkspaceSafetyError("Private snapshot detail.", {
        code: SNAPSHOT_RACE_CODE,
      });
      const coldRace = new WorkspaceSafetyError(
        "Private cold snapshot detail.",
        {
          code: SNAPSHOT_RACE_CODE,
        },
      );
      let remaining = null;
      let coldCapture = false;
      let metadataInspected = false;
      const f = await customExecutionFixture(t, "lazy", {
        durable: true,
        workspace: {
          ...service,
          async inspect(request) {
            const inspection = await service.inspect(request);
            if (coldCapture && request.inputPaths === undefined)
              metadataInspected = true;
            return inspection;
          },
          snapshot(request) {
            if (coldCapture) {
              assert.equal(metadataInspected, true);
              throw coldRace;
            }
            if (remaining !== null && --remaining === 0) {
              remaining = null;
              throw race;
            }
            return service.snapshot(request);
          },
        },
        beforeTurn({ saved }) {
          assert.equal(saved.activeTurn.phase, "clarify");
          remaining = capture;
        },
      });
      await assert.rejects(f.run(), (cause) => cause === race);
      const run = await f.store.loadRun(f.runId);
      assert.equal(run.pipelineState.workflowState, "FAILED");
      assert.equal(run.activeTurn, null);
      assert.deepEqual(run.pause, {
        reason: "internal_failure",
        code: SNAPSHOT_RACE_CODE,
        snapshotRace: { guard, checkpoint },
      });
      const control = createMcpControlPlane({
        runner: f.runner,
        runStore: f.store,
      });
      const { activities } = await control.runActivity({
        runId: f.runId,
        cursor: 0,
      });
      const failed = activities.find(({ kind }) => kind === "failed");
      assert.match(
        failed.message,
        new RegExp(`guard ${guard}.*Checkpoint ${checkpoint}`, "u"),
      );
      assert.doesNotMatch(failed.message, /Private snapshot detail/u);
      assert.equal(f.calls.length, 1);
      if (checkpoint === "adapter-after-read-only") {
        coldCapture = true;
        await assert.rejects(
          f.run({ cold: true }),
          (cause) => cause === coldRace,
        );
        assert.deepEqual(await f.store.loadRun(f.runId), run);
        assert.equal(f.calls.length, 1);
      }
    });
  }
});

test("existing-root preflight snapshot races and the first journaled implementation capture are distinguishable", async (t) => {
  let guard;
  let implementing = false;
  let preflight = false;
  let capturing = false;
  let afterTurnStart = false;
  let race;
  const service = createWorkspaceService({
    fileSystem: {
      ...fs,
      async open(path, flags) {
        if (
          capturing &&
          path.startsWith("/proc/self/fd/") &&
          path.endsWith("/source.md")
        ) {
          capturing = false;
          throw race;
        }
        return fs.open(path, flags);
      },
    },
  });
  const f = await customExecutionFixture(t, "lazy", {
    durable: true,
    afterTransition(saved) {
      implementing = saved.pipelineState.workflowState === "IMPLEMENT";
    },
    wrapRunStore: (store) => ({
      ...store,
      async startAgentTurn(...args) {
        const saved = await store.startAgentTurn(...args);
        afterTurnStart = saved.activeTurn?.phase === "implement";
        return saved;
      },
    }),
    workspace: {
      ...service,
      async inspectPath(request) {
        const result = await service.inspectPath(request);
        if (implementing && request.path === dirname(f.output))
          preflight = true;
        return result;
      },
      snapshot(request) {
        if (afterTurnStart || (preflight && guard === "directory-safety")) {
          afterTurnStart = false;
          preflight = false;
          throw race;
        }
        return service.snapshot(request);
      },
      inspectOutputDirectory(request) {
        capturing = preflight && guard === "workspace-service";
        preflight = false;
        return service.inspectOutputDirectory(request);
      },
    },
  });
  const control = createMcpControlPlane({
    runner: f.runner,
    runStore: f.store,
  });
  let cursor = 0;
  for (guard of ["directory-safety", "workspace-service"]) {
    race = new WorkspaceSafetyError("Private output path detail.", {
      code: SNAPSHOT_RACE_CODE,
    });
    await assert.rejects(f.run(), (cause) => cause === race);
    const run = await f.store.loadRun(f.runId);
    assert.equal(run.pipelineState.workflowState, "IMPLEMENT");
    assert.equal(run.activeTurn, null);
    assert.equal(run.pipelineState.customResults, null);
    assert.equal(run.pause, null);
    const { activities } = await control.runActivity({
      runId: f.runId,
      cursor,
    });
    const diagnostic = activities.find(({ kind }) => kind === "snapshot-race");
    assert.equal(diagnostic.revision, run.revision);
    assert.match(
      diagnostic.message,
      new RegExp(`guard ${guard}.*Checkpoint output-root-preflight`, "u"),
    );
    assert.doesNotMatch(diagnostic.message, /Private output path detail/u);
    cursor = run.revision;
  }

  guard = null;
  race = new WorkspaceSafetyError("Private implementation detail.", {
    code: SNAPSHOT_RACE_CODE,
  });
  await assert.rejects(f.run(), (cause) => cause === race);
  const failed = await f.store.loadRun(f.runId);
  assert.equal(failed.pipelineState.workflowState, "FAILED");
  assert.equal(failed.activeTurn, null);
  assert.deepEqual(failed.pause.snapshotRace, {
    guard: "runner-adapter",
    checkpoint: "implementation-capture-after-turn-start",
  });
  assert.equal(
    f.calls.filter(({ request }) => request.access === "workspace-write")
      .length,
    0,
  );
});

test("post-publication snapshot diagnostics use the retired publisher revision without settling intent", async (t) => {
  for (const outcome of [
    "recorded",
    "append-failed",
    "predecessor",
    "stopped",
  ]) {
    await t.test(outcome, async (t) => {
      const predecessor = outcome === "predecessor";
      const race = new WorkspaceSafetyError("Private publication detail.", {
        code: SNAPSHOT_RACE_CODE,
      });
      const coldRace = new WorkspaceSafetyError("Private cold detail.", {
        code: SNAPSHOT_RACE_CODE,
      });
      const appendFailure = new Error("Diagnostic append failed.");
      const stopping = Promise.withResolvers();
      let pending;
      let registered;
      let retired;
      let attemptedRevision;
      let rejectedAppend;
      let postPublication = false;
      let coldInspection = null;
      const service = createWorkspaceService({
        fileSystem: {
          ...fs,
          async open(path, flags) {
            if (
              postPublication &&
              path.startsWith("/proc/self/fd/") &&
              path.endsWith("/source.md")
            ) {
              postPublication = false;
              throw race;
            }
            return fs.open(path, flags);
          },
        },
      });
      const f = await customExecutionFixture(t, "lazy", {
        durable: true,
        missingOutputRoot: true,
        workspace: {
          ...service,
          inspect(request) {
            if (coldInspection === "boundary") {
              coldInspection = null;
              throw coldRace;
            }
            return service.inspect(request);
          },
          snapshot(request) {
            if (coldInspection === "snapshot") {
              coldInspection = null;
              throw coldRace;
            }
            return service.snapshot(request);
          },
        },
        wrapRunStore: (store) => ({
          ...store,
          async recordStopActivity(lease, activity) {
            const next = await store.recordStopActivity(lease, activity);
            if (activity.kind === "stopping") stopping.resolve();
            return next;
          },
          async recordExecutionProcess(lease, pid, proof) {
            const before = await store.loadRun(f.runId);
            const next = await store.recordExecutionProcess(lease, pid, proof);
            if (pid !== null) {
              pending = before;
              registered = next;
            } else {
              retired = next;
              postPublication = true;
            }
            return next;
          },
          async transitionRun(lease, patch, options) {
            if (options?.activity?.kind !== "snapshot-race")
              return store.transitionRun(lease, patch, options);
            attemptedRevision = options.expectedRevision;
            assert.deepEqual(patch, {});
            if (outcome === "append-failed" || predecessor) throw appendFailure;
            if (outcome === "stopped") {
              await store.requestOperatorStop({
                runId: f.runId,
                kind: "pause_requested",
                expectedRevision: retired.revision,
                idempotencyKey: "stop-before-diagnostic",
              });
              await stopping.promise;
            }
            try {
              return await store.transitionRun(lease, patch, options);
            } catch (cause) {
              rejectedAppend = cause;
              if (outcome === "stopped")
                await writeFile(
                  join(f.projectPath, "source.md"),
                  "Changed evidence.\n",
                );
              throw cause;
            }
          },
        }),
      });
      const initial = await f.store.loadRun(f.runId);
      let continuation;
      const control = createMcpControlPlane({
        runner: f.runner,
        runStore: f.store,
        launchRun(runId, action, options) {
          continuation = f.runner
            .resume({
              runId,
              action,
              dispatch: options.dispatch,
              expectedRuntimeCompatibility:
                options.expectedRuntimeCompatibility,
            })
            .then(
              (result) => ({ result }),
              (error) => ({ error }),
            )
            .then((completion) => {
              options.onExit(completion.error ? 1 : 2, null);
              return completion;
            });
        },
      });
      let completion;
      try {
        assert.deepEqual(
          await control.runResume({
            runId: f.runId,
            action: null,
            expectedRevision: initial.revision,
            idempotencyKey: "continue-output-preparation",
          }),
          { runId: f.runId },
        );
      } finally {
        completion = await continuation;
      }
      assert.ok(registered.executionProcess);
      assert.equal(retired.executionProcess, null);
      assert.equal(registered.revision, pending.revision + 1);
      assert.equal(retired.revision, registered.revision + 1);
      assert.equal(attemptedRevision, retired.revision);
      const saved = await f.store.loadRun(f.runId);
      const preparation = pending.pipelineState.customResults.preparation;
      assert.equal(preparation.intent.before.exists, false);
      assert.equal(preparation.prepared, null);
      assert.deepEqual(
        saved.pipelineState.customResults.preparation,
        preparation,
      );
      assert.ok((await fs.stat(dirname(f.output))).isDirectory());
      assert.equal(
        f.calls.filter(({ request }) => request.access === "workspace-write")
          .length,
        0,
      );
      const { activities } = await control.runActivity({
        runId: f.runId,
        cursor: initial.revision,
      });
      const ready = activities.find(({ kind }) => kind === "dispatch-ready");
      assert.ok(ready.revision < pending.revision);
      const diagnostics = activities.filter(
        ({ kind }) => kind === "snapshot-race",
      );
      if (outcome === "stopped") {
        assert.equal(completion.result.run.pause.reason, "operator_paused");
        assert.equal(rejectedAppend.code, "ERR_STOP_RECONCILIATION_REQUIRED");
        assert.deepEqual(diagnostics, []);
        assert.deepEqual(saved.pause.operatorResume.pause, {
          reason: "workspace_changed",
          code: "ERR_WORKSPACE_DRIFT",
          workspaceDriftVerified: true,
        });
        const { pause } = await control.runStatus({ runId: f.runId });
        assert.equal(pause.code, "ERR_WORKSPACE_DRIFT");
        assert.match(
          pause.evidence[0],
          /Frozen workspace inputs or controls changed/u,
        );
        assert.ok(
          (await statusText(f.runner, f.runId)).includes(pause.evidence[0]),
        );
        return;
      }
      assert.equal(completion.error, race);
      assert.equal(saved.pause, null);
      if (outcome === "append-failed" || predecessor) {
        assert.equal(saved.revision, retired.revision);
        assert.deepEqual(diagnostics, []);
        if (predecessor) {
          const directory = await f.store.getRunDirectory(f.runId);
          await writeJournal(
            directory,
            usePredecessorVersions(await readJournal(directory)),
          );
        } else await useVersion46Journal(f.store, f.runId);
      } else {
        assert.equal(diagnostics.length, 1);
        assert.equal(diagnostics[0].revision, retired.revision + 1);
        assert.match(
          diagnostics[0].message,
          /guard workspace-service.*Checkpoint output-after-publication/u,
        );
        assert.doesNotMatch(
          diagnostics[0].message,
          /Private publication detail/u,
        );
        assert.deepEqual(saved.pipelineState, retired.pipelineState);
      }

      const turns = f.calls.length;
      coldInspection = outcome === "recorded" ? "snapshot" : "boundary";
      const blocked = (await f.run({ cold: true })).run;
      assert.equal(blocked.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(blocked.pause.reason, "workspace_changed");
      assert.equal(blocked.pause.code, SNAPSHOT_RACE_CODE);
      // A predecessor envelope saves the blocker against its own checkpoint.
      assert.equal(
        blocked.schemaVersion,
        predecessor ? 27 : RUN_STATE_SCHEMA_VERSION,
      );
      assert.equal(
        blocked.pipelineStateVersion,
        predecessor ? 45 : planExecutionPipeline.stateVersion,
      );
      assert.equal(blocked.revision, saved.revision + 1);
      assert.deepEqual(blocked.pause.snapshotRace, {
        guard: "persisted-boundary",
        checkpoint: "resume-boundary",
      });
      assert.deepEqual(
        blocked.pipelineState.customResults.preparation,
        preparation,
      );
      const retried = (await f.run({ cold: true })).run;
      // A clean retry migrates a predecessor without settling its intent.
      assert.equal(retried.revision, blocked.revision + (predecessor ? 1 : 0));
      assert.equal(
        retried.pipelineStateVersion,
        planExecutionPipeline.stateVersion,
      );
      assert.deepEqual(retried.pause, blocked.pause);
      assert.deepEqual(
        retried.pipelineState.customResults.preparation,
        preparation,
      );
      assert.equal(f.calls.length, turns);
      const { pause } = await control.runStatus({ runId: f.runId });
      assert.match(pause.explanation, /prevented a valid snapshot/u);
      assert.deepEqual(pause.evidence, [
        "Snapshot guard persisted-boundary. Checkpoint resume-boundary.",
      ]);
      assert.equal(pause.code, SNAPSHOT_RACE_CODE);
      assert.deepEqual(pause.nextActions, []);
      assert.equal(pause.resumeState, null);
      if (outcome === "append-failed" || predecessor) return;

      const pipeline = getPipeline(blocked.pipelineId);
      const legacyPause = {
        reason: "workspace_changed",
        code: "ERR_WORKSPACE_DRIFT",
      };
      const legacyRun = {
        ...blocked,
        pipelineStateVersion: 46,
        pause: legacyPause,
      };
      assert.equal(pipeline.migrations[46](legacyRun), legacyRun.pipelineState);
      const legacy = pipeline.projections.pause(legacyRun);
      assert.match(legacy.explanation, /cause is unknown/u);
      assert.deepEqual(legacy.nextActions, []);
      const drift = pipeline.projections.pause({
        ...blocked,
        pause: { ...legacyPause, workspaceDriftVerified: true },
      });
      assert.match(
        drift.explanation,
        /Frozen workspace inputs or controls changed/u,
      );
      assert.throws(
        () => pipeline.validateResumeAction(blocked, null),
        /cannot resume/u,
      );
      const lease = await f.store.acquireRunLease(f.runId);
      try {
        await assert.rejects(
          f.store.transitionRun(lease, {
            pause: {
              ...blocked.pause,
              snapshotRace: { ...blocked.pause.snapshotRace, guard: "unknown" },
            },
          }),
          { code: "ERR_INVALID_RUN_STATE" },
        );
      } finally {
        await lease.release();
      }
      const output = await statusText(f.runner, f.runId);
      for (const line of [pause.code, pause.explanation, ...pause.evidence])
        assert.ok(output.includes(line));
      assert.doesNotMatch(output, /Private cold detail|Next actions/u);

      await f.runner.requestOperatorStop({
        runId: f.runId,
        kind: "cancel_requested",
        expectedRevision: blocked.revision,
        idempotencyKey: "cancel-blocked-workspace",
      });
      coldInspection = "snapshot";
      const canceled = (await f.run({ cold: true })).run;
      assert.equal(coldInspection, null);
      assert.equal(canceled.pipelineState.workflowState, "CANCELED");
      assert.deepEqual(canceled.pause.operatorResume.pause, blocked.pause);
      assert.deepEqual(
        canceled.pipelineState.customResults.preparation,
        preparation,
      );
      const stopped = await control.runStatus({ runId: f.runId });
      assert.equal(stopped.pause.reason, "operator_canceled");
      assert.equal(stopped.pause.code, SNAPSHOT_RACE_CODE);
      assert.ok(stopped.pause.evidence.includes(pause.evidence[0]));
      assert.deepEqual(stopped.pause.nextActions, []);
      const canceledOutput = await statusText(f.runner, f.runId);
      assert.ok(canceledOutput.includes(stopped.pause.code));
      assert.ok(canceledOutput.includes(pause.evidence[0]));
      assert.equal(f.calls.length, turns);
    });
  }
});

test("cold custom acceptance settles a pending or accepted receipt during a trusted outage", async (t) => {
  for (const boundary of ["pending", "accepted"]) {
    await t.test(boundary, async (t) => {
      const interruption = new Error("Custom acceptance acknowledgement lost");
      let interrupted = false;
      let unavailable = false;
      const calls = [];
      const f = await customExecutionFixture(t, "combined", {
        durable: true,
        trusted: true,
        afterTransition({ pipelineState: state }) {
          if (
            !interrupted &&
            state.workflowState === "ACCEPT" &&
            state.currentStep === 2 &&
            (boundary === "pending"
              ? state.customResults.pending?.step === 2
              : state.customResults.accepted.length === 2)
          ) {
            interrupted = true;
            throw interruption;
          }
        },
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
      const [first, second] = ledger.accepted;
      const record = boundary === "pending" ? ledger.pending : second;
      assert.equal(saved.pipelineState.workflowState, "ACCEPT");
      assert.equal(saved.pipelineState.currentStep, 2);
      assert.equal(ledger.accepted.length, boundary === "pending" ? 1 : 2);
      assert.equal(ledger.pending === null, boundary === "accepted");
      assert.ok(record);
      assert.equal(first.step, 1);
      assert.equal(record.step, 2);
      assert.equal(record.previous, first.receipt);
      const providerCalls = f.calls.length;
      assert.equal(f.trustedCalls.length, 2);
      const { events: before } = await f.store.loadRunHistory(f.runId);
      assert.equal(before.at(-1).revision, saved.revision);

      unavailable = true;
      const { run } = await f.run({ cold: true });
      assert.equal(run.pipelineState.workflowState, "DONE");
      assert.equal(run.pipelineState.currentStep, null);
      assert.equal(run.pipelineState.customResults.pending, null);
      assert.equal(
        JSON.stringify(run.pipelineState.customResults.accepted),
        JSON.stringify([first, record]),
      );
      assert.deepEqual(run.counters, saved.counters);

      const { events } = await f.store.loadRunHistory(f.runId);
      assert.deepEqual(events.slice(0, before.length), before);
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
      assert.deepEqual(
        settlement.map(({ kind }) => kind),
        ["pending", "accepted", "advanced"],
      );
      assert.deepEqual(
        settlement
          .filter(({ revision }) => revision > saved.revision)
          .map(({ kind }) => kind),
        boundary === "pending" ? ["accepted", "advanced"] : ["advanced"],
      );

      const again = await f.run({ cold: true });
      assert.deepEqual(again.run, run);
      assert.deepEqual((await f.store.loadRunHistory(f.runId)).events, events);
      assert.deepEqual(calls, []);
      assert.equal(f.calls.length, providerCalls);
      assert.equal(f.trustedCalls.length, 2);
    });
  }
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
  assert.equal(run.pipelineStateVersion, 51);
  assert.deepEqual(run.runtimeCompatibility, {
    runnerVersion: 3,
    runStateVersion: 34,
  });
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

test("custom authoring and execution persist bounded baselines above the state array limit", async (t) => {
  let interrupt = true;
  let accepted = null;
  const f = await customExecutionFixture(t, "combined", {
    durable: true,
    author: true,
    missingOutputRoot: true,
    outputStep: 1,
    vendorFiles: 10_050,
    beforeTurn({ saved }) {
      if (saved.pipelineState.currentStep !== 2) return;
      accepted ??= structuredClone(saved.pipelineState.repositoryBaseline);
      if (interrupt && saved.activeTurn.phase === "confirm") {
        interrupt = false;
        throw Object.assign(new Error("Provider temporarily unavailable"), {
          recoverable: true,
        });
      }
    },
  });
  const authored = (await f.store.loadRun(f.authoringRunId)).pipelineState
    .repositoryBaseline;
  const paused = await f.run();
  assert.equal(paused.run.pause.reason, "backend_unavailable");
  const state = paused.run.pipelineState;
  for (const baseline of [authored, state.repositoryBaseline, accepted]) {
    assert.equal(Object.hasOwn(baseline, "entries"), false);
    assert.equal(Object.hasOwn(baseline, "linkResolutions"), false);
    assert.ok(baseline.entryCount > 10_050);
  }
  const [prepared] = state.customResults.preparedRoots;
  const record = accepted.outputs.find(({ path }) => path === prepared.path);
  assert.equal(record.entry.kind, "directory");
  assert.deepEqual(record.entry.identity, prepared.identity);
  assert.equal(record.descendantCount, 1);
  assert.match(record.descendantsHash, /^[0-9a-f]{64}$/u);
  const written = await readFile(f.output, "utf8");
  assert.match(written, /source.md/u);
  const earlier = structuredClone(state.customResults.accepted);
  assert.equal(earlier.length, 1);
  assert.deepEqual(earlier[0].result.outputPaths, [f.output]);
  assert.deepEqual(
    earlier[0].outputs.map(({ path }) => path),
    [f.output],
  );
  assert.match(earlier[0].outputs[0].fingerprint, /^[0-9a-f]{64}$/u);

  await writeFile(
    join(f.projectPath, "vendor", "package-0", "module-0.js"),
    "Changed.\n",
  );
  const calls = f.calls.length;
  const { run } = await f.run();
  assert.equal(run.pause.reason, "workspace_changed");
  assert.equal(run.pause.code, "ERR_WORKSPACE_DRIFT");
  assert.equal(f.calls.length, calls);
  assert.deepEqual(run.pipelineState.customResults.accepted, earlier);
  assert.equal(await readFile(f.output, "utf8"), written);
});

test("durable lazy custom execution keeps a precise candidate diagnostic through a cold null retry", async (t) => {
  const sentinel = "sentinel-value";
  let invalid = 0;
  const step1 = [];
  const f = await customExecutionFixture(t, "lazy", {
    durable: true,
    beforeTurn({ saved }) {
      if (saved.pipelineState.currentStep === 1) step1.push(saved);
      if (
        invalid === 2 ||
        saved.pipelineState.workflowState !== "CLEAN_CONFIRM" ||
        saved.pipelineState.currentStep !== 1
      )
        return;
      invalid += 1;
      return {
        status: "CLEAN",
        findings: [
          {
            id: "R1",
            file: "source.md",
            problem: sentinel,
            reason: "Reason.",
            suggestedAction: "Fix it.",
          },
        ],
        question: "",
        options: [],
        whyBlocked: "",
        evidence: [],
      };
    },
  });
  const diagnostic = {
    role: "worker",
    phase: "clean-confirm",
    contract: "lazy-clean-confirm",
    field: "findings",
    constraint: "empty-when-clean",
  };
  const batch = JSON.stringify([diagnostic], null, 2);
  const cleanCalls = () =>
    f.calls.filter(({ phase }) => phase === "clean-confirm");
  const persisted = async () => {
    const stateRoot = join(dirname(f.taskPath), "state");
    const names = await readdir(stateRoot, { recursive: true });
    const files = await Promise.all(
      names.map((name) =>
        readFile(join(stateRoot, name), "utf8").catch(() => ""),
      ),
    );
    return files.join("\n");
  };

  const { run: paused } = await f.run();
  const pending = paused.pipelineState.pendingLazyCorrection;
  const projected = planExecutionPipeline.projections.pause(paused);

  assert.equal(paused.pause.reason, "lazy_output_invalid");
  assert.equal(paused.pause.resumeState, "CLEAN_CONFIRM");
  assert.ok(cleanCalls()[1].request.prompt.includes(batch));
  assert.deepEqual(pending.diagnostics, [diagnostic]);
  assert.deepEqual(paused.pipelineState.lazyCorrections, [pending]);
  assert.equal(pending.fixRoundCharged, false);
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);
  assert.deepEqual(projected.evidence, [
    "Worker field findings violated empty-when-clean.",
  ]);
  assert.equal(JSON.stringify(projected).includes(sentinel), false);
  assert.deepEqual(
    (await f.store.loadRun(f.runId)).pipelineState.pendingLazyCorrection,
    pending,
  );

  const { run: completed } = await f.run();
  const retry = cleanCalls()[2];
  const retrying = step1.filter(
    ({ activeTurn }) => activeTurn.phase === "clean-confirm",
  )[2];
  const after = step1[step1.indexOf(retrying) + 1];

  assert.equal(
    completed.pipelineState.workflowState,
    "DONE",
    JSON.stringify(completed.pause),
  );
  assert.equal(retry.step, 1);
  assert.deepEqual(retrying.pipelineState.pendingLazyCorrection, pending);
  assert.deepEqual(after.pipelineState.lazyCorrections, [pending]);
  assert.equal(after.pipelineState.pendingLazyCorrection, null);
  assert.equal(after.counters.fixRounds, paused.counters.fixRounds);
  assert.equal(retry.request.access, "read-only");
  assert.equal(retry.request.session, undefined);
  assert.ok(retry.request.prompt.includes(batch));
  assert.ok(
    retry.request.prompt.includes(
      `Inspected candidate fingerprint: ${pending.contentFingerprint}`,
    ),
  );
  assert.equal((await persisted()).includes(sentinel), false);
});
