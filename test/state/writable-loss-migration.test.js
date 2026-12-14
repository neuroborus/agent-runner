import assert from "node:assert/strict";
import { appendFile, readFile, writeFile } from "node:fs/promises";
import test from "node:test";

import { RUN_STATE_SCHEMA_VERSION } from "../../src/state/index.js";
import {
  createRunStore,
  migratePipelineState,
} from "../../src/pipeline-registry.js";
import { stopSettlement } from "../../src/runner/stops.js";
import { matchesExactRunMigration } from "../../src/state/migration.js";
import { deepFreeze, normalizeRunState } from "../../src/state/validation.js";
import { writableLossMigrationFixture } from "./writable-loss-migration-fixture.js";

for (const disposition of ["pending", "recorded"]) {
  test(`exact execution migration preserves ${disposition} writable loss`, async (t) => {
    const f = await writableLossMigrationFixture(t, disposition);
    try {
      const { run } = f.predecessor;
      const partialTail = '{"partial":';
      await appendFile(f.eventsPath, partialTail);
      await assert.rejects(
        f.migrate({
          ...run.pipelineState,
          validationMigrationDisagreement: null,
          requiredChecks: [],
        }),
        { code: "ERR_INVALID_RUN_MIGRATION" },
      );
      assert.deepEqual(await readFile(f.statePath), f.saved);
      assert.equal(
        await readFile(f.eventsPath, "utf8"),
        f.prefix + partialTail,
        "A rejected migration must leave the entire journal intact.",
      );

      const migrated = await f.migrate();
      assert.equal(migrated.pipelineStateVersion, 50);
      assert.deepEqual(migrated, {
        ...run,
        revision: run.revision + 1,
        updatedAt: migrated.updatedAt,
        schemaVersion: RUN_STATE_SCHEMA_VERSION,
        pipelineStateVersion: 50,
        runtimeCompatibility: {
          runnerVersion: 2,
          runStateVersion: RUN_STATE_SCHEMA_VERSION,
        },
        pipelineState: {
          ...run.pipelineState,
          validationMigrationDisagreement: null,
        },
      });
      const journal = await readFile(f.eventsPath, "utf8");
      assert.ok(journal.startsWith(f.prefix));
      await writeFile(f.statePath, f.saved);
      const cold = createRunStore({ stateRoot: f.stateRoot });
      const history = await cold.loadRunHistory(f.runId);
      assert.deepEqual(history.run, migrated);
      assert.deepEqual(history.activeTurnStart, f.predecessor.activeTurnStart);
      assert.deepEqual(
        history.pendingRetainedWritableLoss,
        disposition === "pending" ? f.proof : null,
      );
      assert.deepEqual(
        history.writableTurnLoss,
        disposition === "recorded" ? f.proof : null,
      );
      assert.deepEqual(await readFile(f.statePath), f.saved);
      assert.equal(await readFile(f.eventsPath, "utf8"), journal);
      if (disposition === "pending") {
        await assert.rejects(f.lease.release(), {
          code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED",
        });
      } else {
        await t.test(
          "an identity migration cannot substitute process or resource custody",
          () => {
            assertIdentityCustody(run);
          },
        );
      }
    } finally {
      await f.release();
    }
  });
}

test("stop admission keeps envelope 34 writable-loss evidence until leased migration", async (t) => {
  for (const [pipelineStateVersion, disposition] of [
    [50, "pending"],
    [50, "recorded"],
    [51, "recorded"],
  ]) {
    await t.test(
      `34/${pipelineStateVersion} with ${disposition} loss`,
      async (t) => {
        const f = await writableLossMigrationFixture(t, disposition, {
          pipelineStateVersion,
          envelope34: true,
        });
        const cold = () => createRunStore({ stateRoot: f.stateRoot });
        const retained = (history) => ({
          activeTurnStart: history.activeTurnStart,
          pendingRetainedWritableLoss: history.pendingRetainedWritableLoss,
          writableTurnLoss: history.writableTurnLoss,
        });
        const pendingLoss = disposition === "pending";
        if (!pendingLoss) await f.release();
        const settle = async (store, lease) => {
          const run = await store.loadRun(f.runId);
          if (run.stopRequest === null) return;
          await store.settleCheckpoint(lease, (current) =>
            stopSettlement(current, {
              pipelineState: {
                ...current.pipelineState,
                workflowState: "FAILED",
              },
              pause: {
                reason: "internal_failure",
                code: "ERR_NATIVE_WRITABLE_TURN_LOST",
                diagnosticClass: f.proof.failure.failureClass,
              },
            }),
          );
        };
        let migrationStore;
        let migrationLease;
        try {
          const before = await cold().loadRunHistory(f.runId);
          assert.deepEqual(before.run, f.predecessor.run);
          assert.equal(before.run.schemaVersion, 34);
          assert.equal(before.run.pipelineStateVersion, pipelineStateVersion);
          assert.deepEqual(
            pendingLoss
              ? before.pendingRetainedWritableLoss
              : before.writableTurnLoss,
            f.proof,
          );
          const receipt = await cold().requestOperatorStop({
            runId: f.runId,
            expectedRevision: before.run.revision,
            kind: "pause_requested",
            idempotencyKey: "stop-during-writable-loss",
          });
          const stopped = await cold().loadRunHistory(f.runId);
          assert.equal(stopped.run.schemaVersion, 34);
          assert.equal(stopped.run.pipelineStateVersion, pipelineStateVersion);
          assert.deepEqual(
            stopped.run.runtimeCompatibility,
            before.run.runtimeCompatibility,
          );
          assert.equal(stopped.run.stopRequest.requestId, receipt.requestId);
          assert.equal(stopped.run.stopRequest.reconciledRevision, null);
          assert.deepEqual(retained(stopped), retained(before));

          const stoppedBytes = await readFile(f.statePath);
          const stoppedJournal = await readFile(f.eventsPath, "utf8");
          let migrated;
          if (pendingLoss) {
            migrated = await f.migrate();
          } else {
            migrationStore = cold();
            migrationLease = await migrationStore.acquireRunLease(f.runId);
            migrated = await migrationStore.migrateRun(
              migrationLease,
              {
                pipelineState: stopped.run.pipelineState,
                pipelineStateVersion,
              },
              {
                activity: {
                  actor: "runner",
                  phase: "runtime",
                  kind: "migrated",
                  message: "Migrated the envelope.",
                },
              },
            );
          }
          assert.equal(migrated.schemaVersion, RUN_STATE_SCHEMA_VERSION);
          assert.deepEqual(migrated, {
            ...stopped.run,
            revision: stopped.run.revision + 1,
            updatedAt: migrated.updatedAt,
            schemaVersion: RUN_STATE_SCHEMA_VERSION,
            runtimeCompatibility: {
              ...stopped.run.runtimeCompatibility,
              runStateVersion: RUN_STATE_SCHEMA_VERSION,
            },
          });
          const migratedJournal = await readFile(f.eventsPath, "utf8");
          assert.ok(migratedJournal.startsWith(stoppedJournal));
          await writeFile(f.statePath, stoppedBytes);
          const replay = await cold().loadRunHistory(f.runId);
          assert.deepEqual(replay.run, migrated);
          assert.deepEqual(retained(replay), retained(before));
        } finally {
          if (pendingLoss) await f.release(settle);
          if (migrationLease !== undefined) {
            await settle(migrationStore, migrationLease);
            await migrationLease.release();
          }
        }
      },
    );
  }
});

function assertIdentityCustody(run) {
  const normalize = (state) => deepFreeze(normalizeRunState(state, run.runId));
  const processIdentity = {
    bootId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    startTicks: "41001",
  };
  const previous = normalize({
    ...run,
    schemaVersion: 33,
    runtimeCompatibility: { runnerVersion: 1, runStateVersion: 33 },
    executionProcess: {
      pid: 41001,
      hostname: "fixture",
      processIdentity,
      namespaceId: "pid:[1]",
      launchCutoff: processIdentity,
      ancestryBaseline: null,
      controlGroup: null,
    },
    executionResource: {
      id: "33333333-3333-4333-8333-333333333333",
      hostname: "fixture",
      commandIdentity: "a".repeat(64),
      phase: "allocated",
      root: { path: "/fixture", device: "1", inode: "2" },
      directory: { device: "1", inode: "3" },
    },
  });
  const next = normalize({
    ...previous,
    schemaVersion: 34,
    revision: previous.revision + 1,
    runtimeCompatibility: { runnerVersion: 1, runStateVersion: 34 },
  });
  const activity = {
    actor: "runner",
    phase: "runtime",
    kind: "migrated",
    message: "Migrated the envelope.",
  };
  const matches = (state) =>
    matchesExactRunMigration(
      previous,
      state,
      activity,
      migratePipelineState,
      null,
    );
  assert.equal(matches(previous), false);
  assert.equal(matches(next), true);
  assert.equal(
    matches(
      normalize({
        ...next,
        executionProcess: { ...next.executionProcess, pid: 41002 },
      }),
    ),
    false,
  );
  assert.equal(
    matches(
      normalize({
        ...next,
        executionResource: {
          ...next.executionResource,
          directory: { device: "1", inode: "4" },
        },
      }),
    ),
    false,
  );
}
