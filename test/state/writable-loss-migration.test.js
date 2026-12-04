import assert from "node:assert/strict";
import { appendFile, readFile, writeFile } from "node:fs/promises";
import test from "node:test";

import {
  createRunStore,
  migratePipelineState,
} from "../../src/pipeline-registry.js";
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
        pipelineStateVersion: 50,
        runtimeCompatibility: { runnerVersion: 2, runStateVersion: 34 },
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
