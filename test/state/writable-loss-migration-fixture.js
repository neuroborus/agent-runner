import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";

import { createFixture } from "../../pipelines/plan-execution/test/support/index.js";
import { CODEX_STORAGE_IDENTITY } from "../../src/agents/index.js";
import {
  createRunStore,
  migratePipelineState,
} from "../../src/pipeline-registry.js";

const migrationActivity = {
  actor: "runner",
  phase: "runtime",
  kind: "migrated",
  message: "Migrated the execution checkpoint.",
};

// Build a saved envelope-34 journal, including the witness for its exact bytes.
export async function saveEnvelope34({ statePath, eventsPath }) {
  const atEnvelope = (state) => ({
    ...state,
    schemaVersion: 34,
    runtimeCompatibility: {
      ...state.runtimeCompatibility,
      runStateVersion: 34,
    },
  });
  const lines = (await readFile(eventsPath, "utf8")).trimEnd().split("\n");
  let prefixDigest = "";
  const journal = lines
    .map((line) => {
      const event = JSON.parse(line);
      event.schemaVersion = 34;
      event.state = atEnvelope(event.state);
      if (event.resourceWitness)
        event.resourceWitness.prefixDigest = prefixDigest;
      const encoded = `${JSON.stringify(event)}\n`;
      prefixDigest = createHash("sha256")
        .update(prefixDigest)
        .update(encoded)
        .digest("hex");
      return encoded;
    })
    .join("");
  const state = atEnvelope(JSON.parse(await readFile(statePath, "utf8")));
  await writeFile(eventsPath, journal);
  await writeFile(statePath, JSON.stringify(state));
}

export async function writableLossMigrationFixture(
  t,
  disposition,
  { pipelineStateVersion = 45, envelope34 = false } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "runner-loss-migration-"));
  t.after(() => rm(root, { force: true, recursive: true }));
  const runId = "11111111-1111-4111-8111-111111111111";
  const captured = new Error("Reached the writable finalization checkpoint.");
  let finalizationRun;
  const fixture = await createFixture(t, {
    runId,
    onTransition(run) {
      if (run.pipelineState.workflowState === "FINALIZE") {
        finalizationRun = run;
        throw captured;
      }
    },
  });
  await assert.rejects(fixture.run(), (cause) => cause === captured);
  const {
    projectPath,
    taskPath,
    roles,
    counters,
    hashes,
    pipelineState: {
      validationMigrationDisagreement,
      inventoryChangeCertificate,
      ...pipelineState
    },
  } = finalizationRun;
  assert.equal(validationMigrationDisagreement, null);
  assert.equal(inventoryChangeCertificate, null);
  // State 52 introduced the certificate, so these historical checkpoints never own it.
  assert.ok(pipelineStateVersion < 52);
  const stateRoot = join(root, "state");
  const store = createRunStore({ stateRoot });
  const { directoryPath, lease } = await store.createRun({
    runId,
    projectPath,
    taskPath,
    pipelineId: "plan-execution",
    pipelineStateVersion,
    roles,
    counters,
    hashes,
    pipelineState:
      pipelineStateVersion === 45
        ? pipelineState
        : { ...pipelineState, validationMigrationDisagreement: null },
  });
  const turn = { role: "worker", phase: "finalize" };
  const checkpoint = "finalize:workspace-write:commit:1";
  const started = await store.startAgentTurn(lease, turn, {
    writableLossCheckpoint: checkpoint,
    activity: {
      actor: turn.role,
      phase: turn.phase,
      kind: "turn-started",
      message: "Worker started.",
    },
  });
  const attempted = await store.startObservationAttempt(lease, {
    role: turn.role,
    checkpoint,
  });
  const identity = { id: attempted.revision, role: turn.role, checkpoint };
  const proof = {
    turnStartRevision: started.revision,
    attemptId: identity.id,
    role: turn.role,
    access: "workspace-write",
    checkpoint,
    failure: {
      failureClass: "app_server_stdin_fault",
      checkpoint: "turn",
      outcome: "ambiguous",
      effect: "possible",
      retry: "terminal",
    },
  };
  const recordLoss = (held) =>
    store.recordObservationBatch(lease, identity, [], {
      status: held ? "interrupted" : "failed",
      writableTurnLoss: proof,
      confirmHeldLoss: held,
    });

  let scope;
  if (disposition === "recorded") {
    await recordLoss(false);
  } else {
    scope = await store.acquireWorktreeLease(projectPath, runId);
    const id = "22222222-2222-4222-8222-222222222222";
    const scratch = {
      path: "/tmp/agent-runner-codex-1000",
      device: "1",
      inode: "2",
    };
    const record = (resource, operation) =>
      store.recordStorageCustody(lease, scope, resource, operation, turn.role);
    const intent = await record(
      {
        id,
        hostname: hostname(),
        commandIdentity: CODEX_STORAGE_IDENTITY,
        phase: "allocating",
        path: join(scratch.path, `agent-runner-codex-workspace-${id}`),
        root: scratch,
        directory: null,
        children: null,
      },
      { kind: "intent" },
    );
    await record(intent, {
      kind: "mkdir",
      canIssue: () => true,
      verify() {},
      initiate() {},
    });
    const resource = await record(intent, {
      kind: "allocated",
      verify() {},
      directory: { device: "1", inode: "3" },
      children: {
        tmp: { device: "1", inode: "4" },
        cache: { device: "1", inode: "5" },
        runtime: { device: "1", inode: "6" },
      },
    });
    await record(resource, {
      kind: "clear",
      writableLoss: proof,
      settle: () => ({
        kind: "retained-without-removal",
        reason: "helper-unavailable",
      }),
    });
  }
  const statePath = join(directoryPath, "state.json");
  const eventsPath = join(directoryPath, "events.jsonl");
  if (envelope34) await saveEnvelope34({ statePath, eventsPath });
  const predecessor = await store.loadRunHistory(runId);
  const saved = await readFile(statePath);
  const prefix = await readFile(eventsPath, "utf8");
  const targetVersion = Math.max(50, pipelineStateVersion);
  const migrate = (
    state = migratePipelineState(predecessor.run, targetVersion),
  ) =>
    store.migrateRun(
      lease,
      { pipelineState: state, pipelineStateVersion: targetVersion },
      { activity: migrationActivity },
    );

  return {
    lease,
    stateRoot,
    runId,
    statePath,
    eventsPath,
    saved,
    prefix,
    predecessor,
    proof,
    migrate,
    async release(settle) {
      if (scope !== undefined) await recordLoss(true);
      await settle?.(store, lease);
      await scope?.release();
      await lease.release();
    },
  };
}
