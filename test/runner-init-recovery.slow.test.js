import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { dirname, join } from "node:path";
import test from "node:test";

import { initPipeline } from "@agent-runner/init";

import { ConfigurationError } from "../src/config/index.js";
import {
  AgentBoundaryError,
  normalizeFailureRecord,
} from "../src/agents/index.js";
import {
  ClarificationError,
  createClarificationService,
} from "../src/clarifications/index.js";
import { createMcpControlPlane } from "../src/mcp/index.js";
import { createSetupRuntime } from "../src/runner/setup.js";
import { WorkspaceSafetyError } from "../src/workspace/index.js";
import {
  hash,
  initFixture as fixture,
  materialDecision,
  assertInspectionStop,
} from "./support/runner-init.js";
import {
  assertObservationalStorageTrace,
  at,
  managedFixture,
  refusal,
  RESERVATION,
} from "./support/index.js";

test("init restores only source forks proved unused by launch recovery", async (t) => {
  for (const [checkpoint, effect] of [
    ["spawn", "none"],
    ["initialize", "none"],
    ["initialize", "possible"],
  ])
    await t.test(`${checkpoint}/${effect}`, async (t) => {
      let interrupted = false;
      const f = await fixture(t, "external", "lazy", {
        boundary(phase) {
          if (phase !== "response" || interrupted) return;
          interrupted = true;
          throw new AgentBoundaryError(
            { code: "ERR_BACKEND_UNAVAILABLE" },
            normalizeFailureRecord({
              failureClass: "launch_process_exited",
              checkpoint,
              outcome: effect === "none" ? "exited" : "ambiguous",
              effect,
              retry: "transient",
            }),
          );
        },
      });
      const paused = await f.start({
        sourceSession: { backend: "codex", id: "source-session" },
      });
      assert.equal(paused.run.pause.reason, "provider_interrupted");
      assert.equal(paused.run.sessionLineage.children.length, 0);
      const unused = effect === "none";
      assert.equal(paused.run.pipelineState.sourceForks.length, unused ? 0 : 1);
      const result = await f.runner.resume({ runId: paused.run.runId });
      assert.equal(result.run.pipelineState.workflowState, "DONE");
      assert.deepEqual(f.calls[0].session, {
        mode: "fork",
        id: "source-session",
      });
      assert.deepEqual(
        f.calls[1].session,
        unused ? { mode: "fork", id: "source-session" } : undefined,
      );
      assert.ok(
        f.calls.slice(2).every(({ session }) => session?.mode === "continue"),
      );
      assert.equal(result.run.pipelineState.sourceForks.length, 1);
      assert.equal(result.run.pipelineState.revisionRounds, 0);
    });
});

test("init operator stops preserve reserved turns and authorized clarification windows", async (t) => {
  for (const checkpoint of ["proposal", "clarification"])
    for (const kind of ["pause_requested", "cancel_requested"]) {
      await t.test(`${checkpoint}/${kind}`, async (t) => {
        let f;
        let runId;
        let stopped = false;
        f = await fixture(t, "external", "combined", {
          async boundary(phase, { request } = {}) {
            if (
              checkpoint !== "proposal" ||
              stopped ||
              phase !== "response" ||
              !request.schema.properties.resources
            )
              return;
            stopped = true;
            const saved = await f.runStore.loadRun(runId);
            await f.runner.requestOperatorStop({
              runId,
              kind,
              expectedRevision: saved.revision,
              idempotencyKey: "setup-stop",
              timing: "immediate",
            });
            throw new Error("Interrupted reserved proposal");
          },
        });
        const created = await f.runner.create({
          pipelineId: "init",
          projectPath: f.projectPath,
          taskPath: f.taskPath,
          proactiveClarification: checkpoint === "clarification",
        });
        runId = created.run.runId;
        let result = await f.runner.resume({ runId });
        if (checkpoint === "clarification") {
          await f.runner.requestOperatorStop({
            runId,
            kind,
            expectedRevision: result.run.revision,
            idempotencyKey: "setup-stop",
            timing: "immediate",
          });
          result = await f.runner.resume({ runId });
        }
        assert.equal(
          result.run.pause.reason,
          kind === "pause_requested" ? "operator_paused" : "operator_canceled",
        );
        assert.notEqual(result.run.stopRequest.reconciledRevision, null);
        assert.equal(result.run.activeTurn, null);
        assert.equal(await f.runStore.runLeaseOwnerIsLive(runId), false);
        if (checkpoint === "proposal")
          assert.equal(result.run.pipelineState.pendingTurn.phase, "PROPOSE");
        else assert.ok(result.run.pipelineState.pendingEdit);
        if (kind === "pause_requested") {
          result = await f.runner.resume({ runId });
          if (checkpoint === "clarification") {
            assert.equal(
              result.run.pipelineState.workflowState,
              "WAITING_FOR_USER",
            );
            result = await f.runner.resume({ runId });
          }
          assert.equal(result.run.pipelineState.workflowState, "DONE");
        } else
          await assert.rejects(f.runner.resume({ runId }), {
            code: "ERR_RUN_CANCELED",
          });
      });
    }
});

function capacityFailure() {
  return new WorkspaceSafetyError(
    "Private rejected evidence must not be retained.",
    {
      code: "ERR_WORKSPACE_PROOF_CAPACITY",
    },
  );
}

test("pre-provider inspection rejection is durable after start admission and exact receipt replay", async (t) => {
  for (const placement of ["external", "integrated"])
    await t.test(placement, async (t) => {
      const f = await fixture(t, placement, "independent", {
        beforeProof() {
          throw capacityFailure();
        },
      });
      const inspection = await f.workspace.inspect({
        workspacePath: f.projectPath,
        stateRoot: f.runStore.rootPath,
      });
      const before = await f.workspace.snapshot({ inspection });
      let launches = 0;
      const control = createMcpControlPlane({
        runner: f.runner,
        runStore: f.runStore,
        async launchRun(
          runId,
          action,
          { dispatch, expectedRuntimeCompatibility },
        ) {
          launches++;
          await f.runner.resume({
            runId,
            action,
            dispatch,
            expectedRuntimeCompatibility,
            expectedRevision: dispatch.expectedRevision,
          });
        },
      });
      const input = {
        idempotencyKey: "rejected-start",
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
        proactiveClarification: false,
        roleOverrides: {},
        sourceSession: null,
      };
      const receipt = await control.runStart(input);
      assert.deepEqual(await control.runStart(input), receipt);
      assert.equal(launches, 1);
      const { saved, status } = await assertInspectionStop(
        f,
        receipt.runId,
        "inspection",
        "evidence_capacity",
      );
      assert.deepEqual(status.pause.nextActions, []);
      assert.match(status.pause.explanation, /fresh init run/u);
      assert.equal(saved.pipelineState.inspection, null);
      assert.equal(saved.pipelineState.sequence, 0);
      assert.equal(saved.pipelineState.publication, null);
      assert.equal(saved.observations, null);
      assert.equal(f.calls.length, 0);
      await assert.rejects(f.runner.resume({ runId: receipt.runId }), {
        code: "ERR_INAPPLICABLE_RESUME_ACTION",
      });
      f.workspace.assertUnchanged({
        before,
        after: await f.workspace.snapshot({ inspection }),
      });
    });
});

test("ownerless init recovery diagnoses inspection before any turn and replays only its exact key", async (t) => {
  const f = await fixture(t, "external", "independent", {
    beforeProof() {
      throw capacityFailure();
    },
  });
  const { run: created } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  const lease = await f.runStore.acquireRunLease(created.runId);
  const run = await f.runStore.transitionRun(
    lease,
    {},
    {
      activity: {
        actor: "runner",
        phase: "inspection",
        kind: "prepared",
        message: "Initial setup checkpoint saved.",
      },
    },
  );
  let launches = 0;
  const control = createMcpControlPlane({
    runner: f.runner,
    runStore: f.runStore,
    async launchRun(runId, action, { dispatch, expectedRuntimeCompatibility }) {
      launches++;
      await f.runner.resume({
        runId,
        action,
        dispatch,
        expectedRuntimeCompatibility,
        expectedRevision: dispatch.expectedRevision,
      });
    },
  });
  const input = {
    runId: run.runId,
    expectedRevision: run.revision,
    action: null,
    idempotencyKey: "ownerless-inspection",
  };
  try {
    await assert.rejects(
      control.runResume({
        ...input,
        idempotencyKey: "stale-inspection",
        expectedRevision: created.revision,
      }),
      /revision is stale/u,
    );
    await assert.rejects(
      control.runResume({ ...input, idempotencyKey: "live-inspection" }),
      { code: "ERR_RUN_LEASED" },
    );
  } finally {
    await lease.release();
  }
  assert.deepEqual(await control.runResume(input), { runId: run.runId });
  assert.deepEqual(await control.runResume(input), { runId: run.runId });
  const { saved } = await assertInspectionStop(
    f,
    run.runId,
    "inspection",
    "evidence_capacity",
  );
  assert.equal(saved.pipelineState.revisionRounds, 0);
  assert.equal(saved.pipelineState.clarificationRounds, 0);
  assert.equal(f.calls.length, 0);
  assert.equal(launches, 1);
});

test("transient inspection resumes only with unchanged frozen inputs", async (t) => {
  for (const changed of [false, true])
    await t.test(String(changed), async (t) => {
      let unavailable = true;
      const f = await fixture(t, "external", "independent", {
        beforeProof() {
          if (unavailable)
            throw new WorkspaceSafetyError("Private rejected evidence", {
              code: "ERR_WORKSPACE_INSPECTION",
              cause: Object.assign(new Error(), { code: "EMFILE" }),
            });
        },
      });
      const first = await f.start();
      const { saved, status } = await assertInspectionStop(
        f,
        first.run.runId,
        "inspection",
        "inspection_unavailable",
      );
      assert.deepEqual(status.pause.nextActions, [
        { type: "resume", action: null },
      ]);
      unavailable = false;
      if (changed)
        await fs.appendFile(
          join(f.taskPath, "task.md"),
          "Changed frozen requirement.\n",
        );
      const result = await f.runner.resume({ runId: saved.runId });
      if (changed) {
        await assertInspectionStop(
          f,
          saved.runId,
          "recovery",
          "workspace_changed",
        );
        assert.equal(f.calls.length, 0);
        assert.equal(result.run.pipelineState.publication, null);
      } else assert.equal(result.run.pipelineState.workflowState, "DONE");
    });
});

test("post-turn and additive reinspection failures cannot approve or publish setup", async (t) => {
  for (const phase of ["post-turn", "reinspection"])
    await t.test(phase, async (t) => {
      let rejectProof = false;
      const f = await fixture(t, "external", "independent", {
        transformResult(result) {
          result["private-marker"] = "Rejected response";
          return result;
        },
        beforeProof() {
          if (rejectProof) throw capacityFailure();
        },
        async boundary(event) {
          if (event === "response") rejectProof = true;
        },
      });
      let result = await f.start(
        phase === "reinspection"
          ? {
              proactiveClarification: true,
              settingOverrides: { placement: null },
            }
          : {},
      );
      if (phase === "reinspection") {
        await fs.appendFile(
          result.run.pipelineState.pendingEdit.transcriptPath,
          "\nplacement: external\n",
        );
        rejectProof = true;
        result = await f.runner.resume({ runId: result.run.runId });
      }
      const { saved } = await assertInspectionStop(
        f,
        result.run.runId,
        phase,
        "evidence_capacity",
      );
      assert.equal(saved.pipelineState.publication, null);
      assert.equal(saved.pipelineState.primaryApproval, null);
      assert.equal(saved.pipelineState.reviewApproval, null);
      assert.equal(f.calls.length, phase === "post-turn" ? 1 : 0);
    });
});

test("inspection rejection settles concurrent stops before or during a reserved turn", async (t) => {
  for (const kind of ["pause_requested", "cancel_requested"])
    for (const checkpoint of ["before-turn", "reserved-turn"])
      await t.test(`${kind}/${checkpoint}`, async (t) => {
        let armed = false;
        let rejected;
        let f;
        let runId;
        f = await fixture(t, "external", "independent", {
          async afterSnapshot() {
            if (!armed) return;
            const saved = await f.runStore.loadRun(runId);
            if (checkpoint === "reserved-turn" && saved.activeTurn === null)
              return;
            armed = false;
            rejected = saved;
            await f.runner.requestOperatorStop({
              runId,
              kind,
              expectedRevision: saved.revision,
              idempotencyKey: "inspection-stop",
              timing: "immediate",
            });
            // Fail once: stop cleanup must retain this diagnosis, rather than
            // reproducing the failure to manufacture a replacement diagnosis.
            throw new WorkspaceSafetyError("Private rejected evidence", {
              code: "ERR_WORKSPACE_INSPECTION",
              cause: Object.assign(new Error(), { code: "EMFILE" }),
            });
          },
        });
        const { run } = await f.runner.create({
          pipelineId: "init",
          projectPath: f.projectPath,
          taskPath: f.taskPath,
        });
        runId = run.runId;
        armed = true;
        const result = await f.runner.resume({ runId });
        const saved = await f.runStore.loadRun(runId);
        assert.deepEqual(saved, result.run);
        assert.equal(
          saved.pause.reason,
          kind === "pause_requested" ? "operator_paused" : "operator_canceled",
        );
        const diagnosis = saved.pause.operatorResume.pause;
        assert.equal(diagnosis.reason, "init_inspection_failed");
        assert.deepEqual(diagnosis.inspectionFailure, {
          phase: checkpoint === "before-turn" ? "recovery" : "preparation",
          constraint: "inspection_unavailable",
        });
        assert.equal(saved.stopRequest.reconciledRevision, saved.revision);
        assert.equal(saved.activeTurn, null);
        assert.equal(saved.pipelineState.pendingTurn, null);
        assert.equal(
          saved.pipelineState.sequence,
          rejected.pipelineState.sequence,
        );
        assert.equal(
          saved.pipelineState.revisionRounds,
          rejected.pipelineState.revisionRounds,
        );
        assert.equal(await f.runStore.runLeaseOwnerIsLive(runId), false);
        assert.equal(
          await f.runStore.worktreeLeaseOwner(f.projectPath, runId),
          null,
        );
        assert.equal(f.calls.length, 0);
        assert.equal(saved.pipelineState.publication, null);
        if (kind === "pause_requested") {
          const restored = (await f.runner.resume({ runId })).run;
          assert.deepEqual(restored.pause, diagnosis);
          assert.equal(
            restored.pipelineState.sequence,
            saved.pipelineState.sequence,
          );
          assert.equal(f.calls.length, 0);
        }
      });
});

test("a recovery inspection stop acquires canonical ownership before stop settlement", async (t) => {
  let f;
  let runId;
  let armed = false;
  let reconciliations = 0;
  f = await fixture(t, "external", "independent", {
    async beforeInspect() {
      if (!armed) return;
      armed = false;
      const current = await f.runStore.loadRun(runId);
      await f.runner.requestOperatorStop({
        runId,
        kind: "pause_requested",
        expectedRevision: current.revision,
        idempotencyKey: "recovery-inspection-stop",
      });
      throw capacityFailure();
    },
    async onActivity(activity) {
      if (activity.phase !== "stop" || activity.kind !== "reconciled") return;
      reconciliations++;
      assert.equal(await f.runStore.runLeaseOwnerIsLive(runId), true);
      assert.equal(
        await f.runStore.worktreeLeaseOwner(f.projectPath, runId),
        runId,
      );
    },
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  runId = run.runId;
  armed = true;
  const stopped = (await f.runner.resume({ runId })).run;
  assert.ok(reconciliations > 0);
  assert.equal(stopped.pause.reason, "operator_paused");
  assert.deepEqual(stopped.pause.operatorResume.pause.inspectionFailure, {
    phase: "recovery",
    constraint: "evidence_capacity",
  });
  assert.notEqual(stopped.stopRequest.reconciledRevision, null);
  assert.equal(await f.runStore.runLeaseOwnerIsLive(runId), false);
  assert.equal(await f.runStore.worktreeLeaseOwner(f.projectPath, runId), null);
  assert.equal(f.calls.length, 0);
  assert.equal(stopped.pipelineState.publication, null);
});

test("editor and adapter inspection failures settle their registered preparation checkpoints", async (t) => {
  for (const checkpoint of [
    "prepare-edit",
    "editor-close",
    "adapter-preparation",
    "adapter-verification",
  ])
    await t.test(checkpoint, async (t) => {
      let f;
      let runId;
      let armed = true;
      const unavailable = () =>
        Object.assign(new Error("Private rejected evidence"), {
          code: "EMFILE",
        });
      const providerCalls = checkpoint === "adapter-verification" ? 1 : 0;
      f = await fixture(t, "external", "independent", {
        clarificationHooks: ["prepare-edit", "editor-close"].includes(
          checkpoint,
        )
          ? {
              async [checkpoint === "prepare-edit"
                ? "prepareEdit"
                : "openEditor"]() {
                throw new ClarificationError("Private rejected evidence", {
                  code: "ERR_CLARIFICATION_READ",
                  cause: unavailable(),
                });
              },
            }
          : {},
        async afterSnapshot() {
          if (
            !runId ||
            !armed ||
            !checkpoint.startsWith("adapter-") ||
            f.calls.length !== providerCalls
          )
            return;
          const current = await f.runStore.loadRun(runId);
          if (current.activeTurn === null) return;
          armed = false;
          throw new WorkspaceSafetyError("Private rejected evidence", {
            code: "ERR_WORKSPACE_INSPECTION",
            cause: unavailable(),
          });
        },
      });
      const inspection = await f.workspace.inspect({
        workspacePath: f.projectPath,
        stateRoot: f.runStore.rootPath,
      });
      const before = await f.workspace.snapshot({ inspection });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
        proactiveClarification: ["prepare-edit", "editor-close"].includes(
          checkpoint,
        ),
      });
      runId = run.runId;
      await f.runner.resume({ runId });
      const phase =
        checkpoint === "adapter-verification" ? "post-turn" : "preparation";
      const { saved, status } = await assertInspectionStop(
        f,
        runId,
        phase,
        "inspection_unavailable",
      );
      assert.deepEqual(status.pause.nextActions, [
        { type: "resume", action: null },
      ]);
      assert.equal(
        saved.pipelineState.pendingEdit === null,
        checkpoint !== "editor-close",
      );
      assert.equal(saved.pipelineState.publication, null);
      assert.equal(saved.pipelineState.revisionRounds, 0);
      assert.equal(saved.pipelineState.clarificationRounds, 0);
      assert.equal(f.calls.length, providerCalls);
      f.workspace.assertUnchanged({
        before,
        after: await f.workspace.snapshot({ inspection }),
      });
    });
});

test("an oversized initial transcript pauses without a provider or editor authorization", async (t) => {
  const f = await fixture(t, "external", "independent");
  const transcriptPath = join(f.taskPath, "clarifications.md");
  await fs.writeFile(transcriptPath, Buffer.alloc(1024 * 1024 + 1));
  const result = await f.start();
  const { saved, status } = await assertInspectionStop(
    f,
    result.run.runId,
    "preparation",
    "evidence_capacity",
  );
  assert.deepEqual(status.pause.nextActions, []);
  assert.equal(saved.pipelineState.inspection, null);
  assert.equal(saved.pipelineState.pendingEdit, null);
  assert.equal(saved.pipelineState.publication, null);
  assert.equal(saved.observations, null);
  assert.equal(f.calls.length, 0);
  assert.equal((await fs.stat(transcriptPath)).size, 1024 * 1024 + 1);
});

test("configuration file constraints during additive reinspection persist without accepting partial evidence", async (t) => {
  for (const shape of ["oversized", "directory"])
    await t.test(shape, async (t) => {
      const f = await fixture(t, "external", "independent");
      const first = await f.start({
        proactiveClarification: true,
        settingOverrides: { placement: null },
      });
      const originalInspection = first.run.pipelineState.inspection;
      const rootPath = join(f.root, "selected-infrastructure");
      await fs.mkdir(rootPath);
      const configurationPath = join(rootPath, "agent-runner.json");
      if (shape === "directory") await fs.mkdir(configurationPath);
      else await fs.writeFile(configurationPath, Buffer.alloc(1024 * 1024 + 1));
      await fs.appendFile(
        first.run.pipelineState.pendingEdit.transcriptPath,
        `\nplacement: external\nconfigurationPath: ${configurationPath}\n`,
      );
      await f.runner.resume({ runId: first.run.runId });
      const { saved, status } = await assertInspectionStop(
        f,
        first.run.runId,
        "reinspection",
        shape === "oversized" ? "evidence_capacity" : "unsafe_path",
      );
      assert.deepEqual(status.pause.nextActions, []);
      assert.deepEqual(saved.pipelineState.inspection, originalInspection);
      assert.equal(saved.pipelineState.reinspectionRequired, true);
      assert.equal(saved.pipelineState.selection, null);
      assert.equal(saved.pipelineState.publication, null);
      assert.equal(saved.pipelineState.pendingEdit, null);
      assert.equal(saved.pipelineState.clarificationRounds, 0);
      assert.equal(f.calls.length, 0);
    });
});

test("a selected integrated configuration vanishing after discovery leaves a non-resumable diagnosis", async (t) => {
  let f;
  let selectedPath;
  let armed = false;
  let disappeared = false;
  f = await fixture(t, "integrated", "independent", {
    async afterInspectPath(request, inspected) {
      if (
        !armed ||
        request.path !== selectedPath ||
        request.projectPath !== dirname(selectedPath)
      )
        return;
      assert.equal(inspected.exists, true);
      armed = false;
      disappeared = true;
      await fs.rm(selectedPath);
    },
  });
  selectedPath = join(f.projectPath, "configuration", "selected.json");
  await fs.mkdir(dirname(selectedPath));
  await fs.writeFile(selectedPath, '{"schemaVersion":1}\n');
  await fs.writeFile(join(f.projectPath, ".gitignore"), "/configuration/\n");
  const first = (await f.start({ proactiveClarification: true })).run;
  const previousInspection = first.pipelineState.inspection;
  await fs.appendFile(
    first.pipelineState.pendingEdit.transcriptPath,
    `\nplacement: integrated\nconfigurationPath: ${selectedPath}\n`,
  );
  armed = true;
  await f.runner.resume({ runId: first.runId });
  const { saved, status } = await assertInspectionStop(
    f,
    first.runId,
    "reinspection",
    "workspace_changed",
  );
  assert.equal(disappeared, true);
  assert.deepEqual(status.pause.nextActions, []);
  assert.deepEqual(saved.pipelineState.inspection, previousInspection);
  assert.equal(saved.pipelineState.reinspectionRequired, true);
  assert.equal(saved.pipelineState.publication, null);
  assert.equal(saved.pipelineState.primaryApproval, null);
  assert.equal(saved.pipelineState.reviewApproval, null);
  assert.equal(f.calls.length, 0);
  await assert.rejects(f.runner.resume({ runId: first.runId }), {
    code: "ERR_INAPPLICABLE_RESUME_ACTION",
  });
});

test("pre-append read rejection is diagnosed and resumes the same question or decision", async (t) => {
  for (const kind of ["questions", "decision"])
    await t.test(kind, async (t) => {
      const service = createClarificationService({ interactive: false });
      const method =
        kind === "questions" ? "appendQuestionRound" : "appendProductDecision";
      let requested = false;
      let appendCalls = 0;
      const f = await fixture(t, "external", "independent", {
        transformResult(result) {
          if (
            requested ||
            result.status !== (kind === "questions" ? "READY" : "PROPOSAL")
          )
            return result;
          requested = true;
          return kind === "questions"
            ? {
                status: "QUESTIONS",
                questions: [
                  {
                    question: "Which checks define acceptance?",
                    whyItMatters: "The setup must preserve the agreed checks.",
                  },
                ],
                reason: "",
              }
            : {
                status: "PRODUCT_DECISION_REQUIRED",
                ...materialDecision,
                summary: "",
                checks: [],
                resources: [],
              };
        },
        clarificationService: service,
        clarificationHooks: {
          async [method](request) {
            appendCalls++;
            if (appendCalls === 1)
              throw new ClarificationError("Private rejected evidence", {
                code: "ERR_CLARIFICATION_READ",
                cause: Object.assign(new Error(), { code: "EMFILE" }),
              });
            return service[method](request);
          },
        },
      });
      const first = await f.start();
      const { saved, status } = await assertInspectionStop(
        f,
        first.run.runId,
        "preparation",
        "inspection_unavailable",
      );
      const transcriptPath = join(f.taskPath, "clarifications.md");
      const marker =
        kind === "questions" ? "## Round 1" : "## Product Decision 1";
      assert.equal(
        (await fs.readFile(transcriptPath, "utf8")).includes(marker),
        false,
      );
      assert.equal(
        hash(await fs.readFile(transcriptPath, "utf8")),
        saved.pipelineState.transcriptHash,
      );
      assert.equal(saved.pipelineState.transcriptAppendHash, null);
      assert.equal(saved.pipelineState.pendingEdit, null);
      assert.equal(saved.pipelineState.publication, null);
      assert.equal(saved.pause.inputRequest, undefined);
      assert.deepEqual(status.pause.nextActions, [
        { type: "resume", action: null },
      ]);
      const calls = f.calls.length;
      const waiting = (await f.runner.resume({ runId: saved.runId })).run;
      assert.equal(appendCalls, 2);
      assert.equal(f.calls.length, calls);
      assert.equal(
        waiting.pipelineState.pendingEdit.action,
        kind === "questions" ? "clarification-answers" : "product-decision",
      );
      assert.equal(
        waiting.pause.inputRequest.id,
        waiting.pipelineState.pendingEdit.id,
      );
      assert.equal(
        (await fs.readFile(transcriptPath, "utf8")).split(marker).length,
        2,
      );
      assert.equal(waiting.pipelineState.transcriptAppendHash, null);
      assert.equal(
        waiting.pipelineState.clarificationRounds,
        saved.pipelineState.clarificationRounds,
      );
      assert.equal(
        waiting.pipelineState.productDecisions,
        saved.pipelineState.productDecisions,
      );
      assert.equal(
        waiting.pipelineState.revisionRounds,
        saved.pipelineState.revisionRounds,
      );
      assert.deepEqual(
        waiting.pipelineState.inspection,
        saved.pipelineState.inspection,
      );
      assert.deepEqual(
        waiting.pipelineState.selection,
        saved.pipelineState.selection,
      );
      assert.equal(waiting.pipelineState.publication, null);
    });
});

test("transient proactive preparation retries authorization before any provider work", async (t) => {
  const service = createClarificationService({ interactive: false });
  let preparations = 0;
  let runId;
  let f;
  f = await fixture(t, "external", "independent", {
    clarificationService: service,
    clarificationHooks: {
      async prepareEdit(request) {
        preparations++;
        const before = await f.runStore.loadRun(runId);
        assert.equal(
          before.pipelineState.proactiveClarificationComplete,
          false,
        );
        assert.equal(before.pipelineState.pendingEdit, null);
        if (preparations === 1)
          throw new ClarificationError("Private rejected evidence", {
            code: "ERR_CLARIFICATION_READ",
            cause: Object.assign(new Error(), { code: "EMFILE" }),
          });
        const authorization = await service.prepareEdit(request);
        const after = await f.runStore.loadRun(runId);
        assert.equal(after.pipelineState.proactiveClarificationComplete, true);
        assert.equal(after.pipelineState.pendingEdit.id, authorization.id);
        assert.equal(after.pause.inputRequest.id, authorization.id);
        assert.equal(await f.runStore.runLeaseOwnerIsLive(runId), true);
        return authorization;
      },
    },
    async beforeRun() {
      assert.equal(preparations, 2);
      const current = await f.runStore.loadRun(runId);
      assert.equal(current.pipelineState.pendingEdit, null);
      assert.equal(current.pipelineState.proactiveClarificationComplete, true);
      return false;
    },
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
    proactiveClarification: true,
  });
  runId = run.runId;
  await f.runner.resume({ runId });
  const { saved } = await assertInspectionStop(
    f,
    runId,
    "preparation",
    "inspection_unavailable",
  );
  assert.equal(saved.pipelineState.proactiveClarificationComplete, false);
  assert.equal(saved.pipelineState.pendingEdit, null);
  assert.equal(f.calls.length, 0);
  const waiting = (await f.runner.resume({ runId })).run;
  assert.equal(preparations, 2);
  assert.equal(waiting.pause.reason, "proactive_clarification");
  assert.equal(
    waiting.pipelineState.pendingEdit.action,
    "proactive-clarification",
  );
  assert.equal(waiting.pipelineState.proactiveClarificationComplete, true);
  assert.equal(
    waiting.pipelineState.transcriptHash,
    saved.pipelineState.transcriptHash,
  );
  assert.equal(f.calls.length, 0);
  // An unchanged close consumes this authorization before normal provider work.
  const completed = (await f.runner.resume({ runId })).run;
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(preparations, 2);
  assert.equal(completed.pipelineState.pendingEdit, null);
  assert.equal(
    completed.pipelineState.clarificationHash,
    saved.pipelineState.transcriptHash,
  );
  assert.equal(completed.pipelineState.clarificationRounds, 0);
  assert.equal(completed.pipelineState.revisionRounds, 0);
  assert.ok(f.calls.length > 0);
});

test("initial task and context hashing failures pause before provider work and capture inputs once on resume", async (t) => {
  for (const rejectedInput of ["task.md", "context.md"])
    await t.test(rejectedInput, async (t) => {
      const service = createClarificationService({ interactive: false });
      const reads = { "task.md": 0, "context.md": 0 };
      let capturing = false;
      let rejected = false;
      let f;
      f = await fixture(t, "external", "independent", {
        clarificationService: service,
        clarificationHooks: {
          async ensureTranscript(request) {
            const result = await service.ensureTranscript(request);
            capturing = true;
            return result;
          },
        },
        async beforeReadFile({ path }) {
          if (!capturing) return;
          for (const input of Object.keys(reads)) {
            if (path !== join(f.taskPath, input)) continue;
            reads[input]++;
            if (!rejected && input === rejectedInput) {
              rejected = true;
              throw new WorkspaceSafetyError("Private rejected evidence", {
                code: "ERR_WORKSPACE_INSPECTION",
                cause: Object.assign(new Error(), { code: "EMFILE" }),
              });
            }
          }
        },
        async beforeRun() {
          // One initial capture plus the separate first-turn input read.
          assert.deepEqual(reads, { "task.md": 2, "context.md": 2 });
          capturing = false;
          return false;
        },
      });
      await fs.writeFile(
        join(f.taskPath, "context.md"),
        "Preserve the agreed setup checks.\n",
      );
      const first = await f.start();
      const { saved } = await assertInspectionStop(
        f,
        first.run.runId,
        "preparation",
        "inspection_unavailable",
      );
      assert.equal(saved.pipelineState.transcriptHash, null);
      assert.equal(saved.pipelineState.inspection, null);
      assert.equal(saved.pipelineState.publication, null);
      assert.equal(saved.observations, null);
      assert.equal(f.calls.length, 0);
      reads["task.md"] = reads["context.md"] = 0;
      const completed = (await f.runner.resume({ runId: saved.runId })).run;
      assert.equal(completed.pipelineState.workflowState, "DONE");
      assert.equal(
        completed.hashes.task,
        hash(await fs.readFile(join(f.taskPath, "task.md"), "utf8")),
      );
      assert.equal(
        completed.hashes.context,
        hash(await fs.readFile(join(f.taskPath, "context.md"), "utf8")),
      );
    });
});

test("prepared configuration read failure preserves verified publication and resumes before guidance", async (t) => {
  let rejected = false;
  let runId;
  let f;
  f = await fixture(t, "external", "independent", {
    async beforeInspectPath({ path }) {
      if (!runId || rejected || path !== join(f.projectPath, ".git")) return;
      const current = await f.runStore.loadRun(runId);
      if (!current.pipelineState.publication?.prepared) return;
      rejected = true;
      throw new ConfigurationError("Private rejected evidence", {
        code: "ERR_PROJECT_CONFIGURATION_READ",
        cause: Object.assign(new Error(), { code: "EMFILE" }),
      });
    },
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  runId = run.runId;
  await f.runner.resume({ runId });
  const { saved, status } = await assertInspectionStop(
    f,
    runId,
    "preparation",
    "inspection_unavailable",
  );
  assert.equal(rejected, true);
  assert.equal(saved.pause.resumeState, "PROPOSAL_ACCEPTED");
  assert.equal(saved.pipelineState.publication.prepared, true);
  assert.equal(saved.pipelineState.publication.pending, null);
  assert.ok(saved.pipelineState.publication.receipts.length > 0);
  assert.equal(saved.pipelineState.guidanceIntent, null);
  assert.equal(saved.pipelineState.guidanceReceipt, null);
  assert.deepEqual(status.pause.nextActions, [
    { type: "resume", action: null },
  ]);
  const calls = f.calls.length;
  const completed = (await f.runner.resume({ runId })).run;
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.deepEqual(
    completed.pipelineState.publication,
    saved.pipelineState.publication,
  );
  assert.deepEqual(
    completed.pipelineState.selection,
    saved.pipelineState.selection,
  );
  assert.equal(
    completed.pipelineState.reviewApproval,
    saved.pipelineState.reviewApproval,
  );
  assert.equal(
    completed.pipelineState.revisionRounds,
    saved.pipelineState.revisionRounds,
  );
  assert.equal(f.calls.length, calls + 1);
  assert.match(f.calls.at(-1).prompt, /Distinct terminal confirmation:/u);
});

test("init resume settles only its saved guidance action before read-only inspection", async (t) => {
  for (const stage of [
    "completed receipt",
    "unpublished first intent",
    "accepted pause with an unpublished first intent",
  ]) {
    await t.test(stage, async (t) => {
      const completed = stage === "completed receipt";
      const stopping = stage.startsWith("accepted pause");
      const actions = await managedFixture(t, {
        actionsPath: "ordinary-actions",
        tools: "ordinary",
      });
      const reads = [];
      const f = await fixture(t, "external", "lazy", {
        guidanceActions: {
          ...actions.store,
          async read(identity, options) {
            if (options?.retireUnpublished) {
              assert.equal(
                await f.runStore.runLeaseOwnerIsLive(run.runId),
                true,
              );
              assert.equal(
                await f.runStore.worktreeLeaseOwner(f.projectPath, run.runId),
                run.runId,
              );
            }
            reads.push({ identity, options });
            return actions.store.read(identity, options);
          },
        },
      });
      const interrupted = refusal(
        "Guidance action acknowledgement interrupted",
      );
      actions.fs.fault(
        (entry) =>
          at("replace", "action.json")(entry) &&
          (!completed ||
            JSON.parse(actions.fs.text(entry.destination)).status ===
              "completed"),
        interrupted,
        { when: completed ? "after" : "before" },
      );
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
      });
      await assert.rejects(f.runner.resume({ runId: run.runId }), {
        cause: interrupted,
      });
      const saved = await f.runStore.loadRun(run.runId);
      assert.equal(saved.pipelineState.guidanceReceipt, null);
      const intent = saved.pipelineState.guidanceIntent;
      assert.ok(intent);
      const identity = {
        key: intent.idempotencyKey,
        tool: "guidance_update",
        arguments: {
          projectPath: f.projectPath,
          projectConfigurationPath: intent.projectConfigurationPath,
          localContentHash: intent.localContentHash,
          expectedHash: intent.expectedHash,
        },
      };
      const replacement = actions.fs.log.findLast(at("replace", "action.json"));
      const target = replacement.destination;
      const reservation = join(dirname(target), RESERVATION);
      const reserved = actions.fs.identity(reservation);
      assert.ok(reserved);

      const setup = createSetupRuntime({
        run: saved,
        runStore: f.runStore,
      });
      const from = actions.fs.log.length;
      await assert.rejects(initPipeline.inspectWorkspace(saved, setup), {
        code: "ERR_MCP_ACTION_IN_PROGRESS",
      });
      assert.deepEqual(reads.at(-1), { identity, options: undefined });
      assertObservationalStorageTrace(actions.fs.log.slice(from));
      assert.equal(actions.fs.identity(reservation), reserved);
      let before;
      if (completed) {
        before = await fs.stat(intent.path);
      } else {
        await assert.rejects(fs.stat(intent.path), { code: "ENOENT" });
        assert.equal(
          await actions.store.read(identity, { settlePending: true }),
          null,
        );
        assert.equal(actions.fs.identity(reservation), reserved);
        assert.equal(actions.fs.identity(target), undefined);
      }

      if (stopping) {
        await f.runner.requestOperatorStop({
          runId: run.runId,
          kind: "pause_requested",
          expectedRevision: saved.revision,
          idempotencyKey: "pending-guidance-stop",
          timing: "immediate",
        });
        const pending = await f.runStore.loadRun(run.runId);
        assert.equal(pending.stopRequest.reconciledRevision, null);
      }

      f.restart();
      reads.length = 0;
      const resumedFrom = actions.fs.log.length;
      const providerTurns = f.calls.length;
      const resumed = (await f.runner.resume({ runId: run.runId })).run;
      assert.deepEqual(reads[0], {
        identity,
        options: { settlePending: true, retireUnpublished: true },
      });
      if (stopping) {
        assert.equal(resumed.pause.reason, "operator_paused");
        assert.notEqual(resumed.stopRequest.reconciledRevision, null);
        assert.equal(resumed.pipelineState.guidanceReceipt, null);
        assert.deepEqual(resumed.pipelineState.guidanceIntent, intent);
        assert.equal(f.calls.length, providerTurns);
        assert.equal(actions.fs.identity(reservation), undefined);
        assert.equal(await actions.store.read(identity), null);
        await assert.rejects(fs.stat(intent.path), { code: "ENOENT" });
        assert.ok(
          !actions.fs.log.slice(resumedFrom).some(at("replace", "action.json")),
        );
        return;
      }

      assert.equal(resumed.pipelineState.workflowState, "DONE");
      const settled = await actions.store.read(identity);
      assert.equal(settled.status, "completed");
      assert.deepEqual(
        resumed.pipelineState.guidanceReceipt.receipt,
        settled.result,
      );
      assert.equal(await fs.readFile(intent.path, "utf8"), intent.localContent);
      const log = actions.fs.log.slice(resumedFrom);
      const retired = log.findIndex(at("remove", RESERVATION));
      const replaced = log.findIndex(at("replace", "action.json"));
      assert.ok(retired >= 0);
      if (completed) {
        assert.equal(replaced, -1);
        assert.equal((await fs.stat(intent.path)).ino, before.ino);
      } else {
        assert.ok(replaced > retired);
        assert.equal(log[replaced].guarded, false);
      }
      assert.equal(actions.fs.identity(reservation), undefined);
    });
  }
});

test("foreground init diagnoses pre-dispatch validation while both execution owners remain held", async (t) => {
  let armed = false;
  let rejected = false;
  let runId;
  let leasePath;
  let diagnoses = 0;
  let f;
  f = await fixture(t, "external", "independent", {
    async afterWorktreeLease(ownership) {
      runId = ownership.runId;
      leasePath = ownership.path;
      if (!rejected) armed = true;
    },
    async beforeInspect() {
      if (!armed) return;
      armed = false;
      rejected = true;
      throw new WorkspaceSafetyError("Private rejected evidence", {
        code: "ERR_WORKSPACE_INSPECTION",
        cause: Object.assign(new Error(), { code: "EMFILE" }),
      });
    },
    async onActivity(activity) {
      if (activity.phase !== "inspection" || activity.kind !== "blocked")
        return;
      diagnoses++;
      assert.equal(await f.runStore.runLeaseOwnerIsLive(activity.runId), true);
      assert.equal(
        await f.runStore.worktreeLeaseOwner(leasePath, activity.runId),
        activity.runId,
      );
      assert.equal(
        (await f.runStore.loadRun(activity.runId)).pause.reason,
        "init_inspection_failed",
      );
    },
  });
  const first = await f.start();
  assert.equal(first.run.runId, runId);
  assert.equal(diagnoses, 1);
  const { saved } = await assertInspectionStop(
    f,
    runId,
    "preparation",
    "inspection_unavailable",
  );
  assert.equal(saved.pipelineState.transcriptHash, null);
  assert.equal(saved.pipelineState.sequence, 0);
  assert.equal(saved.pipelineState.inspection, null);
  assert.equal(saved.pipelineState.publication, null);
  assert.equal(saved.observations, null);
  assert.equal(f.calls.length, 0);
  assert.equal(await f.runStore.worktreeLeaseOwner(leasePath, runId), null);
  assert.equal(
    (await f.runner.resume({ runId })).run.pipelineState.workflowState,
    "DONE",
  );
  assert.equal(diagnoses, 1);
});

test("proposal policy source reads diagnose inspection without rejecting provider content", async (t) => {
  let f;
  let rejected = false;
  f = await fixture(t, "integrated", "independent", {
    async beforeReadFile({ path }) {
      if (
        !f ||
        rejected ||
        f.calls.length < 2 ||
        !path.endsWith("/agent-runner.json")
      )
        return;
      rejected = true;
      throw new WorkspaceSafetyError("Private rejected evidence", {
        code: "ERR_WORKSPACE_INSPECTION",
        cause: Object.assign(new Error(), { code: "EMFILE" }),
      });
    },
  });
  const first = await f.start();
  const { saved } = await assertInspectionStop(
    f,
    first.run.runId,
    "post-turn",
    "inspection_unavailable",
  );
  assert.equal(rejected, true);
  assert.equal(saved.pause.resumeState, "PROPOSE");
  assert.equal(saved.pipelineState.proposal, null);
  assert.equal(saved.pipelineState.reviewApproval, null);
  assert.equal(saved.pipelineState.publication, null);
  assert.equal(saved.pipelineState.revisionRounds, 0);
  const completed = (await f.runner.resume({ runId: saved.runId })).run;
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.revisionRounds, 0);
});

test("publication preparation read rejection retains approvals without reserving an effect", async (t) => {
  let f;
  let runId;
  let rejected = false;
  f = await fixture(t, "external", "independent", {
    async beforeInspectInfrastructure() {
      if (!runId || rejected) return;
      const { pipelineState: state } = await f.runStore.loadRun(runId);
      if (state.publication === null) return;
      assert.equal(state.publication.pending, null);
      assert.deepEqual(state.publication.receipts, []);
      rejected = true;
      throw new WorkspaceSafetyError("Private rejected evidence", {
        code: "ERR_WORKSPACE_INSPECTION",
        cause: Object.assign(new Error(), { code: "EMFILE" }),
      });
    },
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  runId = run.runId;
  await f.runner.resume({ runId });
  const { saved } = await assertInspectionStop(
    f,
    runId,
    "publication-preparation",
    "inspection_unavailable",
  );
  assert.equal(rejected, true);
  assert.equal(saved.pause.resumeState, "PROPOSAL_ACCEPTED");
  assert.equal(saved.pipelineState.publication.pending, null);
  assert.deepEqual(saved.pipelineState.publication.receipts, []);
  assert.notEqual(saved.pipelineState.reviewApproval, null);
  await assert.rejects(fs.lstat(saved.pipelineState.selection.rootPath), {
    code: "ENOENT",
  });
  const calls = f.calls.length;
  const completed = (await f.runner.resume({ runId })).run;
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(
    completed.pipelineState.reviewApproval,
    saved.pipelineState.reviewApproval,
  );
  assert.equal(f.calls.length, calls + 1);
});

test("input inspection rejection cannot acknowledge unapplied clarification input", async (t) => {
  for (const checkpoint of ["canonical", "source-proof", "clarification-read"])
    await t.test(checkpoint, async (t) => {
      let rejectOnLease = false;
      let armed = false;
      let writingAnswers = false;
      const service = createClarificationService({ interactive: false });
      const f = await fixture(t, "external", "independent", {
        clarificationService: service,
        clarificationHooks: {
          async writeEditAnswers(...args) {
            writingAnswers = true;
            try {
              return await service.writeEditAnswers(...args);
            } finally {
              writingAnswers = false;
            }
          },
        },
        async afterWorktreeLease() {
          armed = rejectOnLease;
        },
        async afterSnapshot() {
          if (!armed || checkpoint !== "source-proof") return;
          armed = false;
          throw new WorkspaceSafetyError("Private rejected evidence", {
            code: "ERR_WORKSPACE_INSPECTION",
            cause: Object.assign(new Error(), { code: "EMFILE" }),
          });
        },
        async beforeInspect() {
          if (!armed || checkpoint !== "canonical") return;
          armed = false;
          throw new WorkspaceSafetyError("Private rejected evidence", {
            code: "ERR_WORKSPACE_INSPECTION",
            cause: Object.assign(new Error(), { code: "EMFILE" }),
          });
        },
      });
      const waiting = (await f.start({ proactiveClarification: true })).run;
      const pending = waiting.pipelineState.pendingEdit;
      const before = await fs.readFile(pending.transcriptPath, "utf8");
      const input = {
        runId: waiting.runId,
        requestId: pending.id,
        expectedRevision: waiting.revision,
        answers: [],
      };
      const preview = await f.runner.previewInput(input);
      if (checkpoint === "clarification-read") {
        const nativeOpen = fs.open;
        const mocked = t.mock.method(fs, "open", async (path, ...args) => {
          if (writingAnswers && path === pending.transcriptPath)
            throw Object.assign(new Error("Private rejected evidence"), {
              code: "EMFILE",
            });
          return nativeOpen(path, ...args);
        });
        syncBuiltinESMExports();
        t.after(() => {
          mocked.mock.restore();
          syncBuiltinESMExports();
        });
      }
      rejectOnLease = true;
      await assert.rejects(
        f.runner.submitInput({ ...input, responseHash: preview.responseHash }),
        { code: "ERR_INIT_INSPECTION" },
      );
      const { saved } = await assertInspectionStop(
        f,
        waiting.runId,
        "preparation",
        "inspection_unavailable",
      );
      assert.equal(saved.pause.inputResponse, undefined);
      assert.deepEqual(saved.pipelineState.pendingEdit, pending);
      assert.equal(
        await f.runStore.worktreeLeaseOwner(f.projectPath, saved.runId),
        null,
      );
      assert.equal(await fs.readFile(pending.transcriptPath, "utf8"), before);
      assert.equal(f.calls.length, 0);
    });
});

test("normalized guidance inspection failure diagnoses prepared init without changing accepted receipts", async (t) => {
  let rejected = false;
  let directoryToReject;
  let verifyArmed = false;
  let runId;
  let f;
  f = await fixture(t, "integrated", "independent", {
    async beforeInspectControls({ paths }) {
      if (!runId || rejected || paths.length !== 1) return;
      const current = await f.runStore.loadRun(runId);
      const state = current.pipelineState;
      if (
        !state.publication?.prepared ||
        state.guidanceIntent !== null ||
        !state.proposal.resources.some(
          ({ kind, path }) => kind === "guidance" && path === paths[0],
        )
      )
        return;
      directoryToReject = state.selection.rootPath;
    },
  });
  const original = "Preserve the local validation policy.\n";
  const guidePath = join(
    f.projectPath,
    "LOCAL_ARTIFACTS",
    "agent-runner",
    "rules.md",
  );
  await fs.mkdir(dirname(guidePath), { recursive: true });
  await fs.writeFile(guidePath, original);
  const nativeOpen = fs.open;
  const nativeRealpath = fs.realpath;
  const mockedOpen = t.mock.method(fs, "open", async (path, ...args) => {
    const handle = await nativeOpen(path, ...args);
    if (
      directoryToReject &&
      typeof path === "string" &&
      path.endsWith("/rules.md")
    )
      verifyArmed = true;
    return handle;
  });
  const mockedRealpath = t.mock.method(
    fs,
    "realpath",
    async (path, ...args) => {
      if (verifyArmed && !rejected && path === directoryToReject) {
        rejected = true;
        throw Object.assign(new Error("Private rejected evidence"), {
          code: "EMFILE",
        });
      }
      return nativeRealpath(path, ...args);
    },
  );
  syncBuiltinESMExports();
  t.after(() => {
    mockedOpen.mock.restore();
    mockedRealpath.mock.restore();
    syncBuiltinESMExports();
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  runId = run.runId;
  await f.runner.resume({ runId });
  const { saved, status } = await assertInspectionStop(
    f,
    runId,
    "preparation",
    "inspection_unavailable",
  );
  assert.equal(rejected, true);
  assert.equal(saved.pause.resumeState, "PROPOSAL_ACCEPTED");
  assert.equal(saved.pipelineState.publication.prepared, true);
  assert.equal(saved.pipelineState.publication.pending, null);
  assert.ok(saved.pipelineState.publication.receipts.length > 0);
  assert.equal(saved.pipelineState.guidanceIntent, null);
  assert.equal(saved.pipelineState.guidanceReceipt, null);
  const guide = saved.pipelineState.proposal.resources.find(
    ({ kind }) => kind === "guidance",
  );
  assert.equal(await fs.readFile(guide.path, "utf8"), original);
  assert.deepEqual(status.pause.nextActions, [
    { type: "resume", action: null },
  ]);
  const calls = f.calls.length;
  const completed = (await f.runner.resume({ runId })).run;
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.deepEqual(
    completed.pipelineState.publication,
    saved.pipelineState.publication,
  );
  assert.deepEqual(
    completed.pipelineState.inspection,
    saved.pipelineState.inspection,
  );
  assert.deepEqual(
    completed.pipelineState.selection,
    saved.pipelineState.selection,
  );
  assert.equal(
    completed.pipelineState.reviewApproval,
    saved.pipelineState.reviewApproval,
  );
  assert.equal(
    completed.pipelineState.revisionRounds,
    saved.pipelineState.revisionRounds,
  );
  assert.equal(f.calls.length, calls + 1);
  assert.match(f.calls.at(-1).prompt, /Distinct terminal confirmation:/u);
});
