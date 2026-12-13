import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import * as filesystem from "node:fs/promises";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import { CodexAdapterError } from "../src/agents/index.js";
import { parseRunnerConfiguration } from "../src/config/index.js";
import { main } from "../src/index.js";
import { createMcpControlPlane } from "../src/mcp/index.js";
import { createRunner } from "../src/runner/index.js";
import { createRunStore } from "../src/state/index.js";
import {
  createWorkspaceService,
  SNAPSHOT_RACE_CODE,
  WorkspaceSafetyError,
} from "../src/workspace/index.js";
import {
  READY,
  complete,
  finding,
  recheck,
} from "../pipelines/audit/test/support/index.js";

const execute = promisify(execFile);

test("public audit preserves confined reports and terminal provider diagnoses", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "audit-public-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const [git, mode, diagnosticClass] of [
    [false, "independent"],
    [true, "combined"],
    [false, "lazy", "isolation_workspace_policy"],
  ]) {
    await t.test(`${git ? "Git" : "directory"}: ${mode}`, async () => {
      const projectPath = join(root, `${git}-${mode}`);
      const taskPath = join(projectPath, "artifacts");
      await mkdir(taskPath, { recursive: true });
      await writeFile(join(projectPath, "source.txt"), "Original source\n");
      await writeFile(
        join(taskPath, "task.md"),
        "Audit the whole workspace.\n",
      );
      if (git) {
        await execute("git", ["init", "--quiet", projectPath]);
        await writeFile(join(projectPath, ".gitignore"), "artifacts/\n");
      }
      const projectConfigurationPath = join(projectPath, "project.json");
      if (diagnosticClass)
        await writeFile(projectConfigurationPath, '{"schemaVersion":1}\n');
      const calls = [];
      const probes = [];
      let rejectProviderCalls = false;
      const adapter = {
        async probe(request) {
          probes.push(request);
          assert.equal(rejectProviderCalls, false, "Unexpected provider probe");
          return {
            version: "fixture",
            readOnly: true,
            structuredOutput: true,
            declaredWorkspace: true,
            remoteWriteBlocked: true,
            nativeSessionContinuation: true,
            policyReceipt: {
              schemaVersion: 1,
              fingerprint: createHash("sha256")
                .update(JSON.stringify(request))
                .digest("hex"),
              supportedAccess: ["read-only"],
            },
          };
        },
        async run(request) {
          calls.push(request);
          assert.equal(rejectProviderCalls, false, "Unexpected provider turn");
          assert.equal(request.access, "read-only");
          if (diagnosticClass && calls.length === 2)
            throw new CodexAdapterError("PRIVATE_PROVIDER_MESSAGE", {
              code: "ERR_CODEX_ISOLATION",
              diagnosticClass,
              cause: new Error("PRIVATE_CAUSE"),
            });
          const evidence = JSON.parse(request.prompt.split("\n").at(-1));
          return {
            structured:
              calls.length === 1
                ? {
                    status: "READY",
                    inputs: {
                      scope: ["Whole workspace"],
                      references: [],
                      exclusions: [],
                      criteria: ["Established rules"],
                    },
                    questions: [],
                    reason: "",
                  }
                : {
                    status: "COMPLETE",
                    snapshotFingerprint: evidence.snapshotFingerprint,
                    candidates: [],
                    limitations: [],
                    hypotheses: [],
                    reportCorrections: [],
                  },
            sessionId:
              request.session?.mode === "continue"
                ? request.session.id
                : `child-${calls.length}`,
          };
        },
      };
      const stateRoot = join(root, `state-${git}-${mode}`);
      const runStore = createRunStore({ stateRoot });
      const activities = [];
      const publications = [];
      const workspace = createWorkspaceService();
      const createObserver = (store = runStore) =>
        createRunner({
          adapters: { codex: adapter },
          runStore: store,
          onActivity: (activity) => activities.push(activity),
          workspace: {
            ...workspace,
            reportArtifact: (...args) => {
              publications.push(args);
              return workspace.reportArtifact(...args);
            },
          },
          loadConfiguration: async () =>
            parseRunnerConfiguration(
              JSON.stringify({
                schemaVersion: 1,
                defaultBackend: "codex",
                pipelines: { audit: { mode } },
              }),
            ),
        });
      const runner = createObserver();
      if (diagnosticClass) {
        await assert.rejects(
          runner.run({
            pipelineId: "audit",
            projectPath,
            taskPath,
            projectConfigurationPath,
          }),
          { code: "ERR_CODEX_ISOLATION", diagnosticClass },
        );
        rejectProviderCalls = true;
        const probeCount = probes.length;
        const runId = activities[0].runId;
        const observationStore = createRunStore({ stateRoot });
        const reconstructed = createObserver(observationStore);
        const failed = (await reconstructed.status(runId)).run;
        assert.equal(failed.pipelineState.workflowState, "FAILED");
        assert.equal(failed.pause.diagnosticClass, diagnosticClass);
        assert.equal(failed.pipelineState.history[0].outcome, "interrupted");
        const publicationCount = publications.length;
        const control = createMcpControlPlane({
          runner: reconstructed,
          runStore: observationStore,
        });
        const status = await control.runStatus({ runId });
        assert.deepEqual(status.pause.evidence, [
          `Adapter diagnostic: ${diagnosticClass}.`,
        ]);
        assert.match(
          status.pause.explanation,
          /could not enforce the declared workspace policy/u,
        );
        assert.deepEqual(status.pause.nextActions, []);
        assert.equal(status.pause.resumeState, null);
        const notifications = [];
        const waited = await control.runWait(
          { runId, cursor: 0, timeoutMs: 0, progress: true },
          {
            progressToken: "audit-observer",
            notify: (notification) => notifications.push(notification),
          },
        );
        assert.equal(waited.status, "FAILED");
        assert.equal(waited.timedOut, false);
        assert.deepEqual(waited.pause, status.pause);
        const page = await control.runActivity({
          runId,
          cursor: 0,
          limit: 100,
        });
        const terminalActivity = page.activities.find(
          ({ actor, phase, kind }) =>
            actor === "runner" && phase === "audit" && kind === "failed",
        );
        assert.equal(
          terminalActivity.message,
          `Audit failed: ERR_CODEX_ISOLATION (${diagnosticClass}).`,
        );
        assert.ok(
          activities.some(
            ({ message }) => message === terminalActivity.message,
          ),
        );
        assert.ok(
          notifications.some(({ params }) =>
            params.message.includes(terminalActivity.message),
          ),
        );
        let output = "";
        assert.equal(
          await main(["status", "--run", runId], {
            runner: reconstructed,
            stdout: {
              write: (value) => {
                output += value;
              },
            },
            stderr: { write: (value) => assert.fail(value) },
          }),
          0,
        );
        assert.ok(output.includes(status.pause.explanation));
        assert.ok(output.includes(status.pause.evidence[0]));
        const resumed = await reconstructed.resume({ runId, action: null });
        assert.deepEqual(resumed.run.pipelineState, failed.pipelineState);
        assert.deepEqual(resumed.run.pause, failed.pause);
        assert.equal(
          failed.projectConfigurationProtection.path,
          projectConfigurationPath,
        );
        for (const drift of ["changed", "missing"]) {
          if (drift === "changed")
            await writeFile(
              projectConfigurationPath,
              '{"schemaVersion":1,"defaultModel":"changed"}\n',
            );
          else await rm(projectConfigurationPath);
          const continued = await reconstructed.resume({ runId, action: null });
          assert.deepEqual(continued.run, failed);
          assert.deepEqual(
            (await control.runStatus({ runId })).pause,
            status.pause,
          );
        }
        assert.equal(calls.length, 2);
        assert.equal(probes.length, probeCount);
        assert.equal(publications.length, publicationCount);
        assert.deepEqual(
          (await reconstructed.status(runId)).run.pipelineState,
          failed.pipelineState,
        );
        assert.doesNotMatch(
          JSON.stringify({
            failed,
            status,
            waited,
            page,
            notifications,
            activities,
            output,
          }),
          /PRIVATE_/u,
        );
        assert.equal(
          await readFile(join(projectPath, "source.txt"), "utf8"),
          "Original source\n",
        );
        return;
      }
      const result = await runner.run({
        pipelineId: "audit",
        projectPath,
        taskPath,
      });
      assert.equal(result.run.pipelineState.workflowState, "DONE");
      assert.equal(calls.length, mode === "combined" ? 3 : 2);
      assert.deepEqual(result.run.workspace.policy.outputPaths, []);
      assert.equal(
        await readFile(join(projectPath, "source.txt"), "utf8"),
        "Original source\n",
      );
      assert.match(
        await readFile(join(taskPath, "audit.md"), "utf8"),
        /\*\*Status:\*\* Complete/u,
      );
      const control = createMcpControlPlane({ runner, runStore });
      const status = await control.runStatus({ runId: result.run.runId });
      assert.equal(status.auditReport.status, "complete");
      assert.equal(status.auditReport.path, join(taskPath, "audit.md"));
      assert.equal(status.auditReport.confirmedFindings, 0);
      assert.equal(status.planPath, null);
      let output = "";
      assert.equal(
        await main(["status", "--run", result.run.runId], {
          runner,
          stdout: {
            write: (value) => {
              output += value;
            },
          },
          stderr: { write: (value) => assert.fail(value) },
        }),
        0,
      );
      assert.ok(
        output.includes(
          `Audit report: ${join(taskPath, "audit.md")} (complete)`,
        ),
      );
      if (git) {
        assert.equal(
          (await execute("git", ["-C", projectPath, "status", "--porcelain"]))
            .stdout,
          "?? .gitignore\n?? source.txt\n",
        );
      }
    });
  }
});

test("audit snapshot races keep published evidence and bounded public dispositions", async (t) => {
  const refusal =
    "A workspace snapshot race prevented a valid snapshot; this audit cannot resume.";
  for (const race of ["control-directory", "capture-directory", "baseline"]) {
    await t.test(race, async (t) => {
      const root = await mkdtemp(join(tmpdir(), "audit-race-"));
      t.after(() => rm(root, { recursive: true, force: true }));
      const projectPath = join(root, "project");
      const taskPath = join(root, "task");
      const stateRoot = join(root, "state");
      const reportPath = join(taskPath, "audit.md");
      const projectConfigurationPath = join(projectPath, "project.json");
      const configuration = '{"schemaVersion":1}\n';
      await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
      await writeFile(projectConfigurationPath, configuration);
      await writeFile(join(projectPath, "source.txt"), "Unchanged\n");
      await writeFile(join(taskPath, "task.md"), "Inspect sources.\n");
      let inspections = 0;
      let armed = false;
      let fired = false;
      let laterInspections = 0;
      let blockInspection = false;
      let runId;
      let before;
      let report;
      const activities = [];
      const runStore = createRunStore({ stateRoot });
      async function transientEdit() {
        armed = false;
        fired = true;
        const path = join(taskPath, "transient");
        await writeFile(path, "");
        await rm(path);
        await filesystem.utimes(taskPath, 1, 1);
      }
      const workspace = createWorkspaceService({
        fileSystem: {
          ...filesystem,
          async readdir(path, options) {
            if (
              armed &&
              race !== "capture-directory" &&
              inspections === (race === "baseline" ? 2 : 1) &&
              (await filesystem.realpath(path)) === taskPath
            )
              await transientEdit();
            return filesystem.readdir(path, options);
          },
          async open(path, flags) {
            if (
              armed &&
              race === "capture-directory" &&
              path.endsWith("/task.md")
            )
              await transientEdit();
            return filesystem.open(path, flags);
          },
        },
      });
      const verifyFinding = race === "control-directory";
      const racedTurn = verifyFinding ? 4 : 2;
      let calls = 0;
      const adapter = {
        async probe(request) {
          return {
            version: "fixture",
            readOnly: true,
            structuredOutput: true,
            declaredWorkspace: true,
            remoteWriteBlocked: true,
            nativeSessionContinuation: true,
            policyReceipt: {
              schemaVersion: 1,
              fingerprint: createHash("sha256")
                .update(JSON.stringify(request))
                .digest("hex"),
              supportedAccess: ["read-only"],
            },
          };
        },
        async run(request) {
          assert.equal(request.access, "read-only");
          calls++;
          const evidence = JSON.parse(request.prompt.split("\n").at(-1));
          let structured;
          if (calls === 1) structured = READY;
          else if (verifyFinding && calls === 3) structured = recheck(request);
          else {
            structured = complete({
              snapshotFingerprint: evidence.snapshotFingerprint,
              candidates: verifyFinding && calls === 2 ? [finding()] : [],
            });
          }
          if (calls === racedTurn) {
            before = await runStore.loadRun(runId);
            report = await readFile(reportPath);
            armed = true;
            if (race === "capture-directory")
              throw new CodexAdapterError("Synthetic provider failure", {
                code: "ERR_CODEX_ISOLATION",
                diagnosticClass: "isolation_workspace_policy",
              });
          }
          return { structured, sessionId: `child-${calls}` };
        },
      };
      const open = (store) =>
        createRunner({
          adapters: { codex: adapter },
          runStore: store,
          onActivity(activity) {
            runId ??= activity.runId;
            activities.push(activity);
          },
          workspace: {
            ...workspace,
            async inspect(...args) {
              if (armed) inspections++;
              return workspace.inspect(...args);
            },
            async snapshot(...args) {
              if (blockInspection) {
                laterInspections++;
                throw new WorkspaceSafetyError("Synthetic inspection failure", {
                  code: "ERR_WORKSPACE_INSPECTION",
                });
              }
              return workspace.snapshot(...args);
            },
          },
          loadConfiguration: async () =>
            parseRunnerConfiguration(
              '{"schemaVersion":1,"defaultBackend":"codex"}',
            ),
        });
      const starting = open(runStore).run({
        pipelineId: "audit",
        projectPath,
        taskPath,
        projectConfigurationPath,
      });
      const baseline = race === "baseline";
      if (baseline) await starting;
      else await assert.rejects(starting, { code: SNAPSHOT_RACE_CODE });
      assert.equal(fired, true);
      assert.equal(calls, racedTurn);
      const cold = createRunStore({ stateRoot });
      const runner = open(cold);
      const control = createMcpControlPlane({ runner, runStore: cold });
      const saved = await cold.loadRun(runId);
      const diagnostic = {
        guard: baseline ? "audit-workflow" : "runner-adapter",
        checkpoint: baseline
          ? "audit-post-turn-baseline"
          : "adapter-after-read-only",
        workspaceGuard: baseline ? "control-directory" : race,
        scopes: ["task"],
        ...(baseline
          ? {}
          : { turnResult: verifyFinding ? "completed" : "failed" }),
      };
      assert.deepEqual(saved.pause, {
        reason: baseline ? "workspace_changed" : "internal_failure",
        ...(baseline ? { resumeState: "DISCOVER" } : {}),
        code: SNAPSHOT_RACE_CODE,
        auditSnapshotRace: diagnostic,
      });
      assert.equal(saved.activeTurn, null);
      assert.equal(saved.pipelineState.history.at(-1).outcome, "interrupted");
      assert.deepEqual(
        saved.pipelineState.acceptedBatches,
        before.pipelineState.acceptedBatches,
      );
      assert.equal(
        saved.pipelineState.acceptedBatches.length,
        verifyFinding ? 1 : 0,
      );
      assert.deepEqual(
        saved.pipelineState.publication,
        before.pipelineState.publication,
      );
      assert.deepEqual(saved.workspace, before.workspace);
      assert.deepEqual(saved.hashes, before.hashes);
      assert.deepEqual(await readFile(reportPath), report);
      const status = await control.runStatus({ runId });
      assert.deepEqual(status.pause.nextActions, []);
      assert.match(
        status.pause.explanation,
        /receipt and bindings are retained/u,
      );
      const waited = await control.runWait({ runId, cursor: 0, timeoutMs: 0 });
      assert.deepEqual(waited.pause, status.pause);
      let output = "";
      assert.equal(
        await main(["status", "--run", runId], {
          runner,
          stdout: {
            write: (value) => {
              output += value;
            },
          },
          stderr: { write: (value) => assert.fail(value) },
        }),
        0,
      );
      assert.ok(output.includes(status.pause.explanation));
      assert.ok(output.includes(status.pause.evidence[1]));
      if (!baseline) {
        const message = `Audit failed: ${SNAPSHOT_RACE_CODE} (guard runner-adapter, checkpoint adapter-after-read-only, workspace guard ${race}, scope task).`;
        assert.equal(saved.pipelineState.workflowState, "FAILED");
        assert.match(
          status.pause.explanation,
          verifyFinding
            ? /completed response was discarded/u
            : /turn ended without an accepted response/u,
        );
        assert.ok(activities.some((activity) => activity.message === message));
        const page = await control.runActivity({
          runId,
          cursor: 0,
          limit: 100,
        });
        assert.ok(
          page.activities.some((activity) => activity.message === message),
        );
        return;
      }

      async function refuse(checkpoint, key) {
        let error = "";
        assert.equal(
          await main(["resume", "--run", runId], {
            runner,
            stdout: { write: (value) => assert.fail(value) },
            stderr: {
              write: (value) => {
                error += value;
              },
            },
          }),
          1,
        );
        assert.equal(error, `${refusal}\n`);
        await assert.rejects(
          control.runResume({
            runId,
            action: null,
            expectedRevision: checkpoint.revision,
            idempotencyKey: key,
          }),
          { message: refusal },
        );
        const after = await cold.loadRun(runId);
        assert.equal(after.revision, checkpoint.revision);
        assert.deepEqual(after.stopRequest, checkpoint.stopRequest);
        assert.deepEqual(after.pause, checkpoint.pause);
      }
      await refuse(saved, "direct-clean");
      await writeFile(
        projectConfigurationPath,
        '{"schemaVersion":1,"defaultModel":"changed"}\n',
      );
      await refuse(saved, "direct-changed");
      const requestStop = (checkpoint, kind) =>
        runner.requestOperatorStop({
          runId,
          expectedRevision: checkpoint.revision,
          idempotencyKey: kind,
          kind,
        });
      async function stop(checkpoint, kind, reason) {
        const previousInspections = laterInspections;
        const receipt = await requestStop(checkpoint, kind);
        assert.equal(
          (await cold.loadRun(runId)).stopRequest.reconciledRevision,
          null,
        );
        await runner.resume({ runId, action: null });
        const stopped = await createRunStore({ stateRoot }).loadRun(runId);
        assert.equal(stopped.pause.reason, reason);
        assert.deepEqual(stopped.pause.operatorResume, {
          workflowState: "WAITING_FOR_USER",
          pause: saved.pause,
          activeTurn: null,
        });
        assert.equal(stopped.stopRequest.reconciledRevision, stopped.revision);
        if (blockInspection) assert.ok(laterInspections > previousInspections);
        assert.match(
          (await control.runStatus({ runId })).pause.evidence[0],
          /^Retained blocker:/u,
        );
        assert.deepEqual(await readFile(reportPath), report);
        assert.deepEqual(
          stopped.pipelineState.publication,
          before.pipelineState.publication,
        );
        return { stopped, receipt };
      }
      // The pause reconciles configuration drift (ERR_WORKSPACE_DRIFT) and the
      // cancel reconciles an injected inspection failure, both under the same
      // retained snapshot-race blocker.
      const { stopped: paused, receipt } = await stop(
        saved,
        "pause_requested",
        "operator_paused",
      );
      await writeFile(projectConfigurationPath, configuration);
      await refuse(paused, "retained-clean");
      await writeFile(
        projectConfigurationPath,
        '{"schemaVersion":1,"defaultModel":"changed"}\n',
      );
      await refuse(paused, "retained-changed");
      assert.deepEqual(await requestStop(saved, "pause_requested"), receipt);
      await writeFile(projectConfigurationPath, configuration);
      blockInspection = true;
      await stop(paused, "cancel_requested", "operator_canceled");
      assert.equal(calls, racedTurn);
    });
  }
});
