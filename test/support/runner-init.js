import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { promisify } from "node:util";

import {
  integratedFinalizationContent,
  integratedFinalizationPath,
  integratedIgnoreContent,
  integratedIgnorePaths,
  externalFinalizationContent,
  externalFinalizationPath,
} from "@agent-runner/init";
import { parseRunnerConfiguration } from "../../src/config/index.js";
import { createClarificationService } from "../../src/clarifications/index.js";
import { main } from "../../src/index.js";
import { createMcpControlPlane } from "../../src/mcp/index.js";
import { createRunner } from "../../src/runner/index.js";
import { createRunStore } from "../../src/state/index.js";
import { createWorkspaceService } from "../../src/workspace/index.js";
import { createGitService } from "../../src/git/index.js";

export const hash = (value) => createHash("sha256").update(value).digest("hex");
const execute = promisify(execFile);
export async function initFixture(
  t,
  placement,
  mode,
  {
    boundary = async () => {},
    beforeRun = async () => false,
    inactivityTimers,
    availabilityClock,
    availabilityWait,
    beforeFile = async () => {},
    afterFile = async () => {},
    beforeFinish = async () => {},
    beforeTransition = async () => {},
    beforeChild = async () => {},
    beforeInfrastructureRelease = async () => {},
    afterGuideReceipt = async () => {},
    guidanceActions,
    beforeProof = () => {},
    afterSnapshot = async () => {},
    beforeInspect = async () => {},
    beforeInspectControls = async () => {},
    beforeInspectPath = async () => {},
    afterInspectPath = async () => {},
    beforeInspectInfrastructure = async () => {},
    beforeReadFile = async () => {},
    afterWorktreeLease = async () => {},
    onActivity = async () => {},
    probeVersion = () => "fixture",
    terminalFinding = false,
    repairChecks = false,
    enclosingWorktree = false,
    transformResult = async (result) => result,
    clarificationHooks = {},
    clarificationService = createClarificationService({ interactive: false }),
    maxRevisionRounds = 20,
  } = {},
) {
  const root = await fs.mkdtemp(join(tmpdir(), "init-runtime-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const workspacePath = enclosingWorktree ? join(root, "workspace") : root;
  if (enclosingWorktree) {
    await fs.mkdir(workspacePath);
    await execute("git", ["init", "--quiet", workspacePath]);
  }
  const projectPath = join(workspacePath, "project");
  const taskPath = join(root, "task");
  await fs.mkdir(projectPath);
  await fs.mkdir(taskPath);
  if (placement === "integrated" && !enclosingWorktree)
    await execute("git", ["init", "--quiet", projectPath]);
  await fs.writeFile(
    join(projectPath, "AGENTS.md"),
    "Validate from the project root with node --test.\n",
  );
  await fs.writeFile(
    join(taskPath, "task.md"),
    "Prepare reviewed infrastructure.\n",
  );
  const workspace = createWorkspaceService();
  const controlledWorkspace = {
    ...workspace,
    async inspect(request, ...options) {
      await beforeInspect(request);
      return workspace.inspect(request, ...options);
    },
    async inspectControls(request, ...options) {
      await beforeInspectControls(request);
      return workspace.inspectControls(request, ...options);
    },
    async inspectPath(request) {
      await beforeInspectPath(request);
      const inspected = await workspace.inspectPath(request);
      await afterInspectPath(request, inspected);
      return inspected;
    },
    async readFile(request) {
      await beforeReadFile(request);
      return workspace.readFile(request);
    },
    async inspectInfrastructure(request) {
      await beforeInspectInfrastructure(request);
      return workspace.inspectInfrastructure(request);
    },
    snapshotProof(request) {
      beforeProof(request);
      return workspace.snapshotProof(request);
    },
    async snapshot(request) {
      const snapshot = await workspace.snapshot(request);
      await afterSnapshot(request, snapshot);
      return snapshot;
    },
    async publishInfrastructureFile(request) {
      await beforeFile(request);
      const result = await workspace.publishInfrastructureFile(request);
      await afterFile(request, result);
      return result;
    },
    publishInfrastructureDirectory: (request) =>
      workspace.publishInfrastructureDirectory({
        ...request,
        // The workspace suite owns the native no-clobber primitive; this isolated
        // lifecycle fixture supplies controlled directory publication without processes.
        publishDirectory: async ({
          sourceParent,
          sourceName,
          destinationParent,
          destinationName,
        }) =>
          fs.rename(
            `/proc/self/fd/${sourceParent}/${sourceName}`,
            `/proc/self/fd/${destinationParent}/${destinationName}`,
          ),
      }),
  };
  const calls = [];
  let sequence = 0;
  let findingReturned = false;
  let proposalHash;
  const adapter = {
    async probe(request) {
      const bindings = [];
      for (const path of request?.workspacePolicy?.infrastructurePaths ?? [])
        bindings.push(
          await workspace.inspectPath({ projectPath: dirname(path), path }),
        );
      return {
        version: probeVersion(),
        readOnly: true,
        structuredOutput: true,
        declaredWorkspace: true,
        remoteWriteBlocked: true,
        nativeSessionContinuation: true,
        nativeSessionFork: true,
        policyReceipt: {
          schemaVersion: 1,
          fingerprint: hash(JSON.stringify({ request, bindings })),
          supportedAccess: ["read-only"],
        },
      };
    },
    async run(request) {
      assert.equal(request.access, "read-only");
      calls.push(request);
      const reconstructed = await beforeRun(request);
      const objects = request.prompt
        .split("\n")
        .filter((line) => line.startsWith("{"))
        .map((line) => JSON.parse(line));
      const evidence = objects.find((value) => value.inspection);
      let structured;
      if (request.schema.properties.resources) {
        const state = {
          inspection: evidence.inspection,
          selection: evidence.selection,
          createdFinalizationPath: evidence.createdFinalizationPath,
        };
        const { rootPath, configurationPath, artifactPath } = state.selection;
        const checks = [
          repairChecks && findingReturned
            ? "node --test --test-reporter=spec"
            : "node --test",
        ];
        const finalizationPath =
          placement === "external"
            ? externalFinalizationPath(state)
            : integratedFinalizationPath(state, checks);
        let config;
        try {
          config = JSON.parse(await fs.readFile(configurationPath, "utf8"));
        } catch (error) {
          if (error.code !== "ENOENT") throw error;
          config = { schemaVersion: 1 };
        }
        config.artifactRoot = relative(rootPath, artifactPath);
        config.infrastructure = {
          schemaVersion: 1,
          placement,
          projectPath,
          rootPath,
        };
        config.pipelines ??= {};
        for (const id of ["plan-execution", "polishing"])
          config.pipelines[id] = {
            ...config.pipelines[id],
            finalization: relative(rootPath, finalizationPath),
          };
        const resource = (path, kind, content) => {
          const before = state.inspection.entries.find(
            (entry) => entry.path === path,
          );
          const beforeHash =
            before?.kind === "directory"
              ? hash(JSON.stringify({ kind: "directory" }))
              : (before?.hash ?? null);
          return {
            path,
            kind,
            content,
            beforeHash,
            action:
              beforeHash === null
                ? "create"
                : kind === "artifacts" || hash(content) === beforeHash
                  ? "reuse"
                  : "replace",
          };
        };
        const guidePath = join(artifactPath, "agent-runner", "rules.md");
        let guide = "Preserve useful local instructions.\n";
        try {
          guide = await fs.readFile(guidePath, "utf8");
        } catch (error) {
          if (error.code !== "ENOENT") throw error;
        }
        structured = {
          summary: "Prepare reviewed infrastructure.",
          checks,
          resources: [
            resource(
              configurationPath,
              "configuration",
              JSON.stringify(config),
            ),
            resource(artifactPath, "artifacts", ""),
            resource(
              finalizationPath,
              "finalization",
              placement === "external"
                ? externalFinalizationContent(state, checks)
                : integratedFinalizationContent(state, checks),
            ),
            resource(guidePath, "guidance", guide),
          ],
        };
        if (placement === "integrated") {
          let original = "";
          try {
            original = await fs.readFile(
              join(projectPath, ".gitignore"),
              "utf8",
            );
          } catch (error) {
            if (error.code !== "ENOENT") throw error;
          }
          structured.resources.push(
            resource(join(projectPath, ".gitignore"), "ignore", original),
          );
          const paths = integratedIgnorePaths({
            ...state,
            proposal: structured,
          });
          const needed = [];
          const git = createGitService();
          for (const path of paths) {
            const inspected = await git.inspectPath({ projectPath, path });
            if (
              !inspected.ignored &&
              !needed.some(
                (parent) => path === parent || path.startsWith(`${parent}/`),
              )
            )
              needed.push(path);
          }
          structured.resources[structured.resources.length - 1] = resource(
            join(projectPath, ".gitignore"),
            "ignore",
            integratedIgnoreContent(original, projectPath, needed),
          );
        }
        proposalHash = hash(JSON.stringify(structured));
      } else if (request.schema.properties.status.enum.includes("READY"))
        structured = { status: "READY", questions: [], reason: "" };
      else {
        const terminal = request.prompt.includes(
          "Distinct terminal confirmation:",
        );
        if (terminal) {
          await boundary("terminal", { projectPath, taskPath });
          assert.ok(
            await fs.readFile(
              join(
                objects[0].selection.artifactPath,
                "agent-runner",
                "rules.md",
              ),
              "utf8",
            ),
          );
        }
        const finding = terminal && terminalFinding && !findingReturned;
        if (finding) findingReturned = true;
        structured = {
          status: finding ? "FINDINGS" : "CLEAN",
          proposalHash:
            evidence?.proposalHash ?? objects[0]?.proposalHash ?? proposalHash,
          findings: finding
            ? ["Review the prepared working-directory instruction again."]
            : [],
        };
      }
      if (!request.schema.properties.status.enum.includes("READY"))
        structured = {
          status: "PROPOSAL",
          question: "",
          options: [],
          whyBlocked: "",
          evidence: [],
          ...structured,
        };
      structured = await transformResult(structured, request, evidence);
      await boundary("response", {
        request,
        structured,
        projectPath,
        taskPath,
      });
      return {
        structured,
        sessionId:
          !reconstructed && request.session?.mode === "continue"
            ? request.session.id
            : `child-${++sequence}`,
      };
    },
  };
  const store = createRunStore({ stateRoot: join(root, "state") });
  const infrastructureLeases = new WeakMap();
  const runStore = {
    ...store,
    async recordChildSession(...args) {
      await beforeChild();
      return store.recordChildSession(...args);
    },
    async transitionRun(lease, patch, options) {
      await beforeTransition(patch, options);
      return store.transitionRun(lease, patch, options);
    },
    async acquireWorktreeLease(path, runId) {
      const lease = await store.acquireWorktreeLease(path, runId);
      await afterWorktreeLease({ path, runId });
      return lease;
    },
    async acquireInfrastructureLease(path, runId) {
      const lease = await store.acquireInfrastructureLease(path, runId);
      const controlled = {
        runId,
        async release() {
          await beforeInfrastructureRelease();
          return lease.release();
        },
      };
      infrastructureLeases.set(controlled, lease);
      return controlled;
    },
    assertWorkspaceLease(lease, workspaceLease, path) {
      return store.assertWorkspaceLease(
        lease,
        infrastructureLeases.get(workspaceLease) ?? workspaceLease,
        path,
      );
    },
    async finishAgentTurn(lease, active) {
      await beforeFinish(active);
      return store.finishAgentTurn(lease, active);
    },
    readAction(input, options) {
      return input.tool === "guidance_update" && guidanceActions
        ? guidanceActions.read(input, options)
        : store.readAction(input, options);
    },
    async beginAction(input) {
      if (input.tool === "guidance_update" && guidanceActions)
        return guidanceActions.begin(input);
      const action = await store.beginAction(input);
      if (input.tool !== "guidance_update") return action;
      return {
        ...action,
        get record() {
          return action.record;
        },
        async complete(receipt) {
          const result = await action.complete(receipt);
          await afterGuideReceipt(receipt);
          return result;
        },
      };
    },
  };
  const initRunner = (service) =>
    createRunner({
      workspace: controlledWorkspace,
      runStore,
      onActivity,
      adapters: { codex: adapter },
      inactivityTimers,
      availabilityClock,
      availabilityWait,
      clarifications: { ...service, ...clarificationHooks },
      loadConfiguration: async () =>
        parseRunnerConfiguration(
          JSON.stringify({
            schemaVersion: 1,
            defaultBackend: "codex",
            pipelines: { init: { mode, placement, maxRevisionRounds } },
          }),
        ),
    });
  return {
    root,
    workspacePath,
    projectPath,
    taskPath,
    workspace,
    calls,
    runner: initRunner(clarificationService),
    // A cold process retains durable state but no in-memory authorizations.
    restart() {
      this.runner = initRunner(
        createClarificationService({ interactive: false }),
      );
    },
    runStore,
    start(extra = {}) {
      return this.runner.run({
        pipelineId: "init",
        projectPath,
        taskPath,
        ...extra,
      });
    },
  };
}

export const materialDecision = {
  question:
    "Should the setup retain the existing check or use the newly requested check?",
  options: ["Retain the existing check", "Use the newly requested check"],
  whyBlocked: "The task gives conflicting acceptance requirements.",
  evidence: [
    "The task requests a different check while the agreed requirements retain the existing check.",
  ],
};

export async function assertInspectionStop(f, runId, phase, constraint) {
  const saved = await f.runStore.loadRun(runId);
  assert.equal(saved.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(saved.pause.reason, "init_inspection_failed");
  assert.deepEqual(saved.pause.inspectionFailure, { phase, constraint });
  assert.equal(saved.activeTurn, null);
  assert.equal(saved.executionProcess, null);
  assert.equal(saved.pipelineState.pendingTurn, null);
  assert.equal(await f.runStore.runLeaseOwnerIsLive(runId), false);
  assert.equal(
    JSON.stringify(saved).includes("Private rejected evidence"),
    false,
  );
  const control = createMcpControlPlane({
    runner: f.runner,
    runStore: f.runStore,
  });
  const status = await control.runStatus({ runId });
  const waited = await control.runWait({ runId, cursor: 0, timeoutMs: 0 });
  assert.deepEqual(waited.pause, status.pause);
  assert.equal(status.status, "WAITING_FOR_USER");
  assert.ok(status.pause.explanation.includes(phase));
  let output = "";
  assert.equal(
    await main(["status", "--run", runId], {
      runner: f.runner,
      stdout: {
        write: (text) => {
          output += text;
        },
      },
      stderr: { write: assert.fail },
    }),
    0,
  );
  assert.ok(output.includes(status.pause.explanation));
  return { saved, status };
}
