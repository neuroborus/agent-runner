import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import {
  integratedFinalizationContent,
  integratedFinalizationPath,
  integratedIgnoreContent,
  integratedIgnorePaths,
  externalFinalizationContent,
  externalFinalizationPath,
  InitProposalError,
  initPipeline,
} from "@agent-runner/init";
import {
  ConfigurationError,
  parseRunnerConfiguration,
} from "../src/config/index.js";
import {
  AgentBoundaryError,
  CodexAdapterError,
  normalizeFailureRecord,
} from "../src/agents/index.js";
import {
  ClarificationError,
  createClarificationService,
} from "../src/clarifications/index.js";
import { main } from "../src/index.js";
import { createMcpControlPlane } from "../src/mcp/index.js";
import { createRunner } from "../src/runner/index.js";
import { createRunStore } from "../src/state/index.js";
import {
  createWorkspaceService,
  WorkspaceSafetyError,
} from "../src/workspace/index.js";
import { createGitService } from "../src/git/index.js";
import { createGuidanceService } from "../src/guidance/index.js";

const hash = (value) => createHash("sha256").update(value).digest("hex");
const execute = promisify(execFile);
async function fixture(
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
    async beginAction(input) {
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

test("init completes both placements in all modes, projects selectors and repeats without duplicate guidance", async (t) => {
  for (const placement of ["integrated", "external"])
    for (const mode of ["independent", "lazy", "combined"]) {
      await t.test(`${placement}/${mode}`, async (t) => {
        const f = await fixture(t, placement, mode);
        const context = "Preserve the existing project validation policy.\n";
        const clarifications = "# Clarifications\n\nUse the project root.\n";
        await fs.writeFile(join(f.taskPath, "context.md"), context);
        await fs.writeFile(
          join(f.taskPath, "clarifications.md"),
          clarifications,
        );
        const result = await f.start();
        assert.equal(
          result.run.pipelineState.workflowState,
          "DONE",
          JSON.stringify(result.run.pause),
        );
        const state = result.run.pipelineState;
        assert.equal(
          result.run.pipelineStateVersion,
          initPipeline.stateVersion,
        );
        assert.equal(state.inspection.schemaVersion, 2);
        assert.equal(state.publication.baseline.schemaVersion, 2);
        assert.deepEqual(
          (await f.runStore.loadRun(result.run.runId)).pipelineState
            .publication,
          state.publication,
        );
        assert.equal(state.completion.placement, placement);
        assert.equal(state.terminal.status, "CLEAN");
        assert.equal(
          f.calls.length,
          { independent: 4, lazy: 5, combined: 6 }[mode],
        );
        for (const request of f.calls)
          for (const prompt of [request.prompt, request.recoveryPrompt]) {
            const inputs = prompt
              .split("\n")
              .filter((line) => line.startsWith("{"))
              .map((line) => JSON.parse(line))
              .find((value) => Object.hasOwn(value, "task"));
            assert.deepEqual(inputs, {
              task: "Prepare reviewed infrastructure.\n",
              context,
              clarifications,
            });
          }
        assert.equal(
          result.run.sessionLineage.children.filter(
            ({ role }) => role === "reviewer",
          ).length > 0,
          mode !== "lazy",
        );
        const path = state.guidanceIntent.path;
        const guide = await fs.readFile(path, "utf8");
        assert.equal(guide.split("## Runner setup").length, 2);
        assert.ok(guide.includes("Preserve useful local instructions."));
        assert.ok(
          guide.includes(
            `Finalization: ${state.proposal.resources.find(({ kind }) => kind === "finalization").path}\n`,
          ),
        );
        if (placement === "external")
          assert.deepEqual(await fs.readdir(f.projectPath), ["AGENTS.md"]);
        const control = createMcpControlPlane({
          runner: f.runner,
          runStore: f.runStore,
        });
        const status = await control.runStatus({ runId: result.run.runId });
        assert.equal(
          status.setup.configurationPath,
          state.selection.configurationPath,
        );
        let output = "";
        assert.equal(
          await main(["status", "--run", result.run.runId], {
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
        assert.ok(output.includes(state.selection.configurationPath));
        // An explicit external selector reuses its bound root. Integrated reruns
        // retain conventional discovery and their existing selected procedure.
        // Publication replay is mode-independent; prove it once per placement.
        if (mode === "independent") {
          const repeated = await f.start({
            ...(placement === "external"
              ? { projectConfigurationPath: state.selection.configurationPath }
              : {}),
          });
          assert.equal(repeated.run.pipelineState.workflowState, "DONE");
          assert.equal(await fs.readFile(path, "utf8"), guide);
          assert.equal(
            repeated.run.pipelineState.guidanceReceipt.receipt.updated,
            false,
          );
          assert.ok(
            repeated.run.pipelineState.completion.resources.every(
              ({ status }) => status === "reused",
            ),
          );
          const guidance = await createGuidanceService({
            runStore: f.runStore,
            loadConfiguration: async () =>
              parseRunnerConfiguration('{"schemaVersion":1}'),
          }).read({
            projectPath: f.projectPath,
            projectConfigurationPath: state.selection.configurationPath,
          });
          assert.equal(guidance.localContent, guide);
          const consumer = await f.runner.create({
            pipelineId: "audit",
            projectPath: f.projectPath,
            taskPath: f.taskPath,
            projectConfigurationPath: state.selection.configurationPath,
          });
          assert.equal(
            consumer.run.projectConfigurationProtection.path,
            state.selection.configurationPath,
          );
        }
      });
    }
});

test("init publishes terminal adapter failures with exact retained bindings and no retry authority", async (t) => {
  for (const [placement, mode, phase, unknown, repaired] of [
    ["external", "independent", "clarify"],
    ["integrated", "lazy", "propose", true],
    ["external", "combined", "check-and-fix"],
    ["external", "lazy", "clean-confirm"],
    ["external", "independent", "review"],
    ["external", "combined", "propose", false, true],
    ["integrated", "independent", "confirm"],
  ]) {
    await t.test(`${placement}/${mode}/${phase}`, async (t) => {
      let before;
      let probeBlocked = false;
      const f = await fixture(t, placement, mode, {
        terminalFinding: repaired,
        probeVersion() {
          assert.equal(
            probeBlocked,
            false,
            "Terminal runs cannot probe a provider.",
          );
          return "fixture";
        },
        async beforeRun(request) {
          const current = await f.runStore.loadRun(runId);
          if (
            current.activeTurn.phase !== phase ||
            (repaired && current.pipelineState.createdFinalizationPath === null)
          )
            return false;
          if (phase === "clean-confirm") {
            assert.equal(await request.onFreshSession(), true);
            assert.equal(await request.onFreshSession(), false);
          }
          await request.onSessionCreated("failed-child");
          before = await f.runStore.loadRun(runId);
          throw unknown
            ? Object.assign(new Error("Private provider content"), {
                code: "private rejected code",
                diagnosticClass: "private_unregistered_class",
                payload: "Private provider content",
              })
            : new CodexAdapterError("Private provider content", {
                code: "ERR_CODEX_TURN_FAILED",
                diagnosticClass: "turn_bad_request",
              });
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
        sourceSession: { backend: "codex", id: "source-session" },
      });
      const runId = run.runId;
      const result = await f.runner.resume({ runId });
      const saved = await createRunStore({
        stateRoot: join(f.root, "state"),
      }).loadRun(runId);
      initPipeline.workflow.validateRun(saved);
      assert.deepEqual(saved.pipelineState, {
        ...before.pipelineState,
        workflowState: "FAILED",
        pendingTurn: null,
      });
      assert.deepEqual(saved.sessionLineage, before.sessionLineage);
      assert.deepEqual(saved.inactivityRecovery, before.inactivityRecovery);
      assert.equal(saved.pipelineState.revisionRounds, repaired ? 1 : 0);
      assert.deepEqual(saved.pipelineState, result.run.pipelineState);
      assert.equal(saved.activeTurn, null);
      assert.equal(saved.executionProcess, null);
      assert.equal(saved.executionResource, null);
      assert.equal(saved.preparation, null);
      assert.equal(await f.runStore.runLeaseOwnerIsLive(runId), false);
      assert.equal(
        await f.runStore.worktreeLeaseOwner(saved.workspace.leasePath, runId),
        null,
      );
      assert.equal(saved.pipelineState.completion, null);
      if (phase === "confirm") {
        assert.equal(saved.pipelineState.publication.prepared, true);
        assert.equal(saved.pipelineState.terminal.status, "PENDING");
        const guide = saved.pipelineState.guidanceIntent;
        assert.equal(
          hash(await fs.readFile(guide.path, "utf8")),
          guide.localContentHash,
        );
      } else assert.equal(saved.pipelineState.publication, null);
      if (repaired) assert.ok(saved.pipelineState.setupBaseline);
      const control = createMcpControlPlane({
        runner: f.runner,
        runStore: f.runStore,
      });
      const status = await control.runStatus({ runId });
      const waited = await control.runWait({
        runId,
        cursor: saved.revision,
        timeoutMs: 0,
      });
      assert.equal(status.status, "FAILED");
      assert.equal(waited.timedOut, false);
      assert.deepEqual(waited.pause, status.pause);
      assert.deepEqual(status.pause.nextActions, []);
      assert.equal(status.pause.resumeState, null);
      assert.deepEqual(
        status.pause.evidence,
        unknown ? [] : ["Adapter diagnostic: turn_bad_request."],
      );
      const activity = await control.runActivity({
        runId,
        cursor: before.revision,
        limit: 100,
      });
      assert.ok(activity.activities.some(({ kind }) => kind === "failed"));
      assert.doesNotMatch(
        JSON.stringify([saved, status, waited, activity]),
        /Private provider content|private_unregistered_class|private rejected code/u,
      );
      assert.equal((await f.runStore.loadRun(runId)).revision, saved.revision);
      const calls = f.calls.length;
      probeBlocked = true;
      assert.deepEqual(
        (await f.runner.resume({ runId })).run.pipelineState,
        saved.pipelineState,
      );
      assert.equal(f.calls.length, calls);
      // Reload validation owns registry membership and rejects misplaced fields.
      const lease = await f.runStore.acquireRunLease(runId);
      try {
        await assert.rejects(
          f.runStore.transitionRun(lease, {
            pause: { ...saved.pause, diagnosticClass: "unregistered_class" },
          }),
          /diagnosticClass/u,
        );
      } finally {
        await lease.release();
      }
    });
  }
});

async function observeInitDiagnosis(t, semantic) {
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const waiting = Promise.withResolvers();
  let runId;
  const f = await fixture(t, "external", "independent", {
    onActivity(activity) {
      if (activity.kind === "created") runId = activity.runId;
    },
    async beforeRun() {
      entered.resolve();
      await release.promise;
      if (semantic) return false;
      throw new CodexAdapterError("Private provider content", {
        code: "ERR_CODEX_TURN_FAILED",
        diagnosticClass: "turn_bad_request",
      });
    },
    transformResult(result) {
      return semantic ? null : result;
    },
  });
  let output = "";
  const foreground = main(
    ["run", "init", "--project", f.projectPath, "--task", f.taskPath],
    {
      runner: f.runner,
      stdout: {
        write(text) {
          output += text;
        },
      },
      stderr: { write: assert.fail },
    },
  );
  const abort = new AbortController();
  let held;
  try {
    await Promise.race([
      entered.promise,
      foreground.then(() => assert.fail("Provider was not invoked.")),
    ]);
    assert.ok(runId);
    const run = await f.runStore.loadRun(runId);
    const control = createMcpControlPlane({
      runner: f.runner,
      runStore: {
        ...f.runStore,
        waitForRunChange(...args) {
          waiting.resolve();
          return f.runStore.waitForRunChange(...args);
        },
      },
      launchRun: assert.fail,
    });
    held = control.runWait(
      { runId, cursor: run.revision, timeoutMs: 60_000 },
      { signal: abort.signal },
    );
    await Promise.race([
      waiting.promise,
      held.then(() => assert.fail("Wait ended before provider failure.")),
    ]);
    release.resolve();
    assert.equal(await foreground, semantic ? 2 : 1);
    const status = await control.runStatus({ runId });
    const observed = await held;
    const fresh = await control.runWait({
      runId,
      cursor: status.revision,
      timeoutMs: 0,
    });
    for (const value of [observed, fresh]) {
      assert.equal(value.status, semantic ? "WAITING_FOR_USER" : "FAILED");
      assert.equal(value.timedOut, false);
      assert.deepEqual(value.pause, status.pause);
    }
    assert.ok(output.includes(status.pause.explanation));
    if (semantic) {
      assert.equal(status.pause.correctiveFeedback.constraint, "result_shape");
      assert.equal(status.pause.code, "ERR_INIT_PROPOSAL");
    } else {
      assert.match(output, /ERR_CODEX_TURN_FAILED/u);
      assert.match(output, /Adapter diagnostic: turn_bad_request/u);
    }
    assert.doesNotMatch(output, /Private provider content/u);
    assert.equal(await f.runStore.runLeaseOwnerIsLive(runId), false);
  } finally {
    release.resolve();
    abort.abort();
    await Promise.allSettled([foreground, held]);
  }
}

test("foreground failure and already-held MCP wait observe the same durable init diagnosis", async (t) => {
  for (const semantic of [false, true])
    await t.test(semantic ? "semantic" : "provider", (t) =>
      observeInitDiagnosis(t, semantic),
    );
});

test("init keeps output, authentication and structured-result dispositions ahead of terminal failure", async (t) => {
  for (const reason of [
    "output_exhausted",
    "authentication_required",
    "invalid_result",
  ])
    await t.test(reason, async (t) => {
      let rejected = false;
      const f = await fixture(t, "external", "lazy", {
        beforeRun() {
          if (rejected) return false;
          rejected = true;
          if (reason === "invalid_result")
            throw new CodexAdapterError("Private provider content", {
              code: "ERR_CODEX_STRUCTURED_OUTPUT",
              failureClass: "structured-output",
            });
          throw new AgentBoundaryError(
            {},
            normalizeFailureRecord({
              failureClass: "adapter_failure",
              checkpoint: "turn",
              outcome: "rejected",
              effect: "none",
              retry: "terminal",
              disposition: reason,
            }),
          );
        },
      });
      const paused = (
        await f.start({
          sourceSession: { backend: "codex", id: "source-session" },
        })
      ).run;
      assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(paused.pause.reason, reason);
      assert.equal(paused.pipelineState.correctiveFeedback, null);
      assert.equal(paused.pipelineState.publication, null);
      assert.equal(paused.pipelineState.sequence, 1);
      assert.equal(paused.pipelineState.revisionRounds, 0);
      assert.equal(
        paused.pipelineState.sourceForks.length,
        reason === "invalid_result" ? 1 : 0,
      );
      assert.equal(
        (await f.runner.resume({ runId: paused.runId })).run.pipelineState
          .workflowState,
        "DONE",
      );
    });
});

test("init never acknowledges terminal settlement when retirement or persistence fails", async (t) => {
  for (const failure of [
    "callback",
    "retirement",
    "persistence",
    "publication",
  ])
    await t.test(failure, async (t) => {
      const privateFailure = Object.assign(
        new Error("Owned operation failed"),
        { code: "ERR_INIT_PROPOSAL" },
      );
      const f = await fixture(t, "external", "independent", {
        async beforeRun(request) {
          if (failure === "callback") {
            try {
              await request.onSessionCreated("failed-child");
            } catch {
              throw new CodexAdapterError("Private wrapped callback failure");
            }
          }
          throw new CodexAdapterError("Private provider content", {
            code: "ERR_CODEX_TURN_FAILED",
            diagnosticClass: "turn_bad_request",
          });
        },
        beforeFinish() {
          if (failure === "retirement") throw privateFailure;
        },
        beforeTransition(patch) {
          if (
            failure === "persistence" &&
            patch.pipelineState?.workflowState === "FAILED"
          )
            throw privateFailure;
        },
        beforeChild() {
          if (failure === "callback") throw privateFailure;
        },
        onActivity(activity) {
          if (failure === "publication" && activity.kind === "failed")
            throw privateFailure;
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
      });
      await assert.rejects(
        f.runner.resume({ runId: run.runId }),
        (error) => error === privateFailure,
      );
      const saved = await f.runStore.loadRun(run.runId);
      assert.equal(
        saved.pipelineState.workflowState,
        failure === "publication" ? "FAILED" : "CLARIFY",
      );
      assert.equal(
        saved.pause?.reason ?? null,
        failure === "publication" ? "internal_failure" : null,
      );
      if (failure !== "publication")
        assert.equal(saved.pipelineState.pendingTurn.phase, "CLARIFY");
    });
});

test("terminal refusal after availability backoff preserves accounting without another retry", async (t) => {
  let now = Date.now();
  let attempts = 0;
  let waits = 0;
  const f = await fixture(t, "external", "lazy", {
    availabilityClock: () => now,
    availabilityWait: async (duration) => {
      now += duration;
      waits++;
    },
    beforeRun() {
      attempts++;
      throw new CodexAdapterError(
        "Private provider content",
        attempts === 1
          ? {
              code: "ERR_CODEX_TURN_FAILED",
              diagnosticClass: "turn_server_overloaded",
              availabilityReason: "temporarily_overloaded",
              recoverable: true,
            }
          : {
              code: "ERR_CODEX_TURN_FAILED",
              diagnosticClass: "turn_bad_request",
            },
      );
    },
  });
  const run = (
    await f.start({
      sourceSession: { backend: "codex", id: "source-session" },
    })
  ).run;
  assert.equal(run.pipelineState.workflowState, "FAILED");
  assert.equal(run.pause.reason, "internal_failure");
  assert.equal(run.pause.diagnosticClass, "turn_bad_request");
  assert.equal(run.pipelineState.sourceForks.length, 1);
  assert.equal(run.pipelineState.sequence, 1);
  assert.equal(run.availabilityRetry.attempt, 1);
  assert.equal(attempts, 2);
  assert.equal(waits, 1);
  assert.deepEqual(initPipeline.projections.pause(run).nextActions, []);
});

function inactivityClock() {
  let fire;
  return {
    setTimeout(callback) {
      fire = callback;
      return callback;
    },
    clearTimeout(callback) {
      if (fire === callback) fire = undefined;
    },
    expire(request) {
      const result = new Promise((resolve, reject) => {
        request.signal.addEventListener(
          "abort",
          () => reject(request.signal.reason),
          { once: true },
        );
      });
      assert.equal(typeof fire, "function");
      fire();
      return result;
    },
  };
}

test("init settles successful reconstruction during proposal and terminal confirmation without reforking", async (t) => {
  for (const phase of ["proposal", "terminal"])
    for (const trigger of ["inactivity", "fresh-session"])
      await t.test(`${phase}/${trigger}`, async (t) => {
        const timers = inactivityClock();
        let f;
        let interrupted = false;
        let recovery;
        f = await fixture(t, "external", "combined", {
          inactivityTimers: timers,
          async beforeRun(request) {
            const selected =
              phase === "proposal"
                ? request.schema.properties.resources
                : request.prompt.includes("Distinct terminal confirmation:");
            if (!selected || recovery) return false;
            if (!interrupted) {
              interrupted = true;
              if (trigger === "inactivity") return timers.expire(request);
              assert.equal(await request.onFreshSession(), true);
              assert.equal(await request.onFreshSession(), false);
            } else assert.equal(request.session, undefined);
            recovery = (await f.runStore.loadRun(runId)).inactivityRecovery;
            return trigger === "fresh-session";
          },
        });
        const { run } = await f.runner.create({
          pipelineId: "init",
          projectPath: f.projectPath,
          taskPath: f.taskPath,
          sourceSession: { backend: "codex", id: "source-session" },
        });
        const runId = run.runId;
        const result = await f.runner.resume({ runId });
        assert.equal(result.run.pipelineState.workflowState, "DONE");
        assert.equal(recovery.attempt, 2);
        assert.equal(recovery.status, "reconstructing");
        assert.equal(result.run.inactivityRecovery, null);
        assert.equal(result.run.activeTurn, null);
        assert.equal(result.run.pipelineState.revisionRounds, 0);
        assert.equal(result.run.pipelineState.sourceForks.length, 6);
        assert.equal(
          f.calls.filter(({ session }) => session?.mode === "fork").length,
          6,
        );
        assert.equal(f.calls.length, trigger === "inactivity" ? 7 : 6);
      });
});

test("init persists reconstruction exhaustion after interruption and exposes a resumable CLI/MCP pause", async (t) => {
  for (const trigger of ["inactivity", "fresh-session"])
    await t.test(trigger, async (t) => {
      const timers = inactivityClock();
      let attempts = 0;
      let retirementInterrupted = false;
      const f = await fixture(t, "external", "lazy", {
        inactivityTimers: timers,
        beforeFinish(active) {
          if (
            active.phase === "propose" &&
            attempts === 2 &&
            !retirementInterrupted
          ) {
            retirementInterrupted = true;
            throw new Error("Interrupted reconstructed retirement");
          }
        },
        async beforeRun(request) {
          if (!request.schema.properties.resources || attempts > 1)
            return false;
          attempts++;
          if (trigger === "inactivity" && attempts === 1)
            return timers.expire(request);
          if (trigger === "fresh-session") {
            assert.equal(await request.onFreshSession(), true);
            attempts++;
          }
          throw new Error("Interrupted reconstructed proposal");
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
        sourceSession: { backend: "codex", id: "source-session" },
      });
      await assert.rejects(
        f.runner.resume({ runId: run.runId }),
        /Interrupted reconstructed retirement/u,
      );
      const saved = (await f.runner.status(run.runId)).run;
      assert.equal(saved.pause, null);
      assert.equal(saved.inactivityRecovery.attempt, 2);
      const calls = f.calls.length;
      const paused = (await f.runner.resume({ runId: run.runId })).run;
      assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
      assert.equal(paused.pause.reason, "provider_interrupted");
      assert.equal(paused.pause.resumeState, "PROPOSE");
      assert.deepEqual(paused.inactivityRecovery, saved.inactivityRecovery);
      assert.equal(paused.pipelineState.revisionRounds, 0);
      assert.deepEqual(
        paused.pipelineState.sourceForks,
        saved.pipelineState.sourceForks,
      );
      assert.equal(f.calls.length, calls);
      const control = createMcpControlPlane({
        runner: f.runner,
        runStore: f.runStore,
      });
      const status = await control.runStatus({ runId: run.runId });
      assert.deepEqual(status.pause.nextActions, [
        { type: "resume", action: null },
      ]);
      assert.equal(status.pause.resumeState, "PROPOSE");
      assert.equal(status.inactivityRecovery.attempt, 2);
      let output = "";
      assert.equal(
        await main(["status", "--run", run.runId], {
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
      assert.match(output, /provider_interrupted/u);
      assert.match(output, /attempt 2 of 2/u);
      const result = await f.runner.resume({ runId: run.runId });
      assert.equal(result.run.pipelineState.workflowState, "DONE");
      assert.equal(result.run.inactivityRecovery, null);
      assert.equal(result.run.pipelineState.revisionRounds, 0);
      assert.equal(
        f.calls.filter(({ session }) => session?.mode === "fork").length,
        1,
      );
    });
});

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

test("external setup reuses its held enclosing-worktree exclusion without changing target controls", async (t) => {
  const f = await fixture(t, "external", "lazy", { enclosingWorktree: true });
  const inspection = await f.workspace.inspect({
    workspacePath: f.projectPath,
    stateRoot: f.runStore.rootPath,
  });
  const before = await f.workspace.snapshot({ inspection });
  const result = await f.start();
  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.equal(result.run.workspace.leasePath, f.workspacePath);
  assert.equal(
    dirname(result.run.pipelineState.selection.rootPath),
    f.workspacePath,
  );
  f.workspace.assertUnchanged({
    before,
    after: await f.workspace.snapshot({ inspection }),
  });
});

test("invalid setup content retains corrective diagnosis before publication and on resume", async (t) => {
  for (const [placement, kind, content, proposalNumber, constraint, code] of [
    [
      "external",
      "guidance",
      "Unsafe control: \u0000\n",
      1,
      "guidance_encoding",
      "ERR_INVALID_GUIDANCE",
    ],
    [
      "external",
      "configuration",
      "{",
      1,
      "configuration_shape",
      "ERR_INVALID_CONFIGURATION",
    ],
    [
      "external",
      "configuration",
      '{"schemaVersion":2}',
      1,
      "configuration_version",
      "ERR_UNSUPPORTED_CONFIGURATION_VERSION",
    ],
    [
      "integrated",
      "finalization",
      "Omit the reviewed checks.\n",
      2,
      "finalization_procedure",
      "ERR_INIT_PROPOSAL",
    ],
  ])
    await t.test(`${placement}/${kind}`, async (t) => {
      let proposals = 0;
      let reconstructed = false;
      let feedbackRequests = 0;
      let expectedFeedback;
      const f = await fixture(t, placement, "combined", {
        async beforeRun(request) {
          if (
            !expectedFeedback ||
            !request.prompt.includes('"correctiveFeedback":{')
          )
            return false;
          feedbackRequests++;
          assert.ok(request.prompt.includes(JSON.stringify(expectedFeedback)));
          assert.ok(
            request.recoveryPrompt.includes(JSON.stringify(expectedFeedback)),
          );
          if (proposalNumber === 2 && !reconstructed) {
            reconstructed = true;
            assert.equal(await request.onFreshSession(), true);
            return true;
          }
          return false;
        },
        transformResult(result) {
          if (result.status === "PROPOSAL" && ++proposals === proposalNumber) {
            result.resources.find(
              (resource) => resource.kind === kind,
            ).content = content;
          }
          return result;
        },
      });
      const original = await fs.readdir(f.projectPath);
      const paused = await f.start();
      assert.equal(paused.run.pause.reason, "invalid_result");
      assert.equal(
        paused.run.pause.resumeState,
        proposalNumber === 1 ? "PROPOSE" : "CHECK_AND_FIX",
      );
      if (proposalNumber === 1)
        assert.equal(paused.run.pipelineState.proposal, null);
      else
        assert.notEqual(
          paused.run.pipelineState.proposal.resources.find(
            (resource) => resource.kind === kind,
          ).content,
          content,
        );
      assert.equal(paused.run.pipelineState.publication, null);
      const saved = await createRunStore({
        stateRoot: f.runStore.rootPath,
      }).loadRun(paused.run.runId);
      assert.deepEqual(
        saved.pipelineState.correctiveFeedback,
        paused.run.pipelineState.correctiveFeedback,
      );
      const feedback = saved.pipelineState.correctiveFeedback;
      assert.equal(feedback.constraint, constraint);
      assert.equal(feedback.code, code);
      assert.equal(feedback.reservation.phase, saved.pause.resumeState);
      assert.equal(feedback.reservation.id, saved.pipelineState.sequence);
      const control = createMcpControlPlane({
        runner: f.runner,
        runStore: f.runStore,
      });
      const status = await control.runStatus({ runId: saved.runId });
      expectedFeedback = status.pause.correctiveFeedback;
      assert.equal(status.pause.code, code);
      assert.equal(expectedFeedback.constraint, constraint);
      const waited = await control.runWait({
        runId: saved.runId,
        cursor: status.revision,
        timeoutMs: 0,
      });
      assert.deepEqual(waited.pause, status.pause);
      const activity = (await f.runStore.readPublicActivity(saved.runId))
        .activities;
      assert.ok(
        activity.some(
          ({ message }) => message === expectedFeedback.explanation,
        ),
      );
      let output = "";
      await main(["status", "--run", saved.runId], {
        runner: f.runner,
        stdout: {
          write: (text) => {
            output += text;
          },
        },
        stderr: { write: assert.fail },
      });
      assert.ok(output.includes(expectedFeedback.explanation));
      assert.deepEqual(await fs.readdir(f.projectPath), original);
      const result = await f.runner.resume({ runId: paused.run.runId });
      assert.equal(result.run.pipelineState.workflowState, "DONE");
      assert.equal(result.run.pipelineState.revisionRounds, 0);
      assert.equal(result.run.pipelineState.correctiveFeedback, null);
      assert.ok(feedbackRequests > 0);
      assert.equal(reconstructed, proposalNumber === 2);
      assert.deepEqual(
        result.run.pipelineState.settings,
        saved.pipelineState.settings,
      );
    });
});

test("terminal semantic rejection retains published proof and binds feedback to that fingerprint", async (t) => {
  let rejected = false;
  let expected;
  const f = await fixture(t, "external", "lazy", {
    beforeRun(request) {
      if (
        expected &&
        request.prompt.includes("Distinct terminal confirmation:")
      )
        assert.ok(request.prompt.includes(JSON.stringify(expected)));
      return false;
    },
    transformResult(result, request) {
      if (
        !rejected &&
        request.prompt.includes("Distinct terminal confirmation:")
      ) {
        rejected = true;
        result.proposalHash = "b".repeat(64);
      }
      return result;
    },
  });
  const paused = (await f.start()).run;
  assert.equal(paused.pause.reason, "invalid_result");
  assert.equal(paused.pause.resumeState, "PROPOSAL_ACCEPTED");
  assert.equal(
    paused.pipelineState.correctiveFeedback.reservation.phase,
    "CONFIRM",
  );
  assert.equal(paused.pipelineState.terminal.status, "PENDING");
  const changed = structuredClone(paused);
  changed.pipelineState.terminal.fingerprint = "b".repeat(64);
  assert.throws(
    () => initPipeline.workflow.validateRun(changed),
    /corrective feedback/u,
  );
  expected = initPipeline.projections.pause(paused).correctiveFeedback;
  const result = (await f.runner.resume({ runId: paused.runId })).run;
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.correctiveFeedback, null);
  for (const key of [
    "publication",
    "guidanceIntent",
    "guidanceReceipt",
    "sequence",
    "revisionRounds",
    "sourceForks",
  ])
    assert.deepEqual(result.pipelineState[key], paused.pipelineState[key]);
});

test("result acceptance and diagnosis persistence cannot forge semantic failures by code collision", async (t) => {
  for (const rejecting of [false, true])
    await t.test(String(rejecting), async (t) => {
      const failure = new InitProposalError("Private callback failure");
      const f = await fixture(t, "external", "combined", {
        transformResult(result) {
          if (rejecting && result.status === "PROPOSAL")
            result.resources[0].beforeHash = "b".repeat(64);
          return result;
        },
        beforeTransition(patch) {
          if (
            rejecting
              ? patch.pause?.reason === "invalid_result"
              : patch.pipelineState?.workflowState === "CHECK_AND_FIX"
          )
            throw failure;
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
      });
      await assert.rejects(
        f.runner.resume({ runId: run.runId }),
        (cause) => cause === failure,
      );
      const saved = await f.runStore.loadRun(run.runId);
      assert.equal(saved.pipelineState.workflowState, "PROPOSE");
      assert.equal(saved.pipelineState.pendingTurn.phase, "PROPOSE");
      assert.equal(saved.pipelineState.correctiveFeedback, null);
      assert.equal(saved.pipelineState.proposal, null);
      assert.equal(saved.pause, null);
    });
});

test("init merges existing local guidance through its atomic publication", async (t) => {
  const f = await fixture(t, "integrated", "independent");
  const path = join(
    f.projectPath,
    "LOCAL_ARTIFACTS",
    "agent-runner",
    "rules.md",
  );
  await fs.mkdir(dirname(path), { recursive: true });
  const original = "Keep the project's existing validation instructions.\n";
  await fs.writeFile(path, original);
  const result = await f.start();
  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.ok((await fs.readFile(path, "utf8")).startsWith(original));
  assert.equal(result.run.pipelineState.guidanceReceipt.receipt.updated, true);
});

test("terminal findings repair created procedures through renewed gates without renewing correction accounting", async (t) => {
  for (const placement of ["integrated", "external"])
    await t.test(placement, async (t) => {
      let terminalSeen = false;
      let interrupted = false;
      const f = await fixture(t, placement, "combined", {
        terminalFinding: true,
        repairChecks: true,
        boundary(phase) {
          if (phase === "terminal") terminalSeen = true;
        },
        beforeFinish(active) {
          if (terminalSeen && active.phase === "propose" && !interrupted) {
            interrupted = true;
            throw new Error("Interrupted proposal repair");
          }
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
      });
      await assert.rejects(
        f.runner.resume({ runId: run.runId }),
        /Interrupted proposal repair/u,
      );
      const saved = (await f.runner.status(run.runId)).run;
      assert.equal(saved.pipelineState.publication, null);
      assert.ok(saved.pipelineState.setupBaseline);
      assert.equal(saved.pipelineState.setupBaseline.snapshot.schemaVersion, 2);
      assert.ok(
        saved.pipelineState.setupBaseline.snapshot.entries.some(
          ({ path, kind }) =>
            path === saved.pipelineState.createdFinalizationPath &&
            kind === "file",
        ),
      );
      const result = await f.runner.resume({ runId: run.runId });
      assert.equal(result.run.pipelineState.workflowState, "DONE");
      assert.equal(result.run.pipelineState.revisionRounds, 1);
      assert.equal(
        f.calls.filter(({ prompt }) =>
          prompt.includes("Distinct terminal confirmation:"),
        ).length,
        2,
      );
      const procedure = result.run.pipelineState.proposal.resources.find(
        ({ kind }) => kind === "finalization",
      );
      assert.match(
        await fs.readFile(procedure.path, "utf8"),
        /node --test --test-reporter=spec/u,
      );
      assert.match(
        await fs.readFile(result.run.pipelineState.guidanceIntent.path, "utf8"),
        /node --test --test-reporter=spec/u,
      );
    });
});

test("root resume reconciles pending ignore publication before requiring its exclusions", async (t) => {
  let interrupted = false;
  const f = await fixture(t, "integrated", "independent", {
    beforeFile({ intent }) {
      if (!interrupted && intent.path.endsWith("/.gitignore")) {
        interrupted = true;
        throw Object.assign(
          new Error("Interrupted before ignore publication"),
          { code: "ERR_INIT_PROPOSAL" },
        );
      }
    },
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  await assert.rejects(
    f.runner.resume({ runId: run.runId }),
    /Interrupted before ignore publication/u,
  );
  const saved = (await f.runner.status(run.runId)).run;
  assert.equal(
    saved.pipelineState.publication.pending.path,
    join(f.projectPath, ".gitignore"),
  );
  assert.equal(saved.pipelineState.correctiveFeedback, null);
  assert.notEqual(saved.pause?.reason, "invalid_result");
  await assert.rejects(fs.readFile(join(f.projectPath, ".gitignore")), {
    code: "ENOENT",
  });
  const calls = f.calls.length;
  const result = await f.runner.resume({ runId: run.runId });
  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.equal(result.run.pipelineState.revisionRounds, 0);
  assert.equal(f.calls.length, calls + 1);
});

test("root resume reconciles a published prerequisite before continuing guidance and terminal confirmation", async (t) => {
  let interrupted = false;
  const f = await fixture(t, "external", "lazy", {
    afterFile(request) {
      if (!interrupted && request.intent.path.endsWith("/agent-runner.json")) {
        interrupted = true;
        throw new Error("Interrupted after configuration publication");
      }
    },
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  await assert.rejects(
    f.runner.resume({ runId: run.runId }),
    /Interrupted after configuration publication/u,
  );
  const saved = (await f.runner.status(run.runId)).run;
  assert.equal(
    saved.pipelineState.publication.pending.path,
    saved.pipelineState.selection.configurationPath,
  );
  assert.equal(saved.pipelineState.guidanceIntent, null);
  const published = await fs.stat(
    saved.pipelineState.selection.configurationPath,
  );
  const result = await f.runner.resume({ runId: run.runId });
  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.equal(
    (await fs.stat(saved.pipelineState.selection.configurationPath)).ino,
    published.ino,
  );
  assert.equal(result.run.pipelineState.revisionRounds, 0);
});

test("external setup retains failed infrastructure release for resume and stop settlement", async (t) => {
  for (const action of ["resume", "cancel"])
    await t.test(action, async (t) => {
      let interrupted = false;
      let releaseBlocked = true;
      const f = await fixture(t, "external", "lazy", {
        beforeFinish(active) {
          if (active.phase === "confirm" && !interrupted) {
            interrupted = true;
            throw new Error("Interrupted terminal retirement");
          }
        },
        beforeInfrastructureRelease() {
          if (releaseBlocked)
            throw Object.assign(new Error("Infrastructure release pending"), {
              code: "ERR_EXECUTION_PROCESS_ACTIVE",
            });
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
      });
      await assert.rejects(f.runner.resume({ runId: run.runId }), {
        code: "ERR_EXECUTION_PROCESS_ACTIVE",
      });
      const saved = await f.runStore.loadRun(run.runId);
      const infrastructurePath = saved.pipelineState.selection.rootPath;
      await assert.rejects(
        f.runStore.acquireInfrastructureLease(infrastructurePath, run.runId),
        { code: "ERR_WORKTREE_LEASED" },
      );
      releaseBlocked = false;
      if (action === "cancel")
        await f.runner.requestOperatorStop({
          runId: run.runId,
          kind: "cancel_requested",
          expectedRevision: saved.revision,
          idempotencyKey: "cancel-retained-setup",
          timing: "immediate",
        });
      const completed = await f.runner.resume({ runId: run.runId });
      assert.equal(
        completed.run.pipelineState.workflowState,
        action === "resume" ? "DONE" : "CANCELED",
      );
      const released = await f.runStore.acquireInfrastructureLease(
        infrastructurePath,
        run.runId,
      );
      await released.release();
    });
});

test("intervening prepared-file changes cannot be adopted during root resume", async (t) => {
  let interrupted = false;
  const f = await fixture(t, "external", "independent", {
    beforeFinish(active) {
      if (active.phase === "confirm" && !interrupted) {
        interrupted = true;
        throw new Error("Interrupted terminal confirmation");
      }
    },
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  await assert.rejects(
    f.runner.resume({ runId: run.runId }),
    /Interrupted terminal confirmation/u,
  );
  const saved = (await f.runner.status(run.runId)).run;
  const path = saved.pipelineState.guidanceIntent.path;
  await fs.appendFile(path, "Intervening operator instructions.\n");
  const calls = f.calls.length;
  const rejected = await f.runner.resume({ runId: run.runId });
  assert.equal(rejected.run.pause.reason, "init_inspection_failed");
  assert.deepEqual(rejected.run.pause.inspectionFailure, {
    phase: "recovery",
    constraint: "workspace_changed",
  });
  assert.equal(f.calls.length, calls);
  assert.match(
    await fs.readFile(path, "utf8"),
    /Intervening operator instructions/u,
  );
});

test("authorized clarification can select bound external infrastructure before read scopes freeze", async (t) => {
  const f = await fixture(t, "external", "lazy");
  const selectedRoot = join(f.root, "selected-infrastructure");
  await fs.mkdir(selectedRoot);
  const configurationPath = join(selectedRoot, "agent-runner.json");
  await fs.writeFile(
    configurationPath,
    JSON.stringify({
      schemaVersion: 1,
      artifactRoot: "artifacts",
      infrastructure: {
        schemaVersion: 1,
        placement: "external",
        projectPath: f.projectPath,
        rootPath: selectedRoot,
      },
    }),
  );
  const guidePath = join(selectedRoot, "artifacts", "agent-runner", "rules.md");
  await fs.mkdir(dirname(guidePath), { recursive: true });
  await fs.writeFile(
    guidePath,
    "Preserve the selected setup's local instructions.\n",
  );
  const first = await f.start({
    proactiveClarification: true,
    settingOverrides: { placement: null },
  });
  assert.equal(first.run.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(f.calls.length, 0);
  assert.deepEqual(first.run.workspace.policy.infrastructurePaths, []);
  await fs.appendFile(
    first.run.pipelineState.pendingEdit.transcriptPath,
    `\nconfigurationPath: ${configurationPath}\n`,
  );
  const result = await f.runner.resume({ runId: first.run.runId });
  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.equal(result.run.pipelineState.completion.placement, "external");
  assert.equal(result.run.pipelineState.selection.rootPath, selectedRoot);
  assert.deepEqual(result.run.workspace.policy.infrastructurePaths, [
    result.run.pipelineState.selection.rootPath,
  ]);
  assert.deepEqual(result.run.workspace.policy.outputPaths, []);
  assert.equal(result.run.pipelineState.clarificationRounds, 0);
  assert.match(
    await fs.readFile(guidePath, "utf8"),
    /Preserve the selected setup's local instructions/u,
  );
});

test("retired terminal interruption preserves its child while rebinding Runner-created read identities", async (t) => {
  let interrupted = false;
  let version = "fixture";
  const f = await fixture(t, "external", "lazy", {
    beforeFinish(active) {
      if (active.phase === "confirm" && !interrupted) {
        interrupted = true;
        throw new Error("Interrupted before terminal retirement receipt");
      }
    },
    probeVersion: () => version,
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  await assert.rejects(
    f.runner.resume({ runId: run.runId }),
    /Interrupted before terminal retirement receipt/u,
  );
  const saved = (await f.runner.status(run.runId)).run;
  assert.equal(saved.activeTurn.phase, "confirm");
  const children = saved.sessionLineage.children;
  version = "changed-fixture";
  const calls = f.calls.length;
  await assert.rejects(f.runner.resume({ runId: run.runId }), {
    code: "ERR_PROVIDER_POLICY_CHANGED",
  });
  assert.equal(f.calls.length, calls);
  version = "fixture";
  const result = await f.runner.resume({ runId: run.runId });
  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.deepEqual(result.run.sessionLineage.children, children);
  assert.equal(result.run.activeTurn, null);
  assert.equal(result.run.pipelineState.revisionRounds, 0);
});

test("lost guidance acknowledgement rejects a same-byte replacement without adopting its identity", async (t) => {
  let interrupted = false;
  const f = await fixture(t, "external", "lazy", {
    afterGuideReceipt() {
      if (!interrupted) {
        interrupted = true;
        throw new Error("Interrupted guidance acknowledgement");
      }
    },
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  await assert.rejects(f.runner.resume({ runId: run.runId }), {
    code: "ERR_GUIDANCE_STORAGE",
  });
  const saved = (await f.runner.status(run.runId)).run;
  assert.equal(saved.pipelineState.guidanceReceipt, null);
  const path = saved.pipelineState.guidanceIntent.path;
  const content = await fs.readFile(path, "utf8");
  const replacement = join(f.root, "replacement.md");
  await fs.writeFile(replacement, content);
  const identity = await fs.stat(replacement);
  await fs.rename(replacement, path);
  const calls = f.calls.length;
  await assert.rejects(f.runner.resume({ runId: run.runId }), {
    code: "ERR_GUIDANCE_RECOVERY",
  });
  assert.equal(f.calls.length, calls);
  assert.equal((await fs.stat(path)).ino, identity.ino);
  assert.equal(
    (await f.runner.status(run.runId)).run.pipelineState.guidanceReceipt,
    null,
  );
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

test("init resumes exact question publication before append, after replacement and before editor authorization", async (t) => {
  for (const checkpoint of [
    "before-append",
    "after-replacement",
    "before-editor",
  ])
    await t.test(checkpoint, async (t) => {
      const service = createClarificationService({ interactive: false });
      let interrupted = false;
      let asked = false;
      const f = await fixture(t, "external", "lazy", {
        transformResult(result) {
          if (!asked && result.status === "READY") {
            asked = true;
            return {
              status: "QUESTIONS",
              questions: [
                {
                  question: "Which checks define acceptance?",
                  whyItMatters: "The setup must preserve the agreed checks.",
                },
              ],
              reason: "",
            };
          }
          return result;
        },
        clarificationService: service,
        clarificationHooks: {
          async appendQuestionRound(request) {
            if (checkpoint === "before-append" && !interrupted) {
              interrupted = true;
              throw new Error("Interrupted question publication");
            }
            const appended = await service.appendQuestionRound(request);
            if (checkpoint === "after-replacement" && !interrupted) {
              interrupted = true;
              throw new ClarificationError("Interrupted question publication", {
                code: "ERR_CLARIFICATION_WRITE",
              });
            }
            return appended;
          },
          async prepareEdit(request) {
            if (checkpoint === "before-editor" && !interrupted) {
              interrupted = true;
              throw new Error("Interrupted question publication");
            }
            return service.prepareEdit(request);
          },
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
      });
      await assert.rejects(
        f.runner.resume({ runId: run.runId }),
        /Interrupted question publication/u,
      );
      const calls = f.calls.length;
      const waiting = await f.runner.resume({ runId: run.runId });
      assert.ok(waiting.run.pipelineState.pendingEdit);
      assert.equal(f.calls.length, calls);
      const path = waiting.run.pipelineState.pendingEdit.transcriptPath;
      assert.equal(
        (await fs.readFile(path, "utf8")).split("## Round 1").length,
        2,
      );
      const submitted = await answer(f, waiting.run, "Preserve node --test.");
      assert.equal(
        (await f.runner.resume({ runId: submitted.runId })).run.pipelineState
          .workflowState,
        "DONE",
      );
      assert.equal(
        (await fs.readFile(path, "utf8")).split("## Round 1").length,
        2,
      );
    });
});

async function answer(f, run, text) {
  const request = {
    runId: run.runId,
    requestId: run.pause.inputRequest.id,
    expectedRevision: run.revision,
    answers: run.pause.inputRequest.questions.map(({ id }) => ({
      questionId: id,
      answer: text,
    })),
  };
  const preview = await f.runner.previewInput(request);
  return (
    await f.runner.submitInput({
      ...request,
      responseHash: preview.responseHash,
    })
  ).run;
}

const materialDecision = {
  question:
    "Should the setup retain the existing check or use the newly requested check?",
  options: ["Retain the existing check", "Use the newly requested check"],
  whyBlocked: "The task gives conflicting acceptance requirements.",
  evidence: [
    "The task requests a different check while the agreed requirements retain the existing check.",
  ],
};

test("init product decisions survive append interruption and renew complete gates without changing frozen selections", async (t) => {
  for (const phase of ["proposal", "terminal"])
    await t.test(phase, async (t) => {
      const service = createClarificationService({ interactive: false });
      let requested = false;
      let interrupted = false;
      const f = await fixture(t, "external", "combined", {
        transformResult(result, request) {
          if (
            !requested &&
            (phase === "proposal"
              ? result.status === "PROPOSAL"
              : request.prompt.includes("Distinct terminal confirmation:"))
          ) {
            requested = true;
            return {
              status: "PRODUCT_DECISION_REQUIRED",
              ...materialDecision,
              ...(phase === "proposal"
                ? { summary: "", checks: [], resources: [] }
                : { proposalHash: "", findings: [] }),
            };
          }
          return result;
        },
        clarificationService: service,
        clarificationHooks: {
          async appendProductDecision(request) {
            const appended = await service.appendProductDecision(request);
            if (!interrupted) {
              interrupted = true;
              throw new ClarificationError("Interrupted decision append", {
                code: "ERR_CLARIFICATION_WRITE",
              });
            }
            return appended;
          },
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
      });
      await assert.rejects(
        f.runner.resume({ runId: run.runId }),
        /Interrupted decision append/u,
      );
      const saved = await f.runStore.loadRun(run.runId);
      const waiting = (await f.runner.resume({ runId: run.runId })).run;
      assert.equal(waiting.pause.reason, "product_decision_required");
      assert.equal(waiting.pause.inputRequest.kind, "product-decision");
      assert.deepEqual(
        waiting.pipelineState.selection,
        saved.pipelineState.selection,
      );
      assert.equal(waiting.pipelineState.productDecisions, 1);
      assert.equal(waiting.pipelineState.revisionRounds, 0);
      const path = waiting.pipelineState.pendingEdit.transcriptPath;
      const unchanged = (await f.runner.resume({ runId: run.runId })).run;
      assert.ok(unchanged.pipelineState.pendingEdit);
      assert.equal(
        (await fs.readFile(path, "utf8")).split("## Product Decision 1").length,
        2,
      );
      const answered = await answer(
        f,
        unchanged,
        "Retain the existing check.\nplacement: integrated",
      );
      const calls = f.calls.length;
      const result = await f.runner.resume({ runId: answered.runId });
      assert.equal(result.run.pipelineState.workflowState, "DONE");
      assert.equal(result.run.pipelineState.selection.placement, "external");
      assert.equal(f.calls.length, calls + 5);
      assert.equal(result.run.pipelineState.productDecisions, 1);
      assert.equal(result.run.pipelineState.revisionRounds, 0);
      assert.equal(result.run.pipelineState.pendingEdit, null);
    });
});

test("init exposes concrete blocking and exhausted findings through CLI and MCP status", async (t) => {
  for (const outcome of ["blocked", "revision-limit"])
    await t.test(outcome, async (t) => {
      const explanation =
        "The required acceptance check is missing from the inspected setup.";
      let rejectRecovery = false;
      const f = await fixture(t, "external", "combined", {
        maxRevisionRounds: 1,
        async beforeInspect() {
          if (rejectRecovery)
            throw new WorkspaceSafetyError("Private rejected evidence", {
              code: "ERR_WORKSPACE_INSPECTION",
              cause: Object.assign(new Error(), { code: "EMFILE" }),
            });
        },
        transformResult(result) {
          if (outcome === "blocked" && result.status === "READY")
            return { status: "BLOCKED", questions: [], reason: explanation };
          return result.status === "CLEAN"
            ? { ...result, status: "FINDINGS", findings: [explanation] }
            : result;
        },
      });
      const result = await f.start();
      assert.equal(
        result.run.pause.reason,
        outcome === "blocked" ? "setup_blocked" : "revision_limit",
      );
      const control = createMcpControlPlane({
        runner: f.runner,
        runStore: f.runStore,
      });
      const status = await control.runStatus({ runId: result.run.runId });
      assert.equal(status.findings[0].summary, explanation);
      assert.deepEqual(status.pause.evidence, [explanation]);
      assert.notEqual(
        status.pause.explanation,
        "Init is paused at its saved setup checkpoint.",
      );
      let output = "";
      assert.equal(
        await main(["status", "--run", result.run.runId], {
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
      assert.ok(output.includes(explanation));
      const calls = f.calls.length;
      assert.deepEqual(status.pause.nextActions, []);
      rejectRecovery = true;
      await assert.rejects(f.runner.resume({ runId: result.run.runId }), {
        code: "ERR_WORKSPACE_INSPECTION",
      });
      const reloaded = await createRunStore({
        stateRoot: join(f.root, "state"),
      }).loadRun(result.run.runId);
      initPipeline.workflow.validateRun(reloaded);
      assert.deepEqual(reloaded.pause, result.run.pause);
      assert.deepEqual(reloaded.pipelineState, result.run.pipelineState);
      assert.deepEqual(
        (await control.runStatus({ runId: reloaded.runId })).pause,
        status.pause,
      );
      rejectRecovery = false;
      await assert.rejects(f.runner.resume({ runId: reloaded.runId }), {
        code: "ERR_INAPPLICABLE_RESUME_ACTION",
      });
      assert.equal(f.calls.length, calls);
    });
});

test("placement-conflict clarification exhaustion rejects null resume before any further setup work", async (t) => {
  let probes = 0;
  let asked = 0;
  let rejectRecovery = false;
  const f = await fixture(t, "external", "lazy", {
    probeVersion() {
      probes += 1;
      return "fixture";
    },
    async beforeInspect() {
      if (rejectRecovery)
        throw new WorkspaceSafetyError("Private rejected evidence", {
          code: "ERR_WORKSPACE_INSPECTION",
          cause: Object.assign(new Error(), { code: "EMFILE" }),
        });
    },
    transformResult(result) {
      if (result.status !== "READY" || asked === 3) return result;
      asked += 1;
      return {
        status: "QUESTIONS",
        questions: [
          {
            question: "Which checks define acceptance?",
            whyItMatters: "The setup must preserve the agreed checks.",
          },
        ],
        reason: "",
      };
    },
  });
  let { run } = await f.start();
  for (let round = 1; round < 3; round += 1) {
    const answered = await answer(f, run, "Preserve node --test.");
    ({ run } = await f.runner.resume({ runId: answered.runId }));
  }
  assert.equal(run.pipelineState.clarificationRounds, 3);
  assert.equal(run.pause.reason, "clarification_required");
  const transcriptPath = join(f.taskPath, "clarifications.md");
  const transcript = await fs.readFile(transcriptPath, "utf8");
  // Seed the valid READY placement checkpoint directly; this fixture's discovery
  // binds at most one candidate without an explicit configuration selector.
  const roots = ["setup-a", "setup-b"].map((name) => join(f.root, name));
  const state = run.pipelineState;
  const lease = await f.runStore.acquireRunLease(run.runId);
  try {
    run = await f.runStore.transitionRun(lease, {
      pipelineState: {
        ...state,
        pendingEdit: null,
        answerRound: null,
        selectorBaseline: null,
        pauseReason: "placement_conflict",
        clarificationReady: true,
        questions: [],
        inspection: {
          ...state.inspection,
          roots: [...state.inspection.roots, ...roots],
          entries: [
            ...state.inspection.entries,
            ...roots.map((path) => ({ path, kind: "missing", hash: null })),
          ],
          scopeBindings: [
            ...state.inspection.scopeBindings,
            ...roots.map((path) => ({ path, hash: hash(path) })),
          ],
          candidates: roots.map((rootPath) => ({
            configurationPath: join(rootPath, "agent-runner.json"),
            placement: "external",
            rootPath,
            artifactPath: join(rootPath, "artifacts"),
            protectionHash: hash(rootPath),
          })),
        },
      },
      pause: { reason: "placement_conflict", resumeState: "CLARIFY" },
    });
  } finally {
    await lease.release();
  }
  initPipeline.workflow.validateRun(run);
  const calls = f.calls.length;
  const exhausted = (await f.runner.resume({ runId: run.runId })).run;
  assert.deepEqual(exhausted.pipelineState, {
    ...run.pipelineState,
    pauseReason: "clarification_limit",
  });
  assert.deepEqual(exhausted.pause, {
    reason: "clarification_limit",
    resumeState: "CLARIFY",
  });
  assert.deepEqual(exhausted.hashes, run.hashes);
  assert.equal(await fs.readFile(transcriptPath, "utf8"), transcript);
  assert.equal(f.calls.length, calls);

  const control = createMcpControlPlane({
    runner: f.runner,
    runStore: f.runStore,
  });
  const assertBlocked = async (saved) => {
    const status = await control.runStatus({ runId: saved.runId });
    const waited = await control.runWait({
      runId: saved.runId,
      cursor: saved.revision,
      timeoutMs: 0,
    });
    for (const value of [status, waited]) {
      assert.equal(value.status, "WAITING_FOR_USER");
      assert.equal(value.pause.reason, "clarification_limit");
      assert.equal(value.pause.resumeState, null);
      assert.deepEqual(value.pause.nextActions, []);
    }
    let output = "";
    assert.equal(
      await main(["status", "--run", saved.runId], {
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
    assert.match(output, /^Pause: clarification_limit$/mu);
    assert.doesNotMatch(output, /^(Resume state:|Next actions:)/mu);
    assert.doesNotMatch(output, /Private rejected evidence/u);
    const used = probes;
    rejectRecovery = true;
    await assert.rejects(f.runner.resume({ runId: saved.runId }), {
      code: "ERR_WORKSPACE_INSPECTION",
    });
    rejectRecovery = false;
    await assert.rejects(f.runner.resume({ runId: saved.runId }), {
      code: "ERR_INAPPLICABLE_RESUME_ACTION",
    });
    const reloaded = await f.runStore.loadRun(saved.runId);
    initPipeline.workflow.validateRun(reloaded);
    assert.equal(reloaded.revision, saved.revision);
    assert.deepEqual(reloaded.pause, saved.pause);
    assert.deepEqual(reloaded.pipelineState, saved.pipelineState);
    assert.deepEqual(reloaded.hashes, saved.hashes);
    assert.equal(reloaded.pipelineState.clarificationRounds, 3);
    assert.equal(reloaded.pipelineState.revisionRounds, 0);
    assert.equal(reloaded.pipelineState.pendingEdit, null);
    assert.equal(reloaded.pipelineState.publication, null);
    assert.equal(reloaded.pipelineState.guidanceIntent, null);
    assert.equal(reloaded.pipelineState.completion, null);
    assert.equal(probes, used);
    assert.equal(f.calls.length, calls);
    assert.equal(await fs.readFile(transcriptPath, "utf8"), transcript);
    for (const root of roots)
      await assert.rejects(fs.lstat(root), { code: "ENOENT" });
  };
  await assertBlocked(exhausted);

  // Earlier releases kept the input reason beneath the root blocker.
  const legacyLease = await f.runStore.acquireRunLease(run.runId);
  let legacy;
  try {
    legacy = await f.runStore.transitionRun(legacyLease, {
      pipelineState: {
        ...exhausted.pipelineState,
        pauseReason: "placement_conflict",
      },
      pause: { reason: "clarification_limit", resumeState: "WAITING_FOR_USER" },
    });
  } finally {
    await legacyLease.release();
  }
  await assertBlocked(legacy);
});

const SELECTOR_FIELDS = [
  "answerRound",
  "selectorBaseline",
  "selectorCorrection",
];
const ROUND_DELIMITERS =
  /<!-- agent-runner:round [^>]+ -->\n\n|\n\n<!-- agent-runner:round-end [^>]+ -->/gu;

function asking(...rounds) {
  let asked = 0;
  return (result) => {
    if (result.status !== "READY" || asked === rounds.length) return result;
    return {
      status: "QUESTIONS",
      questions: rounds[asked++],
      reason: "",
    };
  };
}
const ACCEPTANCE = [
  {
    question: "Which checks define acceptance?",
    whyItMatters: "The setup must preserve the agreed checks.",
  },
];

function initControl(f) {
  return createMcpControlPlane({
    runner: f.runner,
    runStore: f.runStore,
    // The synthetic child completes inline. Readiness and child exit, rather
    // than elapsed fixture I/O, decide whether dispatch was acknowledged.
    dispatchClock: () => 0,
    async launchRun(
      runId,
      action,
      { dispatch, expectedRuntimeCompatibility, onExit },
    ) {
      await f.runner.resume({
        runId,
        action,
        dispatch,
        expectedRuntimeCompatibility,
        expectedRevision: dispatch.expectedRevision,
      });
      onExit(0);
    },
  });
}

async function cliStatus(f, runId) {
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
  return output;
}

// Persist the saved run as an authentic legacy record: unmarked rounds, no
// selector provenance and the same journal history with legacy hashes. An
// optional checkpoint rewinds to the last earlier event that matches it.
async function legacyRecord(
  f,
  run,
  { patch = (state) => state, checkpoint = () => true, version = 3 } = {},
) {
  const directory = await f.runStore.getRunDirectory(run.runId);
  const transcriptPath = join(f.taskPath, "clarifications.md");
  const marked = await fs.readFile(transcriptPath, "utf8");
  const unmarked = marked.replace(ROUND_DELIMITERS, "");
  await fs.writeFile(transcriptPath, unmarked);
  const rewrite = (text) =>
    JSON.parse(text.replaceAll(hash(marked), hash(unmarked)));
  const statePath = join(directory, "state.json");
  const eventsPath = join(directory, "events.jsonl");
  let events = (await fs.readFile(eventsPath, "utf8"))
    .trimEnd()
    .split("\n")
    .map(rewrite);
  events = events.slice(
    0,
    events.findLastIndex(({ state }) => checkpoint(state)) + 1,
  );
  for (const { state: value } of events) {
    value.pipelineStateVersion = version;
    for (const key of SELECTOR_FIELDS) delete value.pipelineState[key];
    if (version === 2) delete value.pipelineState.correctiveFeedback;
  }
  const state = patch(structuredClone(events.at(-1).state), unmarked);
  events.at(-1).state = structuredClone(state);
  await fs.writeFile(statePath, `${JSON.stringify(state)}\n`);
  await fs.writeFile(
    eventsPath,
    `${events.map((event) => JSON.stringify(event)).join("\n")}\n`,
  );
  f.restart();
  return { state, unmarked };
}

test("selector provenance adopts only operator slots and new Context selectors", async (t) => {
  await t.test(
    "selector-shaped questions and a large durable baseline",
    async (t) => {
      const f = await fixture(t, "integrated", "lazy", {
        transformResult: asking([
          {
            question: "placement: external",
            whyItMatters: "A selector-shaped question is not operator input.",
          },
          {
            question: "configurationPath: /missing/agent-runner.json",
            whyItMatters: "A selector-shaped question is not operator input.",
          },
        ]),
      });
      const first = (
        await f.start({
          proactiveClarification: true,
          settingOverrides: { placement: null },
        })
      ).run;
      const context = "placement: integrated\n".repeat(20_000);
      await fs.appendFile(
        first.pipelineState.pendingEdit.transcriptPath,
        context,
      );
      const waiting = (await f.runner.resume({ runId: first.runId })).run;
      assert.equal(
        waiting.pipelineState.clarificationSelection.placement,
        "integrated",
      );
      const baseline = waiting.pipelineState.selectorBaseline;
      // Neither summary counts selector-shaped questions.
      assert.equal(baseline.transcript.placement.count, 20_000);
      assert.equal(baseline.outside.placement.count, 20_000);
      assert.equal(baseline.transcript.configurationPath.count, 0);
      assert.ok(JSON.stringify(baseline).length < 512);
      // A cold runtime reloads the same bounded binding from durable state.
      const reloaded = createRunner({
        runStore: f.runStore,
        clarifications: createClarificationService({ interactive: false }),
      });
      assert.deepEqual(
        (await reloaded.status(first.runId)).run.pipelineState.selectorBaseline,
        baseline,
      );
      const transcript = await fs.readFile(
        waiting.pipelineState.pendingEdit.transcriptPath,
        "utf8",
      );
      assert.match(transcript, /^placement: external$/mu);
      assert.match(
        transcript,
        /^configurationPath: \/missing\/agent-runner.json$/mu,
      );
      const submitted = await answer(f, waiting, "Preserve node --test.");
      const done = (await f.runner.resume({ runId: submitted.runId })).run;
      assert.equal(done.pipelineState.workflowState, "DONE");
      assert.deepEqual(done.pipelineState.clarificationSelection, {
        placement: "integrated",
        configurationPath: null,
      });
      assert.equal(done.pipelineState.clarificationRounds, 1);
    },
  );
  for (const route of ["slot", "context with a malformed historical marker"])
    await t.test(route, async (t) => {
      const f = await fixture(t, "external", "lazy", {
        transformResult: asking(ACCEPTANCE),
      });
      const waiting = (await f.start({ settingOverrides: { placement: null } }))
        .run;
      assert.equal(
        waiting.pipelineState.clarificationSelection.placement,
        null,
      );
      let submitted = waiting;
      if (route === "slot")
        submitted = await answer(
          f,
          waiting,
          "Preserve node --test.\nplacement: external",
        );
      else {
        const path = waiting.pipelineState.pendingEdit.transcriptPath;
        const content = await fs.readFile(path, "utf8");
        const edited = content.replace(
          "<!-- Optional user context. -->",
          "<!-- Optional user context. -->\n\nplacement: external",
        );
        await fs.writeFile(
          path,
          `${edited}\n<!-- agent-runner:round unclosed -->\n`,
        );
        f.restart();
      }
      const done = (await f.runner.resume({ runId: submitted.runId })).run;
      assert.equal(done.pipelineState.workflowState, "DONE");
      assert.equal(done.pipelineState.selection.placement, "external");
      assert.equal(done.pipelineState.clarificationRounds, 1);
    });
});

test("explicit conflicts and unattributed selectors reopen fresh slots without charging rounds", async (t) => {
  const f = await fixture(t, "integrated", "lazy", {
    transformResult: asking(ACCEPTANCE),
  });
  const control = initControl(f);
  const waiting = (await f.start()).run;
  const conflicted = await answer(f, waiting, "placement: external");
  const corrected = (await f.runner.resume({ runId: conflicted.runId })).run;
  assert.equal(corrected.pause.reason, "selector_correction");
  assert.deepEqual(corrected.pipelineState.selectorCorrection, {
    action: "clarification-answers",
    reason: "explicit_conflict",
  });
  assert.notEqual(
    corrected.pause.inputRequest.id,
    waiting.pause.inputRequest.id,
  );
  assert.notEqual(
    corrected.pipelineState.answerRound.instance,
    waiting.pipelineState.answerRound.instance,
  );
  assert.equal(corrected.pipelineState.clarificationRounds, 1);
  assert.equal(
    corrected.pipelineState.clarificationSelection.placement,
    "integrated",
  );
  const status = await control.runStatus({ runId: corrected.runId });
  assert.match(
    status.pause.explanation,
    /conflicts with the explicit CLI\/MCP placement/u,
  );
  assert.equal(status.pause.resumeState, "CLARIFY");
  assert.equal(status.pendingInput.id, corrected.pause.inputRequest.id);
  assert.match(
    await cliStatus(f, corrected.runId),
    /^Pause: selector_correction$/mu,
  );
  // The earlier request is stale and the old answered round is now baseline.
  await assert.rejects(
    f.runner.previewInput({
      runId: corrected.runId,
      requestId: waiting.pause.inputRequest.id,
      expectedRevision: corrected.revision,
      answers: [{ questionId: "q1", answer: "Preserve node --test." }],
    }),
    { code: "ERR_STALE_INPUT_REQUEST" },
  );
  const calls = f.calls.length;
  const path = corrected.pipelineState.pendingEdit.transcriptPath;
  const content = await fs.readFile(path, "utf8");
  const activeQuestion = content.lastIndexOf("\n### Q1\n\n");
  assert.ok(activeQuestion >= 0);
  // A whitespace-only change to the fresh presentation invalidates its slots.
  await fs.writeFile(
    path,
    content.slice(0, activeQuestion) +
      content.slice(activeQuestion).replace("\n### Q1\n\n", "\n### Q1\n\n\n"),
  );
  const unattributed = (await f.runner.resume({ runId: corrected.runId })).run;
  assert.equal(
    unattributed.pipelineState.selectorCorrection.reason,
    "unattributed",
  );
  assert.equal(
    unattributed.pipelineState.clarificationSelection.placement,
    "integrated",
  );
  assert.equal(f.calls.length, calls);
  await fs.writeFile(path, content);
  // Restoring the accepted bytes is an unchanged close: the correction stays.
  const restored = (await f.runner.resume({ runId: unattributed.runId })).run;
  assert.equal(restored.pause.reason, "selector_correction");
  assert.equal(restored.pipelineState.clarificationRounds, 1);
  const done = (
    await f.runner.resume({
      runId: (await answer(f, restored, "Preserve node --test.")).runId,
    })
  ).run;
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(done.pipelineState.selection.placement, "integrated");
  assert.equal(done.pipelineState.clarificationRounds, 1);
  assert.equal(done.pipelineState.selectorCorrection, null);
});

test("authorized shortening near the transcript limit retries the same presentation", async (t) => {
  const f = await fixture(t, "external", "lazy", {
    transformResult: asking(ACCEPTANCE),
  });
  const first = (await f.start({ proactiveClarification: true })).run;
  const path = first.pipelineState.pendingEdit.transcriptPath;
  const template = await fs.readFile(path, "utf8");
  const padding = "x".repeat(1024 * 1024 - Buffer.byteLength(template) - 200);
  await fs.writeFile(path, `${template}${padding}\n`);
  const blocked = (await f.runner.resume({ runId: first.runId })).run;
  const control = initControl(f);
  const assertShortening = async (run) => {
    assert.equal(run.pipelineState.pendingEdit.action, "transcript-shortening");
    assert.equal(run.pause.inputRequest, undefined);
    assert.equal(run.pipelineState.questionAppendPending, true);
    assert.equal(run.pipelineState.clarificationRounds, 1);
    const status = await control.runStatus({ runId: run.runId });
    assert.match(status.pause.explanation, /cannot fit the next question/u);
    assert.deepEqual(status.pause.nextActions, [
      { type: "resume", action: null },
    ]);
    assert.equal(status.pendingInput, null);
  };
  await assertShortening(blocked);
  const instance = blocked.pipelineState.answerRound.instance;
  const calls = f.calls.length;
  for (const content of [
    `${template}${padding}\n`,
    `${template}${padding.slice(10)}\n`,
  ]) {
    await fs.writeFile(path, content);
    const retried = (await f.runner.resume({ runId: blocked.runId })).run;
    await assertShortening(retried);
    assert.equal(retried.pipelineState.answerRound.instance, instance);
    assert.equal(retried.pipelineState.transcriptHash, hash(content));
    assert.equal(f.calls.length, calls);
  }
  await fs.writeFile(path, `${template}${padding.slice(1_000)}\n`);
  const waiting = (await f.runner.resume({ runId: blocked.runId })).run;
  assert.equal(waiting.pipelineState.answerRound.instance, instance);
  assert.equal(waiting.pipelineState.clarificationRounds, 1);
  assert.ok(waiting.pause.inputRequest);
  const done = (
    await f.runner.resume({
      runId: (await answer(f, waiting, "Preserve node --test.")).runId,
    })
  ).run;
  assert.equal(done.pipelineState.workflowState, "DONE");
  assert.equal(done.pipelineState.clarificationRounds, 1);
});

test("transient inspection failure keeps the submitted transcript bound on resume", async (t) => {
  for (const [name, changed] of [
    ["unchanged transcript", false],
    ["changed transcript", true],
  ])
    await t.test(name, async (t) => {
      const service = createClarificationService({ interactive: false });
      const closeHashes = [];
      const f = await fixture(t, "external", "lazy", {
        transformResult: asking(ACCEPTANCE),
        clarificationHooks: {
          async acceptEdit(edit, options) {
            closeHashes.push(options.expectedHash);
            if (closeHashes.length === 1)
              throw new ClarificationError("Private rejected evidence", {
                code: "ERR_CLARIFICATION_READ",
                cause: Object.assign(new Error(), { code: "EMFILE" }),
              });
            return service.acceptEdit(edit, options);
          },
        },
      });
      const waiting = (await f.start({ settingOverrides: { placement: null } }))
        .run;
      const submitted = await answer(
        f,
        waiting,
        "Preserve node --test.\nplacement: external",
      );
      const { runId } = submitted;
      await f.runner.resume({ runId });
      const { saved, status } = await assertInspectionStop(
        f,
        runId,
        "preparation",
        "inspection_unavailable",
      );
      const { inputRequest, inputResponse } = submitted.pause;
      assert.deepEqual(saved.pause.inputRequest, inputRequest);
      assert.deepEqual(saved.pause.inputResponse, inputResponse);
      assert.deepEqual(
        saved.pipelineState.pendingEdit,
        submitted.pipelineState.pendingEdit,
      );
      assert.deepEqual(status.pause.nextActions, [
        { type: "resume", action: null },
      ]);
      assert.equal(status.pendingInput, null);
      assert.match(
        await cliStatus(f, runId),
        /^Next actions:\n  Retry with: agent-run resume --run /mu,
      );
      const waited = await initControl(f).runWait({
        runId,
        cursor: saved.revision,
        timeoutMs: 0,
      });
      assert.equal(waited.timedOut, false);
      assert.equal(waited.pendingInput, null);
      if (changed) {
        const path = saved.pipelineState.pendingEdit.transcriptPath;
        const content = await fs.readFile(path, "utf8");
        await fs.writeFile(
          path,
          content.replace("placement: external", "placement: integrated"),
        );
      }
      const calls = f.calls.length;
      f.restart();
      await initControl(f).runResume({
        runId,
        expectedRevision: saved.revision,
        action: null,
        idempotencyKey: "retry-inspection",
      });
      const resumed = await f.runStore.loadRun(runId);
      assert.deepEqual(closeHashes, [
        inputResponse.transcriptHash,
        inputResponse.transcriptHash,
      ]);
      if (changed) {
        assert.deepEqual(resumed.pause, {
          ...submitted.pause,
          reason: "workspace_changed",
          code: "ERR_CLARIFICATIONS_CHANGED",
        });
        assert.deepEqual(resumed.pipelineState, submitted.pipelineState);
        assert.equal(f.calls.length, calls);
      } else {
        assert.equal(resumed.pipelineState.workflowState, "DONE");
        assert.equal(resumed.pipelineState.pendingEdit, null);
        assert.equal(resumed.pipelineState.selection.placement, "external");
        assert.equal(
          resumed.hashes.clarifications,
          inputResponse.transcriptHash,
        );
      }
    });
});

test("post-submission transcript drift is a settled blocker that retains the receipt", async (t) => {
  for (const drift of [
    "appended",
    "removed",
    "oversized",
    "invalid-utf8",
    "directory",
  ])
    await t.test(drift, (t) => submittedDrift(t, drift));
});

async function submittedDrift(t, drift) {
  const f = await fixture(t, "external", "lazy", {
    transformResult: asking(ACCEPTANCE),
  });
  const waiting = (await f.start({ settingOverrides: { placement: null } }))
    .run;
  const submitted = await answer(f, waiting, "Preserve node --test.");
  const path = waiting.pipelineState.pendingEdit.transcriptPath;
  if (drift === "appended")
    await fs.appendFile(path, "\nplacement: integrated\n");
  else if (drift === "removed") await fs.rm(path);
  else if (drift === "invalid-utf8")
    await fs.writeFile(path, Buffer.from([0x23, 0x20, 0xff, 0xfe, 0x0a]));
  else if (drift === "directory") {
    await fs.rm(path);
    await fs.mkdir(path);
  } else await fs.writeFile(path, Buffer.alloc(1024 * 1024 + 1, "x"));
  const calls = f.calls.length;
  const blocked = (await f.runner.resume({ runId: submitted.runId })).run;
  assert.equal(await f.runStore.runLeaseOwnerIsLive(blocked.runId), false);
  assert.deepEqual(blocked.pause, {
    ...submitted.pause,
    reason: "workspace_changed",
    code: "ERR_CLARIFICATIONS_CHANGED",
  });
  assert.deepEqual(blocked.pipelineState, submitted.pipelineState);
  assert.equal(blocked.pipelineState.clarificationSelection.placement, null);
  assert.equal(blocked.pipelineState.publication, null);
  assert.equal(f.calls.length, calls);
  await assertDriftProjections(f, blocked);
  const settled = (await f.runner.resume({ runId: blocked.runId })).run;
  assert.equal(settled.revision, blocked.revision);
  assert.equal(f.calls.length, calls);
}

async function assertDriftProjections(f, blocked) {
  const control = initControl(f);
  const status = await control.runStatus({ runId: blocked.runId });
  const waited = await control.runWait({
    runId: blocked.runId,
    cursor: blocked.revision,
    timeoutMs: 5_000,
  });
  for (const value of [status, waited]) {
    assert.equal(value.pause.reason, "workspace_changed");
    assert.equal(value.pause.code, "ERR_CLARIFICATIONS_CHANGED");
    assert.match(
      value.pause.explanation,
      /differs from the submitted response/u,
    );
    assert.equal(value.pause.resumeState, null);
    assert.deepEqual(value.pause.nextActions, []);
    assert.equal(value.pendingInput, null);
    assert.equal(value.execution.state, "idle");
  }
  assert.equal(waited.timedOut, false);
  const output = await cliStatus(f, blocked.runId);
  assert.match(output, /^Pause: workspace_changed$/mu);
  assert.match(output, /^Pause code: ERR_CLARIFICATIONS_CHANGED$/mu);
  assert.doesNotMatch(output, /^(Resume state:|Next actions:)/mu);
}

test("Init stops retain the submitted receipt after isolation, configuration and inspection failures", async (t) => {
  for (const drift of ["hard link", "earlier alias", "symlink"])
    await t.test(drift, (t) => submittedIsolationDrift(t, drift));
});

async function submittedIsolationDrift(t, drift) {
  let failBoundary = false;
  const f = await fixture(t, "external", "lazy", {
    transformResult: asking(ACCEPTANCE),
    beforeInspect(request) {
      if (!failBoundary || request.artifactPaths !== undefined) return;
      failBoundary = false;
      throw new WorkspaceSafetyError("Private rejected evidence", {
        code: "ERR_WORKSPACE_INSPECTION",
        cause: Object.assign(new Error(), { code: "EMFILE" }),
      });
    },
    clarificationHooks: {
      acceptEdit: () =>
        assert.fail("Workspace guard must stop before closing the edit"),
    },
  });
  const rootPath = join(f.root, "selected-infrastructure");
  await fs.mkdir(rootPath);
  const configurationPath = join(rootPath, "agent-runner.json");
  const configuration = {
    schemaVersion: 1,
    artifactRoot: "artifacts",
    infrastructure: {
      schemaVersion: 1,
      placement: "external",
      projectPath: f.projectPath,
      rootPath,
    },
  };
  await fs.writeFile(configurationPath, JSON.stringify(configuration));
  const waiting = (
    await f.start({ projectConfigurationPath: configurationPath })
  ).run;
  assert.equal(waiting.projectConfigurationProtection.path, configurationPath);
  const submitted = await answer(f, waiting, "Preserve node --test.");
  const path = waiting.pipelineState.pendingEdit.transcriptPath;
  const bytes = await fs.readFile(path);
  const alias = join(
    drift === "earlier alias" ? f.taskPath : f.root,
    "answer-alias.md",
  );
  if (drift === "symlink") {
    await fs.rename(path, alias);
    await fs.symlink(alias, path);
  } else {
    // In the task scope, answer-alias.md sorts before clarifications.md.
    await fs.link(path, alias);
  }
  const calls = f.calls.length;
  const blocked = (await f.runner.resume({ runId: submitted.runId })).run;
  assert.deepEqual(blocked.pause, {
    ...submitted.pause,
    reason: "workspace_changed",
    code: "ERR_CLARIFICATIONS_CHANGED",
  });
  assert.deepEqual(blocked.pipelineState, submitted.pipelineState);
  assert.equal(await f.runStore.runLeaseOwnerIsLive(blocked.runId), false);
  await assertDriftProjections(f, blocked);
  await fs.writeFile(
    configurationPath,
    JSON.stringify({ ...configuration, artifactRoot: "changed" }),
  );
  const retained = (await f.runner.resume({ runId: blocked.runId })).run;
  assert.equal(retained.revision, blocked.revision);
  assert.deepEqual(retained.pause, blocked.pause);
  assert.deepEqual(retained.pipelineState, submitted.pipelineState);
  assert.equal(retained.pipelineState.publication, null);
  assert.equal(f.calls.length, calls);
  await assertDriftProjections(f, retained);
  const cancel = drift === "symlink";
  await f.runner.requestOperatorStop({
    runId: blocked.runId,
    kind: cancel ? "cancel_requested" : "pause_requested",
    expectedRevision: retained.revision,
    idempotencyKey: "stop-after-clarification-drift",
  });
  failBoundary = drift !== "earlier alias";
  const stopped = (await f.runner.resume({ runId: blocked.runId })).run;
  assert.equal(failBoundary, false);
  assert.equal(
    stopped.pause.reason,
    cancel ? "operator_canceled" : "operator_paused",
  );
  assert.deepEqual(stopped.pause.operatorResume.pause, blocked.pause);
  assert.deepEqual(
    stopped.pipelineState.pendingEdit,
    submitted.pipelineState.pendingEdit,
  );
  if (!cancel) {
    failBoundary = drift === "hard link";
    const restored = (await f.runner.resume({ runId: blocked.runId })).run;
    assert.equal(failBoundary, false);
    assert.deepEqual(restored.pause, blocked.pause);
    assert.deepEqual(restored.pipelineState, blocked.pipelineState);
  }
  assert.equal(f.calls.length, calls);
  assert.deepEqual(await fs.readFile(alias), bytes);
  if (drift === "symlink") assert.equal(await fs.readlink(path), alias);
  else assert.equal((await fs.stat(path)).ino, (await fs.stat(alias)).ino);
}

test("malformed structured input cannot write through a different init authorization", async (t) => {
  const f = await fixture(t, "external", "lazy", {
    transformResult: asking([
      ...ACCEPTANCE,
      {
        question: "Which setup scope applies?",
        whyItMatters: "The scope determines the inspected resources.",
      },
    ]),
  });
  const waiting = (await f.start()).run;
  const request = waiting.pause.inputRequest;
  const path = waiting.pipelineState.pendingEdit.transcriptPath;
  const bytes = await fs.readFile(path);
  const answers = request.questions.map(({ id }) => ({
    questionId: id,
    answer: "Retain the inspected setup.",
  }));
  const input = {
    runId: waiting.runId,
    requestId: request.id,
    expectedRevision: waiting.revision,
    answers,
  };
  const { responseHash } = await f.runner.previewInput(input);
  const control = initControl(f);
  const invalid = /Init input request does not match its editor authorization/u;
  for (const mismatch of [
    { id: "another-request" },
    { artifactPath: join(f.taskPath, "another.md") },
    { kind: "product-decision" },
    { questions: [...request.questions].reverse() },
  ]) {
    const lease = await f.runStore.acquireRunLease(waiting.runId);
    let malformed;
    try {
      malformed = await f.runStore.transitionRun(lease, {
        pause: { ...waiting.pause, inputRequest: { ...request, ...mismatch } },
      });
    } finally {
      await lease.release();
    }
    const submitted = {
      ...input,
      requestId: malformed.pause.inputRequest.id,
      expectedRevision: malformed.revision,
    };
    await assert.rejects(control.runStatus({ runId: waiting.runId }), invalid);
    await assert.rejects(f.runner.previewInput(submitted), invalid);
    await assert.rejects(
      f.runner.submitInput({ ...submitted, responseHash }),
      invalid,
    );
    const observed = await f.runStore.loadRun(waiting.runId);
    assert.equal(observed.revision, malformed.revision);
    assert.equal(observed.pause.inputResponse, undefined);
    assert.deepEqual(await fs.readFile(path), bytes);
  }
});

test("init rejects a saved transcript jointly redirected to another task", async (t) => {
  let foreignPath;
  const service = createClarificationService({ interactive: false });
  const clarificationHooks = Object.fromEntries(
    [
      "previewEditAnswers",
      "writeEditAnswers",
      "acceptEdit",
      "inspectTranscript",
    ].map((operation) => [
      operation,
      (request, ...args) => {
        if (foreignPath !== undefined)
          assert.notEqual(request.transcriptPath, foreignPath);
        return service[operation](request, ...args);
      },
    ]),
  );
  const f = await fixture(t, "external", "lazy", {
    transformResult: asking(ACCEPTANCE),
    clarificationService: service,
    clarificationHooks,
  });
  const waiting = (await f.start()).run;
  assert.throws(
    () =>
      initPipeline.workflow.validateRun({
        ...waiting,
        workspace: {
          ...waiting.workspace,
          policy: { ...waiting.workspace.policy, artifactPaths: [] },
        },
      }),
    /Init editor authorization does not match the declared clarification path/u,
  );
  const { inspection, pendingEdit } = waiting.pipelineState;
  const request = waiting.pause.inputRequest;
  const input = {
    runId: waiting.runId,
    requestId: request.id,
    expectedRevision: waiting.revision,
    answers: [
      { questionId: request.questions[0].id, answer: "Retain the setup." },
    ],
  };
  const { responseHash } = await f.runner.previewInput(input);
  const foreignTask = join(f.root, "another-task");
  foreignPath = join(foreignTask, "clarifications.md");
  const bytes = await fs.readFile(pendingEdit.transcriptPath);
  await fs.mkdir(foreignTask);
  await fs.writeFile(foreignPath, bytes);
  const lease = await f.runStore.acquireRunLease(waiting.runId);
  let malformed;
  try {
    malformed = await f.runStore.transitionRun(lease, {
      pipelineState: {
        ...waiting.pipelineState,
        inspection: {
          ...inspection,
          taskPath: foreignTask,
          scopeBindings: inspection.scopeBindings.map((binding) =>
            binding.path === f.taskPath
              ? { ...binding, path: foreignTask }
              : binding,
          ),
        },
        pendingEdit: {
          ...pendingEdit,
          artifactRoot: foreignTask,
          transcriptPath: foreignPath,
        },
      },
      pause: {
        ...waiting.pause,
        inputRequest: { ...request, artifactPath: foreignPath },
      },
    });
  } finally {
    await lease.release();
  }
  const invalid = /Init inspection does not match the run task/u;
  const submitted = { ...input, expectedRevision: malformed.revision };
  await assert.rejects(
    initControl(f).runStatus({ runId: waiting.runId }),
    invalid,
  );
  await assert.rejects(f.runner.previewInput(submitted), invalid);
  await assert.rejects(
    f.runner.submitInput({ ...submitted, responseHash }),
    invalid,
  );
  await assert.rejects(f.runner.resume({ runId: waiting.runId }), invalid);
  const observed = await f.runStore.loadRun(waiting.runId);
  assert.equal(observed.revision, malformed.revision);
  assert.equal(observed.pause.inputResponse, undefined);
  assert.deepEqual(await fs.readFile(foreignPath), bytes);
  assert.deepEqual(await fs.readFile(pendingEdit.transcriptPath), bytes);
});

test("legacy response receipts recover only on the same journaled action across migration", async (t) => {
  for (const history of ["migrations", "relabelled", "envelope"])
    await t.test(history, (t) => legacyResponseRecovery(t, history));
});

async function legacyResponseRecovery(t, history) {
  const service = createClarificationService({ interactive: false });
  const f = await fixture(t, "external", "lazy", {
    transformResult: asking([
      {
        question: "placement: integrated",
        whyItMatters:
          "Selector-shaped questions remain outside legacy answers.",
      },
    ]),
  });
  const bound = (await f.start()).run;
  const version = history === "migrations" ? 2 : 3;
  const { state: legacy } = await legacyRecord(f, bound, { version });
  const path = legacy.pipelineState.pendingEdit.transcriptPath;
  const input = {
    idempotencyKey: "legacy-response",
    runId: bound.runId,
    requestId: legacy.pause.inputRequest.id,
    expectedRevision: legacy.revision,
    answers: [{ questionId: "q1", answer: "Preserve node --test." }],
  };
  // The earlier runtime journaled its preview and replaced the transcript, then
  // stopped before persisting the receipt.
  const interrupted = createMcpControlPlane({
    runStore: f.runStore,
    launchRun: assert.fail,
    runner: {
      ...f.runner,
      async previewInput(request) {
        const run = await f.runStore.loadRun(request.runId);
        const preview = await service.previewEditAnswers(
          run.pipelineState.pendingEdit,
          request.answers.map(({ answer }) => answer),
        );
        return { responseHash: preview.hash };
      },
      async submitInput(request) {
        const run = await f.runStore.loadRun(request.runId);
        await service.writeEditAnswers(
          run.pipelineState.pendingEdit,
          request.answers.map(({ answer }) => answer),
          { expectedHash: request.responseHash },
        );
        throw new Error("Interrupted before receipt persistence");
      },
    },
  });
  await assert.rejects(interrupted.runRespond(input), /before receipt/u);
  const answered = await fs.readFile(path);
  const identity = (await fs.stat(path)).ino;
  assert.equal(
    (await f.runStore.loadRun(bound.runId)).pipelineStateVersion,
    version,
  );

  const control = initControl(f);
  const migrationActivity = {
    actor: "runner",
    phase: "runtime",
    kind: "migrated",
    message: "Migrated run state.",
  };
  if (history === "migrations") {
    const lease = await f.runStore.acquireRunLease(bound.runId);
    try {
      await f.runStore.migrateRun(
        lease,
        {
          pipelineStateVersion: 3,
          pipelineState: initPipeline.migrations[2](legacy),
        },
        { activity: migrationActivity },
      );
    } finally {
      await lease.release();
    }
  } else if (history === "relabelled") {
    // A migration label on an ordinary transition grants no replay authority.
    const lease = await f.runStore.acquireRunLease(bound.runId);
    try {
      const saved = await f.runStore.loadRun(bound.runId);
      await f.runStore.transitionRun(
        lease,
        { pipelineState: { ...saved.pipelineState, revisionRounds: 1 } },
        { activity: migrationActivity },
      );
    } finally {
      await lease.release();
    }
  } else if (history === "envelope") {
    // A real version advance cannot carry an unrelated envelope change.
    const directory = await f.runStore.getRunDirectory(bound.runId);
    const saved = await f.runStore.loadRun(bound.runId);
    const updatedAt = new Date(Date.parse(saved.updatedAt) + 1).toISOString();
    const forged = {
      ...structuredClone(saved),
      revision: saved.revision + 1,
      updatedAt,
      pipelineStateVersion: initPipeline.stateVersion,
      pipelineState: {
        ...saved.pipelineState,
        answerRound: null,
        selectorBaseline: null,
        selectorCorrection: null,
      },
      sessionLineage: {
        ...saved.sessionLineage,
        children: [
          ...saved.sessionLineage.children,
          {
            ...saved.sessionLineage.children.at(-1),
            sessionId: "forged-child",
          },
        ],
      },
    };
    await fs.appendFile(
      join(directory, "events.jsonl"),
      `${JSON.stringify({
        schemaVersion: forged.schemaVersion,
        revision: forged.revision,
        runId: forged.runId,
        recordedAt: updatedAt,
        state: forged,
        activity: migrationActivity,
      })}\n`,
    );
    await fs.writeFile(
      join(directory, "state.json"),
      `${JSON.stringify(forged)}\n`,
    );
    assert.equal(
      (await f.runStore.loadRun(bound.runId)).revision,
      forged.revision,
    );
  }
  if (history !== "migrations") {
    await assert.rejects(control.runRespond(input), {
      code: "ERR_STALE_INPUT_REQUEST",
    });
    const rejected = await f.runStore.loadRun(bound.runId);
    assert.equal(rejected.pause.inputResponse, undefined);
    assert.ok(rejected.pipelineState.pendingEdit);
    assert.deepEqual(await fs.readFile(path), answered);
    return;
  }
  // Direct Runner callers cannot claim the journaled action without owning
  // its lease, even while another invocation holds it.
  const direct = {
    runId: input.runId,
    requestId: input.requestId,
    expectedRevision: input.expectedRevision,
    answers: input.answers,
    responseHash: hash(answered),
  };
  await assert.rejects(f.runner.submitInput(direct), {
    code: "ERR_STALE_INPUT_REQUEST",
  });
  const action = {
    key: input.idempotencyKey,
    tool: "run_respond",
    arguments: {
      runId: input.runId,
      requestId: input.requestId,
      expectedRevision: input.expectedRevision,
      answers: input.answers,
    },
  };
  const holder = await f.runStore.beginAction({ ...action, context: {} });
  try {
    assert.equal(holder.created, false);
    for (const handle of [undefined, { lease: {} }, { ...holder }])
      await assert.rejects(
        f.runner.submitInput(direct, {
          respondAction: { key: input.idempotencyKey, handle },
        }),
        { code: "ERR_STALE_INPUT_REQUEST" },
      );
  } finally {
    await holder.release();
  }
  // A genuine handle for a freshly created intent grants no replay authority,
  // even when its caller populated the response hash.
  const fresh = await f.runStore.beginAction({
    ...action,
    key: "fresh-direct-response",
    context: {
      runId: input.runId,
      requestId: input.requestId,
      expectedRevision: input.expectedRevision,
      responseHash: hash(answered),
      submittedRevision: null,
    },
  });
  try {
    assert.equal(fresh.created, true);
    await f.runStore.holdActionIntent(
      fresh,
      { ...action, key: "fresh-direct-response" },
      (_record, acquired) => {
        assert.equal(acquired.reopened, false);
        assert.throws(() => {
          acquired.reopened = true;
        }, TypeError);
        assert.throws(() => {
          acquired.context.responseHash = null;
        }, TypeError);
      },
    );
    await assert.rejects(
      f.runner.submitInput(direct, {
        respondAction: { key: "fresh-direct-response", handle: fresh },
      }),
      { code: "ERR_STALE_INPUT_REQUEST" },
    );
  } finally {
    await fresh.release();
  }
  assert.equal(
    (await f.runStore.loadRun(bound.runId)).pause.inputResponse,
    undefined,
  );
  await assert.rejects(
    control.runRespond({ ...input, idempotencyKey: "fresh-legacy-response" }),
    { code: "ERR_STALE_INPUT_REQUEST" },
  );
  await fs.writeFile(path, Buffer.concat([answered, Buffer.from("\n")]));
  await assert.rejects(control.runRespond(input), {
    code: "ERR_STALE_INPUT_REQUEST",
  });
  const migrated = await f.runStore.loadRun(bound.runId);
  assert.equal(migrated.pipelineStateVersion, initPipeline.stateVersion);
  assert.ok(migrated.revision > input.expectedRevision);
  assert.equal(migrated.pause.inputResponse, undefined);
  await fs.writeFile(path, answered);
  assert.deepEqual(await control.runRespond(input), {
    runId: bound.runId,
    requestId: input.requestId,
  });
  assert.deepEqual(await control.runRespond(input), {
    runId: bound.runId,
    requestId: input.requestId,
  });
  const done = await f.runStore.loadRunHistory(bound.runId);
  assert.equal(done.run.pipelineState.workflowState, "DONE");
  assert.equal(done.run.hashes.clarifications, hash(answered));
  assert.equal(
    done.events.filter(({ activity }) => activity?.kind === "submitted").length,
    1,
  );
  assert.deepEqual(await fs.readFile(path), answered);
  assert.equal((await fs.stat(path)).ino, identity);
}

test("the same MCP action recovers an interrupted legacy no-op receipt without replacing the transcript", async (t) => {
  for (const [name, receiptVersion, migrateAfterReceipt] of [
    ["read-only migration projection", 3, false],
    ["persisted migration after submission", 3, true],
    ["persisted migration before submission", initPipeline.stateVersion, false],
  ])
    await t.test(name, (t) =>
      legacyNoopReceiptRecovery(t, receiptVersion, migrateAfterReceipt),
    );
});

async function legacyNoopReceiptRecovery(
  t,
  receiptVersion,
  migrateAfterReceipt,
) {
  const f = await fixture(t, "external", "lazy");
  const path = join(f.taskPath, "clarifications.md");
  const text = "# Clarifications\n\n## Context\n";
  const bytes = Buffer.from(`\uFEFF${text}`);
  await fs.writeFile(path, bytes);
  const { dev, ino } = await fs.stat(path, { bigint: true });
  const bound = (await f.start({ proactiveClarification: true })).run;
  const { state: waiting } = await legacyRecord(f, bound);
  const before = await fs.stat(path, { bigint: true });
  const args = {
    runId: waiting.runId,
    requestId: waiting.pause.inputRequest.id,
    expectedRevision: waiting.revision,
    answers: [],
  };
  const input = { ...args, idempotencyKey: "legacy-noop" };
  const identity = {
    key: input.idempotencyKey,
    tool: "run_respond",
    arguments: args,
  };
  const legacyHash = hash(text);
  const pendingContext = {
    runId: args.runId,
    requestId: args.requestId,
    expectedRevision: args.expectedRevision,
    responseHash: legacyHash,
    submittedRevision: null,
  };
  const interrupted = createMcpControlPlane({
    runStore: f.runStore,
    launchRun: assert.fail,
    runner: {
      ...f.runner,
      async previewInput(request) {
        assert.deepEqual(request, args);
        assert.equal(
          (await f.runner.previewInput(request)).responseHash,
          hash(bytes),
        );
        return { responseHash: legacyHash };
      },
      async submitInput(...submission) {
        if (receiptVersion === 3) {
          // Reproduce the installed runtime's receipt boundary without running
          // current Runner admission, which would first persist v4.
          assert.deepEqual(submission[0], {
            ...args,
            responseHash: legacyHash,
          });
          const lease = await f.runStore.acquireRunLease(waiting.runId);
          try {
            const transcript =
              await createClarificationService().writeEditAnswers(
                waiting.pipelineState.pendingEdit,
                [],
                { expectedHash: legacyHash },
              );
            await f.runStore.transitionRun(
              lease,
              {
                pause: {
                  ...waiting.pause,
                  inputResponse: {
                    requestId: args.requestId,
                    transcriptHash: transcript.hash,
                  },
                },
              },
              {
                expectedRevision: waiting.revision,
                activity: {
                  actor: "runner",
                  phase: "clarification",
                  kind: "submitted",
                  message: "Pending user input was recorded.",
                },
              },
            );
          } finally {
            await lease.release();
          }
        } else {
          await f.runner.submitInput(...submission);
        }
        throw new Error("Interrupted after run receipt");
      },
    },
  });
  await assert.rejects(interrupted.runRespond(input), /after run receipt/u);
  assert.deepEqual(await fs.readFile(path), bytes);
  const submittedFile = await fs.stat(path, { bigint: true });
  assert.equal(submittedFile.mtimeNs, before.mtimeNs);
  assert.equal(submittedFile.ctimeNs, before.ctimeNs);
  assert.deepEqual(
    (await f.runStore.readAction(identity)).context,
    pendingContext,
  );
  const saved = await f.runStore.loadRun(args.runId);
  assert.equal(
    saved.revision,
    waiting.revision + (receiptVersion === 3 ? 1 : 2),
  );
  assert.equal(saved.pipelineStateVersion, receiptVersion);
  assert.deepEqual(saved.pause.inputResponse, {
    requestId: args.requestId,
    transcriptHash: hash(bytes),
  });
  assert.deepEqual(
    saved.pipelineState.pendingEdit,
    waiting.pipelineState.pendingEdit,
  );
  if (migrateAfterReceipt) {
    const lease = await f.runStore.acquireRunLease(saved.runId);
    try {
      await f.runStore.migrateRun(
        lease,
        {
          pipelineStateVersion: initPipeline.stateVersion,
          pipelineState: initPipeline.migrations[3](saved),
        },
        {
          activity: {
            actor: "runner",
            phase: "runtime",
            kind: "migrated",
            message: "Migrated run state.",
          },
        },
      );
    } finally {
      await lease.release();
    }
  }
  f.restart();
  const control = initControl(f);
  assert.equal(
    (await f.runner.status(args.runId)).run.pipelineStateVersion,
    initPipeline.stateVersion,
  );
  await assert.rejects(
    control.runRespond({ ...input, requestId: "another-request" }),
    { code: "ERR_MCP_IDEMPOTENCY_CONFLICT" },
  );
  await assert.rejects(
    control.runRespond({ ...input, idempotencyKey: "fresh-noop" }),
    { code: "ERR_STALE_INPUT_REQUEST" },
  );
  const wrongHash = await f.runStore.beginAction({
    ...identity,
    key: "bad-digest",
    context: { ...pendingContext, responseHash: hash("Unrelated response") },
  });
  await wrongHash.release();
  await assert.rejects(
    control.runRespond({ ...input, idempotencyKey: "bad-digest" }),
    /Pending input request is stale/u,
  );
  await fs.appendFile(path, "\n");
  await assert.rejects(
    control.runRespond(input),
    /Pending input request is stale/u,
  );
  await fs.truncate(path, bytes.length);
  const { mtimeNs, ctimeNs } = await fs.stat(path, { bigint: true });
  const beforeRetry = await f.runStore.loadRun(args.runId);
  assert.equal(
    beforeRetry.revision,
    saved.revision + (migrateAfterReceipt ? 1 : 0),
  );
  assert.equal(
    beforeRetry.pipelineStateVersion,
    migrateAfterReceipt ? initPipeline.stateVersion : receiptVersion,
  );
  const receipt = { runId: args.runId, requestId: args.requestId };
  assert.deepEqual(await control.runRespond(input), receipt);
  assert.deepEqual(await control.runRespond(input), receipt);
  const action = await f.runStore.readAction(identity);
  assert.equal(action.context.responseHash, hash(bytes));
  assert.equal(action.context.submittedRevision, beforeRetry.revision);
  const done = await f.runStore.loadRunHistory(args.runId);
  assert.equal(done.run.pipelineState.workflowState, "DONE");
  assert.equal(done.run.hashes.clarifications, hash(bytes));
  assert.equal(
    done.events.filter(({ activity }) => activity?.kind === "submitted").length,
    1,
  );
  assert.deepEqual(await fs.readFile(path), bytes);
  const observed = await fs.stat(path, { bigint: true });
  assert.equal(observed.dev, dev);
  assert.equal(observed.ino, ino);
  assert.equal(observed.mtimeNs, mtimeNs);
  assert.equal(observed.ctimeNs, ctimeNs);
}

test("legacy settled and journaled appends present one fresh bound request without charging rounds", async (t) => {
  for (const shape of ["settled", "journaled"])
    await t.test(shape, async (t) => {
      const f = await fixture(t, "external", "lazy", {
        transformResult: asking(ACCEPTANCE),
      });
      const bound = (await f.start()).run;
      const path = bound.pipelineState.pendingEdit.transcriptPath;
      const before = (content) =>
        content.slice(0, content.indexOf("\n## Round 1"));
      // Settled: the append receipt before authorization. Journaled: the exact
      // result hash recorded before the original unmarked replacement.
      const { unmarked } = await legacyRecord(f, bound, {
        checkpoint: ({ pipelineState }) =>
          shape === "journaled"
            ? pipelineState.transcriptAppendHash !== null
            : pipelineState.questions.length > 0 &&
              !pipelineState.questionAppendPending &&
              pipelineState.pendingEdit === null,
      });
      if (shape === "journaled") await fs.writeFile(path, before(unmarked));
      const waiting = (await f.runner.resume({ runId: bound.runId })).run;
      assert.equal(waiting.pipelineState.clarificationRounds, 1);
      assert.notEqual(
        waiting.pause.inputRequest.id,
        bound.pause.inputRequest.id,
      );
      const content = await fs.readFile(path, "utf8");
      assert.ok(content.startsWith(unmarked));
      assert.equal(content.split("## Round 1").length, 3);
      assert.equal(content.split("<!-- agent-runner:round ").length, 2);
      const done = (
        await f.runner.resume({
          runId: (await answer(f, waiting, "Preserve node --test.")).runId,
        })
      ).run;
      assert.equal(done.pipelineState.workflowState, "DONE");
      assert.equal(done.pipelineState.clarificationRounds, 1);
    });
});

test("a copied older round cannot hide the selector in a cold legacy answer close", async (t) => {
  const f = await fixture(t, "integrated", "lazy", {
    transformResult: asking(
      [
        {
          question: "Which project is in scope?",
          whyItMatters: "Setup uses the inspected workspace.",
        },
      ],
      ACCEPTANCE,
    ),
  });
  const first = (await f.start({ settingOverrides: { placement: null } })).run;
  const firstAnswer = await answer(f, first, "Use the inspected workspace.");
  const bound = (await f.runner.resume({ runId: firstAnswer.runId })).run;
  const { state: legacy, unmarked } = await legacyRecord(f, bound);
  assert.equal(legacy.pipelineStateVersion, 3);
  assert.equal(legacy.pipelineState.clarificationRounds, 2);
  const path = legacy.pipelineState.pendingEdit.transcriptPath;
  const precedingRound = unmarked.slice(
    unmarked.indexOf("## Round 1"),
    unmarked.indexOf("## Round 2"),
  );
  assert.match(precedingRound, /^## Round 1\n/u);
  const answered = unmarked.replace(
    "<!-- Write the answer here. -->",
    "Preserve node --test.\nplacement: external",
  );
  assert.notEqual(answered, unmarked);
  const edited = `${answered}\n${precedingRound}`;
  await fs.writeFile(path, edited);
  const calls = f.calls.length;

  const corrected = (await f.runner.resume({ runId: legacy.runId })).run;
  assert.equal(corrected.pause?.reason, "selector_correction");
  assert.deepEqual(corrected.pipelineState.selectorCorrection, {
    action: "clarification-answers",
    reason: "unattributed",
  });
  assert.deepEqual(
    corrected.pipelineState.clarificationSelection,
    legacy.pipelineState.clarificationSelection,
  );
  assert.equal(
    corrected.pipelineState.clarificationRounds,
    legacy.pipelineState.clarificationRounds,
  );
  assert.deepEqual(
    corrected.pipelineState.questions,
    legacy.pipelineState.questions,
  );
  assert.notEqual(
    corrected.pause.inputRequest.id,
    legacy.pause.inputRequest.id,
  );
  assert.ok(corrected.pipelineState.answerRound);
  assert.equal(f.calls.length, calls);
  assert.equal(corrected.pipelineState.publication, null);
  const content = await fs.readFile(path);
  assert.deepEqual(
    content.subarray(0, Buffer.byteLength(edited)),
    Buffer.from(edited),
  );
  assert.equal(
    corrected.pipelineState.pendingEdit.preEditorHash,
    hash(content),
  );
});

test("legacy placement windows without an answer marker present fresh slots without charging rounds", async (t) => {
  const f = await fixture(t, "external", "lazy");
  const first = (await f.start({ proactiveClarification: true })).run;
  const roots = ["setup-a", "setup-b"].map((name) => join(f.root, name));
  const state = first.pipelineState;
  await legacyRecord(f, first, {
    patch: (saved) => {
      saved.pipelineState = {
        ...saved.pipelineState,
        pendingEdit: {
          ...state.pendingEdit,
          id: "legacy-placement-window",
          action: "clarification-answers",
        },
        pauseReason: "placement_conflict",
        clarificationReady: true,
        inspection: {
          ...state.inspection,
          roots: [...state.inspection.roots, ...roots],
          entries: [
            ...state.inspection.entries,
            ...roots.map((path) => ({ path, kind: "missing", hash: null })),
          ],
          scopeBindings: [
            ...state.inspection.scopeBindings,
            ...roots.map((path) => ({ path, hash: hash(path) })),
          ],
          candidates: roots.map((rootPath) => ({
            configurationPath: join(rootPath, "agent-runner.json"),
            placement: "external",
            rootPath,
            artifactPath: join(rootPath, "artifacts"),
            protectionHash: hash(rootPath),
          })),
        },
      };
      saved.pause = {
        reason: "placement_conflict",
        resumeState: "CLARIFY",
        inputRequest: {
          ...saved.pause.inputRequest,
          id: "legacy-placement-window",
          questions: [
            {
              id: "q1",
              question:
                "Select the infrastructure placement and exact configuration path from the inspected candidates.",
              rationale:
                "Competing setups cannot be merged or selected implicitly.",
              options: [],
            },
          ],
        },
      };
      return saved;
    },
  });
  const control = initControl(f);
  const legacy = await control.runStatus({ runId: first.runId });
  assert.equal(legacy.pendingInput, null);
  assert.deepEqual(legacy.pause.nextActions, [
    { type: "resume", action: null },
  ]);
  await assert.rejects(
    f.runner.previewInput({
      runId: first.runId,
      requestId: "legacy-placement-window",
      expectedRevision: first.revision,
      answers: [{ questionId: "q1", answer: "placement: external" }],
    }),
    { code: "ERR_STALE_INPUT_REQUEST" },
  );
  const presented = (await f.runner.resume({ runId: first.runId })).run;
  assert.equal(presented.pipelineState.clarificationRounds, 0);
  assert.equal(presented.pipelineState.answerRound.number, 1);
  assert.equal(presented.pipelineState.pauseReason, "clarification_required");
  assert.notEqual(presented.pause.inputRequest.id, "legacy-placement-window");
  const content = await fs.readFile(
    presented.pipelineState.pendingEdit.transcriptPath,
    "utf8",
  );
  assert.match(content, /^## Round 1$/mu);
  assert.match(content, /^<!-- Write the answer here\. -->$/mu);
  const status = await control.runStatus({ runId: first.runId });
  assert.equal(status.pendingInput.id, presented.pause.inputRequest.id);
  const preview = await f.runner.previewInput({
    runId: first.runId,
    requestId: presented.pause.inputRequest.id,
    expectedRevision: presented.revision,
    answers: [{ questionId: "q1", answer: "Retain the explicit selection." }],
  });
  assert.match(preview.responseHash, /^[a-f0-9]{64}$/u);
  assert.equal(f.calls.length, 0);
});

function capacityFailure() {
  return new WorkspaceSafetyError(
    "Private rejected evidence must not be retained.",
    {
      code: "ERR_WORKSPACE_PROOF_CAPACITY",
    },
  );
}

async function assertInspectionStop(f, runId, phase, constraint) {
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
  for (const origin of ["controls", "directory-open", "directory-verification"])
    await t.test(origin, async (t) => {
      let rejected = false;
      let directoryToReject;
      let verifyArmed = false;
      let runId;
      let f;
      f = await fixture(
        t,
        origin === "directory-verification" ? "integrated" : "external",
        "independent",
        {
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
            if (origin !== "controls") {
              directoryToReject = state.selection.rootPath;
              return;
            }
            rejected = true;
            throw new WorkspaceSafetyError("Private rejected evidence", {
              code: "ERR_WORKSPACE_INSPECTION",
              cause: Object.assign(new Error("Private rejected evidence"), {
                code: "EMFILE",
              }),
            });
          },
        },
      );
      const original = "Preserve the local validation policy.\n";
      if (origin === "directory-verification") {
        const guide = join(
          f.projectPath,
          "LOCAL_ARTIFACTS",
          "agent-runner",
          "rules.md",
        );
        await fs.mkdir(dirname(guide), { recursive: true });
        await fs.writeFile(guide, original);
      }
      if (origin !== "controls") {
        const nativeOpen = fs.open;
        const nativeRealpath = fs.realpath;
        const mockedOpen = t.mock.method(fs, "open", async (path, ...args) => {
          if (
            origin === "directory-open" &&
            path === directoryToReject &&
            !rejected
          ) {
            rejected = true;
            throw Object.assign(new Error("Private rejected evidence"), {
              code: "EMFILE",
              syscall: "open",
            });
          }
          const handle = await nativeOpen(path, ...args);
          if (
            origin === "directory-verification" &&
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
            if (
              origin === "directory-verification" &&
              verifyArmed &&
              !rejected &&
              path === directoryToReject
            ) {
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
      }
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
      if (origin === "directory-verification")
        assert.equal(await fs.readFile(guide.path, "utf8"), original);
      else await assert.rejects(fs.lstat(guide.path), { code: "ENOENT" });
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
});
