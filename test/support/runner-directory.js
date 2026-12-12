import { createHash } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { planAuthoringPipeline } from "@agent-runner/plan-authoring";

import { createClarificationService } from "../../src/clarifications/index.js";
import { parseRunnerConfiguration } from "../../src/config/index.js";
import { createRunner } from "../../src/runner/index.js";
import { createRunStore } from "../../src/state/index.js";

export const digest = (value) =>
  createHash("sha256").update(JSON.stringify(value)).digest("hex");
export const noGit = new Proxy(
  {},
  {
    get() {
      throw new Error("Git must not be invoked.");
    },
  },
);

export async function directoryFixture(
  t,
  {
    contained = false,
    storeOptions = {},
    bindClarificationRoot = false,
    shouldDeclareClarificationArtifact = true,
  } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "runner-directory-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const repository = join(root, "project");
  const projectPath = contained ? join(repository, "content") : repository;
  const taskPath = join(root, "task");
  const stateRoot = join(root, "state");
  await mkdir(projectPath, { recursive: true });
  await mkdir(taskPath);
  await writeFile(join(taskPath, "task.md"), "Produce the agreed report.\n");
  await writeFile(join(projectPath, "input.txt"), "frozen input\n");
  const probes = [];
  const calls = [];
  const adapter = {
    async probe(options) {
      probes.push(options);
      const access = options.access;
      return {
        version: "fixture-1",
        structuredOutput: true,
        declaredWorkspace: true,
        readOnly: access === "read-only",
        workspaceWrite: access === "workspace-write",
        autonomousWrite: access === "workspace-write",
        gitMetadataWriteBlocked: true,
        remoteWriteBlocked: true,
        nativeSessionContinuation: true,
        policyReceipt: {
          schemaVersion: 1,
          fingerprint: digest(options),
          supportedAccess: [access],
        },
      };
    },
    async run(request) {
      calls.push(request);
      return { structured: {}, sessionId: "opaque-child" };
    },
  };
  const store = createRunStore({ stateRoot, ...storeOptions });
  function runner(
    workflow,
    {
      selection,
      loadConfiguration,
      assertOutputPreparation,
      initialRoleAccess,
      roleAccess = { planner: ["read-only", "workspace-write"] },
      resolveRoleAccess,
      ...options
    } = {},
  ) {
    const pipeline = {
      ...planAuthoringPipeline,
      stateVersion: 1,
      migrations: {},
      workspace: {
        kind: "directory",
        lease: "exclusive",
        inputPaths: ["input.txt"],
        outputPaths: ["out"],
        artifactPaths: shouldDeclareClarificationArtifact
          ? [join(taskPath, "clarifications.md")]
          : [],
      },
      resolveWorkspace: selection,
      assertOutputPreparation,
      resolveTaskInputs: undefined,
      roleAccess,
      resolveRoleAccess,
      initialRoleAccess,
      projections: { status: () => ({}), pause: () => null },
      validateResumeAction() {},
      workflow: {
        createState: ({ settings, clarificationRoot }) => ({
          workflowState: "CLARIFY",
          settings,
          repositoryBaseline: null,
          ...(bindClarificationRoot ? { clarificationRoot } : {}),
        }),
        validateRun() {},
        run: workflow,
      },
    };
    return createRunner({
      getPipeline: (id) => (id === pipeline.id ? pipeline : undefined),
      adapters: { codex: adapter },
      git: noGit,
      runStore: store,
      clarifications: createClarificationService({ interactive: false }),
      loadConfiguration:
        loadConfiguration ??
        (async () =>
          parseRunnerConfiguration(
            JSON.stringify({
              schemaVersion: 1,
              defaultBackend: "codex",
              pipelines: { "plan-authoring": { mode: "lazy" } },
            }),
          )),
      ...options,
    });
  }
  return {
    root,
    repository,
    projectPath,
    taskPath,
    stateRoot,
    store,
    adapter,
    calls,
    probes,
    runner,
    input: { pipelineId: "plan-authoring", projectPath, taskPath },
  };
}

export async function turn(runtime, run, access, phase) {
  const repository = await runtime.workspace.snapshot();
  await runtime.inactivity.before({
    role: "planner",
    checkpoint: phase,
    repository,
  });
  await runtime.startAgentTurn({ role: "planner", phase });
  await runtime.adapters.planner.run({
    cwd: run.projectPath,
    access,
    prompt: "Inspect the declared workspace.",
    schema: {
      type: "object",
      properties: {},
      required: [],
      additionalProperties: false,
    },
  });
  await runtime.finishAgentTurn({ role: "planner", phase });
}
