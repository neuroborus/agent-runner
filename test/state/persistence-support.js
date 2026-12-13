import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createRunStore } from "../../src/state/index.js";

export function runInput(projectPath, taskPath) {
  return {
    pipelineId: "plan-execution",
    pipelineStateVersion: 1,
    projectPath,
    taskPath,
    roles: {
      reviewer: { backend: "claude", model: "sonnet" },
      worker: { backend: "codex", model: null },
    },
    counters: { fixRounds: 0 },
    hashes: { plan: "sha256:plan", task: "sha256:task" },
    pause: null,
    sourceSession: "codex:source-session",
    pipelineState: {
      arbitrationEpisodes: [],
      correctionRounds: [],
      workflowState: "CLARIFY",
    },
  };
}

export async function createFixture(
  t,
  {
    taskInsideProject = false,
    effort,
    storeOptions = {},
    makeInput = runInput,
    makeStore = createRunStore,
  } = {},
) {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-state-"));
  const projectPath = join(workspace, "project");
  const taskPath = taskInsideProject
    ? join(projectPath, "LOCAL_ARTIFACTS", "task")
    : join(workspace, "task");
  const stateRoot = join(workspace, "state");
  await Promise.all([
    mkdir(projectPath, { recursive: true }),
    mkdir(taskPath, { recursive: true }),
  ]);
  t.after(() => rm(workspace, { recursive: true, force: true }));

  const store = makeStore({ stateRoot, ...storeOptions });
  const input = makeInput(projectPath, taskPath);
  if (effort !== undefined) input.roles.worker.effort = effort;
  const created = await store.createRun(input);
  t.after(() => created.lease.release().catch(() => {}));
  return { created, projectPath, stateRoot, store, taskPath, workspace };
}
