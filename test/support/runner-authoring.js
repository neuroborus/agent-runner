import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createClarificationService } from "../../src/clarifications/index.js";
import { parseRunnerConfiguration } from "../../src/config/index.js";
import { createRunner } from "../../src/runner/index.js";
import { createRunStore } from "../../src/state/index.js";

export const criteria = [
  {
    id: "traceability",
    condition: "Trace each conclusion to the supplied evidence.",
  },
];
export const emptyDecision = {
  question: "",
  options: [],
  whyBlocked: "",
  evidence: [],
};

export async function authoringFixture(
  t,
  settings = {},
  { git, claude = false, wrapStore = (store) => store } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "runner-custom-authoring-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const projectPath = join(root, "workspace");
  const taskPath = join(projectPath, "task");
  await mkdir(taskPath, { recursive: true });
  await writeFile(
    join(taskPath, "task.md"),
    "Plan an evidence-based summary.\n",
  );
  await writeFile(
    join(projectPath, "criteria.md"),
    "Trace each conclusion to supplied evidence.\n",
  );
  const source = join(root, "source.md");
  await writeFile(source, "Supplied evidence.\n");
  const calls = [];
  const probes = [];
  const stateRoot = join(root, "state");
  const runStore = wrapStore(createRunStore({ stateRoot }));
  let configuration = {
    schemaVersion: 1,
    defaultBackend: "codex",
    pipelines: { "plan-authoring": settings },
  };
  const queue = [];
  const adapter = {
    async probe(request) {
      probes.push(request);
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
      assert.ok(queue.length > 0, "Unexpected model turn");
      const next = queue.shift();
      return {
        output: "structured",
        structured: typeof next === "function" ? await next(request) : next,
        sessionId:
          request.session?.mode === "continue"
            ? request.session.id
            : `child-${calls.length}`,
      };
    },
  };
  const createAuthoringRunner = (store) =>
    createRunner({
      adapters: { codex: adapter, ...(claude ? { claude: adapter } : {}) },
      runStore: store,
      clarifications: createClarificationService({ interactive: false }),
      git:
        git ??
        new Proxy(
          {},
          {
            get() {
              throw new Error(
                "Commit selection requires Git; custom selection must not inspect Git.",
              );
            },
          },
        ),
      loadConfiguration: async () =>
        parseRunnerConfiguration(JSON.stringify(configuration)),
    });
  const runner = createAuthoringRunner(runStore);
  return {
    projectPath,
    taskPath,
    root,
    source,
    calls,
    probes,
    queue,
    runner,
    runStore,
    setConfiguration(value) {
      configuration = value;
    },
    // A fresh store and Runner read the same durable state without caches.
    reopen() {
      const store = createRunStore({ stateRoot });
      return { runStore: store, runner: createAuthoringRunner(store) };
    },
    input: { pipelineId: "plan-authoring", projectPath, taskPath },
  };
}
