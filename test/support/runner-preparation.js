import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseRunnerConfiguration } from "../../src/config/index.js";
import { createRunner } from "../../src/runner/index.js";
import { createRunStore } from "../../src/state/index.js";
import { createWorkspaceService } from "../../src/workspace/index.js";

const digest = (value) =>
  createHash("sha256").update(JSON.stringify(value)).digest("hex");

export async function preparationFixture(t) {
  const root = await mkdtemp(join(tmpdir(), "runner-preparation-"));
  const projectPath = join(root, "project");
  const taskPath = join(root, "task");
  const stateRoot = join(root, "state");
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  await writeFile(join(projectPath, "source.txt"), "Original source\n");
  await writeFile(join(taskPath, "task.md"), "Audit the whole workspace.\n");
  t.after(() => rm(root, { recursive: true, force: true }));
  const store = createRunStore({ stateRoot });
  const workspace = createWorkspaceService();
  const f = {
    root,
    projectPath,
    taskPath,
    stateRoot,
    store,
    gate: null,
    scans: 0,
    probes: [],
    calls: [],
  };
  const adapter = {
    async probe(request) {
      f.probes.push(request);
      assert.equal(request.workspacePolicy.kind, "directory");
      return {
        version: "fixture",
        readOnly: true,
        structuredOutput: true,
        declaredWorkspace: true,
        remoteWriteBlocked: true,
        nativeSessionContinuation: true,
        policyReceipt: {
          schemaVersion: 1,
          fingerprint: digest(request),
          supportedAccess: ["read-only"],
        },
      };
    },
    async run(request) {
      f.calls.push(request);
      assert.equal(request.access, "read-only");
      const evidence = JSON.parse(request.prompt.split("\n").at(-1));
      return {
        sessionId: "audit-child",
        structured:
          f.calls.length === 1
            ? {
                status: "READY",
                questions: [],
                reason: "",
                inputs: {
                  scope: ["Whole workspace"],
                  references: [],
                  exclusions: [],
                  criteria: ["Established rules"],
                },
              }
            : {
                status: "COMPLETE",
                snapshotFingerprint: evidence.snapshotFingerprint,
                candidates: [],
                limitations: [],
                hypotheses: [],
                reportCorrections: [],
              },
      };
    },
  };
  f.adapter = adapter;
  f.runner = (options = {}) =>
    createRunner({
      runStore: store,
      git: new Proxy(
        {},
        {
          get: () =>
            assert.fail("Ordinary audit preparation must not invoke Git."),
        },
      ),
      adapters: { codex: adapter },
      loadConfiguration: async () =>
        parseRunnerConfiguration(
          JSON.stringify({ schemaVersion: 1, defaultBackend: "codex" }),
        ),
      workspace: {
        ...workspace,
        async inspect(declarations, traversal = {}) {
          f.scans++;
          const gate = f.gate;
          if (gate !== null) {
            f.gate = null;
            assert.ok(
              traversal.signal,
              "Preparation traversal must be cancellable.",
            );
          }
          return workspace.inspect(declarations, {
            ...traversal,
            ...(gate === null
              ? {}
              : { onProgress: () => gate.hold(traversal.signal) }),
          });
        },
      },
      ...options,
    });
  f.input = {
    pipelineId: "audit",
    projectPath,
    taskPath,
    settingOverrides: { mode: "lazy" },
  };
  return f;
}
