import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { parseRunnerConfiguration } from "../src/config/index.js";
import { preparationFixture as fixture } from "./support/runner-preparation.js";

test("admission applies the project overlay before source-scope relationships and retains strict final validation", async (t) => {
  const f = await fixture(t);
  await writeFile(
    join(f.projectPath, "runner.json"),
    JSON.stringify({
      schemaVersion: 1,
      pipelines: { audit: { sourceScope: "directory" } },
    }),
  );
  const runner = f.runner({
    loadConfiguration: async () =>
      parseRunnerConfiguration(
        JSON.stringify({
          schemaVersion: 1,
          defaultBackend: "codex",
          pipelines: { audit: { sourceScope: "git" } },
        }),
      ),
  });
  const input = {
    ...f.input,
    projectConfigurationPath: "runner.json",
    settingOverrides: {
      ...f.input.settingOverrides,
      excludePaths: ["generated"],
    },
  };
  assert.equal(
    (await runner.validateBoundary(input)).projectPath,
    f.projectPath,
  );
  const { run } = await runner.create(input);
  assert.equal(run.pipelineState.settings.sourceScope, "directory");
  assert.deepEqual(run.pipelineState.settings.excludePaths, ["generated"]);
  assert.deepEqual(run.workspacePreparation.policy.excludePaths, ["generated"]);
  for (const settings of [
    { sourceScope: "git", excludePaths: ["generated"] },
    { excludePaths: ["../outside"] },
  ])
    await assert.rejects(
      runner.create({ ...input, settingOverrides: settings }),
      { code: "ERR_INVALID_CONFIGURATION" },
    );
  assert.equal(f.scans, 0);
  assert.equal(f.probes.length, 0);
  assert.equal(f.calls.length, 0);
});
