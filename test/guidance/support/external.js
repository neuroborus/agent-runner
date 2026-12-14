import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { fixture } from "./index.js";

export async function externalFixture(t, options) {
  const f = await fixture(t, options);
  const rootPath = join(f.root, "infrastructure");
  await mkdir(rootPath);
  const projectConfigurationPath = join(rootPath, "agent-runner.json");
  const configuration = {
    schemaVersion: 1,
    infrastructure: {
      schemaVersion: 1,
      placement: "external",
      projectPath: f.projectPath,
      rootPath,
    },
    artifactRoot: "artifacts",
  };
  await writeFile(projectConfigurationPath, JSON.stringify(configuration));
  const selectors = { projectPath: f.projectPath, projectConfigurationPath };
  return {
    ...f,
    rootPath,
    configuration,
    selectors,
    externalPath: join(rootPath, "artifacts", "agent-runner", "rules.md"),
    updateInput: (content, values) =>
      f.request(content, { ...selectors, ...values }),
  };
}
