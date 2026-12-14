import assert from "node:assert/strict";
import { mkdir, rm } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  assertDirectoryMutationRejected,
  createFixture,
  hasDiagnostic,
  scopedDirectoryWorkspace,
} from "./codex-fixture.js";

test("binds a 257-root strict-files selection and rejects a replaced selected file", async (t) => {
  const directory = await scopedDirectoryWorkspace(t);
  const fixture = createFixture({ version: "0.164.0" });
  const options = {
    access: "read-only",
    workspacePolicy: directory.workspacePolicy,
  };
  const strictFilesOptions = {
    ...options,
    workspacePolicy: {
      ...directory.workspacePolicy,
      inspectionFilesOnly: true,
      inspectionPaths: [
        ...Array.from({ length: 256 }, (_, index) =>
          join(directory.cwd, `missing-${index}.md`),
        ),
        // The selected file sorts after every missing root.
        directory.selectedFile,
      ],
    },
  };
  assert.equal(
    (await fixture.adapter.probe(strictFilesOptions)).declaredWorkspace,
    true,
  );
  await rm(directory.selectedFile);
  await mkdir(directory.selectedFile);
  await assert.rejects(
    fixture.adapter.probe(strictFilesOptions),
    hasDiagnostic("ERR_CODEX_ISOLATION", "isolation_workspace_policy"),
  );
  assert.equal(fixture.processes.length, 0);
});

test("rejects protected input, configuration, control and read-only output mutations", async (t) => {
  for (const target of [
    "input",
    "configuration",
    "control",
    "read-only-output",
  ]) {
    await t.test(target, (t) => assertDirectoryMutationRejected(t, target));
  }
});
