import assert from "node:assert/strict";
import test from "node:test";

import {
  createWorkspaceService,
  WorkspaceSafetyError,
} from "../../src/workspace/index.js";

test(
  "Windows Workspace refuses filesystem operations before I/O",
  { skip: process.platform !== "win32" },
  async () => {
    const noFilesystem = new Proxy(
      {},
      {
        get() {
          assert.fail("Workspace accessed the filesystem adapter");
        },
      },
    );
    const workspace = createWorkspaceService({
      fileSystem: noFilesystem,
      syncFileSystem: noFilesystem,
    });
    const unavailable = {
      name: WorkspaceSafetyError.name,
      code: "ERR_WORKSPACE_UNSUPPORTED_PLATFORM",
    };
    const request = {
      workspacePath: "C:\\work",
      projectPath: "C:\\work",
      stateRoot: "C:\\state",
      path: "C:\\work\\input.txt",
      paths: [],
      evidence: { entries: [] },
    };
    for (const method of [
      "inspect",
      "inspectPath",
      "inspectControls",
      "exclusionPath",
      "hasFileIsolationDrift",
      "readFile",
      "snapshot",
      "snapshotInputs",
      "inspectInfrastructure",
      "inspectInfrastructureDirectory",
      "publishInfrastructureDirectory",
      "publishInfrastructureFile",
      "reportArtifact",
      "inspectOutputDirectory",
      "prepareOutputDirectory",
    ]) {
      await assert.rejects(
        () => workspace[method](request),
        unavailable,
        method,
      );
    }
    assert.throws(
      () => workspace.verifyControlRoutesSync(request),
      unavailable,
    );
    assert.equal(
      workspace.snapshotBaseline({
        schemaVersion: 1,
        workspacePath: request.workspacePath,
        outputPaths: [],
        entries: [],
        linkResolutions: [],
      }).entryCount,
      0,
    );
  },
);
