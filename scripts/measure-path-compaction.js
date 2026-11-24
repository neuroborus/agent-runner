import assert from "node:assert/strict";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";

import { createWorkspaceService } from "../src/workspace/index.js";
import { compactPaths, within } from "../src/workspace/paths.js";

if (process.argv.length !== 3 || process.argv[2] !== "--enable") {
  console.error("Usage: node scripts/measure-path-compaction.js --enable");
  process.exit(1);
}

function formerCompactPaths(paths) {
  return [...new Set(paths)]
    .sort()
    .filter(
      (path, index, all) =>
        !all.some((parent, other) => other !== index && within(parent, path)),
    );
}

const elapsed = (started) => (performance.now() - started).toFixed(2);

for (const count of [250, 1000, 4000]) {
  const paths = Array.from({ length: count }, (_, index) =>
    resolve("/fixture", "leaves", `leaf-${count - index}`),
  );
  const formerStart = performance.now();
  const former = formerCompactPaths(paths);
  const formerMs = elapsed(formerStart);
  const trieStart = performance.now();
  const compacted = compactPaths(paths);
  const trieMs = elapsed(trieStart);
  assert.deepEqual(compacted, former);
  console.log(
    `${count} leaves | all-pairs ${formerMs} ms | trie ${trieMs} ms | complete, equal results`,
  );
}

const root = await mkdtemp(join(await realpath(tmpdir()), "path-compaction-"));
try {
  const workspacePath = join(root, "project");
  const fileCount = 256;
  await mkdir(workspacePath);
  for (let index = 0; index < fileCount; index += 1) {
    await writeFile(join(workspacePath, `leaf-${index}.txt`), "sample\n");
  }

  const service = createWorkspaceService();
  const inspectStart = performance.now();
  const inspection = await service.inspect({
    workspacePath,
    stateRoot: join(root, "state"),
  });
  const inspectMs = elapsed(inspectStart);
  const snapshotStart = performance.now();
  const snapshot = await service.snapshot({ inspection });
  const snapshotMs = elapsed(snapshotStart);
  const capturedFiles = snapshot.entries.filter(
    ({ path, kind }) => kind === "file" && dirname(path) === workspacePath,
  );
  assert.equal(capturedFiles.length, fileCount);
  console.log(`inspect | ${fileCount} files | ${inspectMs} ms | complete`);
  console.log(
    `snapshot | ${snapshot.entries.length} entries | ${snapshotMs} ms | complete`,
  );
} finally {
  await rm(root, { recursive: true, force: true });
}
