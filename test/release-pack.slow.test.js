import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { lstat, readFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";

import { assembleRelease, packRelease } from "../scripts/assemble-release.js";
import { prepareRuntime } from "../src/runtime/index.js";
import {
  assertReleaseDocumentation,
  runtimeFixtureDirectory,
} from "./support/index.js";

test("the actual npm archive contains the complete standalone application", async (t) => {
  const directory = await runtimeFixtureDirectory(t);
  const release = await assembleRelease({
    outputPath: join(directory, "candidate"),
  });
  const packed = await packRelease(release);
  assert.equal(packed.files, release.manifest.files.length + 1);
  const runtime = await prepareRuntime({
    rootPath: release.packagePath,
    storageRoot: join(directory, "runtime"),
  });
  assert.equal(runtime.mode, "pinned");
  assert.equal((await lstat(runtime.executablePath)).mode & 0o777, 0o500);
  const application = await import(
    pathToFileURL(join(runtime.rootPath, "src/index.js"))
  );
  assert.equal(application.listPipelines().length, 5);
  assert.equal(release.manifest.dependencies.length, 10);
  assert.deepEqual(
    await readFile(join(runtime.rootPath, "docs/OPERATOR_GUIDE.md")),
    await readFile(new URL("../docs/OPERATOR_GUIDE.md", import.meta.url)),
  );
  await assertReleaseDocumentation(runtime.rootPath, release.manifest);
  for (const dependency of release.manifest.dependencies)
    assert.equal(
      (await lstat(join(release.packagePath, dependency.path))).isDirectory(),
      true,
    );
  assert.equal(
    (await lstat(join(release.packagePath, "bin/agent-run.js"))).mode & 0o111,
    0o111,
  );
  // Relocated Linux helpers keep their pinned bytes and executable modes.
  const entries = new Map(
    release.manifest.files.map((entry) => [entry.path, entry]),
  );
  const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
  for (const [path, sha256] of [
    [
      "src/platform/linux/native/scratch-rename-x64",
      "64f9fe32e5f87e9ba6929c0fcfff1f69d55247665fbbd219dd3e2aacb4d44b3d",
    ],
    [
      "src/platform/linux/native/scratch-rename-arm64",
      "e4a9f18dfd2f25b17dccf3dc95b8680d32b22f28c39137dfb3b9168a02fb145d",
    ],
  ]) {
    assert.equal(entries.get(path)?.mode, 0o755);
    assert.equal(entries.get(path).sha256, sha256);
    assert.equal(
      (await lstat(join(release.packagePath, path))).mode & 0o111,
      0o111,
    );
    assert.equal(digest(await readFile(join(runtime.rootPath, path))), sha256);
    assert.equal(
      (await lstat(join(runtime.rootPath, path))).mode & 0o777,
      0o500,
    );
  }
  for (const name of ["GO-LICENSE", "GO-PATENTS"]) {
    const path = `src/platform/linux/native/${name}`;
    assert.ok(entries.has(path));
    assert.deepEqual(
      await readFile(join(release.packagePath, path)),
      await readFile(new URL(`../${path}`, import.meta.url)),
    );
  }
  for (const path of entries.keys())
    assert.ok(!path.startsWith("src/platform/native/"), path);
});
