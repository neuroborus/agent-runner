import assert from "node:assert/strict";
import {
  chmod,
  lstat,
  mkdir,
  readFile,
  readdir,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";

import {
  inspectInstalledRuntimePackage,
  inspectRuntimeCandidate,
  prepareRuntime,
  resolveRuntimeRoot,
  RUNTIME_PAYLOAD_ENV,
} from "../src/runtime/index.js";
import {
  digest,
  resolveRuntimeLocationDecision,
} from "../src/runtime/contract.js";
import { readRuntimeSelection } from "../src/runtime/selection.js";
import { runtimeFixture } from "./support/index.js";
import { USER_FREE_PROJECTION } from "./support/runtime-owner-projections.js";

test("runtime storage uses separate deterministic user locations", () => {
  assert.equal(
    resolveRuntimeRoot({
      env: { HOME: "/home/example", XDG_DATA_HOME: "/data" },
      platform: "linux",
    }),
    "/data/agent-runner/runtime",
  );
  assert.equal(
    resolveRuntimeRoot({
      env: { HOME: "/home/example", XDG_DATA_HOME: "relative" },
      platform: "linux",
    }),
    "/home/example/.local/share/agent-runner/runtime",
  );
  assert.equal(
    resolveRuntimeRoot({ env: { HOME: "/home/example" }, platform: "darwin" }),
    "/home/example/Library/Application Support/agent-runner/runtime",
  );
  const base = "C:\\Users\\example\\Local";
  assert.deepEqual(
    resolveRuntimeLocationDecision({
      env: { LOCALAPPDATA: base },
      platform: "win32",
    }),
    { base, path: `${base}\\agent-runner\\runtime` },
  );
  for (const LOCALAPPDATA of ["\\relative", `${base}\\..\\elsewhere`])
    assert.throws(
      () => resolveRuntimeRoot({ env: { LOCALAPPDATA }, platform: "win32" }),
      {
        name: "RuntimePayloadError",
        message: "A safe absolute local application directory is required.",
      },
    );
});

async function fixtureCapture({ rootPath, manifest }) {
  const manifestBytes = await readFile(join(rootPath, "release-manifest.json"));
  const files = new Map(
    await Promise.all(
      manifest.files.map(async ({ path }) => [
        path,
        await readFile(join(rootPath, path)),
      ]),
    ),
  );
  return { manifestBytes, files, retirementVerified: true };
}

test("held startup passes verified installed bytes and an explicit base to publication", async (t) => {
  const f = await runtimeFixture(t);
  const capture = await fixtureCapture(f);
  const { manifestBytes, files } = capture;
  const id = digest(manifestBytes);
  const pinned = join(
    f.storageRoot,
    "payloads",
    `.payload-${id}-00000000-0000-4000-8000-000000000001`,
  );
  const publishRuntimePayload = t.mock.fn(async (location, source) => {
    assert.deepEqual(location, { path: f.storageRoot, base: f.directory });
    assert.equal(source.id, id);
    assert.deepEqual(source.manifestBytes, manifestBytes);
    assert.deepEqual(source.files, files);
    return pinned;
  });
  const runtimePackage = {
    async captureRuntimePackage(path, { declare }) {
      assert.equal(path, f.rootPath);
      assert.equal(declare(manifestBytes).size, files.size);
      return capture;
    },
    publishRuntimePayload,
  };
  for (const storageRoot of [
    f.rootPath,
    join(f.directory, ".AGENTS", "runtime"),
  ])
    await assert.rejects(
      prepareRuntime({ ...f, storageRoot, runtimePackage }),
      {
        message: "Runtime storage overlaps application or control storage.",
      },
    );
  assert.equal(publishRuntimePayload.mock.callCount(), 0);

  const context = await prepareRuntime({ ...f, runtimePackage });
  assert.equal(context.rootPath, pinned);
  assert.equal(context.installationPath, f.rootPath);
  assert.equal(context.executablePath, join(pinned, "bin/agent-run.js"));
  assert.equal(context.payloadId, id);
  assert.equal(publishRuntimePayload.mock.callCount(), 1);
});

test("held selection requires verified stored bytes and preserves the outer installation", async (t) => {
  const f = await runtimeFixture(t);
  const capture = await fixtureCapture(f);
  const { manifestBytes, files } = capture;
  const version = "2.0.0";
  const storedMetadata = Buffer.from(
    JSON.stringify({ ...JSON.parse(files.get("package.json")), version }),
  );
  const storedFiles = new Map(files).set("package.json", storedMetadata);
  const storedManifest = Buffer.from(
    JSON.stringify({
      ...f.manifest,
      version,
      files: f.manifest.files.map((entry) =>
        entry.path === "package.json"
          ? {
              ...entry,
              size: storedMetadata.length,
              sha256: digest(storedMetadata),
            }
          : entry,
      ),
    }),
  );
  const payloadId = digest(storedManifest);
  const rootPath = join(
    f.storageRoot,
    "payloads",
    `.payload-${payloadId}-00000000-0000-4000-8000-000000000001`,
  );
  // The Linux publisher requires owned 0700 storage and payloads parents.
  await mkdir(join(f.storageRoot, "payloads"), {
    recursive: true,
    mode: 0o700,
  });
  await mkdir(rootPath);
  // Only the held capture supplies the selected metadata.
  await writeFile(
    join(rootPath, "package.json"),
    '{"name":"@sample/unverified"}',
  );
  const member = "src/late.js";
  const changed = Buffer.from(storedFiles.get(member));
  changed[0] ^= 1;
  let capturedFiles = new Map(storedFiles).set(member, changed);
  const inspectStoredPayload = t.mock.fn(async (path, { declare }) => {
    assert.equal(path, rootPath);
    declare(storedManifest);
    return {
      payloadId,
      manifestBytes: storedManifest,
      files: capturedFiles,
      retirementVerified: true,
    };
  });
  const runtimePackage = {
    captureRuntimePackage: t.mock.fn(async (path, { declare }) => {
      assert.equal(path, f.rootPath);
      declare(manifestBytes);
      return capture;
    }),
    inspectStoredPayload,
  };
  const { nodeIdentity, nodePath, nodeVersion } = await prepareRuntime(f);
  const prepare = () =>
    prepareRuntime({
      ...f,
      runtimePackage,
      selectActive: true,
      async readSelection() {
        assert.ok(
          runtimePackage.captureRuntimePackage.mock.callCount() >
            inspectStoredPayload.mock.callCount(),
        );
        return {
          rootPath,
          payloadId,
          executablePath: join(rootPath, "bin/agent-run.js"),
          nodeIdentity,
          nodePath,
          nodeVersion,
        };
      },
    });
  await assert.rejects(prepare(), {
    code: "ERR_RUNTIME_PAYLOAD",
    reason: "content",
    path: member,
    retirementVerified: true,
  });
  capturedFiles = storedFiles;
  const selected = await prepare();
  assert.equal(selected.rootPath, rootPath);
  assert.equal(selected.installationPath, f.rootPath);
  assert.equal(selected.payloadId, payloadId);
  assert.equal(Object.isFrozen(selected), true);
});

test("complete immutable payloads survive outer replacement and retain delayed resources", async (t) => {
  const f = await runtimeFixture(t);
  await writeFile(
    join(f.rootPath, ".agent-runner.json"),
    "legacy settings stay outside\n",
  );
  // Off Windows the installed-package entry is the candidate projection.
  assert.deepEqual(
    await inspectInstalledRuntimePackage(f.rootPath),
    await inspectRuntimeCandidate(f.rootPath),
  );
  const runtime = await prepareRuntime(f);
  assert.equal(runtime.mode, "pinned");
  assert.equal(runtime.installationPath, f.rootPath);
  assert.equal((await lstat(runtime.rootPath)).mode & 0o777, 0o500);
  assert.equal((await lstat(runtime.executablePath)).mode & 0o777, 0o500);
  await assert.rejects(readFile(join(runtime.rootPath, ".agent-runner.json")), {
    code: "ENOENT",
  });
  await rename(f.rootPath, join(f.directory, "previous-installation"));
  await mkdir(f.rootPath);
  await writeFile(join(f.rootPath, "package.json"), "invalid replacement\n");
  const application = await import(
    pathToFileURL(join(runtime.rootPath, "src/index.js"))
  );
  assert.equal(await application.delayed(), "original");
  assert.equal(await application.dependencyValue(), "original dependency");
  assert.equal(
    await readFile(join(runtime.rootPath, "docs/OPERATOR_GUIDE.md"), "utf8"),
    "# Original complete guide\n",
  );
  const selected = await prepareRuntime({ rootPath: runtime.rootPath });
  assert.equal(selected.rootPath, runtime.rootPath);
  assert.equal(selected.payloadId, runtime.payloadId);
});

test("detached startup rejects changed payload, executable and Node identities", async (t) => {
  const f = await runtimeFixture(t);
  const runtime = await prepareRuntime(f);
  for (const changed of [
    { ...runtime, payloadId: "b".repeat(64) },
    { ...runtime, executablePath: join(f.rootPath, "bin/agent-run.js") },
    { ...runtime, nodeVersion: "v0.0.0" },
    { ...runtime, nodeIdentity: { ...runtime.nodeIdentity, ino: "0" } },
  ]) {
    await assert.rejects(
      prepareRuntime({
        rootPath: runtime.rootPath,
        environment: { [RUNTIME_PAYLOAD_ENV]: JSON.stringify(changed) },
      }),
    );
  }
  const resumed = await prepareRuntime({
    rootPath: runtime.rootPath,
    environment: { [RUNTIME_PAYLOAD_ENV]: JSON.stringify(runtime) },
  });
  assert.equal(resumed.installationPath, f.rootPath);
  assert.equal(resumed.payloadId, runtime.payloadId);
});

test("interrupted preparation is never adopted and a fresh attempt publishes complete bytes", async (t) => {
  const f = await runtimeFixture(t);
  let partial;
  await assert.rejects(
    prepareRuntime({
      ...f,
      beforePublish({ preparationPath }) {
        partial = preparationPath;
        throw new Error("interrupted");
      },
    }),
    /interrupted/u,
  );
  const published = async () =>
    (await readdir(join(f.storageRoot, "payloads"))).filter((name) =>
      /^[a-f0-9]{64}$/u.test(name),
    );
  assert.equal((await published()).length, 0);
  await assert.rejects(prepareRuntime({ rootPath: partial }));
  const selected = await prepareRuntime(f);
  assert.equal((await lstat(partial)).isDirectory(), true);
  assert.notEqual(selected.rootPath, partial);
  assert.equal((await published()).length, 1);
  assert.equal((await prepareRuntime(f)).rootPath, selected.rootPath);
});

test("concurrent complete preparations converge without adopting partial or substituted targets", async (t) => {
  const f = await runtimeFixture(t);
  const ready = Promise.withResolvers();
  let arrivals = 0;
  const beforePublish = async () => {
    if (++arrivals === 2) ready.resolve();
    await ready.promise;
  };
  const settled = await Promise.allSettled([
    prepareRuntime({ ...f, beforePublish }),
    prepareRuntime({ ...f, beforePublish }),
  ]);
  for (const result of settled)
    assert.equal(result.status, "fulfilled", result.reason?.stack);
  const results = settled.map((result) => result.value);
  assert.equal(results[0].rootPath, results[1].rootPath);
  assert.equal(results[0].payloadId, results[1].payloadId);
});

test("publication preserves an empty destination appearing after the final absence check", async (t) => {
  const f = await runtimeFixture(t);
  let target;
  let identity;
  await assert.rejects(
    prepareRuntime({
      ...f,
      async beforePublish({ payloadId }) {
        target = join(f.storageRoot, "payloads", payloadId);
        await mkdir(target, { mode: 0o700 });
        identity = await lstat(target, { bigint: true });
      },
    }),
  );
  const actual = await lstat(target, { bigint: true });
  for (const key of ["dev", "ino", "mode", "uid", "mtimeNs", "ctimeNs"])
    assert.equal(actual[key], identity[key]);
  assert.deepEqual(await readdir(target), []);
});

test("sealing rejects replaced preparation directories and leaves linked targets unchanged", async (t) => {
  for (const replaced of ["root", "nested"]) {
    await t.test(replaced, async (t) => {
      const f = await runtimeFixture(t);
      const outside = join(f.directory, "unrelated");
      await mkdir(outside, { mode: 0o750 });
      const file = join(outside, "index.js");
      await writeFile(file, "unchanged unrelated bytes\n", { mode: 0o640 });
      const before = [(await lstat(outside)).mode, (await lstat(file)).mode];
      await assert.rejects(
        prepareRuntime({
          ...f,
          async beforeSeal({ preparationPath }) {
            const original =
              replaced === "root"
                ? preparationPath
                : join(preparationPath, "src");
            await rename(original, join(f.directory, "saved-preparation"));
            await symlink(outside, original);
          },
        }),
      );
      assert.deepEqual(
        [(await lstat(outside)).mode, (await lstat(file)).mode],
        before,
      );
      assert.equal(await readFile(file, "utf8"), "unchanged unrelated bytes\n");
    });
  }
});

test("runtime rejects missing, extra, aliased and drifting content without repairing payloads", async (t) => {
  for (const scenario of [
    "missing",
    "extra",
    "link",
    "stored-drift",
    "stored-missing",
    "storage-link",
    "unsafe-permissions",
    "source-overlap",
    "manifest-omission",
    "dependency-omission",
    "bootstrap-omission",
    "payload-parent-permissions",
    "payload-storage-permissions",
    "publication-outside",
  ]) {
    await t.test(scenario, async (t) => {
      const f = await runtimeFixture(t);
      let damagedFile;
      if (scenario === "missing") await rm(join(f.rootPath, "src/late.js"));
      if (scenario === "extra")
        await writeFile(join(f.rootPath, ".env"), "local-only\n");
      if (scenario === "link") {
        await rm(join(f.rootPath, "src/late.js"));
        await symlink(
          join(f.rootPath, "src/index.js"),
          join(f.rootPath, "src/late.js"),
        );
      }
      if (scenario === "stored-drift") {
        const runtime = await prepareRuntime(f);
        const file = join(runtime.rootPath, "src/late.js");
        damagedFile = file;
        await chmod(file, 0o600);
        await writeFile(file, 'export const marker = "drifted";\n');
        await chmod(file, 0o400);
      }
      if (scenario === "stored-missing") {
        const runtime = await prepareRuntime(f);
        const directory = join(runtime.rootPath, "src");
        await chmod(directory, 0o700);
        await rm(join(directory, "late.js"));
        await chmod(directory, 0o500);
      }
      if (scenario === "storage-link") {
        await mkdir(join(f.directory, "elsewhere"));
        await symlink(join(f.directory, "elsewhere"), f.storageRoot);
      }
      if (scenario === "unsafe-permissions") {
        await mkdir(f.storageRoot);
        await chmod(f.storageRoot, 0o755);
        assert.equal((await lstat(f.storageRoot)).mode & 0o777, 0o755);
      }
      if (scenario === "publication-outside") {
        const runtime = await prepareRuntime(f);
        const reference = join(f.storageRoot, "payloads", runtime.payloadId);
        await rm(reference);
        await symlink(f.rootPath, reference);
      }
      if (scenario === "source-overlap")
        f.storageRoot = join(f.rootPath, "runtime");
      if (scenario === "manifest-omission") {
        f.manifest.files = f.manifest.files.filter(
          (file) => file.path !== "docs/OPERATOR_GUIDE.md",
        );
        await writeFile(
          join(f.rootPath, "release-manifest.json"),
          JSON.stringify(f.manifest),
        );
      }
      if (scenario === "dependency-omission") {
        f.manifest.dependencies = [];
        await writeFile(
          join(f.rootPath, "release-manifest.json"),
          JSON.stringify(f.manifest),
        );
      }
      if (scenario === "bootstrap-omission") {
        f.manifest.files = f.manifest.files.filter(
          (file) => file.path !== "src/runtime/bootstrap.js",
        );
        await rm(join(f.rootPath, "src/runtime/bootstrap.js"));
        await writeFile(
          join(f.rootPath, "release-manifest.json"),
          JSON.stringify(f.manifest),
        );
      }
      let inspected = f;
      if (
        scenario === "payload-parent-permissions" ||
        scenario === "payload-storage-permissions"
      ) {
        const runtime = await prepareRuntime(f);
        await chmod(
          scenario === "payload-parent-permissions"
            ? join(f.storageRoot, "payloads")
            : f.storageRoot,
          0o755,
        );
        inspected = { rootPath: runtime.rootPath };
      }
      await assert.rejects(prepareRuntime(inspected));
      if (scenario === "stored-drift") {
        assert.match(await readFile(damagedFile, "utf8"), /drifted/u);
      }
    });
  }
});

test("linked checkouts remain development managed without creating runtime storage", async (t) => {
  const f = await runtimeFixture(t);
  await rm(join(f.rootPath, "release-manifest.json"));
  await mkdir(join(f.rootPath, ".git"));
  await writeFile(
    join(f.rootPath, "package.json"),
    JSON.stringify({ workspaces: ["packages/*"] }),
  );
  const link = join(f.directory, "linked-checkout");
  await symlink(f.rootPath, link);
  const selected = await prepareRuntime({
    ...f,
    rootPath: await realpath(link),
    selectActive: true,
    stateRoot: join(f.directory, "absent-state"),
  });
  assert.equal(selected.mode, "development");
  assert.equal(selected.rootPath, f.rootPath);
  await assert.rejects(lstat(f.storageRoot), { code: "ENOENT" });
});

test("unknown forward runtime selections preserve progress and block pre-import startup", async (t) => {
  const f = await runtimeFixture(t);
  const stateRoot = join(f.directory, "state");
  const admissionPath = join(stateRoot, "runtime-admission");
  await mkdir(admissionPath, { recursive: true, mode: 0o700 });
  const path = join(admissionPath, "runtime.json");
  const bytes = JSON.stringify({ schemaVersion: 3, progress: "retained" });
  await writeFile(path, bytes, { mode: 0o600 });
  await assert.rejects(
    prepareRuntime({ ...f, selectActive: true, stateRoot }),
    { code: "ERR_RUNTIME_SELECTION_VERSION" },
  );
  assert.equal(await readFile(path, "utf8"), bytes);
  await assert.rejects(lstat(f.storageRoot), { code: "ENOENT" });
});

test("startup verifies the installed payload before observing pending publication", async (t) => {
  const f = await runtimeFixture(t);
  const application = join(f.rootPath, "src/index.js");
  const original = await readFile(application);
  const stateRoot = join(f.directory, "state");
  const observeProjection = t.mock.fn(async (location, reservation) => {
    assert.deepEqual(location, { path: stateRoot, base: f.directory });
    assert.deepEqual(reservation, {
      name: ".record-publication",
      maxBytes: 8 * 1024,
    });
    return { status: "pending" };
  });
  const prepare = () =>
    prepareRuntime({
      ...f,
      selectActive: true,
      stateRoot,
      readSelection: (root, options) =>
        readRuntimeSelection(root, { ...options, observeProjection }),
    });

  await writeFile(application, "export const changed = true;\n");
  await assert.rejects(prepare(), {
    message: "Application content disagrees with the manifest.",
  });
  assert.equal(observeProjection.mock.callCount(), 0);

  await writeFile(application, original);
  await assert.rejects(prepare(), {
    code: "ERR_RUNTIME_RECONCILIATION_REQUIRED",
  });
  assert.equal(observeProjection.mock.callCount(), 1);
  await assert.rejects(lstat(f.storageRoot), { code: "ENOENT" });
  await assert.rejects(lstat(stateRoot), { code: "ENOENT" });
});

test("held selection carries its original binding through bounded replacement retries", async () => {
  const base = resolve(sep, "state");
  const environment = { XDG_STATE_HOME: base };
  const binding = {
    chain: ["1:1:0", "1:2:0", "1:3:0"],
    directory: "1:4:0",
    captured: true,
  };
  const replacement = { status: "replaced", binding };
  let attempts;
  function select(first, next = first) {
    attempts = 0;
    return readRuntimeSelection(undefined, {
      environment,
      observeProjection: async (location, _reservation, previous) => {
        assert.deepEqual(location, { path: join(base, "agent-runner"), base });
        assert.equal(previous, attempts === 0 ? null : binding);
        attempts += 1;
        assert.ok(attempts <= 9);
        return attempts === 1 ? first : next;
      },
    });
  }
  assert.equal(await select({ status: "absent" }), null);
  assert.equal(attempts, 1);
  assert.deepEqual(
    await select(replacement, {
      status: "observed",
      bytes: Buffer.from(JSON.stringify(USER_FREE_PROJECTION)),
    }),
    USER_FREE_PROJECTION.active,
  );
  await assert.rejects(select(replacement, { status: "absent" }), {
    message: "Runtime selection disappeared after a replacement.",
  });
  await assert.rejects(select(replacement), {
    message: "Runtime selection replacement retries are exhausted.",
  });
  assert.equal(attempts, 9);
});

test("release manifests cannot bypass verification through checkout metadata", async (t) => {
  const f = await runtimeFixture(t);
  await mkdir(join(f.rootPath, ".git"));
  await writeFile(
    join(f.rootPath, "package.json"),
    JSON.stringify({ workspaces: ["packages/*"] }),
  );
  await assert.rejects(prepareRuntime(f));
  await assert.rejects(lstat(f.storageRoot), { code: "ENOENT" });
});
