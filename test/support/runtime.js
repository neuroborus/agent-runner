import { createHash } from "node:crypto";
import { constants } from "node:fs";
import {
  lstat,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

function sameDirectory(actual, expected) {
  return (
    actual.isDirectory() &&
    actual.dev === expected.dev &&
    actual.ino === expected.ino &&
    actual.uid === expected.uid
  );
}

async function writableDirectories(path, expected) {
  const metadata = await lstat(path);
  if (!sameDirectory(metadata, expected) || metadata.uid !== process.getuid())
    throw new Error("Runtime fixture directory ownership changed.");
  const handle = await open(
    path,
    constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
  );
  try {
    if (!sameDirectory(await handle.stat(), expected))
      throw new Error("Runtime fixture directory was substituted.");
    await handle.chmod(0o700);
    const anchor = `/proc/self/fd/${handle.fd}`;
    for (const name of await readdir(anchor)) {
      const child = join(anchor, name);
      const identity = await lstat(child);
      if (identity.isDirectory()) await writableDirectories(child, identity);
    }
  } finally {
    await handle.close();
  }
}

// Restores owner write access below an identity-checked fixture root so its
// sealed payload directories can be removed.
export async function restoreRuntimeFixture(directory, identity) {
  await writableDirectories(directory, identity);
  if (!sameDirectory(await lstat(directory), identity))
    throw new Error("Runtime fixture root was substituted before removal.");
}

export async function runtimeFixtureDirectory(t) {
  const directory = await realpath(
    await mkdtemp(join(tmpdir(), "agent-runner-runtime-")),
  );
  const identity = await lstat(directory);
  t.after(async () => {
    await restoreRuntimeFixture(directory, identity);
    await rm(directory, { recursive: true, force: true });
  });
  return directory;
}

const SHARED_BOOTSTRAP_DEPENDENCIES = [
  "src/state/location/index.js",
  "src/platform/host.js",
  "src/platform/runtime-package/index.js",
  "src/platform/runtime-location/index.js",
  "src/platform/windows/runtime-location/index.js",
];

// Additional pre-import dependencies carried by the modern fixture.
// They are not required manifest entries for older payloads.
const BOOTSTRAP_DEPENDENCIES = [
  "src/runtime/capture.js",
  "src/state/runtime-selection/index.js",
  "src/platform/process-facts/index.js",
  "src/platform/linux/process-facts/index.js",
  "src/platform/windows/process-facts/index.js",
  "src/platform/windows/process-facts/powershell.js",
  "src/state/record-publication-contract.js",
  "src/platform/windows/filesystem-host.js",
  "src/platform/windows/filesystem.js",
  "src/platform/windows/private-security.js",
  "src/platform/windows/provider-image-host.js",
  "src/platform/windows/query-creation.js",
  "src/platform/windows/query-image-security.js",
  "src/platform/windows/query-native-open.js",
  "src/platform/windows/query-package-batch.js",
  "src/platform/windows/query-package-fences.js",
  "src/platform/windows/query-package-guards.js",
  "src/platform/windows/query-packages.js",
  "src/platform/windows/query-stock-directory.js",
  "src/platform/windows/query-stock-seal-fixture.js",
  "src/platform/windows/query-stock-seal-security.js",
  "src/platform/windows/query-stock-seal.js",
  "src/platform/windows/query-stock-timestamps.js",
  "src/platform/windows/runtime-package/index.js",
  "src/platform/windows/runtime-package/inventory.js",
  "src/platform/windows/runtime-package/materialization.js",
  "src/platform/windows/runtime-package/observation.js",
  "src/platform/windows/runtime-package/preparation.js",
  "src/platform/windows/runtime-package/publication.js",
  "src/platform/windows/runtime-package/refusal.js",
  "src/platform/windows/state-file-creation-host.js",
  "src/platform/windows/state-filesystem-host.js",
  "src/platform/windows/state-replacement-host.js",
  "src/platform/windows/state-seal-host.js",
  "src/platform/windows/state-storage.js",
];
const LEGACY_SELECTION =
  "// Predates the shared runtime selection and process facts.\nexport async function readRuntimeSelection() { return null; }\n";

// `legacyBootstrap` builds an older compatible payload whose bootstrap and
// manifest predate the shared selection and process-facts modules. A newer
// launcher that selects it verifies it against its own manifest and imports
// only its application. Its own entry point uses the stub selection.
export async function runtimeFixture(
  t,
  { application, extraFiles = {}, legacyBootstrap = false } = {},
) {
  const directory = await runtimeFixtureDirectory(t);
  const rootPath = join(directory, "installation");
  const storageRoot = join(directory, "runtime");
  const contents = new Map([
    [
      "package.json",
      JSON.stringify({
        name: "@sample/runtime",
        version: "1.0.0",
        type: "module",
        engines: { node: ">=24 <25" },
        exports: "./src/index.js",
        bin: { "agent-run": "./bin/agent-run.js" },
        dependencies: { "sample-dependency": "1.0.0" },
      }) + "\n",
    ],
    [
      "src/index.js",
      application ??
        'export async function main() { return 0; }\nexport async function delayed() { return (await import("./late.js")).marker; }\nexport async function dependencyValue() { return (await import("sample-dependency")).value(); }\n',
    ],
    ["src/late.js", 'export const marker = "original";\n'],
    ["docs/OPERATOR_GUIDE.md", "# Original complete guide\n"],
    [
      "node_modules/sample-dependency/package.json",
      JSON.stringify({
        name: "sample-dependency",
        version: "1.0.0",
        type: "module",
        exports: "./index.js",
      }),
    ],
    [
      "node_modules/sample-dependency/index.js",
      'export async function value() { return (await import("./late.js")).marker; }\n',
    ],
    [
      "node_modules/sample-dependency/late.js",
      'export const marker = "original dependency";\n',
    ],
    ...Object.entries(extraFiles),
  ]);
  for (const name of await readdir(
    new URL("../../src/runtime/", import.meta.url),
  )) {
    const path = `src/runtime/${name}`;
    if (BOOTSTRAP_DEPENDENCIES.includes(path)) continue;
    contents.set(
      path,
      await readFile(new URL(`../../${path}`, import.meta.url)),
    );
  }
  contents.set(
    "bin/agent-run.js",
    await readFile(new URL("../../bin/agent-run.js", import.meta.url)),
  );
  for (const path of [
    ...SHARED_BOOTSTRAP_DEPENDENCIES,
    ...(legacyBootstrap ? [] : BOOTSTRAP_DEPENDENCIES),
  ])
    contents.set(
      path,
      await readFile(new URL(`../../${path}`, import.meta.url)),
    );
  if (legacyBootstrap)
    contents.set("src/runtime/selection.js", LEGACY_SELECTION);
  const files = [];
  for (const [path, content] of contents) {
    const bytes = Buffer.from(content);
    const mode = path === "bin/agent-run.js" ? 0o755 : 0o644;
    await mkdir(dirname(join(rootPath, path)), { recursive: true });
    await writeFile(join(rootPath, path), bytes, { mode });
    files.push({
      path,
      size: bytes.length,
      mode,
      sha256: createHash("sha256").update(bytes).digest("hex"),
    });
  }
  const manifest = {
    schemaVersion: 1,
    name: "@sample/runtime",
    version: "1.0.0",
    lockSha256: "a".repeat(64),
    dependencies: [
      {
        path: "node_modules/sample-dependency",
        name: "sample-dependency",
        version: "1.0.0",
        integrity: "sha512-fixture",
      },
    ],
    files: files.sort((a, b) => a.path.localeCompare(b.path)),
  };
  await writeFile(
    join(rootPath, "release-manifest.json"),
    JSON.stringify(manifest, null, 2) + "\n",
  );
  return { directory, rootPath, storageRoot, manifest };
}
