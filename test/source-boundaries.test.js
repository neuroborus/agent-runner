import assert from "node:assert/strict";
import {
  glob,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { extname, isAbsolute, join, posix, relative, sep } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { BACKEND_IDS } from "../src/agents/index.js";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const { basename, dirname } = posix;
const IMPORT_PATTERN =
  /(?:\bimport\s*(?:[^'"]*?\sfrom\s*)?|\bexport\s+[^'"]*?\sfrom\s*|\bimport\s*\()\s*(?:"((?:[^"\\\r\n]|\\(?:\r\n|[\s\S]))*)"|'((?:[^'\\\r\n]|\\(?:\r\n|[\s\S]))*)')/gu;
const STRING_ESCAPES = {
  0: "\0",
  b: "\b",
  f: "\f",
  n: "\n",
  r: "\r",
  t: "\t",
  v: "\v",
};

// Compare the module specifier's value after interpreting source escapes.
function decodeSpecifier(literal) {
  let hasInvalidEscape = false;
  const specifier = literal.replace(
    /\\(?:x([\da-fA-F]{2})|u([\da-fA-F]{4}|\{[\da-fA-F]+\})|([xu]|[1-9]|0(?=\d))|(\r\n|[\s\S]))/gu,
    (escape, hex, unicode, invalid, character) => {
      const digits = hex ?? unicode?.replace(/[{}]/gu, "");
      if (digits !== undefined) {
        const codePoint = Number.parseInt(digits, 16);
        if (codePoint <= 0x10ffff) return String.fromCodePoint(codePoint);
      } else if (invalid === undefined) {
        if (/^[\r\n\u2028\u2029]/u.test(character)) return "";
        return STRING_ESCAPES[character] ?? character;
      }
      hasInvalidEscape = true;
      return escape;
    },
  );
  return hasInvalidEscape ? null : specifier;
}

async function walkJavaScript(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const paths = [];
  for (const entry of entries) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      paths.push(...(await walkJavaScript(path)));
    } else if (extname(path) === ".js") {
      paths.push(path);
    }
  }
  return paths;
}

function repositoryName(root, path) {
  const name = relative(root, path);
  if (name === ".." || name.startsWith(`..${sep}`) || isAbsolute(name)) {
    return null;
  }
  return name.split(sep).join("/");
}

function isInDirectory(path, directory) {
  return path === directory || path.startsWith(`${directory}/`);
}

function isRelativeImport(specifier) {
  return /^\.\.?(?:\/|$)/u.test(specifier);
}

function relativeImportTarget(root, importerURL, specifier) {
  if (!isRelativeImport(specifier)) return null;
  try {
    const url = new URL(specifier, importerURL);
    return repositoryName(root, fileURLToPath(url));
  } catch (error) {
    if (
      error instanceof URIError ||
      error.code === "ERR_INVALID_FILE_URL_PATH"
    ) {
      return null;
    }
    throw error;
  }
}

async function sourceFileNames(root, directory) {
  const paths = await walkJavaScript(join(root, directory));
  assert.ok(paths.length > 0, `No JavaScript sources in ${directory}`);
  return paths.map((path) => repositoryName(root, path));
}

// Workspaces are the root manifest's declarations. As in npm, `*` skips hidden
// entries; symbolic links are not workspace directories.
async function workspaceDirectories(root = ROOT) {
  const { workspaces } = JSON.parse(
    await readFile(join(root, "package.json"), "utf8"),
  );
  const directories = new Set();
  for await (const entry of glob(workspaces, {
    cwd: root,
    withFileTypes: true,
  })) {
    if (entry.isDirectory()) {
      directories.add(repositoryName(root, join(entry.parentPath, entry.name)));
    }
  }
  return [...directories].sort();
}

async function sourceImports(root = ROOT) {
  const sourceRoots = [
    "bin",
    "src",
    ...(await workspaceDirectories(root)).map(
      (directory) => `${directory}/src`,
    ),
  ];
  const files = (
    await Promise.all(
      sourceRoots.map((directory) => sourceFileNames(root, directory)),
    )
  ).flat();
  const imports = [];
  for (const importer of files) {
    const path = join(root, importer);
    const source = await readFile(path, "utf8");
    const importerURL = pathToFileURL(path);
    for (const [, doubleQuoted, singleQuoted] of source.matchAll(
      IMPORT_PATTERN,
    )) {
      const specifier = decodeSpecifier(doubleQuoted ?? singleQuoted);
      if (specifier === null) continue;
      const target = relativeImportTarget(root, importerURL, specifier);
      imports.push({ importer, specifier, target });
    }
  }
  return { files, imports };
}

test("source walks follow root workspace declarations", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "agent-runner-workspaces-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const write = async (path, content = "export {};\n") => {
    await mkdir(join(root, dirname(path)), { recursive: true });
    await writeFile(join(root, path), content);
  };
  const declare = (workspaces) =>
    write(
      "package.json",
      JSON.stringify({
        name: "fixture",
        workspaces,
        dependencies: { "@agent-runner/regular": "0.0.0" },
      }),
    );
  const rootPolicyFiles = [
    "src/cli.js",
    "src/issues/index.js",
    "src/mcp/index.js",
    "src/runner/index.js",
    "src/runner/private.js",
  ];
  const policyFiles = ["pipelines/regular/src/index.js", ...rootPolicyFiles];
  await write(
    "bin/cli.js",
    'import "../src/index.js";\nimport "../..local.js";\n',
  );
  await write("..local.js");
  await write(
    "src/index.js",
    'import "./runner/index.js";\nimport "../pipelines-extra/regular/src/index.js";\n',
  );
  await write("src/pipeline-registry.js", 'import "@agent-runner/regular";\n');
  await write("src/guidance/index.js");
  await write(
    "packages/shared/package.json",
    '{"name":"@agent-runner/shared"}',
  );
  await write("packages/shared/src/index.js");
  await write(
    "pipelines/regular/package.json",
    '{"name":"@agent-runner/regular","dependencies":{"@agent-runner/shared":"0.0.0"}}',
  );
  await write(
    "pipelines/regular/src/index.js",
    'import "@agent-runner/shared";\n',
  );
  await write("pipelines/.undeclared/src/index.js");
  await write("pipelines/regular/docs/src/example.js");
  await write("pipelines-extra/regular/package.json", '{"name":"lookalike"}');
  await write("pipelines-extra/regular/src/index.js");
  await write("pipelines/.operational/package.json", '{"name":"operational"}');
  await write("src/runner-extra/index.js");
  for (const path of rootPolicyFiles) {
    await write(path);
  }

  const declarations = ["packages/*", "pipelines/*", "pipelines-extra/*"];
  await declare(["packages/*", "pipelines-extra/*"]);
  await assert.rejects(
    providerPolicyFiles(root),
    /No declared pipeline workspaces/u,
  );
  await declare(declarations);
  assert.deepEqual(await workspaceDirectories(root), [
    "packages/shared",
    "pipelines-extra/regular",
    "pipelines/regular",
  ]);
  const graph = await sourceImports(root);
  assert.deepEqual(
    graph.files.sort(),
    [
      ...policyFiles,
      "bin/cli.js",
      "packages/shared/src/index.js",
      "pipelines-extra/regular/src/index.js",
      "src/guidance/index.js",
      "src/index.js",
      "src/pipeline-registry.js",
      "src/runner-extra/index.js",
    ].sort(),
  );
  assert.deepEqual((await providerPolicyFiles(root)).sort(), policyFiles);
  assert.deepEqual(await workspaceImportFailures(root, graph.imports), []);
  assert.deepEqual(indexedImportFailures(graph).failures, []);

  await declare([...declarations, "pipelines/.operational"]);
  assert.deepEqual(await workspaceDirectories(root), [
    "packages/shared",
    "pipelines-extra/regular",
    "pipelines/.operational",
    "pipelines/regular",
  ]);
  await assert.rejects(sourceImports(root), { code: "ENOENT" });
  await write("pipelines/.operational/src/data.json", "{}\n");
  const emptyScan = /No JavaScript sources in pipelines\/\.operational\/src/u;
  await assert.rejects(sourceImports(root), emptyScan);
  await assert.rejects(providerPolicyFiles(root), emptyScan);

  const hiddenSource = "pipelines/.operational/src/index.js";
  await write(hiddenSource, 'import "../../regular/src/index.js";\n');
  await write("src/cli.js", 'import "@agent-runner/regular";\n');
  await write(
    "src/runner-extra/index.js",
    String.raw`// An invalid escape example: import "\u{110000}".
import "../runner/private.js";
import ".\x2f../guidance/index.js";
import "../scratch\\..\\guidance/index.js";
`,
  );
  await write("bin/cli.js", 'import "../../outside.js";\n');
  const updatedGraph = await sourceImports(root);
  assert.ok(updatedGraph.files.includes(hiddenSource));
  assert.deepEqual((await providerPolicyFiles(root)).sort(), [
    hiddenSource,
    ...policyFiles,
  ]);
  assert.deepEqual(
    (await workspaceImportFailures(root, updatedGraph.imports)).sort(),
    [
      "bin/cli.js imports ../../outside.js",
      `${hiddenSource} imports ../../regular/src/index.js`,
      "src/cli.js imports @agent-runner/regular",
    ],
  );
  assert.deepEqual(indexedImportFailures(updatedGraph).failures, [
    "src/runner-extra/index.js bypasses src/runner/index.js for src/runner/private.js",
  ]);
  assert.deepEqual(guidanceImportFailures(updatedGraph.imports), [
    "src/runner-extra/index.js imports ./../guidance/index.js",
    "src/runner-extra/index.js imports ../scratch\\..\\guidance/index.js",
  ]);
});

function indexedImportFailures({ files, imports }) {
  const sourceFiles = new Set(files);
  const indexDirectories = new Set(
    files
      .filter((path) => basename(path) === "index.js")
      .map((path) => dirname(path)),
  );
  const failures = [];
  let directPrivateImports = 0;

  for (const { importer, target } of imports) {
    if (!sourceFiles.has(target)) {
      continue;
    }
    if (dirname(importer) === dirname(target)) {
      if (basename(target) === "index.js") {
        failures.push(`${importer} imports its own public index`);
      } else {
        directPrivateImports += 1;
      }
      continue;
    }
    const targetBoundary = [...indexDirectories]
      .filter((directory) => isInDirectory(target, directory))
      .sort((left, right) => right.length - left.length)[0];
    if (
      targetBoundary !== undefined &&
      !isInDirectory(importer, targetBoundary) &&
      target !== `${targetBoundary}/index.js`
    ) {
      failures.push(
        `${importer} bypasses ${targetBoundary}/index.js for ${target}`,
      );
    }
  }

  return { failures, directPrivateImports };
}

test("source imports respect indexed capability boundaries", async () => {
  const { failures, directPrivateImports } = indexedImportFailures(
    await sourceImports(),
  );
  assert.ok(directPrivateImports > 0);
  assert.deepEqual(failures, []);
});

test("source directories need an index only when consumed outwardly", async () => {
  const { files, imports } = await sourceImports();
  const sourceFiles = new Set(files);
  const outwardImports = new Map();
  for (const { importer, target } of imports) {
    if (!sourceFiles.has(target) || isInDirectory(importer, dirname(target))) {
      continue;
    }
    outwardImports.set(dirname(target), importer);
  }
  const missingIndexes = [...new Set(files.map(dirname))].filter(
    (directory) =>
      outwardImports.has(directory) &&
      !sourceFiles.has(`${directory}/index.js`),
  );

  assert.deepEqual(missingIndexes, []);
  assert.ok(
    [...new Set(files.map(dirname))].some(
      (directory) =>
        !outwardImports.has(directory) &&
        !sourceFiles.has(`${directory}/index.js`),
    ),
  );
});

async function workspaceImportFailures(root, imports) {
  const manifestPaths = [
    "package.json",
    ...(await workspaceDirectories(root)).map(
      (directory) => `${directory}/package.json`,
    ),
  ];
  const manifests = await Promise.all(
    manifestPaths.map(async (path) => {
      const manifest = JSON.parse(await readFile(join(root, path), "utf8"));
      const directory = dirname(path);
      return {
        dependencies: manifest.dependencies ?? {},
        directory,
        name: manifest.name,
        tier:
          directory === "." ? 0 : isInDirectory(directory, "pipelines") ? 1 : 2,
      };
    }),
  );
  const internal = new Map(
    manifests.map((manifest) => [manifest.name, manifest]),
  );
  const [rootManifest, ...workspaces] = manifests;
  workspaces.sort(
    (left, right) => right.directory.length - left.directory.length,
  );
  const sourceOwner = (path) => {
    if (path === null) return undefined;
    return (
      workspaces.find(({ directory }) => isInDirectory(path, directory)) ??
      rootManifest
    );
  };
  const failures = [];

  for (const { importer, specifier, target: targetPath } of imports) {
    const owner = sourceOwner(importer);
    let target;
    let requiresDeclaration = false;
    if (
      specifier === rootManifest.name ||
      specifier.startsWith("@agent-runner/")
    ) {
      target = internal.get(specifier);
      requiresDeclaration = true;
      if (target === undefined) {
        failures.push(`${importer} imports unknown ${specifier}`);
        continue;
      }
    } else if (isRelativeImport(specifier)) {
      target = sourceOwner(targetPath);
    } else {
      continue;
    }
    if (owner?.directory === target?.directory) {
      continue;
    }
    if (
      owner === undefined ||
      target === undefined ||
      (requiresDeclaration && !Object.hasOwn(owner.dependencies, specifier)) ||
      (owner.tier === 0 &&
        target.tier === 1 &&
        importer !== "src/pipeline-registry.js") ||
      target.tier <= owner.tier
    ) {
      failures.push(importDescription({ importer, specifier }));
    }
  }

  return failures;
}

test("workspace imports follow root to pipeline to shared-package direction", async () => {
  const { imports } = await sourceImports();
  assert.deepEqual(await workspaceImportFailures(ROOT, imports), []);
});

async function providerPolicyFiles(root) {
  const pipelines = (await workspaceDirectories(root)).filter((directory) =>
    isInDirectory(directory, "pipelines"),
  );
  assert.ok(pipelines.length > 0, "No declared pipeline workspaces");
  const directories = [
    "src/runner",
    "src/issues",
    "src/mcp",
    ...pipelines.map((directory) => `${directory}/src`),
  ];
  return [
    "src/cli.js",
    ...(
      await Promise.all(
        directories.map((directory) => sourceFileNames(root, directory)),
      )
    ).flat(),
  ];
}

test("runtime policy does not branch on registered provider IDs", async () => {
  const providerIdentity = new RegExp(
    `["'\\x60](?:${BACKEND_IDS.join("|")})["'\\x60]`,
    "u",
  );
  for (const path of await providerPolicyFiles(ROOT)) {
    const source = await readFile(join(ROOT, path), "utf8");
    assert.doesNotMatch(source, providerIdentity, path);
  }
});

test("provider-private source stays inside the agent capability", async () => {
  const { imports } = await sourceImports();
  const providers = (
    await readdir(join(ROOT, "src/agents"), { withFileTypes: true })
  )
    .filter((entry) => entry.isDirectory())
    .map((entry) => `src/agents/${entry.name}`);
  const failures = imports.filter(
    ({ importer, target }) =>
      target !== null &&
      !isInDirectory(importer, "src/agents") &&
      providers.some((provider) => isInDirectory(target, provider)),
  );
  assert.deepEqual(failures.map(importDescription), []);
});

function importDescription({ importer, specifier }) {
  return `${importer} imports ${specifier}`;
}

test("platform source imports only Node built-ins and platform modules", async () => {
  const platform = "src/platform";
  const { imports } = await sourceImports();
  const failures = imports.filter(
    ({ importer, specifier, target }) =>
      isInDirectory(importer, platform) &&
      !specifier.startsWith("node:") &&
      (target === null || !isInDirectory(target, platform)),
  );
  assert.deepEqual(failures.map(importDescription), []);
});

test("Windows user location interpretation stays behind the runtime location facade", async () => {
  const callers = ["src/config/user-settings.js", "src/issues/location.js"];
  const facade = "src/platform/runtime-location/index.js";
  for (const path of [
    ...callers,
    "src/issues/service.js",
    "src/issues/contract.js",
    facade,
  ]) {
    const source = await readFile(join(ROOT, path), "utf8");
    assert.doesNotMatch(source, /\b(?:APPDATA|LOCALAPPDATA|win32)\b/u, path);
    if (path !== facade)
      assert.doesNotMatch(source, /\bprocess\.platform\b/u, path);
    if (callers.includes(path))
      assert.match(
        source,
        /from "\.\.\/platform\/runtime-location\/index\.js"/u,
        path,
      );
  }
  assert.match(
    await readFile(join(ROOT, facade), "utf8"),
    /from "\.\.\/windows\/runtime-location\/index\.js"/u,
  );
});

test("platform adapters share one surface and Windows never imports Linux", async () => {
  const linux = await import("../src/platform/linux/index.js");
  const windows = await import("../src/platform/windows/index.js");
  assert.deepEqual(Object.keys(windows).sort(), Object.keys(linux).sort());
  const { imports } = await sourceImports();
  const failures = imports.filter(
    ({ importer, target }) =>
      isInDirectory(importer, "src/platform/windows") &&
      target !== null &&
      isInDirectory(target, "src/platform/linux"),
  );
  assert.deepEqual(failures.map(importDescription), []);
});

test("the agent index does not re-export platform capabilities", async () => {
  const agents = await import("../src/agents/index.js");
  const platform = await import("../src/platform/index.js");
  assert.deepEqual(
    Object.keys(platform).filter((name) => Object.hasOwn(agents, name)),
    [],
  );
});

function guidanceImportFailures(imports) {
  return imports
    .filter(({ importer, target }) => {
      if (isInDirectory(importer, "src/guidance")) {
        return target === "src/pipeline-registry.js";
      }
      return (
        target !== null &&
        isInDirectory(target, "src/guidance") &&
        importer !== "src/index.js" &&
        importer !== "src/cli.js" &&
        importer !== "src/runner/setup.js" &&
        !isInDirectory(importer, "src/mcp")
      );
    })
    .map(importDescription);
}

test("operator guidance stays outside pipeline roles and run reconstruction", async () => {
  const { files, imports } = await sourceImports();
  assert.deepEqual(guidanceImportFailures(imports), []);
  for (const path of files.filter(
    (path) =>
      isInDirectory(path, "pipelines") || isInDirectory(path, "src/runner"),
  )) {
    const source = await readFile(join(ROOT, path), "utf8");
    // Init's Runner-owned publisher uses the capability as setup data. Other
    // runner modules and every pipeline role retain the instruction boundary.
    assert.doesNotMatch(
      source,
      path === "src/runner/setup.js"
        ? /OPERATOR_GUIDE\.md|guidance_read/u
        : /OPERATOR_GUIDE\.md|agent-runner\/rules\.md|guidance_(?:read|update)|createGuidanceService/u,
      path,
    );
  }
  const root = await import("../src/index.js");
  const guidance = await import("../src/guidance/index.js");
  assert.equal(typeof root.createGuidanceService, "function");
  assert.deepEqual(
    Object.keys(guidance).sort(),
    [
      "GuidanceError",
      "MAX_GUIDANCE_BYTES",
      "createGuidanceService",
      "guidanceContentRejection",
      "validateGuidanceContent",
    ].sort(),
  );
});

test("project configuration protection stays behind the config index and runner", async () => {
  const { imports } = await sourceImports();
  assert.equal(
    imports.some(
      ({ importer, target }) =>
        importer === "src/pipeline-registry.js" &&
        target === "src/config/index.js",
    ),
    false,
    "Configuration consumes pipeline descriptors.",
  );
  const consumers = imports
    .filter(({ target }) => target === "src/config/files.js")
    .map(({ importer }) => importer);
  assert.deepEqual(consumers.sort(), [
    "src/config/index.js",
    "src/config/user-settings.js",
  ]);

  const runnerSource = await readFile(
    join(ROOT, "src/runner/service.js"),
    "utf8",
  );
  assert.match(
    runnerSource,
    /assertProjectConfigurationProtected[\s\S]*from "\.\.\/config\/index\.js"/u,
  );
  for (const pipeline of ["plan-authoring", "plan-execution", "polishing"]) {
    const sources = await sourceFileNames(ROOT, `pipelines/${pipeline}/src`);
    for (const path of sources) {
      assert.doesNotMatch(
        await readFile(join(ROOT, path), "utf8"),
        /projectConfigurationProtection|assertProjectConfigurationProtected/u,
        path,
      );
    }
  }
});

test("shared editor mechanics stay in root capabilities and outside MCP and pipelines", async () => {
  const { imports } = await sourceImports();
  const consumers = imports
    .filter(({ target }) => target === "src/editor.js")
    .map(({ importer }) => importer);
  assert.deepEqual(consumers.sort(), [
    "src/clarifications/service.js",
    "src/guidance/service.js",
    "src/index.js",
  ]);
  const root = await import("../src/index.js");
  const editor = await import("../src/editor.js");
  assert.equal(root.openConfiguredEditor, editor.openConfiguredEditor);
  assert.equal(root.EditorError, editor.EditorError);
});
