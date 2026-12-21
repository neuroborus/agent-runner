import { constants } from "node:fs";
import { access, lstat, realpath, stat } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";

import { readRuntimeSelection } from "./selection.js";

import {
  absolutePath,
  isWithin,
  payloadDirectoryId,
  resolveRuntimeLocationDecision,
  RuntimePayloadError,
} from "./contract.js";
import { readRegular } from "./files.js";
import { inspectPayload, materializePayload } from "./payload.js";

const ROOT = resolve(fileURLToPath(new URL("../../", import.meta.url)));
const CONTEXT = Symbol.for("agent-runner.runtime-context");
export const RUNTIME_PAYLOAD_ENV = "AGENT_RUNNER_PARENT_PAYLOAD";
export const getRuntimeContext = () => globalThis[CONTEXT] ?? null;

async function nodeIdentity() {
  if (process.versions.node.split(".")[0] !== "24")
    throw new RuntimePayloadError("Agent Runner requires Node.js >=24 <25.");
  const nodePath = await realpath(process.execPath);
  const metadata = await stat(nodePath, { bigint: true });
  if (process.platform === "linux") {
    const running = await stat("/proc/self/exe", { bigint: true });
    if (running.dev !== metadata.dev || running.ino !== metadata.ino)
      throw new RuntimePayloadError(
        "The running Node executable was replaced.",
      );
  }
  const identity = Object.freeze(
    Object.fromEntries(
      ["dev", "ino", "size", "mtimeNs", "ctimeNs"].map((key) => [
        key,
        String(metadata[key]),
      ]),
    ),
  );
  return { nodePath, nodeVersion: process.version, nodeIdentity: identity };
}

async function isCheckout(rootPath) {
  try {
    // A release manifest always selects installed verification, even beside Git.
    await lstat(join(rootPath, "release-manifest.json"));
    return false;
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  try {
    const metadata = JSON.parse(
      (
        await readRegular(join(rootPath, "package.json"), 1024 * 1024)
      ).bytes.toString(),
    );
    const git = await lstat(join(rootPath, ".git"));
    return (
      Array.isArray(metadata.workspaces) && (git.isFile() || git.isDirectory())
    );
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

async function loadHeldRuntimePackage() {
  const runtimePackage = await import("../platform/runtime-package/index.js");
  return runtimePackage.captureRuntimePackage === null ? null : runtimePackage;
}

async function inspectRuntimePayload(rootPath, options, runtimePackage) {
  if (runtimePackage === null) return inspectPayload(rootPath, options);
  const { captureVerifiedPayload } = await import("./capture.js");
  return captureVerifiedPayload(rootPath, {
    capture: options.published
      ? runtimePackage.inspectStoredPayload
      : runtimePackage.captureRuntimePackage,
  });
}

// Read-only update inspection never prepares storage or activates a payload.
export async function inspectRuntimeInstallation({
  context = getRuntimeContext(),
  rootPath = context?.rootPath ?? ROOT,
} = {}) {
  await assertApplicationRoot(rootPath);
  if (context?.mode !== "pinned") {
    if (!(await isCheckout(rootPath)))
      throw new RuntimePayloadError(
        "Installed inspection requires a pinned runtime.",
      );
    const metadata = JSON.parse(
      (
        await readRegular(join(rootPath, "package.json"), 1024 * 1024)
      ).bytes.toString(),
    );
    return {
      developmentManaged: true,
      rootPath,
      installationPath: rootPath,
      runningMetadata: metadata,
      installedMetadata: metadata,
      nodeVersion: process.version,
      canWriteInstallation: false,
      restartRequired: false,
    };
  }
  if (context.rootPath !== rootPath)
    throw new RuntimePayloadError("Inspection is outside the running payload.");
  const runtimePackage = await loadHeldRuntimePackage();
  const running = await inspectRuntimePayload(
    rootPath,
    { immutable: true, published: true },
    runtimePackage,
  );
  const node = await nodeIdentity();
  if (
    running.id !== context.payloadId ||
    node.nodePath !== context.nodePath ||
    node.nodeVersion !== context.nodeVersion ||
    !isDeepStrictEqual(node.nodeIdentity, context.nodeIdentity)
  )
    throw new RuntimePayloadError("Running payload or Node identity changed.");
  const installed =
    context.installationPath === rootPath
      ? running
      : await inspectRuntimePayload(
          context.installationPath,
          {},
          runtimePackage,
        );
  let canWriteInstallation = false;
  if (runtimePackage === null) {
    try {
      await access(context.installationPath, constants.W_OK);
      canWriteInstallation = true;
    } catch (error) {
      if (!["EACCES", "EPERM", "EROFS"].includes(error.code)) throw error;
    }
  }
  return {
    developmentManaged: false,
    rootPath,
    installationPath: context.installationPath,
    runningMetadata: running.metadata,
    installedMetadata: installed.metadata,
    nodeVersion: node.nodeVersion,
    canWriteInstallation,
    restartRequired: installed.id !== running.id,
  };
}

function expectedContext(environment) {
  const text = environment[RUNTIME_PAYLOAD_ENV];
  if (text === undefined) return null;
  if (typeof text !== "string" || Buffer.byteLength(text) > 4096)
    throw new RuntimePayloadError("Invalid detached payload identity.");
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new RuntimePayloadError("Invalid detached payload identity.");
  }
  if (
    !value ||
    Object.keys(value).sort().join() !==
      "executablePath,installationPath,mode,nodeIdentity,nodePath,nodeVersion,payloadId,rootPath" ||
    value.mode !== "pinned" ||
    !/^[a-f0-9]{64}$/u.test(value.payloadId)
  )
    throw new RuntimePayloadError("Invalid detached payload identity.");
  for (const key of [
    "rootPath",
    "installationPath",
    "executablePath",
    "nodePath",
  ])
    absolutePath(value[key]);
  return value;
}

async function assertApplicationRoot(rootPath) {
  absolutePath(rootPath);
  if ((await realpath(rootPath)) !== rootPath)
    throw new RuntimePayloadError("Application root is aliased.");
}

async function inspectStartupSource(rootPath, expected, node, runtimePackage) {
  const locationId =
    basename(dirname(rootPath)) === "payloads"
      ? payloadDirectoryId(basename(rootPath))
      : null;
  if (expected && locationId === null)
    throw new RuntimePayloadError(
      "Continuation requires a published payload location.",
    );
  const source = await inspectRuntimePayload(
    rootPath,
    { immutable: locationId !== null, published: locationId !== null },
    runtimePackage,
  );
  const stored = locationId !== null;
  if (stored && locationId !== source.id)
    throw new RuntimePayloadError(
      "Stored payload location disagrees with its identity.",
    );
  if (
    expected &&
    (expected.rootPath !== rootPath ||
      expected.executablePath !== join(rootPath, "bin/agent-run.js") ||
      expected.payloadId !== source.id ||
      expected.nodePath !== node.nodePath ||
      expected.nodeVersion !== node.nodeVersion ||
      !isDeepStrictEqual(expected.nodeIdentity, node.nodeIdentity))
  )
    throw new RuntimePayloadError(
      "Detached continuation payload or Node identity changed.",
    );
  return { source, stored };
}

// This is the only pre-application preparation path. It never resolves settings
// or saved runs, installs packages, or activates a controller. Normal startup
// may read an already-published active runtime; detached launches stay exact.
export async function prepareRuntime({
  rootPath = ROOT,
  storageRoot,
  environment = process.env,
  beforeSeal,
  beforePublish,
  selectActive = false,
  stateRoot,
  readSelection = readRuntimeSelection,
  runtimePackage,
} = {}) {
  await assertApplicationRoot(rootPath);
  const expected = expectedContext(environment);
  let node = await nodeIdentity();
  if (!expected && (await isCheckout(rootPath)))
    return Object.freeze({
      mode: "development",
      rootPath,
      installationPath: rootPath,
      executablePath: join(rootPath, "bin/agent-run.js"),
      payloadId: null,
      ...node,
    });
  runtimePackage ??= await loadHeldRuntimePackage();
  let { source, stored } = await inspectStartupSource(
    rootPath,
    expected,
    node,
    runtimePackage,
  );
  let pinned = rootPath;
  if (selectActive && !expected) {
    const active = await readSelection(stateRoot ?? undefined, { environment });
    if (active !== null) {
      await assertApplicationRoot(active.rootPath);
      node = await nodeIdentity();
      const selected = await inspectStartupSource(
        active.rootPath,
        active,
        node,
        runtimePackage,
      );
      if (selected.source.metadata.name !== source.metadata.name)
        throw new RuntimePayloadError(
          "Active runtime belongs to another application.",
        );
      ({ source, stored } = selected);
      pinned = active.rootPath;
    }
  }
  if (!stored) {
    const location =
      storageRoot == null
        ? resolveRuntimeLocationDecision({ env: environment })
        : { path: absolutePath(storageRoot), base: dirname(storageRoot) };
    const storage = absolutePath(location.path);
    if (
      isWithin(rootPath, storage) ||
      isWithin(storage, rootPath) ||
      storage
        .split(/[\\/]/u)
        .some((part) =>
          [".git", ".agents", ".codex", ".claude"].includes(
            runtimePackage === null ? part : part.toLowerCase(),
          ),
        )
    )
      throw new RuntimePayloadError(
        "Runtime storage overlaps application or control storage.",
      );
    pinned =
      runtimePackage === null
        ? await materializePayload(source, storage, {
            beforeSeal,
            beforePublish,
          })
        : await runtimePackage.publishRuntimePayload(location, source);
  }
  return Object.freeze({
    mode: "pinned",
    rootPath: pinned,
    installationPath: expected?.installationPath ?? rootPath,
    executablePath: join(pinned, "bin/agent-run.js"),
    payloadId: source.id,
    ...node,
  });
}

export async function prepareRuntimeLaunch(
  executablePath = join(ROOT, "bin/agent-run.js"),
) {
  const context = getRuntimeContext();
  if (context?.mode === "pinned") {
    if (executablePath !== context.executablePath)
      throw new RuntimePayloadError(
        "Detached executable is outside the pinned payload.",
      );
    const payload = await inspectRuntimePayload(
      context.rootPath,
      { immutable: true, published: true },
      await loadHeldRuntimePackage(),
    );
    const node = await nodeIdentity();
    if (
      payload.id !== context.payloadId ||
      node.nodePath !== context.nodePath ||
      node.nodeVersion !== context.nodeVersion ||
      !isDeepStrictEqual(node.nodeIdentity, context.nodeIdentity)
    )
      throw new RuntimePayloadError("Pinned continuation identity changed.");
    return {
      executablePath: context.executablePath,
      nodePath: context.nodePath,
      environment: { [RUNTIME_PAYLOAD_ENV]: JSON.stringify(context) },
    };
  }
  if (
    executablePath === join(ROOT, "bin/agent-run.js") &&
    !(await isCheckout(ROOT))
  )
    throw new RuntimePayloadError(
      "Installed applications must start through the payload bootstrap.",
    );
  return { executablePath, nodePath: process.execPath, environment: {} };
}

export async function startApplication() {
  let context;
  try {
    if (getRuntimeContext() !== null)
      throw new RuntimePayloadError("Runtime selection is already frozen.");
    context = await prepareRuntime({ selectActive: true });
  } catch (error) {
    process.stderr.write(
      error.code === "ERR_RUNTIME_SELECTION_VERSION"
        ? "Runtime selection version is unsupported; saved progress was not changed.\n"
        : error.code === "ERR_RUNTIME_RECONCILIATION_REQUIRED"
          ? "Runtime projection publication requires reconciliation; no command was started.\n"
          : "Application payload could not be verified; no command was started.\n",
    );
    return 1;
  }
  delete process.env[RUNTIME_PAYLOAD_ENV];
  Object.defineProperty(globalThis, CONTEXT, { value: context });
  const { main } = await import(
    pathToFileURL(join(context.rootPath, "src/index.js")).href
  );
  return await main();
}
