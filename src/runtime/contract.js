import { createHash } from "node:crypto";
import { homedir } from "node:os";
import {
  isAbsolute,
  join,
  posix,
  relative,
  resolve,
  sep,
  win32,
} from "node:path";

export class RuntimePayloadError extends Error {
  constructor(
    message = "Application payload verification failed.",
    options = {},
  ) {
    super(message, options);
    this.name = "RuntimePayloadError";
    this.code = "ERR_RUNTIME_PAYLOAD";
  }
}

export const digest = (bytes) =>
  createHash("sha256").update(bytes).digest("hex");
export const isWithin = (parent, path) => {
  const child = relative(parent, path);
  return (
    child === "" ||
    (!isAbsolute(child) && child !== ".." && !child.startsWith(`..${sep}`))
  );
};

export function absolutePath(path) {
  if (
    typeof path !== "string" ||
    !isAbsolute(path) ||
    resolve(path) !== path ||
    /[\p{Cc}\p{Zl}\p{Zp}]/u.test(path)
  )
    throw new RuntimePayloadError(
      "Runtime locations must be canonical absolute paths.",
    );
  return path;
}

export function resolveRuntimeRoot(options) {
  return resolveRuntimeLocationDecision(options).path;
}

export function resolveRuntimeLocationDecision({
  env = process.env,
  platform = process.platform,
  homeDirectory = env.HOME ?? homedir(),
} = {}) {
  if (platform === "win32") {
    const base = env.LOCALAPPDATA;
    if (
      typeof base !== "string" ||
      !/^[a-z]:\\/iu.test(base) ||
      /[\p{Cc}\p{Zl}\p{Zp}]/u.test(base) ||
      win32.resolve(base) !== base
    )
      throw new RuntimePayloadError(
        "A safe absolute local application directory is required.",
      );
    return { path: win32.join(base, "agent-runner", "runtime"), base };
  }
  if (platform === "darwin")
    return {
      path: join(
        absolutePath(homeDirectory),
        "Library",
        "Application Support",
        "agent-runner",
        "runtime",
      ),
    };
  if (platform !== "linux")
    throw new RuntimePayloadError(
      "Runtime storage is unsupported on this platform.",
    );
  const root =
    env.XDG_DATA_HOME && isAbsolute(env.XDG_DATA_HOME)
      ? absolutePath(env.XDG_DATA_HOME)
      : join(absolutePath(homeDirectory), ".local", "share");
  return { path: join(root, "agent-runner", "runtime") };
}

const HASH = /^[a-f0-9]{64}$/u;
export const payloadDirectoryId = (name) =>
  /^\.payload-([a-f0-9]{64})-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u.exec(
    name,
  )?.[1] ?? null;

export function parseManifest(bytes) {
  let manifest;
  try {
    manifest = JSON.parse(bytes.toString("utf8"));
  } catch {
    throw new RuntimePayloadError("Invalid application manifest.");
  }
  if (
    !manifest ||
    Object.keys(manifest).sort().join() !==
      "dependencies,files,lockSha256,name,schemaVersion,version" ||
    manifest.schemaVersion !== 1 ||
    typeof manifest.name !== "string" ||
    typeof manifest.version !== "string" ||
    !HASH.test(manifest.lockSha256) ||
    !Array.isArray(manifest.files) ||
    manifest.files.length > 10_000 ||
    !Array.isArray(manifest.dependencies)
  )
    throw new RuntimePayloadError("Invalid application manifest.");
  const files = new Map();
  let total = 0;
  for (const entry of manifest.files) {
    if (
      !entry ||
      Object.keys(entry).sort().join() !== "mode,path,sha256,size" ||
      typeof entry.path !== "string" ||
      entry.path.includes("\\") ||
      /\p{Cc}/u.test(entry.path) ||
      entry.path.split("/").some((part) => !part || part.startsWith(".")) ||
      files.has(entry.path) ||
      ![0o644, 0o755].includes(entry.mode) ||
      !Number.isSafeInteger(entry.size) ||
      entry.size < 0 ||
      !HASH.test(entry.sha256)
    )
      throw new RuntimePayloadError("Invalid application file manifest.");
    total += entry.size;
    if (total > 64 * 1024 * 1024)
      throw new RuntimePayloadError("Application payload is too large.");
    files.set(entry.path, entry);
  }
  for (const required of [
    "package.json",
    "bin/agent-run.js",
    "src/index.js",
    "src/runtime/index.js",
    "src/runtime/bootstrap.js",
    "src/runtime/admission.js",
    "src/runtime/contract.js",
    "src/runtime/files.js",
    "src/runtime/payload.js",
    "docs/OPERATOR_GUIDE.md",
  ])
    if (!files.has(required))
      throw new RuntimePayloadError("Application manifest is incomplete.");
  if (files.has("release-manifest.json"))
    throw new RuntimePayloadError(
      "Application manifest cannot include itself.",
    );
  const dependencies = new Set();
  for (const entry of manifest.dependencies) {
    if (
      !entry ||
      Object.keys(entry).sort().join() !== "integrity,name,path,version" ||
      typeof entry.path !== "string" ||
      !entry.path.startsWith("node_modules/") ||
      !files.has(`${entry.path}/package.json`) ||
      dependencies.has(entry.path) ||
      typeof entry.name !== "string" ||
      typeof entry.version !== "string" ||
      !(
        entry.integrity === null ||
        (typeof entry.integrity === "string" && entry.integrity.length > 0)
      )
    )
      throw new RuntimePayloadError("Invalid application dependency manifest.");
    dependencies.add(entry.path);
  }
  return { manifest, files, id: digest(bytes) };
}

// Post-capture checks shared by every inspection route. Each receives bytes or
// metadata its caller has already captured and parsed.
export function assertDeclaredContent(entry, bytes) {
  if (bytes.length !== entry.size || digest(bytes) !== entry.sha256)
    throw new RuntimePayloadError(
      "Application content disagrees with the manifest.",
    );
}

export function assertRootMetadata(parsed, metadata) {
  if (
    metadata.name !== parsed.manifest.name ||
    metadata.version !== parsed.manifest.version ||
    metadata.type !== "module" ||
    metadata.engines?.node !== ">=24 <25" ||
    metadata.workspaces !== undefined
  )
    throw new RuntimePayloadError(
      "Application metadata disagrees with its manifest.",
    );
  if (
    metadata.exports !== "./src/index.js" ||
    !["./bin/agent-run.js", "bin/agent-run.js"].includes(
      metadata.bin?.["agent-run"],
    ) ||
    parsed.files.get("bin/agent-run.js").mode !== 0o755
  )
    throw new RuntimePayloadError("Application entry points are incomplete.");
}

export function assertDependencyMetadata(entry, metadata) {
  if (metadata.name !== entry.name || metadata.version !== entry.version)
    throw new RuntimePayloadError("Application dependency identity changed.");
}

// `packages` maps "" and each manifest dependency slot, in manifest order, to
// its metadata. A failure names the offending slot in an additive `slot`.
export function assertDependencyClosure(packages) {
  const visited = new Set();
  const refuse = (message, slot) =>
    Object.assign(new RuntimePayloadError(message), { slot });
  function visit(slot) {
    if (visited.has(slot)) return;
    visited.add(slot);
    const metadata = packages.get(slot);
    if (
      Object.keys(metadata.optionalDependencies ?? {}).length ||
      Object.keys(metadata.peerDependencies ?? {}).length
    )
      throw refuse("Unsupported application dependency closure.", slot);
    for (const name of Object.keys(metadata.dependencies ?? {})) {
      if (!/^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/u.test(name))
        throw refuse("Invalid application dependency name.", slot);
      let owner = slot;
      let target;
      for (;;) {
        const candidate = `${owner ? owner + "/" : ""}node_modules/${name}`;
        if (!owner.endsWith("node_modules") && packages.has(candidate)) {
          target = candidate;
          break;
        }
        if (owner === "") break;
        owner = posix.dirname(owner);
        if (owner === ".") owner = "";
      }
      if (!target || packages.get(target).name !== name)
        throw refuse("Application production dependency is missing.", slot);
      visit(target);
    }
  }
  visit("");
  if (visited.size !== packages.size)
    throw refuse(
      "Application contains an unreferenced dependency.",
      [...packages.keys()].find((slot) => !visited.has(slot)),
    );
}
