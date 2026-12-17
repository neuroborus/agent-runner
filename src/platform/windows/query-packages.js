import { createHash } from "node:crypto";

export const PACKAGE_ENTRY_LIMIT = 4096;
export const PACKAGE_NAME_LIMIT = 640 * 1024;
export const SEALED_JOB_LINE_LIMIT = 2 * 1024 * 1024;

function packageRefusal(stage) {
  return Object.assign(
    new Error("Windows package inventory could not be verified."),
    { stage },
  );
}

export function packageNameDigest(root, names) {
  const hash = createHash("sha256");
  const length = Buffer.alloc(4);
  for (const name of [root, ...names]) {
    const bytes = Buffer.from(name, "utf16le");
    length.writeUInt32LE(bytes.length);
    hash.update(length).update(bytes);
  }
  return hash.digest("hex");
}

// Keep lone UTF-16 units out of the host JSON decoder's Unicode fallback.
// NUL cannot occur in an NT path, so it only introduces a raw code unit.
export function encodePackageName(name) {
  return name.replace(
    /[\ud800-\udfff]/gu,
    (unit) => "\0" + unit.charCodeAt(0).toString(16),
  );
}

function packageNameBudget({
  entries = PACKAGE_ENTRY_LIMIT,
  bytes = PACKAGE_NAME_LIMIT,
} = {}) {
  let count = 0;
  let size = 2; // JSON array brackets.
  return (name) => {
    const next =
      size +
      Number(count !== 0) +
      Buffer.byteLength(JSON.stringify(encodePackageName(name)));
    if (count === entries || next > bytes)
      throw packageRefusal("query-package-limit");
    size = next;
    count++;
  };
}

function matches(stats, volume, ino, kind) {
  return (
    stats.dev === volume &&
    stats.ino === ino &&
    (kind === "directory" ? stats.isDirectory() : stats.isFile())
  );
}

// The parent-relative walk preserves literal UTF-16 names and never reads
// package file data. Directory guards stay owned by the filesystem session.
export async function collectQueryPackages(root, owned, phase, limits) {
  const { path, stats } = await root.guardPackageAncestry(phase);
  const ownVolume = BigInt(`0x${owned.volume}`);
  const ownId = BigInt(`0x${owned.fileId}`);
  const ownName = owned.path.slice(owned.path.lastIndexOf("\\") + 1);
  if (stats.dev !== ownVolume) throw packageRefusal("query-package-binding");
  const names = [];
  const directories = [];
  const charge = packageNameBudget(limits);
  let excluded = false;

  function checkEntry(entry, atRoot) {
    if (!entry.admissible || !["file", "directory"].includes(entry.kind))
      throw packageRefusal("query-package-binding");
    if (!atRoot || entry.name !== ownName) return false;
    if (entry.kind !== "directory" || entry.ino !== ownId)
      throw packageRefusal("query-package-binding");
    return true;
  }

  async function walk(parent, prefix, parentId) {
    const children = new Map();
    const { stats: listed } = await parent.listPackage(phase, (entry) => {
      if (children.has(entry.name))
        throw packageRefusal("query-package-binding");
      const skip = checkEntry(entry, prefix === "");
      const relative = prefix + entry.name;
      if (!skip) charge(relative);
      children.set(entry.name, { ...entry, skip, relative });
    });
    if (!matches(listed, ownVolume, parentId, "directory"))
      throw packageRefusal("query-package-binding");
    directories.push({ parent, prefix, parentId, children });
    for (const { name, kind, ino, relative, skip } of children.values()) {
      if (skip) {
        excluded = true;
        continue;
      }
      names.push(relative);
      const { anchor, stat } = await parent.openPackage(name, kind, phase);
      if (!matches(stat, ownVolume, ino, kind))
        throw packageRefusal("query-package-binding");
      if (kind === "directory") await walk(anchor, relative + "\\", ino);
    }
  }

  await walk(root, "", stats.ino);
  if (!excluded) throw packageRefusal("query-package-binding");

  return {
    request: {
      root: encodePackageName(path),
      names: names.map(encodePackageName),
      volume: owned.volume,
      fileId: stats.ino.toString(16).padStart(32, "0"),
      digest: packageNameDigest(path, names),
    },
    async verify(phase) {
      const charge = packageNameBudget(limits);
      for (const { parent, prefix, parentId, children } of directories) {
        const seen = new Set();
        const { stats } = await parent.listPackage(phase, (entry) => {
          const skip = checkEntry(entry, prefix === "");
          if (!skip) charge(prefix + entry.name);
          const prior = children.get(entry.name);
          if (
            seen.has(entry.name) ||
            prior?.kind !== entry.kind ||
            prior.ino !== entry.ino
          )
            throw packageRefusal("query-package-binding");
          seen.add(entry.name);
        });
        if (
          seen.size !== children.size ||
          !matches(stats, ownVolume, parentId, "directory")
        )
          throw packageRefusal("query-package-binding");
      }
    },
  };
}

export function queryDeadline(signal, deadline) {
  return () => {
    signal?.throwIfAborted();
    const remaining = Math.ceil(deadline - performance.now());
    if (remaining <= 0) throw packageRefusal("query-package-deadline");
    return remaining;
  };
}
