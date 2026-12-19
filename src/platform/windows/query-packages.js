import { createHash } from "node:crypto";

export const PACKAGE_ENTRY_LIMIT = 4096;
export const PACKAGE_NAME_LIMIT = 640 * 1024;
export const PACKAGE_BIND_SLICE = 16;
export const PACKAGE_LIST_SLICE = 8;
export const PACKAGE_SLICE_MS = 1_500;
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
  const ownVolume = BigInt(`0x${owned.volume}`);
  const ownId = BigInt(`0x${owned.fileId}`);
  const ownName = owned.path.slice(owned.path.lastIndexOf("\\") + 1);
  const ownedDirectory = await root.openOwnedPackage(ownName, phase);
  const ownStats = await ownedDirectory.stat(phase);
  if (
    !matches(ownStats, ownVolume, ownId, "directory") ||
    (ownStats.birthtimeNs / 100n + 116444736000000000n).toString() !==
      owned.creationTime ||
    ownStats.nlink.toString() !== owned.links
  )
    throw packageRefusal("query-package-binding");
  const { path, stats } = await root.guardPackageAncestry(
    phase,
    ownedDirectory,
  );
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

  const first = {
    parent: root,
    prefix: "",
    parentId: stats.ino,
    children: new Map(),
  };
  directories.push(first);
  for (let offset = 0; offset < directories.length;) {
    const group = directories.slice(offset, offset + PACKAGE_LIST_SLICE);
    await root.listPackages(
      group.map(({ parent }) => parent),
      phase,
      (index, entry) => {
        const { prefix, children } = group[index];
        if (children.has(entry.name))
          throw packageRefusal("query-package-binding");
        const skip = checkEntry(entry, prefix === "");
        const relative = prefix + entry.name;
        if (!skip) charge(relative);
        children.set(entry.name, { ...entry, skip, relative });
      },
      (index, stats) => {
        if (!matches(stats, ownVolume, group[index].parentId, "directory"))
          throw packageRefusal("query-package-binding");
      },
    );
    offset += group.length;
    for (const { parent, children } of group) {
      const foreign = [];
      for (const entry of children.values()) {
        if (entry.skip) excluded = true;
        else foreign.push(entry);
      }
      for (let index = 0; index < foreign.length; index += PACKAGE_BIND_SLICE) {
        const batch = foreign.slice(index, index + PACKAGE_BIND_SLICE);
        const opened = await parent.bindPackages(batch, ownVolume, phase);
        for (const [member, entry] of batch.entries()) {
          if (entry.kind === "directory") {
            entry.directory = {
              parent: opened[member],
              prefix: entry.relative + "\\",
              parentId: entry.ino,
              children: new Map(),
            };
            directories.push(entry.directory);
          }
        }
      }
    }
  }
  if (!excluded) throw packageRefusal("query-package-binding");
  await root.completePackageCollection(phase);

  // Batching changes the acquisition schedule, not the Job's depth-first
  // ordering or digest. Use an explicit stack for deeply nested trees.
  const stack = [first.children.values()];
  while (stack.length) {
    const { done, value } = stack.at(-1).next();
    if (done) stack.pop();
    else if (!value.skip) {
      names.push(value.relative);
      if (value.directory) stack.push(value.directory.children.values());
    }
  }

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
      for (
        let offset = 0;
        offset < directories.length;
        offset += PACKAGE_LIST_SLICE
      ) {
        const group = directories.slice(offset, offset + PACKAGE_LIST_SLICE);
        const seen = group.map(() => new Set());
        await root.listPackages(
          group.map(({ parent }) => parent),
          phase,
          (index, entry) => {
            const { prefix, children } = group[index];
            const skip = checkEntry(entry, prefix === "");
            if (!skip) charge(prefix + entry.name);
            const prior = children.get(entry.name);
            if (
              seen[index].has(entry.name) ||
              prior?.kind !== entry.kind ||
              prior.ino !== entry.ino
            )
              throw packageRefusal("query-package-binding");
            seen[index].add(entry.name);
          },
          (index, stats) => {
            const { children, parentId } = group[index];
            if (
              seen[index].size !== children.size ||
              !matches(stats, ownVolume, parentId, "directory")
            )
              throw packageRefusal("query-package-binding");
          },
        );
      }
    },
  };
}

export function queryDeadline(signal, deadline) {
  const remainingTime = () => {
    signal?.throwIfAborted();
    const remaining = Math.ceil(deadline - performance.now());
    if (remaining <= 0) throw packageRefusal("query-package-deadline");
    return remaining;
  };
  return Object.assign(remainingTime, { signal });
}
