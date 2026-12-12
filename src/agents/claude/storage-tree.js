import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readlinkSync,
  realpathSync,
  rmdirSync,
  unlinkSync,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";

import { createOwnershipDiagnostic } from "../../platform/index.js";
import {
  descriptorMountId,
  mountDevice,
  pathsOverlap,
  readDescriptorInfo as readFdinfo,
  readMountId,
  readMountInfo,
  storageMounts,
  storageViewsOverlap,
} from "./storage-mounts.js";

export function environmentError(stage) {
  return Object.assign(new Error(`Agent environment ${stage} is incomplete.`), {
    ownershipDiagnostic: createOwnershipDiagnostic("adapter-resource-custody"),
    code:
      stage === "preparation"
        ? "ERR_AGENT_ENVIRONMENT_PREPARATION"
        : "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
    failure: {
      failureClass: `environment_${stage}`,
      checkpoint: stage === "preparation" ? "initialize" : "turn",
      outcome: stage === "preparation" ? "not_started" : "rejected",
      effect: stage === "preparation" ? "none" : "possible",
      retry: "transient",
    },
  });
}

// Linux O_PATH pins even a link, socket or special entry without opening it
// for I/O. Node exposes O_NOFOLLOW but does not expose O_PATH.
const ENTRY_FLAGS = 0x200000 | constants.O_NOFOLLOW;

function utf8Path(bytes) {
  const path = bytes.toString("utf8");
  if (!Buffer.from(path).equals(bytes))
    throw new Error("Unverifiable storage pathname.");
  return path;
}

function canonicalPath(path) {
  return utf8Path(realpathSync.native(path, { encoding: "buffer" }));
}

function descriptorNames(anchor, path) {
  return readlinkSync(anchor, { encoding: "buffer" }).equals(Buffer.from(path));
}

function sameEntry(left, right) {
  return (
    left.dev === right.dev &&
    left.ino === right.ino &&
    left.uid === right.uid &&
    left.mode === right.mode
  );
}

function withEntry(
  path,
  canonical,
  inspect,
  expected,
  readMount = readMountId,
) {
  const fd = openSync(path, ENTRY_FLAGS);
  try {
    const info = fstatSync(fd, { bigint: true });
    const anchor = `/proc/self/fd/${fd}`;
    if (
      info.nlink === 0n ||
      (expected !== undefined && !sameEntry(expected, info)) ||
      !descriptorNames(anchor, canonical)
    )
      throw new Error("Storage entry identity changed.");
    return inspect({ anchor, info, mountId: readMount(fd) });
  } finally {
    closeSync(fd);
  }
}

function inspectIfPresent(path) {
  try {
    return lstatSync(path);
  } catch (cause) {
    if (cause.code !== "ENOENT") throw cause;
    return undefined;
  }
}

function location(path, readMount) {
  const tail = [];
  let ancestor = path;
  let canonical;
  for (;;) {
    try {
      canonical = canonicalPath(ancestor);
      break;
    } catch (cause) {
      if (cause.code !== "ENOENT" || dirname(ancestor) === ancestor)
        throw cause;
    }
    // A dangling link is an unverifiable destination, even in a missing tail.
    if (inspectIfPresent(ancestor) !== undefined)
      throw new Error("Unresolved storage path.");
    tail.unshift(basename(ancestor));
    ancestor = dirname(ancestor);
  }
  const observed = withEntry(
    canonical,
    canonical,
    ({ anchor, info, mountId }) => {
      if (
        info.isSymbolicLink() ||
        (tail.length > 0 &&
          (!info.isDirectory() ||
            inspectIfPresent(join(anchor, tail[0])) !== undefined)) ||
        canonicalPath(ancestor) !== canonical
      )
        throw new Error("Storage path changed during inspection.");
      return {
        path: canonical,
        tail,
        mountId,
        device: mountDevice(info.dev),
        inode: String(info.ino),
        mode: String(info.mode),
        uid: String(info.uid),
      };
    },
    undefined,
    readMount,
  );
  return { binding: observed, canonical: join(canonical, ...tail) };
}

function controlProof({ controlPaths, evidence }) {
  const entries = new Map(evidence.entries);
  if (entries.size !== evidence.entries.length)
    throw new Error("Duplicate control route evidence.");
  return {
    paths: [...controlPaths].sort(),
    declarations: evidence.declarations,
    entries: [...entries.keys()].sort().map((key) => [key, entries.get(key)]),
  };
}

function absentBindings(mounts, path, parent, forbiddenPaths, readMount) {
  const storage = location(path, readMount);
  const { binding, canonical } = storage;
  const { views, available } = mounts.locationViews(binding, {
    allocation: true,
  });
  if (
    !available ||
    canonical !== path ||
    binding.path !== dirname(path) ||
    binding.tail.length !== 1 ||
    binding.device !== mountDevice(parent.dev) ||
    binding.inode !== String(parent.ino)
  )
    throw new Error("Missing storage location is unverified.");
  const excluded = forbiddenPaths.map((entry) => {
    const spelling = resolve(entry);
    const candidate = location(spelling, readMount);
    const checked = mounts.locationViews(candidate.binding, {
      allocation: false,
    });
    if (
      !checked.available ||
      pathsOverlap(path, spelling) ||
      pathsOverlap(path, candidate.canonical) ||
      storageViewsOverlap(views, checked.views)
    )
      throw new Error("Protected path cannot be proved disjoint from storage.");
    return candidate.binding;
  });
  return { storage: binding, excluded };
}

export async function proveClaudeStorageAbsence(
  path,
  {
    storageForbiddenPaths,
    sampleControls,
    replayControls,
    verifyControlRoutes,
    commit,
  },
  {
    temporaryParent,
    readTopology = readMountInfo,
    readDescriptorInfo = readFdinfo,
  },
) {
  const parentPath = dirname(path);
  const fd = openSync(
    parentPath,
    constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
  );
  try {
    const anchor = `/proc/self/fd/${fd}`;
    const parent = fstatSync(fd, { bigint: true });
    const entry = join(anchor, basename(path));
    const readMount = (fd) => descriptorMountId(fd, readDescriptorInfo);
    function verifyParent(mounts) {
      if (
        canonicalPath(temporaryParent) !== parentPath ||
        !descriptorNames(anchor, parentPath) ||
        !sameEntry(parent, lstatSync(parentPath, { bigint: true }))
      )
        throw new Error("Storage parent binding changed.");
      if (mounts === undefined) return;
      const mountId = readMount(fd);
      if (
        !mounts.isVolatileMount({
          path: parentPath,
          mountId,
          device: mountDevice(parent.dev),
        })
      )
        throw new Error("Storage parent has no verified tmpfs binding.");
      return mountId;
    }

    verifyParent();
    if (inspectIfPresent(entry) !== undefined) return "present";

    const sample = await sampleControls();
    const proof = controlProof(sample);
    const topology = readTopology();
    const mounts = storageMounts(topology);
    const parentMount = verifyParent(mounts);
    const bindings = absentBindings(
      mounts,
      path,
      parent,
      [...storageForbiddenPaths, ...proof.paths],
      readMount,
    );
    if (bindings.storage.mountId !== parentMount)
      throw new Error("Storage location and parent mounts differ.");

    await commit(async () => {
      const replay = controlProof(await replayControls(sample.evidence));
      if (!isDeepStrictEqual(replay, proof))
        throw new Error("Control route evidence changed.");

      // The closing section is synchronous. Each observation covers drift
      // that could have occurred during the preceding filesystem reads.
      const finalTopology = readTopology();
      const repeatedTopology = readTopology();
      if (finalTopology !== topology || repeatedTopology !== finalTopology)
        throw new Error("Storage mount evidence changed.");
      const finalMounts = storageMounts(finalTopology);
      const verifyRoutes = () => {
        const result = verifyControlRoutes({ evidence: sample.evidence });
        if (result === false || typeof result?.then === "function")
          throw new Error("Control routes were not verified synchronously.");
      };
      verifyRoutes();
      const finalBindings = absentBindings(
        finalMounts,
        path,
        parent,
        [...storageForbiddenPaths, ...replay.paths],
        readMount,
      );
      if (
        !isDeepStrictEqual(finalBindings, bindings) ||
        verifyParent(finalMounts) !== parentMount
      )
        throw new Error("Storage path evidence changed.");
      const closingTopology = readTopology();
      if (closingTopology !== finalTopology)
        throw new Error("Storage mount evidence changed.");
      verifyRoutes();
      if (
        verifyParent(finalMounts) !== parentMount ||
        inspectIfPresent(entry) !== undefined
      )
        throw new Error("Storage absence changed.");
      return "absent";
    });
    return "cleared";
  } finally {
    closeSync(fd);
  }
}

function proveExclusions(mounts, path, forbiddenPaths) {
  const storage = location(path);
  const views = mounts.backingViews(storage.binding);
  const excluded = forbiddenPaths.map((entry) => {
    const spelling = resolve(entry);
    const candidate = location(spelling);
    if (
      [spelling, candidate.canonical].some(
        (name) =>
          pathsOverlap(path, name) || pathsOverlap(storage.canonical, name),
      ) ||
      storageViewsOverlap(views, mounts.backingViews(candidate.binding))
    )
      throw new Error("Protected path overlaps storage.");
    return candidate.binding;
  });
  return JSON.stringify([storage.binding, ...excluded]);
}

function withTopology(stage, readTopology, operation) {
  try {
    const evidence = readTopology();
    const mounts = storageMounts(evidence);
    const verifyMounts = () => {
      if (readTopology() !== evidence)
        throw new Error("Storage mount evidence changed.");
    };
    const result = operation(mounts, verifyMounts);
    verifyMounts();
    return result;
  } catch {
    // Do not surface filesystem locations or raw kernel diagnostics.
    throw environmentError(stage);
  }
}

export function assertClaudeStorageDisjoint(
  path,
  forbiddenPaths,
  { readTopology = readMountInfo } = {},
) {
  withTopology("preparation", readTopology, (mounts, verifyMounts) => {
    const spelling = resolve(path);
    const proof = proveExclusions(mounts, spelling, forbiddenPaths);
    verifyMounts();
    if (proveExclusions(mounts, spelling, forbiddenPaths) !== proof)
      throw new Error("Storage path evidence changed.");
  });
}

// One pass over the pinned parent, the allocation and every exclusion. The
// table and descriptor IDs may be unavailable; only checks consuming them are
// then skipped. Known contradictions throw.
function removalEvidence(
  identity,
  forbiddenPaths,
  { parent, readTopology, readMount },
) {
  const anchor = `/proc/self/fd/${parent.handle.fd}`;
  const parentInfo = fstatSync(parent.handle.fd, { bigint: true });
  if (
    dirname(identity.path) !== parent.path ||
    !descriptorNames(anchor, parent.path) ||
    !parentInfo.isDirectory() ||
    parentInfo.uid !== BigInt(process.getuid()) ||
    (parentInfo.mode & 0o777n) !== 0o700n ||
    String(parentInfo.dev) !== parent.device ||
    String(parentInfo.ino) !== parent.inode
  )
    throw new Error("Storage parent is not pinned.");
  const parentMountId = readMount(parent.handle.fd);
  let table = null;
  try {
    table = { source: readTopology() };
  } catch {
    // An unreadable table skips only the checks that consume its rows.
  }
  const mounts = table && storageMounts(table.source);
  const child = withEntry(
    join(anchor, basename(identity.path)),
    identity.path,
    ({ info, mountId }) => {
      if (
        !info.isDirectory() ||
        info.uid !== BigInt(process.getuid()) ||
        (info.mode & 0o777n) !== 0o700n ||
        String(info.dev) !== identity.device ||
        String(info.ino) !== identity.inode
      )
        throw new Error("Storage allocation identity changed.");
      return {
        path: identity.path,
        tail: [],
        mountId,
        device: mountDevice(info.dev),
      };
    },
    undefined,
    readMount,
  );
  if (
    parentMountId !== null &&
    child.mountId !== null &&
    parentMountId !== child.mountId
  )
    throw new Error("Storage allocation crosses a mount.");
  const excluded = forbiddenPaths.map((entry) => {
    const spelling = resolve(entry);
    const candidate = location(spelling, readMount);
    if (
      [spelling, candidate.canonical].some((name) =>
        pathsOverlap(identity.path, name),
      )
    )
      throw new Error("Protected path overlaps storage.");
    return candidate.binding;
  });
  let proved = mounts !== null && parentMountId !== null;
  if (mounts !== null) {
    const storage = mounts.locationViews(child, { allocation: true });
    proved &&= storage.available;
    for (const binding of excluded) {
      const candidate = mounts.locationViews(binding, { allocation: false });
      if (storageViewsOverlap(storage.views, candidate.views))
        throw new Error("Protected view overlaps storage.");
      proved &&= candidate.available;
    }
  }
  return {
    proved,
    evidence: JSON.stringify([
      table?.source ?? null,
      parentMountId,
      child,
      excluded,
      proved,
    ]),
  };
}

// Checks retired allocation custody before the caller's removal; it never
// removes anything. The result is "proved" only when the table and every
// descriptor binding agree, "unavailable" when any evidence is missing.
export function checkClaudeStorageRemoval(
  identity,
  forbiddenPaths,
  { parent, readTopology = readMountInfo, readDescriptorInfo = readFdinfo },
) {
  try {
    const options = {
      parent,
      readTopology,
      readMount: (fd) => descriptorMountId(fd, readDescriptorInfo),
    };
    const first = removalEvidence(identity, forbiddenPaths, options);
    // Lost, gained or changed evidence on reread is a contradiction.
    if (
      removalEvidence(identity, forbiddenPaths, options).evidence !==
      first.evidence
    )
      throw new Error("Storage removal evidence changed.");
    return first.proved ? "proved" : "unavailable";
  } catch {
    // Do not surface filesystem locations or raw kernel diagnostics.
    throw environmentError("cleanup");
  }
}

function verifyEntry(path, canonical, pinned) {
  if (!descriptorNames(pinned.anchor, canonical))
    throw new Error("Pinned entry moved.");
  withEntry(
    path,
    canonical,
    ({ mountId }) => {
      if (mountId !== pinned.mountId)
        throw new Error("Pinned entry mount changed.");
    },
    pinned.info,
  );
}

function removeChildren(directory, canonical, verify, readDirectory) {
  verify();
  for (const rawName of readDirectory(directory.anchor, {
    encoding: "buffer",
  })) {
    const name = utf8Path(rawName);
    const entry = join(directory.anchor, name);
    const childPath = join(canonical, name);
    verify();
    const expected = lstatSync(entry, { bigint: true });
    withEntry(
      entry,
      childPath,
      (child) => {
        if (child.mountId !== directory.mountId)
          throw new Error("Storage entry crosses a mount.");
        const verifyChild = () => {
          verify();
          verifyEntry(entry, childPath, child);
        };
        if (child.info.isDirectory()) {
          removeChildren(child, childPath, verifyChild, readDirectory);
          verifyChild();
          rmdirSync(entry);
        } else {
          verifyChild();
          unlinkSync(entry);
        }
      },
      expected,
    );
  }
  verify();
  if (readDirectory(directory.anchor).length !== 0)
    throw new Error("Storage entries arrived during removal.");
}

// The caller must own a retired allocation. This removes its contents only,
// leaving root removal, synchronization and journal settlement to the caller.
export function removeClaudeStorageContents(
  { path, device, inode },
  forbiddenPaths,
  { readTopology = readMountInfo, readDirectory = readdirSync } = {},
) {
  withTopology("cleanup", readTopology, (mounts, verifyMounts) => {
    if (path === "/" || canonicalPath(path) !== path)
      throw new Error("Storage root is not canonical.");
    mounts.assertNoNestedMounts(path);
    const proof = proveExclusions(mounts, path, forbiddenPaths);
    const parentPath = dirname(path);
    withEntry(parentPath, parentPath, (parent) => {
      const entry = join(parent.anchor, basename(path));
      withEntry(entry, path, (root) => {
        if (
          !parent.info.isDirectory() ||
          !root.info.isDirectory() ||
          root.info.uid !== BigInt(process.getuid()) ||
          (root.info.mode & 0o777n) !== 0o700n ||
          String(root.info.dev) !== device ||
          String(root.info.ino) !== inode ||
          root.mountId !== parent.mountId
        )
          throw new Error("Storage root is not owned on the pinned mount.");

        const verify = () => {
          verifyMounts();
          if (proveExclusions(mounts, path, forbiddenPaths) !== proof)
            throw new Error("Storage path evidence changed.");
          verifyEntry(parentPath, parentPath, parent);
          verifyEntry(entry, path, root);
        };
        removeChildren(root, path, verify, readDirectory);
        verify();
      });
    });
  });
}
