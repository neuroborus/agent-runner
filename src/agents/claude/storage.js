import { createHash, randomUUID } from "node:crypto";
import { constants, fstatSync } from "node:fs";
import { lstat, mkdir, open, realpath, rm, stat } from "node:fs/promises";
import { hostname } from "node:os";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
} from "node:path";

import { readProcessIdentity } from "../../platform/index.js";
import { createWorkspaceService } from "../../workspace/index.js";
import {
  descriptorMountId,
  mountDevice,
  readMountInfo,
  storageMounts,
} from "./storage-mounts.js";
import {
  checkClaudeStorageRemoval,
  environmentError,
  proveClaudeStorageAbsence,
} from "./storage-tree.js";

// New allocations use the fixed platform temporary location so the provider
// TMPDIR leaves room for Claude's Unix-socket bridge names (sun_path is 108
// bytes including the terminator). Ambient temporary variables never apply.
const STORAGE_PARENT = "/tmp";
const DIRECTORY_FLAGS =
  constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
const UUID_PATTERN = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u;
const currentBootId = async () =>
  (await readProcessIdentity(process.pid))?.bootId;

// The execution-resource journal uses a frozen command identity for each owner.
// This identity belongs to adapter preparation, never to a trusted check.
export const CLAUDE_STORAGE_IDENTITY = createHash("sha256")
  .update("agent-runner:claude:environment:v1")
  .digest("hex");

function contains(parent, child) {
  const path = relative(parent, child);
  return (
    path === "" ||
    (!isAbsolute(path) && path !== ".." && !path.startsWith(`..${sep}`))
  );
}

function identity(info) {
  return { device: String(info.dev), inode: String(info.ino) };
}

function same(left, right) {
  return left?.device === right?.device && left?.inode === right?.inode;
}

function ownsResource(resource) {
  return (
    resource.commandIdentity === CLAUDE_STORAGE_IDENTITY &&
    resource.hostname === hostname() &&
    UUID_PATTERN.test(resource.id) &&
    ["allocating", "allocated"].includes(resource.phase)
  );
}

async function inspect(path) {
  const info = await lstat(path, { bigint: true });
  if (
    !info.isDirectory() ||
    info.uid !== BigInt(process.getuid()) ||
    (info.mode & 0o777n) !== 0o700n ||
    (await realpath(path)) !== path
  ) {
    throw environmentError("cleanup");
  }
  return identity(info);
}

async function storageRoot(
  forbiddenPaths,
  { recordedPath, temporaryParent = STORAGE_PARENT },
) {
  const name = `agent-runner-claude-${process.getuid()}`;
  const root = recordedPath ?? join(await realpath(temporaryParent), name);
  if (
    !isAbsolute(root) ||
    resolve(root) !== root ||
    basename(root) !== name ||
    (await realpath(dirname(root))) !== dirname(root)
  )
    throw environmentError("preparation");
  for (const path of forbiddenPaths) {
    // Task artifacts may not exist yet; check the normalized spelling as well.
    let ancestor = resolve(path);
    const missing = [];
    let canonical;
    while (canonical === undefined) {
      try {
        const info = await stat(ancestor);
        if (missing.length > 0 && !info.isDirectory())
          throw environmentError("preparation");
        canonical = join(await realpath(ancestor), ...missing);
      } catch (cause) {
        if (cause.code !== "ENOENT" || dirname(ancestor) === ancestor)
          throw cause;
        missing.unshift(basename(ancestor));
        ancestor = dirname(ancestor);
      }
    }
    if (
      [resolve(path), canonical].some(
        (candidate) => contains(candidate, root) || contains(root, candidate),
      )
    )
      throw environmentError("preparation");
  }
  return root;
}

async function pinnedRoot(root, entry = root.path) {
  const handle = await open(entry, DIRECTORY_FLAGS);
  try {
    if (
      !same(identity(await handle.stat({ bigint: true })), root) ||
      !same(await inspect(root.path), root)
    )
      throw environmentError("cleanup");
    return handle;
  } catch (cause) {
    await handle.close();
    throw cause;
  }
}

async function verifyTemporaryParent(path, expected) {
  if (
    (await realpath(path)) !== path ||
    !same(identity(await lstat(path, { bigint: true })), expected)
  )
    throw environmentError("preparation");
}

export async function recoverClaudeStorage(
  { resource, storageForbiddenPaths = [], workspacePolicy, onResource },
  { readTopology, readDescriptorInfo } = {},
) {
  try {
    if (workspacePolicy !== undefined) {
      const { kind, ...declarations } = workspacePolicy;
      if (kind !== "directory") throw environmentError("cleanup");
      // Retired turns may have changed a control pointer to reference storage.
      // Discover current exclusions before deletion without accepting frozen
      // input drift or requiring deleted inputs to exist for owned cleanup.
      const inspection = await createWorkspaceService().inspect({
        ...declarations,
        inputPaths: [],
        sourcePaths: [],
        configurationPaths: [],
        artifactPaths: [
          ...(declarations.artifactPaths ?? []),
          ...(declarations.inputPaths ?? []),
          ...(declarations.sourcePaths ?? []),
          ...(declarations.configurationPaths ?? []),
        ],
      });
      storageForbiddenPaths = [
        ...storageForbiddenPaths,
        inspection.stateRoot,
        ...inspection.protectedPaths,
      ];
    }
    if (
      !ownsResource(resource) ||
      resource.root.path !==
        (await storageRoot(storageForbiddenPaths, {
          recordedPath: resource.root.path,
        }))
    ) {
      throw environmentError("cleanup");
    }
    const parent = await pinnedRoot(resource.root);
    try {
      const path = join(`/proc/self/fd/${parent.fd}`, resource.id);
      let info;
      try {
        info = await lstat(path, { bigint: true });
      } catch (cause) {
        if (cause.code !== "ENOENT") throw cause;
      }
      if (info !== undefined) {
        if (
          resource.phase !== "allocated" ||
          !info.isDirectory() ||
          info.uid !== BigInt(process.getuid()) ||
          (info.mode & 0o777n) !== 0o700n ||
          !same(identity(info), resource.directory)
        )
          throw environmentError("cleanup");
        // Contradictory mount evidence retains the bytes and the record.
        checkClaudeStorageRemoval(
          {
            path: join(resource.root.path, resource.id),
            ...resource.directory,
          },
          storageForbiddenPaths,
          {
            parent: { handle: parent, ...resource.root },
            readTopology,
            readDescriptorInfo,
          },
        );
        await rm(path, { recursive: true });
      }
      await parent.sync();
    } finally {
      await parent.close();
    }
    await onResource?.(null);
  } catch {
    // Retain the journal; never publish filesystem paths or raw diagnostics.
    throw environmentError("cleanup");
  }
}

export async function reconcileClaudeStorageAbsence(
  {
    resource,
    storageForbiddenPaths = [],
    sampleControls,
    replayControls,
    verifyControlRoutes,
    commit,
  },
  {
    readTopology,
    readDescriptorInfo,
    readBootId = currentBootId,
    temporaryParent = STORAGE_PARENT,
  } = {},
) {
  try {
    if (
      !ownsResource(resource) ||
      resource.provenance?.fileSystem !== "tmpfs" ||
      !UUID_PATTERN.test(resource.provenance.bootId)
    )
      throw environmentError("cleanup");
    const bootId = await verifiedBootId(readBootId);
    if (bootId === null || bootId === resource.provenance.bootId)
      throw environmentError("cleanup");
    const root = await storageRoot(storageForbiddenPaths, { temporaryParent });
    if (root !== resource.root.path) throw environmentError("cleanup");
    return await proveClaudeStorageAbsence(
      root,
      {
        storageForbiddenPaths,
        sampleControls,
        replayControls,
        verifyControlRoutes,
        commit,
      },
      { temporaryParent, readTopology, readDescriptorInfo },
    );
  } catch {
    throw environmentError("cleanup");
  }
}

async function verifiedBootId(readBootId) {
  try {
    const bootId = await readBootId();
    return typeof bootId === "string" && UUID_PATTERN.test(bootId)
      ? bootId
      : null;
  } catch {
    return null;
  }
}

function isVolatileAllocation(
  path,
  fd,
  { readTopology = readMountInfo, readDescriptorInfo },
) {
  try {
    const topology = readTopology();
    const mountId = descriptorMountId(fd, readDescriptorInfo);
    const { dev } = fstatSync(fd, { bigint: true });
    return (
      storageMounts(topology).isVolatileRoot({
        path,
        mountId,
        device: mountDevice(dev),
        tail: [],
      }) && topology === readTopology()
    );
  } catch {
    return false;
  }
}

export async function allocateClaudeStorage(
  {
    cwd,
    access,
    storageForbiddenPaths = [],
    workspacePolicy,
    onResource,
    signal,
  },
  {
    temporaryParent = STORAGE_PARENT,
    syncParent = (handle) => handle.sync(),
    readTopology,
    readDescriptorInfo,
    readBootId = currentBootId,
  } = {},
) {
  const forbiddenPaths = [cwd, ...storageForbiddenPaths];
  const evidence = { readTopology, readDescriptorInfo };
  let resource;
  const publish = async (value) => {
    resource = value;
    await onResource?.(value);
  };
  try {
    const path = await storageRoot(forbiddenPaths, { temporaryParent });
    const temporaryPath = dirname(path);
    const temporary = await open(temporaryPath, DIRECTORY_FLAGS);
    let parent;
    try {
      const temporaryIdentity = identity(
        await temporary.stat({ bigint: true }),
      );
      await verifyTemporaryParent(temporaryPath, temporaryIdentity);
      const entry = join(`/proc/self/fd/${temporary.fd}`, basename(path));
      await mkdir(entry, { mode: 0o700 }).catch((cause) => {
        if (cause.code !== "EEXIST") throw cause;
      });
      const root = { path, ...(await inspect(path)) };
      parent = await pinnedRoot(root, entry);
      // A concurrent creator may not have synced the root entry yet.
      await syncParent(temporary);
      const bootId =
        access === "read-only" ? await verifiedBootId(readBootId) : null;
      await verifyTemporaryParent(temporaryPath, temporaryIdentity);
      if (
        !same(await inspect(path), root) ||
        !same(identity(await lstat(entry, { bigint: true })), root)
      )
        throw environmentError("preparation");

      const intent = {
        id: randomUUID(),
        hostname: hostname(),
        commandIdentity: CLAUDE_STORAGE_IDENTITY,
        phase: "allocating",
        root,
        directory: null,
        ...(bootId !== null && isVolatileAllocation(path, parent.fd, evidence)
          ? { provenance: { bootId, fileSystem: "tmpfs" } }
          : {}),
      };
      // A rejected initial write may belong to another retained resource.
      // Do not acknowledge its removal or allocate before this intent is owned.
      await onResource?.(intent);
      resource = intent;
      signal?.throwIfAborted();
      await mkdir(join(`/proc/self/fd/${parent.fd}`, resource.id), {
        mode: 0o700,
      });
      await parent.sync();
      const directory = join(path, resource.id);
      await publish({
        ...resource,
        phase: "allocated",
        directory: await inspect(directory),
      });
      return Object.freeze({
        directory,
        async verify() {
          if (
            !same(await inspect(path), root) ||
            !same(await inspect(directory), resource.directory)
          ) {
            throw environmentError("preparation");
          }
        },
        async remove() {
          await recoverClaudeStorage(
            {
              resource,
              storageForbiddenPaths: forbiddenPaths,
              workspacePolicy,
              onResource: publish,
            },
            evidence,
          );
        },
      });
    } finally {
      try {
        await parent?.close();
      } finally {
        await temporary.close();
      }
    }
  } catch {
    if (resource !== undefined && resource !== null) {
      await recoverClaudeStorage(
        {
          resource,
          storageForbiddenPaths: forbiddenPaths,
          workspacePolicy,
          onResource: publish,
        },
        evidence,
      );
    }
    throw environmentError("preparation");
  }
}
