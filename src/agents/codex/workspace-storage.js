import { createHash, randomUUID } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  realpathSync,
  rmdirSync,
  watch,
} from "node:fs";
import {
  lstat,
  mkdir,
  open,
  readFile,
  readdir,
  realpath,
  unlink,
} from "node:fs/promises";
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

import {
  bindScratchExecutable,
  createOwnershipDiagnostic,
  verifyScratchExecutable,
  withScratchRetirement,
} from "../../platform/index.js";
import { createWorkspaceService } from "../../workspace/index.js";

const STORAGE_PARENT = "/tmp";
const STORAGE_PREFIX = "agent-runner-codex-workspace-";
const DIRECTORY_MODE = 0o700;
const STORAGE_DIRECTORIES = Object.freeze({
  TMPDIR: "tmp",
  XDG_CACHE_HOME: "cache",
  XDG_RUNTIME_DIR: "runtime",
});
const names = Object.values(STORAGE_DIRECTORIES);
const directoryFlags =
  constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
export const CODEX_STORAGE_IDENTITY = createHash("sha256")
  .update("agent-runner:codex:writable-attempt:v1")
  .digest("hex");

export class CodexWorkspaceStorageError extends Error {
  constructor(message, { cause, site = "adapter-resource-custody" } = {}) {
    super(message, { cause });
    this.name = "CodexWorkspaceStorageError";
    this.code = "ERR_CODEX_WORKSPACE_STORAGE";
    this.ownershipDiagnostic = createOwnershipDiagnostic(site);
  }
}

function storageError(cause, site) {
  return new CodexWorkspaceStorageError(
    "Codex writable-attempt storage custody is held.",
    { cause, site },
  );
}

function identity(metadata) {
  return { device: String(metadata.dev), inode: String(metadata.ino) };
}

function matches(metadata, expected) {
  return (
    String(metadata.dev) === expected.device &&
    String(metadata.ino) === expected.inode
  );
}

function checkPrivate(metadata) {
  if (
    !metadata.isDirectory() ||
    metadata.uid !== BigInt(process.geteuid()) ||
    (metadata.mode & 0o7777n) !== 0o700n
  )
    throw storageError();
}

async function pin(
  path,
  canonical,
  { privateDirectory = false, expected, mount } = {},
) {
  const handle = await open(path, directoryFlags);
  try {
    const metadata = await handle.stat({ bigint: true });
    if (privateDirectory) checkPrivate(metadata);
    const anchor = `/proc/self/fd/${handle.fd}`;
    const pinMount = /^mnt_id:[ \t]+(\d+)$/mu.exec(
      await readFile(`/proc/self/fdinfo/${handle.fd}`, "utf8"),
    )?.[1];
    if (
      pinMount === undefined ||
      (mount !== undefined && pinMount !== mount) ||
      (expected !== undefined && !matches(metadata, expected)) ||
      (await realpath(anchor)) !== canonical
    )
      throw storageError();
    const captured = identity(metadata);
    const verify = () => {
      const current = openSync(path, directoryFlags);
      try {
        const metadata = fstatSync(current, { bigint: true });
        const currentMount = /^mnt_id:[ \t]+(\d+)$/mu.exec(
          readFileSync(`/proc/self/fdinfo/${current}`, "utf8"),
        )?.[1];
        if (
          !matches(metadata, captured) ||
          currentMount !== pinMount ||
          realpathSync(anchor) !== canonical
        )
          throw storageError();
        if (privateDirectory) checkPrivate(metadata);
      } finally {
        closeSync(current);
      }
    };
    verify();
    return {
      handle,
      anchor,
      canonical,
      identity: captured,
      mount: pinMount,
      verify,
    };
  } catch (cause) {
    await handle.close();
    throw cause;
  }
}

function assertAbsent(path) {
  try {
    lstatSync(path);
  } catch (cause) {
    if (cause?.code === "ENOENT") return;
    throw cause;
  }
  throw storageError();
}

function contains(parent, child) {
  const name = relative(parent, child);
  return !isAbsolute(name) && name !== ".." && !name.startsWith(`..${sep}`);
}

async function canonicalLocation(path) {
  try {
    return await realpath(path);
  } catch (cause) {
    if (cause?.code !== "ENOENT" || dirname(path) === path) throw cause;
    // A dangling symlink does not establish a safe destination.
    const entry = await lstat(path).catch((error) => {
      if (error?.code !== "ENOENT") throw error;
    });
    if (entry !== undefined) throw storageError();
    return join(await canonicalLocation(dirname(path)), basename(path));
  }
}

async function assertNoOverlap(roots, paths, workspacePolicy) {
  if (workspacePolicy?.kind === "directory") {
    const { kind: _kind, ...declarations } = workspacePolicy;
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
    paths = [...paths, inspection.stateRoot, ...inspection.protectedPaths];
  }
  for (const path of paths) {
    for (const candidate of [path, await canonicalLocation(path)]) {
      if (
        roots.some(
          (root) => contains(candidate, root) || contains(root, candidate),
        )
      )
        throw storageError();
    }
  }
}

async function inspectGitControls(workspacePath, readGitDirectories, signal) {
  const aliases = [".agents", ".codex", ".claude", ".claude.json"].map((name) =>
    join(workspacePath, name),
  );
  const inspect = (path) =>
    lstat(path).catch((cause) => {
      if (cause?.code !== "ENOENT") throw cause;
    });
  for (let directory = workspacePath; ; directory = dirname(directory)) {
    signal?.throwIfAborted();
    const path = join(directory, ".git");
    const marker = await inspect(path);
    if (
      marker?.isDirectory() &&
      (await inspect(join(path, "commondir"))) === undefined
    )
      return [...aliases, path];
    if (marker !== undefined)
      return [...aliases, ...(await readGitDirectories(signal))];
    if (directory === dirname(directory)) return aliases;
  }
}

function assertUnlinked(directory) {
  if (fstatSync(directory.handle.fd, { bigint: true }).nlink !== 0n)
    throw storageError();
}

async function removeContents(directory, verify, removeDirectory, excluded) {
  for (const name of await readdir(directory.anchor)) {
    if (excluded?.has(name)) continue;
    const entry = join(directory.anchor, name);
    const metadata = await lstat(entry, { bigint: true });
    if (!metadata.isDirectory()) {
      // unlink never follows a symlink or recursively removes a replacement.
      verify();
      await unlink(entry);
      continue;
    }
    const child = await pin(entry, join(directory.canonical, name), {
      expected: identity(metadata),
      mount: directory.mount,
    });
    try {
      const verifyChild = () => {
        verify();
        child.verify();
      };
      await removeContents(child, verifyChild, removeDirectory);
      verifyChild();
      await removeDirectory(child, directory, name);
    } finally {
      await child.handle.close();
    }
  }
  await directory.handle.sync();
}

export async function recoverCodexWorkspaceStorage() {
  // Process retirement and matching pathnames cannot restore live custody.
  throw storageError(undefined, "codex-cold-scratch-custody");
}

export function assertCodexWorkspaceStorage(value) {
  if (
    typeof value?.rootPath !== "string" ||
    !isAbsolute(value.rootPath) ||
    value.rootPath === sep ||
    resolve(value.rootPath) !== value.rootPath ||
    typeof value.cleanup !== "function" ||
    Object.keys(value.shellEnvironment ?? {}).length !== names.length ||
    Object.entries(STORAGE_DIRECTORIES).some(
      ([variable, name]) =>
        value.shellEnvironment[variable] !== join(value.rootPath, name),
    )
  )
    throw storageError();
  return value;
}

export async function createCodexWorkspaceStorage({
  parentPath = STORAGE_PARENT,
  onResource,
  signal,
  workspacePolicy,
  workspacePath,
  readGitDirectories,
  storageForbiddenPaths = [],
  prepareRetirement = bindScratchExecutable,
  beforeAllocationFailureSettlement,
  beforeRetirementMove = () => {},
} = {}) {
  if (
    !isAbsolute(parentPath) ||
    resolve(parentPath) !== parentPath ||
    typeof process.geteuid !== "function"
  )
    throw storageError();
  const managed = onResource !== undefined;
  const id = randomUUID();
  const entryName = `${STORAGE_PREFIX}${id}`;
  const protectedPaths =
    workspacePath === undefined
      ? storageForbiddenPaths
      : [workspacePath, ...storageForbiddenPaths];
  const gitControls = (signal) =>
    workspacePolicy === undefined && workspacePath !== undefined
      ? inspectGitControls(workspacePath, readGitDirectories, signal)
      : [];
  if (managed) {
    const platformParent = await pin(parentPath, parentPath).catch((cause) => {
      throw storageError(cause);
    });
    try {
      const parentName = `agent-runner-codex-${process.geteuid()}`;
      const managedParent = join(parentPath, parentName);
      await assertNoOverlap(
        [managedParent],
        [...protectedPaths, ...(await gitControls(signal))],
        workspacePolicy,
      );
      signal?.throwIfAborted();
      platformParent.verify();
      await mkdir(join(platformParent.anchor, parentName), {
        mode: DIRECTORY_MODE,
      }).catch((cause) => {
        if (cause?.code !== "EEXIST") throw cause;
      });
      await platformParent.handle.sync();
      platformParent.verify();
      parentPath = managedParent;
    } catch (cause) {
      throw storageError(cause);
    } finally {
      await platformParent.handle.close();
    }
  }
  const parent = await pin(parentPath, parentPath, {
    privateDirectory: managed,
  }).catch((cause) => {
    throw storageError(cause);
  });
  const rootPath = join(parentPath, entryName);
  const entry = join(parent.anchor, entryName);
  const retirementName = `.${entryName}.retiring`;
  const retirementPath = join(parentPath, retirementName);
  const retirementEntry = join(parent.anchor, retirementName);
  const checkOverlap = async ({ cleanup = false } = {}) => {
    const controls = cleanup ? await gitControls() : [];
    await assertNoOverlap(
      cleanup ? [rootPath, retirementPath] : [rootPath],
      [...protectedPaths, ...controls],
      workspacePolicy,
    );
  };
  const children = new Map();
  let root;
  const watchers = [];
  const createdEntries = new Set();
  let bindingChanged = false;
  let retired = true;
  let issuance = "open";
  let outcome;
  let possibleWriteFailure;
  let settlementUnsafe = false;
  let cleaned = false;
  let intentSubmitted = false;
  let prepared = false;
  let resource = {
    id,
    hostname: hostname(),
    commandIdentity: CODEX_STORAGE_IDENTITY,
    phase: "allocating",
    path: rootPath,
    root: { path: parentPath, ...parent.identity },
    directory: null,
    children: null,
  };
  const verifyParent = () => {
    parent.verify();
    if (bindingChanged) throw storageError();
  };
  const verifyRoot = () => {
    verifyParent();
    root.verify();
  };
  const watchEntries = (directory, expected) => {
    const observed = new Set();
    const watcher = watch(
      directory.anchor,
      { persistent: false },
      (event, name) => {
        if (name === null) bindingChanged = true;
        if (!expected.includes(name)) return;
        if (
          event !== "rename" ||
          !createdEntries.has(join(directory.anchor, name)) ||
          observed.has(name)
        )
          bindingChanged = true;
        observed.add(name);
      },
    );
    watchers.push(watcher);
    watcher.on("error", () => {
      bindingChanged = true;
    });
    return watcher;
  };
  let parentWatcher;
  let rootWatcher;
  let pinsClosed = false;
  const closePins = async () => {
    if (pinsClosed) return;
    pinsClosed = true;
    for (const watcher of watchers.splice(0)) watcher.close();
    await Promise.all([
      parent.handle.close(),
      root?.handle.close(),
      ...[...children.values()].map(({ handle }) => handle.close()),
    ]);
  };
  const verifyAllocation = () => {
    verifyRoot();
    for (const child of children.values()) child.verify();
  };
  let executable = null;
  async function discardPreparation() {
    const unused = executable;
    executable = null;
    try {
      await unused?.close();
    } catch (cause) {
      settlementUnsafe = true;
      throw cause;
    }
  }

  function assertRetired(verifiedRetirement) {
    if (settlementUnsafe || (!retired && !verifiedRetirement))
      throw storageError();
  }

  async function prepare(verifiedRetirement) {
    assertRetired(verifiedRetirement);
    if (outcome !== undefined || issuance !== "issued" || signal?.aborted)
      return;
    try {
      executable = await prepareRetirement({
        assertOutside: async (entry, preparationSignal) => {
          await assertNoOverlap(
            [entry],
            [
              rootPath,
              retirementPath,
              ...protectedPaths,
              ...(await gitControls(preparationSignal)),
            ],
            workspacePolicy,
          );
        },
      });
      if (executable !== null) await verifyScratchExecutable(executable);
      if (signal?.aborted) await discardPreparation();
    } catch (cause) {
      settlementUnsafe = true;
      await discardPreparation();
      throw cause;
    }
  }

  async function settle(
    verifiedRetirement,
    onProcess,
    { skipPreparation = false } = {},
  ) {
    if (outcome !== undefined) return outcome;
    assertRetired(verifiedRetirement);
    if (issuance === "open" || issuance === "fenced") {
      issuance = "fenced";
      verifyParent();
      assertAbsent(entry);
      return (outcome = "fenced-non-issuance");
    }
    if (root === undefined || (managed && typeof onProcess !== "function"))
      throw storageError();
    const stopped = () => skipPreparation || signal?.aborted === true;
    try {
      if (executable !== null) {
        const result = stopped()
          ? null
          : await removeAllocation(onProcess, executable, stopped);
        await discardPreparation();
        if (result !== null) return (outcome = result);
      }
      if (!prepared) throw storageError();
      await checkOverlap({ cleanup: true });
      verifyAllocation();
      assertAbsent(retirementEntry);
      return (outcome = Object.freeze({
        kind: "retained-without-removal",
        reason: stopped() ? "stopped-before-removal" : "helper-unavailable",
      }));
    } catch (cause) {
      // Neither uncertain preparation nor possible removal may be retried
      // as a clean refusal. Journal retries reuse the exact settled outcome.
      settlementUnsafe = true;
      await discardPreparation();
      throw cause;
    }
  }

  async function removeAllocation(onProcess, executable, stopped) {
    const entries = await readdir(root.anchor);
    if (
      !prepared &&
      (entries.length !== children.size ||
        entries.some((name) => !children.has(name)))
    )
      throw storageError();
    const opened = new Map();
    let retirement;
    try {
      // Reopen every recorded child before touching the contents of any child.
      for (const [name, captured] of children) {
        opened.set(
          name,
          await pin(join(root.anchor, name), captured.canonical, {
            privateDirectory: true,
            expected: captured.identity,
            mount: root.mount,
          }),
        );
      }
      await checkOverlap({ cleanup: true });
      verifyAllocation();
      assertAbsent(retirementEntry);
      if (stopped()) return null;
      await mkdir(retirementEntry, { mode: DIRECTORY_MODE });
      retirement = await pin(retirementEntry, retirementPath, {
        privateDirectory: true,
        mount: parent.mount,
      });
      const parkedEntry = join(retirement.anchor, "entry");
      const parkedPath = join(retirementPath, "entry");
      settlementUnsafe = true;
      await withScratchRetirement(
        {
          attemptName: entryName,
          parent: parent.handle.fd,
          root: root.handle.fd,
          retirement: retirement.handle.fd,
          onProcess: onProcess ?? (async () => {}),
          executable,
        },
        async (move) => {
          const removeDirectory = async (
            directory,
            sourceParent,
            sourceName,
          ) => {
            assertAbsent(parkedEntry);
            if (
              sourceParent.mount !== retirement.mount ||
              directory.mount !== retirement.mount
            )
              throw storageError();
            const original = join(sourceParent.anchor, sourceName);
            const fromParent = sourceParent === parent;
            const sourcePath = fromParent
              ? ""
              : relative(rootPath, sourceParent.canonical);
            beforeRetirementMove(original, parkedEntry);
            retirement.verify();
            sourceParent.verify();
            directory.verify();
            await move({
              root: fromParent,
              parent: sourcePath === "" ? [] : sourcePath.split(sep),
              name: sourceName,
              ...sourceParent.identity,
            });
            retirement.verify();
            assertAbsent(original);
            const moved = lstatSync(parkedEntry, { bigint: true });
            if (
              !moved.isDirectory() ||
              !matches(moved, directory.identity) ||
              realpathSync(directory.anchor) !== parkedPath
            )
              throw storageError();
            rmdirSync(parkedEntry);
            assertUnlinked(directory);
          };
          await removeContents(
            root,
            verifyAllocation,
            removeDirectory,
            children,
          );
          for (const child of opened.values())
            await removeContents(child, verifyAllocation, removeDirectory);
          verifyAllocation();
          rootWatcher?.close();
          for (const [name, child] of opened)
            await removeDirectory(child, root, name);
          await root.handle.sync();
          verifyRoot();
          parentWatcher?.close();
          await removeDirectory(root, parent, entryName);
        },
      );
      await retirement.handle.sync();
      retirement.verify();
      rmdirSync(retirementEntry);
      assertUnlinked(retirement);
      await parent.handle.sync();
      parent.verify();
      assertAbsent(entry);
      return "synced-removal";
    } finally {
      await Promise.all([
        retirement?.handle.close(),
        ...[...opened.values()].map(({ handle }) => handle.close()),
      ]);
    }
  }
  async function cleanup(verifiedRetirement = false) {
    if (cleaned) return outcome?.kind ?? outcome;
    try {
      if (managed)
        await onResource(resource, {
          kind: "clear",
          possibleWriteFailure,
          prepare: () => prepare(verifiedRetirement),
          discardPreparation,
          settle: (onProcess, options) =>
            settle(verifiedRetirement, onProcess, options),
        });
      else {
        await prepare(false);
        await settle(false);
      }
      cleaned = true;
      await closePins();
      return outcome?.kind ?? outcome;
    } catch (cause) {
      if (!managed || outcome !== undefined) await closePins();
      throw storageError(cause);
    }
  }
  try {
    await checkOverlap();
    signal?.throwIfAborted();
    parentWatcher = watchEntries(parent, [entryName]);
    const verify = () => {
      verifyParent();
      assertAbsent(entry);
    };
    const initiate = () => {
      if (issuance !== "open" || signal?.aborted) throw storageError();
      issuance = "issued";
      createdEntries.add(entry);
      return mkdir(entry, { mode: DIRECTORY_MODE });
    };
    if (managed) {
      intentSubmitted = true;
      resource = await onResource(resource, { kind: "intent", cleanup });
      await onResource(resource, {
        kind: "mkdir",
        verify,
        initiate,
        canIssue: () => issuance === "open" && !signal?.aborted,
      });
    } else {
      verify();
      await initiate();
    }
    root = await pin(entry, rootPath, {
      privateDirectory: true,
      mount: parent.mount,
    });
    rootWatcher = watchEntries(root, names);
    for (const name of names) {
      const path = join(root.anchor, name);
      createdEntries.add(path);
      await mkdir(path, { mode: DIRECTORY_MODE });
      const child = await pin(path, join(rootPath, name), {
        privateDirectory: true,
        mount: root.mount,
      });
      children.set(name, child);
      await child.handle.sync();
    }
    await root.handle.sync();
    await parent.handle.sync();
    if ((await readdir(root.anchor)).length !== children.size)
      throw storageError();
    verifyAllocation();
    prepared = true;
    if (managed)
      resource = await onResource(resource, {
        kind: "allocated",
        directory: root.identity,
        children: Object.fromEntries(
          [...children].map(([name, child]) => [name, child.identity]),
        ),
        verify: verifyAllocation,
      });
    verifyAllocation();
    return Object.freeze(
      assertCodexWorkspaceStorage({
        rootPath,
        shellEnvironment: Object.freeze(
          Object.fromEntries(
            Object.entries(STORAGE_DIRECTORIES).map(([variable, name]) => [
              variable,
              join(rootPath, name),
            ]),
          ),
        ),
        cleanup,
        verify: verifyAllocation,
        recordPossibleWriteFailure(failure) {
          possibleWriteFailure = failure;
        },
        launched() {
          retired = false;
        },
        retired() {
          retired = true;
        },
        abandon: closePins,
      }),
    );
  } catch (cause) {
    try {
      if (managed && !intentSubmitted) await closePins();
      else {
        await beforeAllocationFailureSettlement?.(cause);
        await cleanup();
      }
    } catch (cleanupFailure) {
      const failure = storageError(cleanupFailure);
      failure.unconfirmed = true;
      throw failure;
    }
    throw storageError(cause);
  }
}
