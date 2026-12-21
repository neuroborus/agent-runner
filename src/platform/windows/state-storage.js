import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { basename, dirname, isAbsolute, relative, sep } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

import { openWindowsStateFilesystem, parseAnchorPath } from "./filesystem.js";
import { READ_CHUNK } from "./filesystem-host.js";

const attempts = 5;

const testHost = new AsyncLocalStorage();

// Fixtures can observe the real host transport, including failed startup.
// `afterStart` may pause an open after its host is ready, outside the host's
// own bounds, before the open enters the store gate.
export function withWindowsStateHostSpawn(spawn, operation, afterStart) {
  return testHost.run({ spawn, afterStart }, operation);
}

function storageError(cause, root = false) {
  if (cause?.code !== "ERR_WINDOWS_FILESYSTEM_ANCHOR") return cause;
  const code = {
    missing: "ENOENT",
    exists: "EEXIST",
    sharing: "EBUSY",
    retiring: "ERR_STATE_NAME_RETIRING",
    flush: "ERR_STATE_SYNC_UNCONFIRMED",
  }[cause.reason];
  return Object.assign(
    new Error("Windows state storage could not be verified.", { cause }),
    {
      code: code ?? (root ? "ERR_UNSAFE_STATE_ROOT" : "ERR_UNSAFE_STATE_FILE"),
    },
  );
}

function sameIdentity(left, right) {
  return (
    left.dev === right.dev &&
    left.ino === right.ino &&
    left.birthtimeNs === right.birthtimeNs
  );
}

function identity(stats) {
  return [stats.dev, stats.ino, stats.birthtimeNs].map(String).join(":");
}

// A close rejection never replaces a failure from the body, so a lost host
// keeps the failure that first observed it.
async function closingAnchor(anchor, operation) {
  let result;
  try {
    result = await operation(anchor);
  } catch (cause) {
    await anchor.close().catch(() => {});
    throw cause;
  }
  await anchor.close();
  return result;
}

async function retrySharing(operation) {
  for (let attempt = 1; ; attempt++) {
    try {
      return await operation();
    } catch (cause) {
      if (cause?.reason !== "sharing" || attempt === attempts) throw cause;
      await delay(10);
    }
  }
}

function unsafeRoot(cause) {
  return Object.assign(
    new Error(
      "Windows state storage could not be verified.",
      cause === undefined ? undefined : { cause },
    ),
    { code: "ERR_UNSAFE_STATE_ROOT" },
  );
}

// The raw root must lie strictly below the raw base on the same drive. Only
// the names below the base may be created.
function stateLocation(location) {
  const path = location.path.replaceAll("/", "\\");
  const base = location.base.replaceAll("/", "\\");
  const target = parseAnchorPath(path);
  const parent = parseAnchorPath(base);
  const depth = parent.components.length;
  if (
    target.drive !== parent.drive ||
    target.components.length <= depth ||
    parent.components.some((name, index) => name !== target.components[index])
  )
    throw unsafeRoot();
  return {
    path,
    base,
    names: target.components.slice(depth),
    chainLength: target.components.length + 1,
  };
}

// The store retains the first bound chain and, separately, whether every
// parent below the base is known durable. One gate serializes binding,
// effectful preparation and setup confirmation across the store's hosts.
export function createPrivateStateStorage(location) {
  if (
    location === null ||
    typeof location !== "object" ||
    typeof location.path !== "string" ||
    typeof location.base !== "string"
  )
    throw new TypeError("Private state location is invalid.");
  const retained = { chain: null, confirmed: false };
  let gate = Promise.resolve();
  function exclusive(operation) {
    const result = gate.then(operation);
    gate = result.catch(() => {});
    return result;
  }

  return async function openStorage(create) {
    // Do not normalize aliases or traversal before validating the path.
    let fs;
    try {
      const resolved = stateLocation(location);
      const test = testHost.getStore();
      fs = await openWindowsStateFilesystem({ spawn: test?.spawn });
      await test?.afterStart?.();
      const root = await exclusive(() =>
        prepareRoot(fs, resolved, create, retained),
      );
      const confirmSetup = () =>
        retained.confirmed
          ? undefined
          : exclusive(async () => {
              if (retained.confirmed) return;
              try {
                await root.syncParents();
              } catch (cause) {
                throw storageError(cause, true);
              }
              retained.confirmed = true;
            });
      return storageDriver(
        fs,
        resolved.path,
        root,
        identity(await root.stat()),
        confirmSetup,
      );
    } catch (cause) {
      await fs?.close().catch(() => {});
      throw storageError(cause, true);
    }
  };
}

// Runs inside the store gate on the latest retained binding. Once bound, a
// missing name refuses before any creation, and every retained chain slot
// must match before the root is returned for any effect.
async function prepareRoot(fs, { base, names, chainLength }, create, retained) {
  const bound = retained.chain;
  const anchors = [];
  // The leading names below the base whose parents are known flushed.
  let durable = 0;
  try {
    let parent = await fs.openDirectory(base);
    anchors.push(parent);
    for (const [index, name] of names.entries()) {
      const isRoot = index === names.length - 1;
      const open = (make) =>
        isRoot
          ? parent.openState(name, "directory", { root: true, create: make })
          : parent.prepareState(name, { create: make });
      let child;
      try {
        child = await open(false);
        anchors.push(child);
      } catch (cause) {
        if (cause?.reason !== "missing" || !create || bound !== null)
          throw cause;
        // Existing parents may survive an unconfirmed flush. Recover them
        // before creating beneath them.
        if (durable < index) await parent.syncParents();
        try {
          // The creating request flushes its held parent.
          child = await open(true);
          anchors.push(child);
        } catch (cause) {
          if (cause?.reason !== "exists") throw cause;
          // The winner's chain, identity and policy verify on the same held
          // parent before its recovery flush.
          child = await open(false);
          anchors.push(child);
          await child.syncParents();
        }
        durable = index + 1;
      }
      parent = child;
    }
    const chain = await parent.stateChain(chainLength);
    if (bound !== null && chain.some((slot, index) => slot !== bound[index]))
      throw unsafeRoot();
    // The root anchor holds every chain entry, so the others retire.
    for (const anchor of anchors.slice(0, -1)) await anchor.close();
    retained.chain ??= chain;
    if (durable === names.length) retained.confirmed = true;
    return parent;
  } catch (cause) {
    // A bound name that is missing or delete-pending was lost.
    if (bound !== null && ["missing", "retiring"].includes(cause?.reason))
      throw unsafeRoot(cause);
    throw cause;
  }
}

// Every write or durability operation first confirms pending parent setup
// on this host, including on a driver cached after read-only inspection.
function storageDriver(fs, rootPath, root, rootIdentity, confirmSetup) {
  const directories = new Map([[rootPath, Promise.resolve(root)]]);
  const protectedFiles = new WeakMap();

  // Operations consuming a held directory verify its chain in the host.
  async function heldDirectory(path) {
    if (!directories.has(path)) {
      const fromRoot = relative(rootPath, path);
      if (
        !fromRoot ||
        isAbsolute(fromRoot) ||
        fromRoot.split(sep).includes("..")
      )
        throw storageError({ code: "ERR_WINDOWS_FILESYSTEM_ANCHOR" }, true);
      const pending = heldDirectory(dirname(path)).then((parent) =>
        parent.openState(basename(path), "directory"),
      );
      directories.set(path, pending);
      pending.catch(() => {
        if (directories.get(path) === pending) directories.delete(path);
      });
    }
    return directories.get(path);
  }

  async function inspectDirectory(path) {
    const anchor = await heldDirectory(path);
    await anchor.verifyState();
    return anchor;
  }

  async function openFileAnchor(
    path,
    {
      access = "read",
      create = false,
      exclusive = false,
      observe = false,
    } = {},
  ) {
    const parent = await heldDirectory(dirname(path));
    const name = basename(path);
    let anchor;
    if (!exclusive) {
      try {
        const open = () => parent.openState(name, "file", { access });
        anchor = observe ? await open() : await retrySharing(open);
      } catch (cause) {
        // The host refuses an unsafe parent as changed before opening the
        // leaf. Only contention from that leaf open is retryable here.
        if (observe && ["sharing", "retiring"].includes(cause?.reason)) {
          throw Object.assign(storageError(cause), {
            code: "ERR_STATE_NAME_BUSY",
          });
        }
        if (cause?.reason !== "missing" || !create) throw cause;
      }
    }
    return (
      anchor ?? (await parent.openState(name, "file", { access, create: true }))
    );
  }

  async function withFile(path, operation) {
    return closingAnchor(await openFileAnchor(path), operation);
  }

  function guarded(operation, root = false) {
    return async (...args) => {
      try {
        return await operation(...args);
      } catch (cause) {
        throw storageError(cause, root);
      }
    };
  }

  return {
    close: fs.close,
    identityKey: identity,
    binding: guarded(
      async (path) => ({
        root: rootIdentity,
        directory: identity(await (await heldDirectory(path)).stat()),
      }),
      true,
    ),
    inspectDirectory: guarded(inspectDirectory, true),
    mkdir: guarded(async (path, { allowExisting = false } = {}) => {
      await confirmSetup();
      const parent = await heldDirectory(dirname(path));
      let anchor;
      try {
        anchor = await parent.openState(basename(path), "directory", {
          create: true,
        });
      } catch (cause) {
        if (!allowExisting || cause?.reason !== "exists") throw cause;
        await inspectDirectory(path);
        // A prior attempt may have created the name without syncing it.
        await parent.syncState();
        return;
      }
      const durable = parent.syncState().then(() => anchor);
      directories.set(path, durable);
      await durable;
    }, true),
    statDirectory: guarded(
      async (path) => (await heldDirectory(path)).stat(),
      true,
    ),
    readdir: guarded(async (path) => {
      const anchor = await inspectDirectory(path);
      const { entries } = await anchor.list();
      await anchor.verifyState();
      return entries.map(({ name }) => name);
    }),
    lstat: guarded((path) =>
      withFile(path, async (anchor) => managedStat(await anchor.stat())),
    ),
    open: guarded(async (path, flags, { observe = false } = {}) => {
      const create = Boolean(flags & constants.O_CREAT);
      const exclusive = create && Boolean(flags & constants.O_EXCL);
      const writable = (flags & (constants.O_RDWR | constants.O_WRONLY)) !== 0;
      const access =
        flags & constants.O_APPEND ? "append" : writable ? "write" : "read";
      if (create || writable) await confirmSetup();
      const anchor = await openFileAnchor(path, {
        access,
        create,
        exclusive,
        observe,
      });
      return stateFileHandle(anchor, guarded);
    }),
    openPublicationWitness: guarded(async (path, { writable = false } = {}) => {
      if (writable) await confirmSetup();
      const anchor = await openFileAnchor(path, {
        access: writable ? "verify" : "pin",
      });
      const handle = stateFileHandle(anchor, guarded);
      protectedFiles.set(handle, anchor);
      return handle;
    }),
    syncDirectory: guarded(async (path) => {
      await confirmSetup();
      return (await heldDirectory(path)).syncState();
    }),
    syncAncestry: guarded(async (path) => {
      await confirmSetup();
      return (await heldDirectory(path)).syncState(true);
    }),
    withPublishedFile: guarded(async (path, expected, proof, operation) => {
      await confirmSetup();
      const anchor = await openFileAnchor(path, { access: "verify" });
      await closingAnchor(anchor, async () => {
        if (!sameIdentity(await anchor.stat(), expected))
          throw storageError({ code: "ERR_WINDOWS_FILESYSTEM_ANCHOR" });
        await anchor.verifyStateContent(proof);
        await anchor.stateSync();
        await operation();
        if (!sameIdentity(await anchor.stat(), expected))
          throw storageError({ code: "ERR_WINDOWS_FILESYSTEM_ANCHOR" });
      });
    }),
    changeName: guarded(
      async (
        path,
        destination,
        expected,
        { witnesses, expectedText, expectedProof, ...options } = {},
      ) => {
        if (destination !== undefined && dirname(destination) !== dirname(path))
          throw storageError({ code: "ERR_WINDOWS_FILESYSTEM_ANCHOR" });
        await confirmSetup();
        const parent = await heldDirectory(dirname(path));
        // The native mutation binds the original identity before checking
        // contents or applying any disposition.
        const prepared =
          expected ?? (await withFile(path, (anchor) => anchor.stat()));
        await retrySharing(() =>
          parent.changeStateName(
            basename(path),
            prepared,
            destination === undefined ? undefined : basename(destination),
            {
              ...options,
              ...(expectedText === undefined
                ? {}
                : {
                    expectedDigest: createHash("sha256")
                      .update(expectedText)
                      .digest("hex"),
                  }),
              ...(expectedProof === undefined
                ? {}
                : {
                    expectedDigest: expectedProof.digest,
                    expectedSize: expectedProof.size,
                  }),
              ...(witnesses === undefined
                ? {}
                : {
                    witnesses: witnesses.map((handle) =>
                      protectedFiles.get(handle),
                    ),
                  }),
            },
          ),
        );
      },
    ),
    fileIdentity: guarded((path) => withFile(path, (anchor) => anchor.stat())),
  };
}

// The portable persistence code needs a small FileHandle-shaped interface.
// All bytes and metadata come from the same native handle and stay bounded
// per request, including when streaming a journal segment.
function stateFileHandle(anchor, guarded) {
  let offset = 0;
  async function read(buffer, start, length, position) {
    if (length === 0) return { bytesRead: 0 };
    const bytes = await anchor.stateRead(
      position ?? offset,
      Math.min(length, READ_CHUNK),
    );
    bytes.copy(buffer, start);
    if (position == null) offset += bytes.length;
    return { bytesRead: bytes.length };
  }

  return {
    close: guarded(anchor.close),
    stat: guarded(async ({ bigint = false } = {}) =>
      managedStat(await anchor.stat(), bigint),
    ),
    read: guarded(read),
    readFile: guarded(async (encoding) => {
      const chunks = [];
      const buffer = Buffer.alloc(READ_CHUNK);
      for (;;) {
        const { bytesRead } = await read(buffer, 0, buffer.length);
        if (bytesRead === 0) break;
        chunks.push(Buffer.from(buffer.subarray(0, bytesRead)));
      }
      const bytes = Buffer.concat(chunks);
      return encoding === undefined ? bytes : bytes.toString(encoding);
    }),
    writeFile: guarded(async (content) => {
      const chunks =
        typeof content === "string" || ArrayBuffer.isView(content)
          ? [content]
          : content;
      for await (const chunk of chunks) {
        const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        for (let start = 0; start < bytes.length; start += READ_CHUNK) {
          const part = bytes.subarray(start, start + READ_CHUNK);
          await anchor.stateWrite(offset, part);
          offset += part.length;
        }
      }
    }),
    sync: guarded(anchor.stateSync),
    truncate: guarded(anchor.stateTruncate),
  };
}

function managedStat(stats, bigint = true) {
  return {
    ...stats,
    size: bigint ? stats.size : Number(stats.size),
    isSymbolicLink: stats.isReparsePoint,
  };
}
