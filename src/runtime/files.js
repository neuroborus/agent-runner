import { constants } from "node:fs";
import { lstat, mkdir, open, realpath, stat } from "node:fs/promises";
import { join, parse, relative, sep } from "node:path";

import { absolutePath, RuntimePayloadError } from "./contract.js";

export const DIRECTORY_FLAGS =
  constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
const FILE_FLAGS =
  constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const FILE_KEYS = [
  "dev",
  "ino",
  "mode",
  "size",
  "mtimeNs",
  "ctimeNs",
  "nlink",
  "uid",
];
export const sameFile = (a, b) => FILE_KEYS.every((key) => a[key] === b[key]);
// Unlinking by a rename over the path changes only the link count and ctime.
const UNLINKED_KEYS = ["dev", "ino", "mode", "size", "mtimeNs", "uid"];
const isUnlinked = (before, actual) =>
  actual.nlink === 0n &&
  UNLINKED_KEYS.every((key) => actual[key] === before[key]);

// Keeps the public payload code; only the projection reader retries on it.
function replaced(message) {
  const error = new RuntimePayloadError(message);
  error.inputReplaced = true;
  return error;
}

export function assertOwned(metadata, mode) {
  if (
    typeof process.getuid !== "function" ||
    metadata.uid !== BigInt(process.getuid()) ||
    Number(metadata.mode & 0o7777n) !== mode
  )
    throw new RuntimePayloadError(
      "Runtime storage must be private, owned, and have its expected permissions.",
    );
}

export async function descriptorPath(handle) {
  const expected = await handle.stat();
  for (const base of ["/proc/self/fd", "/dev/fd"]) {
    const path = join(base, String(handle.fd));
    try {
      const actual = await stat(path);
      if (actual.dev === expected.dev && actual.ino === expected.ino)
        return path;
    } catch (error) {
      if (error.code !== "ENOENT" && error.code !== "ENOTDIR") throw error;
    }
  }
  throw new RuntimePayloadError(
    "Descriptor-bound runtime storage is unavailable.",
  );
}

// Keep every ancestor pinned until the operation finishes, including creation.
export async function bindDirectory(
  path,
  { create = false, privateParents = 0 } = {},
) {
  absolutePath(path);
  const bindings = [];
  try {
    let current = parse(path).root;
    let handle = await open(current, DIRECTORY_FLAGS);
    bindings.push({
      path: current,
      handle,
      identity: await handle.stat({ bigint: true }),
    });
    for (const name of relative(current, path).split(sep).filter(Boolean)) {
      const child = join(await descriptorPath(handle), name);
      let next;
      try {
        next = await open(child, DIRECTORY_FLAGS);
      } catch (error) {
        if (!create || error.code !== "ENOENT") throw error;
        try {
          await mkdir(child, { mode: 0o700 });
          await handle.sync();
        } catch (cause) {
          if (cause.code !== "EEXIST") throw cause;
        }
        next = await open(child, DIRECTORY_FLAGS);
      }
      current = join(current, name);
      handle = next;
      bindings.push({
        path: current,
        handle,
        identity: await handle.stat({ bigint: true }),
      });
    }
    const verify = async () => {
      for (const binding of bindings) {
        const actual = await lstat(binding.path, { bigint: true });
        if (
          !actual.isDirectory() ||
          actual.dev !== binding.identity.dev ||
          actual.ino !== binding.identity.ino ||
          actual.mode !== binding.identity.mode ||
          actual.uid !== binding.identity.uid ||
          (await realpath(binding.path)) !== binding.path
        )
          throw new RuntimePayloadError("Runtime directory identity changed.");
      }
    };
    await verify();
    if (bindings.length <= privateParents)
      throw new RuntimePayloadError("Runtime storage ancestry is incomplete.");
    for (const binding of bindings.slice(-1 - privateParents, -1))
      assertOwned(binding.identity, 0o700);
    return {
      handle,
      anchor: await descriptorPath(handle),
      verify,
      close: async () => {
        for (const binding of bindings.reverse()) await binding.handle.close();
      },
    };
  } catch (error) {
    for (const binding of bindings.reverse()) await binding.handle.close();
    throw error;
  }
}

// Read up to `buffer.length` bytes from offset 0, stopping only at end of file.
async function readAt(handle, buffer) {
  let offset = 0;
  while (offset < buffer.length) {
    const { bytesRead } = await handle.read(
      buffer,
      offset,
      buffer.length - offset,
      offset,
    );
    if (bytesRead === 0) break;
    offset += bytesRead;
  }
  return offset;
}

// An observed input that disappears has changed; it is not an absent input.
async function present(operation) {
  try {
    return await operation();
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    throw new RuntimePayloadError("Runtime input disappeared while reading.");
  }
}

// A rename over the path links another file there and unlinks the opened inode
// in one step. Prove it from fresh observations: the path names another
// regular file, and the opened inode has no link, keeps its identity, size and
// mtime, and still holds exactly the captured bytes. The first descriptor and
// path observations (`after`, `first`) must each be unchanged or consistent
// with that rename; one that already proves an in-place change cannot be
// excused by any later observation.
async function replacedDuringRead(path, handle, before, bytes, after, first) {
  if (
    !(sameFile(before, after) || isUnlinked(before, after)) ||
    !(
      sameFile(before, first) ||
      first.dev !== before.dev ||
      first.ino !== before.ino
    )
  )
    return false;
  const current = await lstat(path, { bigint: true }).catch(() => null);
  const retired = await handle.stat({ bigint: true });
  if (
    !current?.isFile() ||
    (current.dev === before.dev && current.ino === before.ino) ||
    !isUnlinked(before, retired)
  )
    return false;
  const held = Buffer.alloc(bytes.length + 1);
  return (
    (await readAt(handle, held)) === bytes.length &&
    held.subarray(0, bytes.length).equals(bytes)
  );
}

// A failure carries `inputReplaced` only when this read proves that the path
// was atomically replaced: the opened inode differs from the inspected one, or
// the read inode was retired unchanged as `replacedDuringRead` requires. Any
// in-place change or disappearance fails as an ordinary payload error.
// `onBoundary(stage)` observes the `opened`, `read` and `inspected` stages.
export async function readRegular(
  path,
  maximum = 64 * 1024 * 1024,
  { onBoundary } = {},
) {
  const before = await lstat(path, { bigint: true });
  if (!before.isFile() || before.nlink !== 1n || before.size > BigInt(maximum))
    throw new RuntimePayloadError(
      "Runtime input is not a bounded, unlinked regular file.",
    );
  const handle = await present(() => open(path, FILE_FLAGS));
  try {
    await onBoundary?.("opened");
    const opened = await handle.stat({ bigint: true });
    if (opened.dev !== before.dev || opened.ino !== before.ino)
      throw replaced("Runtime input was replaced before reading.");
    // An inode retired after open is read and proved like a later replacement.
    if (!sameFile(before, opened) && !isUnlinked(before, opened))
      throw new RuntimePayloadError("Runtime input changed before reading.");
    const bytes = Buffer.alloc(Number(before.size));
    if ((await readAt(handle, bytes)) < bytes.length)
      throw new RuntimePayloadError(
        "Runtime input was truncated while reading.",
      );
    if ((await handle.read(Buffer.alloc(1), 0, 1, bytes.length)).bytesRead)
      throw new RuntimePayloadError("Runtime input grew while reading.");
    await onBoundary?.("read");
    const after = await handle.stat({ bigint: true });
    await onBoundary?.("inspected");
    const current = await present(() => lstat(path, { bigint: true }));
    if (sameFile(before, after) && sameFile(before, current))
      return { bytes, metadata: before };
    throw (await replacedDuringRead(
      path,
      handle,
      before,
      bytes,
      after,
      current,
    ))
      ? replaced("Runtime input was replaced while reading.")
      : new RuntimePayloadError("Runtime input changed while reading.");
  } finally {
    await handle.close();
  }
}
