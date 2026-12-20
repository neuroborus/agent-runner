import { isUtf8 } from "node:buffer";
import { createHash, randomUUID } from "node:crypto";
import { constants } from "node:fs";
import {
  link,
  lstat,
  mkdir,
  open,
  readdir,
  realpath,
  rename,
  unlink,
} from "node:fs/promises";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  normalize,
  relative,
  resolve,
  sep,
} from "node:path";

import { privateStorageFor, withStorageCleanup } from "./private-storage.js";
import { RunStoreError } from "./validation.js";

const RESERVED_RUN_PATHS = new Set([
  ".lease",
  ".lease-reclaiming",
  ".lease-publication",
  "events.jsonl",
  "progress.md",
  "state.json",
  ".preparation-custody.jsonl",
]);
const NO_FOLLOW = constants.O_NOFOLLOW ?? 0;
const READ_REPLACEMENT_ATTEMPTS = 5;
export const PENDING_PUBLICATION = Symbol("pending publication");

export async function statManagedFile(path, options) {
  const storage = await privateStorageFor(path);
  return storage ? storage.lstat(path, options) : lstat(path, options);
}

export async function listManagedDirectory(path) {
  const storage = await privateStorageFor(path);
  return storage ? storage.readdir(path) : readdir(path);
}

export async function openRegularFile(filePath, flags, mode) {
  const { handle } = await openManagedFile(filePath, flags, mode);
  return handle;
}

export function openObservationSnapshot(filePath, allowDetached) {
  return openManagedFile(filePath, constants.O_RDONLY, undefined, {
    allowDetached,
  });
}

async function openManagedFile(filePath, flags, mode, observation) {
  const storage = await privateStorageFor(filePath);
  if (storage !== null) {
    const handle = await storage.open(filePath, flags, {
      observe: observation?.singleAttempt === true,
    });
    try {
      return {
        handle,
        metadata: observation ? await handle.stat({ bigint: true }) : undefined,
      };
    } catch (cause) {
      await handle.close();
      throw cause;
    }
  }
  const attempts =
    flags === constants.O_RDONLY && observation?.allowDetached !== false
      ? READ_REPLACEMENT_ATTEMPTS
      : 1;
  const statOptions = observation ? [{ bigint: true }] : [];
  const openFlags =
    flags | NO_FOLLOW | (observation ? constants.O_NONBLOCK : 0);
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    let handle;
    try {
      let before;
      try {
        before = await lstat(filePath, ...statOptions);
        const links = Number(before.nlink);
        if (before.isFile() && links === 0 && attempt + 1 < attempts) {
          // Atomic replacement may unlink the observed inode before it is opened.
          continue;
        }
        if (!before.isFile() || links !== 1) {
          throw new RunStoreError(
            `Managed state path is not a regular file: ${filePath}.`,
            { code: "ERR_UNSAFE_STATE_FILE" },
          );
        }
      } catch (cause) {
        if (cause?.code !== "ENOENT" || !(flags & constants.O_CREAT)) {
          throw cause;
        }
      }

      handle = await open(filePath, openFlags, mode);
      const metadata = await handle.stat(...statOptions);
      const links = Number(metadata.nlink);
      if (
        observation?.allowDetached &&
        metadata.isFile() &&
        links === 0 &&
        metadata.dev === before.dev &&
        metadata.ino === before.ino
      )
        return { handle, metadata };
      if (metadata.isFile() && links === 0 && attempt + 1 < attempts) {
        // Atomic replacement may unlink the validated inode before it is read.
        const replacedHandle = handle;
        handle = undefined;
        await replacedHandle.close();
        continue;
      }
      if (!metadata.isFile() || links !== 1) {
        throw new RunStoreError(
          `Managed state path is not a regular file: ${filePath}.`,
          { code: "ERR_UNSAFE_STATE_FILE" },
        );
      }
      return { handle, metadata };
    } catch (cause) {
      await handle?.close();
      if (
        cause instanceof RunStoreError ||
        !["ELOOP", "EMLINK"].includes(cause?.code)
      ) {
        throw cause;
      }
      throw new RunStoreError(
        `Managed state path must not be a symbolic link: ${filePath}.`,
        { cause, code: "ERR_UNSAFE_STATE_FILE" },
      );
    }
  }
  throw new RunStoreError(
    `Managed state path could not be read: ${filePath}.`,
    {
      code: "ERR_UNSAFE_STATE_FILE",
    },
  );
}

export async function syncDirectory(directoryPath, { required = false } = {}) {
  const storage = await privateStorageFor(directoryPath);
  if (storage !== null) return storage.syncDirectory(directoryPath);
  let handle;
  try {
    handle = await open(directoryPath, "r");
    await handle.sync();
  } catch (cause) {
    if (
      required ||
      !["EINVAL", "ENOTSUP", "EPERM", "EISDIR"].includes(cause?.code)
    ) {
      throw cause;
    }
  } finally {
    await handle?.close();
  }
}

async function unlinkIfPresent(filePath, expected, expectedText) {
  try {
    const storage = await privateStorageFor(filePath);
    if (storage !== null)
      await storage.changeName(filePath, undefined, expected, { expectedText });
    else await unlink(filePath);
  } catch (cause) {
    if (cause?.code !== "ENOENT") {
      throw cause;
    }
  }
}

export async function atomicWriteFile(
  filePath,
  content,
  {
    requireDirectorySync = false,
    beforeDirectorySync,
    withPublication,
    priorIdentity,
    priorText,
    priorProof,
  } = {},
) {
  const temporaryPath = join(
    dirname(filePath),
    `.${basename(filePath)}.${process.pid}.${randomUUID()}.tmp`,
  );
  const storage = await privateStorageFor(filePath);
  // An explicit null means the caller verified absence. Publish without
  // replacement even if another file appears while preparing the successor.
  let previous = priorIdentity ?? undefined;

  if (storage !== null && priorIdentity === undefined) {
    try {
      previous = await storage.fileIdentity(filePath);
    } catch (cause) {
      if (cause?.code !== "ENOENT") throw cause;
    }
  }

  if (storage !== null) {
    const prepared = await preparePrivateFile(storage, temporaryPath, content);
    try {
      const publish = async (witnesses) => {
        await storage.changeName(temporaryPath, filePath, prepared.identity, {
          previous,
          witnesses,
          expectedText: priorText,
          expectedProof: priorProof,
          sourceProof: prepared.proof,
        });
        await storage.withPublishedFile(
          filePath,
          prepared.identity,
          prepared.proof,
          async () => {
            await beforeDirectorySync?.();
            await storage.syncDirectory(dirname(filePath));
          },
        );
      };
      if (withPublication === undefined) await publish();
      else await withPublication(publish);
      return prepared.identity;
    } catch (cause) {
      // A rejected discard on a lost host never replaces the failure.
      await withStorageCleanup(
        storage,
        () => Promise.reject(cause),
        prepared.discard,
      );
    }
  }

  let handle;
  try {
    handle = await open(temporaryPath, "wx", 0o600);
    await handle.writeFile(content);
    await handle.sync();
    await handle.close();
    handle = undefined;
    const publish = async () => {
      await rename(temporaryPath, filePath);
      await beforeDirectorySync?.();
      await syncDirectory(dirname(filePath), {
        required: requireDirectorySync,
      });
    };
    if (withPublication === undefined) await publish();
    else await withPublication(publish);
  } catch (cause) {
    await handle?.close();
    await unlinkIfPresent(temporaryPath);
    throw cause;
  }
}

export async function appendDurableLine(
  filePath,
  value,
  {
    stable = false,
    requireDirectorySync = false,
    beforeDirectorySync,
    verifyAppendHandle,
    withAppend,
  } = {},
) {
  stable ||= privateStorageFor(filePath) !== null;
  const access =
    verifyAppendHandle === undefined
      ? constants.O_CREAT | constants.O_WRONLY
      : constants.O_RDWR;
  const handle = await openRegularFile(
    filePath,
    constants.O_APPEND | access,
    0o600,
  );
  const append = async () => {
    const before = stable ? await handle.stat({ bigint: true }) : null;
    const line = `${value}\n`;
    await verifyAppendHandle?.(handle);
    await handle.writeFile(line);
    await handle.sync();
    if (stable) {
      await beforeDirectorySync?.();
      await syncDirectory(dirname(filePath), {
        required: requireDirectorySync,
      });
      const after = await handle.stat({ bigint: true });
      const path = await statManagedFile(filePath, { bigint: true });
      const identity = ["dev", "ino", "mode", "uid", "gid", "nlink"];
      if (
        path.isSymbolicLink() ||
        after.nlink !== 1n ||
        after.size !== before.size + BigInt(Buffer.byteLength(line)) ||
        identity.some(
          (key) => before[key] !== after[key] || after[key] !== path[key],
        ) ||
        ["size", "mtimeNs", "ctimeNs"].some((key) => after[key] !== path[key])
      )
        throw new RunStoreError("Compact publication changed during append.", {
          code: "ERR_UNSAFE_STATE_FILE",
        });
      return after;
    }
  };
  let written;
  try {
    written =
      withAppend === undefined
        ? await append()
        : await withAppend(handle, append);
  } finally {
    await handle.close();
  }
  if (!stable) {
    await beforeDirectorySync?.();
    await syncDirectory(dirname(filePath), { required: requireDirectorySync });
  }
  return written;
}

export function isPublicationTemporaryName(filePath, name) {
  const prefix = `.${basename(filePath)}.publish.`;
  if (!name.startsWith(prefix) || !name.endsWith(".tmp")) {
    return false;
  }
  const identity = name.slice(prefix.length, -4);
  const separator = identity.indexOf(".");
  return (
    /^[1-9][0-9]*$/u.test(identity.slice(0, separator)) &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
      identity.slice(separator + 1),
    )
  );
}

async function findPublicationTemporary(filePath, observe = false) {
  const statOptions = observe ? [{ bigint: true }] : [];
  let publishedMetadata;
  try {
    publishedMetadata = await lstat(filePath, ...statOptions);
  } catch (cause) {
    if (cause?.code === "ENOENT") {
      return null;
    }
    throw cause;
  }
  if (
    publishedMetadata.isSymbolicLink() ||
    !publishedMetadata.isFile() ||
    publishedMetadata.nlink !== (observe ? 2n : 2)
  ) {
    return null;
  }

  const directoryPath = dirname(filePath);
  const names = await readdir(directoryPath);
  for (const name of names) {
    if (!isPublicationTemporaryName(filePath, name)) {
      continue;
    }
    const temporaryPath = join(directoryPath, name);
    try {
      const temporaryMetadata = await lstat(temporaryPath, ...statOptions);
      if (
        !temporaryMetadata.isFile() ||
        temporaryMetadata.dev !== publishedMetadata.dev ||
        temporaryMetadata.ino !== publishedMetadata.ino
      )
        continue;
      if (!observe) return temporaryPath;
      if (
        temporaryMetadata.nlink !== 2n ||
        temporaryMetadata.ctimeNs !== publishedMetadata.ctimeNs
      )
        return null;

      // The directory scan may have raced a link or canonical replacement.
      const current = await lstat(filePath, ...statOptions);
      if (
        !current.isFile() ||
        current.nlink !== 2n ||
        current.dev !== temporaryMetadata.dev ||
        current.ino !== temporaryMetadata.ino ||
        current.ctimeNs !== temporaryMetadata.ctimeNs
      )
        return null;
      return temporaryPath;
    } catch (cause) {
      if (cause?.code === "ENOENT") {
        continue;
      }
      throw cause;
    }
  }
  return null;
}

async function settleExclusivePublication(filePath) {
  const temporaryPath = await findPublicationTemporary(filePath);
  if (temporaryPath === null) return;
  await unlinkIfPresent(temporaryPath);
  await syncDirectory(dirname(filePath));
}

function publicationTemporaryPath(filePath) {
  return join(
    dirname(filePath),
    `.${basename(filePath)}.publish.${process.pid}.${randomUUID()}.tmp`,
  );
}

// Every preparation effect, including its discard, uses the supplied driver.
async function preparePrivateFile(storage, temporaryPath, content) {
  const handle = await storage.open(
    temporaryPath,
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL,
  );
  let identity;
  let size = 0;
  const hash = createHash("sha256");
  const chunks =
    typeof content === "string" || ArrayBuffer.isView(content)
      ? [content]
      : content;
  // Only a temporary whose identity was established is ever discarded.
  const discard = async () => {
    try {
      await storage.changeName(temporaryPath, undefined, identity);
    } catch (cause) {
      if (cause?.code !== "ENOENT") throw cause;
    }
  };
  try {
    await withStorageCleanup(
      storage,
      async () => {
        identity = await handle.stat({ bigint: true });
        for await (const chunk of chunks) {
          const bytes = Buffer.from(chunk);
          hash.update(bytes);
          size += bytes.length;
          await handle.writeFile(bytes);
        }
        await handle.sync();
      },
      () => handle.close(),
    );
  } catch (cause) {
    // A rejected discard leaves an inert name and never replaces the cause.
    if (identity !== undefined) await discard().catch(() => {});
    throw cause;
  }
  return { identity, proof: { size, digest: hash.digest("hex") }, discard };
}

// Prepare a complete isolated file so admission can bind it before publication.
export async function preparePrivatePublication(
  filePath,
  content,
  storage,
  { atomicIdentity = false } = {},
) {
  const temporaryPath = publicationTemporaryPath(filePath);
  const { identity, proof, discard } = await preparePrivateFile(
    storage,
    temporaryPath,
    content,
  );
  return {
    binding: storage.identityKey(identity),
    identity,
    proof,
    temporary: basename(temporaryPath),
    async publish({
      onPublicationBoundary = async () => {},
      beforeDirectorySync,
      withPublication,
      previous,
      expectedProof,
      onRenamed = () => {},
    } = {}) {
      const publish = async (witnesses) => {
        await onPublicationBoundary({ filePath, phase: "prepared" });
        await storage.changeName(temporaryPath, filePath, identity, {
          atomicIdentity,
          witnesses,
          sourceProof: proof,
          ...(previous === undefined ? {} : { previous }),
          ...(expectedProof === undefined ? {} : { expectedProof }),
        });
        // Report the acknowledged rename before its verification can fail.
        onRenamed();
        await storage.withPublishedFile(filePath, identity, proof, async () => {
          await onPublicationBoundary({ filePath, phase: "published" });
          await beforeDirectorySync?.();
          await storage.syncDirectory(dirname(filePath));
        });
      };
      if (withPublication === undefined) await publish();
      else await withPublication(publish);
    },
    discard,
  };
}

export async function publishExclusiveFile(
  filePath,
  content,
  {
    onPublicationBoundary = async () => {},
    beforeDirectorySync,
    atomicIdentity,
    withPublication,
  } = {},
) {
  const storage = await privateStorageFor(filePath);
  if (storage !== null) {
    const prepared = await preparePrivatePublication(
      filePath,
      content,
      storage,
      { atomicIdentity },
    );
    try {
      await prepared.publish({
        onPublicationBoundary,
        beforeDirectorySync,
        withPublication,
      });
      return prepared.identity;
    } catch (cause) {
      // The final name may already be visible. Never erase uncertain evidence.
      await withStorageCleanup(
        storage,
        () => Promise.reject(cause),
        prepared.discard,
      );
    }
  }
  const directoryPath = dirname(filePath);
  const temporaryPath = publicationTemporaryPath(filePath);
  let handle;
  let preparedMetadata;
  let published = false;
  try {
    handle = await open(temporaryPath, "wx", 0o600);
    await handle.writeFile(content);
    await handle.sync();
    preparedMetadata = await handle.stat();
    if (!preparedMetadata.isFile() || preparedMetadata.nlink !== 1) {
      throw new RunStoreError(
        `Managed state path is not a regular file: ${temporaryPath}.`,
        { code: "ERR_UNSAFE_STATE_FILE" },
      );
    }
    await handle.close();
    handle = undefined;

    await onPublicationBoundary({ filePath, phase: "prepared" });
    await link(temporaryPath, filePath);
    published = true;
    await onPublicationBoundary({ filePath, phase: "published" });
    await unlinkIfPresent(temporaryPath);
    await syncDirectory(directoryPath);
    const publishedMetadata = await lstat(filePath);
    if (
      !publishedMetadata.isFile() ||
      publishedMetadata.nlink !== 1 ||
      publishedMetadata.dev !== preparedMetadata.dev ||
      publishedMetadata.ino !== preparedMetadata.ino
    ) {
      throw new RunStoreError(
        `Managed state path is not a regular file: ${filePath}.`,
        { code: "ERR_UNSAFE_STATE_FILE" },
      );
    }
  } catch (cause) {
    await handle?.close();
    handle = undefined;
    await unlinkIfPresent(temporaryPath);
    if (published && preparedMetadata !== undefined) {
      try {
        const currentMetadata = await lstat(filePath);
        if (
          currentMetadata.dev === preparedMetadata.dev &&
          currentMetadata.ino === preparedMetadata.ino
        ) {
          await unlinkIfPresent(filePath);
        }
      } catch (cleanupCause) {
        if (cleanupCause?.code !== "ENOENT") {
          throw cleanupCause;
        }
      }
    }
    await syncDirectory(directoryPath);
    throw cause;
  } finally {
    await handle?.close();
  }
}

export async function readOptionalText(
  filePath,
  { maxBytes = null, nonblocking = false } = {},
) {
  let handle;
  try {
    ({ handle } = await openManagedFile(
      filePath,
      constants.O_RDONLY,
      undefined,
      nonblocking ? {} : undefined,
    ));
    if (maxBytes === null) return await handle.readFile("utf8");
    const tooLarge = () =>
      new RunStoreError("Managed state file exceeds its size limit.", {
        code: "ERR_STATE_FILE_TOO_LARGE",
      });
    if ((await handle.stat()).size > maxBytes) throw tooLarge();
    const buffer = Buffer.alloc(maxBytes + 1);
    let length = 0;
    while (length < buffer.length) {
      const { bytesRead } = await handle.read(
        buffer,
        length,
        buffer.length - length,
        length,
      );
      if (bytesRead === 0) break;
      length += bytesRead;
    }
    if (length > maxBytes) throw tooLarge();
    return buffer.toString("utf8", 0, length);
  } catch (cause) {
    if (cause?.code === "ENOENT") {
      return null;
    }
    throw cause;
  } finally {
    await handle?.close();
  }
}

export async function readOptionalPublishedText(
  filePath,
  { observe = false, ...options } = {},
) {
  if (privateStorageFor(filePath) !== null)
    return readOptionalText(filePath, options);
  for (let attempt = 0; ; attempt += 1) {
    if (!observe) await settleExclusivePublication(filePath);
    try {
      return await readOptionalText(filePath, {
        ...options,
        nonblocking: observe,
      });
    } catch (cause) {
      // A replacement can publish its temporary link after the settlement read.
      if (cause?.code !== "ERR_UNSAFE_STATE_FILE") throw cause;
      // Observation cannot settle the publisher's link or read through it.
      if (observe && (await findPublicationTemporary(filePath, true)) !== null)
        return PENDING_PUBLICATION;
      if (attempt + 1 >= READ_REPLACEMENT_ATTEMPTS) throw cause;
    }
  }
}

// Compact authority reads must bind the opened bytes to the current path.
export async function readStableText(filePath, maxBytes) {
  return (await readStableFile(filePath, maxBytes)).text;
}

// Pin the exact compact record against writes and deletion. The held read,
// its metadata and its name binding all use the supplied driver.
export async function openHeldRecord(
  storage,
  path,
  maxBytes,
  expected,
  { writable = false } = {},
) {
  const handle = await storage.openPublicationWitness(path, { writable });
  try {
    const current = await readStableFile(path, maxBytes, {
      heldHandle: handle,
      storage,
    });
    if (
      current.text !== expected.text ||
      storage.identityKey(current.metadata) !==
        storage.identityKey(expected.metadata)
    ) {
      throw new RunStoreError(
        "Protected state record changed before its effect.",
        {
          code: "ERR_UNSAFE_STATE_FILE",
        },
      );
    }
  } catch (cause) {
    await withStorageCleanup(
      storage,
      () => Promise.reject(cause),
      () => handle.close(),
    );
  }
  return handle;
}

// Hold the same compact record against writes and deletion across its effect.
export async function withHeldRecord(
  storage,
  path,
  maxBytes,
  expected,
  operation,
  { writable = false } = {},
) {
  const handle = await openHeldRecord(storage, path, maxBytes, expected, {
    writable,
  });
  return withStorageCleanup(
    storage,
    () => operation(handle),
    () => handle.close(),
  );
}

// Returns the path metadata proven to describe the inode whose bytes were read.
// A supplied private driver performs every open, read and stat. Its handle
// stat verifies the full native name chain, so it is also the name binding.
export async function readStableFile(
  filePath,
  maxBytes,
  { observe = false, heldHandle, storage } = {},
) {
  if (storage !== undefined) {
    if (heldHandle !== undefined)
      return readBoundFile(heldHandle, filePath, maxBytes, null, true);
    const handle = await storage.open(filePath, constants.O_RDONLY, {
      observe,
    });
    return withStorageCleanup(
      storage,
      () => readBoundFile(handle, filePath, maxBytes, null, true),
      () => handle.close(),
    );
  }
  const { handle, metadata } =
    heldHandle === undefined
      ? await openManagedFile(
          filePath,
          constants.O_RDONLY,
          undefined,
          observe ? { singleAttempt: true } : undefined,
        )
      : { handle: heldHandle };
  try {
    return await readBoundFile(
      handle,
      filePath,
      maxBytes,
      observe ? metadata : undefined,
      privateStorageFor(filePath) !== null,
    );
  } finally {
    if (heldHandle === undefined) await handle.close();
  }
}

async function readBoundFile(handle, filePath, maxBytes, metadata, native) {
  const before = metadata ?? (await handle.stat({ bigint: true }));
  if (maxBytes !== null && before.size > BigInt(maxBytes))
    throw new RunStoreError("Compact state exceeds its bound.", {
      code: "ERR_UNSAFE_STATE_FILE",
    });
  const buffer = Buffer.alloc(Number(before.size) + 1);
  let length = 0;
  while (length < buffer.length) {
    const { bytesRead } = await handle.read(
      buffer,
      length,
      buffer.length - length,
      length,
    );
    if (bytesRead === 0) break;
    length += bytesRead;
  }
  if (!isUtf8(buffer.subarray(0, length)))
    throw new RunStoreError("Compact state is not valid UTF-8.", {
      code: "ERR_UNSAFE_STATE_FILE",
    });
  const source = buffer.toString("utf8", 0, length);
  const after = await handle.stat({ bigint: true });
  // The Windows handle's stat verifies the full native name chain. Its
  // delete-sharing restriction holds that binding through this read.
  const path = native
    ? after
    : await statManagedFile(filePath, { bigint: true });
  const fields = [
    "dev",
    "ino",
    "mode",
    "uid",
    "gid",
    "nlink",
    "size",
    "mtimeNs",
    "ctimeNs",
    ...(native ? ["birthtimeNs"] : []),
  ];
  if (
    before.nlink !== 1n ||
    length !== Number(before.size) ||
    path.isSymbolicLink() ||
    fields.some((key) => before[key] !== after[key] || after[key] !== path[key])
  )
    throw new RunStoreError("Compact state changed during inspection.", {
      code: "ERR_UNSAFE_STATE_FILE",
    });
  return { text: source, metadata: path };
}

export async function removeFile(filePath, expected, expectedText) {
  await unlinkIfPresent(filePath, expected, expectedText);
  await syncDirectory(dirname(filePath));
}

function isWithin(parentPath, childPath) {
  const pathFromParent = relative(parentPath, childPath);
  return (
    pathFromParent === "" ||
    (!pathFromParent.startsWith(`..${sep}`) &&
      pathFromParent !== ".." &&
      !isAbsolute(pathFromParent))
  );
}

async function ensureDirectoryWithoutSymlink(directoryPath) {
  const storage = await privateStorageFor(directoryPath);
  if (storage !== null) {
    await storage.mkdir(directoryPath, { allowExisting: true });
    return;
  }
  try {
    const metadata = await lstat(directoryPath);
    if (metadata.isSymbolicLink() || !metadata.isDirectory()) {
      throw new RunStoreError(
        `Run artifact parent is not a real directory: ${directoryPath}.`,
        { code: "ERR_UNSAFE_RUN_ARTIFACT_PATH" },
      );
    }
  } catch (cause) {
    if (cause?.code !== "ENOENT") {
      throw cause;
    }

    try {
      await mkdir(directoryPath, { mode: 0o700 });
    } catch (mkdirCause) {
      if (mkdirCause?.code !== "EEXIST") {
        throw mkdirCause;
      }
    }
    const metadata = await lstat(directoryPath);
    if (metadata.isSymbolicLink() || !metadata.isDirectory()) {
      throw new RunStoreError(
        `Run artifact parent is not a real directory: ${directoryPath}.`,
        { code: "ERR_UNSAFE_RUN_ARTIFACT_PATH" },
      );
    }
  }
}

export async function resolveRunArtifactPath(runDirectory, relativePath) {
  const components =
    typeof relativePath === "string" ? relativePath.split(/[\\/]/u) : [];
  if (
    typeof relativePath !== "string" ||
    relativePath.length === 0 ||
    relativePath.includes("\0") ||
    components.at(-1) === "" ||
    components.includes("..") ||
    components.at(-1) === "." ||
    isAbsolute(relativePath)
  ) {
    throw new RunStoreError("Run artifact path must be a relative path.", {
      code: "ERR_UNSAFE_RUN_ARTIFACT_PATH",
    });
  }

  const normalizedPath = normalize(relativePath);
  const topLevelPath = normalizedPath.split(sep)[0];
  if (
    normalizedPath === "." ||
    normalizedPath === ".." ||
    normalizedPath.startsWith(`..${sep}`) ||
    RESERVED_RUN_PATHS.has(topLevelPath.toLowerCase()) ||
    /^events-[0-9]+\.jsonl$/iu.test(topLevelPath) ||
    topLevelPath.toLowerCase().startsWith(".recovery-failure-") ||
    topLevelPath.toLowerCase().startsWith(".preservation-") ||
    topLevelPath.toLowerCase().startsWith(".mutation-") ||
    topLevelPath.toLowerCase().startsWith(".custody-")
  ) {
    throw new RunStoreError("Run artifact path escapes its declared area.", {
      code: "ERR_UNSAFE_RUN_ARTIFACT_PATH",
    });
  }

  const storage = await privateStorageFor(runDirectory);
  const canonicalRunDirectory =
    storage === null ? await realpath(runDirectory) : runDirectory;
  const artifactPath = resolve(runDirectory, normalizedPath);
  const parentPath = dirname(artifactPath);
  const parentFromRun = relative(runDirectory, parentPath);
  let currentPath = runDirectory;

  for (const component of parentFromRun.split(sep).filter(Boolean)) {
    currentPath = join(currentPath, component);
    await ensureDirectoryWithoutSymlink(currentPath);
  }

  const canonicalParent =
    storage === null ? await realpath(parentPath) : parentPath;
  if (!isWithin(canonicalRunDirectory, canonicalParent)) {
    throw new RunStoreError("Run artifact path escapes through a symlink.", {
      code: "ERR_UNSAFE_RUN_ARTIFACT_PATH",
    });
  }

  try {
    const metadata = await statManagedFile(artifactPath);
    if (metadata.isSymbolicLink() || !metadata.isFile()) {
      throw new RunStoreError(
        `Run artifact target is not a regular file: ${relativePath}.`,
        { code: "ERR_UNSAFE_RUN_ARTIFACT_PATH" },
      );
    }
  } catch (cause) {
    if (cause?.code !== "ENOENT") {
      throw cause;
    }
  }

  return artifactPath;
}
