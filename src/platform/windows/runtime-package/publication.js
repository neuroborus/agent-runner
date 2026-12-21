// Sealed Windows payload trees bound to their private references. A binding
// holds the reference `payloads\<id>` and its exact sealed sibling tree in a
// private-state session, keeps the verified bytes in an adapter-private
// capture and hands callbacks only detached copies. Raw sessions and native
// causes never leave the adapter. Stored inspection mutates nothing.
import { createHash } from "node:crypto";
import { win32 } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

import {
  assertComponent,
  openWindowsStateFilesystem,
  parseAnchorPath,
} from "../filesystem.js";
import { RECHECK_BATCH } from "../filesystem-host.js";
import { inventory, MANIFEST, MANIFEST_LIMIT, pathOf } from "./inventory.js";
import { sameIdentity, sameListing, sameObservation } from "./observation.js";
import {
  ANCHOR_CODE,
  attributed,
  isAbort,
  PackageRefusal,
  sanitizedRefusal,
  sessionRefusal,
} from "./refusal.js";

const PAYLOADS = "payloads";
const REFERENCE_LIMIT = 256;
// The adapter's copy of the runtime `payloadDirectoryId` grammar, since
// platform code does not import runtime code.
const PAYLOAD_NAME =
  /^\.payload-([a-f0-9]{64})-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const PRIVATE_REASONS = new Map([
  ["sharing", "sharing"],
  // Settlement is unconfirmed.
  ["flush", "flush"],
  ["retiring", "changed"],
  // Only a preparation creates entries.
  ["exists", "exists"],
]);

const payloadId = (name) => PAYLOAD_NAME.exec(name)?.[1] ?? null;
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const SHARING_ATTEMPTS = 20;
const SHARING_DELAY_MS = 50;

async function retrySharing(open, signal, allowInitialMissing = false) {
  for (let attempt = 1; ; attempt++) {
    signal?.throwIfAborted();
    try {
      return await open();
    } catch (cause) {
      if (isAbort(signal, cause) || cause?.code !== ANCHOR_CODE) throw cause;
      if (cause.reason === "missing") {
        if (attempt === 1 && allowInitialMissing) return null;
        if (attempt !== 1) throw sanitizedRefusal("changed", null);
      }
      if (cause.reason !== "sharing" || attempt === SHARING_ATTEMPTS)
        throw cause;
      try {
        await delay(SHARING_DELAY_MS, undefined, { signal });
      } catch (error) {
        signal?.throwIfAborted();
        throw error;
      }
    }
  }
}

export function openPublicationReference(payloads, id, signal, allowMissing) {
  return retrySharing(
    () => payloads.openState(id, "file", { access: "read" }),
    signal,
    allowMissing,
  );
}

export async function syncPublication(operation, signal) {
  signal?.throwIfAborted();
  try {
    return await operation();
  } catch (cause) {
    if (
      !isAbort(signal, cause) &&
      cause?.code === ANCHOR_CODE &&
      ["flush", "host", "closed", "retirement", "timeout", "protocol"].includes(
        cause.reason,
      )
    )
      throw sanitizedRefusal("flush", null);
    throw cause;
  }
}

// Each copy owns its backing storage, including for buffers small enough to
// otherwise share Node's pool.
function copyBytes(bytes) {
  const copy = Buffer.alloc(bytes.length);
  bytes.copy(copy);
  return copy;
}

const detached = ({ payloadId: id, manifestBytes, files }) => ({
  payloadId: id,
  manifestBytes: copyBytes(manifestBytes),
  files: new Map([...files].map(([path, bytes]) => [path, copyBytes(bytes)])),
});

function refusalPath({ path, cause }) {
  // An invalid inventory component can also come from an empty declaration,
  // which would otherwise look like the valid root attribution.
  if (path === "" && cause?.code === ANCHOR_CODE && cause.reason === "path")
    return MANIFEST;
  if (path === null || path === "") return path;
  try {
    for (const component of path.split("/")) assertComponent(component);
    return path;
  } catch {
    return MANIFEST;
  }
}

// Classifies, then sanitizes. An abort reason is recognized by identity
// first and returned unchanged. `path` is manifest-relative POSIX, "" for the
// tree root, or null outside the tree.
export function sealedRefusal(cause, path, signal, limit) {
  if (isAbort(signal, cause)) return cause;
  const mapped =
    cause?.code === ANCHOR_CODE && PRIVATE_REASONS.has(cause.reason)
      ? { reason: PRIVATE_REASONS.get(cause.reason), path }
      : sessionRefusal(attributed(cause, path, limit));
  return sanitizedRefusal(mapped.reason, refusalPath(mapped));
}

export async function closing(anchor, signal, operation) {
  let result;
  try {
    result = await operation(anchor);
  } catch (cause) {
    await anchor.close().catch(() => {});
    throw cause;
  }
  try {
    await anchor.close();
  } catch (cause) {
    throw sealedRefusal(cause, null, signal);
  }
  return result;
}

const sameMember = (left, right) =>
  left !== undefined &&
  left.daclDigest === right.daclDigest &&
  sameObservation(left.stats, right.stats);

// Binds the private reference `payloads\<id>` and the exact sealed sibling it
// names under the same held `payloads`. `declare` receives a detached copy of
// the manifest bytes and returns its declared files, excluding the manifest.
// The binding is adapter-internal and never passed to a callback.
export async function bindPublication(
  session,
  payloadsAnchor,
  id,
  options = {},
) {
  try {
    return await bind(session, payloadsAnchor, id, options);
  } catch (cause) {
    throw sealedRefusal(cause, null, options.signal);
  }
}

async function bind(
  session,
  payloadsAnchor,
  id,
  { name, declare, signal, openedReference, temporary },
) {
  // `target` is null, a path or an inventory node, resolved only on refusal.
  async function attempt(target, action, limit) {
    try {
      signal?.throwIfAborted();
      return await action();
    } catch (cause) {
      throw sealedRefusal(
        cause,
        target === null ? null : pathOf(target),
        signal,
        limit,
      );
    }
  }
  const readReference = (file) =>
    attempt(
      null,
      () => file.read({ maxBytes: REFERENCE_LIMIT, links: "single" }),
      "identity",
    );

  const reference =
    openedReference ??
    (await attempt(null, () =>
      payloadsAnchor.openState(id, "file", { access: "read" }),
    ));
  const { bytes: referenceBytes, stats: referenceStats } =
    await readReference(reference);
  const recorded = { bytes: copyBytes(referenceBytes), stats: referenceStats };
  const siblingName = recorded.bytes.toString("utf8");
  if (temporary !== undefined && !sameIdentity(temporary, referenceStats))
    throw sanitizedRefusal("changed", null);
  if (
    payloadId(siblingName) !== id ||
    (name !== undefined && siblingName !== name)
  )
    throw sanitizedRefusal("identity", null);
  const treePath = win32.join(session.anchorPath(payloadsAnchor), siblingName);

  const members = new Map();
  const targets = new Map();
  const heldDirectories = [];
  const heldFiles = [];
  const files = new Map();
  // Opens one sealed member under a held parent and binds it to its listing.
  async function open(parent, target, listed) {
    const opened = await attempt(target, () =>
      parent.openState(listed.name, listed.kind, { access: "sealed" }),
    );
    signal?.throwIfAborted();
    if (opened.stat.ino !== listed.ino)
      throw sanitizedRefusal("changed", pathOf(target));
    members.set(pathOf(target), {
      anchor: opened.anchor,
      stats: opened.stat,
      daclDigest: opened.daclDigest,
    });
    return opened.anchor;
  }
  async function hold(directory, target) {
    const listing = await attempt(
      target,
      () => directory.list(),
      "unsupported",
    );
    heldDirectories.push({ anchor: directory, target, listing });
    return listing;
  }
  async function read(file, path, maxBytes, limit) {
    const { bytes } = await attempt(
      path,
      () => file.read({ maxBytes, links: "single" }),
      limit,
    );
    targets.set(file, path);
    heldFiles.push(file);
    return copyBytes(bytes);
  }

  const tree = await attempt("", () =>
    payloadsAnchor.openState(siblingName, "directory", { access: "sealed" }),
  );
  members.set("", {
    anchor: tree.anchor,
    stats: tree.stat,
    daclDigest: tree.daclDigest,
  });
  const rootListing = await hold(tree.anchor, "");
  const selected = rootListing.entries.find(({ name }) => name === MANIFEST);
  if (selected === undefined) throw sanitizedRefusal("missing", MANIFEST);
  if (selected.kind === "reparse")
    throw sanitizedRefusal("reparse-point", MANIFEST);
  if (selected.kind !== "file") throw sanitizedRefusal("kind", MANIFEST);
  const manifest = await open(tree.anchor, MANIFEST, selected);
  const manifestBytes = await read(
    manifest,
    MANIFEST,
    MANIFEST_LIMIT,
    "manifest",
  );
  if (sha256(manifestBytes) !== id)
    throw sanitizedRefusal("identity", MANIFEST);
  let declared;
  try {
    declared = await declare(copyBytes(manifestBytes));
  } catch (cause) {
    if (isAbort(signal, cause)) throw cause;
    throw sanitizedRefusal("manifest", MANIFEST);
  }
  const expected = inventory(declared);

  // Unlike installed capture, nothing at the root is skipped: a legacy
  // configuration is undeclared.
  async function descend(directory, node, listing) {
    for (const entry of listing.entries) {
      if (node.parent === null && entry.name === MANIFEST) {
        if (entry.kind !== selected.kind || entry.ino !== selected.ino)
          throw sanitizedRefusal("changed", MANIFEST);
        continue;
      }
      const child = node.children.get(entry.name);
      // Untrusted disk names are never projected.
      if (child === undefined)
        throw sanitizedRefusal("undeclared", pathOf(node));
      if (entry.kind === "reparse")
        throw sanitizedRefusal("reparse-point", pathOf(child));
      if (entry.kind !== child.kind)
        throw sanitizedRefusal("kind", pathOf(child));
      const anchor = await open(directory, child, entry);
      if (child.kind === "file") {
        files.set(
          child.path,
          await read(anchor, child.path, child.size, "content"),
        );
        continue;
      }
      await descend(anchor, child, await hold(anchor, child));
    }
    const listed = new Set(listing.entries.map(({ name }) => name));
    for (const [name, child] of node.children)
      if (!listed.has(name)) throw sanitizedRefusal("missing", pathOf(child));
  }
  await descend(tree.anchor, expected, rootListing);

  // Reopens the reference read-only and requires its recorded identity,
  // observation and exact bytes, then the held reference's observation.
  async function checkReference() {
    const current = await closing(
      await attempt(null, () =>
        payloadsAnchor.openState(id, "file", { access: "read" }),
      ),
      signal,
      readReference,
    );
    if (
      !sameObservation(recorded.stats, current.stats) ||
      !current.bytes.equals(recorded.bytes)
    )
      throw sanitizedRefusal("changed", null);
    const held = await attempt(null, () => reference.stat());
    if (!sameObservation(recorded.stats, held))
      throw sanitizedRefusal("changed", null);
  }
  function rereadRefusal(cause) {
    if (isAbort(signal, cause)) return cause;
    if (cause?.code !== ANCHOR_CODE || cause.reason !== "changed")
      return sealedRefusal(cause, null, signal);
    return sanitizedRefusal(
      "changed",
      targets.get(session.verificationFile(cause)) ?? null,
    );
  }

  return Object.freeze({
    capture: { payloadId: id, manifestBytes, files },
    members,
    treePath,
    async recheck() {
      await checkReference();
      for (const [path, { anchor }] of members)
        await attempt(path, () => anchor.verifyState());
      for (const { anchor, target, listing } of heldDirectories) {
        const current = await attempt(
          target,
          () => anchor.list(),
          "unsupported",
        );
        if (!sameListing(listing, current))
          throw sanitizedRefusal("changed", pathOf(target));
      }
      for (let start = 0; start < heldFiles.length; start += RECHECK_BATCH) {
        try {
          signal?.throwIfAborted();
          await session.recheckReads(
            heldFiles.slice(start, start + RECHECK_BATCH),
          );
        } catch (cause) {
          throw rereadRefusal(cause);
        }
      }
      // A reference rewritten during the tree reread is refused here.
      await checkReference();
    },
    // The writable reopen shares read only and is compatible with the held
    // read-shared reference.
    async flush() {
      await closing(
        await attempt(null, () =>
          retrySharing(
            () => payloadsAnchor.openState(id, "file", { access: "write" }),
            signal,
          ),
        ),
        signal,
        async (writer) => {
          const current = await attempt(null, () => writer.stat());
          if (!sameObservation(recorded.stats, current))
            throw sanitizedRefusal("changed", null);
          const bytes = await attempt(null, () =>
            writer.stateRead(0, recorded.bytes.length),
          );
          if (!bytes.equals(recorded.bytes))
            throw sanitizedRefusal("changed", null);
          await attempt(null, () =>
            syncPublication(() => writer.stateSync(), signal),
          );
          const synced = await attempt(null, () => writer.stat());
          if (!sameObservation(recorded.stats, synced))
            throw sanitizedRefusal("changed", null);
        },
      );
      await attempt(null, () =>
        syncPublication(() => payloadsAnchor.syncState(), signal),
      );
    },
  });
}

// The only settlement path. `expect` receives a detached copy of the
// capture, and its own rejection passes through unchanged. With `baseline`,
// a map from member path to `{ stats, daclDigest }`, the member set and every
// member must equal it; the baseline is never persisted. Resolves the bound
// tree path.
export async function settlePublication(
  binding,
  expect,
  { baseline, beforeFlush } = {},
) {
  if (baseline !== undefined) {
    if (baseline.size !== binding.members.size)
      throw sanitizedRefusal("changed", null);
    for (const [path, member] of binding.members)
      if (!sameMember(baseline.get(path), member))
        throw sanitizedRefusal("changed", path);
  }
  await expect(detached(binding.capture));
  if (beforeFlush !== undefined) {
    await beforeFlush();
    await binding.recheck();
  }
  await binding.flush();
  await binding.recheck();
  return binding.treePath;
}

// `<root>\payloads\.payload-<id>-<uuid>` with Windows semantics on every host.
function storedLocation(rootPath) {
  const { drive, components } = parseAnchorPath(rootPath);
  const [rootName, parent, name] = components.slice(-3);
  const id =
    components.length < 3 || parent !== PAYLOADS ? null : payloadId(name);
  if (id === null) throw new TypeError("Invalid stored payload location.");
  return {
    parentPath: win32.join(`${drive}:\\`, ...components.slice(0, -3)),
    rootName,
    name,
    id,
  };
}

// Read-only inspection of one stored sealed payload. It holds the runtime
// root and `payloads` with the private policy, whose access probes open and
// close inside their own requests, and opens no other write-capable handle.
// It never flushes. Resolves a fresh copy of the verified capture taken after
// the terminal recheck with `retirementVerified: true`, rejects with a
// sanitized refusal, or rethrows an abort reason or a rejection of `expect`
// unchanged after the session has retired.
export async function inspectWindowsStoredPayload(
  rootPath,
  { declare, expect, signal, openSession = openWindowsStateFilesystem } = {},
) {
  let location;
  try {
    location = storedLocation(rootPath);
  } catch {
    throw sanitizedRefusal("path", null);
  }
  return withSealedSession(
    openSession,
    signal,
    async (session, expectCapture) => {
      const { parentPath, rootName, name, id } = location;
      signal?.throwIfAborted();
      const parent = await session.openDirectory(parentPath);
      signal?.throwIfAborted();
      const runtimeRoot = await parent.openState(rootName, "directory", {
        root: true,
      });
      signal?.throwIfAborted();
      const payloads = await runtimeRoot.openState(PAYLOADS, "directory");
      const binding = await bindPublication(session, payloads, id, {
        name,
        declare,
        signal,
      });
      if (expect !== undefined)
        await expectCapture(() => expect(detached(binding.capture)));
      await binding.recheck();
      return { ...detached(binding.capture), retirementVerified: true };
    },
  );
}

export async function withSealedSession(openSession, signal, operation) {
  let session;
  try {
    signal?.throwIfAborted();
    session = await openSession({ signal });
  } catch (cause) {
    if (isAbort(signal, cause)) throw cause;
    const failure = sealedRefusal(cause, null, signal);
    if (cause?.code === ANCHOR_CODE && cause.reason === "retirement")
      failure.retirementVerified = false;
    throw failure;
  }
  let result;
  let failure;
  let failed = false;
  let expectFailed = false;
  try {
    result = await operation(session, async (action) => {
      try {
        await action();
      } catch (cause) {
        expectFailed = true;
        throw cause;
      }
    });
  } catch (cause) {
    failed = true;
    failure = cause;
  }
  let closeFailure;
  let closeFailed = false;
  try {
    await session.close();
  } catch (cause) {
    closeFailed = true;
    closeFailure = cause;
  }
  const { verified } = await session.retired;
  const settle = (error) =>
    !isAbort(signal, error) && error instanceof PackageRefusal
      ? Object.assign(error, { retirementVerified: verified })
      : error;
  if (failed)
    throw isAbort(signal, failure) || expectFailed
      ? failure
      : settle(sealedRefusal(failure, null, signal));
  if (closeFailed) throw settle(sealedRefusal(closeFailure, null, signal));
  // An abort that no pending request observed still cancels the inspection.
  if (signal?.aborted) throw signal.reason;
  if (!verified) throw settle(sanitizedRefusal("retirement", null));
  return result;
}
