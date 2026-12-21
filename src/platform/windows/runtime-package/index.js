// Read-only capture of an installed runtime package through held NTFS
// anchors. The caller declares the expected tree from the manifest bytes; this
// capability binds that exact tree, keeps every anchor held through session
// verification and a terminal recheck, and settles retirement before it
// reports. It creates, writes, publishes and selects nothing.
// Sealed stored payload inspection lives in `publication.js`.
import { openWindowsFilesystem, parseAnchorPath } from "../filesystem.js";
import { RECHECK_BATCH } from "../filesystem-host.js";
import {
  inventory,
  LEGACY_CONFIG,
  MANIFEST,
  MANIFEST_LIMIT,
  pathOf,
} from "./inventory.js";
import { sameListing } from "./observation.js";
import {
  ANCHOR_CODE,
  attributed,
  isAbort,
  PackageRefusal,
  refusal,
  sessionRefusal,
} from "./refusal.js";

export { observeWindowsRuntimeProjection } from "../state-storage.js";
export { publishWindowsRuntimePayload } from "./materialization.js";
export { inspectWindowsStoredPayload } from "./publication.js";

async function walk(session, rootPath, declare, signal) {
  // `target` is a path or an inventory node, resolved only on refusal. An
  // abort is observed before each request and recognized before any mapping,
  // since a host that has ended refuses new requests as `closed`.
  async function attempt(target, action, limit) {
    try {
      signal?.throwIfAborted();
      return await action();
    } catch (cause) {
      throw isAbort(signal, cause)
        ? cause
        : attributed(cause, pathOf(target), limit);
    }
  }
  async function bind(anchor, ino, target) {
    const stats = await attempt(target, () => anchor.stat());
    if (stats.ino !== ino) throw refusal("changed", pathOf(target));
  }
  // The open reply observed the newly held handle, and the read guard
  // rechecks its identity before any byte or other refusal. Nothing awaits
  // between the abort check and the comparison.
  function bindOpened(file, ino, path) {
    signal?.throwIfAborted();
    if (session.openedStats(file).ino !== ino) throw refusal("changed", path);
  }
  function verificationRefusal(cause) {
    if (isAbort(signal, cause)) return cause;
    if (cause?.code !== ANCHOR_CODE || cause.reason !== "changed")
      return attributed(cause, null);
    const target = targets.get(session.verificationFile(cause));
    return refusal(
      "changed",
      target === undefined ? null : pathOf(target),
      cause,
    );
  }
  const targets = new Map();
  const heldDirectories = [];
  const heldFiles = [];
  const files = new Map();
  const root = await attempt("", () => session.openDirectory(rootPath));
  const rootListing = await attempt("", () => root.list(), "unsupported");
  heldDirectories.push({ anchor: root, target: "", listing: rootListing });

  const selected = rootListing.entries.find(({ name }) => name === MANIFEST);
  if (selected === undefined) throw refusal("missing", MANIFEST);
  if (selected.kind === "reparse") throw refusal("reparse-point", MANIFEST);
  if (selected.kind !== "file") throw refusal("kind", MANIFEST);
  const manifest = await attempt(MANIFEST, () => root.openFile(MANIFEST));
  targets.set(manifest, MANIFEST);
  bindOpened(manifest, selected.ino, MANIFEST);
  const { bytes: manifestBytes } = await attempt(
    MANIFEST,
    () => manifest.read({ maxBytes: MANIFEST_LIMIT, links: "single" }),
    "manifest",
  );
  heldFiles.push(manifest);
  let declared;
  try {
    declared = await declare(manifestBytes);
  } catch (cause) {
    throw refusal("manifest", MANIFEST, cause);
  }
  const expected = inventory(declared);

  async function descend(directory, node, listing) {
    const atRoot = node.parent === null;
    for (const entry of listing.entries) {
      if (atRoot && entry.name === LEGACY_CONFIG) continue;
      if (atRoot && entry.name === MANIFEST) {
        if (entry.kind !== selected.kind || entry.ino !== selected.ino)
          throw refusal("changed", MANIFEST);
        continue;
      }
      const child = node.children.get(entry.name);
      // Untrusted disk names are never projected.
      if (child === undefined) throw refusal("undeclared", pathOf(node));
      if (entry.kind === "reparse")
        throw refusal("reparse-point", pathOf(child));
      if (entry.kind !== child.kind) throw refusal("kind", pathOf(child));
      if (child.kind === "file") {
        const file = await attempt(child.path, () =>
          directory.openFile(entry.name),
        );
        targets.set(file, child.path);
        bindOpened(file, entry.ino, child.path);
        const { bytes } = await attempt(
          child.path,
          () => file.read({ maxBytes: child.size, links: "single" }),
          "content",
        );
        files.set(child.path, bytes);
        heldFiles.push(file);
        continue;
      }
      const nested = await attempt(child, () =>
        directory.openDirectory(entry.name),
      );
      await bind(nested, entry.ino, child);
      const nestedListing = await attempt(
        child,
        () => nested.list(),
        "unsupported",
      );
      heldDirectories.push({
        anchor: nested,
        target: child,
        listing: nestedListing,
      });
      await descend(nested, child, nestedListing);
    }
    const listed = new Set(listing.entries.map(({ name }) => name));
    for (const [name, child] of node.children)
      if (!listed.has(name)) throw refusal("missing", pathOf(child));
  }
  await descend(root, expected, rootListing);

  try {
    signal?.throwIfAborted();
    await session.verify();
  } catch (cause) {
    throw verificationRefusal(cause);
  }
  // Per-object evidence at the moment of the recheck, as for `verify()`.
  for (const { anchor, target, listing } of heldDirectories) {
    const current = await attempt(target, () => anchor.list(), "unsupported");
    if (!sameListing(listing, current))
      throw refusal("changed", pathOf(target));
  }
  // Each held file's observation must equal its read's terminal observation.
  // The host stops at the first mismatch in held order.
  for (let start = 0; start < heldFiles.length; start += RECHECK_BATCH) {
    try {
      signal?.throwIfAborted();
      await session.recheckReads(heldFiles.slice(start, start + RECHECK_BATCH));
    } catch (cause) {
      throw verificationRefusal(cause);
    }
  }
  return { manifestBytes, files };
}

// Resolves `{ manifestBytes, files, retirementVerified: true }`, rejects with
// an `ERR_WINDOWS_RUNTIME_PACKAGE` refusal, or rethrows an abort reason
// unchanged after any handed-over session has retired.
export async function captureWindowsRuntimePackage(
  rootPath,
  { declare, signal, spawn, openSession = openWindowsFilesystem } = {},
) {
  try {
    parseAnchorPath(rootPath);
  } catch (cause) {
    throw refusal("path", null, cause);
  }
  let session;
  try {
    session = await openSession({ signal, spawn, batchVerification: true });
  } catch (cause) {
    if (isAbort(signal, cause)) throw cause;
    if (cause?.code === ANCHOR_CODE && cause.reason === "retirement")
      throw Object.assign(sessionRefusal(cause), { retirementVerified: false });
    throw sessionRefusal(cause);
  }
  let captured;
  let failure;
  let failed = false;
  try {
    captured = await walk(session, rootPath, declare, signal);
  } catch (cause) {
    // Record the raw rejection; it is classified only after cleanup.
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
    throw isAbort(signal, failure) ? failure : settle(sessionRefusal(failure));
  if (closeFailed)
    throw isAbort(signal, closeFailure)
      ? closeFailure
      : settle(sessionRefusal(closeFailure));
  // An abort that no pending request observed still cancels the capture.
  if (signal?.aborted) throw signal.reason;
  if (!verified) throw settle(refusal("retirement", null));
  return { ...captured, retirementVerified: true };
}
