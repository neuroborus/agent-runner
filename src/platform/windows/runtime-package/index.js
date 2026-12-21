// Read-only capture of an installed runtime package through held NTFS
// anchors. The caller declares the expected tree from the manifest bytes; this
// capability binds that exact tree, keeps every anchor held through session
// verification and a terminal recheck, and settles retirement before it
// reports. It creates, writes, publishes and selects nothing.
import {
  assertComponent,
  openWindowsFilesystem,
  parseAnchorPath,
} from "../filesystem.js";
import { RECHECK_BATCH } from "../filesystem-host.js";

export { observeWindowsRuntimeProjection } from "../state-storage.js";

const MANIFEST = "release-manifest.json";
// The documented legacy global file stays at the outer installation.
const LEGACY_CONFIG = ".agent-runner.json";
const MANIFEST_LIMIT = 2 * 1024 * 1024;
const ANCHOR_CODE = "ERR_WINDOWS_FILESYSTEM_ANCHOR";
const CODE = "ERR_WINDOWS_RUNTIME_PACKAGE";
const ENTRY_REASONS = new Set([
  "missing",
  "kind",
  "reparse-point",
  "alias",
  "volume",
  "file-system",
  "denied",
  "links",
  "streams",
]);
const SESSION_REASONS = new Set([
  "unavailable",
  "host",
  "protocol",
  "timeout",
  "retirement",
]);
const OBSERVATION = [
  "dev",
  "ino",
  "mode",
  "nlink",
  "size",
  "birthtimeNs",
  "mtimeNs",
  "ctimeNs",
];

// Only refusals created here receive retirement evidence; any other value,
// including a code-bearing abort reason, is never mutated.
class PackageRefusal extends Error {}

// `path` is a trusted manifest-relative POSIX path, "" for the root, or null.
function refusal(reason, path, cause) {
  return Object.assign(
    new PackageRefusal("Windows runtime package verification failed.", {
      cause,
    }),
    { code: CODE, reason, path, retirementVerified: null },
  );
}

// `Object.is` also recognizes a NaN reason.
const isAbort = (signal, cause) =>
  signal?.aborted === true && Object.is(cause, signal.reason);

// Maps an anchor failure at `path`. `limit` names the reason an exceeded
// bound carries for this operation. Other failures, including an abort
// reason, pass through for the caller to classify.
function attributed(cause, path, limit) {
  if (cause?.code !== ANCHOR_CODE) return cause;
  const { reason } = cause;
  if (reason === "limit" && limit !== undefined)
    return refusal(limit, path, cause);
  if (reason === "changed" || ENTRY_REASONS.has(reason))
    return refusal(reason, path, cause);
  return sessionRefusal(cause);
}

function sessionRefusal(cause) {
  if (cause instanceof PackageRefusal) return cause;
  const reason =
    cause?.code === ANCHOR_CODE && SESSION_REASONS.has(cause.reason)
      ? cause.reason
      : "protocol";
  return refusal(reason, null, cause);
}

const fold = (name) => name.toUpperCase();
const sameObservation = (before, after) =>
  after.isDirectory() === before.isDirectory() &&
  after.isFile() === before.isFile() &&
  OBSERVATION.every((field) => before[field] === after[field]);

function sameListing(before, after) {
  if (
    !sameObservation(before.stats, after.stats) ||
    before.entries.length !== after.entries.length
  )
    return false;
  const names = new Map(after.entries.map((entry) => [entry.name, entry]));
  return before.entries.every(({ name, kind, ino }) => {
    const entry = names.get(name);
    return entry?.kind === kind && entry.ino === ino;
  });
}

// Inventory nodes keep only their own name; a directory's relative path is
// built only for a refusal, so deep declarations stay linear in memory.
const directoryNode = (parent, name) => ({
  kind: "directory",
  parent,
  name,
  children: new Map(),
  folded: new Set(),
});

function pathOf(target) {
  if (typeof target === "string") return target;
  const names = [];
  for (let node = target; node.parent !== null; node = node.parent)
    names.push(node.name);
  return names.reverse().join("/");
}

// Builds the expected children of every declared directory before any
// declared child is opened. Names must be representable on NTFS: no invalid
// component, no case-folded collision, no reserved root name and no path
// that is both a file and a directory prefix.
function inventory(declared) {
  const root = directoryNode(null, "");
  root.folded.add(fold(MANIFEST)).add(fold(LEGACY_CONFIG));
  root.children.set(MANIFEST, {
    kind: "file",
    parent: root,
    name: MANIFEST,
    path: MANIFEST,
  });
  for (const [path, { size }] of declared) {
    const names = path.split("/");
    try {
      for (const name of names) assertComponent(name);
    } catch (cause) {
      throw refusal("unsupported", path, cause);
    }
    let parent = root;
    for (const [index, name] of names.entries()) {
      const file = index === names.length - 1;
      const existing = parent.children.get(name);
      if (!file && existing?.kind === "directory") {
        parent = existing;
        continue;
      }
      if (existing !== undefined || parent.folded.has(fold(name)))
        throw refusal("unsupported", path);
      parent.folded.add(fold(name));
      const child = file
        ? { kind: "file", parent, name, path, size }
        : directoryNode(parent, name);
      parent.children.set(name, child);
      parent = child;
    }
  }
  return root;
}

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
