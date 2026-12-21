import { createHash, randomUUID } from "node:crypto";

import { READ_CHUNK } from "../filesystem-host.js";
import { inventory, MANIFEST, MANIFEST_LIMIT, pathOf } from "./inventory.js";
import { sameIdentity, sameObservation } from "./observation.js";
import { sealedRefusal, syncPublication } from "./publication.js";
import { sanitizedRefusal } from "./refusal.js";

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

function snapshotBytes(bytes, limit = Infinity) {
  const supplied = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  // ArrayBuffer inputs can give Buffer.from a view of caller-owned memory.
  return supplied.length <= limit ? Buffer.from(supplied) : undefined;
}

// The caller owns the session and its retirement, including on refusal.
// The tree retains its complete set of host anchors. No reference is written.
export async function prepareWindowsRuntimePayload(
  session,
  payloadsAnchor,
  { id, manifestBytes, files, beforeSeal, signal },
) {
  async function attempt(path, operation, limit) {
    try {
      signal?.throwIfAborted();
      return await operation();
    } catch (cause) {
      throw sealedRefusal(cause, path, signal, limit);
    }
  }

  let manifest;
  try {
    manifest = snapshotBytes(manifestBytes, MANIFEST_LIMIT);
  } catch {
    throw sanitizedRefusal("identity", MANIFEST);
  }
  if (manifest === undefined || sha256(manifest) !== id)
    throw sanitizedRefusal("identity", MANIFEST);
  const { expected, contents } = await attempt(null, () => {
    const entries = [...files].map(([path, bytes]) => [
      path,
      snapshotBytes(bytes),
    ]);
    const expected = inventory(
      entries.map(([path, bytes]) => [path, { size: bytes.length }]),
    );
    return { expected, contents: new Map(entries) };
  });
  contents.set(MANIFEST, manifest);

  const name = `.payload-${id}-${randomUUID()}`;
  const held = new Map();
  const directories = [];
  const fileProofs = [];

  // A file of 1..READ_CHUNK bytes takes one host request that retires its
  // writer natively. A lost request or a refused flush cannot prove
  // completion, so it becomes the unconfirmed sync refusal. Other files
  // keep the individual request sequence.
  async function createFile(parent, child) {
    const { path } = child;
    const bytes = contents.get(path);
    if (bytes.length < 1 || bytes.length > READ_CHUNK) {
      await createChunkedFile(parent, child, bytes);
      return;
    }
    // The caller's attempt keeps the member path for known refusals.
    const { anchor, written, stat } = await syncPublication(
      () => parent.createStateFile(child.name, bytes),
      signal,
    );
    if (
      !sameIdentity(written, stat) ||
      stat.size !== BigInt(bytes.length) ||
      stat.size !== written.size
    )
      throw sanitizedRefusal("changed", path);
    held.set(child, { anchor, stats: stat });
    fileProofs.push({ child, size: bytes.length, digest: sha256(bytes) });
  }

  async function createChunkedFile(parent, child, bytes) {
    const { path } = child;
    const writer = await parent.openState(child.name, "file", {
      access: "write",
      create: true,
    });
    let continuity;
    let stats;
    try {
      for (let offset = 0; offset < bytes.length; offset += READ_CHUNK)
        await writer.stateWrite(
          offset,
          bytes.subarray(offset, offset + READ_CHUNK),
        );
      await syncPublication(() => writer.stateSync(), signal);
      const written = await writer.stat();
      continuity = await parent.openState(child.name, "file", {
        access: "read",
        writer,
      });
      stats = await continuity.stat();
      if (
        !sameIdentity(written, stats) ||
        stats.size !== BigInt(bytes.length) ||
        stats.size !== written.size
      )
        throw sanitizedRefusal("changed", path);
    } catch (cause) {
      await writer.close().catch(() => {});
      throw cause;
    }
    await writer.close();
    held.set(child, { anchor: continuity, stats });
    fileProofs.push({ child, size: bytes.length, digest: sha256(bytes) });
  }

  async function createDirectory(parent, node, childName, depth) {
    const path = pathOf(node);
    const anchor = await attempt(path, () =>
      parent.openState(childName, "directory", { create: true }),
    );
    held.set(node, { anchor, stats: await attempt(path, () => anchor.stat()) });
    directories.push({ node, depth });
    for (const child of node.children.values()) {
      if (child.kind === "directory")
        await createDirectory(anchor, child, child.name, depth + 1);
      else await attempt(child.path, () => createFile(anchor, child));
    }
    await attempt(path, () =>
      syncPublication(() => anchor.syncState(), signal),
    );
    return anchor;
  }

  async function verifyMembership(records) {
    for (const { node } of directories) {
      const path = pathOf(node);
      const { anchor, stats } = held.get(node);
      const listing = await attempt(path, () => anchor.list(), "unsupported");
      if (
        !sameIdentity(stats, listing.stats) ||
        (records !== undefined &&
          !sameObservation(records.get(path).stats, listing.stats))
      )
        throw sanitizedRefusal("changed", path);
      const seen = new Set();
      for (const entry of listing.entries) {
        const child = node.children.get(entry.name);
        if (child === undefined) throw sanitizedRefusal("undeclared", path);
        if (
          seen.has(entry.name) ||
          entry.kind !== child.kind ||
          entry.ino !== held.get(child).stats.ino
        )
          throw sanitizedRefusal("changed", pathOf(child));
        seen.add(entry.name);
      }
      for (const child of node.children.values())
        if (!seen.has(child.name))
          throw sanitizedRefusal("missing", pathOf(child));
    }
  }

  const root = await createDirectory(payloadsAnchor, expected, name, 0);
  await attempt("", () => beforeSeal?.(name));
  await verifyMembership();

  const records = new Map();
  const members = new Map();
  async function seal(node, proof) {
    const path = pathOf(node);
    const { anchor } = held.get(node);
    const custody = await attempt(path, () =>
      syncPublication(() => session.sealState(root, anchor, proof), signal),
    );
    if (node.kind === "file") await attempt(path, () => anchor.close());
    records.set(path, { stats: custody.stat, daclDigest: custody.daclDigest });
    members.set(path, custody.anchor);
  }
  for (const { child, size, digest } of fileProofs)
    await seal(child, { size, digest });
  for (const { node } of directories.toSorted((a, b) => b.depth - a.depth))
    await seal(node);
  await verifyMembership(records);
  await attempt(null, () =>
    syncPublication(() => payloadsAnchor.syncState(), signal),
  );
  const tree = Object.freeze({
    payloadsAnchor,
    name,
    anchor: root,
    members: Object.freeze(Object.fromEntries(members)),
  });
  return { name, tree, records };
}
