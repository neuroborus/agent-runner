import { createHash, randomUUID } from "node:crypto";

import { openWindowsStateFilesystem } from "../filesystem.js";
import { prepareWindowsStateRoot } from "../state-storage.js";
import { MANIFEST, MANIFEST_LIMIT } from "./inventory.js";
import { prepareWindowsRuntimePayload } from "./preparation.js";
import {
  bindPublication,
  closing,
  openPublicationReference,
  settlePublication,
  syncPublication,
  withSealedSession,
} from "./publication.js";
import {
  ANCHOR_CODE,
  isAbort,
  PackageRefusal,
  sanitizedRefusal,
} from "./refusal.js";

async function openPayloads(root) {
  const open = (create) => root.openState("payloads", "directory", { create });
  try {
    return await open(false);
  } catch (cause) {
    if (cause?.code !== ANCHOR_CODE || cause.reason !== "missing") throw cause;
  }
  try {
    return await open(true);
  } catch (cause) {
    if (cause?.code !== ANCHOR_CODE || cause.reason !== "exists") throw cause;
    return open(false);
  }
}

// `source` supplies the exact manifest and declared bytes already validated
// by the runtime. No tree location leaves the session before retirement.
export async function publishWindowsRuntimePayload(
  location,
  source,
  { signal, openSession = openWindowsStateFilesystem } = {},
) {
  signal?.throwIfAborted();
  const { id } = source;
  if (
    !Buffer.isBuffer(source.manifestBytes) ||
    source.manifestBytes.length > MANIFEST_LIMIT
  )
    throw sanitizedRefusal("identity", MANIFEST);
  const manifestBytes = Buffer.from(source.manifestBytes);
  if (createHash("sha256").update(manifestBytes).digest("hex") !== id)
    throw sanitizedRefusal("identity", MANIFEST);
  const files = new Map(
    [...source.files].map(([path, bytes]) => {
      if (!Buffer.isBuffer(bytes)) throw sanitizedRefusal("content", null);
      return [path, Buffer.from(bytes)];
    }),
  );
  const declared = [...files].map(([path, bytes]) => [
    path,
    { size: bytes.length },
  ]);
  function expect(capture) {
    if (!capture.manifestBytes.equals(manifestBytes))
      throw sanitizedRefusal("changed", MANIFEST);
    for (const [path, bytes] of files)
      if (!capture.files.get(path)?.equals(bytes))
        throw sanitizedRefusal("content", path);
  }
  const sync = (operation) => syncPublication(operation, signal);

  try {
    return await withSealedSession(openSession, signal, async (session) => {
      const root = await prepareWindowsStateRoot(session, location, sync);
      const payloads = await openPayloads(root);
      let reference = await openPublicationReference(
        payloads,
        id,
        signal,
        true,
      );
      let prepared;
      let temporary;
      if (reference === null) {
        prepared = await prepareWindowsRuntimePayload(session, payloads, {
          id,
          manifestBytes,
          files,
          signal,
        });
        const name = `.reference-${id}-${randomUUID()}`;
        const writer = await payloads.openState(name, "file", {
          access: "write",
          create: true,
        });
        temporary = await closing(writer, signal, async (held) => {
          await held.stateWrite(0, Buffer.from(prepared.name));
          await sync(() => held.stateSync());
          return held.stat();
        });
        try {
          await session.publishStatePayload(
            payloads,
            prepared.tree.anchor,
            name,
            id,
            temporary,
          );
        } catch (cause) {
          if (cause?.code !== ANCHOR_CODE || cause.reason !== "exists")
            throw cause;
          // The native request retired only its own losing temporary.
          prepared = undefined;
          temporary = undefined;
        }
        reference = await openPublicationReference(payloads, id, signal);
      }
      const binding = await bindPublication(session, payloads, id, {
        openedReference: reference,
        name: prepared?.name,
        temporary,
        declare: () => declared,
        signal,
      });
      return settlePublication(binding, expect, {
        baseline: prepared?.records,
        async beforeFlush() {
          await sync(() => root.syncParents());
          await sync(() => root.syncState());
        },
      });
    });
  } catch (cause) {
    if (
      !isAbort(signal, cause) &&
      cause instanceof PackageRefusal &&
      cause.reason === "flush"
    )
      cause.code = "ERR_STATE_SYNC_UNCONFIRMED";
    throw cause;
  }
}
