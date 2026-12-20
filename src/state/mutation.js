import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { setTimeout as delay } from "node:timers/promises";

import {
  atomicWriteFile,
  listManagedDirectory,
  publishExclusiveFile,
  readOptionalPublishedText,
  readStableFile,
  removeFile,
  withHeldRecord,
} from "./files.js";
import { privateStorageFor, withStorageCleanup } from "./private-storage.js";
import { inspectProcessOwner } from "./process-owner.js";
import {
  assertRunId,
  RunStoreError,
  validateProcessIdentity,
} from "./validation.js";

const PREFIX = ".mutation-";
const MAX_CLAIMS = 1_024;
const MAX_ATTEMPTS = 500;
const MAX_CLAIM_BYTES = 2_048;
const FIELDS = new Set([
  "schemaVersion",
  "token",
  "pid",
  "hostname",
  "processIdentity",
  "ticket",
]);

function invalid() {
  throw new RunStoreError("Run mutation claim is invalid.", {
    code: "ERR_INVALID_RUN_MUTATION",
  });
}

function parseClaim(source, token, namespaced) {
  if (Buffer.byteLength(source) > MAX_CLAIM_BYTES) invalid();
  let record;
  try {
    record = JSON.parse(source);
  } catch {
    invalid();
  }
  if (
    record === null ||
    typeof record !== "object" ||
    Array.isArray(record) ||
    Object.keys(record).length !== FIELDS.size + (namespaced ? 1 : 0) ||
    Object.keys(record).some(
      (field) => !FIELDS.has(field) && !(namespaced && field === "namespace"),
    ) ||
    (namespaced &&
      (typeof record.namespace !== "string" ||
        !/^pid:\[\d+\]$/u.test(record.namespace))) ||
    record.schemaVersion !== 1 ||
    record.token !== token ||
    !Number.isSafeInteger(record.pid) ||
    record.pid < 1 ||
    typeof record.hostname !== "string" ||
    record.hostname.length < 1 ||
    record.hostname.length > 255 ||
    /[\p{Cc}\p{Zl}\p{Zp}]/u.test(record.hostname) ||
    (record.ticket !== null &&
      (!Number.isSafeInteger(record.ticket) || record.ticket < 1))
  )
    invalid();
  assertRunId(token);
  if (validateProcessIdentity(record.processIdentity) === null && namespaced)
    invalid();
  return record;
}

async function readClaimFile(path, storage) {
  if (storage !== null) {
    try {
      return await readStableFile(path, MAX_CLAIM_BYTES);
    } catch (cause) {
      if (cause?.code === "ENOENT") return null;
      throw cause;
    }
  }
  const text = await readOptionalPublishedText(path);
  return text === null ? null : { text };
}

// A filesystem bakery lock avoids compare-and-unlink races during stale-owner
// recovery. Each contender publishes a unique choosing claim before selecting
// its ticket. It waits for choosing peers and lower (ticket, token) pairs.
// Dead claims are ignored, never replaced by another owner's claim at that path.
export function createMutationBoundary({
  hostName,
  processId,
  processIsAlive,
  processIdentity,
  processNamespace = null,
  onPublicationBoundary,
  prefix = PREFIX,
}) {
  const ownerOptions = { hostName, processIsAlive, processIdentity };
  async function inspectOwner(record, observer) {
    if (processNamespace !== null) {
      if (
        record.hostname === hostName &&
        record.processIdentity?.bootId !== observer.processIdentity.bootId
      )
        return "dead";
      if (record.namespace !== observer.namespace)
        throw new RunStoreError(
          "Mutation owner namespace cannot be verified.",
          { code: "ERR_RUNTIME_OWNER_UNVERIFIABLE" },
        );
    }
    return inspectProcessOwner(record, ownerOptions);
  }
  async function claims(directory, observer, storage) {
    const names = (await listManagedDirectory(directory)).filter(
      (name) =>
        name.startsWith(prefix) &&
        /^[a-f0-9-]{36}$/u.test(name.slice(prefix.length)),
    );
    if (names.length > MAX_CLAIMS) {
      throw new RunStoreError("Run mutation claim capacity is exhausted.", {
        code: "ERR_RUN_MUTATION_BUSY",
      });
    }
    const records = [];
    for (const name of names) {
      const path = join(directory, name);
      const captured = await readClaimFile(path, storage);
      if (captured === null) continue;
      const record = parseClaim(
        captured.text,
        name.slice(prefix.length),
        processNamespace !== null,
      );
      const ticketPath = `${path}.ticket`;
      const capturedTicket =
        storage !== null && record.ticket === null
          ? await readClaimFile(ticketPath, storage)
          : null;
      if (capturedTicket !== null) {
        const ticket = parseClaim(
          capturedTicket.text,
          record.token,
          processNamespace !== null,
        );
        if (
          ticket.ticket === null ||
          !isDeepStrictEqual(record, { ...ticket, ticket: null })
        )
          invalid();
        record.ticket = ticket.ticket;
      }
      if (
        record.token !== observer.token &&
        ["dead", "replaced"].includes(await inspectOwner(record, observer))
      ) {
        await removeFile(path, captured.metadata, captured.text);
        if (capturedTicket !== null)
          await removeFile(
            ticketPath,
            capturedTicket.metadata,
            capturedTicket.text,
          );
      } else {
        records.push(record);
      }
    }
    return records;
  }

  return async (directory, operation) => {
    const token = randomUUID();
    const path = join(directory, prefix + token);
    const storage = await privateStorageFor(directory);
    const ticketPath = `${path}.ticket`;
    const record = {
      schemaVersion: 1,
      token,
      pid: processId,
      hostname: hostName,
      processIdentity: validateProcessIdentity(
        await processIdentity(processId),
      ),
      ticket: null,
    };
    if (processNamespace !== null) {
      record.namespace = await processNamespace(processId);
      if (
        record.processIdentity === null ||
        typeof record.namespace !== "string" ||
        !/^pid:\[\d+\]$/u.test(record.namespace)
      )
        throw new RunStoreError("Mutation owner cannot be verified.", {
          code: "ERR_RUNTIME_OWNER_UNVERIFIABLE",
        });
    }
    const claimSource = `${JSON.stringify(record)}\n`;
    const claimIdentity = await publishExclusiveFile(path, claimSource, {
      onPublicationBoundary,
    });
    let ticketIdentity;
    let ticketSource;
    // A failed claim removal still skips the ticket removal. On private
    // storage the first failure survives both removals.
    return withStorageCleanup(
      storage,
      async () => {
        const peers = await claims(directory, record, storage);
        record.ticket =
          Math.max(0, ...peers.map((peer) => peer.ticket ?? 0)) + 1;
        if (!Number.isSafeInteger(record.ticket)) invalid();
        ticketSource = `${JSON.stringify(record)}\n`;
        // On NTFS keep the choosing claim continuously present until release.
        // Publishing its immutable ticket needs no replacement of the claim.
        if (storage !== null)
          ticketIdentity = await publishExclusiveFile(ticketPath, ticketSource);
        else await atomicWriteFile(path, ticketSource);
        for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt += 1) {
          const peers = await claims(directory, record, storage);
          const owned = peers.find((peer) => peer.token === token);
          if (owned?.ticket !== record.ticket) invalid();
          const blocked = peers.some(
            (peer) =>
              peer.token !== token &&
              (peer.ticket === null ||
                peer.ticket < record.ticket ||
                (peer.ticket === record.ticket && peer.token < token)),
          );
          if (!blocked) {
            if (storage === null) return await operation();
            return await withHeldRecord(
              storage,
              path,
              MAX_CLAIM_BYTES,
              {
                text: claimSource,
                metadata: claimIdentity,
              },
              () =>
                withHeldRecord(
                  storage,
                  ticketPath,
                  MAX_CLAIM_BYTES,
                  {
                    text: ticketSource,
                    metadata: ticketIdentity,
                  },
                  operation,
                ),
            );
          }
          await delay(10);
        }
        throw new RunStoreError(
          "Run mutation is still in progress; retry the same request.",
          {
            code: "ERR_RUN_MUTATION_BUSY",
          },
        );
      },
      async () => {
        await removeFile(path, claimIdentity, claimSource);
        if (ticketIdentity !== undefined)
          await removeFile(ticketPath, ticketIdentity, ticketSource);
      },
    );
  };
}
