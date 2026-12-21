import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { setTimeout as delay } from "node:timers/promises";

import { compareBootEvidence as compareProcessBootEvidence } from "../platform/index.js";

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
  inspectRuntimeOwner,
  runtimeOwnerIdentity,
} from "./runtime-selection/index.js";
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

const failure = (message, code) => new RunStoreError(message, { code });

const busy = () =>
  failure(
    "Run mutation is still in progress; retry the same request.",
    "ERR_RUN_MUTATION_BUSY",
  );

// A namespaced runtime claim records a Linux or Windows runtime owner.
function validOwner({ pid, hostname, processIdentity, namespace }) {
  try {
    runtimeOwnerIdentity(
      { pid, hostname, processIdentity, namespace },
      failure,
    );
    return true;
  } catch {
    return false;
  }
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
  if (!namespaced) validateProcessIdentity(record.processIdentity);
  else if (!validOwner(record)) invalid();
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
// With `retainLostClaims`, the boundary records each private claim and ticket
// it held through its protected operation whose claim removal then failed. A
// call with `refuseLostClaim` refuses busy behind such an unchanged pair
// instead of waiting; it never removes or rewrites that pair.
export function createMutationBoundary({
  hostName,
  processId,
  processIsAlive,
  processIdentity,
  processNamespace = null,
  compareBootEvidence = compareProcessBootEvidence,
  onPublicationBoundary,
  prefix = PREFIX,
  retainLostClaims = false,
}) {
  const lost = retainLostClaims ? new Map() : null;
  const ownerOptions = { hostName, processIsAlive, processIdentity };
  async function inspectOwner(record, observer) {
    if (processNamespace === null)
      return inspectProcessOwner(record, ownerOptions);
    const status = await inspectRuntimeOwner(record, observer, {
      ...ownerOptions,
      compareBootEvidence,
      fail: failure,
    });
    if (status === "foreign")
      throw failure(
        "Mutation owner namespace cannot be verified.",
        "ERR_RUNTIME_OWNER_UNVERIFIABLE",
      );
    return status;
  }
  // `captures`, when supplied, receives each retained record's stable claim
  // and ticket reads by token.
  async function claims(directory, observer, storage, captures) {
    const names = (await listManagedDirectory(directory)).filter(
      (name) =>
        name.startsWith(prefix) &&
        /^[a-f0-9-]{36}$/u.test(name.slice(prefix.length)),
    );
    if (lost !== null)
      for (const [path, evidence] of lost)
        if (evidence.directory === directory && !names.includes(evidence.name))
          lost.delete(path);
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
        captures?.set(record.token, {
          claim: captured,
          ticket: capturedTicket,
        });
      }
    }
    return records;
  }

  // Both stable reads still match the recorded bytes and identities.
  function isLost(directory, token, capture, storage) {
    const evidence = lost.get(join(directory, prefix + token));
    const same = (read, expected) =>
      read !== null &&
      read.text === expected.text &&
      storage.identityKey(read.metadata) ===
        storage.identityKey(expected.metadata);
    return (
      evidence !== undefined &&
      same(capture.claim, evidence.claim) &&
      same(capture.ticket, evidence.ticket)
    );
  }

  return async (directory, operation, { refuseLostClaim = false } = {}) => {
    const token = randomUUID();
    const path = join(directory, prefix + token);
    const storage = await privateStorageFor(directory);
    const ticketPath = `${path}.ticket`;
    let record;
    if (processNamespace === null)
      record = {
        schemaVersion: 1,
        token,
        pid: processId,
        hostname: hostName,
        processIdentity: validateProcessIdentity(
          await processIdentity(processId),
        ),
        ticket: null,
      };
    else {
      const observed = {
        pid: processId,
        hostname: hostName,
        processIdentity: await processIdentity(processId),
        namespace: await processNamespace(processId),
      };
      // The claim records only the owner values the runtime contract captured.
      let owner = null;
      try {
        owner = runtimeOwnerIdentity(observed, failure);
      } catch {
        // Every invalid owner observation is unverifiable here.
      }
      // Only private storage confines the Windows owner form.
      if (owner === null || (owner.namespace === null && storage === null))
        throw failure(
          "Mutation owner cannot be verified.",
          "ERR_RUNTIME_OWNER_UNVERIFIABLE",
        );
      record = {
        schemaVersion: 1,
        token,
        pid: owner.pid,
        hostname: owner.hostname,
        processIdentity: owner.processIdentity,
        ticket: null,
        namespace: owner.namespace,
      };
    }
    const claimSource = `${JSON.stringify(record)}\n`;
    const claimIdentity = await publishExclusiveFile(path, claimSource, {
      onPublicationBoundary,
    });
    let ticketIdentity;
    let ticketSource;
    let entered = false;
    const refuse = refuseLostClaim && lost !== null && storage !== null;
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
          const captures = refuse ? new Map() : undefined;
          const peers = await claims(directory, record, storage, captures);
          const owned = peers.find((peer) => peer.token === token);
          if (owned?.ticket !== record.ticket) invalid();
          const blockers = peers.filter(
            (peer) =>
              peer.token !== token &&
              (peer.ticket === null ||
                peer.ticket < record.ticket ||
                (peer.ticket === record.ticket && peer.token < token)),
          );
          if (blockers.length === 0) {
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
                  () => {
                    entered = true;
                    return operation();
                  },
                ),
            );
          }
          if (
            refuse &&
            blockers.some((peer) =>
              isLost(directory, peer.token, captures.get(peer.token), storage),
            )
          )
            throw busy();
          await delay(10);
        }
        throw busy();
      },
      async () => {
        try {
          await removeFile(path, claimIdentity, claimSource);
        } catch (cause) {
          if (lost !== null && entered && ticketIdentity !== undefined)
            lost.set(path, {
              directory,
              name: prefix + token,
              claim: { text: claimSource, metadata: claimIdentity },
              ticket: { text: ticketSource, metadata: ticketIdentity },
            });
          throw cause;
        }
        if (ticketIdentity !== undefined)
          await removeFile(ticketPath, ticketIdentity, ticketSource);
      },
    );
  };
}
