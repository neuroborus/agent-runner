import { join } from "node:path";

import {
  PENDING_PUBLICATION,
  publishExclusiveFile,
  readOptionalPublishedText,
  readStableText,
  removeFile,
} from "./files.js";
import { inspectProcessOwner } from "./process-owner.js";
import {
  assertRunId,
  RunStoreError,
  validateProcessIdentity,
} from "./validation.js";

const LEASE_FILENAME = ".lease";
const RECLAIMING_LEASE_FILENAME = ".lease-reclaiming";
const LEASE_FIELDS = new Set([
  "schemaVersion",
  "processIdentity",
  "runId",
  "token",
  "pid",
  "hostname",
  "acquiredAt",
]);

function parseJson(source, description, invalidLeaseCode) {
  try {
    return JSON.parse(source);
  } catch (cause) {
    throw new RunStoreError(`${description} contains invalid JSON.`, {
      cause,
      code: invalidLeaseCode,
    });
  }
}

function parseLease(
  source,
  expectedRunId,
  description,
  invalidLeaseCode,
  includeRunId,
) {
  const value = parseJson(source, description, invalidLeaseCode);
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new RunStoreError(`${description} must be an object.`, {
      code: invalidLeaseCode,
    });
  }
  const unknownField = Object.keys(value).find(
    (field) => !LEASE_FIELDS.has(field),
  );
  if (unknownField !== undefined) {
    throw new RunStoreError(`lease.${unknownField} is not supported.`, {
      code: invalidLeaseCode,
    });
  }

  try {
    if (includeRunId) assertRunId(value.runId);
    else if (value.runId !== undefined) throw new Error("Unexpected run ID");
    if (value.schemaVersion !== undefined) {
      if (value.schemaVersion !== 2)
        throw new Error("Unsupported lease version");
      validateProcessIdentity(value.processIdentity);
    } else if (value.processIdentity !== undefined) {
      throw new Error("Legacy lease identity is invalid");
    }
    assertRunId(value.token);
  } catch (cause) {
    throw new RunStoreError(`${description} identity is invalid.`, {
      cause,
      code: invalidLeaseCode,
    });
  }
  const acquiredAt = new Date(value.acquiredAt);
  if (
    (expectedRunId !== null && value.runId !== expectedRunId) ||
    !Number.isSafeInteger(value.pid) ||
    value.pid < 1 ||
    typeof value.hostname !== "string" ||
    value.hostname.length === 0 ||
    value.hostname.length > 255 ||
    /[\p{Cc}\p{Zl}\p{Zp}]/u.test(value.hostname) ||
    Number.isNaN(acquiredAt.valueOf()) ||
    acquiredAt.toISOString() !== value.acquiredAt
  ) {
    throw new RunStoreError(`${description} is invalid.`, {
      code: invalidLeaseCode,
    });
  }

  return value;
}

async function readLease(
  filePath,
  expectedRunId,
  description,
  invalidLeaseCode,
  includeRunId,
  observe,
) {
  const source = await readOptionalPublishedText(filePath, { observe });
  if (source === null || source === PENDING_PUBLICATION) return source;
  return parseLease(
    source,
    expectedRunId,
    description,
    invalidLeaseCode,
    includeRunId,
  );
}

export function createLeaseManager({
  activeLeaseDescription = "Execution lease",
  allowIdentityFreeReclaim = false,
  includeRunId = true,
  leaseFilename = LEASE_FILENAME,
  reclaimingFilename = RECLAIMING_LEASE_FILENAME,
  processIdentity,
  canReclaim = async () => true,
  withMutation = async (_record, operation) => operation(),
  beforeRelease = async () => {},
  conflictCode = "ERR_RUN_LEASED",
  hostName,
  invalidLeaseCode = "ERR_INVALID_RUN_LEASE",
  leaseDescription = "Run lease",
  leaseSubject = (runId) => `Run ${runId}`,
  processId,
  processIsAlive,
  onPublicationBoundary,
  reclaimingLeaseDescription = "Reclaiming lease",
  requireMatchingRunId = true,
  timestamp,
  tokenFactory,
}) {
  const activeLeases = new WeakMap();
  const activeLeaseName =
    `${activeLeaseDescription[0].toLowerCase()}` +
    activeLeaseDescription.slice(1);

  const mutate = (record, directory, operation) =>
    withMutation(record, operation, directory);

  function expectedRunId(runId) {
    return requireMatchingRunId ? runId : null;
  }

  function readManagedLease(
    filePath,
    runId,
    description = leaseDescription,
    observe = false,
  ) {
    return readLease(
      filePath,
      expectedRunId(runId),
      description,
      invalidLeaseCode,
      includeRunId,
      observe,
    );
  }

  function inspectOwner(record) {
    if (
      !allowIdentityFreeReclaim &&
      (record.schemaVersion !== 2 || record.processIdentity === null)
    ) {
      return "unverifiable";
    }
    return inspectProcessOwner(record, {
      hostName,
      processIsAlive,
      processIdentity,
    });
  }

  async function leaseIsReclaimable(lease) {
    return ["dead", "replaced"].includes(await inspectOwner(lease));
  }

  function createLeaseHandle(runDirectory, record) {
    let lease;
    lease = Object.freeze({
      runId: record.runId,
      release: () => release(lease),
    });
    activeLeases.set(lease, {
      busy: false,
      record,
      released: false,
      runDirectory,
    });
    return lease;
  }

  async function createLeaseRecord(runId) {
    const token = tokenFactory();
    assertRunId(token);
    return {
      schemaVersion: 2,
      processIdentity: validateProcessIdentity(
        await processIdentity(processId),
      ),
      ...(includeRunId ? { runId } : {}),
      token,
      pid: processId,
      hostname: hostName,
      acquiredAt: timestamp(),
    };
  }

  async function writeLeaseFile(filePath, record) {
    await publishExclusiveFile(filePath, `${JSON.stringify(record)}\n`, {
      onPublicationBoundary,
    });
  }

  async function createLeaseFile(runDirectory, runId) {
    const record = await createLeaseRecord(runId);
    await writeLeaseFile(join(runDirectory, leaseFilename), record);
    return createLeaseHandle(runDirectory, record);
  }

  async function removeOwnedMarker(runDirectory, runId, token) {
    const markerPath = join(runDirectory, reclaimingFilename);
    const marker = await readManagedLease(
      markerPath,
      runId,
      reclaimingLeaseDescription,
    );
    if (marker?.token === token) {
      await removeFile(markerPath);
    }
  }

  async function clearRecoverableMarker(runDirectory, runId) {
    const markerPath = join(runDirectory, reclaimingFilename);
    const marker = await readManagedLease(
      markerPath,
      runId,
      reclaimingLeaseDescription,
    );
    if (marker === null) {
      return null;
    }
    if (
      !(await leaseIsReclaimable(marker)) ||
      !(await canReclaim(marker, runId))
    ) {
      throw new RunStoreError(
        `${leaseSubject(runId, marker.runId)} lease recovery is active.`,
        { code: conflictCode },
      );
    }
    return mutate(marker, runDirectory, async () => {
      const current = await readManagedLease(markerPath, runId);
      if (current?.token !== marker.token) return null;
      if (
        !(await leaseIsReclaimable(current)) ||
        !(await canReclaim(current, runId))
      ) {
        throw new RunStoreError(
          `${leaseSubject(runId, current.runId)} lease recovery is active.`,
          { code: conflictCode },
        );
      }
      const lease = await readManagedLease(
        join(runDirectory, leaseFilename),
        runId,
      );
      if (
        lease !== null &&
        lease.runId !== current.runId &&
        !(await canReclaim(current, null))
      ) {
        throw new RunStoreError(
          `${leaseSubject(runId, current.runId)} is reserved for reconciliation.`,
          { code: conflictCode },
        );
      }
      // A crash can leave only the reclaiming record. Recheck the request and
      // publish replacement ownership before removing that last reservation.
      const recovered =
        lease === null ? await createLeaseFile(runDirectory, runId) : null;
      await removeOwnedMarker(runDirectory, runId, current.token);
      return recovered;
    });
  }

  async function acquire(runDirectory, runId) {
    const leasePath = join(runDirectory, leaseFilename);
    const markerPath = join(runDirectory, reclaimingFilename);

    for (let attempt = 0; attempt < 5; attempt += 1) {
      const recovered = await clearRecoverableMarker(runDirectory, runId);
      if (recovered !== null) return recovered;
      try {
        const acquired = await createLeaseFile(runDirectory, runId);
        const marker = await readManagedLease(markerPath, runId);
        if (marker !== null && !(await canReclaim(marker, runId))) {
          await acquired.release();
          throw new RunStoreError(
            `${leaseSubject(runId, marker.runId)} is reserved for reconciliation.`,
            { code: conflictCode },
          );
        }
        return acquired;
      } catch (cause) {
        if (cause?.code !== "EEXIST") {
          throw cause;
        }
      }

      const existingLease = await readManagedLease(leasePath, runId);
      if (existingLease === null) {
        continue;
      }
      if (
        !(await leaseIsReclaimable(existingLease)) ||
        !(await canReclaim(existingLease, runId))
      ) {
        throw new RunStoreError(
          `${leaseSubject(runId, existingLease.runId)} is already leased.`,
          { code: conflictCode },
        );
      }

      const reclaimingLease = await createLeaseRecord(runId);
      try {
        await writeLeaseFile(markerPath, reclaimingLease);
      } catch (cause) {
        if (cause?.code === "EEXIST") {
          continue;
        }
        throw cause;
      }

      try {
        const acquired = await mutate(existingLease, runDirectory, async () => {
          const currentLease = await readManagedLease(leasePath, runId);
          if (currentLease?.token !== existingLease.token) return null;
          if (
            !(await leaseIsReclaimable(currentLease)) ||
            !(await canReclaim(currentLease, runId))
          ) {
            throw new RunStoreError(
              `${leaseSubject(runId, currentLease.runId)} is already leased.`,
              { code: conflictCode },
            );
          }
          await removeFile(leasePath);
          try {
            return await createLeaseFile(runDirectory, runId);
          } catch (cause) {
            // Preserve the old reservation when replacement publication fails.
            try {
              await writeLeaseFile(leasePath, currentLease);
            } catch (restoreCause) {
              if (restoreCause?.code !== "EEXIST") throw restoreCause;
            }
            throw cause;
          }
        });
        if (acquired !== null) return acquired;
      } catch (cause) {
        if (cause?.code === "EEXIST") {
          const conflictingLease = await readManagedLease(leasePath, runId);
          throw new RunStoreError(
            `${leaseSubject(runId, conflictingLease?.runId)} is already leased.`,
            { cause, code: conflictCode },
          );
        }
        throw cause;
      } finally {
        const replacement = await readManagedLease(leasePath, runId);
        if (
          replacement?.runId === reclaimingLease.runId ||
          (await canReclaim(reclaimingLease, null))
        ) {
          await removeOwnedMarker(runDirectory, runId, reclaimingLease.token);
        }
      }
    }

    throw new RunStoreError(
      `${leaseSubject(runId)} lease could not be acquired.`,
      { code: conflictCode },
    );
  }

  async function owner(runDirectory, runId) {
    const lease = await readManagedLease(
      join(runDirectory, leaseFilename),
      runId,
    );
    if (lease === null) {
      const marker = await readManagedLease(
        join(runDirectory, reclaimingFilename),
        runId,
      );
      return marker !== null && !(await canReclaim(marker, null))
        ? marker.runId
        : null;
    }
    return lease !== null &&
      (!(await leaseIsReclaimable(lease)) || !(await canReclaim(lease, null)))
      ? lease.runId
      : null;
  }

  async function isLeased(runDirectory, runId) {
    return (await owner(runDirectory, runId)) !== null;
  }

  async function ownerIsLive(runDirectory, runId) {
    const lease = await readManagedLease(
      join(runDirectory, leaseFilename),
      runId,
    );
    return (
      lease !== null &&
      !["dead", "replaced"].includes(await inspectOwner(lease))
    );
  }

  async function assertLeaseFile(metadata) {
    const persistedLease = await readManagedLease(
      join(metadata.runDirectory, leaseFilename),
      metadata.record.runId,
    );
    if (persistedLease?.token !== metadata.record.token) {
      throw new RunStoreError(`${activeLeaseDescription} is no longer owned.`, {
        code: invalidLeaseCode,
      });
    }
  }

  async function runExclusive(lease, operation) {
    const metadata = activeLeases.get(lease);
    if (metadata === undefined || metadata.released) {
      throw new RunStoreError(`A current ${activeLeaseName} is required.`, {
        code: invalidLeaseCode,
      });
    }
    if (metadata.busy) {
      throw new RunStoreError(
        `${activeLeaseDescription} already has an active write.`,
        { code: "ERR_RUN_LEASE_BUSY" },
      );
    }

    metadata.busy = true;
    try {
      return await mutate(metadata.record, metadata.runDirectory, async () => {
        await assertLeaseFile(metadata);
        return operation(metadata);
      });
    } finally {
      metadata.busy = false;
    }
  }

  async function release(lease) {
    const metadata = activeLeases.get(lease);
    if (metadata === undefined || metadata.released) {
      return;
    }
    if (metadata.busy) {
      throw new RunStoreError(`Cannot release a busy ${activeLeaseName}.`, {
        code: "ERR_RUN_LEASE_BUSY",
      });
    }

    await mutate(metadata.record, metadata.runDirectory, async () => {
      await assertLeaseFile(metadata);
      await beforeRelease(metadata.record);
      await removeFile(join(metadata.runDirectory, leaseFilename));
      metadata.released = true;
    });
  }

  async function inspect(runDirectory, runId, { observe = false } = {}) {
    const record = await readManagedLease(
      join(runDirectory, leaseFilename),
      runId,
      leaseDescription,
      observe,
    );
    if (record === PENDING_PUBLICATION)
      return Object.freeze({ status: "unverifiable" });
    return record === null
      ? null
      : Object.freeze({ ...record, status: await inspectOwner(record) });
  }

  return Object.freeze({
    async holdCurrent(lease, operation) {
      const metadata = activeLeases.get(lease);
      if (metadata === undefined || metadata.released || metadata.busy)
        throw new RunStoreError(`A current ${activeLeaseName} is required.`, {
          code: invalidLeaseCode,
        });
      metadata.busy = true;
      try {
        const assertCurrent = () => assertLeaseFile(metadata);
        await assertCurrent();
        const result = await operation(metadata, assertCurrent);
        await assertCurrent();
        return result;
      } finally {
        metadata.busy = false;
      }
    },
    async withCurrentOwner(lease, operation) {
      const metadata = activeLeases.get(lease);
      if (metadata === undefined || metadata.released)
        throw new RunStoreError("A current execution owner is required.", {
          code: invalidLeaseCode,
        });
      const assertOwner = async () => {
        let source;
        try {
          source = await readStableText(
            join(metadata.runDirectory, leaseFilename),
            4096,
          );
        } catch (cause) {
          if (cause?.code !== "ENOENT") throw cause;
          throw new RunStoreError("Execution ownership changed.", {
            code: invalidLeaseCode,
          });
        }
        const persisted = parseLease(
          source,
          metadata.record.runId,
          leaseDescription,
          invalidLeaseCode,
          includeRunId,
        );
        if (
          JSON.stringify(persisted) !== JSON.stringify(metadata.record) ||
          (await inspectOwner(persisted)) !== "live"
        )
          throw new RunStoreError("Execution ownership changed.", {
            code: invalidLeaseCode,
          });
      };
      await assertOwner();
      return operation({ ...metadata, assertOwner });
    },
    acquire,
    inspect,
    // A different scope cannot reclaim this reservation. Only acquisition of
    // its exact key may reconcile process ownership and raced stop requests.
    async reservationOwner(runDirectory, runId) {
      const record =
        (await readManagedLease(join(runDirectory, leaseFilename), runId)) ??
        (await readManagedLease(join(runDirectory, reclaimingFilename), runId));
      return record?.runId ?? null;
    },
    isLeased,
    owner,
    ownerIsLive,
    runExclusive,
  });
}
