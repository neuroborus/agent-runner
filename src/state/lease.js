import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";

import {
  PENDING_PUBLICATION,
  preparePrivatePublication,
  publishExclusiveFile,
  readOptionalPublishedText,
  readStableFile,
  readStableText,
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
  withOwnerMutation = (_record, _directory, operation) => operation(),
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
  retryReleaseSync = false,
  timestamp,
  tokenFactory,
  wrap = (operation) => operation,
}) {
  const activeLeases = new WeakMap();
  const activeLeaseName =
    `${activeLeaseDescription[0].toLowerCase()}` +
    activeLeaseDescription.slice(1);

  const mutate = (record, directory, operation, options) =>
    withMutation(record, operation, directory, options);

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

  function createLeaseHandle(runDirectory, record, identity, binding) {
    let lease;
    lease = Object.freeze({
      runId: record.runId,
      release: wrap(() => release(lease)),
    });
    activeLeases.set(lease, {
      binding,
      busy: false,
      identity,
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

  const publicationPath = (directory) => join(directory, ".lease-publication");

  function publicationConflict(runId) {
    return new RunStoreError(
      `${leaseSubject(runId)} has an unconfirmed lease publication.`,
      { code: conflictCode },
    );
  }

  async function capturePublication(path, maxBytes, observe) {
    try {
      return await readStableFile(path, maxBytes, { observe });
    } catch (cause) {
      if (cause?.code === "ENOENT") return null;
      if (observe && cause?.code === "ERR_STATE_NAME_BUSY")
        return PENDING_PUBLICATION;
      throw cause;
    }
  }

  async function readReservation(directory, runId, storage, observe = false) {
    const captured = await capturePublication(
      publicationPath(directory),
      8192,
      observe,
    );
    if (captured === null || captured === PENDING_PUBLICATION) return captured;
    const { text: source, metadata: identity } = captured;
    const value = parseJson(
      source,
      "Lease publication reservation",
      invalidLeaseCode,
    );
    const invalid = () =>
      new RunStoreError("Invalid lease publication reservation.", {
        code: invalidLeaseCode,
      });
    if (
      value === null ||
      typeof value !== "object" ||
      Object.keys(value).sort().join() !==
        "binding,claim,prepared,previous,target" ||
      typeof value.prepared !== "string" ||
      !/^\d{1,20}:\d{1,39}:-?\d{1,24}$/u.test(value.prepared) ||
      value.target !== leaseFilename ||
      !isDeepStrictEqual(value.binding, await storage.binding(directory))
    )
      throw invalid();
    const parseRecord = (record) =>
      parseLease(
        JSON.stringify(record),
        expectedRunId(runId),
        leaseDescription,
        invalidLeaseCode,
        includeRunId,
      );
    if (value.previous !== null) parseRecord(value.previous);
    return {
      source,
      identity,
      prepared: value.prepared,
      claim: parseRecord(value.claim),
    };
  }

  async function readPrivateLease(path, runId, description, observe = false) {
    const captured = await capturePublication(path, 4096, observe);
    if (captured === null || captured === PENDING_PUBLICATION) return captured;
    return {
      source: captured.text,
      identity: captured.metadata,
      record: parseLease(
        captured.text,
        expectedRunId(runId),
        description,
        invalidLeaseCode,
        includeRunId,
      ),
    };
  }

  function samePublication(storage, previous, current) {
    if (previous === null || current === null) return previous === current;
    return (
      previous.source === current.source &&
      storage.identityKey(previous.identity) ===
        storage.identityKey(current.identity)
    );
  }

  async function inspectPrivate(directory, runId, storage) {
    const leasePath = join(directory, leaseFilename);
    const inspectRecord = (path, description) =>
      readPrivateLease(path, runId, description, true);

    for (let attempt = 0; attempt < 5; attempt++) {
      const first = await readReservation(directory, runId, storage, true);
      if (first === PENDING_PUBLICATION) continue;
      if (first !== null)
        return { status: "unverifiable", reservationRunId: first.claim.runId };

      const record = await inspectRecord(leasePath, leaseDescription);
      if (record === PENDING_PUBLICATION) continue;
      const status = record === null ? null : await inspectOwner(record.record);
      const current = await inspectRecord(leasePath, leaseDescription);
      const last = await readReservation(directory, runId, storage, true);
      if (last === PENDING_PUBLICATION) continue;
      if (last !== null)
        return { status: "unverifiable", reservationRunId: last.claim.runId };

      if (
        current === PENDING_PUBLICATION ||
        !samePublication(storage, record, current)
      )
        continue;
      if (record !== null) return { ...record.record, status };
      const legacy = await inspectRecord(
        join(directory, reclaimingFilename),
        reclaimingLeaseDescription,
      );
      if (legacy === PENDING_PUBLICATION) continue;
      return legacy === null
        ? null
        : { status: "unverifiable", reservationRunId: legacy.record.runId };
    }
    return { status: "unverifiable" };
  }

  function privateReservationOwner(owner) {
    const runId = owner.runId ?? owner.reservationRunId;
    if (runId === undefined)
      throw new RunStoreError("Lease ownership changed during inspection.", {
        code: invalidLeaseCode,
      });
    return runId;
  }

  async function acquirePrivate(directory, runId, storage, onPrivateAcquired) {
    const claim = await createLeaseRecord(runId);
    if ((await inspectOwner(claim)) !== "live")
      throw new RunStoreError("Lease claimant identity cannot be verified.", {
        code: invalidLeaseCode,
      });
    const leasePath = join(directory, leaseFilename);
    const path = publicationPath(directory);
    const content = `${JSON.stringify(claim)}\n`;
    async function withPublicationWitness(
      file,
      maxBytes,
      expected,
      operation,
      writable,
    ) {
      try {
        return await withHeldRecord(
          storage,
          file,
          maxBytes,
          { text: expected.source, metadata: expected.identity },
          operation,
          { writable },
        );
      } catch (cause) {
        if (cause?.code === "ENOENT") throw publicationConflict(runId);
        throw cause;
      }
    }

    async function retirePublication(file, expected, witness) {
      await storage.changeName(file, undefined, expected.identity, {
        expectedText: expected.source,
        witnesses: [witness],
      });
      await storage.syncDirectory(directory);
      await witness.stat();
    }

    async function retireReservation(
      reservation,
      lease,
      { syncLease = false, onRetired } = {},
    ) {
      await withPublicationWitness(
        leasePath,
        4096,
        lease,
        async (handle) => {
          if (syncLease) {
            await handle.sync();
            await storage.syncDirectory(directory);
          }
          await retirePublication(path, reservation, handle);
          onRetired?.();
        },
        syncLease,
      );
    }

    let prepared;
    try {
      const reservation = await mutate(claim, directory, async () => {
        const current = await readReservation(directory, runId, storage);
        const previous = await readPrivateLease(
          leasePath,
          runId,
          leaseDescription,
        );
        if (current !== null) {
          // Publisher exit permits reconciliation only of the originally
          // prepared file. Missing publication leaves the reservation intact.
          if (
            previous === null ||
            !isDeepStrictEqual(current.claim, previous.record) ||
            !(await leaseIsReclaimable(current.claim)) ||
            storage.identityKey(previous.identity) !== current.prepared ||
            previous.source !== `${JSON.stringify(current.claim)}\n`
          )
            throw publicationConflict(runId);
          await retireReservation(current, previous, { syncLease: true });
        }

        const legacyBarrier = await readManagedLease(
          join(directory, reclaimingFilename),
          runId,
        );
        if (legacyBarrier !== null) throw publicationConflict(runId);

        const canReplace = async (lease) =>
          lease === null ||
          ((await leaseIsReclaimable(lease)) &&
            (await canReclaim(lease, runId)));

        const prior = previous?.record ?? null;
        const reserve = async () => {
          if (!(await canReplace(prior))) {
            throw new RunStoreError(
              `${leaseSubject(runId, prior.runId)} is already leased.`,
              { code: conflictCode },
            );
          }

          await storage.syncAncestry(directory);
          prepared = await preparePrivatePublication(
            leasePath,
            content,
            storage,
            {
              atomicIdentity: true,
            },
          );
          if (
            !(await canReplace(prior)) ||
            !samePublication(
              storage,
              previous,
              await readPrivateLease(leasePath, runId, leaseDescription),
            )
          )
            throw publicationConflict(runId);

          const binding = await storage.binding(directory);
          const source = `${JSON.stringify({
            binding,
            target: leaseFilename,
            claim,
            prepared: prepared.binding,
            previous: prior,
          })}\n`;
          const identity = await publishExclusiveFile(path, source, {
            atomicIdentity: true,
          });
          const published = { source, identity, binding };
          if (previous !== null)
            await withPublicationWitness(
              path,
              8192,
              published,
              async (handle) => {
                if (!(await canReplace(prior)))
                  throw publicationConflict(runId);
                await retirePublication(leasePath, previous, handle);
              },
            );
          return published;
        };
        return prior === null
          ? reserve()
          : withOwnerMutation(prior, directory, reserve);
      });

      await onPublicationBoundary?.({ filePath: leasePath, phase: "reserved" });
      await prepared.publish({
        onPublicationBoundary,
        withPublication: (publish) =>
          withPublicationWitness(path, 8192, reservation, (handle) =>
            publish([handle]),
          ),
      });
      let lease;
      await mutate(claim, directory, () =>
        retireReservation(
          reservation,
          { source: content, identity: prepared.identity },
          {
            onRetired() {
              lease = createLeaseHandle(
                directory,
                claim,
                prepared.identity,
                reservation.binding,
              );
              // The caller can retain this exact lease for cleanup if pin
              // close or mutation custody retirement subsequently fails.
              onPrivateAcquired?.(lease);
            },
          },
        ),
      );
      return lease;
    } catch (cause) {
      if (prepared === undefined) throw cause;
      await withStorageCleanup(
        storage,
        () => Promise.reject(cause),
        prepared.discard,
      );
    }
  }

  async function acquire(runDirectory, runId, onPrivateAcquired) {
    const storage = await privateStorageFor(runDirectory);
    if (storage !== null)
      return acquirePrivate(runDirectory, runId, storage, onPrivateAcquired);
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
    const storage = await privateStorageFor(runDirectory);
    if (storage !== null) {
      const result = await inspectPrivate(runDirectory, runId, storage);
      if (result === null) return null;
      if (result.status === "unverifiable")
        return privateReservationOwner(result);
      return !["dead", "replaced"].includes(result.status) ||
        !(await canReclaim(result, null))
        ? result.runId
        : null;
    }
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
    const storage = await privateStorageFor(runDirectory);
    if (storage !== null) {
      const owner = await inspectPrivate(runDirectory, runId, storage);
      return owner !== null && !["dead", "replaced"].includes(owner.status);
    }
    const lease = await readManagedLease(
      join(runDirectory, leaseFilename),
      runId,
    );
    return (
      lease !== null &&
      !["dead", "replaced"].includes(await inspectOwner(lease))
    );
  }

  async function assertLeaseBinding(metadata) {
    const storage = await privateStorageFor(metadata.runDirectory);
    if (
      storage === null ||
      !isDeepStrictEqual(
        metadata.binding,
        await storage.binding(metadata.runDirectory),
      )
    ) {
      throw new RunStoreError("Execution lease directory binding changed.", {
        code: invalidLeaseCode,
      });
    }
    return storage;
  }

  async function assertLeaseFile(metadata) {
    if (metadata.binding !== undefined) await assertLeaseBinding(metadata);
    const path = join(metadata.runDirectory, leaseFilename);
    const storage = await privateStorageFor(metadata.runDirectory);
    if (storage !== null) {
      const current = await readPrivateLease(
        path,
        metadata.record.runId,
        leaseDescription,
      );
      if (
        current !== null &&
        samePublication(
          storage,
          {
            identity: metadata.identity,
            source: `${JSON.stringify(metadata.record)}\n`,
          },
          current,
        )
      )
        return current;
      throw new RunStoreError(`${activeLeaseDescription} is no longer owned.`, {
        code: invalidLeaseCode,
      });
    }
    const persistedLease = await readManagedLease(path, metadata.record.runId);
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
      if (metadata.binding !== undefined) await assertLeaseBinding(metadata);
      return await mutate(metadata.record, metadata.runDirectory, () =>
        withActiveLease(metadata, () => operation(metadata)),
      );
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

    const directory = metadata.runDirectory;
    const storage =
      metadata.binding === undefined
        ? null
        : await assertLeaseBinding(metadata);
    if (metadata.releaseSyncPending) {
      // The removal was acknowledged. Confirm durability on the original
      // directory without acquiring custody or inspecting a successor lease.
      await storage.syncDirectory(directory);
      metadata.released = true;
      return;
    }

    await mutate(
      metadata.record,
      directory,
      () =>
        withOwnerMutation(metadata.record, directory, async () => {
          const current = await assertLeaseFile(metadata);
          await beforeRelease(metadata.record);
          const path = join(directory, leaseFilename);
          if (retryReleaseSync && storage !== null) {
            await storage.changeName(path, undefined, metadata.identity, {
              expectedText: current.source,
            });
            metadata.releaseSyncPending = true;
            await storage.syncDirectory(directory);
          } else {
            await removeFile(path, metadata.identity, current?.source);
          }
          metadata.released = true;
        }),
      { release: true },
    );
  }

  async function withActiveLease(metadata, operation) {
    const current = await assertLeaseFile(metadata);
    if (current === undefined) return operation();
    const path = join(metadata.runDirectory, leaseFilename);
    return withHeldRecord(
      await privateStorageFor(path),
      path,
      4096,
      { text: current.source, metadata: current.identity },
      operation,
    );
  }

  async function inspect(runDirectory, runId, { observe = false } = {}) {
    const storage = await privateStorageFor(runDirectory);
    if (storage !== null) {
      const owner = await inspectPrivate(runDirectory, runId, storage);
      if (owner === null) return null;
      return Object.freeze(
        Object.hasOwn(owner, "reservationRunId")
          ? { status: "unverifiable" }
          : owner,
      );
    }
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
        return await withActiveLease(metadata, async () => {
          const result = await operation(metadata, assertCurrent);
          await assertCurrent();
          return result;
        });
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
        if (metadata.binding !== undefined) {
          const current = await assertLeaseFile(metadata);
          if ((await inspectOwner(current.record)) === "live") return;
          throw new RunStoreError("Execution ownership changed.", {
            code: invalidLeaseCode,
          });
        }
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
      if (metadata.binding === undefined) {
        await assertOwner();
        return operation({ ...metadata, assertOwner });
      }
      return withActiveLease(metadata, async () => {
        await assertOwner();
        return operation({ ...metadata, assertOwner });
      });
    },
    acquire,
    inspect,
    // A different scope cannot reclaim this reservation. Only acquisition of
    // its exact key may reconcile process ownership and raced stop requests.
    async reservationOwner(runDirectory, runId) {
      const storage = await privateStorageFor(runDirectory);
      if (storage !== null) {
        const owner = await inspectPrivate(runDirectory, runId, storage);
        return owner === null ? null : privateReservationOwner(owner);
      }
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
