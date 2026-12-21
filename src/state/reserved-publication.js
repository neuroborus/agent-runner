import { createHash } from "node:crypto";
import { basename, join } from "node:path";
import { isDeepStrictEqual } from "node:util";

import { isOrdinaryTool, isRuntimeTool } from "./action-tools.js";
import {
  isPublicationTemporaryName,
  openHeldRecord,
  preparePrivatePublication,
  readStableFile,
} from "./files.js";
import { withStorageCleanup } from "./private-storage.js";
import {
  MAX_RESERVATION_BYTES,
  RECORD_PUBLICATION_NAME as RESERVATION,
} from "./record-publication-contract.js";
import { RunStoreError } from "./validation.js";

// One compact record per directory is published through an exact
// `.record-publication` reservation. Every read, pin, preparation and name
// change uses the single private driver supplied by the caller, who holds the
// directory's mutation lock throughout.
//
// Entry into `storage.changeName` is the effect boundary: a resolved call is
// an acknowledged effect, while a refusal or lost reply leaves the effect
// uncertain until it is checked under the held lock.

const MAX_OBSERVATIONS = 5;
const RESERVATION_FIELDS = [
  "binding",
  "directory",
  "predecessor",
  "schemaVersion",
  "successor",
  "target",
  "temporary",
];
const HASH = /^[a-f0-9]{64}$/u;
const UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const IDENTITY = /^\d{1,20}:\d{1,39}:-?\d{1,24}$/u;
const hash = (value) => typeof value === "string" && HASH.test(value);
// The closed caller-binding schema: an action binding, or a projection
// binding that extends it with its operation, revision and intent digest.
const BINDING_SCHEMA = {
  keyHash: hash,
  argumentsHash: hash,
  id: (value) => typeof value === "string" && UUID.test(value),
  fromRevision: (value) => Number.isSafeInteger(value) && value >= 0,
  intentDigest: hash,
};
const ACTION_BINDING = ["argumentsHash", "keyHash", "tool"];
const PROJECTION_BINDING = [
  "argumentsHash",
  "fromRevision",
  "id",
  "intentDigest",
  "keyHash",
  "tool",
];
const BUSY = Symbol("busy reserved publication");
const PENDING = Object.freeze({ status: "pending" });

function failure(message, cause, code = "ERR_UNSAFE_STATE_FILE") {
  return new RunStoreError(message, { cause, code });
}

function unconfirmed(cause) {
  return failure(
    "Reserved record publication could not be confirmed.",
    cause,
    "ERR_STATE_SYNC_UNCONFIRMED",
  );
}

function tooLarge(message) {
  return failure(message, undefined, "ERR_STATE_FILE_TOO_LARGE");
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// Compares the exact key set, so no key can stand in for several fields.
function hasFields(value, fields) {
  return isDeepStrictEqual(Object.keys(value).sort(), fields);
}

function digest(text) {
  return createHash("sha256").update(text).digest("hex");
}

function validProof(value) {
  return (
    isObject(value) &&
    hasFields(value, ["binding", "digest", "size"]) &&
    typeof value.binding === "string" &&
    IDENTITY.test(value.binding) &&
    Number.isSafeInteger(value.size) &&
    value.size >= 0 &&
    hash(value.digest)
  );
}

function validateBinding(binding, allowOrdinaryTools) {
  const action = isObject(binding) && hasFields(binding, ACTION_BINDING);
  if (
    !isObject(binding) ||
    (!action && !hasFields(binding, PROJECTION_BINDING)) ||
    (!isRuntimeTool(binding.tool) &&
      !(action && allowOrdinaryTools && isOrdinaryTool(binding.tool))) ||
    Object.entries(binding).some(
      ([key, value]) => key !== "tool" && !BINDING_SCHEMA[key](value),
    )
  )
    throw failure("Reserved publication binding is invalid.");
  return binding;
}

function proofOf(storage, capture) {
  return {
    binding: storage.identityKey(capture.metadata),
    size: Buffer.byteLength(capture.text),
    digest: digest(capture.text),
  };
}

function matches(storage, capture, proof) {
  return (
    capture !== null &&
    proof !== null &&
    isDeepStrictEqual(proofOf(storage, capture), proof)
  );
}

async function capture(storage, path, maxBytes, observe = false) {
  try {
    return await readStableFile(path, maxBytes, { storage, observe });
  } catch (cause) {
    if (cause?.code === "ENOENT") return null;
    if (observe && cause?.code === "ERR_STATE_NAME_BUSY") return BUSY;
    throw cause;
  }
}

// A writable pin shares only reads, so no second writable pin can open on
// the same name. Its close settles once.
async function openPin(storage, path, maxBytes, expected) {
  const handle = await openHeldRecord(storage, path, maxBytes, expected, {
    writable: true,
  });
  let closing;
  return { handle, close: () => (closing ??= handle.close()) };
}

// A depended-on record is durable only after a sync of its reopened pin.
async function syncPin(storage, directory, pin) {
  await pin.handle.sync();
  await storage.syncDirectory(directory);
}

// Closes a pin after its operation; a rejected close never replaces the
// operation's failure.
function holding(storage, pin, operation) {
  return withStorageCleanup(storage, operation, () => pin.close());
}

// Authorized only after proof of no effect. Each established preparation is
// discarded independently, and the failure that triggered the discard wins.
async function discardThenThrow(preparations, cause) {
  await Promise.allSettled(preparations.map((prepared) => prepared.discard()));
  throw cause;
}

// Single use: later calls return the first outcome without a request.
// `retire.phase` classifies a failure: "pending" retains the reservation,
// "entered" is unconfirmed and settled from observation, and "retired" is a
// verified retirement. The reservation is never recreated.
function retirement(storage, directory, reservation, reservationPin, witness) {
  let settled;
  const retire = () => {
    settled ??= (async () => {
      await reservationPin.close();
      retire.phase = "entered";
      try {
        await storage.changeName(
          join(directory, RESERVATION),
          undefined,
          reservation.metadata,
          {
            expectedText: reservation.text,
            ...(witness === undefined ? {} : { witnesses: [witness.handle] }),
          },
        );
        await storage.syncDirectory(directory);
      } catch (cause) {
        throw unconfirmed(cause);
      }
      retire.phase = "retired";
    })();
    return settled;
  };
  retire.phase = "pending";
  return retire;
}

// The same-directory successor pin is the only native witness. Its dependent
// may hold its own verified records until `retire()` returns.
async function settlePublished(
  storage,
  { directory, targetPath, maxBytes },
  reservationPin,
  reservation,
  successor,
  proof,
  dependent,
) {
  const pin = await openPin(storage, targetPath, maxBytes, successor);
  await holding(storage, pin, async () => {
    await syncPin(storage, directory, pin);
    const retire = retirement(
      storage,
      directory,
      reservation,
      reservationPin,
      pin,
    );
    await dependent({ metadata: successor.metadata, proof, retire });
    // Without a call from the dependent, this is the only attempt; after
    // one, it surfaces that attempt's outcome.
    await retire();
  });
}

// Rollback owns one reservation pin and is authorized by the exact
// predecessor, durable on its reopened pin, or by the expected absence. The
// recorded successor temporary stays an inert name that is never adopted.
async function rollback(
  storage,
  { directory, targetPath, maxBytes },
  reservation,
  predecessor,
  heldPin,
  current,
  tracker = {},
) {
  const pin =
    heldPin ??
    (await openPin(
      storage,
      join(directory, RESERVATION),
      MAX_RESERVATION_BYTES,
      reservation,
    ));
  // An unsafe target refuses, whether its read, its proof or its held
  // verification finds it.
  const refusing = async (operation) => {
    try {
      return await operation();
    } catch (cause) {
      if (cause?.code === "ERR_UNSAFE_STATE_FILE") tracker.refusal = cause;
      throw cause;
    }
  };
  return holding(storage, pin, async () => {
    const target =
      current === undefined
        ? await refusing(() => capture(storage, targetPath, maxBytes))
        : current;
    if (
      predecessor === null
        ? target !== null
        : !matches(storage, target, predecessor)
    )
      throw (tracker.refusal = failure(
        "Reserved publication target is not its predecessor.",
      ));
    if (target === null) {
      tracker.retire = retirement(storage, directory, reservation, pin);
      await tracker.retire();
      return null;
    }
    const witness = await refusing(() =>
      openPin(storage, targetPath, maxBytes, target),
    );
    await holding(storage, witness, async () => {
      await syncPin(storage, directory, witness);
      tracker.retire = retirement(
        storage,
        directory,
        reservation,
        pin,
        witness,
      );
      await tracker.retire();
    });
    return target;
  });
}

async function temporaryHolds(storage, directory, prepared) {
  try {
    const identity = await storage.fileIdentity(
      join(directory, prepared.temporary),
    );
    return storage.identityKey(identity) === prepared.binding;
  } catch {
    return false;
  }
}

async function parseReservation(
  storage,
  directory,
  target,
  text,
  allowOrdinaryTools,
) {
  let value;
  try {
    value = JSON.parse(text);
  } catch (cause) {
    throw failure("Record publication reservation is invalid.", cause);
  }
  if (
    !isObject(value) ||
    !hasFields(value, RESERVATION_FIELDS) ||
    value.schemaVersion !== 1 ||
    value.target !== target ||
    typeof value.temporary !== "string" ||
    !isPublicationTemporaryName(join(directory, target), value.temporary) ||
    !validProof(value.successor) ||
    (value.predecessor !== null && !validProof(value.predecessor)) ||
    !isDeepStrictEqual(value.directory, await storage.binding(directory))
  )
    throw failure("Record publication reservation is invalid.");
  validateBinding(value.binding, allowOrdinaryTools);
  return value;
}

function paths(directory, target, maxBytes) {
  if (
    typeof target !== "string" ||
    ["", ".", "..", RESERVATION].includes(target) ||
    basename(target) !== target
  )
    throw failure("Reserved publication target is invalid.");
  return { directory, targetPath: join(directory, target), maxBytes };
}

// Callers fully validate `text` and publish only under their held lock.
export async function publishReserved({
  storage,
  directory,
  target,
  binding,
  text,
  predecessor,
  maxBytes,
  allowOrdinaryTools = false,
  dependent = async () => {},
}) {
  const scope = paths(directory, target, maxBytes);
  // The validated snapshot is the binding that is recorded.
  const recorded = validateBinding(
    isObject(binding) ? { ...binding } : binding,
    allowOrdinaryTools,
  );
  if (Buffer.byteLength(text) > maxBytes)
    throw tooLarge("Reserved record exceeds its bound.");
  const reservationPath = join(directory, RESERVATION);
  const predecessorProof =
    predecessor === null ? null : proofOf(storage, predecessor);
  const directoryBinding = await storage.binding(directory);
  const successor = await preparePrivatePublication(
    scope.targetPath,
    text,
    storage,
  );
  const proof = { binding: successor.binding, ...successor.proof };
  const reservationText = `${JSON.stringify({
    schemaVersion: 1,
    directory: directoryBinding,
    target,
    binding: recorded,
    temporary: successor.temporary,
    successor: proof,
    predecessor: predecessorProof,
  })}\n`;
  // The bound keeps digest-only guarded removal of the reservation valid.
  if (Buffer.byteLength(reservationText) > MAX_RESERVATION_BYTES)
    await discardThenThrow(
      [successor],
      tooLarge("Record publication reservation exceeds its bound."),
    );

  let prepared;
  let entered = false;
  let renamed = false;
  let pin;
  try {
    prepared = await preparePrivatePublication(
      reservationPath,
      reservationText,
      storage,
    );
    await prepared.publish({
      onPublicationBoundary: async ({ phase }) => {
        if (phase === "prepared") entered = true;
      },
      onRenamed: () => {
        renamed = true;
      },
    });
    pin = await openPin(storage, reservationPath, MAX_RESERVATION_BYTES, {
      text: reservationText,
      metadata: prepared.identity,
    });
    await syncPin(storage, directory, pin);
  } catch (cause) {
    if (!entered)
      await discardThenThrow(
        prepared === undefined ? [successor] : [successor, prepared],
        cause,
      );
    await settleReservation(
      storage,
      scope,
      { text: reservationText, metadata: prepared.identity },
      predecessorProof,
      { prepared, successor, pin, renamed },
      cause,
    );
  }

  // From here the reservation is durable. A failure before retirement is
  // entered retains it for reconciliation; nothing is discarded or removed.
  return holding(storage, pin, async () => {
    await successor.publish({
      withPublication: (publish) => publish([pin.handle]),
      ...(predecessorProof === null
        ? {}
        : {
            previous: predecessor.metadata,
            expectedProof: {
              size: predecessorProof.size,
              digest: predecessorProof.digest,
            },
          }),
    });
    const published = { text, metadata: successor.identity };
    await settlePublished(
      storage,
      scope,
      pin,
      { text: reservationText, metadata: prepared.identity },
      published,
      proof,
      dependent,
    );
    return { ...published, proof: { ...successor.proof } };
  });
}

// The reservation might be visible. Nothing is discarded until the exact
// reservation is settled under the caller's held lock. Always throws.
async function settleReservation(
  storage,
  scope,
  reservation,
  predecessor,
  { prepared, successor, pin, renamed },
  cause,
) {
  let held = pin;
  if (held === undefined) {
    try {
      held = await openPin(
        storage,
        join(scope.directory, RESERVATION),
        MAX_RESERVATION_BYTES,
        reservation,
      );
    } catch (observation) {
      // An acknowledged rename can never be undone by a later observation.
      if (
        !renamed &&
        observation?.code === "ENOENT" &&
        (await temporaryHolds(storage, scope.directory, prepared))
      )
        await discardThenThrow([successor, prepared], cause);
      throw unconfirmed(cause);
    }
  }
  const tracker = {};
  try {
    await rollback(
      storage,
      scope,
      reservation,
      predecessor,
      held,
      undefined,
      tracker,
    );
  } catch (rollbackCause) {
    // An unexpected target refuses. Once removal was entered, the rollback's
    // own outcome stands: unconfirmed, or a cleanup failure after a verified
    // retirement. A pending failure retains the reservation and the
    // original publication failure.
    if (
      rollbackCause === tracker.refusal ||
      ["entered", "retired"].includes(tracker.retire?.phase)
    )
      throw rollbackCause;
  }
  throw cause;
}

// Both hooks run before any effect. `expectBinding` accepts the recorded
// caller binding, including for an expected absence; `expectRecord` accepts
// the exact successor or predecessor bytes that matched the reservation.
export async function reconcileReserved({
  storage,
  directory,
  target,
  maxBytes,
  expectBinding,
  expectRecord,
  allowOrdinaryTools = false,
  retainUnpublished = false,
  dependent = async () => {},
}) {
  if (typeof expectBinding !== "function" || typeof expectRecord !== "function")
    throw new TypeError(
      "Reserved reconciliation requires its binding and record checks.",
    );
  const scope = paths(directory, target, maxBytes);
  const reservationPath = join(directory, RESERVATION);
  const found = await capture(storage, reservationPath, MAX_RESERVATION_BYTES);
  if (found === null)
    return {
      status: "none",
      capture: await capture(storage, scope.targetPath, maxBytes),
    };
  const pin = await openPin(
    storage,
    reservationPath,
    MAX_RESERVATION_BYTES,
    found,
  );
  return holding(storage, pin, async () => {
    const record = await parseReservation(
      storage,
      directory,
      target,
      found.text,
      allowOrdinaryTools,
    );
    await expectBinding(record.binding);
    const current = await capture(storage, scope.targetPath, maxBytes);
    if (matches(storage, current, record.successor)) {
      await expectRecord(current.text, "successor");
      await settlePublished(
        storage,
        scope,
        pin,
        found,
        current,
        record.successor,
        dependent,
      );
      return { status: "published", capture: current, proof: record.successor };
    }
    if (
      current === null
        ? record.predecessor !== null
        : !matches(storage, current, record.predecessor)
    )
      throw failure(
        "Reserved publication target is neither its successor nor its predecessor.",
      );
    if (current !== null) await expectRecord(current.text, "predecessor");
    if (current === null && retainUnpublished)
      return { status: "pending", capture: null };
    await rollback(storage, scope, found, record.predecessor, pin, current);
    return { status: "unpublished", capture: current };
  });
}

// Bounded and effect-free. A reservation seen in either check is pending.
export async function observeReserved({
  storage,
  directory,
  target,
  maxBytes,
  inspectBinding = false,
  allowOrdinaryTools = false,
}) {
  const scope = paths(directory, target, maxBytes);
  const reservationPath = join(directory, RESERVATION);
  const observe = (path, bound) => capture(storage, path, bound, true);
  async function pending(found) {
    if (!inspectBinding) return PENDING;
    const { binding } = await parseReservation(
      storage,
      directory,
      target,
      found.text,
      allowOrdinaryTools,
    );
    return Object.freeze({
      status: "pending",
      binding: Object.freeze(binding),
    });
  }
  for (let attempt = 0; attempt < MAX_OBSERVATIONS; attempt += 1) {
    const first = await observe(reservationPath, MAX_RESERVATION_BYTES);
    if (first === BUSY) continue;
    if (first !== null) return pending(first);
    const current = await observe(scope.targetPath, maxBytes);
    if (current === BUSY) continue;
    const last = await observe(reservationPath, MAX_RESERVATION_BYTES);
    if (last === BUSY) continue;
    if (last !== null) return pending(last);
    return Object.freeze({ status: "settled", capture: current });
  }
  return PENDING;
}
