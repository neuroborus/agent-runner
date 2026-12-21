// Private Windows filesystem anchor client over the filesystem host. An anchor
// holds one NTFS handle for every component from the drive root, so a held
// name cannot be deleted or renamed away, and it reports identities that
// `verify()` can rebind to their names. Workspace accesses it through Platform.
import { createHash } from "node:crypto";

import {
  anchorError,
  LISTING_LIMIT,
  READ_CHUNK,
  RECHECK_BATCH,
  startWindowsFilesystemHost,
  VERIFY_BATCH_MS,
} from "./filesystem-host.js";
import { windowsProcessIdentity } from "./process-facts/index.js";
import { STATE_CHAIN_SLICE } from "./state-filesystem-host.js";
import {
  assertStockTimestampRetirement,
  verifyStockTimestamps,
} from "./query-stock-timestamps.js";

import {
  PACKAGE_BIND_SLICE,
  PACKAGE_LIST_SLICE,
  PACKAGE_SLICE_MS,
} from "./query-packages.js";

const RESERVED_DEVICE =
  /^(?:CON|PRN|AUX|NUL|COM[1-9\u00b9\u00b2\u00b3]|LPT[1-9\u00b9\u00b2\u00b3])$/iu;
const FORBIDDEN = /[\\/:*?"<>|\u0000-\u001f]/u;
const DRIVE_PATH = /^([A-Za-z]):\\(.*)$/su;
const LARGE_INTEGER = /^(?:0|[1-9][0-9]{0,18})$/u;
const DWORD = /^(?:0|[1-9][0-9]{0,9})$/u;
const MAX_LARGE_INTEGER = "9223372036854775807";
const MAX_DWORD = "4294967295";
const FILETIME_UNIX_EPOCH = 116_444_736_000_000_000n;
// A held chain member's volume, file ID and creation time.
const CHAIN_IDENTITY = /^[0-9a-f]{16}:[0-9a-f]{32}:(0|[1-9][0-9]{0,18})$/u;
const OBSERVATION_FIELDS = Object.freeze([
  "kind",
  "volume",
  "fileId",
  "links",
  "size",
  "creationTime",
  "lastWriteTime",
  "changeTime",
  "attributes",
]);
const KINDS = new Set(["directory", "file", "reparse"]);
const PROVIDER_IMAGE_REFUSALS = Object.freeze([
  "busy",
  "changed",
  "aliased",
  "untrusted",
]);
const OPEN_REFUSALS = Object.freeze([
  "missing",
  "kind",
  "reparse-point",
  "alias",
  "volume",
  "file-system",
  "denied",
]);
const STATE_REFUSALS = Object.freeze([
  ...OPEN_REFUSALS,
  "changed",
  "exists",
  "sharing",
  "retiring",
  "flush",
]);
// Test-only faults scoped to one file anchor.
const TEST_FAULTS = new Set([
  "share-delete",
  "rebound-name",
  "verify-bytes",
  "verify-growth",
]);

// One path component, under the grammar the host's Assert-Component shares.
function isComponent(value) {
  return (
    typeof value === "string" &&
    value.length >= 1 &&
    value.length <= 255 &&
    value !== "." &&
    value !== ".." &&
    !FORBIDDEN.test(value) &&
    !/[. ]$/u.test(value) &&
    !RESERVED_DEVICE.test(value.split(".")[0].replace(/ +$/u, ""))
  );
}

export function assertComponent(value) {
  if (!isComponent(value)) throw anchorError("path");
}

// A drive-rooted `X:\` path with `\` separators; the drive is sent uppercase.
export function parseAnchorPath(path) {
  const match = typeof path === "string" ? DRIVE_PATH.exec(path) : null;
  if (match === null) throw anchorError("path");
  const components = match[2] === "" ? [] : match[2].split("\\");
  for (const component of components) assertComponent(component);
  return { drive: match[1].toUpperCase(), components };
}

// The host's Join-Component, so a recorded path equals the final path that
// its open proved.
const joinComponent = (path, name) =>
  path.endsWith("\\") ? `${path}${name}` : `${path}\\${name}`;

const decimal = (value, pattern, max) =>
  typeof value === "string" &&
  pattern.test(value) &&
  (value.length < max.length || value <= max);
const hex = (value, digits) =>
  typeof value === "string" &&
  value.length === digits &&
  /^[0-9a-f]+$/u.test(value);
const nanoseconds = (filetime) =>
  (BigInt(filetime) - FILETIME_UNIX_EPOCH) * 100n;

// Checks every pattern and range before any BigInt conversion and returns a
// frozen BigIntStats-shaped view.
export function decodeObservation(value) {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== OBSERVATION_FIELDS.length ||
    !OBSERVATION_FIELDS.every((field) => Object.hasOwn(value, field)) ||
    !KINDS.has(value.kind) ||
    !hex(value.volume, 16) ||
    !hex(value.fileId, 32) ||
    !decimal(value.links, DWORD, MAX_DWORD) ||
    !["size", "creationTime", "lastWriteTime", "changeTime"].every((field) =>
      decimal(value[field], LARGE_INTEGER, MAX_LARGE_INTEGER),
    ) ||
    !Number.isInteger(value.attributes) ||
    value.attributes < 0 ||
    value.attributes > 0xffff_ffff
  )
    throw anchorError("protocol");
  const { kind } = value;
  return Object.freeze({
    dev: BigInt(`0x${value.volume}`),
    ino: BigInt(`0x${value.fileId}`),
    mode: BigInt(value.attributes),
    nlink: BigInt(value.links),
    size: BigInt(value.size),
    birthtimeNs: nanoseconds(value.creationTime),
    mtimeNs: nanoseconds(value.lastWriteTime),
    ctimeNs: nanoseconds(value.changeTime),
    isDirectory: () => kind === "directory",
    isFile: () => kind === "file",
    isReparsePoint: () => kind === "reparse",
  });
}

function decodeListingEntry(entry) {
  if (
    entry === null ||
    typeof entry !== "object" ||
    Array.isArray(entry) ||
    Object.keys(entry).length !== 4 ||
    !Object.hasOwn(entry, "name") ||
    !Object.hasOwn(entry, "kind") ||
    !Object.hasOwn(entry, "fileId") ||
    !Object.hasOwn(entry, "shortName") ||
    (entry.shortName !== null &&
      (typeof entry.shortName !== "string" ||
        entry.shortName.length < 1 ||
        entry.shortName.length > 12)) ||
    typeof entry.name !== "string" ||
    entry.name.length < 1 ||
    entry.name.length > 255 ||
    entry.name === "." ||
    entry.name === ".." ||
    !KINDS.has(entry.kind) ||
    !hex(entry.fileId, 32)
  )
    throw anchorError("protocol");
  const { name, shortName, kind, fileId } = entry;
  return Object.freeze({
    name,
    shortName,
    admissible: isComponent(name),
    kind,
    ino: BigInt(`0x${fileId}`),
  });
}

function exactFields(value, fields) {
  return (
    value !== null &&
    typeof value === "object" &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function decodePage({ cursor, entries, observation }, prior, limit) {
  if (
    !Number.isSafeInteger(cursor) ||
    cursor < 0 ||
    (prior !== null && cursor !== prior) ||
    !Array.isArray(entries) ||
    entries.length > limit ||
    (observation === null && entries.length === 0)
  )
    throw anchorError("protocol");
  const stats = observation === null ? null : decodeObservation(observation);
  if (stats !== null && !stats.isDirectory()) throw anchorError("protocol");
  return {
    cursor,
    entries: entries.map(decodeListingEntry),
    stats,
    observation,
  };
}

// The host reports a proved absence or an exhausted unique match.
// A null match alone carries no absence evidence.
export function decodeNameQuery({ status, match, observation }) {
  const stats = decodeObservation(observation);
  if (!stats.isDirectory()) throw anchorError("protocol");
  if (status === "no-such-file" && match === null)
    return { stats, observation, match };
  if (status !== "no-more-files") throw anchorError("protocol");
  const entry = decodeListingEntry(match);
  if (entry.shortName !== null && !isComponent(entry.shortName))
    throw anchorError("protocol");
  return {
    stats,
    observation,
    match: entry,
  };
}

// One contiguous slice of a held chain's identities. Every slice but the
// last is full, so a host cannot truncate or reorder the vector, and the
// total must equal the caller's known chain length before another request.
function decodeChainSlice({ start, total, identities }, expected, length) {
  if (
    start !== expected ||
    total !== length ||
    !Array.isArray(identities) ||
    identities.length < 1 ||
    identities.length > STATE_CHAIN_SLICE ||
    start + identities.length > total ||
    (start + identities.length < total &&
      identities.length !== STATE_CHAIN_SLICE) ||
    !identities.every(
      (identity) =>
        typeof identity === "string" &&
        CHAIN_IDENTITY.test(identity) &&
        decimal(
          identity.slice(identity.lastIndexOf(":") + 1),
          LARGE_INTEGER,
          MAX_LARGE_INTEGER,
        ),
    )
  )
    throw anchorError("protocol");
  return { identities };
}

// One bounded state read chunk in canonical base64.
function decodeStateData(data, count) {
  if (typeof data !== "string" || data.length > 4 * Math.ceil(count / 3))
    throw anchorError("protocol");
  const bytes = Buffer.from(data, "base64");
  if (bytes.length > count || bytes.toString("base64") !== data)
    throw anchorError("protocol");
  return bytes;
}

// A retired receipt carries the predecessor's complete fresh observation and
// its separate delete-pending flag. Its identity, size, times, attributes and
// kind must equal the opening observation, and its links may only decrease.
function decodeRetiredReceipt({ observation, deletePending }, opening) {
  const stats = decodeObservation(observation);
  if (
    typeof deletePending !== "boolean" ||
    [
      "kind",
      "volume",
      "fileId",
      "size",
      "creationTime",
      "lastWriteTime",
      "attributes",
    ].some((field) => observation[field] !== opening[field]) ||
    BigInt(observation.links) > BigInt(opening.links)
  )
    throw anchorError("protocol");
  return { observation, receipt: Object.freeze({ stats, deletePending }) };
}

function sameReceipt(left, right) {
  return (
    left.receipt.deletePending === right.receipt.deletePending &&
    OBSERVATION_FIELDS.every(
      (field) => left.observation[field] === right.observation[field],
    )
  );
}

function observationLimit(options, stats) {
  if (
    options === null ||
    typeof options !== "object" ||
    Array.isArray(options) ||
    Reflect.ownKeys(options).length !== 1 ||
    !Object.hasOwn(options, "maxBytes")
  )
    throw new TypeError("Observation read options are invalid.");
  const { maxBytes } = options;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0)
    throw new TypeError("Observation read options are invalid.");
  if (stats.size > BigInt(maxBytes)) throw anchorError("limit");
  return Number(stats.size);
}

function faultFields(options = {}) {
  if (
    options === null ||
    typeof options !== "object" ||
    Array.isArray(options) ||
    Object.keys(options).some((key) => key !== "testFault") ||
    (options.testFault !== undefined && !TEST_FAULTS.has(options.testFault))
  )
    throw new TypeError("Anchor options are invalid.");
  return options.testFault === undefined
    ? {}
    : { testFault: options.testFault };
}

function readOptions(options) {
  if (
    options === null ||
    typeof options !== "object" ||
    Array.isArray(options) ||
    Reflect.ownKeys(options).length !== 2 ||
    !Object.hasOwn(options, "maxBytes") ||
    !Object.hasOwn(options, "links")
  )
    throw new TypeError("Read options are invalid.");
  const { maxBytes, links } = options;
  if (
    !Number.isSafeInteger(maxBytes) ||
    maxBytes < 0 ||
    (links !== "single" && links !== "any")
  )
    throw new TypeError("Read options are invalid.");
  return { maxBytes, links };
}

// The image identity a provider image binding reports, with the last-write
// time in nanoseconds since the Unix epoch.
function decodeProviderImage({ volume, fileId, size, lastWrite }) {
  if (
    !hex(volume, 16) ||
    !hex(fileId, 32) ||
    !decimal(size, LARGE_INTEGER, MAX_LARGE_INTEGER) ||
    !decimal(lastWrite, LARGE_INTEGER, MAX_LARGE_INTEGER)
  )
    throw anchorError("protocol");
  return Object.freeze({
    volume: BigInt(`0x${volume}`),
    fileId: BigInt(`0x${fileId}`),
    size: BigInt(size),
    lastWrite: nanoseconds(lastWrite),
  });
}

// Every operation except `close()` checks its anchor's closure, then the
// session's acceptance, then its arguments, before writing a request. The
// session and anchor `close()` promises are memoized. A plain session opened
// with `providerImage: true` stays read-only and gives its opened regular
// files only `stat`, `bindProviderImage` and `close`.
export function openWindowsFilesystem(options) {
  return openFilesystem(options, false);
}

// Write operations are private to the sealed-query adapter.
export function openWindowsQueryFilesystem(options) {
  return openFilesystem(options, true);
}

export function openWindowsStateFilesystem(options) {
  return openFilesystem(options, false, true);
}

async function openFilesystem(
  {
    signal,
    spawn,
    timeouts,
    onQueryWork,
    stockFixture,
    batchVerification = false,
    providerImage = false,
  } = {},
  queryScratch,
  privateState = false,
) {
  const plain = !queryScratch && !privateState;
  if (typeof batchVerification !== "boolean" || (batchVerification && !plain))
    throw new TypeError("Batched verification requires a plain session.");
  if (typeof providerImage !== "boolean" || (providerImage && !plain))
    throw new TypeError("Provider image binding requires a plain session.");
  const host = await startWindowsFilesystemHost({
    signal,
    spawn,
    timeouts,
    queryScratch,
    onQueryWork,
    stockFixture,
    privateState,
    providerImage,
  });
  // Only FIFO reply decoders update these records. Local close intent and
  // promise continuations can run at different points from native dispatch.
  const readRecords = new Map();
  const refusedFiles = new WeakMap();
  // Ordinary open replies observe the newly held handle.
  const openedObservations = new WeakMap();
  const openedPaths = new WeakMap();
  const fileAnchors = new WeakMap();

  function assertOpen(closed = false) {
    if (closed || !host.accepting()) throw anchorError("closed");
  }

  const directoryIds = new WeakMap();
  const stateFileIds = new WeakMap();
  const stateAnchors = new WeakMap();
  // The joined Windows path of each anchor this session opened.
  const anchorPaths = new Map();
  const packageAnchors = new Set();
  const anchorIds = new Set();
  let guardsMayExist = false;
  let guardsRetired = false;
  let closing;

  function open(kind, fields, operation = "open", timeout) {
    const create =
      operation === "create-scratch" || operation === "create-stock-seal";
    const sealed = fields.access === "sealed";
    const parentPath =
      fields.drive === undefined ? anchorPaths.get(fields.parent) : undefined;
    const path =
      fields.drive === undefined
        ? parentPath && joinComponent(parentPath, fields.name)
        : fields.components.reduce(joinComponent, `${fields.drive}:\\`);
    return host.request(
      operation,
      { kind, ...fields },
      {
        reply: "anchor",
        fields: sealed
          ? ["anchor", "observation", "daclDigest"]
          : ["anchor", "observation"],
        timeout,
        refusals: [
          ...OPEN_REFUSALS,
          ...(operation === "open" ? [] : ["changed"]),
          ...(queryScratch && operation !== "open" ? ["stock-seal"] : []),
          ...(privateState ? ["sharing", "retiring"] : []),
          ...(privateState && operation !== "open" ? ["exists"] : []),
          ...(["state-parent", "state-root"].includes(operation) &&
          fields.create === "yes"
            ? ["flush"]
            : []),
        ],
        decode: ({ anchor, observation, daclDigest }) => {
          const stats = decodeObservation(observation);
          if (
            !Number.isSafeInteger(anchor) ||
            anchor < 1 ||
            anchorIds.has(anchor) ||
            (kind === "directory" ? !stats.isDirectory() : !stats.isFile()) ||
            (sealed && !hex(daclDigest, 64))
          )
            throw anchorError("protocol");
          const opened = bindAnchor(
            anchor,
            kind,
            create,
            operation,
            sealed,
            path,
          );
          if (operation === "open") openedObservations.set(opened, stats);
          if (sealed)
            return Object.freeze({ anchor: opened, stat: stats, daclDigest });
          return create ? { anchor: opened, stat: stats } : opened;
        },
      },
    );
  }

  // Binds a fresh anchor id from a reply to the path its request joined.
  function bindAnchor(id, kind, create, operation, sealed, path) {
    const opened = createAnchor(id, kind, create, operation, sealed);
    if (path !== undefined) {
      anchorPaths.set(id, path);
      openedPaths.set(opened, path);
    }
    return opened;
  }

  function stateRequest(operation, fields, body) {
    return host.request(operation, fields, {
      body,
      reply: "state-verified",
      refusals: STATE_REFUSALS,
    });
  }

  function createAnchor(id, kind, create, operation, sealed = false) {
    anchorIds.add(id);
    const state = { closing: null, binding: false };
    const fileObservations = kind === "file" ? new WeakMap() : null;
    const stat = async (phase) => {
      assertOpen(state.closing !== null);
      return host.request(
        privateState ? "state-stat" : "stat",
        { anchor: id },
        {
          timeout: phase?.(),
          reply: "stat",
          fields: ["observation"],
          refusals: ["changed"],
          decode: ({ observation }) => {
            const stats = decodeObservation(observation);
            fileObservations?.set(stats, observation);
            return stats;
          },
        },
      );
    };
    const verifyState = () => {
      assertOpen(state.closing !== null);
      return stateRequest("state-check", { anchor: id });
    };
    function stateRead(offset, count) {
      return host.request(
        "state-read",
        { anchor: id, offset, count },
        {
          reply: "state-data",
          fields: ["data"],
          refusals: ["changed"],
          decode: ({ data }) => decodeStateData(data, count),
        },
      );
    }
    // Requests already queued for this anchor settle before its release.
    const close = () => {
      state.closing ??= host.request(
        "release",
        { anchor: id },
        {
          reply: "released",
          refusals: queryScratch ? ["package-retirement", "stock-seal"] : [],
          decode: () => {
            readRecords.delete(id);
            packageAnchors.delete(id);
            anchorPaths.delete(id);
          },
        },
      );
      return state.closing;
    };
    async function proveProtectedImageSource(phase) {
      assertOpen(state.closing !== null);
      await host.request(
        "verify-image-source",
        { anchor: id },
        {
          timeout: phase?.(),
          reply: "image-source-verified",
          refusals: ["denied"],
        },
      );
    }
    if (kind === "file" && providerImage) {
      // One deny-write binding per opened image. A bound image is held until
      // session retirement; a refused bind leaves the anchor releasable.
      async function bindProviderImage(phase) {
        assertOpen(state.closing !== null);
        if (state.binding) throw new TypeError("The provider image is bound.");
        state.binding = true;
        let requested = false;
        try {
          const binding = host.request(
            "provider-image-bind",
            { anchor: id },
            {
              timeout: phase?.(),
              reply: "provider-image-bound",
              fields: ["volume", "fileId", "size", "lastWrite"],
              refusals: PROVIDER_IMAGE_REFUSALS,
              decode: decodeProviderImage,
            },
          );
          requested = true;
          return await binding;
        } catch (cause) {
          if (
            !requested ||
            (cause?.code === "ERR_WINDOWS_FILESYSTEM_ANCHOR" &&
              PROVIDER_IMAGE_REFUSALS.includes(cause.reason))
          )
            state.binding = false;
          throw cause;
        }
      }
      return Object.freeze({
        stat,
        bindProviderImage,
        close: () =>
          state.binding
            ? Promise.reject(
                new TypeError(
                  "A bound provider image is held until session retirement.",
                ),
              )
            : close(),
      });
    }
    if (kind === "file") {
      const file = Object.freeze({
        stat,
        read: (options, phase) =>
          read(options, [], undefined, undefined, phase),
        readDigest: (options, selected, checkpoint, phase) =>
          read(options, null, selected, checkpoint, phase),
        ...(privateState && {
          ...(sealed && { verifyState }),
          stateRead,
          stateWrite(offset, bytes) {
            const data = bytes.toString("base64");
            return stateRequest(
              "state-write",
              { anchor: id, offset, length: data.length },
              data,
            );
          },
          stateTruncate: (size) =>
            stateRequest("state-truncate", { anchor: id, size }),
          stateSync: () => stateRequest("state-flush-file", { anchor: id }),
          verifyStateContent: ({ size, digest }) =>
            stateRequest("state-content", { anchor: id, size, digest }),
        }),
        close,
        ...(create && { write }),
        ...(queryScratch && { proveProtectedImageSource }),
        ...(stockFixture === "sample" &&
          operation === "reopen-stock-seal" && {
            async proveReadOnlyMapping(phase) {
              assertOpen(state.closing !== null);
              await host.request(
                "prove-stock-read-only-mapping",
                { anchor: id },
                {
                  timeout: phase(),
                  reply: "stock-mapping-denied",
                  refusals: ["changed", "stock-seal"],
                },
              );
            },
            readback: (maxBytes, phase) =>
              read(
                { maxBytes, links: "single" },
                null,
                undefined,
                undefined,
                phase,
                true,
              ),
          }),
      });

      async function write(bytes, checkpoint) {
        for (let offset = 0; offset < bytes.length; offset += READ_CHUNK) {
          checkpoint();
          assertOpen(state.closing !== null);
          const data = bytes
            .subarray(offset, offset + READ_CHUNK)
            .toString("base64");
          await host.request(
            "write-scratch",
            { anchor: id, length: data.length },
            {
              reply: "written",
              refusals: ["changed", "denied", "stock-seal"],
              body: data,
            },
          );
        }
      }

      async function read(
        options,
        chunks,
        selected,
        checkpoint,
        phase,
        diagnostic = false,
      ) {
        assertOpen(state.closing !== null);
        const { maxBytes, links } = readOptions(options);
        const fields = { anchor: id, maxBytes, links };
        if (chunks === null && !diagnostic) {
          const observation = fileObservations.get(selected);
          if (!observation)
            throw new TypeError(
              "Digest read requires selecting file metadata.",
            );
          const canonical = Object.fromEntries(
            OBSERVATION_FIELDS.map((field) => [field, observation[field]]),
          );
          fields.expected = createHash("sha256")
            .update(JSON.stringify(canonical))
            .digest("hex");
        }
        const hash = createHash("sha256");
        let cursor = null;
        let total = 0;
        const expectation = {
          reply: "chunk",
          fields: ["cursor", "data", "observation", "digest"],
          refusals: ["changed", "limit", "streams", "links"],
          decode: ({ cursor: next, data, observation, digest }) => {
            if (
              !Number.isSafeInteger(next) ||
              next < 0 ||
              (cursor !== null && next !== cursor) ||
              typeof data !== "string" ||
              (observation === null) !== (digest === null)
            )
              throw anchorError("protocol");
            const chunk = Buffer.from(data, "base64");
            if (
              chunk.toString("base64") !== data ||
              chunk.length > READ_CHUNK ||
              (observation === null && chunk.length !== READ_CHUNK) ||
              chunk.length > maxBytes - total
            )
              throw anchorError("protocol");
            cursor = next;
            total += chunk.length;
            chunks?.push(chunk);
            hash.update(chunk);
            if (observation === null) return null;

            const stats = decodeObservation(observation);
            if (
              !stats.isFile() ||
              stats.size !== BigInt(total) ||
              (links === "single" && stats.nlink !== 1n) ||
              !hex(digest, 64) ||
              digest !== hash.digest("hex")
            )
              throw anchorError("protocol");
            if (!diagnostic && !readRecords.has(id))
              readRecords.set(id, { file, count: total });
            return { stats, digest };
          },
        };
        let terminal;
        do {
          signal?.throwIfAborted();
          if (cursor !== null && checkpoint) await checkpoint();
          signal?.throwIfAborted();
          assertOpen(state.closing !== null);
          const request = { ...expectation, timeout: phase?.() };
          terminal =
            cursor === null
              ? await host.request(
                  diagnostic ? "stock-seal-readback" : "read",
                  fields,
                  request,
                )
              : await host.request("read-next", { cursor }, request);
        } while (terminal === null);
        return Object.freeze(
          chunks === null
            ? terminal
            : { bytes: Buffer.concat(chunks, total), stats: terminal.stats },
        );
      }
      if (privateState) stateFileIds.set(file, id);
      if (privateState) stateAnchors.set(file, { id, kind, state });
      fileAnchors.set(file, { id, state, sealed });
      return file;
    }
    const inventories = new WeakMap();

    async function listDirectory() {
      const entries = [];
      const byName = new Map();
      let cursor = null;
      let terminal;
      do {
        assertOpen(state.closing !== null);
        terminal = await host.request(
          cursor === null ? "list" : "list-next",
          cursor === null ? { anchor: id } : { cursor },
          {
            reply: "page",
            fields: ["cursor", "entries", "observation"],
            refusals: queryScratch
              ? ["changed", "limit", "package-retirement"]
              : ["changed", "limit"],
            decode: (frame) =>
              decodePage(frame, cursor, LISTING_LIMIT - entries.length),
          },
        );
        cursor = terminal.cursor;
        for (const entry of terminal.entries) {
          entries.push(entry);
          byName.set(entry.name, entry);
        }
      } while (terminal.stats === null);
      if (byName.size !== entries.length) throw anchorError("changed");
      return {
        stats: terminal.stats,
        observation: terminal.observation,
        byName,
        entries: Object.freeze(entries),
      };
    }

    function requestName(type, name, phase) {
      return host.request(
        type,
        { parent: id, name },
        {
          timeout: phase?.(),
          reply: "name-query",
          fields: ["status", "match", "observation"],
          refusals: ["changed", "query"],
          decode: decodeNameQuery,
        },
      );
    }

    const directory = Object.freeze({
      stat,
      ...(queryScratch && { proveProtectedImageSource }),
      async list() {
        const inventory = await listDirectory();
        const listing = Object.freeze({
          stats: inventory.stats,
          entries: inventory.entries,
        });
        inventories.set(listing, inventory);
        return listing;
      },
      async queryName(name, listing) {
        assertOpen(state.closing !== null);
        assertComponent(name);
        let inventory = inventories.get(listing);
        if (listing !== undefined && inventory === undefined)
          throw new TypeError(
            "Name query requires a listing from this directory anchor.",
          );
        const { stats, observation, match } = await requestName(
          "query-name",
          name,
        );
        // The provider host already matched against a complete held listing.
        if (match !== null && !providerImage)
          inventory ??= await listDirectory();
        if (
          inventory &&
          !OBSERVATION_FIELDS.every(
            (field) => inventory.observation[field] === observation[field],
          )
        )
          throw anchorError("changed");
        if (match === null) {
          if (inventory?.byName.has(name)) throw anchorError("changed");
          return Object.freeze({ stats, entry: null });
        }

        if (inventory) {
          const listed = inventory.byName.get(match.name);
          if (listed?.ino !== match.ino || listed.kind !== match.kind)
            throw anchorError("changed");
        }
        return Object.freeze({ stats, entry: Object.freeze(match) });
      },
      async queryRoutingName(name, phase) {
        assertOpen(state.closing !== null);
        assertComponent(name);
        const { stats, match } = await requestName(
          "query-routing-name",
          name,
          phase,
        );
        return Object.freeze({ stats, entry: Object.freeze(match) });
      },
      ...(queryScratch && {
        openOwnedPackage(name, phase) {
          assertOpen(state.closing !== null);
          assertComponent(name);
          return open(
            "directory",
            { parent: id, name },
            "open-owned-package",
            phase(),
          );
        },
        async guardPackageAncestry(phase, ownedDirectory) {
          assertOpen(state.closing !== null);
          const timeout = phase();
          const owned = directoryIds.get(ownedDirectory);
          if (ownedDirectory !== undefined && owned === undefined)
            throw new TypeError("Expected a held owned package directory.");
          guardsMayExist = true;
          return host.request(
            "package-root",
            { anchor: id, ...(owned === undefined ? {} : { owned }) },
            {
              timeout,
              reply: "package-root",
              fields: ["path", "observation"],
              refusals: [
                "changed",
                "package-guard",
                "package-path",
                "package-break",
              ],
              decode: ({ path, observation }) => {
                const stats = decodeObservation(observation);
                if (
                  !stats.isDirectory() ||
                  typeof path !== "string" ||
                  !/^\\Device\\[^\\\u0000]+\\/u.test(path) ||
                  path.includes("\0")
                )
                  throw anchorError("protocol");
                return { path, stats };
              },
            },
          );
        },
        async bindPackages(members, volume, phase) {
          assertOpen(state.closing !== null);
          if (
            !Array.isArray(members) ||
            members.length < 1 ||
            members.length > PACKAGE_BIND_SLICE
          )
            throw new TypeError("Invalid package binding slice.");
          const requested = members.flatMap(({ name, kind, ino }) => {
            assertComponent(name);
            if (
              (kind !== "file" && kind !== "directory") ||
              typeof ino !== "bigint" ||
              ino < 0n ||
              ino >= 1n << 128n
            )
              throw new TypeError("Invalid package binding.");
            return [name, kind, ino.toString(16).padStart(32, "0")];
          });
          const bindings = await packageRequest(
            "package-bind",
            { parent: id, members: requested },
            phase,
            {
              reply: "package-bound",
              fields: ["parent", "members"],
              refusals: [
                ...OPEN_REFUSALS,
                "changed",
                "limit",
                "links",
                "package-open",
                "package-break",
              ],
              decode: (frame) => {
                if (
                  frame.parent !== id ||
                  !Array.isArray(frame.members) ||
                  frame.members.length !== members.length
                )
                  throw anchorError("protocol");
                let previous = 0;
                return frame.members.map((binding, index) => {
                  if (!exactFields(binding, ["name", "anchor", "observation"]))
                    throw anchorError("protocol");
                  const { anchor, name, observation } = binding;
                  const { kind, ino } = members[index];
                  const stats = decodeObservation(observation);
                  if (
                    requested[index * 3] !== name ||
                    !Number.isSafeInteger(anchor) ||
                    anchor <= previous ||
                    anchorIds.has(anchor) ||
                    stats.dev !== volume ||
                    stats.ino !== ino ||
                    (kind === "file" && stats.nlink !== 1n) ||
                    (kind === "directory"
                      ? !stats.isDirectory()
                      : !stats.isFile())
                  )
                    throw anchorError("protocol");
                  previous = anchor;
                  return { anchor, kind };
                });
              },
            },
          );
          return bindings.map(({ anchor, kind }, index) => {
            packageAnchors.add(anchor);
            const opened = createAnchor(anchor, kind, false);
            const path = joinComponent(
              anchorPaths.get(id),
              requested[index * 3],
            );
            anchorPaths.set(anchor, path);
            openedPaths.set(opened, path);
            return opened;
          });
        },
        completePackageCollection(phase) {
          assertOpen(state.closing !== null);
          return checkPackageGuards("complete-package-collection", phase, {
            anchor: id,
          });
        },
        listPackages,
        createStockSeal(name, sid) {
          assertOpen(state.closing !== null);
          return open("file", { parent: id, name, sid }, "create-stock-seal");
        },
        reopenStockSeal(name) {
          assertOpen(state.closing !== null);
          return open("file", { parent: id, name }, "reopen-stock-seal");
        },
        createScratch(name, kind) {
          assertOpen(state.closing !== null);
          assertComponent(name);
          return open(kind, { parent: id, name }, "create-scratch");
        },
      }),
      async openDirectory(name, phase) {
        assertOpen(state.closing !== null);
        assertComponent(name);
        return open("directory", { parent: id, name }, "open", phase?.());
      },
      async openFile(name, options) {
        assertOpen(state.closing !== null);
        assertComponent(name);
        return open("file", { parent: id, name, ...faultFields(options) });
      },
      async metadata(name) {
        assertOpen(state.closing !== null);
        assertComponent(name);
        return host.request(
          "metadata",
          { parent: id, name },
          {
            reply: "metadata",
            fields: ["observation"],
            refusals: ["denied"],
            decode: ({ observation }) =>
              observation === null ? null : decodeObservation(observation),
          },
        );
      },
      ...(privateState && {
        observeState(name) {
          assertOpen(state.closing !== null);
          assertComponent(name);
          return host.request(
            "state-observe",
            { parent: id, name },
            {
              reply: "anchor",
              fields: ["anchor", "observation"],
              refusals: [
                "missing",
                "kind",
                "denied",
                "sharing",
                "retiring",
                "changed",
              ],
              decode: ({ anchor, observation }) => {
                const stats = decodeObservation(observation);
                if (
                  !Number.isSafeInteger(anchor) ||
                  anchor < 1 ||
                  anchorIds.has(anchor) ||
                  !stats.isFile() ||
                  stats.nlink !== 1n
                )
                  throw anchorError("protocol");
                return observedState(anchor, stats, observation);
              },
            },
          );
        },
        // A sealed open resolves `{ anchor, stat, daclDigest }`. Its only
        // test fault is `verify-bytes` on a file.
        openState(
          name,
          kind,
          {
            access = "read",
            create = false,
            root = false,
            testFault,
            writer,
          } = {},
        ) {
          assertOpen(state.closing !== null);
          assertComponent(name);
          if (
            testFault !== undefined &&
            (access !== "sealed" ||
              kind !== "file" ||
              testFault !== "verify-bytes")
          )
            throw new TypeError("Anchor options are invalid.");
          const source = stateAnchors.get(writer);
          if (writer !== undefined) {
            if (
              source?.kind !== "file" ||
              create ||
              root ||
              access !== "read" ||
              kind !== "file"
            )
              throw new TypeError("Anchor options are invalid.");
            assertOpen(source.state.closing !== null);
          }
          return open(
            kind,
            {
              parent: id,
              name,
              access,
              create: create ? "yes" : "no",
              ...(testFault === undefined ? {} : { testFault }),
              ...(source === undefined ? {} : { writer: source.id }),
            },
            root ? "state-root" : "state-open",
          );
        },
        // Creates, writes, flushes and retires one private file of
        // 1..READ_CHUNK bytes in a single host request. Resolves a frozen
        // `{ anchor, written, stat }` with the held continuity anchor, the
        // writer's flushed observation and the continuity observation.
        createStateFile(name, bytes) {
          assertOpen(state.closing !== null);
          assertComponent(name);
          if (
            !Buffer.isBuffer(bytes) ||
            bytes.length < 1 ||
            bytes.length > READ_CHUNK
          )
            throw new TypeError("State file bytes are invalid.");
          const parentPath = anchorPaths.get(id);
          const path = parentPath && joinComponent(parentPath, name);
          const data = bytes.toString("base64");
          return host.request(
            "state-create-file",
            { parent: id, name, length: data.length },
            {
              body: data,
              reply: "state-file",
              fields: ["anchor", "written", "observation"],
              refusals: STATE_REFUSALS,
              decode: ({ anchor, written, observation }) => {
                const writtenStats = decodeObservation(written);
                const stats = decodeObservation(observation);
                if (
                  !Number.isSafeInteger(anchor) ||
                  anchor < 1 ||
                  anchorIds.has(anchor) ||
                  !writtenStats.isFile() ||
                  !stats.isFile()
                )
                  throw anchorError("protocol");
                return Object.freeze({
                  anchor: bindAnchor(
                    anchor,
                    "file",
                    false,
                    "state-open",
                    false,
                    path,
                  ),
                  written: writtenStats,
                  stat: stats,
                });
              },
            },
          );
        },
        // A directory between the configured base and the state root.
        prepareState(name, { create = false } = {}) {
          assertComponent(name);
          return open(
            "directory",
            { parent: id, name, create: create ? "yes" : "no" },
            "state-parent",
          );
        },
        // The native identities of the held chain from the drive root,
        // which must have the given length.
        async stateChain(length) {
          if (!Number.isSafeInteger(length) || length < 1)
            throw new TypeError("State chain length is invalid.");
          const identities = [];
          do {
            assertOpen(state.closing !== null);
            const start = identities.length;
            const slice = await host.request(
              "state-chain",
              { anchor: id, start },
              {
                reply: "state-chain",
                fields: ["start", "total", "identities"],
                decode: (frame) => decodeChainSlice(frame, start, length),
              },
            );
            identities.push(...slice.identities);
          } while (identities.length < length);
          return Object.freeze(identities);
        },
        syncParents: () => stateRequest("state-flush-parents", { anchor: id }),
        verifyState,
        syncState: (ancestry = false) =>
          stateRequest(ancestry ? "state-flush-ancestry" : "state-flush", {
            anchor: id,
          }),
        changeStateName(
          name,
          stats,
          destination,
          {
            previous,
            atomicIdentity = false,
            witnesses,
            expectedDigest,
            expectedSize,
            sourceProof,
          } = {},
        ) {
          assertComponent(name);
          if (destination !== undefined) assertComponent(destination);
          const type =
            destination === undefined
              ? "state-remove"
              : previous === undefined &&
                  !atomicIdentity &&
                  witnesses === undefined
                ? "state-rename"
                : "state-replace";
          return stateRequest(type, {
            parent: id,
            name,
            volume: stats.dev.toString(16).padStart(16, "0"),
            fileId: stats.ino.toString(16).padStart(32, "0"),
            creationTime: String(
              stats.birthtimeNs / 100n + FILETIME_UNIX_EPOCH,
            ),
            ...(destination === undefined ? {} : { destination }),
            ...(sourceProof === undefined
              ? {}
              : {
                  sourceSize: sourceProof.size,
                  sourceDigest: sourceProof.digest,
                }),
            ...(expectedDigest === undefined ? {} : { expectedDigest }),
            ...(expectedSize === undefined ? {} : { expectedSize }),
            ...(witnesses === undefined
              ? {}
              : {
                  witnesses: witnesses.map((file) => {
                    const witness = stateFileIds.get(file);
                    if (witness === undefined) throw anchorError("protocol");
                    return String(witness);
                  }),
                }),
            ...(previous === undefined
              ? {}
              : {
                  priorVolume: previous.dev.toString(16).padStart(16, "0"),
                  priorFileId: previous.ino.toString(16).padStart(32, "0"),
                  priorCreationTime: String(
                    previous.birthtimeNs / 100n + FILETIME_UNIX_EPOCH,
                  ),
                }),
          });
        },
      }),
      close,
    });
    directoryIds.set(directory, id);
    if (privateState) stateAnchors.set(directory, { id, kind, state });
    return directory;
  }

  // A held read-only state observation exposes only observation and close.
  // The host refuses its anchor for writes and publication witnesses.
  function observedState(id, opening, openingObservation) {
    anchorIds.add(id);
    const state = { closing: null };

    function requestChunk(type, offset, count) {
      assertOpen(state.closing !== null);
      return host.request(
        type,
        { anchor: id, offset, count },
        {
          reply: "state-data",
          fields: ["data"],
          refusals: ["changed"],
          decode: ({ data }) => decodeStateData(data, count),
        },
      );
    }

    // Exactly `size` bytes, then a one-byte probe that must find EOF.
    async function readExact(type, size) {
      const bytes = Buffer.alloc(size);
      let offset = 0;
      while (offset < size) {
        const chunk = await requestChunk(
          type,
          offset,
          Math.min(READ_CHUNK, size - offset),
        );
        if (chunk.length === 0) throw anchorError("changed");
        chunk.copy(bytes, offset);
        offset += chunk.length;
      }
      if ((await requestChunk(type, size, 1)).length !== 0)
        throw anchorError("changed");
      return bytes;
    }

    function retired() {
      assertOpen(state.closing !== null);
      return host.request(
        "state-observe-retired",
        { anchor: id },
        {
          reply: "state-retired",
          fields: ["observation", "deletePending"],
          refusals: ["changed"],
          decode: (frame) => decodeRetiredReceipt(frame, openingObservation),
        },
      );
    }

    return Object.freeze({
      stats: opening,
      async read(options) {
        assertOpen(state.closing !== null);
        const size = observationLimit(options, opening);
        const bytes = await readExact("state-observe-read", size);
        return Object.freeze({ stats: opening, bytes });
      },
      async observeRetired() {
        return (await retired()).receipt;
      },
      // Bytes count only after the whole reread and both receipts verify.
      async readRetired(options) {
        assertOpen(state.closing !== null);
        const size = observationLimit(options, opening);
        const before = await retired();
        const bytes = await readExact("state-observe-retired-read", size);
        const after = await retired();
        if (!sameReceipt(before, after)) throw anchorError("changed");
        return Object.freeze({ receipt: after.receipt, bytes });
      },
      close() {
        state.closing ??= host.request(
          "release",
          { anchor: id },
          { reply: "released" },
        );
        return state.closing;
      },
    });
  }

  async function packageRequest(type, fields, phase, expectation) {
    const timeout = Math.min(phase(), 10_000);
    const result = await host.request(
      type,
      {
        ...fields,
        budget: Math.min(
          timeout,
          PACKAGE_SLICE_MS,
          timeouts?.request ?? timeout,
        ),
      },
      {
        ...expectation,
        refusals: [...expectation.refusals, "package-deadline"],
        timeout: Math.min(timeout, PACKAGE_SLICE_MS + 300),
        signal: phase.signal,
      },
    );
    phase();
    return result;
  }

  async function listPackages(parents, phase, consume, complete) {
    assertOpen();
    if (parents.length < 1 || parents.length > PACKAGE_LIST_SLICE)
      throw new TypeError("Invalid package listing slice.");
    let active = parents.map((parent, index) => {
      const id = directoryIds.get(parent);
      if (id === undefined)
        throw new TypeError("Expected a held package parent.");
      return { id, index, cursor: null, count: 0 };
    });
    let pagesOwnedByClient = false;
    try {
      while (active.length > 0) {
        // If a phase check rejects before dispatch, the previous page's
        // cursors are still live. The native refusal path owns dispatched slices.
        phase();
        pagesOwnedByClient = false;
        const pages = await packageRequest(
          "package-list-batch",
          {
            members: active.flatMap(({ id, cursor }) => [
              String(id),
              cursor === null ? "" : String(cursor),
            ]),
          },
          phase,
          {
            reply: "package-pages",
            fields: ["pages"],
            refusals: [
              "changed",
              "limit",
              "package-list",
              "package-retirement",
            ],
            decode: ({ pages }) => {
              if (!Array.isArray(pages) || pages.length !== active.length)
                throw anchorError("protocol");
              const cursors = new Set();
              return pages.map((page, index) => {
                const { id, cursor, count } = active[index];
                if (
                  !exactFields(page, [
                    "parent",
                    "cursor",
                    "entries",
                    "observation",
                  ]) ||
                  page.parent !== id ||
                  cursors.has(page.cursor)
                )
                  throw anchorError("protocol");
                cursors.add(page.cursor);
                return decodePage(page, cursor, LISTING_LIMIT - count);
              });
            },
          },
        );
        pagesOwnedByClient = true;
        const remaining = [];
        for (const [offset, { cursor, entries, stats }] of pages.entries()) {
          const { id, index, count } = active[offset];
          for (const entry of entries) consume(index, entry);
          if (stats === null)
            remaining.push({
              id,
              index,
              cursor,
              count: count + entries.length,
            });
          else complete(index, stats);
        }
        active = remaining;
      }
    } catch (cause) {
      // Native refusals already retired the entire group. A client-side
      // refusal can discard a frame whose cursors still belong to the host.
      if (
        (pagesOwnedByClient ||
          phase.signal?.aborted ||
          cause?.reason === "timeout" ||
          cause?.stage === "query-package-deadline") &&
        host.accepting()
      ) {
        try {
          await host.request(
            "cancel-package-listings",
            {},
            {
              reply: "package-listings-cancelled",
              refusals: ["package-retirement"],
            },
          );
        } catch (retirement) {
          if (cause instanceof Error && retirement.stage !== undefined)
            cause.packageCleanup ??= {
              stage: retirement.stage,
              nativeStatus: retirement.nativeStatus,
            };
        }
      }
      throw cause;
    }
  }

  async function verifyPackageHandles(phase) {
    const ids = [...packageAnchors];
    for (let offset = 0; offset < ids.length; offset += PACKAGE_BIND_SLICE) {
      await packageRequest(
        "package-held",
        {
          members: ids.slice(offset, offset + PACKAGE_BIND_SLICE).map(String),
        },
        phase,
        { reply: "package-held", refusals: ["changed"] },
      );
    }
  }

  async function checkPackageGuards(type, phase, fields) {
    const timeout = phase();
    await host.request(
      type,
      { ...fields, budget: Math.min(timeout, PACKAGE_SLICE_MS) },
      {
        timeout,
        reply: "packages-guarded",
        refusals: ["package-break"],
      },
    );
    phase();
  }

  async function verify(checkpoint, phase, operation = "verify") {
    assertOpen();
    let records;
    let index = 0;
    let steps = 0;
    let recheck = false;
    let cursor = null;
    function hasLiveUnit() {
      while (true) {
        while (index < records.length) {
          if (readRecords.has(records[index])) return true;
          index++;
          steps = 0;
        }
        if (recheck) return false;
        recheck = true;
        index = 0;
      }
    }
    // Mirrors one host unit, or reports that none remains.
    function advance() {
      if (!hasLiveUnit()) return false;
      const { count } = readRecords.get(records[index]);
      const required = recheck ? 1 : Math.max(1, Math.ceil(count / READ_CHUNK));
      if (++steps === required) {
        index++;
        steps = 0;
      }
      return true;
    }
    function advanceBy(count) {
      for (let step = 0; step < count; step++)
        if (!advance()) throw anchorError("protocol");
    }
    function settle(next) {
      if (hasLiveUnit() !== (next !== null)) throw anchorError("protocol");
      cursor = next;
    }
    function assertCursor(next) {
      if (
        next !== null &&
        (!Number.isSafeInteger(next) ||
          next < 0 ||
          (cursor !== null && next !== cursor))
      )
        throw anchorError("protocol");
    }
    function attribute(id, cause) {
      if (cause.reason !== "changed" || !hasLiveUnit() || id !== records[index])
        throw anchorError("protocol");
      refusedFiles.set(cause, readRecords.get(id).file);
    }

    const expectation = {
      reply: "verified",
      fields: ["cursor"],
      refusals: ["changed"],
      decode: ({ cursor: next }) => {
        assertCursor(next);
        if (records === undefined)
          records = [...readRecords.keys()].sort((left, right) => left - right);
        else advance();
        settle(next);
      },
    };
    const continuation = { ...expectation, decodeRefusal: attribute };
    // The host counts the units this frame completed, none only when no unit
    // was live at its start.
    const batch = {
      reply: "verified",
      fields: ["cursor", "steps"],
      refusals: ["changed"],
      batched: true,
      decode: ({ cursor: next, steps: count }) => {
        assertCursor(next);
        if (
          !Number.isSafeInteger(count) ||
          count < 0 ||
          (count === 0) !== !hasLiveUnit()
        )
          throw anchorError("protocol");
        advanceBy(count);
        settle(next);
      },
      decodeRefusal({ attributed, anchor, steps: count }, cause) {
        if (cause.reason !== "changed") throw anchorError("protocol");
        advanceBy(count);
        if (attributed) {
          if (!Number.isSafeInteger(anchor) || anchor < 1)
            throw anchorError("protocol");
          attribute(anchor, cause);
        } else if (hasLiveUnit()) throw anchorError("protocol");
      },
    };
    signal?.throwIfAborted();
    if (checkpoint) await checkpoint();
    signal?.throwIfAborted();
    if (packageAnchors.size !== 0) await verifyPackageHandles(phase);
    await host.request(operation, {}, { ...expectation, timeout: phase?.() });
    while (cursor !== null) {
      signal?.throwIfAborted();
      if (checkpoint) await checkpoint();
      signal?.throwIfAborted();
      assertOpen();
      const timeout = phase?.();
      // The request timer still covers every unit, including the final sweep.
      await (batchVerification
        ? host.request(
            "verify-next",
            {
              cursor,
              budget: Math.min(
                VERIFY_BATCH_MS,
                host.requestBound,
                timeout ?? VERIFY_BATCH_MS,
              ),
            },
            { ...batch, timeout },
          )
        : host.request(
            "verify-next",
            { cursor },
            { ...continuation, timeout },
          ));
    }
    if (packageAnchors.size !== 0) await verifyPackageHandles(phase);
  }

  // Drains one scoped host reread of the snapshotted batch. Each file takes
  // one unit per chunk, an empty file one, and a final unit rechecks every
  // requested anchor. A refusal names a requested file.
  async function rereadSealed(held, ids) {
    let units = ids.reduce(
      (total, id) =>
        total + Math.max(1, Math.ceil(readRecords.get(id).count / READ_CHUNK)),
      1,
    );
    let cursor = null;
    const expectation = {
      reply: "state-reread",
      fields: ["cursor"],
      refusals: ["changed"],
      anchorRequired: true,
      decodeRefusal(anchor, cause) {
        const index = Number.isSafeInteger(anchor) ? ids.indexOf(anchor) : -1;
        if (index === -1 || cursor === null) throw anchorError("protocol");
        refusedFiles.set(cause, held[index].file);
      },
      decode: ({ cursor: next }) => {
        if (
          cursor === null
            ? !Number.isSafeInteger(next) || next < 1
            : next !== (--units === 0 ? null : cursor)
        )
          throw anchorError("protocol");
        cursor = next;
      },
    };
    await host.request(
      "state-reread",
      { anchors: ids.map(String) },
      expectation,
    );
    while (cursor !== null) {
      signal?.throwIfAborted();
      assertOpen();
      await host.request("state-reread-next", { cursor }, expectation);
    }
    const released = held.find(({ state }) => state.closing !== null);
    if (released !== undefined) {
      const cause = anchorError("changed");
      refusedFiles.set(cause, released.file);
      throw cause;
    }
  }

  return Object.freeze({
    async openDirectory(path, phase) {
      assertOpen();
      return open("directory", parseAnchorPath(path), "open", phase?.());
    },
    async openFile(path, options) {
      assertOpen();
      const { drive, components } = parseAnchorPath(path);
      return open("file", { drive, components, ...faultFields(options) });
    },
    // Both names must be ordinary ASCII components to prove disjointness.
    async compareControlName(name, control) {
      assertOpen();
      assertComponent(name);
      assertComponent(control);
      if (/[^\x20-\x7e]/u.test(name) || /[^\x20-\x7e]/u.test(control))
        throw anchorError("comparison");
      return host.request(
        "compare-control-name",
        { name, control },
        {
          reply: "control-comparison",
          fields: ["equal"],
          refusals: ["comparison"],
          decode: ({ equal }) => {
            if (typeof equal !== "boolean") throw anchorError("protocol");
            return equal;
          },
        },
      );
    },
    verificationFile: (cause) => refusedFiles.get(cause),
    openedStats(anchor) {
      const stats = openedObservations.get(anchor);
      if (stats === undefined)
        throw new TypeError("Expected an anchor opened by this session.");
      return stats;
    },
    // The joined Windows path that this session's open of `anchor` proved.
    anchorPath(anchor) {
      const path = openedPaths.get(anchor);
      if (path === undefined)
        throw new TypeError("Expected an anchor opened by this session.");
      return path;
    },
    ...(privateState && {
      publishStatePayload(parent, root, name, destination, temporary) {
        assertOpen();
        assertComponent(name);
        assertComponent(destination);
        const scope = stateAnchors.get(parent);
        const tree = stateAnchors.get(root);
        if (
          scope?.kind !== "directory" ||
          tree?.kind !== "directory" ||
          scope.state.closing !== null ||
          tree.state.closing !== null
        )
          throw anchorError("changed");
        return stateRequest("state-publish-payload", {
          parent: scope.id,
          root: tree.id,
          name,
          destination,
          volume: temporary.dev.toString(16).padStart(16, "0"),
          fileId: temporary.ino.toString(16).padStart(32, "0"),
          creationTime: String(
            temporary.birthtimeNs / 100n + FILETIME_UNIX_EPOCH,
          ),
        });
      },
      async sealState(root, anchor, { size, digest } = {}) {
        assertOpen();
        const scope = stateAnchors.get(root);
        const target = stateAnchors.get(anchor);
        if (
          scope?.kind !== "directory" ||
          target === undefined ||
          scope.state.closing !== null ||
          target.state.closing !== null
        )
          throw anchorError("changed");
        const { id, kind } = target;
        const directory = kind === "directory";
        const path = openedPaths.get(anchor);
        return host.request(
          "state-seal",
          {
            root: scope.id,
            anchor: id,
            kind,
            ...(directory ? {} : { size, digest }),
          },
          {
            reply: "anchor",
            fields: ["anchor", "observation", "daclDigest"],
            refusals: [
              "changed",
              "denied",
              "links",
              "streams",
              "sharing",
              "flush",
            ],
            decode({ anchor: custody, observation, daclDigest }) {
              const stats = decodeObservation(observation);
              if (
                !Number.isSafeInteger(custody) ||
                custody < 1 ||
                (directory
                  ? custody !== id || !stats.isDirectory()
                  : anchorIds.has(custody) || !stats.isFile()) ||
                !hex(daclDigest, 64)
              )
                throw anchorError("protocol");
              const held = directory
                ? anchor
                : createAnchor(custody, kind, false, "state-seal", true);
              if (!directory) {
                anchorPaths.set(custody, path);
                openedPaths.set(held, path);
              }
              return Object.freeze({ anchor: held, stat: stats, daclDigest });
            },
          },
        );
      },
    }),
    // Validates the whole batch locally, so a caller error writes no frame.
    // A private-state session rereads the bytes of sealed files only.
    async recheckReads(files) {
      if (
        queryScratch ||
        !Array.isArray(files) ||
        files.length < 1 ||
        files.length > RECHECK_BATCH ||
        new Set(files).size !== files.length
      )
        throw new TypeError("Invalid read recheck batch.");
      // A snapshot, so later caller changes cannot alter attribution.
      const held = files.map((file) => {
        const anchor = fileAnchors.get(file);
        if (anchor === undefined)
          throw new TypeError("Invalid read recheck batch.");
        return { file, ...anchor };
      });
      if (privateState && !held.every(({ sealed }) => sealed))
        throw new TypeError("Sealed reread requires sealed file anchors.");
      for (const { state } of held) assertOpen(state.closing !== null);
      assertOpen();
      const ids = held.map(({ id }) => id);
      if (!ids.every((id) => readRecords.has(id)))
        throw new TypeError("Read recheck requires recorded reads.");
      if (privateState) return rereadSealed(held, ids);
      await host.request(
        "recheck-reads",
        { anchors: ids.map(String) },
        {
          reply: "reads-rechecked",
          refusals: ["changed"],
          anchorRequired: true,
          decodeRefusal(anchor, cause) {
            const index = Number.isSafeInteger(anchor)
              ? ids.indexOf(anchor)
              : -1;
            if (index === -1) throw anchorError("protocol");
            refusedFiles.set(cause, held[index].file);
          },
        },
      );
    },
    ...(queryScratch && {
      async generation() {
        assertOpen();
        return host.request(
          "query-generation",
          {},
          {
            reply: "query-generation",
            fields: ["pid", "bootSequence", "creationTime"],
            decode: ({ pid, bootSequence, creationTime }) => {
              if (!Number.isInteger(pid) || pid <= 0 || pid !== host.pid)
                throw anchorError("protocol");
              return Object.freeze({
                pid,
                ...windowsProcessIdentity({
                  build: host.build,
                  bootSequence,
                  creationTime,
                }),
              });
            },
          },
        );
      },
      async bindOwnedPackage(
        handle,
        { path, volume, fileId, creationTime, links },
      ) {
        assertOpen();
        await host.request(
          "bind-owned-package",
          { handle, path, volume, fileId, creationTime, links },
          { reply: "owned-package-bound" },
        );
      },
      async sampleStockBeforeRelease(names, phase) {
        assertOpen();
        const samples = await host.request(
          "sample-stock-before-release",
          {},
          {
            timeout: phase(),
            reply: "stock-sampled",
            fields: ["samples"],
            refusals: ["changed", "stock-seal"],
            decode({ samples }) {
              const pending = new Set(names);
              if (!Array.isArray(samples) || samples.length !== pending.size)
                throw anchorError("protocol");
              for (const sample of samples) {
                if (
                  !pending.delete(sample?.name) ||
                  Object.keys(sample).length !== 3 ||
                  typeof sample.frozen !== "string" ||
                  typeof sample.observed !== "string"
                )
                  throw anchorError("protocol");
                for (const json of [sample.frozen, sample.observed]) {
                  const stats = decodeObservation(JSON.parse(json));
                  if (!stats.isFile() || stats.nlink !== 1n)
                    throw anchorError("protocol");
                }
              }
              return samples;
            },
          },
        );
        // A differing record is a safety refusal. The host still owns cleanup.
        if (samples.some(({ frozen, observed }) => frozen !== observed))
          throw anchorError("changed");
      },
      async verifyRetiredStock(bindings, retirement, phase) {
        assertStockTimestampRetirement(retirement);
        await verify(undefined, phase, "verify-retired-stock");
        const observations = await host.request(
          "stock-seal-proof",
          {},
          {
            timeout: phase(),
            reply: "stock-verified",
            fields: ["images"],
            refusals: ["stock-seal"],
            decode: ({ images }) => images,
          },
        );
        return verifyStockTimestamps(bindings, observations, retirement);
      },
      async verifyStockSeal(phase, finish = false) {
        assertOpen();
        const timeout = phase();
        await host.request(
          finish ? "finish-stock-seal" : "stock-seal-guard",
          { budget: Math.min(timeout, finish ? 5_000 : PACKAGE_SLICE_MS) },
          {
            timeout,
            reply: "stock-guarded",
            refusals: ["stock-seal", "package-retirement"],
          },
        );
      },
      async finishPackageGuards(phase) {
        assertOpen();
        try {
          const timeout = phase();
          await host.request(
            "finish-package-guards",
            { budget: Math.min(timeout, 5_000) },
            {
              timeout,
              reply: "package-guards-retired",
              refusals: ["package-break", "package-retirement"],
            },
          );
          guardsRetired = true;
        } catch (cause) {
          if (
            cause?.reason === "package-break" &&
            cause.packageCleanup === undefined
          )
            guardsRetired = true;
          throw cause;
        }
      },
      verifyPackageGuards(phase) {
        assertOpen();
        return checkPackageGuards("package-guards", phase);
      },
    }),
    verify: (checkpoint, phase) => verify(checkpoint, phase),
    close() {
      closing ??= (async () => {
        if (!guardsMayExist || guardsRetired) return host.close();
        try {
          await host.request(
            "retire-package-guards",
            { budget: 5_000 },
            {
              reply: "package-guards-retired",
              refusals: ["package-retirement"],
            },
          );
        } catch (cause) {
          try {
            await host.close();
          } catch (retirement) {
            if (retirement.hostCleanupDiagnostic !== undefined)
              cause.hostCleanupDiagnostic ??= retirement.hostCleanupDiagnostic;
            if (retirement.stage !== undefined)
              cause.packageCleanup ??= {
                stage: retirement.stage,
                nativeStatus: retirement.nativeStatus,
              };
          }
          throw cause;
        }
        return host.close();
      })();
      return closing;
    },
    retired: host.retired,
  });
}
