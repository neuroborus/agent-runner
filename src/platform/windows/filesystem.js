// Private Windows filesystem anchor client over the filesystem host. An anchor
// holds one NTFS handle for every component from the drive root, so a held
// name cannot be deleted or renamed away, and it reports identities that
// `verify()` can rebind to their names. Workspace accesses it through Platform.
import { createHash } from "node:crypto";

import {
  anchorError,
  LISTING_LIMIT,
  READ_CHUNK,
  startWindowsFilesystemHost,
} from "./filesystem-host.js";

const RESERVED_DEVICE =
  /^(?:CON|PRN|AUX|NUL|COM[1-9\u00b9\u00b2\u00b3]|LPT[1-9\u00b9\u00b2\u00b3])$/iu;
const FORBIDDEN = /[\\/:*?"<>|\u0000-\u001f]/u;
const DRIVE_PATH = /^([A-Za-z]):\\(.*)$/su;
const LARGE_INTEGER = /^(?:0|[1-9][0-9]{0,18})$/u;
const DWORD = /^(?:0|[1-9][0-9]{0,9})$/u;
const MAX_LARGE_INTEGER = "9223372036854775807";
const MAX_DWORD = "4294967295";
const FILETIME_UNIX_EPOCH = 116_444_736_000_000_000n;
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
const OPEN_REFUSALS = Object.freeze([
  "missing",
  "kind",
  "reparse-point",
  "alias",
  "volume",
  "file-system",
  "denied",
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

// Only a clean first-call no-match or an exhausted unique match can finish
// a literal query. A null match alone carries no absence evidence.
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

// Every operation except `close()` checks its anchor's closure, then the
// session's acceptance, then its arguments, before writing a request. The
// session and anchor `close()` promises are memoized.
export function openWindowsFilesystem(options) {
  return openFilesystem(options, false);
}

// Write operations are private to the sealed-query adapter.
export function openWindowsQueryFilesystem(options) {
  return openFilesystem(options, true);
}

async function openFilesystem({ signal, spawn, timeouts } = {}, queryScratch) {
  const host = await startWindowsFilesystemHost({
    signal,
    spawn,
    timeouts,
    queryScratch,
  });
  // Only FIFO reply decoders update these records. Local close intent and
  // promise continuations can run at different points from native dispatch.
  const readRecords = new Map();
  const refusedFiles = new WeakMap();

  function assertOpen(closed = false) {
    if (closed || !host.accepting()) throw anchorError("closed");
  }

  let guardsMayExist = false;
  let closing;

  function open(kind, fields, operation = "open", timeout) {
    return host.request(
      operation,
      { kind, ...fields },
      {
        reply: "anchor",
        fields: ["anchor", "observation"],
        timeout,
        refusals:
          operation === "create-scratch"
            ? [...OPEN_REFUSALS, "changed"]
            : operation === "open-package"
              ? [...OPEN_REFUSALS, "package-guard", "package-open"]
              : OPEN_REFUSALS,
        decode: ({ anchor, observation }) => {
          const stats = decodeObservation(observation);
          if (
            !Number.isSafeInteger(anchor) ||
            anchor < 0 ||
            (kind === "directory" ? !stats.isDirectory() : !stats.isFile())
          )
            throw anchorError("protocol");
          const opened = createAnchor(
            anchor,
            kind,
            operation === "create-scratch",
          );
          return operation === "open"
            ? opened
            : { anchor: opened, stat: stats };
        },
      },
    );
  }

  function createAnchor(id, kind, create) {
    const state = { closing: null };
    const fileObservations = kind === "file" ? new WeakMap() : null;
    const stat = async (phase) => {
      assertOpen(state.closing !== null);
      return host.request(
        "stat",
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
    // Requests already queued for this anchor settle before its release.
    const close = () => {
      state.closing ??= host.request(
        "release",
        { anchor: id },
        {
          reply: "released",
          refusals: queryScratch ? ["package-retirement"] : [],
          decode: () => {
            readRecords.delete(id);
          },
        },
      );
      return state.closing;
    };
    if (kind === "file") {
      const file = Object.freeze({
        stat,
        read: (options, phase) =>
          read(options, [], undefined, undefined, phase),
        readDigest: (options, selected, checkpoint, phase) =>
          read(options, null, selected, checkpoint, phase),
        close,
        ...(create && { write }),
        ...(queryScratch && {
          async proveProtectedImageSource() {
            assertOpen(state.closing !== null);
            await host.request(
              "verify-image-source",
              { anchor: id },
              { reply: "image-source-verified", refusals: ["denied"] },
            );
          },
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
              refusals: ["changed", "denied"],
              body: data,
            },
          );
        }
      }

      async function read(options, chunks, selected, checkpoint, phase) {
        assertOpen(state.closing !== null);
        const { maxBytes, links } = readOptions(options);
        const fields = { anchor: id, maxBytes, links };
        if (chunks === null) {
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
            if (!readRecords.has(id))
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
              ? await host.request("read", fields, request)
              : await host.request("read-next", { cursor }, request);
        } while (terminal === null);
        return Object.freeze(
          chunks === null
            ? terminal
            : { bytes: Buffer.concat(chunks, total), stats: terminal.stats },
        );
      }
      return file;
    }
    const inventories = new WeakMap();

    async function listDirectory(phase, consume) {
      const packageListing = consume !== undefined;
      const entries = [];
      const byName = new Map();
      let cursor = null;
      const expectation = {
        reply: "page",
        fields: ["cursor", "entries", "observation"],
        refusals: packageListing
          ? ["changed", "limit", "package-retirement", "package-list"]
          : queryScratch
            ? ["changed", "limit", "package-retirement"]
            : ["changed", "limit"],
        decode: ({ cursor: next, entries: page, observation }) => {
          if (
            !Number.isSafeInteger(next) ||
            next < 0 ||
            (cursor !== null && next !== cursor) ||
            !Array.isArray(page) ||
            (observation === null && page.length === 0) ||
            entries.length + page.length > LISTING_LIMIT
          )
            throw anchorError("protocol");
          const stats =
            observation === null ? null : decodeObservation(observation);
          if (stats !== null && !stats.isDirectory())
            throw anchorError("protocol");
          return {
            next,
            page: page.map(decodeListingEntry),
            stats,
            observation,
          };
        },
      };
      let terminal;
      let active = false;
      try {
        do {
          assertOpen(state.closing !== null);
          const request = { ...expectation, timeout: phase?.() };
          terminal =
            cursor === null
              ? await host.request(
                  packageListing ? "package-list" : "list",
                  { anchor: id },
                  request,
                )
              : await host.request("list-next", { cursor }, request);
          cursor = terminal.next;
          active = terminal.stats === null;
          for (const entry of terminal.page) {
            consume?.(entry);
            entries.push(entry);
            byName.set(entry.name, entry);
          }
        } while (active);
      } catch (cause) {
        // The host attempts cursor closure before reporting a listing
        // refusal. Session retirement owns late pages and failed closes.
        if (
          packageListing &&
          active &&
          ![
            "changed",
            "limit",
            "timeout",
            "package-retirement",
            "package-list",
          ].includes(cause?.reason) &&
          host.accepting()
        ) {
          try {
            await host.request(
              "cancel-list",
              { cursor },
              { reply: "list-cancelled", refusals: ["package-retirement"] },
            );
          } catch (cleanup) {
            if (cause instanceof Error) {
              cause.listingCleanupDiagnostic =
                "Windows package listing retirement was unproved.";
              if (cleanup.nativeStatus !== undefined) {
                cause.packageCleanup = {
                  stage: cleanup.stage,
                  nativeStatus: cleanup.nativeStatus,
                };
              }
            }
          }
        }
        throw cause;
      }
      if (byName.size !== entries.length) throw anchorError("changed");
      return {
        stats: terminal.stats,
        observation: terminal.observation,
        byName,
        entries: Object.freeze(entries),
      };
    }

    function requestName(type, name) {
      return host.request(
        type,
        { parent: id, name },
        {
          reply: "name-query",
          fields: ["status", "match", "observation"],
          refusals: ["changed", "query"],
          decode: decodeNameQuery,
        },
      );
    }

    return Object.freeze({
      stat,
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
        if (match !== null) inventory ??= await listDirectory();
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

        const listed = inventory.byName.get(match.name);
        if (listed?.ino !== match.ino || listed.kind !== match.kind)
          throw anchorError("changed");
        return Object.freeze({ stats, entry: Object.freeze(match) });
      },
      async queryRoutingName(name) {
        assertOpen(state.closing !== null);
        assertComponent(name);
        const { stats, match } = await requestName("query-routing-name", name);
        return Object.freeze({ stats, entry: Object.freeze(match) });
      },
      ...(queryScratch && {
        async guardPackageAncestry(phase) {
          assertOpen(state.closing !== null);
          const timeout = phase();
          guardsMayExist = true;
          return host.request(
            "package-root",
            { anchor: id },
            {
              timeout,
              reply: "package-root",
              fields: ["path", "observation"],
              refusals: ["changed", "package-guard", "package-path"],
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
        async openPackage(name, kind, phase) {
          assertOpen(state.closing !== null);
          assertComponent(name);
          return open(kind, { parent: id, name }, "open-package", phase());
        },
        async listPackage(phase, consume) {
          return listDirectory(phase, consume);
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
      close,
    });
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
    ...(queryScratch && {
      async verifyPackageGuards(phase) {
        assertOpen();
        await host.request(
          "package-guards",
          {},
          {
            timeout: phase(),
            reply: "packages-guarded",
            refusals: ["package-break"],
          },
        );
      },
    }),
    async verify(checkpoint, phase) {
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

      const expectation = {
        reply: "verified",
        fields: ["cursor"],
        refusals: ["changed"],
        decode: ({ cursor: next }) => {
          if (
            next !== null &&
            (!Number.isSafeInteger(next) ||
              next < 0 ||
              (cursor !== null && next !== cursor))
          )
            throw anchorError("protocol");

          if (records === undefined) {
            records = [...readRecords.keys()].sort(
              (left, right) => left - right,
            );
          } else if (hasLiveUnit()) {
            const { count } = readRecords.get(records[index]);
            const required = recheck
              ? 1
              : Math.max(1, Math.ceil(count / READ_CHUNK));
            if (++steps === required) {
              index++;
              steps = 0;
            }
          }
          if (hasLiveUnit() !== (next !== null)) throw anchorError("protocol");
          cursor = next;
        },
      };
      const continuation = {
        ...expectation,
        decodeRefusal(id, cause) {
          if (
            cause.reason !== "changed" ||
            !hasLiveUnit() ||
            id !== records[index]
          )
            throw anchorError("protocol");
          refusedFiles.set(cause, readRecords.get(id).file);
        },
      };
      signal?.throwIfAborted();
      if (checkpoint) await checkpoint();
      signal?.throwIfAborted();
      await host.request("verify", {}, { ...expectation, timeout: phase?.() });
      while (cursor !== null) {
        signal?.throwIfAborted();
        if (checkpoint) await checkpoint();
        signal?.throwIfAborted();
        assertOpen();
        await host.request(
          "verify-next",
          { cursor },
          { ...continuation, timeout: phase?.() },
        );
      }
    },
    close() {
      closing ??= (async () => {
        if (!guardsMayExist) return host.close();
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
          } catch {
            cause.hostCleanupDiagnostic =
              "Windows filesystem host retirement was unproved.";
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
