import { createHash, randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { lstat, mkdir, open, realpath } from "node:fs/promises";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";

import { assertGitSnapshot } from "../git/index.js";
import {
  atomicWriteFile,
  openRegularFile,
  readStableFile,
  syncDirectory,
} from "./files.js";
import { assertRunId, deepFreeze, preservationError } from "./validation.js";

const MAX_MANIFEST_BYTES = 16 * 1024 * 1024;
const STABLE_FIELDS = [
  "dev",
  "ino",
  "mode",
  "uid",
  "gid",
  "nlink",
  "size",
  "mtimeNs",
  "ctimeNs",
];
const DECIMAL = /^(?:0|[1-9][0-9]*)$/u;
const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
const identity = (stat) => ({
  device: String(stat.dev),
  inode: String(stat.ino),
});
const linkOf = ({ fileId, hash, identity: recordIdentity }) => ({
  fileId,
  hash,
  identity: recordIdentity,
});
const recordPath = (runDirectory, fileId) =>
  join(runDirectory, `.preservation-record-${fileId}.json`);
const isObject = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const hasKeys = (value, keys) =>
  isObject(value) && Object.keys(value).sort().join() === keys;
const isDecimal = (value) => typeof value === "string" && DECIMAL.test(value);
const isIdentity = (value) =>
  hasKeys(value, "device,inode") &&
  isDecimal(value.device) &&
  isDecimal(value.inode);
const isSafeRelativePath = (path) =>
  path.length > 0 &&
  !path.includes("\0") &&
  !path.startsWith("/") &&
  path.split("/").every((part) => !["", ".", ".."].includes(part));
function fail() {
  throw preservationError();
}

async function directoryIdentity(path, expected = null) {
  const stat = await lstat(path, { bigint: true });
  const actual = identity(stat);
  if (
    !stat.isDirectory() ||
    stat.uid !== BigInt(process.getuid()) ||
    (stat.mode & 0o777n) !== 0o700n ||
    (await realpath(path)) !== path ||
    (expected !== null && !isDeepStrictEqual(actual, expected))
  )
    fail();
  return actual;
}

async function withDirectory(path, expected, operation) {
  const handle = await open(
    path,
    constants.O_RDONLY | constants.O_DIRECTORY | (constants.O_NOFOLLOW ?? 0),
  );
  try {
    if (
      !isDeepStrictEqual(
        identity(await handle.stat({ bigint: true })),
        expected,
      )
    )
      fail();
    await directoryIdentity(path, expected);
    const result = await operation(`/proc/self/fd/${handle.fd}`);
    await directoryIdentity(path, expected);
    return result;
  } finally {
    await handle.close();
  }
}

// The pin is the path metadata proven to describe the hashed bytes.
async function readJson(path, expectedHash = null, expectedIdentity = null) {
  try {
    const { text, metadata } = await readStableFile(path, MAX_MANIFEST_BYTES);
    if (
      !metadata.isFile() ||
      metadata.nlink !== 1n ||
      metadata.uid !== BigInt(process.getuid()) ||
      (metadata.mode & 0o777n) !== 0o600n ||
      (expectedIdentity !== null &&
        !isDeepStrictEqual(identity(metadata), expectedIdentity)) ||
      (expectedHash !== null && digest(text) !== expectedHash)
    )
      fail();
    return { value: JSON.parse(text), pin: { path, metadata } };
  } catch (cause) {
    throw preservationError(cause);
  }
}

// A fresh stat is never proof; it only confirms that pinned evidence survives.
async function assertPinned(pins) {
  try {
    for (const { path, metadata } of pins) {
      const current = await lstat(path, { bigint: true });
      if (STABLE_FIELDS.some((key) => current[key] !== metadata[key])) fail();
    }
  } catch (cause) {
    throw preservationError(cause);
  }
}

async function writeJson(path, value) {
  const source = JSON.stringify(value) + "\n";
  if (Buffer.byteLength(source) > MAX_MANIFEST_BYTES) fail();
  await atomicWriteFile(path, source);
  return digest(source);
}

async function writeRecord(runDirectory, record) {
  const fileId = randomUUID();
  const path = recordPath(runDirectory, fileId);
  const hash = await writeJson(path, record);
  const { pin } = await readJson(path, hash);
  return { link: { fileId, hash, identity: identity(pin.metadata) }, pin };
}

function assertRecordLink(link) {
  if (
    !hasKeys(link, "fileId,hash,identity") ||
    typeof link.hash !== "string" ||
    !/^[a-f0-9]{64}$/u.test(link.hash) ||
    !isIdentity(link.identity)
  )
    fail();
  try {
    assertRunId(link.fileId);
  } catch (cause) {
    throw preservationError(cause);
  }
}

function readLink(runDirectory, link) {
  assertRecordLink(link);
  return readJson(
    recordPath(runDirectory, link.fileId),
    link.hash,
    link.identity,
  );
}

function assertPreparedEntry(entry) {
  if (
    !hasKeys(entry, "ancestors,identity,ready") ||
    typeof entry.ready !== "boolean" ||
    (entry.identity === null ? entry.ready : !isIdentity(entry.identity)) ||
    !isObject(entry.ancestors) ||
    ![Object.prototype, null].includes(
      Object.getPrototypeOf(entry.ancestors),
    ) ||
    Object.entries(entry.ancestors).some(
      ([path, binding]) =>
        !isSafeRelativePath(path) || (binding !== null && !isIdentity(binding)),
    )
  )
    fail();
}

// Matches the Git writer: identities and readiness are never withdrawn, and
// only a null parent binding may later become an identity.
function assertSuccessor(previous, next) {
  if (
    (previous.identity !== null &&
      !isDeepStrictEqual(previous.identity, next.identity)) ||
    (previous.ready && !next.ready) ||
    Object.entries(previous.ancestors).some(
      ([path, binding]) =>
        !Object.hasOwn(next.ancestors, path) ||
        (binding !== null && !isDeepStrictEqual(binding, next.ancestors[path])),
    )
  )
    fail();
}

function writeIndex(key, length) {
  if (!isDecimal(key) || Number(key) >= length) fail();
  return Number(key);
}

// Legacy base, then batches oldest to newest, then the head entry.
function foldPrepared(layers, length) {
  const prepared = {};
  for (const layer of layers) {
    if (!isObject(layer)) fail();
    for (const [key, entry] of Object.entries(layer)) {
      writeIndex(key, length);
      assertPreparedEntry(entry);
      if (Object.hasOwn(prepared, key)) assertSuccessor(prepared[key], entry);
      prepared[key] = entry;
    }
  }
  return prepared;
}

function assertRestoreIntent(intent, preservationId, request) {
  if (
    intent?.schemaVersion !== 1 ||
    intent.kind !== "restore" ||
    intent.preservationId !== preservationId ||
    Object.keys(intent).sort().join() !==
      "complete,kind,operation,prepared,preservationId,request,result,schemaVersion" ||
    !isDeepStrictEqual(intent.request, request) ||
    typeof intent.complete !== "boolean" ||
    !intent.prepared ||
    !isDeepStrictEqual(intent.operation?.snapshot, request.expectedSnapshot) ||
    !Array.isArray(intent.operation.writes)
  )
    fail();
}

function assertRestoredSnapshot(result, projectPath) {
  try {
    assertGitSnapshot(result);
  } catch (cause) {
    throw preservationError(cause);
  }
  if (result.projectPath !== projectPath) fail();
}

function protectedPaths(state) {
  return [
    state.taskPath,
    ...(state.projectConfigurationProtection
      ? [state.projectConfigurationProtection.path]
      : []),
  ];
}

// Separate from executionResource: no cancellation or transient cleanup path
// owns these bytes. The phase files form a write-ahead preservation journal.
export function createPreservationStore({
  withLease,
  getRunDirectory,
  loadRun,
  onBoundary,
}) {
  // Only small immutable record references enter state JSON. Each publication is
  // journaled before it can authorize capture progress or a destructive write.
  async function readRecord(runDirectory, state, id) {
    assertRunId(id);
    const reference = state.preservationRecords.find(
      (entry) => entry.id === id,
    );
    if (!reference) return null;
    return {
      ...(await readJson(
        recordPath(runDirectory, reference.fileId),
        reference.hash,
        reference.identity,
      )),
      reference,
    };
  }

  // Unpublished files grant nothing. `beforePublish` receives the readback pin.
  async function persistRecord(session, id, record, beforePublish) {
    const { link, pin } = await writeRecord(session.runDirectory, record);
    await beforePublish?.(pin);
    const reference = { id, ...link };
    await session.publish(reference);
    return { reference, pin };
  }

  async function load(runDirectory, state, id) {
    const { value: record, reference } =
      (await readRecord(runDirectory, state, id)) ?? {};
    if (
      !record ||
      record.kind !== "capture" ||
      record.schemaVersion !== 1 ||
      record.runId !== state.runId ||
      record.preservationId !== id ||
      Object.keys(record).sort().join() !==
        "binding,directoryId,identity,kind,preservationId,ready,runId,schemaVersion" ||
      !record.binding ||
      Object.keys(record.binding).sort().join() !== "revision,snapshot" ||
      !Number.isSafeInteger(record.binding.revision) ||
      record.binding.revision < 1 ||
      record.binding.snapshot?.projectPath !== state.projectPath ||
      (record.directoryId === null) !== (record.identity === null) ||
      (record.directoryId === null && record.ready !== null)
    )
      fail();
    if (record.directoryId === null)
      return { record, path: null, runDirectory, reference };
    assertRunId(record.directoryId);
    const path = join(runDirectory, `.preservation-${record.directoryId}`);
    await directoryIdentity(path, record.identity);
    return { path, record, runDirectory, reference };
  }

  function blobs(path, descriptors, expectedIdentity) {
    return {
      async write(entry, bytes) {
        if (digest(bytes) !== entry.hash || bytes.length !== entry.size) fail();
        if (Object.hasOwn(descriptors, entry.hash)) return;
        await withDirectory(path, expectedIdentity, async (root) => {
          const blobPath = join(root, entry.hash);
          await atomicWriteFile(blobPath, bytes);
          descriptors[entry.hash] = {
            identity: identity(await lstat(blobPath, { bigint: true })),
            size: bytes.length,
          };
        });
      },
      async read(entry) {
        if (!/^[a-f0-9]{64}$/u.test(entry.hash)) fail();
        const saved = descriptors[entry.hash];
        if (!saved || saved.size !== entry.size) fail();
        return withDirectory(path, expectedIdentity, async (root) => {
          const blobPath = join(root, entry.hash);
          const handle = await openRegularFile(blobPath, constants.O_RDONLY);
          try {
            const before = await handle.stat({ bigint: true });
            if (
              !isDeepStrictEqual(identity(before), saved.identity) ||
              before.uid !== BigInt(process.getuid()) ||
              (before.mode & 0o777n) !== 0o600n ||
              before.size !== BigInt(saved.size)
            )
              fail();
            const bytes = await handle.readFile();
            const after = await handle.stat({ bigint: true });
            const named = await lstat(blobPath, { bigint: true });
            if (
              !isDeepStrictEqual(identity(named), saved.identity) ||
              named.nlink !== 1n ||
              named.ctimeNs !== after.ctimeNs ||
              before.mtimeNs !== after.mtimeNs ||
              before.ctimeNs !== after.ctimeNs ||
              digest(bytes) !== entry.hash ||
              bytes.length !== entry.size
            )
              fail();
            return bytes;
          } finally {
            await handle.close();
          }
        });
      },
    };
  }

  async function verified(saved) {
    async function assertRecordUnchanged() {
      const { runDirectory, reference } = saved;
      await readJson(
        recordPath(runDirectory, reference.fileId),
        reference.hash,
        reference.identity,
      );
    }
    await assertRecordUnchanged();
    const { ready } = saved.record;
    if (
      !ready ||
      Object.keys(ready).sort().join() !==
        "identity,manifestHash,manifestIdentity,payloadId" ||
      typeof ready.payloadId !== "string" ||
      !/^[a-f0-9]{64}$/u.test(ready.manifestHash)
    )
      fail();
    assertRunId(ready.payloadId);
    const path = join(saved.path, ready.payloadId);
    await directoryIdentity(path, ready.identity);
    const manifestPath = join(path, "manifest.json");
    const manifestStat = await lstat(manifestPath, { bigint: true });
    if (!isDeepStrictEqual(identity(manifestStat), ready.manifestIdentity))
      fail();
    const { value: payload } = await withDirectory(
      path,
      ready.identity,
      (root) => readJson(join(root, "manifest.json"), ready.manifestHash),
    );
    if (
      !payload ||
      Object.keys(payload).sort().join() !== "blobs,manifest" ||
      !payload.blobs ||
      !payload.manifest ||
      !Array.isArray(payload.manifest.entries) ||
      payload.manifest.projectPath !==
        saved.record.binding.snapshot.projectPath ||
      payload.manifest.baseHead !== saved.record.binding.snapshot.head ||
      payload.manifest.contentFingerprint !==
        saved.record.binding.snapshot.contentFingerprint
    )
      fail();
    async function assertManifestUnchanged() {
      const current = await lstat(manifestPath, { bigint: true }).catch(
        (cause) => {
          if (cause.code !== "ENOENT") throw cause;
          return null;
        },
      );
      if (
        current === null ||
        STABLE_FIELDS.some((key) => manifestStat[key] !== current[key])
      )
        fail();
    }
    const payloadBlobs = blobs(path, payload.blobs, ready.identity);
    const storage = {
      read: (entry) =>
        withDirectory(saved.path, saved.record.identity, async () => {
          await assertRecordUnchanged();
          await assertManifestUnchanged();
          const bytes = await payloadBlobs.read(entry);
          await assertManifestUnchanged();
          await assertRecordUnchanged();
          return bytes;
        }),
    };
    for (const pair of payload.manifest.entries) {
      if (!pair?.before || !pair.after) fail();
      for (const entry of [pair.before, pair.after])
        if (entry.kind !== "deleted") await storage.read(entry);
    }
    await directoryIdentity(saved.path, saved.record.identity);
    await directoryIdentity(path, ready.identity);
    await assertManifestUnchanged();
    await assertRecordUnchanged();
    return {
      manifest: payload.manifest,
      storage,
      source: {
        manifestPath,
        manifestHash: ready.manifestHash,
        blobDirectory: path,
      },
    };
  }

  async function capture(
    lease,
    {
      preservationId,
      expectedRevision,
      expectedSnapshot,
      worktreeLease,
      git,
      signal,
    },
  ) {
    return withLease(lease, worktreeLease, async (session) => {
      const { runDirectory, state } = session;
      assertRunId(preservationId);
      const binding = {
        revision: expectedRevision,
        snapshot: expectedSnapshot,
      };
      let saved;
      if (state.preservationRecords.some(({ id }) => id === preservationId)) {
        saved = await load(runDirectory, state, preservationId);
        if (!isDeepStrictEqual(saved.record.binding, binding)) fail();
      } else {
        if (
          state.revision !== expectedRevision ||
          expectedSnapshot?.projectPath !== state.projectPath
        )
          fail();
        await git.assertUnchanged(expectedSnapshot);
        saved = {
          path: null,
          runDirectory,
          record: {
            schemaVersion: 1,
            kind: "capture",
            runId: state.runId,
            preservationId,
            binding,
            directoryId: null,
            identity: null,
            ready: null,
          },
        };
        ({ reference: saved.reference } = await persistRecord(
          session,
          preservationId,
          saved.record,
        ));
      }
      if (saved.record.ready === null) {
        await onBoundary({ phase: "capture-intent", preservationId });
        signal?.throwIfAborted();
        if (saved.path === null) {
          const directoryId = randomUUID();
          const path = join(runDirectory, `.preservation-${directoryId}`);
          await mkdir(path, { mode: 0o700 });
          await syncDirectory(runDirectory);
          const record = {
            ...saved.record,
            directoryId,
            identity: await directoryIdentity(path),
          };
          const { reference } = await persistRecord(
            session,
            preservationId,
            record,
          );
          saved = { path, record, runDirectory, reference };
          await onBoundary({ phase: "storage-allocated", preservationId });
        }

        // Each interrupted capture retains its owned attempt; never adopt partial storage.
        const payloadId = randomUUID();
        const path = join(saved.path, payloadId);
        await withDirectory(saved.path, saved.record.identity, (root) =>
          mkdir(join(root, payloadId), { mode: 0o700 }),
        );
        const payloadIdentity = await directoryIdentity(path);
        const descriptors = {};
        const storage = blobs(path, descriptors, payloadIdentity);
        const manifest = await git.captureChanges({
          expectedSnapshot,
          writeBlob: storage.write,
          signal,
          protectedPaths: protectedPaths(state),
        });
        const manifestHash = await withDirectory(
          path,
          payloadIdentity,
          (root) =>
            writeJson(join(root, "manifest.json"), {
              manifest,
              blobs: descriptors,
            }),
        );
        await directoryIdentity(path, payloadIdentity);
        const record = {
          ...saved.record,
          ready: {
            payloadId,
            identity: payloadIdentity,
            manifestHash,
            manifestIdentity: identity(
              await lstat(join(path, "manifest.json"), { bigint: true }),
            ),
          },
        };
        // Read back every saved byte before publishing authority for removal.
        await verified({ ...saved, record });
        await directoryIdentity(saved.path, saved.record.identity);
        await syncDirectory(saved.path);
        ({ reference: saved.reference } = await persistRecord(
          session,
          preservationId,
          record,
        ));
        saved.record = record;
        await onBoundary({ phase: "captured", preservationId });
      }
      await verified(saved);
      return deepFreeze(structuredClone(saved.record));
    });
  }

  // Each head depends on the intent plus logarithmic settled batches. Every
  // dependency is read once by hash and pinned before application resumes.
  async function loadRestoration(runDirectory, published, id, request) {
    const { value: head, pin, reference } = published;
    if (head?.kind === "restore") {
      assertRestoreIntent(head, id, request);
      if (head.complete)
        return { complete: true, result: head.result, pins: [pin] };
      return {
        complete: false,
        intent: { record: head, link: linkOf(reference), pin },
        head: null,
        batches: [],
        prepared: foldPrepared([head.prepared], head.operation.writes.length),
      };
    }
    const keys = {
      "restore-checkpoint":
        "batches,index,intent,kind,prepared,preservationId,schemaVersion",
      "restore-complete": "intent,kind,preservationId,result,schemaVersion",
    };
    if (
      !isObject(head) ||
      typeof head.kind !== "string" ||
      !Object.hasOwn(keys, head.kind) ||
      !hasKeys(head, keys[head.kind]) ||
      head.schemaVersion !== 1 ||
      head.preservationId !== id
    )
      fail();
    const intent = await readLink(runDirectory, head.intent);
    assertRestoreIntent(intent.value, id, request);
    if (intent.value.complete) fail();
    if (head.kind === "restore-complete") {
      assertRestoredSnapshot(head.result, request.expectedSnapshot.projectPath);
      return { complete: true, result: head.result, pins: [intent.pin, pin] };
    }
    const { length } = intent.value.operation.writes;
    if (
      !Number.isSafeInteger(head.index) ||
      head.index < 0 ||
      head.index >= length ||
      !Array.isArray(head.batches)
    )
      fail();
    const batches = [];
    for (const link of head.batches) {
      const { value: batch, pin: batchPin } = await readLink(
        runDirectory,
        link,
      );
      if (
        !hasKeys(
          batch,
          "entries,intent,kind,level,preservationId,schemaVersion",
        ) ||
        batch.schemaVersion !== 1 ||
        batch.kind !== "restore-batch" ||
        batch.preservationId !== id ||
        !isDeepStrictEqual(batch.intent, head.intent) ||
        !Number.isSafeInteger(batch.level) ||
        batch.level < 0 ||
        batch.level > Math.ceil(Math.log2(length)) ||
        !isObject(batch.entries)
      )
        fail();
      const indices = Object.keys(batch.entries).map((key) =>
        writeIndex(key, length),
      );
      if (indices.length !== 2 ** batch.level) fail();
      const first = indices.reduce((left, right) => Math.min(left, right));
      const last = indices.reduce((left, right) => Math.max(left, right));
      const previous = batches.at(-1);
      // Binary-counter shape: strictly decreasing levels over ordered ranges.
      if (
        Object.values(batch.entries).some((entry) => entry?.ready !== true) ||
        last >= head.index ||
        (previous !== undefined &&
          (previous.level <= batch.level || previous.last >= first))
      )
        fail();
      batches.push({ ...batch, first, last, link, pin: batchPin });
    }
    return {
      complete: false,
      intent: { record: intent.value, link: head.intent, pin: intent.pin },
      head: { record: head, pin },
      batches,
      prepared: foldPrepared(
        [
          intent.value.prepared,
          ...batches.map(({ entries }) => entries),
          { [head.index]: head.prepared },
        ],
        length,
      ),
    };
  }

  async function restore(
    lease,
    {
      preservationId,
      operationId,
      expectedSnapshot,
      paths,
      target,
      worktreeLease,
      git,
      signal,
    },
    reconcileOnly = false,
  ) {
    assertRunId(operationId);
    const restoreWithinLease = async (session) => {
      const { runDirectory, state } = session;
      const saved = await load(runDirectory, state, preservationId);
      const { manifest, storage } = await verified(saved);
      const request = { expectedSnapshot, paths, target };
      const receipt = (result) =>
        deepFreeze({ preservationId, operationId, complete: true, result });
      const published = await readRecord(runDirectory, state, operationId);
      if (published === null && reconcileOnly) return null;
      let progress;
      if (published === null) {
        if (
          expectedSnapshot?.projectPath !== state.projectPath ||
          operationId === preservationId
        )
          fail();
        const operation = await git.prepareRestoration({
          manifest,
          expectedSnapshot,
          paths,
          target,
          protectedPaths: protectedPaths(state),
        });
        // The only record carrying the operation; it is never rewritten.
        const record = {
          schemaVersion: 1,
          kind: "restore",
          preservationId,
          request,
          operation,
          prepared: {},
          complete: false,
          result: null,
        };
        const { reference, pin } = await persistRecord(
          session,
          operationId,
          record,
          (own) => assertPinned([own]),
        );
        await assertPinned([pin]);
        progress = {
          intent: { record, link: linkOf(reference), pin },
          head: null,
          batches: [],
          prepared: {},
        };
      } else {
        progress = await loadRestoration(
          runDirectory,
          published,
          preservationId,
          request,
        );
        if (progress.complete) {
          // The receipt and its intent must survive every read of the replay.
          await assertPinned(progress.pins);
          return receipt(progress.result);
        }
      }
      const { length } = progress.intent.record.operation.writes;
      const assertRestorationUnchanged = (extraPins = []) =>
        assertPinned([
          progress.intent.pin,
          ...(progress.head === null ? [] : [progress.head.pin]),
          ...progress.batches.map(({ pin }) => pin),
          ...extraPins,
        ]);
      // A dependency, candidate batch or read-back record that changes before
      // publication keeps the prior head. After journaling, a failed check stops
      // the live call while recovery starts from the newly published head.
      async function publishRecord(record, extraPins = []) {
        await assertRestorationUnchanged(extraPins);
        const { pin } = await persistRecord(
          session,
          operationId,
          record,
          (own) => assertRestorationUnchanged([...extraPins, own]),
        );
        await assertRestorationUnchanged([...extraPins, pin]);
        return pin;
      }
      await onBoundary({
        phase: "restore-intent",
        preservationId,
        operationId,
      });
      const result = await git.applyRestoration({
        operation: progress.intent.record.operation,
        operationId,
        signal,
        async readBlob(entry) {
          await assertRestorationUnchanged();
          const bytes = await storage.read(entry);
          await assertRestorationUnchanged();
          return bytes;
        },
        readPrepared: (index) => progress.prepared[index] ?? null,
        async recordPrepared(index, preparedEntry) {
          writeIndex(String(index), length);
          assertPreparedEntry(preparedEntry);
          if (Object.hasOwn(progress.prepared, index))
            assertSuccessor(progress.prepared[index], preparedEntry);
          const { head } = progress;
          const batches = [...progress.batches];
          const extraPins = [];
          if (head !== null && index < head.record.index) fail();
          if (head !== null && index > head.record.index) {
            // Settle the outgoing entry into exactly one candidate batch.
            const settled = head.record.index;
            const entry = head.record.prepared;
            if (!entry.ready || entry.identity === null) fail();
            let level = 0;
            let first = settled;
            let entries = { [settled]: entry };
            while (batches.at(-1)?.level === level) {
              const previous = batches.pop();
              entries = { ...previous.entries, ...entries };
              first = previous.first;
              level += 1;
            }
            await assertRestorationUnchanged();
            const written = await writeRecord(runDirectory, {
              schemaVersion: 1,
              kind: "restore-batch",
              preservationId,
              intent: progress.intent.link,
              level,
              entries,
            });
            batches.push({ level, entries, first, last: settled, ...written });
            extraPins.push(written.pin);
          }
          const record = {
            schemaVersion: 1,
            kind: "restore-checkpoint",
            preservationId,
            intent: progress.intent.link,
            batches: batches.map(({ link }) => link),
            index,
            prepared: preparedEntry,
          };
          const pin = await publishRecord(record, extraPins);
          progress = {
            ...progress,
            head: { record, pin },
            batches,
            prepared: { ...progress.prepared, [index]: preparedEntry },
          };
          await onBoundary({
            phase: preparedEntry.ready
              ? "path-prepared"
              : preparedEntry.identity === null
                ? "path-preparing"
                : "path-created",
            preservationId,
            operationId,
            index,
          });
          // Git may create a parent next, so the boundary cannot hand it a
          // changed checkpoint.
          await assertRestorationUnchanged();
        },
        onApplied: (index) =>
          onBoundary({
            phase: "path-applied",
            preservationId,
            operationId,
            index,
          }),
      });
      await verified(saved);
      assertRestoredSnapshot(result, expectedSnapshot.projectPath);
      const pin = await publishRecord({
        schemaVersion: 1,
        kind: "restore-complete",
        preservationId,
        intent: progress.intent.link,
        result,
      });
      await onBoundary({ phase: "restored", preservationId, operationId });
      // The receipt supersedes the checkpoint head and its batches.
      await assertPinned([progress.intent.pin, pin]);
      return receipt(result);
    };
    return withLease(
      lease,
      worktreeLease,
      restoreWithinLease,
      reconcileOnly ? operationId : null,
    );
  }

  async function read(runId, preservationId, { includeSources = false } = {}) {
    if (typeof includeSources !== "boolean") fail();
    const saved = await load(
      await getRunDirectory(runId),
      await loadRun(runId),
      preservationId,
    );
    const payload = saved.record.ready === null ? null : await verified(saved);
    if (!includeSources) return deepFreeze(structuredClone(saved.record));
    if (payload === null) fail();
    return deepFreeze({
      record: structuredClone(saved.record),
      changes: payload.manifest.entries,
      source: payload.source,
    });
  }
  return Object.freeze({
    capture,
    restore: (lease, request) => restore(lease, request),
    reconcile: (lease, request) => restore(lease, request, true),
    read,
  });
}
