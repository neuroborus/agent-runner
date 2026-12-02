import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { lstat } from "node:fs/promises";

import { readProcessNamespace } from "../platform/index.js";

import { atomicWriteFile, readOptionalText } from "./files.js";
import { createMutationBoundary } from "./mutation.js";
import {
  exactFields as exact,
  inspectRuntimeOwner,
  liveRuntimeUsers,
  MAX_RUNTIME_USERS,
  normalizeRuntimeSelection,
  RUNTIME_USER_KINDS,
  runtimeIdentity as validateRuntimeIdentity,
  runtimeOwnerIdentity,
} from "./runtime-selection/index.js";
import { assertRunId, deepFreeze, RunStoreError } from "./validation.js";

const MAX_BYTES = 256 * 1024;
const failure = (message, code = "ERR_RUNTIME_ADMISSION") =>
  new RunStoreError(message, { code });
const runtimeIdentity = (value) => validateRuntimeIdentity(value, failure);
const ownerIdentity = (value) => runtimeOwnerIdentity(value, failure);

function parse(source) {
  if (source === null)
    return {
      schemaVersion: 2,
      revision: 0,
      lastOperation: null,
      active: null,
      activeOperation: null,
      pending: null,
      pendingOperation: null,
      users: [],
    };
  let value;
  try {
    value = JSON.parse(source);
  } catch {
    throw failure("Runtime admission record is invalid.");
  }
  return normalizeRuntimeSelection(value, failure);
}

function validateCheckpoint(record, operation, id) {
  const context = record.context;
  const planned = Object.hasOwn(context, "fromRevision");
  if (
    !exact(context, planned ? ["owner", "fromRevision", "result"] : ["owner"])
  )
    throw failure("Runtime action context is invalid.");
  ownerIdentity(context.owner);
  if (!planned) {
    if (record.status !== "intent")
      throw failure("Runtime action has no write-ahead proof.");
    return;
  }
  const result = context.result;
  if (
    !Number.isSafeInteger(context.fromRevision) ||
    context.fromRevision < 0 ||
    !result ||
    result.id !== id ||
    !(
      operation === "release"
        ? ["released"]
        : [operation === "admit" ? "admitted" : "active", "deferred"]
    ).includes(result.status)
  )
    throw failure("Runtime write-ahead proof is invalid.");
  if (result.status === "released") {
    if (!exact(result, ["id", "status"]))
      throw failure("Runtime receipt is invalid.");
  } else {
    if (
      !exact(result, ["id", "status", "runtime", "restartRequired"]) ||
      result.restartRequired !== (result.status === "deferred")
    )
      throw failure("Runtime receipt is invalid.");
    runtimeIdentity(result.runtime);
  }
  if (
    record.status === "completed" &&
    !isDeepStrictEqual(result, record.result)
  )
    throw failure("Runtime receipt disagrees with its intent.");
}

// This focused state projection uses the existing action intents, leases and
// mutation boundary. It grants no run migration, process custody or Git effects.
export function createRuntimeAdmissionStore({
  rootPath,
  openStorage,
  ensureRoot,
  ensureDirectory,
  actions,
  hostName,
  processId,
  processIdentity,
  processIsAlive,
  processNamespace = readProcessNamespace,
  onPublicationBoundary,
  onBoundary = async () => {},
}) {
  const ownerOptions = {
    hostName,
    processIdentity,
    processIsAlive,
    fail: failure,
  };
  const mutate = createMutationBoundary({
    hostName,
    processId,
    processIdentity,
    processIsAlive,
    processNamespace,
    onPublicationBoundary,
    prefix: ".runtime-mutation-",
  });

  const inspectOwner = (record, observer) =>
    inspectRuntimeOwner(record, observer, ownerOptions);

  async function owner() {
    return ownerIdentity({
      pid: processId,
      hostname: hostName,
      processIdentity: await processIdentity(processId),
      namespace: await processNamespace(processId),
    });
  }

  async function transaction(operation, input) {
    const allowed =
      operation === "release"
        ? ["id"]
        : operation === "admit"
          ? ["id", "runtime", "kind"]
          : ["id", "runtime"];
    if (
      !input ||
      typeof input !== "object" ||
      Array.isArray(input) ||
      Object.keys(input).some((key) => !allowed.includes(key))
    )
      throw failure("Runtime operation input is invalid.");
    const id =
      input.id === undefined && operation !== "release"
        ? randomUUID()
        : input.id;
    assertRunId(id);
    const identity = await owner();
    const runtime =
      operation === "release" ? null : runtimeIdentity(input.runtime);
    if (operation === "admit" && !RUNTIME_USER_KINDS.includes(input.kind))
      throw failure("Runtime user kind is invalid.");
    const { rootPath } = await ensureRoot();
    const directory = await ensureDirectory(
      join(rootPath, "runtime-admission"),
      "Runtime admission path",
    );
    const metadata = await lstat(directory);
    if (
      typeof process.getuid !== "function" ||
      metadata.uid !== process.getuid() ||
      (metadata.mode & 0o7777) !== 0o700
    )
      throw failure("Runtime admission storage must be private and owned.");
    return mutate(directory, async () => {
      const path = join(directory, "runtime.json");
      const state = parse(
        await readOptionalText(path, { maxBytes: MAX_BYTES }),
      );
      async function validateActor(record) {
        validateCheckpoint(record, operation, id);
        if (
          !isDeepStrictEqual(record.context.owner, identity) &&
          (operation === "admit" ||
            !["dead", "replaced"].includes(
              await inspectOwner(record.context.owner, identity),
            ))
        )
          throw failure(
            "Runtime action belongs to another process.",
            "ERR_RUNTIME_OWNER_UNVERIFIABLE",
          );
      }
      const request = {
        key: `runtime-${operation}:${id}`,
        tool: `runtime_${operation}`,
        arguments: { id, runtime, kind: input.kind ?? null },
      };
      const prior = await actions.read(request);
      if (prior !== null) await validateActor(prior);
      const live = await liveRuntimeUsers(state.users, identity, ownerOptions);
      if (
        operation === "admit" &&
        live.length === 0 &&
        state.pendingOperation !== null &&
        isDeepStrictEqual(state.pending, runtime)
      ) {
        const pendingId = state.pendingOperation;
        const pendingRequest = {
          key: `runtime-activate:${pendingId}`,
          tool: "runtime_activate",
          arguments: { id: pendingId, runtime: state.pending, kind: null },
        };
        const pending = await actions.read(pendingRequest);
        if (!pending) throw failure("Pending activation proof is missing.");
        validateCheckpoint(pending, "activate", pendingId);
        if (
          pending.context.result?.status !== "deferred" ||
          pending.context.fromRevision >= state.revision
        )
          throw failure("Pending activation proof is invalid.");
        if (pending.status === "intent") {
          if (
            !isDeepStrictEqual(pending.context.owner, identity) &&
            !["dead", "replaced"].includes(
              await inspectOwner(pending.context.owner, identity),
            )
          )
            throw failure(
              "Pending activation owner cannot be verified.",
              "ERR_RUNTIME_OWNER_UNVERIFIABLE",
            );
          const recovery = await actions.begin({
            ...pendingRequest,
            context: pending.context,
          });
          try {
            validateCheckpoint(recovery.record, "activate", pendingId);
            if (recovery.record.status !== "completed")
              await recovery.complete(recovery.record.context.result);
          } finally {
            await recovery.release();
          }
        }
      }
      const action = await actions.begin({
        ...request,
        context: { owner: identity },
      });
      try {
        await validateActor(action.record);
        const planned = action.record.context;
        if (
          action.record.status === "intent" &&
          planned.fromRevision !== undefined
        ) {
          if (
            (state.revision === planned.fromRevision + 1 &&
              state.lastOperation === `${operation}:${id}`) ||
            (operation === "activate" &&
              state.revision > planned.fromRevision &&
              ((planned.result.status === "active" &&
                state.activeOperation === id &&
                isDeepStrictEqual(state.active, runtime)) ||
                (planned.result.status === "deferred" &&
                  state.pendingOperation === id &&
                  isDeepStrictEqual(state.pending, runtime))))
          ) {
            await action.complete(planned.result);
            return action.record.result;
          }
          if (state.revision !== planned.fromRevision)
            throw failure(
              "Runtime operation requires reconciliation.",
              "ERR_RUNTIME_RECONCILIATION_REQUIRED",
            );
        }
        state.users = live;
        if (action.record.status === "completed") {
          if (
            operation === "admit" &&
            action.record.result.status === "admitted" &&
            !live.some(
              (user) =>
                user.id === id &&
                isDeepStrictEqual(user.owner, identity) &&
                isDeepStrictEqual(user.runtime, runtime),
            )
          )
            throw failure("Completed runtime admission is no longer held.");
          return action.record.result;
        }
        let result;
        if (operation === "release") {
          const user = live.find((user) => user.id === id);
          if (user && !isDeepStrictEqual(user.owner, identity))
            throw failure(
              "Runtime admission belongs to another process.",
              "ERR_RUNTIME_OWNER_UNVERIFIABLE",
            );
          state.users = live.filter((user) => user.id !== id);
          result = { status: "released", id };
        } else {
          const boundarySelection =
            operation === "admit" && live.length === 0
              ? ((state.pendingOperation !== null ? state.pending : null) ??
                state.active)
              : state.active;
          const conflict =
            live.some((user) => !isDeepStrictEqual(user.runtime, runtime)) ||
            (operation === "admit" &&
              boundarySelection !== null &&
              !isDeepStrictEqual(boundarySelection, runtime));
          if (conflict) {
            if (operation === "activate") {
              state.pending = runtime;
              state.pendingOperation = id;
            }
            result = {
              status: "deferred",
              id,
              runtime: state.active,
              restartRequired: true,
            };
          } else {
            state.active = runtime;
            if (operation === "activate") state.activeOperation = id;
            else if (isDeepStrictEqual(state.pending, runtime))
              state.activeOperation = state.pendingOperation;
            if (
              operation === "activate" ||
              isDeepStrictEqual(state.pending, runtime)
            ) {
              state.pending = null;
              state.pendingOperation = null;
            }
            if (operation === "admit") {
              const prior = live.find((user) => user.id === id);
              if (
                prior &&
                (!isDeepStrictEqual(prior.runtime, runtime) ||
                  prior.kind !== input.kind ||
                  !isDeepStrictEqual(prior.owner, identity))
              )
                throw failure("Runtime admission identity changed.");
              if (!prior)
                state.users.push({
                  id,
                  runtime,
                  kind: input.kind,
                  owner: identity,
                });
            }
            result = {
              status: operation === "admit" ? "admitted" : "active",
              id,
              runtime,
              restartRequired: false,
            };
          }
        }
        await action.updateContext({
          owner: identity,
          fromRevision: state.revision,
          result,
        });
        state.revision += 1;
        state.lastOperation = `${operation}:${id}`;
        const bytes = `${JSON.stringify(state)}\n`;
        if (
          Buffer.byteLength(bytes) > MAX_BYTES ||
          state.users.length > MAX_RUNTIME_USERS
        )
          throw failure("Runtime admission capacity is exhausted.");
        parse(bytes);
        await atomicWriteFile(path, bytes);
        await onBoundary({ operation, id });
        await action.complete(result);
        return deepFreeze(structuredClone(result));
      } finally {
        await action.release();
      }
    });
  }

  return Object.freeze({
    async read() {
      let binding;
      try {
        binding = await openStorage(join(rootPath, "runtime-admission"));
        const state = parse(
          await readOptionalText(join(binding.anchor, "runtime.json"), {
            maxBytes: MAX_BYTES,
          }),
        );
        await binding.verify();
        return deepFreeze({
          revision: state.revision,
          active: state.active,
          pending: state.pending,
        });
      } catch (error) {
        if (error.code === "ENOENT")
          return deepFreeze({ revision: 0, active: null, pending: null });
        throw error;
      } finally {
        await binding?.close();
      }
    },
    admit: (input) => transaction("admit", input),
    activate: (input) => transaction("activate", input),
    release: (id) => transaction("release", { id }),
  });
}
