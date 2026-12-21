import { createHash, randomUUID } from "node:crypto";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { lstat } from "node:fs/promises";

import {
  compareBootEvidence as compareProcessBootEvidence,
  readProcessNamespace,
} from "../platform/index.js";

import {
  actionKeyHash,
  canonicalJson,
  invalidActionRecord,
  runtimeActionIdentity,
} from "./actions.js";
import { atomicWriteFile, readOptionalText, withHeldRecord } from "./files.js";
import { createMutationBoundary } from "./mutation.js";
import { privateStorageFor } from "./private-storage.js";
import {
  observeReserved,
  publishReserved,
  reconcileReserved,
} from "./reserved-publication.js";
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

const reconciliationRequired = (
  message = "Runtime operation requires reconciliation.",
  cause,
) =>
  new RunStoreError(message, {
    cause,
    code: "ERR_RUNTIME_RECONCILIATION_REQUIRED",
  });
const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const OPERATION = /^(admit|activate|release):(.+)$/u;

function receiptFields(record, managed) {
  if (!Object.hasOwn(record.context, "fromRevision")) return ["owner"];
  return managed && record.status === "completed"
    ? ["owner", "fromRevision", "result", "projection"]
    : ["owner", "fromRevision", "result"];
}

function validProjectionProof(value) {
  return (
    exact(value, ["binding", "size", "digest"]) &&
    typeof value.binding === "string" &&
    value.binding.length > 0 &&
    Number.isSafeInteger(value.size) &&
    value.size >= 0 &&
    typeof value.digest === "string" &&
    /^[a-f0-9]{64}$/u.test(value.digest)
  );
}

// Every non-owner receipt check. The owner field is required, but its
// identity is left to the caller. Managed completed receipts also carry the
// proof of the projection they published.
export function validateReceipt(
  record,
  operation,
  id,
  { managed = false } = {},
) {
  const context = record.context;
  const fields = receiptFields(record, managed);
  if (!exact(context, fields))
    throw failure("Runtime action context is invalid.");
  if (fields.length === 1) {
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
    fields.includes("projection") &&
    !validProjectionProof(context.projection)
  )
    throw failure("Runtime receipt projection proof is invalid.");
  if (
    record.status === "completed" &&
    !isDeepStrictEqual(result, record.result)
  )
    throw failure("Runtime receipt disagrees with its intent.");
}

function validateCheckpoint(record, operation, id, options) {
  if (!exact(record.context, receiptFields(record, options?.managed)))
    throw failure("Runtime action context is invalid.");
  ownerIdentity(record.context.owner);
  validateReceipt(record, operation, id, options);
}

// The planned result must agree with every field that the projection state
// published by that operation establishes.
export function validateEstablished(state, context, operation, id) {
  const result = context.result;
  const user = state.users.find((user) => user.id === id);
  if (
    operation === "release"
      ? user !== undefined
      : !isDeepStrictEqual(result.runtime, state.active) ||
        (operation === "activate" &&
          (result.status === "active"
            ? state.activeOperation !== id
            : state.pendingOperation !== id)) ||
        (operation === "admit" &&
          result.status === "admitted" &&
          (user === undefined ||
            !isDeepStrictEqual(user.runtime, result.runtime) ||
            !isDeepStrictEqual(user.owner, context.owner)))
  )
    throw reconciliationRequired(
      "Runtime projection disagrees with its receipt.",
    );
}

const intentDigest = ({ owner, fromRevision, result }) =>
  sha256(canonicalJson({ owner, fromRevision, result }));

const actionRequest = (operation, id, actionArguments) => ({
  key: `runtime-${operation}:${id}`,
  tool: `runtime_${operation}`,
  arguments: actionArguments,
});

// A pure check that reports a refused proof as absent.
function proves(check) {
  try {
    check();
    return true;
  } catch {
    return false;
  }
}

// A projection retirement failure is classified once, by the phase its
// retirement reached: still pending, it retains the reservation and requires
// reconciliation; once entered it is already unconfirmed; after a verified
// retirement a cleanup failure stands as itself.
async function classifyRetirement(retire, operation) {
  try {
    await operation();
  } catch (cause) {
    if (retire.phase === "pending")
      throw reconciliationRequired(
        "Runtime projection retirement requires reconciliation.",
        cause,
      );
    throw cause;
  }
}

// The managed projection effects on the scope's single driver.
export async function openManagedProjection(directory) {
  const storage = await privateStorageFor(directory);
  if (storage === null)
    throw failure("Runtime admission requires private state storage.");
  const path = join(directory, "runtime.json");
  const scope = {
    storage,
    directory,
    target: "runtime.json",
    maxBytes: MAX_BYTES,
  };
  return Object.freeze({
    reconcile: (hooks) => reconcileReserved({ ...scope, ...hooks }),
    hold: (capture, operation) =>
      withHeldRecord(storage, path, MAX_BYTES, capture, () => operation()),
    publish: (text, predecessor, binding, dependent) =>
      publishReserved({ ...scope, text, predecessor, binding, dependent }),
    async observe() {
      await storage.inspectDirectory(directory);
      return observeReserved(scope);
    },
    proof: (capture) => ({
      binding: storage.identityKey(capture.metadata),
      size: Buffer.byteLength(capture.text),
      digest: sha256(capture.text),
    }),
  });
}

// The owner-free projection protocol. Without `openProjection` it keeps the
// POSIX path; with it, every projection effect uses reserved publication and
// every published projection is bound to its exact completed receipt.
export function createRuntimeProjectionProtocol({
  actions,
  mutate,
  openProjection,
}) {
  const managed = openProjection !== undefined;

  // Settles the action's own reservation under its lease; never creates one.
  async function lookup(request) {
    const record = await actions.read(request);
    if (record?.pending !== true) return record;
    return actions.withExistingAction(
      runtimeActionIdentity(request),
      async (action) => action.record,
    );
  }

  // Binds the reserved operation's receipt to its published successor, for
  // fresh and recovered publication alike.
  function verifyOrigin(record, reserved, successor, proof) {
    const { operation, id } = reserved;
    validateReceipt(record, operation, id, { managed: true });
    const context = record.context;
    if (
      !Object.hasOwn(context, "fromRevision") ||
      intentDigest(context) !== reserved.intentDigest ||
      context.fromRevision !== reserved.fromRevision ||
      context.result.id !== reserved.id ||
      (record.status === "completed" &&
        !isDeepStrictEqual(context.projection, proof))
    )
      throw reconciliationRequired(
        "Runtime projection origin disagrees with its reservation.",
      );
    validateEstablished(successor, context, operation, id);
  }

  // Completes or settles the reserved operation's exact receipt, then retires
  // the projection reservation while that receipt stays pinned.
  function recoverOrigin(reserved, successor, hooks) {
    return ({ proof, retire }) =>
      classifyRetirement(retire, async () => {
        const recovered = await actions.withExistingAction(
          {
            keyHash: reserved.keyHash,
            tool: reserved.tool,
            argumentsHash: reserved.argumentsHash,
          },
          async (action) => {
            const record = action.record;
            verifyOrigin(record, reserved, successor, proof);
            await hooks.origin(record, reserved.operation, reserved.id);
            if (record.status === "intent") {
              await action.complete(record.context.result, {
                context: { ...record.context, projection: proof },
              });
              verifyOrigin(action.record, reserved, successor, proof);
            }
            await action.holdReceipt(() => retire());
            return true;
          },
        );
        if (recovered === null)
          throw reconciliationRequired("Runtime projection origin is missing.");
      });
  }

  // A captured projection is usable only while the receipt of its last
  // operation proves it exactly.
  async function assertDurable(projection, capture, state) {
    if (capture === null) return;
    const [, operation, id] = OPERATION.exec(state.lastOperation ?? "") ?? [];
    const tool = `runtime_${operation}`;
    const absent = (cause) =>
      reconciliationRequired(
        "Runtime projection has no durable completed receipt.",
        cause,
      );
    let durable = false;
    try {
      durable =
        operation !== undefined &&
        (await actions.withExistingAction(
          {
            keyHash: actionKeyHash(`runtime-${operation}:${id}`, tool),
            tool,
            argumentsHash: null,
          },
          async ({ record }) =>
            record.status === "completed" &&
            proves(() => {
              validateReceipt(record, operation, id, { managed: true });
              validateEstablished(state, record.context, operation, id);
            }) &&
            record.context.fromRevision === state.revision - 1 &&
            isDeepStrictEqual(
              record.context.projection,
              projection.proof(capture),
            ),
        ));
    } catch (cause) {
      // A malformed or foreign receipt proves nothing; storage, lease and
      // cleanup failures keep their own refusal.
      if (invalidActionRecord(cause)) throw absent(cause);
      throw cause;
    }
    if (durable !== true) throw absent();
  }

  async function openManaged(projection, hooks) {
    let reserved;
    let successor;
    const settled = await projection.reconcile({
      expectBinding(binding) {
        const operation = binding.tool.slice("runtime_".length);
        if (
          !Object.hasOwn(binding, "intentDigest") ||
          binding.keyHash !==
            actionKeyHash(`runtime-${operation}:${binding.id}`, binding.tool)
        )
          throw failure(
            "Runtime projection reservation is not canonical.",
            "ERR_UNSAFE_STATE_FILE",
          );
        reserved = { ...binding, operation };
      },
      expectRecord(text, role) {
        const state = parse(text);
        if (
          role === "successor"
            ? state.revision !== reserved.fromRevision + 1 ||
              state.lastOperation !== `${reserved.operation}:${reserved.id}`
            : state.revision !== reserved.fromRevision
        )
          throw failure(
            "Runtime projection does not match its reservation.",
            "ERR_UNSAFE_STATE_FILE",
          );
        if (role === "successor") successor = state;
      },
      dependent: (published) =>
        recoverOrigin(reserved, successor, hooks)(published),
    });
    const state = parse(settled.capture?.text ?? null);
    await assertDurable(projection, settled.capture, state);
    return { capture: settled.capture, state };
  }

  // The POSIX fallback still recognizes a consumed write after later
  // operations; managed intents have none.
  function consumed(state, planned, operation, id, runtime) {
    return (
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
    );
  }

  function apply(directory, { operation, id, owner, arguments: args }, hooks) {
    const request = actionRequest(operation, id, args);
    const path = join(directory, "runtime.json");
    return mutate(directory, async () => {
      const projection = managed ? await openProjection(directory) : null;
      const { capture, state } = managed
        ? await openManaged(projection, hooks)
        : {
            capture: null,
            state: parse(await readOptionalText(path, { maxBytes: MAX_BYTES })),
          };
      const prior = managed
        ? await lookup(request)
        : await actions.read(request);
      if (prior !== null) await hooks.prior(prior);
      await hooks.before(state, managed ? lookup : actions.read);
      return actions.withAction(
        { ...request, context: { owner } },
        async (action) => {
          await hooks.validate(action.record);
          const recorded = action.record.context;
          if (
            action.record.status === "intent" &&
            recorded.fromRevision !== undefined
          ) {
            if (
              !managed &&
              consumed(state, recorded, operation, id, args.runtime)
            ) {
              await action.complete(recorded.result);
              return action.record.result;
            }
            if (state.revision !== recorded.fromRevision)
              throw reconciliationRequired();
          }
          if (action.record.status === "completed")
            return hooks.completed(action.record, state);
          const result = await hooks.decide(state);
          const planned = { owner, fromRevision: state.revision, result };
          const update = () => action.updateContext(planned);
          await (managed && capture !== null
            ? projection.hold(capture, update)
            : update());
          state.revision += 1;
          state.lastOperation = `${operation}:${id}`;
          const text = `${JSON.stringify(state)}\n`;
          if (
            Buffer.byteLength(text) > MAX_BYTES ||
            state.users.length > MAX_RUNTIME_USERS
          )
            throw failure("Runtime admission capacity is exhausted.");
          const published = parse(text);
          if (managed) {
            validateEstablished(published, planned, operation, id);
            const binding = {
              ...runtimeActionIdentity(request),
              id,
              fromRevision: planned.fromRevision,
              intentDigest: intentDigest(planned),
            };
            await projection.publish(
              text,
              capture,
              binding,
              ({ metadata, proof, retire }) =>
                classifyRetirement(retire, async () => {
                  await hooks.onBoundary();
                  await action.complete(result, {
                    context: { ...planned, projection: proof },
                  });
                  // The receipt must prove the captured successor as the
                  // durable-completion check will.
                  verifyOrigin(
                    action.record,
                    { ...binding, operation },
                    published,
                    projection.proof({ text, metadata }),
                  );
                  await action.holdReceipt(() => retire());
                }),
            );
          } else {
            await atomicWriteFile(path, text);
            await hooks.onBoundary();
            await action.complete(result);
          }
          return deepFreeze(structuredClone(result));
        },
      );
    });
  }

  return Object.freeze({ apply });
}

// This focused state projection uses the existing action intents, leases and
// mutation boundary. It grants no run migration, process custody or Git effects.
export function createRuntimeAdmissionStore({
  rootPath,
  openStorage,
  ensureRoot,
  ensureDirectory,
  actions,
  openProjection,
  hostName,
  processId,
  processIdentity,
  processIsAlive,
  processNamespace = readProcessNamespace,
  compareBootEvidence = compareProcessBootEvidence,
  onPublicationBoundary,
  onBoundary = async () => {},
}) {
  const managed = openProjection !== undefined;
  const ownerOptions = {
    hostName,
    processIdentity,
    processIsAlive,
    compareBootEvidence,
    fail: failure,
  };
  const protocol = createRuntimeProjectionProtocol({
    actions,
    openProjection,
    mutate: createMutationBoundary({
      hostName,
      processId,
      processIdentity,
      processIsAlive,
      processNamespace,
      compareBootEvidence,
      onPublicationBoundary,
      prefix: ".runtime-mutation-",
    }),
  });

  const inspectOwner = (record, observer) =>
    inspectRuntimeOwner(record, observer, ownerOptions);

  async function owner() {
    const identity = ownerIdentity({
      pid: processId,
      hostname: hostName,
      processIdentity: await processIdentity(processId),
      namespace: await processNamespace(processId),
    });
    // Only managed private storage confines the Windows owner form; the
    // POSIX fallback refuses it before any storage effect.
    if (identity.namespace === null && !managed)
      throw failure(
        "Runtime owner cannot be verified.",
        "ERR_RUNTIME_OWNER_UNVERIFIABLE",
      );
    return identity;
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
    // Private storage relies on the adapter inspection of `ensureDirectory`.
    if (!managed) {
      const metadata = await lstat(directory);
      if (
        typeof process.getuid !== "function" ||
        metadata.uid !== process.getuid() ||
        (metadata.mode & 0o7777) !== 0o700
      )
        throw failure("Runtime admission storage must be private and owned.");
    }
    // The recorded owner may always recover. Another owner may recover an
    // activation or release only after that owner is proved dead or
    // replaced, and never an admission.
    async function assertActor(recorded, recordedOperation) {
      if (
        !isDeepStrictEqual(recorded, identity) &&
        (recordedOperation === "admit" ||
          !["dead", "replaced"].includes(
            await inspectOwner(recorded, identity),
          ))
      )
        throw failure(
          "Runtime action belongs to another process.",
          "ERR_RUNTIME_OWNER_UNVERIFIABLE",
        );
    }
    async function validateActor(record) {
      validateCheckpoint(record, operation, id, { managed });
      await assertActor(record.context.owner, operation);
    }
    let live;
    return protocol.apply(
      directory,
      {
        operation,
        id,
        owner: identity,
        arguments: { id, runtime, kind: input.kind ?? null },
      },
      {
        prior: validateActor,
        validate: validateActor,
        async origin(record, recordedOperation) {
          ownerIdentity(record.context.owner);
          await assertActor(record.context.owner, recordedOperation);
        },
        // Pending-activation recovery.
        async before(state, lookup) {
          live = await liveRuntimeUsers(state.users, identity, ownerOptions);
          if (
            operation !== "admit" ||
            live.length !== 0 ||
            state.pendingOperation === null ||
            !isDeepStrictEqual(state.pending, runtime)
          )
            return;
          const pendingId = state.pendingOperation;
          const pendingRequest = {
            key: `runtime-activate:${pendingId}`,
            tool: "runtime_activate",
            arguments: { id: pendingId, runtime: state.pending, kind: null },
          };
          const pending = await lookup(pendingRequest);
          if (!pending) throw failure("Pending activation proof is missing.");
          validateCheckpoint(pending, "activate", pendingId, { managed });
          // A managed promotion requires a completed, reconciled receipt.
          if (managed && pending.status === "intent")
            throw reconciliationRequired(
              "Pending activation requires reconciliation.",
            );
          if (
            pending.context.result?.status !== "deferred" ||
            pending.context.fromRevision >= state.revision
          )
            throw failure("Pending activation proof is invalid.");
          if (pending.status !== "intent") return;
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
        },
        completed(record) {
          if (
            operation === "admit" &&
            record.result.status === "admitted" &&
            !live.some(
              (user) =>
                user.id === id &&
                isDeepStrictEqual(user.owner, identity) &&
                isDeepStrictEqual(user.runtime, runtime),
            )
          )
            throw failure("Completed runtime admission is no longer held.");
          return record.result;
        },
        decide(state) {
          state.users = live;
          if (operation === "release") {
            const user = live.find((user) => user.id === id);
            if (user && !isDeepStrictEqual(user.owner, identity))
              throw failure(
                "Runtime admission belongs to another process.",
                "ERR_RUNTIME_OWNER_UNVERIFIABLE",
              );
            state.users = live.filter((user) => user.id !== id);
            return { status: "released", id };
          }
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
            return {
              status: "deferred",
              id,
              runtime: state.active,
              restartRequired: true,
            };
          }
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
          return {
            status: operation === "admit" ? "admitted" : "active",
            id,
            runtime,
            restartRequired: false,
          };
        },
        onBoundary: () => onBoundary({ operation, id }),
      },
    );
  }

  const empty = () => deepFreeze({ revision: 0, active: null, pending: null });
  const view = (state) =>
    deepFreeze({
      revision: state.revision,
      active: state.active,
      pending: state.pending,
    });

  return Object.freeze({
    async read() {
      const directory = join(rootPath, "runtime-admission");
      if (managed) {
        let observed;
        try {
          observed = await (await openProjection(directory)).observe();
        } catch (error) {
          if (error.code === "ENOENT") return empty();
          throw error;
        }
        if (observed.status === "pending")
          throw reconciliationRequired(
            "Runtime projection publication is pending.",
          );
        return view(parse(observed.capture?.text ?? null));
      }
      let binding;
      try {
        binding = await openStorage(directory);
        const state = parse(
          await readOptionalText(join(binding.anchor, "runtime.json"), {
            maxBytes: MAX_BYTES,
          }),
        );
        await binding.verify();
        return view(state);
      } catch (error) {
        if (error.code === "ENOENT") return empty();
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
