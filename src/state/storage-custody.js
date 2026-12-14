import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";

import {
  ADAPTER_FAILURE_CLASS,
  CODEX_STORAGE_IDENTITY,
  normalizeFailureRecord,
  PROVIDER_REGISTRY,
} from "../agents/index.js";
import { recordObservations } from "./observations.js";
import { assertRunCanAdvance, stopBlocksExecution } from "./stop-policy.js";
import {
  deepFreeze,
  normalizeRunState,
  RUN_STATE_SCHEMA_VERSION,
  RunStoreError,
} from "./validation.js";

const STORAGE_VERSION = 34;
const names = ["tmp", "cache", "runtime"];
const digest = /^[a-f0-9]{64}$/u;
const id =
  /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const code = "ERR_EXECUTION_RESOURCE_UNVERIFIABLE";
const message = "Codex writable-attempt storage custody is held.";
const provider = PROVIDER_REGISTRY.list().find(
  (descriptor) => descriptor.resources?.identity === CODEX_STORAGE_IDENTITY,
);
const clearKinds = {
  "fenced-non-issuance": "storage-creation-fenced",
  "synced-removal": "storage-removal-confirmed",
  "retained-without-removal": "storage-retained",
};

const retentionMessages = Object.freeze({
  "helper-unavailable":
    "Codex writable-attempt scratch retained because cleanup authority was unavailable.",
  "stopped-before-removal":
    "Codex writable-attempt scratch retained after a stop before removal.",
});

export function storageCustodyError(cause) {
  return new RunStoreError(message, { code, cause });
}

export function hasStorageCustody(resource) {
  return resource?.commandIdentity === CODEX_STORAGE_IDENTITY;
}

function hasFields(value, fields) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function validIdentity(value, root = false) {
  return (
    hasFields(
      value,
      root ? ["path", "device", "inode"] : ["device", "inode"],
    ) &&
    [value.device, value.inode].every(
      (part) => typeof part === "string" && /^\d{1,32}$/u.test(part),
    )
  );
}

export function normalizeStorageCustody(value, schemaVersion) {
  if (
    schemaVersion < STORAGE_VERSION ||
    !hasFields(value, [
      "id",
      "hostname",
      "commandIdentity",
      "phase",
      "path",
      "root",
      "directory",
      "children",
      "role",
      "turnRevision",
    ]) ||
    typeof value.id !== "string" ||
    !id.test(value.id) ||
    typeof value.hostname !== "string" ||
    value.hostname.length < 1 ||
    value.hostname.length > 255 ||
    /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/u.test(value.hostname) ||
    !["allocating", "allocated"].includes(value.phase) ||
    !validIdentity(value.root, true) ||
    typeof value.root.path !== "string" ||
    !/^\/tmp\/agent-runner-codex-(?:0|[1-9]\d{0,9})$/u.test(value.root.path) ||
    value.path !==
      join(value.root.path, `agent-runner-codex-workspace-${value.id}`) ||
    typeof value.role !== "string" ||
    !/^[a-z][a-zA-Z0-9-]{0,63}$/u.test(value.role) ||
    !Number.isSafeInteger(value.turnRevision) ||
    value.turnRevision < 1 ||
    (value.phase === "allocating"
      ? value.directory !== null || value.children !== null
      : !validIdentity(value.directory) ||
        !hasFields(value.children, names) ||
        names.some((name) => !validIdentity(value.children[name])) ||
        [value.directory, ...Object.values(value.children)].some(
          (entry) => entry.device !== value.root.device,
        ) ||
        new Set(
          [value.root, value.directory, ...Object.values(value.children)].map(
            ({ inode }) => inode,
          ),
        ).size !== 5)
  )
    throw new RunStoreError("Invalid Codex storage record.", {
      code: "ERR_INVALID_RUN_STATE",
    });
  return structuredClone(value);
}

function activeBinding(state, start, resource) {
  return (
    state.activeTurn?.role === resource.role &&
    state.roles[resource.role]?.backend === provider.id &&
    start?.previousRevision === resource.turnRevision - 1
  );
}

function validClear(before, witness, event, prefixDigest) {
  const retained = witness?.kind === "retained-without-removal";
  return (
    hasFields(witness, [
      "kind",
      "resource",
      "previousRevision",
      "prefixDigest",
      ...(retained ? ["reason", "writableLoss"] : []),
      ...(retained && Object.hasOwn(witness, "possibleWriteFailure")
        ? ["possibleWriteFailure"]
        : []),
    ]) &&
    (!retained ||
      (before.phase === "allocated" &&
        typeof witness.reason === "string" &&
        Object.hasOwn(retentionMessages, witness.reason) &&
        event.activity.message === retentionMessages[witness.reason])) &&
    typeof witness.kind === "string" &&
    Object.hasOwn(clearKinds, witness.kind) &&
    clearKinds[witness.kind] === event.activity?.kind &&
    (witness.kind !== "fenced-non-issuance" || before.phase === "allocating") &&
    witness.previousRevision === event.revision - 1 &&
    typeof witness.prefixDigest === "string" &&
    digest.test(witness.prefixDigest) &&
    witness.prefixDigest === prefixDigest &&
    isDeepStrictEqual(witness.resource, before)
  );
}

function assertPossibleWriteFailure(value, state, resource) {
  if (
    !hasFields(value, ["code", "failure"]) ||
    typeof value.code !== "string" ||
    !/^[A-Z0-9_]{1,64}$/u.test(value.code)
  )
    throw storageCustodyError();
  const failure = normalizeFailureRecord(value.failure, [
    ...provider.failures.classes,
  ]);
  if (failure.checkpoint !== "turn" || failure.effect === "none")
    throw storageCustodyError();
  if (
    value.code === "ERR_CODEX_STRUCTURED_OUTPUT" &&
    (failure.failureClass !== ADAPTER_FAILURE_CLASS ||
      failure.outcome !== "rejected" ||
      failure.retry !== "terminal" ||
      failure.effect !== "possible" ||
      Object.keys(failure).length !== 5)
  )
    throw storageCustodyError();
  const expiry = state.inactivityRecovery;
  if (
    value.code === "ERR_PROVIDER_INACTIVE" &&
    (expiry?.role !== resource.role ||
      expiry.status !== "expired" ||
      !(expiry.expiryRevision > resource.turnRevision))
  )
    throw storageCustodyError();
}

export function assertStorageContinuity(
  previous,
  event,
  prefixDigest,
  start,
  resolveStopBoundary,
) {
  const prior = previous?.state;
  const before = prior?.executionResource;
  const after = event.state.executionResource;
  const witness = event.resourceWitness;
  const claimsClear =
    event.activity?.phase === "execution" &&
    Object.values(clearKinds).includes(event.activity.kind);
  const startsRetirement =
    event.activity?.phase === "execution" &&
    event.activity.kind === "storage-retirement-started";
  if (!hasStorageCustody(before) && !hasStorageCustody(after)) {
    if (witness === undefined && !claimsClear && !startsRetirement) return;
    throw storageCustodyError();
  }
  if (previous === null || event.schemaVersion < STORAGE_VERSION)
    throw storageCustodyError();
  if (isDeepStrictEqual(before, after)) {
    if (startsRetirement) {
      if (
        witness === undefined &&
        event.activity.actor === "runner" &&
        prior.preparation == null &&
        prior.executionProcess === null &&
        event.state.executionProcess?.processIdentity != null &&
        event.state.executionProcess.namespaceId != null &&
        activeBinding(prior, start, before) &&
        isDeepStrictEqual(event.state, {
          ...prior,
          executionProcess: event.state.executionProcess,
          revision: event.revision,
          updatedAt: event.state.updatedAt,
        })
      )
        return;
      throw storageCustodyError();
    }
    if (
      witness !== undefined ||
      claimsClear ||
      (event.state.executionProcess !== null &&
        (prior.executionProcess === null
          ? before.phase !== "allocated" || !activeBinding(prior, start, before)
          : !isDeepStrictEqual(
              prior.executionProcess,
              event.state.executionProcess,
            )))
    )
      throw storageCustodyError();
    return;
  }
  const activity = event.activity;
  const unchanged = isDeepStrictEqual(event.state, {
    ...prior,
    executionResource: after,
    revision: event.revision,
    updatedAt: event.state.updatedAt,
  });
  if (
    !unchanged ||
    startsRetirement ||
    prior.preparation != null ||
    prior.executionProcess !== null ||
    activity?.actor !== "runner" ||
    activity?.phase !== "execution"
  )
    throw storageCustodyError();
  if (after === null) {
    if (
      activeBinding(prior, start, before) &&
      validClear(before, witness, event, prefixDigest)
    ) {
      if (
        witness.kind === "retained-without-removal" &&
        witness.writableLoss !== null
      )
        assertRetainedLoss(prior, start, before, witness.writableLoss);
      if (Object.hasOwn(witness, "possibleWriteFailure")) {
        if (witness.writableLoss !== null) throw storageCustodyError();
        assertPossibleWriteFailure(witness.possibleWriteFailure, prior, before);
      }
      return;
    }
    throw storageCustodyError();
  }
  if (
    witness !== undefined ||
    activity.kind !== "resource-recorded" ||
    !activeBinding(prior, start, after)
  )
    throw storageCustodyError();
  if (before === null && after.phase === "allocating") {
    assertRunCanAdvance(prior, resolveStopBoundary);
    return;
  }
  if (
    before?.phase === "allocating" &&
    after.phase === "allocated" &&
    isDeepStrictEqual(before, {
      ...after,
      phase: "allocating",
      directory: null,
      children: null,
    })
  )
    return;
  throw storageCustodyError();
}

export function advanceRetainedScratchFailure(
  previous,
  event,
  failure,
  restate,
) {
  if (failure === null) {
    const observed = event.resourceWitness?.possibleWriteFailure;
    if (observed === undefined) return null;
    const restatement =
      observed.code === "ERR_CODEX_STRUCTURED_OUTPUT"
        ? restate?.(previous, event.state, event.activity)
        : null;
    return restatement == null ? observed : { ...observed, restatement };
  }
  const disposition =
    failure.restatement === undefined
      ? null
      : restate?.(previous, event.state, event.activity, failure.restatement);
  if (disposition === "settled") return null;
  if (
    disposition !== "read-only" &&
    (event.activity?.kind === "turn-started" ||
      (event.activity?.phase === "execution" &&
        event.activity.kind === "resource-recorded") ||
      (event.activity?.phase === "availability" &&
        ["retry-scheduled", "retry-started"].includes(event.activity.kind)) ||
      (event.activity?.phase === "inactivity" &&
        event.activity.kind === "reconstructing"))
  )
    throw storageCustodyError();
  return failure;
}

function assertRetainedLoss(state, start, resource, proof) {
  const attempt = state.observations?.attempts.at(-1);
  if (
    proof?.turnStartRevision !== resource.turnRevision ||
    attempt?.status !== "active" ||
    attempt.role !== resource.role ||
    !Number.isSafeInteger(proof.attemptId) ||
    proof.attemptId !== attempt.id ||
    proof.role !== attempt.role ||
    proof.checkpoint !== attempt.checkpoint
  )
    throw storageCustodyError();
  const recorded = recordObservations(
    { ...state, executionResource: null },
    { id: attempt.id, role: attempt.role, checkpoint: attempt.checkpoint },
    [],
    "interrupted",
    true,
    { turnStart: start, writableTurnLoss: proof },
  );
  if (!isDeepStrictEqual(recorded.attempts.at(-1).writableTurnLoss, proof))
    throw storageCustodyError();
}

export function advanceRetainedWritableLoss(
  previous,
  event,
  pending,
  exactWritableLossMigration,
) {
  if (pending === null) return event.resourceWitness?.writableLoss ?? null;
  if (exactWritableLossMigration) return pending;
  const { state, activity } = event;
  const before = previous.state;
  const preserves = (...fields) =>
    isDeepStrictEqual(state, {
      ...before,
      ...Object.fromEntries(fields.map((field) => [field, state[field]])),
      revision: state.revision,
      updatedAt: state.updatedAt,
    });
  const attempt = state.observations?.attempts.at(-1);
  if (
    isDeepStrictEqual(attempt?.writableTurnLoss, pending) &&
    ["failed", "interrupted"].includes(attempt.status) &&
    preserves("observations")
  )
    return null;
  if (
    activity?.actor === "runner" &&
    ((activity.phase === "stop" &&
      ["pause-requested", "cancel-requested", "stopping"].includes(
        activity.kind,
      ) &&
      preserves("stopRequest")) ||
      (activity.phase === "recovery" &&
        activity.kind === "dispatch-started" &&
        preserves()))
  )
    return pending;
  throw unconfirmedRetainedWritableLoss();
}

export function unconfirmedRetainedWritableLoss() {
  const error = new RunStoreError(
    "Retained scratch still has an unconfirmed writable-loss observation.",
    { code: "ERR_EXECUTION_RECEIPT_UNPUBLISHED" },
  );
  error.executionResourceRetained = true;
  return error;
}

// Every descriptor-registered provider resource can carry the Runner marker.
// Trusted-validation resources have no descriptor identity and stay excluded.
function hasProviderResource(resource) {
  return PROVIDER_REGISTRY.list().some(
    ({ resources }) =>
      resources !== undefined &&
      resources.identity === resource?.commandIdentity,
  );
}

export function advanceStorageCleanupPending(previous, event, pending) {
  const { activity, state } = event;
  if (
    !hasProviderResource(state.executionResource) ||
    !isDeepStrictEqual(previous?.executionResource, state.executionResource)
  )
    return false;
  return (
    pending ||
    (activity?.actor === "runner" &&
      activity.phase === "environment" &&
      activity.kind === "cleanup-pending" &&
      state.executionProcess === null &&
      state.preparation == null)
  );
}

export function projectStorageCustody(leaseOwner, cleanupPending) {
  return leaseOwner?.status === "live" && !cleanupPending
    ? { status: "active", code: null }
    : { status: "held", code };
}

export function createStorageCustody({
  runLeases,
  mutate,
  withWorkspace,
  loadSnapshot,
  journal,
  timestamp,
  hostName,
  resolveStopBoundary,
  beforeClear,
  recordRetirementProcess,
}) {
  const live = new WeakMap();
  const prepare = Symbol("prepare scratch helper");
  const discard = Symbol("discard scratch helper");

  async function verifyLivePrefix(runDirectory, snapshot, custody) {
    if (
      !snapshot.certificate ||
      snapshot.state.revision < custody.certificate.lastRevision
    )
      throw storageCustodyError();
    if (!isDeepStrictEqual(snapshot.certificate, custody.certificate))
      await journal.verifyCertificate(runDirectory, custody.certificate);
    await journal.verifyCertificate(runDirectory, snapshot.certificate);
  }

  async function record(lease, workspaceLease, resource, operation, role) {
    let custody = live.get(lease);
    if (operation.kind === "intent") {
      if (
        (custody !== undefined && !custody.settled) ||
        !hasStorageCustody(resource) ||
        resource.hostname !== hostName ||
        resource.phase !== "allocating"
      )
        throw storageCustodyError();
      // Remember the exact request even if either lease or the first snapshot
      // cannot be verified yet. Only the leased path can publish or issue it.
      custody = {
        request: structuredClone(resource),
        role,
        workspaceLease,
        intent: null,
        certificate: null,
        issued: false,
        proof: null,
        settled: false,
      };
      live.set(lease, custody);
    }
    if (
      custody === undefined ||
      custody.workspaceLease !== workspaceLease ||
      custody.role !== role ||
      custody.request.id !== resource?.id
    )
      throw storageCustodyError();
    let prepared = false;
    let discarded = false;
    let preparationPrefix;
    const apply = async (
      { record, runDirectory },
      snapshot,
      assertWorkspaceOwner,
    ) => {
      const state = snapshot.state;
      const current = state.executionResource;
      if (custody.certificate !== null)
        await verifyLivePrefix(runDirectory, snapshot, custody);
      const publish = async (value, kind, witness) => {
        const previous = snapshot.state;
        const next = normalizeRunState(
          {
            ...previous,
            executionResource: value,
            revision: previous.revision + 1,
            updatedAt: timestamp(previous.updatedAt),
          },
          state.runId,
        );
        await journal.appendTransition(
          runDirectory,
          next,
          snapshot,
          {
            actor: "runner",
            phase: "execution",
            kind,
            message:
              value === null
                ? kind === "storage-retained"
                  ? retentionMessages[witness.reason]
                  : "Codex writable-attempt scratch settlement confirmed."
                : "Codex writable-attempt scratch ownership recorded.",
          },
          witness === undefined
            ? {
                onCertifiedAppend: (certificate) => {
                  custody.certificate = certificate;
                },
              }
            : { resourceWitness: witness },
        );
        return deepFreeze(next.executionResource);
      };
      if (operation.kind === "intent") {
        if (
          current !== null ||
          !snapshot.certificate ||
          state.schemaVersion !== RUN_STATE_SCHEMA_VERSION
        )
          throw storageCustodyError();
        custody.certificate = snapshot.certificate;
        const intent = normalizeStorageCustody(
          {
            ...custody.request,
            role,
            turnRevision: snapshot.activeTurnStart?.previousRevision + 1,
          },
          state.schemaVersion,
        );
        custody.intent = intent;
        try {
          return await publish(intent, "resource-recorded");
        } catch (cause) {
          // The intent may have been appended. Only a certified clear or a
          // certified unchanged prefix can discharge the live reservation.
          custody.intentUnconfirmed = true;
          throw cause;
        }
      }
      if (custody.intent === null) {
        if (
          operation.kind !== "clear" ||
          !isDeepStrictEqual(resource, custody.request) ||
          current !== null ||
          state.preparation != null ||
          state.executionProcess !== null ||
          !snapshot.certificate
        )
          throw storageCustodyError();
        await journal.verifyCertificate(runDirectory, snapshot.certificate);
        if ((await operation.settle()) !== "fenced-non-issuance")
          throw storageCustodyError();
        custody.settled = true;
        return;
      }
      if (operation.kind === "mkdir") {
        if (
          !isDeepStrictEqual(resource, current) ||
          !isDeepStrictEqual(current, custody.intent) ||
          custody.intentUnconfirmed ||
          custody.issued ||
          custody.proof !== null ||
          !activeBinding(state, snapshot.activeTurnStart, current)
        )
          throw storageCustodyError();
        assertRunCanAdvance(state, resolveStopBoundary);
        if (!operation.canIssue()) throw storageCustodyError();
        operation.verify();
        if (!operation.canIssue()) throw storageCustodyError();
        custody.issued = true;
        return operation.initiate();
      }
      if (operation.kind === "allocated") {
        if (
          !isDeepStrictEqual(resource, current) ||
          !isDeepStrictEqual(current, custody.intent) ||
          !custody.issued ||
          custody.proof !== null
        )
          throw storageCustodyError();
        operation.verify();
        custody.allocation = structuredClone({
          ...current,
          phase: "allocated",
          directory: operation.directory,
          children: operation.children,
        });
        return publish(custody.allocation, "resource-recorded");
      }
      if (
        operation.kind !== "clear" ||
        state.preparation != null ||
        state.executionProcess !== null ||
        !snapshot.certificate
      )
        throw storageCustodyError();
      const proof = custody.proof;
      if (
        ![
          current,
          custody.intent,
          proof?.witness.resource,
          ...(custody.intentUnconfirmed ? [custody.request] : []),
        ].some((candidate) => isDeepStrictEqual(resource, candidate))
      )
        throw storageCustodyError();
      if (proof !== null) {
        await journal.verifyCertificate(runDirectory, proof.certificate);
        if (state.revision > proof.certificate.lastRevision) {
          let cleared = false;
          for await (const event of journal.replaySnapshot(
            runDirectory,
            snapshot,
          )) {
            if (event.revision <= proof.certificate.lastRevision) continue;
            if (isDeepStrictEqual(event.resourceWitness, proof.witness)) {
              if (cleared) throw storageCustodyError();
              cleared = true;
            }
            if (
              !isDeepStrictEqual(
                event.state.executionResource,
                cleared ? null : proof.witness.resource,
              )
            )
              throw storageCustodyError();
          }
          await journal.verifyCertificate(runDirectory, snapshot.certificate);
          if (cleared) {
            custody.settled = true;
            return proof.witness.possibleWriteFailure;
          }
        }
        if (!isDeepStrictEqual(current, proof.witness.resource))
          throw storageCustodyError();
      } else if (current === null && custody.intentUnconfirmed) {
        if ((await operation.settle()) !== "fenced-non-issuance")
          throw storageCustodyError();
        custody.settled = true;
        return;
      } else if (
        !isDeepStrictEqual(current, custody.intent) &&
        !isDeepStrictEqual(current, custody.allocation)
      )
        throw storageCustodyError();

      if (custody.proof === null) {
        if (!activeBinding(state, snapshot.activeTurnStart, current))
          throw storageCustodyError();
        const skipPreparation = stopBlocksExecution(
          snapshot.state,
          resolveStopBoundary,
        );
        if (preparationPrefix !== undefined) {
          await journal.verifyCertificate(
            runDirectory,
            preparationPrefix.certificate,
          );
          if (!isDeepStrictEqual(current, preparationPrefix.resource))
            throw storageCustodyError();
        }
        if (custody.issued && operation.prepare !== undefined) {
          if (!prepared && !skipPreparation) {
            preparationPrefix = {
              certificate: snapshot.certificate,
              resource: current,
            };
            return prepare;
          }
          if (prepared && skipPreparation && !discarded) return discard;
        }
        const onProcess = async (pid, proof) => {
          if (
            !custody.issued ||
            !activeBinding(snapshot.state, snapshot.activeTurnStart, current)
          )
            throw storageCustodyError();
          await verifyLivePrefix(runDirectory, snapshot, custody);
          const clearsHelper =
            pid === null && snapshot.state.executionProcess !== null;
          let certifiedClear;
          try {
            await recordRetirementProcess(
              runDirectory,
              snapshot,
              pid,
              proof,
              (certificate) => {
                custody.certificate = certificate;
                if (clearsHelper) certifiedClear = certificate;
              },
            );
          } catch (cause) {
            if (certifiedClear === undefined) throw cause;
            // Confirm this helper's append inside the original settlement.
            // A null process slot alone cannot authorize finishing removal.
            snapshot = await runLeases.withCurrentOwner(
              lease,
              async ({ assertOwner }) => {
                const confirmed = await loadSnapshot(
                  runDirectory,
                  record.runId,
                );
                if (
                  custody.certificate !== certifiedClear ||
                  confirmed.state.revision !== certifiedClear.lastRevision ||
                  confirmed.state.executionProcess !== null ||
                  !isDeepStrictEqual(confirmed.state.executionResource, current)
                )
                  throw cause;
                await verifyLivePrefix(runDirectory, confirmed, custody);
                await assertOwner();
                await assertWorkspaceOwner();
                return confirmed;
              },
            );
            return;
          }
          snapshot = await loadSnapshot(runDirectory, record.runId);
        };
        const outcome = await operation.settle(onProcess, { skipPreparation });
        const kind = outcome?.kind ?? outcome;
        if (
          !snapshot.certificate ||
          snapshot.state.executionProcess !== null ||
          !isDeepStrictEqual(snapshot.state.executionResource, current)
        )
          throw storageCustodyError();
        if (
          custody.issued
            ? kind !== "synced-removal" &&
              !(
                kind === "retained-without-removal" &&
                current.phase === "allocated"
              )
            : kind !== "fenced-non-issuance"
        )
          throw storageCustodyError();
        const writableLoss = operation.writableLoss ?? null;
        const possibleWriteFailure =
          writableLoss === null ? operation.possibleWriteFailure : undefined;
        custody.proof = {
          certificate: snapshot.certificate,
          witness: {
            kind,
            resource: current,
            previousRevision: snapshot.state.revision,
            prefixDigest: snapshot.prefixDigest,
            ...(kind === "retained-without-removal"
              ? {
                  reason: outcome.reason,
                  writableLoss,
                  ...(possibleWriteFailure === undefined
                    ? {}
                    : {
                        possibleWriteFailure:
                          structuredClone(possibleWriteFailure),
                      }),
                }
              : {}),
          },
        };
      }
      const retained = custody.proof.witness;
      const witness = {
        ...retained,
        previousRevision: snapshot.state.revision,
        prefixDigest: snapshot.prefixDigest,
      };
      // Before the first append, remember the exact attempted publication.
      // An acknowledgement loss is confirmed from the certified journal.
      custody.proof.witness = witness;
      await beforeClear({ kind: retained.kind });
      await journal.verifyCertificate(runDirectory, snapshot.certificate);
      await publish(null, clearKinds[witness.kind], witness);
      custody.settled = true;
      return witness.possibleWriteFailure;
    };
    if (operation.kind !== "clear" || operation.prepare === undefined)
      return runLeases.runExclusive(lease, async (owner) => {
        const snapshot = await loadSnapshot(
          owner.runDirectory,
          owner.record.runId,
        );
        return withWorkspace(
          workspaceLease,
          snapshot.state,
          (assertWorkspaceOwner) =>
            apply(owner, snapshot, assertWorkspaceOwner),
        );
      });

    // Keep both leases busy while leaving the mutation lock available for a
    // revision-bound operator stop during optional helper preparation.
    return runLeases.holdCurrent(lease, async (owner, assertRunOwner) => {
      const first = await loadSnapshot(owner.runDirectory, owner.record.runId);
      return withWorkspace(
        workspaceLease,
        first.state,
        async (assertWorkspaceOwner) => {
          const locked = () =>
            mutate(owner.runDirectory, async () => {
              await assertRunOwner();
              await assertWorkspaceOwner();
              const snapshot = await loadSnapshot(
                owner.runDirectory,
                owner.record.runId,
              );
              return apply(owner, snapshot, assertWorkspaceOwner);
            });
          try {
            let result = await locked();
            if (result === prepare) {
              await operation.prepare();
              prepared = true;
              result = await locked();
            }
            if (result === discard) {
              discarded = true;
              await operation.discardPreparation();
              result = await locked();
            }
            return result;
          } finally {
            if (prepared && !discarded) await operation.discardPreparation();
          }
        },
      );
    });
  }

  async function trackProcess(lease, runDirectory, snapshot, pid, write) {
    const custody = live.get(lease);
    if (custody === undefined || custody.settled) return write();
    if (
      custody.certificate === null ||
      !hasStorageCustody(snapshot.state.executionResource) ||
      snapshot.state.executionResource.id !== custody.request.id
    )
      throw storageCustodyError();
    return withWorkspace(custody.workspaceLease, snapshot.state, async () => {
      await verifyLivePrefix(runDirectory, snapshot, custody);
      return write((certificate) => {
        custody.certificate = certificate;
        custody.processClear =
          pid === null
            ? { process: snapshot.state.executionProcess, certificate }
            : null;
      });
    });
  }

  async function confirmProcessClear(lease, process) {
    // A null slot alone does not identify which supervisor was retired.
    const custody = live.get(lease);
    const clear = custody?.processClear;
    if (
      clear == null ||
      custody.settled ||
      process == null ||
      !isDeepStrictEqual(process, clear.process)
    )
      return null;
    return runLeases.runExclusive(lease, async ({ record, runDirectory }) => {
      const snapshot = await loadSnapshot(runDirectory, record.runId);
      if (
        snapshot.state.executionProcess !== null ||
        !isDeepStrictEqual(
          snapshot.state.executionResource,
          custody.allocation,
        ) ||
        custody.certificate !== clear.certificate
      )
        return null;
      return withWorkspace(custody.workspaceLease, snapshot.state, async () => {
        await verifyLivePrefix(runDirectory, snapshot, custody);
        return deepFreeze(snapshot.state);
      });
    });
  }

  return { record, trackProcess, confirmProcessClear };
}
