import { hostname } from "node:os";
import { dirname, join } from "node:path";

import {
  compareBootEvidence as compareProcessBootEvidence,
  processIsAlive,
  readProcessIdentity,
  readProcessNamespace,
} from "../platform/process-facts/index.js";
import { resolveStateLocationDecision } from "../state/location/index.js";
import {
  MAX_RESERVATION_BYTES,
  normalizeRuntimeSelection,
  RECORD_PUBLICATION_NAME,
  runtimeOwnerIdentity,
  selectRuntime,
} from "../state/runtime-selection/index.js";

import { absolutePath, RuntimePayloadError } from "./contract.js";
import { assertOwned, bindDirectory, readRegular } from "./files.js";

const MAX_BYTES = 256 * 1024;
const MAX_PUBLICATION_RETRIES = 8;
const RESERVATION = Object.freeze({
  name: RECORD_PUBLICATION_NAME,
  maxBytes: MAX_RESERVATION_BYTES,
});

function failure(message, code) {
  const error = new RuntimePayloadError(message);
  error.code = code;
  return error;
}

// Admission publishes the projection by atomic rename. Retry only a
// replacement that the descriptor-bound reader proved, a bounded number of
// times; in-place changes, unsafe files and other failures fail closed. Only
// initial absence means an uninitialized selection: once a projection has been
// observed, its disappearance fails verification.
async function readProjection(path, onBoundary) {
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await readRegular(path, MAX_BYTES, { onBoundary });
    } catch (error) {
      if (attempt > 0 && error.code === "ENOENT")
        throw new RuntimePayloadError(
          "Runtime selection disappeared after a replacement.",
        );
      if (error.inputReplaced !== true || attempt === MAX_PUBLICATION_RETRIES)
        throw error;
    }
  }
}

function parseProjection(bytes) {
  const state = JSON.parse(bytes);
  if (![1, 2].includes(state?.schemaVersion))
    throw failure(
      "Runtime selection version is unsupported.",
      "ERR_RUNTIME_SELECTION_VERSION",
    );
  return normalizeRuntimeSelection(state, failure);
}

async function readDescriptorProjection(stateRoot, onBoundary) {
  let binding;
  let observed = false;
  try {
    binding = await bindDirectory(join(stateRoot, "runtime-admission"), {
      privateParents: 1,
    });
    assertOwned(await binding.handle.stat({ bigint: true }), 0o700);
    const file = await readProjection(
      join(binding.anchor, "runtime.json"),
      onBoundary,
    );
    observed = true;
    assertOwned(file.metadata, 0o600);
    const state = parseProjection(file.bytes);
    await binding.verify();
    return state;
  } catch (error) {
    // Only initial absence means no selection; once the projection has been
    // read, a missing directory or ancestor fails verification.
    if (error.code !== "ENOENT") throw error;
    if (observed)
      throw new RuntimePayloadError(
        "Runtime selection disappeared after it was read.",
      );
    return null;
  } finally {
    await binding?.close();
  }
}

async function readHeldProjection(location, observe) {
  let previous = null;
  for (let attempt = 0; ; attempt += 1) {
    const result = await observe(location, RESERVATION, previous);
    switch (result.status) {
      case "observed":
        return parseProjection(result.bytes);
      case "absent":
        if (previous === null) return null;
        throw new RuntimePayloadError(
          "Runtime selection disappeared after a replacement.",
        );
      case "pending":
        throw failure(
          "Runtime projection publication requires reconciliation.",
          "ERR_RUNTIME_RECONCILIATION_REQUIRED",
        );
      case "replaced":
        if (attempt === MAX_PUBLICATION_RETRIES)
          throw new RuntimePayloadError(
            "Runtime selection replacement retries are exhausted.",
          );
        previous = result.binding;
        break;
      default:
        throw new RuntimePayloadError(
          "Runtime projection could not be verified.",
        );
    }
  }
}

// Admission rechecks this observation under its mutation boundary. A bound
// pending payload is selected only when no recorded association remains live.
export async function readRuntimeSelection(
  stateRoot,
  {
    environment = process.env,
    hostName = hostname(),
    processId = process.pid,
    processIsAlive: isAlive = processIsAlive,
    processIdentity = readProcessIdentity,
    processNamespace = readProcessNamespace,
    compareBootEvidence = compareProcessBootEvidence,
    onProjectionBoundary,
    observeProjection,
  } = {},
) {
  const defaultLocation =
    stateRoot === undefined
      ? resolveStateLocationDecision({ env: environment })
      : null;
  const root = absolutePath(stateRoot ?? defaultLocation?.path);
  const observe =
    observeProjection ??
    (await import("../platform/runtime-package/index.js"))
      .observeRuntimeProjection;
  const state =
    observe === null
      ? await readDescriptorProjection(root, onProjectionBoundary)
      : await readHeldProjection(
          defaultLocation ?? { path: root, base: dirname(root) },
          observe,
        );
  if (state === null) return null;
  return selectRuntime(state, {
    hostName,
    processIsAlive: isAlive,
    processIdentity,
    compareBootEvidence,
    fail: failure,
    observe: async () =>
      runtimeOwnerIdentity(
        {
          pid: processId,
          hostname: hostName,
          processIdentity: await processIdentity(processId),
          namespace: await processNamespace(processId),
        },
        failure,
      ),
  });
}
