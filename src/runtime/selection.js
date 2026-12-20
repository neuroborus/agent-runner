import { hostname } from "node:os";
import { join } from "node:path";

import {
  compareBootEvidence as compareProcessBootEvidence,
  processIsAlive,
  readProcessIdentity,
  readProcessNamespace,
} from "../platform/process-facts/index.js";
import {
  normalizeRuntimeSelection,
  runtimeOwnerIdentity,
  selectRuntime,
} from "../state/runtime-selection/index.js";

import { absolutePath, RuntimePayloadError } from "./contract.js";
import { assertOwned, bindDirectory, readRegular } from "./files.js";

const MAX_BYTES = 256 * 1024;
const MAX_PUBLICATION_RETRIES = 8;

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

// Read the state-owned projection only. Admission rechecks this selection under
// its mutation boundary before any CLI/MCP/run operation can start. A bound
// pending payload is selected only when no recorded association remains live.
export async function readRuntimeSelection(
  stateRoot,
  {
    hostName = hostname(),
    processId = process.pid,
    processIsAlive: isAlive = processIsAlive,
    processIdentity = readProcessIdentity,
    processNamespace = readProcessNamespace,
    compareBootEvidence = compareProcessBootEvidence,
    onProjectionBoundary,
  } = {},
) {
  absolutePath(stateRoot);
  let binding;
  let state;
  let observed = false;
  try {
    binding = await bindDirectory(join(stateRoot, "runtime-admission"), {
      privateParents: 1,
    });
    assertOwned(await binding.handle.stat({ bigint: true }), 0o700);
    const file = await readProjection(
      join(binding.anchor, "runtime.json"),
      onProjectionBoundary,
    );
    observed = true;
    assertOwned(file.metadata, 0o600);
    state = JSON.parse(file.bytes);
    if (![1, 2].includes(state?.schemaVersion))
      throw failure(
        "Runtime selection version is unsupported.",
        "ERR_RUNTIME_SELECTION_VERSION",
      );
    state = normalizeRuntimeSelection(state, failure);
    await binding.verify();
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
