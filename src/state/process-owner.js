import { isDeepStrictEqual } from "node:util";

import {
  createOwnershipDiagnostic,
  readProcessIdentity as readNativeProcessIdentity,
} from "../platform/index.js";
import { RunStoreError, validateProcessIdentity } from "./validation.js";

// Process start ticks (Linux) or creation time (Windows) and boot identity
// distinguish a PID from its owner. Other platforms and inaccessible process
// metadata remain unverifiable.
export async function readProcessIdentity(pid) {
  return validateProcessIdentity(await readNativeProcessIdentity(pid));
}

export async function verifyRegistrationIdentity(
  pid,
  proof,
  { processIdentity },
) {
  const identity = pid === null ? null : await processIdentity(pid);
  const launchCutoff = identity === null ? null : { ...identity };
  if (
    proof !== null &&
    (!isDeepStrictEqual(identity, proof.processIdentity) ||
      (Object.hasOwn(proof, "launchCutoff") &&
        !isDeepStrictEqual(launchCutoff, proof.launchCutoff)))
  ) {
    throw new RunStoreError("Execution identity changed before registration.", {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
      ownershipDiagnostic: createOwnershipDiagnostic("state-registration"),
    });
  }
  return { identity, launchCutoff };
}

export async function inspectProcessOwner(
  record,
  { hostName, processIsAlive, processIdentity },
) {
  if (record.hostname !== hostName) return "unverifiable";
  const alive = await processIsAlive(record.pid);
  if (typeof alive !== "boolean") {
    throw new RunStoreError("Process liveness check is invalid.", {
      code: "ERR_INVALID_RUN_STORE_OPTIONS",
    });
  }
  if (!alive) return "dead";
  if (record.processIdentity === undefined || record.processIdentity === null)
    return "unverifiable";
  const current = validateProcessIdentity(await processIdentity(record.pid));
  if (current === null) {
    // The process can exit between the liveness and identity reads. Recheck
    // before treating an unavailable identity as a persistent uncertainty.
    const remainsAlive = await processIsAlive(record.pid);
    if (typeof remainsAlive !== "boolean") {
      throw new RunStoreError("Process liveness check is invalid.", {
        code: "ERR_INVALID_RUN_STORE_OPTIONS",
      });
    }
    return remainsAlive ? "unverifiable" : "dead";
  }
  return isDeepStrictEqual(record.processIdentity, current)
    ? "live"
    : "replaced";
}
