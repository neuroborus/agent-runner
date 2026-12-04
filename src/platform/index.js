// Static native-platform selection: only Linux is implemented. Each capability
// keeps its own host guard and fails closed elsewhere.

// Process facts.
export {
  processIsAlive,
  readProcessIdentity,
  readProcessNamespace,
} from "./process-facts/index.js";

export {
  createOwnershipDiagnostic,
  normalizeOwnershipDiagnostic,
  ownershipDiagnosticFrom,
} from "./ownership-diagnostic.js";

// Owned processes.
export {
  argumentCapacityFromAuxv,
  assertOwnedProcessLauncherProtected,
  BUBBLEWRAP_CANDIDATES,
  executeOwnedProcess,
  inspectOwnedSessionProcesses,
  ownedArgumentCapacity,
  ownedArgumentVectorBytes,
  resolveOwnedProcessLauncher,
  spawnOwnedProcess,
  terminateOwnedProcess,
} from "./linux-owned-process.js";

// Trusted-command isolation.
export {
  createIsolatedCommand,
  ISOLATION_SYSTEM_PATHS,
  resolveIsolationLauncher,
  verifyIsolationLauncher,
} from "./linux-isolation.js";

export { withScratchRetirement } from "./linux-directory-move.js";
export {
  bindScratchExecutable,
  verifyScratchExecutable,
} from "./linux-scratch-executable.js";

// Process-group signalling is unavailable on Windows hosts.
export const PROCESS_GROUPS_AVAILABLE = process.platform !== "win32";
