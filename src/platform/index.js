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

export {
  // Owned processes.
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
  // Trusted-command isolation.
  createIsolatedCommand,
  ISOLATION_SYSTEM_PATHS,
  resolveIsolationLauncher,
  verifyIsolationLauncher,
  withScratchRetirement,
  bindScratchExecutable,
  verifyScratchExecutable,
} from "./linux/index.js";

// Process-group signalling is unavailable on Windows hosts.
export const PROCESS_GROUPS_AVAILABLE = process.platform !== "win32";
