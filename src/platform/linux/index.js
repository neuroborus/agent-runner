// Private Linux adapter selected statically by the platform index.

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
} from "./owned-process.js";

export {
  createIsolatedCommand,
  ISOLATION_SYSTEM_PATHS,
  resolveIsolationLauncher,
  verifyIsolationLauncher,
} from "./isolation.js";

export { withScratchRetirement } from "./directory-move.js";
export {
  bindScratchExecutable,
  verifyScratchExecutable,
} from "./scratch-executable.js";
