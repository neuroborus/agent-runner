// Private Windows adapter index selected by the platform index. It exposes
// exactly the Linux adapter's export names.

export {
  argumentCapacityFromAuxv,
  assertOwnedLaunchAvailable,
  assertOwnedProcessLauncherProtected,
  BUBBLEWRAP_CANDIDATES,
  inspectOwnedSessionProcesses,
  ownedArgumentCapacity,
  ownedArgumentVectorBytes,
  PROCESS_GROUPS_AVAILABLE,
  resolveOwnedProcessLauncher,
  createIsolatedCommand,
  ISOLATION_SYSTEM_PATHS,
  resolveIsolationLauncher,
  verifyIsolationLauncher,
  withScratchRetirement,
  bindScratchExecutable,
  verifyScratchExecutable,
  gitPathProbe,
} from "./unsupported.js";
export {
  executeOwnedProcess,
  spawnOwnedProcess,
  terminateOwnedProcess,
} from "./owned-process.js";
export {
  launchDetachedProcess,
  receiveDetachedDispatch,
} from "./detached-process.js";
export { workspaceInspection } from "./workspace-inspection.js";
export { runSealedWindowsQuery } from "./sealed-query.js";
export { createPrivateStateStorage } from "./state-storage.js";
export { providerExecutableResolver } from "./provider-executable.js";
