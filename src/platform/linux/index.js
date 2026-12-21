// Private Linux adapter selected by the platform index on every non-Windows host.

export {
  argumentCapacityFromAuxv,
  assertOwnedLaunchAvailable,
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

export {
  launchDetachedProcess,
  receiveDetachedDispatch,
} from "./detached-process.js";

export { withScratchRetirement } from "./directory-move.js";
export {
  bindScratchExecutable,
  verifyScratchExecutable,
} from "./scratch-executable.js";
export { workspaceInspection } from "./workspace-inspection.js";

export { gitPathProbe } from "./git-path-probe.js";

export const PROCESS_GROUPS_AVAILABLE = true;
export const runSealedWindowsQuery = undefined;

// Linux retains the portable state filesystem driver.
export const createPrivateStateStorage = () => null;
export const providerExecutableResolver = () => null;
