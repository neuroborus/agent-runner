// Native-platform boundary. The explicit host selector chooses the Windows
// adapter on Windows and the Linux adapter everywhere else; each adapter owns
// its unsupported outcomes.
import { selectPlatformHost } from "./host.js";
import * as linux from "./linux/index.js";
import * as windows from "./windows/index.js";

const adapter = selectPlatformHost() === "windows" ? windows : linux;

// Process facts.
export {
  compareBootEvidence,
  processIsAlive,
  readProcessIdentity,
  readProcessNamespace,
} from "./process-facts/index.js";

export {
  createOwnershipDiagnostic,
  normalizeOwnershipDiagnostic,
  ownershipDiagnosticFrom,
} from "./ownership-diagnostic.js";

export const {
  // Owned processes.
  argumentCapacityFromAuxv,
  assertOwnedLaunchAvailable,
  assertOwnedProcessLauncherProtected,
  BUBBLEWRAP_CANDIDATES,
  executeOwnedProcess,
  inspectOwnedSessionProcesses,
  ownedArgumentCapacity,
  ownedArgumentVectorBytes,
  PROCESS_GROUPS_AVAILABLE,
  resolveOwnedProcessLauncher,
  spawnOwnedProcess,
  terminateOwnedProcess,
  providerExecutableResolver,
  // Trusted-command isolation.
  createIsolatedCommand,
  ISOLATION_SYSTEM_PATHS,
  resolveIsolationLauncher,
  verifyIsolationLauncher,
  withScratchRetirement,
  bindScratchExecutable,
  verifyScratchExecutable,
  // Detached controllers.
  launchDetachedProcess,
  receiveDetachedDispatch,
  // Git observation probes.
  gitPathProbe,
  runSealedWindowsQuery,
  // Private Runner state storage.
  createPrivateStateStorage,
  // Workspace inspection.
  workspaceInspection,
} = adapter;
