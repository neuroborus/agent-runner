// Fail-closed Windows implementations of the native adapter surface. Each keeps
// its interface's result contract and never touches a caller-supplied path,
// launcher, spawner, process callback, probe or operation.
import { createOwnershipDiagnostic } from "../ownership-diagnostic.js";

function ownedError(message, code, site) {
  return Object.assign(new Error(message), {
    code,
    ownershipDiagnostic: createOwnershipDiagnostic(site),
  });
}

function launchUnavailable() {
  return ownedError(
    "Owned process containment is unavailable on Windows.",
    "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    "launcher-setup",
  );
}

// Callers map this closed reason through their existing launcher table.
function launcherError() {
  const error = new Error("Isolation launcher check failed: unavailable.");
  error.reason = "unavailable";
  return error;
}

export const BUBBLEWRAP_CANDIDATES = Object.freeze([]);
export const ISOLATION_SYSTEM_PATHS = Object.freeze([]);
export const PROCESS_GROUPS_AVAILABLE = false;

function gitPathProbeUnavailable() {
  throw Object.assign(
    new Error("Git path probes are unavailable on Windows."),
    {
      code: "ERR_NATIVE_GIT_PATH_PROBE_UNAVAILABLE",
    },
  );
}

async function asyncGitPathProbeUnavailable() {
  gitPathProbeUnavailable();
}

export const gitPathProbe = Object.freeze({
  realpath: asyncGitPathProbeUnavailable,
  lstat: asyncGitPathProbeUnavailable,
  hasCanonicalName: asyncGitPathProbeUnavailable,
  openFile: asyncGitPathProbeUnavailable,
  readLink: asyncGitPathProbeUnavailable,
  openDirectory: asyncGitPathProbeUnavailable,
  directoryPath: gitPathProbeUnavailable,
  readDirectory: asyncGitPathProbeUnavailable,
  isNullDevice: gitPathProbeUnavailable,
  legacyObjectDenialPath: gitPathProbeUnavailable,
});

// The distinct code lets callers recognize a start refusal without parsing
// the message.
export function assertOwnedLaunchAvailable() {
  throw ownedError(
    "Native owned process launch is unavailable on Windows.",
    "ERR_OWNED_LAUNCH_UNAVAILABLE",
    "launcher-setup",
  );
}

export function resolveOwnedProcessLauncher() {
  throw launchUnavailable();
}

export function assertOwnedProcessLauncherProtected() {
  throw launchUnavailable();
}

export function ownedArgumentVectorBytes() {
  throw launchUnavailable();
}

export async function executeOwnedProcess() {
  throw launchUnavailable();
}

export async function withScratchRetirement() {
  throw launchUnavailable();
}

export function ownedArgumentCapacity() {
  return null;
}

export function argumentCapacityFromAuxv() {
  return null;
}

export function inspectOwnedSessionProcesses(
  _sessionId,
  _ownerToken,
  { onInspection } = {},
) {
  try {
    onInspection?.(null);
  } catch {}
  return null;
}

// Preparation never began.
export async function bindScratchExecutable() {
  return null;
}

export async function verifyScratchExecutable() {
  throw new Error("Scratch retirement executable is unbound.");
}

export function verifyIsolationLauncher() {
  throw launcherError();
}

export function resolveIsolationLauncher() {
  throw launcherError();
}

export function createIsolatedCommand() {
  throw new Error("Command isolation is unavailable on Windows.");
}
