// Fail-closed Windows implementations of the native adapter surface. Each keeps
// its interface's result contract and never touches a caller-supplied path,
// launcher, spawner, process callback, probe or operation.
import { hostname } from "node:os";

import { createOwnershipDiagnostic } from "../ownership-diagnostic.js";
import {
  parseWindowsBootId,
  readProcessIdentity,
} from "./process-facts/index.js";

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

// The distinct code lets callers recognize a start refusal without parsing
// the message.
export function assertOwnedLaunchAvailable() {
  throw ownedError(
    "Native owned process launch is unavailable on Windows.",
    "ERR_OWNED_LAUNCH_UNAVAILABLE",
    "launcher-setup",
  );
}

export function spawnOwnedProcess() {
  throw launchUnavailable();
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

// A previous-boot claim is proven only by same-host, in-scope format-1 boot
// evidence on both sides that differs in build or boot sequence.
async function provenPreviousBoot(owner, { hostName, readCurrentIdentity }) {
  if (owner.hostname !== hostName) return false;
  const recorded = parseWindowsBootId(owner.processIdentity?.bootId);
  if (recorded === null) return false;
  let current;
  try {
    current = parseWindowsBootId((await readCurrentIdentity())?.bootId);
  } catch {
    // A failed read is unavailable current evidence.
    return false;
  }
  return (
    current !== null &&
    (current.build !== recorded.build ||
      current.bootSequence !== recorded.bootSequence)
  );
}

// Windows never registers or signals an owned process. Only an absent or a
// proven previous-boot owner is reconciled; descendants of a dead owner and
// any other owner remain unverifiable.
export async function terminateOwnedProcess(
  _pid,
  inspect,
  {
    hostName = hostname(),
    readCurrentIdentity = () => readProcessIdentity(process.pid),
  } = {},
) {
  const owner = await inspect();
  if (owner === null) return;
  if (owner.previousBoot === true) {
    if (await provenPreviousBoot(owner, { hostName, readCurrentIdentity }))
      return;
    throw ownedError(
      "Owned execution process boot evidence is unverifiable.",
      "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
      "recovery-identity",
    );
  }
  if (owner.status === "dead")
    throw ownedError(
      "Owned execution process descendants are unverifiable.",
      "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
      "recovery-inspection",
    );
  throw ownedError(
    "Owned execution process cannot be safely terminated.",
    "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    "recovery-identity",
  );
}
