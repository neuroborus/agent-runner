// Standard-library-only Windows process facts behind the startup facade.

// Windows probes require a positive PID within Node 24's signed 32-bit range.
const MAX_PID = 2_147_483_647;

// Signal 0 probes existence only. `true` means only that this observation did
// not establish absence: success observed an active process, while `EACCES`
// (libuv's mapping of an access-denied open) or `EPERM` means the PID refused
// access. Neither result proves identity. Only `ESRCH` establishes absence,
// including on a later recheck.
export function processIsAlive(pid, { kill = process.kill } = {}) {
  if (!Number.isSafeInteger(pid) || pid < 1 || pid > MAX_PID)
    throw new TypeError("Process ID is invalid.");
  try {
    kill(pid, 0);
    return true;
  } catch (cause) {
    if (cause?.code === "ESRCH") return false;
    if (cause?.code === "EACCES" || cause?.code === "EPERM") return true;
    throw cause;
  }
}

// Identity, namespace and children are unverifiable on Windows.
export async function readProcessIdentity() {
  return null;
}

export async function readProcessNamespace() {
  return null;
}

export async function readProcessChildren() {
  return null;
}
