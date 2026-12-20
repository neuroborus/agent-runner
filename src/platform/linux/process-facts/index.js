// Standard-library-only Linux process facts behind the startup facade.
// Identity, namespace and children stay unverifiable (`null`) off Linux or
// when unavailable.
import { readFile, readlink } from "node:fs/promises";

const UNAVAILABLE_CODES = new Set(["EACCES", "ENOENT", "EPERM", "ESRCH"]);
// The shared lowercase boot-ID shape, and the Windows format-1 layout that
// it also admits and that Linux never proves.
const BOOT_ID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/u;
const WINDOWS_FORMAT_1 = /^00000001-[a-f0-9]{4}-0000-0000-[a-f0-9]{12}$/u;

export async function readProcessIdentity(pid) {
  if (process.platform !== "linux" || !Number.isSafeInteger(pid) || pid < 1)
    return null;
  try {
    const [bootId, stat] = await Promise.all([
      readFile("/proc/sys/kernel/random/boot_id", "utf8"),
      readFile(`/proc/${pid}/stat`, "utf8"),
    ]);
    const fields = stat
      .slice(stat.lastIndexOf(")") + 2)
      .trim()
      .split(/\s+/u);
    return Object.freeze({
      bootId: bootId.trim(),
      startTicks: fields[19],
    });
  } catch (cause) {
    if (UNAVAILABLE_CODES.has(cause?.code)) return null;
    throw cause;
  }
}

export async function readProcessNamespace(pid) {
  if (process.platform !== "linux" || !Number.isSafeInteger(pid) || pid < 1)
    return null;
  try {
    return await readlink(`/proc/${pid}/ns/pid`);
  } catch (cause) {
    if (UNAVAILABLE_CODES.has(cause?.code)) return null;
    throw cause;
  }
}

export async function readProcessChildren(pid) {
  if (process.platform !== "linux" || !Number.isSafeInteger(pid) || pid < 1)
    return null;
  try {
    const value = await readFile(`/proc/${pid}/task/${pid}/children`, "utf8");
    return value.trim().split(/\s+/u).filter(Boolean).map(Number);
  } catch (cause) {
    if (UNAVAILABLE_CODES.has(cause?.code)) return null;
    throw cause;
  }
}

// Compares a recorded boot ID with the current one as "same", "previous" or
// "unknown". Only two Linux-shaped IDs prove either relation.
export function compareBootEvidence(recordedBootId, currentBootId) {
  const linuxBootId = (value) =>
    typeof value === "string" &&
    BOOT_ID.test(value) &&
    !WINDOWS_FORMAT_1.test(value);
  if (!linuxBootId(recordedBootId) || !linuxBootId(currentBootId))
    return "unknown";
  return recordedBootId === currentBootId ? "same" : "previous";
}

// Signal 0 probes existence only; EPERM still proves a live process.
export function processIsAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (cause) {
    if (cause?.code === "ESRCH") return false;
    if (cause?.code === "EPERM") return true;
    throw cause;
  }
}
