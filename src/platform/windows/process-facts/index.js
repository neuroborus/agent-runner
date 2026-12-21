// Standard-library-only Windows process facts behind the startup facade.
// Importing it does no work; a bounded inbox PowerShell reader starts only
// when an identity is requested. It also re-exports the host binding and
// script fragments shared by the process-facts reader and Windows hosts.
import { spawn } from "node:child_process";

import {
  IDENTITY_SCRIPT,
  parseFrame,
  parseWindowsBootId,
  resolveWindowsPowerShell,
  windowsProcessIdentity,
} from "./powershell.js";

export {
  BOOT_SEQUENCE_SCRIPT,
  BOOTSTRAP_SCRIPT,
  isWindowsProcessIdentity,
  kernel32Prelude,
  nativePrelude,
  parseFrame,
  parseWindowsBootId,
  resolveWindowsDirectory,
  resolveWindowsPowerShell,
  SUPPORTED_BOOT_BUILDS,
  windowsProcessIdentity,
} from "./powershell.js";

// Windows probes require a positive PID within Node 24's signed 32-bit range.
const MAX_PID = 2_147_483_647;
const OUTPUT_LIMIT = 1024;
// Keeps the two dispatch identity reads inside the 10 s MCP handshake.
const READ_BOUND_MS = 4_000;
const UNAVAILABLE_STAGES = new Set(["host", "open", "times", "boot"]);
let ownIdentity = null;

// Errors carry a fixed message and a closed reason, never host output.
function factsError(reason) {
  return Object.assign(new Error("Windows process facts are unavailable."), {
    code: "ERR_WINDOWS_PROCESS_FACTS",
    reason,
  });
}

function exact(value, fields) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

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

// Collects raw stdout bytes, refusing more than `limit` before any decoding.
export function captureFrame(stream, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    stream.on("data", (chunk) => {
      size += chunk.length;
      if (size <= limit) chunks.push(chunk);
      else {
        stream.destroy();
        reject(factsError("overflow"));
      }
    });
    stream.once("error", () => reject(factsError("frame")));
    stream.once("end", () => resolve(Buffer.concat(chunks)));
  });
}

// Accepts exactly one LF-terminated frame. An `unavailable` frame proves
// nothing and returns null.
export function parseIdentityOutput(output) {
  let frame;
  try {
    // Preserve a BOM so the JSON parser rejects it as invalid frame syntax.
    const text = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(output);
    if (!text.endsWith("\n")) throw new SyntaxError("Missing frame.");
    const line = text.slice(0, -1).replace(/\r$/u, "");
    if (line.includes("\n")) throw new SyntaxError("Extra frame.");
    frame = parseFrame(line);
  } catch {
    throw factsError("frame");
  }
  if (
    exact(frame, ["type", "build", "bootSequence", "creationTime"]) &&
    frame.type === "identity"
  ) {
    try {
      return windowsProcessIdentity(frame);
    } catch {
      throw factsError("frame");
    }
  }
  if (
    exact(frame, ["type", "stage", "error"]) &&
    frame.type === "unavailable" &&
    UNAVAILABLE_STAGES.has(frame.stage) &&
    Number.isInteger(frame.error) &&
    frame.error >= 0 &&
    frame.error <= 0xffff_ffff
  )
    return null;
  throw factsError("frame");
}

// Platform and PID checks precede this transport. Use elapsed time as well
// as a timer, since synchronous binding and spawn can delay timer callbacks.
export async function queryProcessIdentity(
  pid,
  {
    resolveHost = resolveWindowsPowerShell,
    spawnReader = spawn,
    now = () => performance.now(),
  } = {},
) {
  const expires = now() + READ_BOUND_MS;
  const checkDeadline = () => {
    if (now() >= expires) throw factsError("timeout");
  };
  let child;
  try {
    const host = resolveHost();
    checkDeadline();
    child = spawnReader(
      host.path,
      [
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        Buffer.from(IDENTITY_SCRIPT, "utf16le").toString("base64"),
      ],
      {
        env: host.env,
        shell: false,
        stdio: ["pipe", "pipe", "ignore"],
        windowsHide: true,
      },
    );
  } catch {
    checkDeadline();
    throw factsError("spawn");
  }
  const kill = () => {
    try {
      child.kill();
    } catch {}
  };
  if (!child.stdin || !child.stdout) {
    // Node can report a failed spawn without pipes before emitting its error.
    child.once("error", () => {});
    kill();
    checkDeadline();
    throw factsError("spawn");
  }
  const closed = new Promise((resolve, reject) => {
    child.once("error", () => reject(factsError("spawn")));
    child.once("close", (code, signal) => resolve({ code, signal }));
  });
  child.stdin.on("error", () => {});
  child.stdin.end(`${pid}\n`);
  let timer;
  const deadline = new Promise((_resolve, reject) => {
    timer = setTimeout(
      () => reject(factsError("timeout")),
      Math.max(0, Math.ceil(expires - now())),
    );
  });
  try {
    const [output, exit] = await Promise.race([
      Promise.all([captureFrame(child.stdout, OUTPUT_LIMIT), closed]),
      deadline,
    ]);
    checkDeadline();
    if (exit.code !== 0 || exit.signal !== null) throw factsError("exit");
    const identity = parseIdentityOutput(output);
    checkDeadline();
    return identity;
  } catch (error) {
    kill();
    checkDeadline();
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

async function readIdentity(pid) {
  if (process.platform !== "win32" || process.arch !== "x64") return null;
  if (!Number.isSafeInteger(pid) || pid < 1 || pid > MAX_PID) return null;
  if (!processIsAlive(pid)) return null;
  return queryProcessIdentity(pid);
}

// Returns the `{ bootId, startTicks }` generation of a live PID, or null when
// Windows reports it unavailable. Only a successful read of this process is
// memoized: a process never spans kernel lifetimes, so it is the current
// boot evidence for the life of the process.
export function readProcessIdentity(pid) {
  if (pid === process.pid && ownIdentity !== null) return ownIdentity;
  const reading = readIdentity(pid);
  if (pid === process.pid) {
    ownIdentity = reading;
    const forget = () => {
      if (ownIdentity === reading) ownIdentity = null;
    };
    reading.then((identity) => identity === null && forget(), forget);
  }
  return reading;
}

// Compares a recorded boot ID with the current one as "same", "previous" or
// "unknown". Only two in-scope format-1 observations prove either relation.
export function compareBootEvidence(recordedBootId, currentBootId) {
  const recorded = parseWindowsBootId(recordedBootId);
  const current = parseWindowsBootId(currentBootId);
  if (recorded === null || current === null) return "unknown";
  return recorded.build === current.build &&
    recorded.bootSequence === current.bootSequence
    ? "same"
    : "previous";
}

// Windows has no supported PID-namespace evidence, and children stay
// unverifiable.
export async function readProcessNamespace() {
  return null;
}

export async function readProcessChildren() {
  return null;
}
