import { isAbsolute, join, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";

// Standard-library-only runtime selection contract shared by state admission
// and pre-import startup. Callers supply their error vocabulary through
// `fail(message, code)` and their process observations; this module has no
// filesystem or process effects of its own.

export const MAX_RUNTIME_USERS = 256;
export const RUNTIME_USER_KINDS = Object.freeze([
  "cli",
  "mcp",
  "run",
  "resume",
]);
const RUNTIME_FIELDS = [
  "payloadId",
  "rootPath",
  "executablePath",
  "nodePath",
  "nodeVersion",
  "nodeIdentity",
];
// Mirrors state's run ID and process identity rules.
const UUID_PATTERN =
  "[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}";
const UUID = new RegExp(`^${UUID_PATTERN}$`, "u");
const LAST_OPERATION = new RegExp(
  `^(?:admit|activate|release):${UUID_PATTERN}$`,
  "u",
);
// Node signals only signed 32-bit PIDs.
const MAX_PID = 2 ** 31 - 1;
const BOOT_ID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/u;
const START_TICKS = /^(?:0|[1-9][0-9]{0,31})$/u;
const UNSAFE_TEXT = /[\p{Cc}\p{Zl}\p{Zp}]/u;

export const exactFields = (value, fields) =>
  value !== null &&
  typeof value === "object" &&
  !Array.isArray(value) &&
  Object.keys(value).length === fields.length &&
  fields.every((key) => Object.hasOwn(value, key));

export function runtimeOperationId(value, fail) {
  if (typeof value !== "string" || !UUID.test(value))
    throw fail("Run ID is invalid.", "ERR_INVALID_RUN_ID");
  return value;
}

function processIdentity(value, fail) {
  if (value === null) return null;
  if (
    !exactFields(value, ["bootId", "startTicks"]) ||
    typeof value.bootId !== "string" ||
    !BOOT_ID.test(value.bootId) ||
    typeof value.startTicks !== "string" ||
    !START_TICKS.test(value.startTicks)
  )
    throw fail("Process identity is invalid.", "ERR_INVALID_PROCESS_IDENTITY");
  return { bootId: value.bootId, startTicks: value.startTicks };
}

export function runtimeIdentity(value, fail) {
  if (
    !exactFields(value, RUNTIME_FIELDS) ||
    typeof value.payloadId !== "string" ||
    !/^[a-f0-9]{64}$/u.test(value.payloadId) ||
    typeof value.nodeVersion !== "string" ||
    !/^v24\.\d+\.\d+$/u.test(value.nodeVersion) ||
    !exactFields(value.nodeIdentity, [
      "dev",
      "ino",
      "size",
      "mtimeNs",
      "ctimeNs",
    ]) ||
    Object.values(value.nodeIdentity).some(
      (part) => typeof part !== "string" || !/^\d{1,30}$/u.test(part),
    )
  )
    throw fail("Runtime identity is invalid.", "ERR_RUNTIME_ADMISSION");
  for (const key of ["rootPath", "executablePath", "nodePath"])
    if (
      typeof value[key] !== "string" ||
      value[key].length > 4096 ||
      !isAbsolute(value[key]) ||
      resolve(value[key]) !== value[key] ||
      UNSAFE_TEXT.test(value[key])
    )
      throw fail("Runtime location is invalid.", "ERR_RUNTIME_ADMISSION");
  if (value.executablePath !== join(value.rootPath, "bin/agent-run.js"))
    throw fail(
      "Runtime executable is outside its payload.",
      "ERR_RUNTIME_ADMISSION",
    );
  return structuredClone(value);
}

export function runtimeOwnerIdentity(value, fail) {
  if (
    !exactFields(value, ["pid", "hostname", "processIdentity", "namespace"]) ||
    typeof value.namespace !== "string" ||
    !/^pid:\[\d+\]$/u.test(value.namespace) ||
    !Number.isSafeInteger(value.pid) ||
    value.pid < 1 ||
    value.pid > MAX_PID ||
    typeof value.hostname !== "string" ||
    !value.hostname ||
    value.hostname.length > 255 ||
    UNSAFE_TEXT.test(value.hostname) ||
    processIdentity(value.processIdentity, fail) === null
  )
    throw fail(
      "Runtime owner cannot be verified.",
      "ERR_RUNTIME_OWNER_UNVERIFIABLE",
    );
  return structuredClone(value);
}

// Validates a parsed projection completely, including every bounded user,
// before any caller probes a peer process. Version 1 is upgraded in memory
// without acquiring a pending operation binding.
export function normalizeRuntimeSelection(value, fail) {
  const invalid = () =>
    fail("Runtime admission record is invalid.", "ERR_RUNTIME_ADMISSION");
  if (
    !exactFields(value, [
      "schemaVersion",
      "revision",
      "lastOperation",
      "active",
      "pending",
      "users",
      ...(value?.schemaVersion === 2
        ? ["activeOperation", "pendingOperation"]
        : []),
    ]) ||
    ![1, 2].includes(value.schemaVersion) ||
    !Number.isSafeInteger(value.revision) ||
    value.revision < 1 ||
    typeof value.lastOperation !== "string" ||
    !LAST_OPERATION.test(value.lastOperation) ||
    !Array.isArray(value.users) ||
    value.users.length > MAX_RUNTIME_USERS
  )
    throw invalid();
  if (value.schemaVersion === 1)
    value = {
      ...value,
      schemaVersion: 2,
      activeOperation: null,
      pendingOperation: null,
    };
  for (const key of ["active", "pending"])
    if (value[`${key}Operation`] !== null) {
      runtimeOperationId(value[`${key}Operation`], fail);
      if (value[key] === null)
        throw fail(
          `${key === "active" ? "Active" : "Pending"} runtime proof is invalid.`,
          "ERR_RUNTIME_ADMISSION",
        );
    }
  if (value.active !== null) runtimeIdentity(value.active, fail);
  if (value.pending !== null) runtimeIdentity(value.pending, fail);
  // Activation binds pending only behind a distinct active payload. One
  // operation ID keys one activation action, so it cannot bind both.
  if (
    value.pendingOperation !== null &&
    (value.active === null ||
      isDeepStrictEqual(value.active, value.pending) ||
      value.activeOperation === value.pendingOperation)
  )
    throw fail("Pending runtime proof is invalid.", "ERR_RUNTIME_ADMISSION");
  const ids = new Set();
  for (const user of value.users) {
    if (
      !exactFields(user, ["id", "runtime", "kind", "owner"]) ||
      !RUNTIME_USER_KINDS.includes(user.kind) ||
      ids.has(user.id)
    )
      throw fail("Runtime user record is invalid.", "ERR_RUNTIME_ADMISSION");
    runtimeOperationId(user.id, fail);
    ids.add(user.id);
    runtimeIdentity(user.runtime, fail);
    runtimeOwnerIdentity(user.owner, fail);
    if (!isDeepStrictEqual(user.runtime, value.active))
      throw fail(
        "Runtime user disagrees with the active payload.",
        "ERR_RUNTIME_ADMISSION",
      );
  }
  return value;
}

// Namespaced owner classification. A same-host prior boot retires the owner;
// host and namespace agreement are required before any PID probe, and a live
// PID is attributed only by its exact boot ID and start ticks.
export async function inspectRuntimeOwner(
  record,
  observer,
  { hostName, processIsAlive, processIdentity: readIdentity, fail },
) {
  if (
    record.hostname === hostName &&
    record.processIdentity.bootId !== observer.processIdentity.bootId
  )
    return "dead";
  if (record.namespace !== observer.namespace) return "unverifiable";
  if (record.hostname !== hostName) return "unverifiable";
  const alive = async () => {
    const value = await processIsAlive(record.pid);
    if (typeof value !== "boolean")
      throw fail(
        "Process liveness check is invalid.",
        "ERR_INVALID_RUN_STORE_OPTIONS",
      );
    return value;
  };
  if (!(await alive())) return "dead";
  const current = processIdentity(await readIdentity(record.pid), fail);
  // The process can exit between the liveness and identity reads. Recheck
  // before treating an unavailable identity as a persistent uncertainty.
  if (current === null) return (await alive()) ? "unverifiable" : "dead";
  return isDeepStrictEqual(record.processIdentity, current)
    ? "live"
    : "replaced";
}

export async function liveRuntimeUsers(users, observer, options) {
  const live = [];
  for (const user of users) {
    const status = await inspectRuntimeOwner(user.owner, observer, options);
    if (status === "unverifiable")
      throw options.fail(
        "An associated runtime user cannot be verified.",
        "ERR_RUNTIME_OWNER_UNVERIFIABLE",
      );
    if (status === "live") live.push(user);
  }
  return live;
}

// Startup selection mirrors the admission boundary: a bound pending payload is
// eligible only after every recorded association has retired or is proved dead
// or replaced. `observe` supplies the validated observer owner identity.
export async function selectRuntime(selection, { observe, ...options }) {
  if (selection.pendingOperation === null) return selection.active;
  if (
    selection.users.length > 0 &&
    (await liveRuntimeUsers(selection.users, await observe(), options)).length >
      0
  )
    return selection.active;
  return selection.pending;
}
