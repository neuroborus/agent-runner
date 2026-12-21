// Private Windows Job Object launcher primitive. It starts the in-memory
// native host on inbox Windows PowerShell from the kernel-resolved Windows
// directory and validates every host frame. It never infers cleanup from PID
// absence, a snapshot or an unsuccessful probe. It reports the custody
// identity but adds no owner registration or recovery proof. A stream launch
// connects to three host-created named pipes, separate from the host's
// control stdio and from retirement classification, and hands the sockets to
// the caller at custody without ever reading or writing them.
import { spawn as spawnChild } from "node:child_process";
import { randomBytes } from "node:crypto";
import { addAbortListener } from "node:events";
import { connect as connectPipe } from "node:net";
import { win32 } from "node:path";

import { createOwnershipDiagnostic } from "../ownership-diagnostic.js";
import {
  HOST_SCRIPT,
  JOB_LIMIT_FLAGS,
  MAX_JOB_MEMBERS,
  QUERY_JOB_LIMIT_FLAGS,
  TERMINATION_CODE,
} from "./job-host.js";
import {
  BOOTSTRAP_SCRIPT,
  parseFrame,
  resolveWindowsPowerShell,
  windowsProcessIdentity,
} from "./process-facts/index.js";
import { queryCustodyDetails } from "./query-custody.js";
import { SEALED_JOB_LINE_LIMIT } from "./query-packages.js";
import {
  STOCK_DIRECTORY_DENIALS,
  STOCK_DLL_NAMES,
  STOCK_DLL_PARENT,
  STOCK_GIT_PROJECTION,
} from "./query-stock-directory.js";

const FRAME_LIMIT = 256 * 1024;
const LAUNCH_BOUND_MS = 15_000;
const COMMAND_BOUND_MS = 10_000;
const RETIRE_BOUND_MS = 10_000;
const KILL_BOUND_MS = 5_000;
const COMMAND_LINE_LIMIT = 32_766;
const MAX_UNVERIFIED = 2 ** 31 - 1;
// Drive-rooted or fully qualified UNC (`\\server\share`); device paths such
// as `\\?\` and `\\.\` and drive-relative paths are refused.
const ABSOLUTE_PATH = /^(?:[A-Za-z]:\\|\\\\[^\\?.][^\\]*\\[^\\]+)/u;
const TEST_FAILURES = new Set([
  undefined,
  "before-create",
  "after-create",
  "station-reply-loss",
]);
const SETUP_STAGES = new Set(["job", "limits", "create"]);
const DESKTOP_READBACK_STAGES = new Set([
  "query-desktop-name",
  "query-desktop-flags",
  "query-desktop-security",
]);
const QUERY_SETUP_STAGES = new Set([
  "query-station-create",
  "query-desktop",
  ...DESKTOP_READBACK_STAGES,
  "query-attributes",
  "query-create",
]);
const QUERY_FILE_DENIAL_STAGES = new Set([
  "query-shared-file",
  "query-shared-child",
  "query-stock-directory",
  "query-stock-seal-rights",
  "query-live-config",
  "query-live-input",
]);
const QUERY_POLICY_STAGES = new Set([
  "query-token",
  "query-control",
  "query-storage",
  "query-open-token",
  "query-token-1",
  "query-token-25",
  "query-token-29",
  "query-token-30",
  "query-token-31",
  "query-token-46",
  "query-opt-out-access",
  "query-opt-out-token",
  "query-control-impersonate",
  "query-control-open",
  "query-control-read",
  "query-storage-token",
  "query-storage-impersonate",
  "query-storage-open",
  "query-storage-binding",
  "query-storage-location",
  "query-storage-key",
  "query-registry-close",
  "query-shared-registry",
  ...QUERY_FILE_DENIAL_STAGES,
  "query-package-root",
  "query-package-route",
  "query-package-stop",
]);
const STREAM_ROLES = ["stdin", "stdout", "stderr"];
const INVALID = "parent-invalid-frame";
const UNPROVEN = "parent-missing-descendant-proof";
const CUSTODY_FIELDS = [
  "type",
  "pid",
  "limits",
  "jobHandleInheritable",
  "creationTime",
  "build",
  "bootSequence",
];
const MEMBER_FIELDS = ["id", "pid", "image", "imageOmitted"];
const RETIRED_MEMBER_FIELDS = [
  ...MEMBER_FIELDS,
  "exitCode",
  "exitedBeforeStop",
];
const RETIREMENT_FIELDS = [
  "resume",
  "terminationCode",
  "activeProcesses",
  "totalProcesses",
  "truncated",
  "capped",
  "unverified",
  "members",
];

function ownedError(message, code, site, details = {}) {
  return Object.assign(new Error(message), {
    code,
    ownershipDiagnostic: createOwnershipDiagnostic(site),
    ...details,
  });
}

function unverifiable(message, site, details) {
  return ownedError(
    message,
    "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    site,
    details,
  );
}

function setupError(message, details) {
  return ownedError(message, "ERR_WINDOWS_JOB_SETUP", "launcher-setup", {
    retirement: null,
    ...details,
  });
}

// Kept separate from error codes: a launcher failure may arrive after
// confirmation, when only verified retirement permits releasing inputs.
const beforePayload = new WeakSet();
const failedCustody = new WeakMap();

function noPayload(cause) {
  if (
    (typeof cause === "object" && cause !== null) ||
    typeof cause === "function"
  )
    beforePayload.add(cause);
  return cause;
}

export function provedNoJobPayload(cause) {
  return beforePayload.has(cause);
}

// A stream failure can interrupt handoff after the host confirmed custody.
export function failedJobCustody(cause) {
  return failedCustody.get(cause);
}

function stateError(reason) {
  return Object.assign(
    new Error(`Windows Job Object command refused: ${reason}.`),
    { code: "ERR_WINDOWS_JOB_STATE", reason },
  );
}

function text(value, name) {
  if (
    typeof value !== "string" ||
    value.includes("\0") ||
    !value.isWellFormed()
  )
    throw new TypeError(`${name} must be a well-formed string without NUL.`);
  return value;
}

export function absoluteWindowsJobPath(value, name) {
  if (!ABSOLUTE_PATH.test(text(value, name)))
    throw new TypeError(`${name} must be an absolute drive or UNC path.`);
  return value;
}

const isUint32 = (value) =>
  Number.isInteger(value) && value >= 0 && value <= 0xffff_ffff;

function exact(value, fields) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function sameNativeGeneration(value, expected) {
  const keys = ["pid", "creationTime", "build", "bootSequence"];
  return (
    exact(value, keys) && keys.every((key) => value[key] === expected[key])
  );
}

function isStockGitQuery({ file, cwd, restriction }) {
  return (
    restriction?.control === false &&
    file.toUpperCase() === win32.join(cwd, STOCK_GIT_PROJECTION).toUpperCase()
  );
}

function assertStockDirectory(request) {
  const { restriction } = request;
  if (restriction === undefined) return;
  const isStockGit = isStockGitQuery(request);
  const binding = restriction.stockDirectory;
  if (
    isStockGit !== Object.hasOwn(restriction, "stockDirectory") ||
    Object.getOwnPropertyNames(restriction).some(
      (key) =>
        key.toLowerCase() === "stockdirectoryrights" ||
        (key.toLowerCase() === "stockdirectory" && key !== "stockDirectory"),
    ) ||
    (isStockGit &&
      (!exact(binding, ["path", "volume", "fileId"]) ||
        typeof binding.path !== "string" ||
        binding.path.length > 32755 ||
        !/^[a-z]:\\/iu.test(binding.path) ||
        binding.path.includes("\0") ||
        typeof binding.volume !== "string" ||
        !/^[0-9a-f]{16}$/u.test(binding.volume) ||
        typeof binding.fileId !== "string" ||
        !/^[0-9a-f]{32}$/u.test(binding.fileId)))
  )
    throw new TypeError("The sealed Job stock directory binding is invalid.");
}

function assertStockImages(request) {
  const { cwd, restriction } = request;
  if (restriction === undefined) return;
  const isStockGit = isStockGitQuery(request);
  const invalid = () =>
    new TypeError("The sealed Job stock image binding is invalid.");
  if (
    isStockGit !== Object.hasOwn(restriction, "stockImages") ||
    Object.getOwnPropertyNames(restriction).some(
      (key) => key.toLowerCase() === "stockimages" && key !== "stockImages",
    )
  )
    throw invalid();
  if (!isStockGit) return;

  const { entries, stockImages } = restriction;
  if (!Array.isArray(entries) || !Array.isArray(stockImages)) throw invalid();
  const fields = ["path", "kind", "volume", "fileId", "creationTime", "links"];
  const matchesPath = (entry, path) =>
    typeof entry?.path === "string" &&
    entry.path.toUpperCase() === path.toUpperCase();
  const parentPath = win32.join(cwd, STOCK_DLL_PARENT);
  const parents = entries.filter((entry) => matchesPath(entry, parentPath));
  const identities = new Set();
  for (const name of STOCK_DLL_NAMES) {
    const path = win32.join(parentPath, name);
    const matches = entries.filter((entry) => matchesPath(entry, path));
    const bindings = stockImages.filter((entry) => matchesPath(entry, path));
    if (matches.length === 0 && bindings.length === 0) continue;
    const [entry] = matches;
    const [binding] = bindings;
    if (
      matches.length !== 1 ||
      bindings.length !== 1 ||
      !exact(binding, [...fields, "parentId"]) ||
      parents.length !== 1 ||
      parents[0].path !== parentPath ||
      parents[0].kind !== "directory" ||
      parents[0].volume !== binding.volume ||
      parents[0].fileId !== binding.parentId ||
      typeof binding.parentId !== "string" ||
      !/^[0-9a-f]{32}$/u.test(binding.parentId) ||
      fields.some(
        (field) =>
          typeof binding[field] !== "string" || binding[field] !== entry[field],
      ) ||
      entry.path !== path ||
      entry.kind !== "image" ||
      entry.links !== "1" ||
      !/^[0-9a-f]{16}$/u.test(entry.volume) ||
      !/^[0-9a-f]{32}$/u.test(entry.fileId) ||
      !/^[0-9]{1,19}$/u.test(entry.creationTime)
    )
      throw invalid();
    const identity = `${entry.volume}:${entry.fileId}`;
    if (
      identities.has(identity) ||
      entries.some(
        (other) =>
          other !== entry &&
          other?.volume === entry.volume &&
          other?.fileId === entry.fileId,
      )
    )
      throw invalid();
    identities.add(identity);
  }
  if (identities.size !== stockImages.length) throw invalid();
}

function isStockDirectoryProof(value, binding, frame) {
  if (
    !exact(value, ["generation", "volume", "fileId", "listGrant", "denied"]) ||
    !sameNativeGeneration(value.generation, frame) ||
    value.volume !== binding.volume ||
    value.fileId !== binding.fileId ||
    !["all-denied", "verified-list-grant"].includes(value.listGrant)
  )
    return false;
  const denied =
    value.listGrant === "all-denied"
      ? [1, ...STOCK_DIRECTORY_DENIALS]
      : STOCK_DIRECTORY_DENIALS;
  return (
    Array.isArray(value.denied) &&
    value.denied.length === denied.length &&
    denied.every((right, index) => value.denied[index] === right)
  );
}

function quoteArgument(argument) {
  if (argument !== "" && !/[ \t\n\v"]/u.test(argument)) return argument;
  let quoted = '"';
  let backslashes = 0;
  for (const character of argument) {
    if (character === "\\") {
      backslashes += 1;
      continue;
    }
    quoted +=
      character === '"'
        ? `${"\\".repeat(backslashes * 2 + 1)}"`
        : `${"\\".repeat(backslashes)}${character}`;
    backslashes = 0;
  }
  return `${quoted}${"\\".repeat(backslashes * 2)}"`;
}

// Follows the CommandLineToArgvW and Microsoft C runtime parsing rules.
// Windows paths cannot contain quotes, so the program is only wrapped.
export function quoteWindowsCommandLine(file, args) {
  if (text(file, "file") === "" || file.includes('"'))
    throw new TypeError("file must be a nonempty path without quotes.");
  if (!Array.isArray(args)) throw new TypeError("args must be an array.");
  const program = /\s/u.test(file) ? `"${file}"` : file;
  return [
    program,
    ...args.map((argument) => quoteArgument(text(argument, "argument"))),
  ].join(" ");
}

// Windows names are case-insensitive, and CreateProcessW expects the block
// sorted by name. A bound system root replaces every caller variant, so the
// block carries exactly one SYSTEMROOT.
function environmentEntries(env, systemRoot) {
  if (env === null || typeof env !== "object" || Array.isArray(env))
    throw new TypeError("env must be an object.");
  const names = new Set();
  let entries = Object.entries(env).map(([name, value]) => {
    if (text(name, "environment name") === "" || name.includes("="))
      throw new TypeError("environment names must be nonempty without '='.");
    text(value, "environment value");
    const folded = name.toUpperCase();
    if (names.has(folded))
      throw new TypeError("environment names must differ ignoring case.");
    names.add(folded);
    return [folded, `${name}=${value}`];
  });
  if (systemRoot !== undefined) {
    const value = text(systemRoot, "environment value");
    entries = entries.filter(([folded]) => folded !== "SYSTEMROOT");
    entries.push(["SYSTEMROOT", `SYSTEMROOT=${value}`]);
  }
  return entries
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
    .map(([, entry]) => entry);
}

// One nonce names all three pipes; each name ends with its role.
function streamNames() {
  const nonce = randomBytes(16).toString("hex");
  return Object.fromEntries(
    STREAM_ROLES.map((role) => [
      role,
      `\\\\.\\pipe\\agent-runner-${nonce}-${role}`,
    ]),
  );
}

function wireFileIdentity({ volume, fileId }) {
  if (
    typeof volume !== "bigint" ||
    BigInt.asUintN(64, volume) !== volume ||
    typeof fileId !== "bigint" ||
    BigInt.asUintN(128, fileId) !== fileId
  )
    throw new TypeError("Invalid Windows Job file identity.");
  return {
    volume: volume.toString(16).padStart(16, "0"),
    fileId: fileId.toString(16).padStart(32, "0"),
  };
}

function jobRequest(
  file,
  args,
  {
    cwd,
    env,
    streams,
    testFailure,
    restriction,
    imageIdentity,
    cwdIdentity,
    systemRoot,
  },
) {
  const commandLine = quoteWindowsCommandLine(
    absoluteWindowsJobPath(file, "file"),
    args,
  );
  if (commandLine.length > COMMAND_LINE_LIMIT)
    throw new TypeError("The command line exceeds the Windows limit.");
  absoluteWindowsJobPath(cwd, "cwd");
  if (!TEST_FAILURES.has(testFailure))
    throw new TypeError("testFailure is invalid.");
  const bound =
    imageIdentity !== undefined ||
    cwdIdentity !== undefined ||
    systemRoot !== undefined;
  if (bound && (restriction !== undefined || !imageIdentity || !cwdIdentity))
    throw new TypeError("A bound Windows Job requires both file identities.");
  return {
    file,
    commandLine,
    cwd,
    env: environmentEntries(env, systemRoot),
    ...(streams
      ? { streams: { ...streamNames(), clientPid: process.pid } }
      : {}),
    ...(testFailure === undefined ? {} : { testFailure }),
    ...(restriction === undefined ? {} : { restriction }),
    ...(bound
      ? {
          imageIdentity: wireFileIdentity(imageIdentity),
          cwdIdentity: wireFileIdentity(cwdIdentity),
        }
      : {}),
  };
}

function within(promise, milliseconds) {
  let timer;
  return Promise.race([
    promise.then(() => true),
    new Promise((resolve) => {
      timer = setTimeout(resolve, milliseconds, false);
    }),
  ]).finally(() => clearTimeout(timer));
}

function frozenMembers(members) {
  return Object.freeze(members.map((member) => Object.freeze({ ...member })));
}

function frozenRetirement(retirement) {
  return Object.freeze({
    ...retirement,
    members: frozenMembers(retirement.members),
  });
}

export async function launchJobProcess(
  file,
  args,
  {
    cwd,
    env,
    streams = false,
    spawn = spawnChild,
    connect = connectPipe,
    testFailure,
    restriction,
    imageIdentity,
    cwdIdentity,
    systemRoot,
    authorizeCreation,
    offerStation,
    probeControlRelease = false,
    requestLimit = SEALED_JOB_LINE_LIMIT,
    signal,
  } = {},
) {
  let request;
  let host;
  let line;
  try {
    signal?.throwIfAborted();
    if (restriction !== undefined && typeof authorizeCreation !== "function")
      throw new TypeError("A sealed query requires launch custody.");
    if (restriction?.control === true && typeof offerStation !== "function")
      throw new TypeError("A sealed control requires a station offer.");
    if (typeof streams !== "boolean")
      throw new TypeError("streams must be a boolean.");
    if (process.platform !== "win32" || process.arch !== "x64")
      throw unverifiable(
        "Windows Job Object launch requires a Windows x64 host.",
        "launcher-setup",
      );
    request = jobRequest(file, args, {
      cwd,
      env,
      streams,
      testFailure,
      restriction,
      imageIdentity,
      cwdIdentity,
      systemRoot,
    });
    assertStockDirectory(request);
    assertStockImages(request);
    if (
      !Number.isSafeInteger(requestLimit) ||
      requestLimit < 1 ||
      requestLimit > SEALED_JOB_LINE_LIMIT
    )
      throw new TypeError("The sealed Job request limit is invalid.");
    line = JSON.stringify(request) + "\n";
    if (
      restriction !== undefined &&
      Buffer.byteLength(line, "utf8") > requestLimit
    )
      throw setupError(
        "The sealed Windows Job request exceeds its line limit.",
        { stage: "query-request-limit" },
      );
    if (typeof spawn !== "function")
      throw new TypeError("spawn must be a function.");
    if (typeof connect !== "function")
      throw new TypeError("connect must be a function.");
    try {
      host = resolveWindowsPowerShell();
    } catch (cause) {
      throw unverifiable(
        "The Windows PowerShell host could not be bound.",
        "launcher-setup",
        { cause },
      );
    }
  } catch (cause) {
    throw noPayload(cause);
  }
  let child;
  try {
    child = spawn(
      host.path,
      [
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        Buffer.from(BOOTSTRAP_SCRIPT, "utf16le").toString("base64"),
      ],
      {
        env: host.env,
        shell: false,
        stdio: ["pipe", "pipe", "ignore"],
        windowsHide: true,
      },
    );
  } catch (cause) {
    throw noPayload(
      unverifiable(
        "The Windows PowerShell host did not start.",
        "launcher-setup",
        { cause },
      ),
    );
  }
  return superviseHost(
    child,
    request,
    line,
    connect,
    authorizeCreation,
    offerStation,
    probeControlRelease,
    signal,
  );
}

function superviseHost(
  child,
  request,
  line,
  connect,
  authorizeCreation,
  offerStation,
  probeControlRelease,
  signal,
) {
  // Preserve a BOM so the JSON parser rejects it as invalid frame syntax.
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const known = new Map();
  let membership = { truncated: false, capped: false, unverified: 0 };
  let spawned = false;
  let spawnFailure = null;
  let exited = false;
  let exit = null;
  let buffered = Buffer.alloc(0);
  let receivedBytes = 0;
  let stdoutEnded = false;
  let streamFailed = false;
  let killed = false;
  let invalidSite = null;
  // The host's ready frame was accepted; the parent then confirms it.
  let readyReceived = false;
  let hostGeneration = null;
  let nativeGeneration;
  let stationEnvelope;
  let stationTarget;
  let stationOffered = false;
  let stationRetired = false;
  const control = request.restriction?.control === true;
  const decoy = request.restriction?.decoy != null;
  let confirmed = false;
  let authorization = null;
  let authorizationFailure;
  // Launcher-owned payload sockets by role until custody hands them off.
  const sockets = request.streams === undefined ? null : new Map();
  let streamLoss = null;
  let handedOff = false;
  let custodyPid = null;
  let boundCustody;
  let terminal = null;
  let releaseSent = false;
  let released = false;
  let primaryExited = false;
  let stopSent = false;
  let awaiting = null;
  let pending = null;
  let retiring = false;
  let retirement = null;
  let notifyClose;
  const closed = new Promise((resolve) => {
    notifyClose = resolve;
  });
  let notifyExit;
  const exitReported = new Promise((resolve) => {
    notifyExit = resolve;
  });
  // Follows the memoized retirement without ever starting it.
  let followRetirement;
  const settled = new Promise((resolve) => {
    followRetirement = resolve;
  });
  settled.catch(() => {});

  function waiter(resolve, reject, bound, signal) {
    const entry = { resolve, reject };
    const stop = () => {
      if (pending === entry) abandon();
    };
    entry.timer = setTimeout(stop, bound);
    if (signal) entry.abort = addAbortListener(signal, stop);
    return entry;
  }

  function settlePending(value) {
    const entry = pending;
    pending = null;
    if (entry === null) return;
    clearTimeout(entry.timer);
    entry.abort?.[Symbol.dispose]();
    entry.resolve(value);
  }

  function destroySockets() {
    if (sockets === null || handedOff) return;
    for (const { socket } of sockets.values()) socket.destroy();
  }

  // The sender cannot settle a transferred handle until the recipient
  // exits. Notify the waiting recipient before joining sender retirement.
  function abandon() {
    const entry = pending;
    pending = null;
    if (entry === null) {
      retire();
      return;
    }
    clearTimeout(entry.timer);
    entry.abort?.[Symbol.dispose]();
    const reject = (error) => {
      destroySockets();
      entry.reject(error);
    };
    if (awaiting === "duplicate") {
      reject(stateError("station-exchange-interrupted"));
      retire();
      return;
    }
    const interruptedLaunch =
      custodyPid === null &&
      (request.restriction !== undefined || signal?.aborted);
    retire().then(
      (receipt) =>
        reject(
          interruptedLaunch
            ? setupError(
                "The Windows Job Object launch was interrupted and retired.",
                { stage: "launch-interrupted", retirement: receipt },
              )
            : unverifiable(
                "The Windows Job Object host did not complete the exchange.",
                INVALID,
              ),
        ),
      reject,
    );
  }

  // The single rejection path for a payload stream lost before the handoff.
  // A late custody frame then only validates the receipt; the launch rejects
  // once retirement settles.
  function loseStreams(cause) {
    if (handedOff || streamLoss !== null) return;
    streamLoss = cause;
    destroySockets();
    const entry = pending;
    pending = null;
    if (entry !== null) {
      clearTimeout(entry.timer);
      entry.abort?.[Symbol.dispose]();
    }
    const retired = retire();
    if (entry === null) return;
    retired.then(
      (receipt) =>
        entry.reject(
          setupError("A Windows payload stream was lost before custody.", {
            stage: "streams",
            retirement: receipt,
            cause,
          }),
        ),
      entry.reject,
    );
  }

  const live = ({ socket, connected }) =>
    connected && !socket.connecting && !socket.destroyed;

  function confirmPayload() {
    if (stopSent || retiring) return;
    confirmed = true;
    child.stdin.write("ready\n", () => {});
  }

  // The control's exact acknowledgement is an additional precreation gate.
  function confirm() {
    if (confirmed || stopSent || retiring || authorization !== null) return;
    if (
      sockets !== null &&
      (streamLoss !== null ||
        sockets.size !== STREAM_ROLES.length ||
        ![...sockets.values()].every(live))
    )
      return;
    if (authorizeCreation === undefined) {
      confirmPayload();
      return;
    }
    authorization = (async () => {
      await authorizeCreation(hostGeneration);
    })().catch((cause) => {
      const profileCustody = queryCustodyDetails(cause);
      authorizationFailure = unverifiable(
        "Windows query launch authorization was not verified.",
        "launcher-setup",
        profileCustody === undefined ? undefined : { profileCustody },
      );
      abandon();
    });
    // Retirement joins the journal exchange. It can stop a control while
    // the sender's offer is still pending and must never wait for the offer.
    authorization
      .then(async () => {
        if (stopSent || retiring) return;
        if (!control) {
          confirmPayload();
          return;
        }
        stationEnvelope = await offerStation(nativeGeneration);
        if (stopSent || retiring) return;
        child.stdin.write(`station:${stationEnvelope}\n`, () => {});
      })
      .catch(abandon);
  }

  // Stdin only writes and the outputs only read, matching the server ends.
  function connectStreams() {
    for (const role of STREAM_ROLES) {
      if (streamLoss !== null) return;
      let socket;
      try {
        socket = connect({
          path: request.streams[role],
          ...(role === "stdin" ? { readable: false } : { writable: false }),
        });
      } catch (cause) {
        return loseStreams(cause);
      }
      const entry = {
        socket,
        connected: false,
        onError: (error) => loseStreams(error),
        onClose: () =>
          loseStreams(new Error(`The Windows payload ${role} stream closed.`)),
      };
      sockets.set(role, entry);
      // The passive observer outlives the handoff.
      socket.on("error", () => {});
      socket.on("error", entry.onError);
      socket.on("close", entry.onClose);
      socket.once("connect", () => {
        entry.connected = true;
        // A connection that completes after retirement starts never confirms.
        if (retiring || streamLoss !== null) socket.destroy();
        else confirm();
      });
    }
  }

  function invalid(site) {
    invalidSite ??= site;
    abandon();
  }

  function retire() {
    if (retirement === null) {
      retiring = true;
      const entry = pending;
      pending = null;
      if (entry !== null) {
        clearTimeout(entry.timer);
        entry.abort?.[Symbol.dispose]();
        entry.reject(stateError("retiring"));
      }
      retirement = drain();
      retirement.catch(() => {});
      followRetirement(retirement);
    }
    return retirement;
  }

  async function drain() {
    if (spawnFailure !== null) {
      const cause = unverifiable(
        "The Windows PowerShell host did not start.",
        "launcher-setup",
        { cause: spawnFailure },
      );
      if (!confirmed) throw noPayload(cause);
      throw cause;
    }
    if (terminal === null && exit === null) {
      stopSent = true;
      // A failed write does not justify a kill; the drain continues.
      try {
        child.stdin.end("stop\n");
      } catch {}
    }
    if (!(await within(closed, RETIRE_BOUND_MS))) {
      if (!exited) {
        killed = true;
        try {
          child.kill();
        } catch {}
      }
      if (!(await within(closed, KILL_BOUND_MS)))
        throw unverifiable(
          "The Windows Job Object host did not close.",
          "parent-termination-deadline",
          authorizationFailure?.profileCustody === undefined
            ? undefined
            : { profileCustody: authorizationFailure.profileCustody },
        );
    }
    try {
      await authorization;
      if (authorizationFailure !== undefined) throw authorizationFailure;
      return await classify();
    } catch (cause) {
      // Closure settles the host. A malformed or incomplete exchange still
      // proves noncreation if the parent never sent its confirmation.
      if (!confirmed) throw noPayload(cause);
      throw cause;
    }
  }

  function classify() {
    const rejectAt = (site) =>
      Promise.reject(
        unverifiable("The Windows Job Object host outcome is invalid.", site),
      );
    if (streamFailed || !stdoutEnded) return rejectAt(INVALID);
    // The host creates nothing before the parent confirms a received ready
    // frame, so a complete empty drain proves that no target was created. The
    // cause is not attributed.
    if (receivedBytes === 0)
      return Promise.reject(
        setupError("The Windows Job Object host produced no output.", {
          stage: "host-start",
          cause: "unidentified",
        }),
      );
    if (killed) return rejectAt(INVALID);
    if (invalidSite !== null) return rejectAt(invalidSite);
    if (terminal === null || exit.signal !== null) return rejectAt(INVALID);
    const { frame, retirement: receipt } = terminal;
    if (frame.type === "refused" && exit.code === 0)
      return Promise.reject(
        noPayload(
          setupError("The Windows Job Object host refused setup.", {
            stage: frame.stage,
            error: frame.error,
            ...(Object.hasOwn(frame, "reason") ? { reason: frame.reason } : {}),
            ...(DESKTOP_READBACK_STAGES.has(frame.stage)
              ? {
                  policyDisposition:
                    frame.error === 0 ? "mismatch" : "native-refusal",
                }
              : {}),
          }),
        ),
      );
    if (frame.type === "failed" && exit.code === 0)
      return Promise.reject(
        setupError("The Windows Job Object setup failed and was retired.", {
          stage: frame.stage,
          error: frame.error,
          retirement: receipt,
          ...(QUERY_POLICY_STAGES.has(frame.stage) &&
          frame.stage !== "query-package-stop"
            ? {
                policyDisposition:
                  frame.error !== 0 || frame.stage === "query-storage-open"
                    ? "native-refusal"
                    : "mismatch",
              }
            : {}),
        }),
      );
    if (frame.type === "settled" && exit.code === 0) return receipt;
    if (frame.type === "unsettled" && exit.code === 1)
      return Promise.reject(
        unverifiable(
          "The Windows Job Object retirement is unproven.",
          frame.reason === "deadline"
            ? "parent-termination-deadline"
            : UNPROVEN,
          {
            stage: frame.stage,
            reason: frame.reason,
            resume: frame.resume,
            ...(Object.hasOwn(frame, "error")
              ? { nativeStatus: frame.error }
              : {}),
            ...(Object.hasOwn(frame, "closeStatus")
              ? { closeStatus: frame.closeStatus }
              : {}),
          },
        ),
      );
    return rejectAt(INVALID);
  }

  function expectedResume(releaseFailed) {
    if (!releaseSent) return "not-attempted";
    if (released) return "resumed";
    return releaseFailed ? "uncertain" : null;
  }

  // Returns a failure site, or null after recording the cumulative members.
  function checkMembers({ members, capped }, retired) {
    if (
      !Array.isArray(members) ||
      members.length === 0 ||
      members.length > MAX_JOB_MEMBERS ||
      (capped && members.length !== MAX_JOB_MEMBERS)
    )
      return UNPROVEN;
    const ids = new Map();
    for (const member of members) {
      if (
        !exact(member, retired ? RETIRED_MEMBER_FIELDS : MEMBER_FIELDS) ||
        !Number.isInteger(member.id) ||
        member.id < 0 ||
        member.id >= MAX_JOB_MEMBERS ||
        ids.has(member.id) ||
        !isUint32(member.pid) ||
        member.pid === 0 ||
        member.imageOmitted !== (member.image === null) ||
        (member.image !== null && typeof member.image !== "string") ||
        (retired &&
          (!isUint32(member.exitCode) ||
            typeof member.exitedBeforeStop !== "boolean" ||
            (member.id === 0 && primaryExited && !member.exitedBeforeStop)))
      )
        return UNPROVEN;
      ids.set(member.id, member.pid);
    }
    if (
      !ids.has(0) ||
      (custodyPid !== null && ids.get(0) !== custodyPid) ||
      [...known].some(([id, pid]) => ids.get(id) !== pid)
    )
      return UNPROVEN;
    for (const [id, pid] of ids) known.set(id, pid);
    return null;
  }

  function checkMembership(value) {
    return (
      typeof value.truncated === "boolean" &&
      typeof value.capped === "boolean" &&
      Number.isInteger(value.unverified) &&
      value.unverified >= membership.unverified &&
      value.unverified <= MAX_UNVERIFIED &&
      (!membership.truncated || value.truncated) &&
      (!membership.capped || value.capped)
    );
  }

  function checkRetirement(value, releaseFailed) {
    const fields = decoy
      ? [...RETIREMENT_FIELDS, "stationRetirement"]
      : RETIREMENT_FIELDS;
    if (!exact(value, fields)) return UNPROVEN;
    if (decoy) {
      const proof = value.stationRetirement;
      const valid = control
        ? proof === "duplicate-closed"
        : (proof === "recipient-exited" && stationTarget !== undefined) ||
          (proof === "not-transferred" && !stationOffered);
      if (!valid) return UNPROVEN;
    }
    if (value.resume !== expectedResume(releaseFailed)) return INVALID;
    if (
      value.terminationCode !== TERMINATION_CODE ||
      value.activeProcesses !== 0 ||
      !isUint32(value.totalProcesses) ||
      !checkMembership(value)
    )
      return UNPROVEN;
    const site = checkMembers(value, true);
    if (site !== null) return site;
    // Before custody, only the primary may have been retained outside the job.
    const minimumTotal = value.members.length - (custodyPid === null ? 1 : 0);
    return value.totalProcesses < minimumTotal ? UNPROVEN : null;
  }

  function finish(frame, receipt = null) {
    terminal = { frame, retirement: receipt };
    abandon();
  }

  function acceptRetirement(frame, value, releaseFailed) {
    const site = checkRetirement(value, releaseFailed);
    if (site !== null) return invalid(site);
    finish(frame, frozenRetirement(value));
  }

  function acceptUnsettled(frame, stage) {
    const fields = ["type", "stage", "reason", "resume"];
    if (
      stage === "query-stock-directory" &&
      request.restriction?.stockDirectory === undefined
    )
      return invalid(INVALID);
    if (
      stage === "query-station-duplicate" ||
      stage === "query-stock-directory"
    ) {
      if (!isUint32(frame.error)) return invalid(INVALID);
      fields.push("error");
    }
    if (
      !exact(frame, fields) ||
      frame.stage !== stage ||
      !["deadline", "unsignaled-member"].includes(frame.reason) ||
      frame.resume !== expectedResume(stage === "release")
    )
      return invalid(INVALID);
    finish(frame);
  }

  function handleSetupFrame(frame) {
    if (frame.type === "refused") {
      // The host acknowledges a stop before any process exists only after
      // the parent actually sent it.
      const stopped =
        stopSent &&
        exact(frame, ["type", "stage", "error", "reason"]) &&
        frame.reason === "stop";
      if (
        !(stopped || exact(frame, ["type", "stage", "error"])) ||
        !(
          SETUP_STAGES.has(frame.stage) ||
          (request.restriction !== undefined &&
            QUERY_SETUP_STAGES.has(frame.stage)) ||
          (frame.stage === "streams" && sockets !== null)
        ) ||
        !isUint32(frame.error)
      )
        return invalid(INVALID);
      return finish(frame);
    }
    if (frame.type === "custody") {
      const policy = frame.policy;
      const restriction = request.restriction;
      const stockDirectory = restriction?.stockDirectory;
      const rights = frame.stockDirectoryRights;
      const fields =
        restriction === undefined
          ? CUSTODY_FIELDS
          : [
              ...CUSTODY_FIELDS,
              "policy",
              ...(stockDirectory === undefined ? [] : ["stockDirectoryRights"]),
            ];
      if (
        !exact(frame, fields) ||
        (stockDirectory !== undefined &&
          !isStockDirectoryProof(rights, stockDirectory, frame)) ||
        (restriction !== undefined &&
          (!exact(policy, [
            "mode",
            "packageSid",
            "capability",
            "optOutProof",
          ]) ||
            policy.mode !== (restriction.control ? "appcontainer" : "lpac") ||
            policy.packageSid !== restriction.profile?.sid ||
            policy.capability !== "registryRead" ||
            !["token-information", "synthetic-access"].includes(
              policy.optOutProof,
            ))) ||
        !isUint32(frame.pid) ||
        frame.pid === 0 ||
        frame.limits !==
          (request.restriction === undefined
            ? JOB_LIMIT_FLAGS
            : QUERY_JOB_LIMIT_FLAGS) ||
        frame.jobHandleInheritable !== false
      )
        return invalid(INVALID);
      let identity;
      try {
        identity = windowsProcessIdentity(frame);
      } catch {
        return invalid(INVALID);
      }
      custodyPid = frame.pid;
      if (request.imageIdentity !== undefined)
        boundCustody = Object.freeze({ pid: custodyPid, identity });
      known.set(0, custodyPid);
      // After a stream loss or once retirement has started, custody only
      // validates the later receipt.
      if (streamLoss !== null || retiring) return;
      if (sockets !== null) {
        if (![...sockets.values()].every(live))
          return loseStreams(
            new Error("A Windows payload stream was not live at custody."),
          );
        handedOff = true;
        for (const { socket, onError, onClose } of sockets.values()) {
          socket.off("error", onError);
          socket.off("close", onClose);
        }
      }
      const streams =
        sockets === null
          ? null
          : Object.freeze(
              Object.fromEntries(
                STREAM_ROLES.map((role) => [role, sockets.get(role).socket]),
              ),
            );
      return settlePending(
        Object.freeze({
          pid: custodyPid,
          identity,
          ...(policy === undefined ? {} : { policy: Object.freeze(policy) }),
          ...(rights === undefined
            ? {}
            : {
                stockDirectoryRights: Object.freeze({
                  ...rights,
                  generation: Object.freeze(rights.generation),
                  denied: Object.freeze(rights.denied),
                }),
              }),
          streams,
          exited: exitReported,
          settled,
          get retiring() {
            return retiring;
          },
          // Sticky from the first release write attempt.
          get releaseSent() {
            return releaseSent;
          },
          ...(decoy &&
            !control && {
              duplicateStation(recipient, signal) {
                if (stationTarget !== undefined)
                  return Promise.reject(
                    stateError("station-already-requested"),
                  );
                if (
                  signal?.aborted ||
                  retiring ||
                  pending !== null ||
                  releaseSent
                )
                  return Promise.reject(stateError("station-unavailable"));
                stationTarget = {
                  query: restriction.profile.sid,
                  source: nativeGeneration,
                  recipient,
                };
                return command(
                  "duplicate",
                  signal,
                  JSON.stringify(stationTarget),
                );
              },
              settleStation: (signal) => command("settle-station", signal),
            }),
          release: (signal) => command("release", signal),
          // Opt-in native control for the disposable acceptance probe.
          ...(control &&
            probeControlRelease && {
              probeRelease: (signal) =>
                command("probe-control-release", signal),
            }),
          inspect: () => command("inspect"),
          stop: retire,
          close: retire,
        }),
      );
    }
    if (frame.type === "failed") {
      if (
        !exact(frame, ["type", "stage", "error", "retirement"]) ||
        (frame.stage !== "custody" &&
          !(
            request.restriction !== undefined &&
            QUERY_POLICY_STAGES.has(frame.stage)
          )) ||
        !isUint32(frame.error)
      )
        return invalid(INVALID);
      return acceptRetirement(frame, frame.retirement, false);
    }
    if (frame.type === "unsettled") {
      const stockSealClose = frame.stage === "query-stock-seal-security";
      if (
        request.restriction !== undefined &&
        (stockSealClose ||
          frame.stage === "query-revert-token" ||
          (QUERY_FILE_DENIAL_STAGES.has(frame.stage) &&
            frame.reason === "file-handle-close"))
      ) {
        const fields = ["type", "stage", "reason", "resume", "error"];
        const stockClose =
          stockSealClose || frame.stage === "query-stock-directory";
        if (
          !exact(frame, stockClose ? [...fields, "closeStatus"] : fields) ||
          (stockClose &&
            (request.restriction.stockDirectory === undefined ||
              frame.reason !== "file-handle-close" ||
              !isUint32(frame.closeStatus) ||
              frame.closeStatus === 0)) ||
          (frame.stage === "query-revert-token" &&
            frame.reason !== "impersonation") ||
          frame.resume !== "not-attempted" ||
          !isUint32(frame.error) ||
          (!stockClose && frame.error === 0)
        )
          return invalid(INVALID);
        return finish(frame);
      }
      const stage =
        request.restriction !== undefined &&
        QUERY_POLICY_STAGES.has(frame.stage)
          ? frame.stage
          : "custody";
      return acceptUnsettled(frame, stage);
    }
    invalid(INVALID);
  }

  // The host waits only until it reports the exit, and a wait failure may
  // interrupt only an outstanding inspection.
  const waitReported = (frame) =>
    frame.stage === "wait" &&
    released &&
    !primaryExited &&
    (awaiting === null || awaiting === "inspect");

  const stationCommandFailed = (frame) =>
    (awaiting === "duplicate" && frame.stage === "query-station-duplicate") ||
    (awaiting === "probe-control-release" &&
      frame.stage === "query-control-release");

  const stopReplyExpected = () =>
    stopSent &&
    (awaiting === null ||
      awaiting === "duplicate" ||
      awaiting === "settle-station");

  function handleCommandFrame(frame) {
    if (frame.type === "station-transfer") {
      if (
        awaiting !== "duplicate" ||
        !exact(frame, ["type", "envelope"]) ||
        typeof frame.envelope !== "string" ||
        frame.envelope.length > 1024 ||
        /[\r\n]/u.test(frame.envelope)
      )
        return invalid(INVALID);
      try {
        const offer = parseFrame(frame.envelope);
        if (
          !exact(offer, ["query", "source", "recipient", "handle"]) ||
          offer.query !== stationTarget.query ||
          !sameNativeGeneration(offer.source, stationTarget.source) ||
          !sameNativeGeneration(offer.recipient, stationTarget.recipient) ||
          typeof offer.handle !== "string" ||
          !/^[1-9][0-9]{0,18}$/u.test(offer.handle)
        )
          return invalid(INVALID);
      } catch {
        return invalid(INVALID);
      }
      stationOffered = true;
      awaiting = null;
      return settlePending(frame.envelope);
    }
    if (frame.type === "station-retired") {
      if (
        awaiting !== "settle-station" ||
        !stationOffered ||
        !exact(frame, ["type", "proof"]) ||
        frame.proof !== "recipient-exited"
      )
        return invalid(INVALID);
      stationRetired = true;
      awaiting = null;
      return settlePending(frame.proof);
    }
    // The primary's natural exit is reported once after release. It leaves
    // a pending inspection waiting for its reply.
    if (frame.type === "exited") {
      if (!exact(frame, ["type"]) || !released || primaryExited)
        return invalid(INVALID);
      primaryExited = true;
      return notifyExit();
    }
    if (frame.type === "released") {
      if (!exact(frame, ["type"]) || awaiting !== "release")
        return invalid(INVALID);
      awaiting = null;
      released = true;
      return settlePending(undefined);
    }
    if (frame.type === "members") {
      if (
        !exact(frame, ["type", "truncated", "capped", "unverified", "members"])
      )
        return invalid(INVALID);
      if (awaiting !== "inspect") return invalid(INVALID);
      if (!checkMembership(frame)) return invalid(UNPROVEN);
      const site = checkMembers(frame, false);
      if (site !== null) return invalid(site);
      membership = frame;
      awaiting = null;
      return settlePending(
        Object.freeze({
          truncated: frame.truncated,
          capped: frame.capped,
          unverified: frame.unverified,
          members: frozenMembers(frame.members),
        }),
      );
    }
    if (frame.type === "failed") {
      if (
        !exact(frame, ["type", "stage", "error", "retirement"]) ||
        !isUint32(frame.error)
      )
        return invalid(INVALID);
      if (frame.stage === "release" && awaiting === "release")
        return acceptRetirement(frame, frame.retirement, true);
      if (stationCommandFailed(frame)) {
        if (
          frame.stage === "query-station-duplicate" &&
          frame.retirement?.stationRetirement !== "not-transferred"
        )
          return invalid(UNPROVEN);
        return acceptRetirement(frame, frame.retirement, false);
      }
      if (waitReported(frame))
        return acceptRetirement(frame, frame.retirement, false);
      return invalid(INVALID);
    }
    if (frame.type === "settled") {
      if (!stopReplyExpected()) return invalid(INVALID);
      const { type: _type, ...value } = frame;
      return acceptRetirement(frame, value, false);
    }
    if (frame.type === "unsettled") {
      if (awaiting === "release") return acceptUnsettled(frame, "release");
      if (stationCommandFailed(frame))
        return acceptUnsettled(frame, frame.stage);
      if (waitReported(frame)) return acceptUnsettled(frame, "wait");
      if (!stopReplyExpected()) return invalid(INVALID);
      return acceptUnsettled(frame, "stop");
    }
    invalid(INVALID);
  }

  function handleFrame(frame) {
    if (
      terminal !== null ||
      frame === null ||
      typeof frame !== "object" ||
      Array.isArray(frame)
    )
      return invalid(INVALID);
    if (!readyReceived) {
      if (frame.type === "ready") {
        if (request.restriction === undefined) {
          if (!exact(frame, ["type"])) return invalid(INVALID);
        } else {
          if (
            !exact(frame, [
              "type",
              "pid",
              "creationTime",
              "build",
              "bootSequence",
            ]) ||
            !isUint32(frame.pid) ||
            frame.pid === 0 ||
            frame.pid !== child.pid
          )
            return invalid(INVALID);
          try {
            const { type: _type, ...generation } = frame;
            nativeGeneration = Object.freeze(generation);
            hostGeneration = {
              pid: frame.pid,
              ...windowsProcessIdentity(frame),
            };
          } catch {
            return invalid(INVALID);
          }
        }
        readyReceived = true;
        // The host creates nothing until this confirmation of a received
        // ready frame; after stop it is never sent. A stream launch first
        // needs all three connections.
        if (sockets === null) confirm();
        else if (!stopSent && !retiring) connectStreams();
        return;
      }
      if (
        request.restriction !== undefined &&
        exact(frame, ["type", "stage", "error"]) &&
        frame.type === "refused" &&
        frame.stage === "query-package-request" &&
        frame.error === 0
      )
        return finish(frame);
      // The bootstrap refusal must be the sole frame.
      if (
        exact(frame, ["type", "stage", "error", "reason"]) &&
        frame.type === "refused" &&
        frame.stage === "host" &&
        frame.error === 0 &&
        frame.reason === "language-mode"
      )
        return finish(frame);
      return invalid(INVALID);
    }
    if (!confirmed) {
      if (
        control &&
        stationEnvelope !== undefined &&
        exact(frame, ["type", "envelope"]) &&
        frame.type === "station-accepted" &&
        frame.envelope === stationEnvelope
      ) {
        stationEnvelope = undefined;
        return confirmPayload();
      }
      if (
        frame.type !== "refused" ||
        !(
          (frame.stage === "job" && frame.reason === "stop") ||
          (control &&
            stationEnvelope !== undefined &&
            (frame.stage === "streams" ||
              DESKTOP_READBACK_STAGES.has(frame.stage) ||
              frame.stage === "query-desktop"))
        )
      )
        return invalid(INVALID);
    }
    if (custodyPid === null) return handleSetupFrame(frame);
    handleCommandFrame(frame);
  }

  function acceptLine(bytes) {
    const line = bytes.at(-1) === 0x0d ? bytes.subarray(0, -1) : bytes;
    if (line.length > FRAME_LIMIT) return invalid(INVALID);
    let frame;
    try {
      frame = parseFrame(decoder.decode(line));
    } catch {
      return invalid(INVALID);
    }
    handleFrame(frame);
  }

  function command(name, signal, data) {
    if (signal?.aborted) return Promise.reject(signal.reason);
    if (retiring) return Promise.reject(stateError("retiring"));
    if (name === "release" && (control || (decoy && !stationRetired)))
      return Promise.reject(stateError("release-forbidden"));
    if (name === "settle-station" && (!stationOffered || stationRetired))
      return Promise.reject(stateError("station-unavailable"));
    if (name === "release" && releaseSent)
      return Promise.reject(stateError("already-released"));
    if (pending !== null) return Promise.reject(stateError("busy"));
    return new Promise((resolve, reject) => {
      pending = waiter(resolve, reject, COMMAND_BOUND_MS, signal);
      awaiting = name;
      if (name === "release") releaseSent = true;
      // A failed write surfaces through the host's close classification.
      const wireName = name === "probe-control-release" ? "release" : name;
      const line = data === undefined ? wireName : `${wireName}:${data}`;
      child.stdin.write(`${line}\n`, () => {});
    });
  }

  child.on("error", (error) => {
    if (spawned || spawnFailure !== null) return;
    spawnFailure = error;
    abandon();
  });
  if (child.stdin === null || child.stdout === null)
    throw unverifiable(
      "The Windows PowerShell host has no protocol pipes.",
      "launcher-setup",
    );
  const launched = new Promise((resolve, reject) => {
    pending = waiter(resolve, reject, LAUNCH_BOUND_MS, signal);
  });
  child.once("spawn", () => {
    spawned = true;
  });
  child.once("exit", () => {
    exited = true;
  });
  child.once("close", (code, signal) => {
    exit = { code, signal };
    notifyClose();
    abandon();
  });
  child.stdin.on("error", () => {});
  // A lost receipt channel retires the host at once.
  child.stdout.on("error", () => {
    streamFailed = true;
    invalid(INVALID);
  });
  child.stdout.on("data", (chunk) => {
    receivedBytes += chunk.length;
    if (invalidSite !== null) return;
    buffered = Buffer.concat([buffered, chunk]);
    let index;
    while (invalidSite === null && (index = buffered.indexOf(0x0a)) !== -1) {
      const line = buffered.subarray(0, index);
      buffered = buffered.subarray(index + 1);
      acceptLine(line);
    }
    if (invalidSite === null && buffered.length > FRAME_LIMIT + 1)
      invalid(INVALID);
  });
  child.stdout.once("end", () => {
    stdoutEnded = true;
    // A partial final line is invalid output. A clean end without a terminal
    // frame still retires the host; classification waits for close.
    if (invalidSite === null && buffered.length > 0) invalid(INVALID);
    else if (terminal === null) abandon();
  });
  child.stdin.write(
    `${Buffer.from(HOST_SCRIPT, "utf8").toString("base64")}\n`,
    () => {},
  );
  child.stdin.write(line, "utf8", () => {});
  if (request.imageIdentity === undefined) return launched;
  return launched.catch((error) => {
    if (boundCustody !== undefined) failedCustody.set(error, boundCustody);
    throw error;
  });
}
