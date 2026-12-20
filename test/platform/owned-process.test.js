import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { EventEmitter, once } from "node:events";
import {
  constants,
  lstatSync,
  mkdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import {
  access,
  chmod,
  copyFile,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readdir,
  readFile,
  rename,
  rm,
  unlink,
  writeFile,
} from "node:fs/promises";
import { constants as osConstants, tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { runInNewContext } from "node:vm";

import {
  argumentCapacityFromAuxv,
  assertOwnedProcessLauncherProtected,
  bindScratchExecutable,
  createOwnershipDiagnostic,
  executeOwnedProcess,
  inspectOwnedSessionProcesses,
  ownedArgumentCapacity,
  ownershipDiagnosticFrom,
  ownedArgumentVectorBytes,
  readProcessIdentity,
  resolveOwnedProcessLauncher,
  withScratchRetirement,
  spawnOwnedProcess,
  terminateOwnedProcess,
} from "../../src/platform/index.js";

const INITIAL_PID_NAMESPACE = "pid:[4026531836]";
const BOOT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const OWNED_PROCESS_MODULE = fileURLToPath(
  new URL("../../src/platform/index.js", import.meta.url),
);

function hostSessionLauncher(cwd, { ownershipMode }) {
  return resolveOwnedProcessLauncher(cwd, {
    bubblewrap: process.execPath,
    cache: new Map(),
    namespaceId: INITIAL_PID_NAMESPACE,
    ownershipMode,
    probe: () => ({ status: 1 }),
  });
}

async function inspectionSequenceFixture(t, sequence, { record = false } = {}) {
  const directory = await mkdtemp(join(tmpdir(), "owned-process-inspection-"));
  t.after(() => rm(directory, { force: true, recursive: true }));
  const preloadPath = join(directory, "inspection-sequence.cjs");
  const inspectionPath = record ? join(directory, "inspections.txt") : null;
  await writeFile(
    preloadPath,
    `if (process.argv[1] === "session") {
  const { createHash } = require("node:crypto");
  const fs = require("node:fs");
  const original = fs.readdirSync;
  const originalRead = fs.readFileSync;
  const sequence = ${JSON.stringify(sequence)};
  let index = 0;
  const bootId = originalRead("/proc/sys/kernel/random/boot_id", "utf8").trim();
  const ownStat = originalRead("/proc/" + process.pid + "/stat", "utf8");
  const ownFields = ownStat.slice(ownStat.lastIndexOf(")") + 2).trim().split(/\\s+/);
  const ownerToken = createHash("sha256")
    .update(process.pid + "\\0" + bootId + "\\0" + ownFields[19], "utf8")
    .digest("hex");
  fs.readdirSync = function readdirSync(path, ...argumentsList) {
    if (path === "/proc") {
      if (${JSON.stringify(inspectionPath)} !== null) {
        fs.appendFileSync(${JSON.stringify(inspectionPath)}, "inspection\\n");
      }
      const observation = sequence[Math.min(index, sequence.length - 1)];
      index += 1;
      if (observation === "incomplete") {
        throw Object.assign(new Error("transient procfs inspection"), {
          code: "EACCES",
        });
      }
      return Reflect.apply(original, this, [path, ...argumentsList]).filter(
        (name) => {
          if (!/^\\d+$/.test(name) || name === String(process.pid)) return false;
          try {
            const stat = originalRead("/proc/" + name + "/stat", "utf8");
            const fields = stat.slice(stat.lastIndexOf(")") + 2).trim().split(/\\s+/);
            if (fields[3] === String(process.pid)) return true;
            return originalRead("/proc/" + name + "/environ", "utf8")
              .split("\\0")
              .includes("AGENT_RUNNER_OWNED_PROCESS=" + ownerToken);
          } catch {
            return false;
          }
        },
      );
    }
    return Reflect.apply(original, this, [path, ...argumentsList]);
  };
}
`,
  );
  return {
    environment: {
      ...process.env,
      NODE_OPTIONS: [process.env.NODE_OPTIONS, `--require=${preloadPath}`]
        .filter(Boolean)
        .join(" "),
    },
    inspectionPath,
  };
}

async function inspectionSequenceEnvironment(t, sequence) {
  return (await inspectionSequenceFixture(t, sequence)).environment;
}

function detachedDescendantCommand() {
  return `const { spawn } = require("node:child_process");
const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], {
  detached: true,
  stdio: "ignore",
});
child.unref();`;
}

function spawnUnrelatedProcessChurn() {
  return spawn(
    process.execPath,
    [
      "-e",
      `const { spawn } = require("node:child_process");
let remaining = 100;
function launch() {
  if (remaining <= 0) return setTimeout(() => process.exit(0), 100);
  remaining -= 1;
  const child = spawn(process.execPath, ["-e", ""], { stdio: "ignore" });
  child.once("exit", launch);
}
process.send("ready");
launch();`,
    ],
    { stdio: ["ignore", "ignore", "ignore", "ipc"] },
  );
}

async function waitForChurn(churn) {
  await new Promise((resolve, reject) => {
    churn.once("error", reject);
    churn.once("message", resolve);
  });
}

function processStat(pid, parentPid, sessionId, startTicks = "1234") {
  const fields = Array(20).fill("0");
  fields[0] = "S";
  fields[1] = String(parentPid);
  fields[3] = String(sessionId);
  fields[19] = startTicks;
  return `${pid} (process) ${fields.join(" ")}`;
}

function processRaceError(code = "ENOENT") {
  return Object.assign(new Error(`simulated ${code}`), { code });
}

function ancestryBaseline(...entries) {
  return entries
    .map(([pid, startTicks]) => ({ bootId: BOOT_ID, pid, startTicks }))
    .sort((left, right) => left.pid - right.pid);
}

function churnProcessList(churn) {
  let children = [];
  try {
    children = readFileSync(
      `/proc/${churn.pid}/task/${churn.pid}/children`,
      "utf8",
    )
      .trim()
      .split(/\s+/u)
      .filter(Boolean);
  } catch (cause) {
    if (!["ENOENT", "ESRCH"].includes(cause?.code)) throw cause;
  }
  return [String(churn.pid), ...children];
}

function processRaceOptions(sequences = {}) {
  const reads = new Map();
  const ownerToken = "a".repeat(64);
  const defaults = {
    "/proc/101/stat": processStat(101, 202, 3),
    "/proc/101/status": "Uid:\t1000\t1000\t1000\t1000\n",
    "/proc/101/environ": "",
    "/proc/202/stat": processStat(202, 1, 3, "5678"),
    "/proc/202/environ": "",
    "/proc/303/stat": processStat(303, 1, 3, "6789"),
    "/proc/303/environ": "",
    "/proc/1/stat": processStat(1, 0, 1, "1"),
    "/proc/1/environ": "",
    "/proc/sys/kernel/random/boot_id": `${BOOT_ID}\n`,
  };
  return {
    options: {
      ancestryBaseline: ancestryBaseline([1, "1"]),
      getuid: () => 1000,
      list: () => ["101"],
      read(path) {
        const count = reads.get(path) ?? 0;
        reads.set(path, count + 1);
        const sequence = sequences[path];
        const value =
          sequence === undefined
            ? defaults[path]
            : sequence[Math.min(count, sequence.length - 1)];
        if (value instanceof Error) throw value;
        if (value === undefined) throw processRaceError("EACCES");
        return typeof value === "function" ? value() : value;
      },
    },
    ownerToken,
    reads,
  };
}

function unassociatedSessionFixture() {
  const group = "0::/shared.scope\n";
  const fixture = processRaceOptions({
    "/proc/101/stat": [processStat(101, 202, 101, "9000")],
    "/proc/101/environ": [processRaceError("EACCES")],
    "/proc/101/cgroup": [group],
    "/proc/202/stat": [processStat(202, 303, 303, "5678")],
    "/proc/202/environ": [processRaceError("EPERM")],
  });
  fixture.options.ancestryBaseline = ancestryBaseline([202, "5678"]);
  fixture.options.controlGroup = createHash("sha256")
    .update(group)
    .digest("hex");
  fixture.options.now = () => 0;
  return fixture;
}

const SUPERVISOR_IDENTITY = { bootId: BOOT_ID, startTicks: "8000" };

// Add owned descendant 505 in supervisor session 44 beside two same-UID
// readers that lead their own sessions under the supervisor's parent and
// cgroup: 101 starts after the launch cutoff and 606 before it. Unlisted
// processes read as exited.
function independentReadersFixture() {
  const fixture = unassociatedSessionFixture();
  const group = "0::/shared.scope\n";
  const uid = "Uid:\t1000\t1000\t1000\t1000\n";
  const reads = {
    "/proc/505/stat": processStat(505, 44, 44, "8100"),
    "/proc/505/status": uid,
    "/proc/505/environ": "",
    "/proc/505/cgroup": group,
    "/proc/606/stat": processStat(606, 202, 606, "7000"),
    "/proc/606/status": uid,
    "/proc/606/environ": "READER=independent\0",
    "/proc/606/cgroup": group,
  };
  const read = fixture.options.read;
  fixture.listed = new Set(["101", "505", "606"]);
  fixture.options.list = () => [...fixture.listed];
  fixture.options.read = (path) => {
    if (!Object.hasOwn(reads, path)) return read(path);
    if (!fixture.listed.has(path.split("/")[2])) throw processRaceError();
    return reads[path];
  };
  return fixture;
}

// Run the actual launcher payload with an injected procfs and clock, without
// starting a supervisor, provider, timer, or any host process.
function embeddedSession(ownerToken, options) {
  const source = hostSessionLauncher(process.cwd(), {
    ownershipMode: "native-sandbox-provider",
  }).arguments[1];
  const context = {
    Buffer,
    performance: { now: options.now },
    next: options.next,
    reportFailure: options.onFailure !== undefined,
    setInterval: () => 1,
    setTimeout: options.setTimeout,
    process: {
      argv: ["node", "session", "1000", "unused", "[]", "0", ownerToken],
      pid: 44,
      getuid: options.getuid,
      kill: options.onSignal ?? (() => assert.fail("unexpected signal")),
      on() {},
      connected: options.onFailure !== undefined,
      send: options.onFailure,
      ...options.process,
    },
    require(name) {
      if (name === "node:fs")
        return { readFileSync: options.read, readdirSync: options.list };
      if (name === "node:crypto") return { createHash };
      if (name === "node:child_process")
        return {
          spawn:
            options.spawn ??
            (() => {
              assert.fail("unexpected spawn");
            }),
        };
      assert.fail(`Unexpected supervisor import: ${name}`);
    },
  };
  runInNewContext(source, context);
  return context;
}

function inspectEmbeddedSession(ownerToken, options) {
  const context = embeddedSession(ownerToken, options);
  runInNewContext(
    `globalThis.result = ${options.signal ? 'signalDescendants("SIGKILL")' : "ownedMembers()"};
for (const advance of [].concat(next ?? [])) {
  advance(globalThis.result);
  globalThis.result = ownedMembers();
}
if (reportFailure) retainContainmentFailure("unverifiable");`,
    context,
  );
  return context.result === null || typeof context.result === "boolean"
    ? context.result
    : Array.from(context.result);
}

const SESSION_INSPECTORS = [
  [
    "recovery",
    (token, options) => {
      const observedProcesses = new Map();
      const inspect = () =>
        inspectOwnedSessionProcesses(44, token, {
          ...options,
          observedProcesses,
        });
      let result = inspect();
      for (const advance of [].concat(options.next ?? [])) {
        advance(result);
        result = inspect();
      }
      return result;
    },
  ],
  ["embedded supervisor", inspectEmbeddedSession],
];

test("ignores an unassociated new session with unreadable environment and a shared cgroup", async (t) => {
  for (const [name, inspect] of SESSION_INSPECTORS) {
    await t.test(name, () => {
      const { options, ownerToken } = unassociatedSessionFixture();
      assert.deepEqual(inspect(ownerToken, options), []);
    });
  }
});

async function waitForFile(path, timeoutMs = 1_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      return await readFile(path, "utf8");
    } catch (cause) {
      if (cause?.code !== "ENOENT") throw cause;
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`File was not written within ${timeoutMs}ms: ${path}`);
}

async function waitForProcessRetirement(pid, identity, timeoutMs = 1_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const current = await readProcessIdentity(pid);
    if (
      current === null ||
      current.bootId !== identity.bootId ||
      current.startTicks !== identity.startTicks
    ) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`Process ${pid} was not retired within ${timeoutMs}ms.`);
}

test("read-only launcher mounts still protect namespace-root paths", () => {
  const launcher = realpathSync(process.execPath);
  const protectedAncestor = dirname(dirname(launcher));
  const readOnlyLauncher = [
    { id: 1, mountPoint: "/", readOnly: false },
    { id: 2, mountPoint: protectedAncestor, readOnly: true },
  ];
  assert.doesNotThrow(() =>
    assertOwnedProcessLauncherProtected(launcher, {
      canWrite: () => true,
      mounts: readOnlyLauncher,
    }),
  );

  assert.throws(
    () =>
      assertOwnedProcessLauncherProtected(launcher, {
        canWrite: (path) => path !== launcher,
        mounts: [{ id: 1, mountPoint: "/", readOnly: false }],
      }),
    { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
  );
});

test("owned processes can write to /dev/null", { timeout: 5_000 }, async () => {
  const child = spawnOwnedProcess(
    process.execPath,
    ["-e", 'require("node:fs").writeFileSync("/dev/null", "owned process");'],
    { onProcess: async () => {} },
  );

  const { outcome } = await child.ownedCompletion;
  assert.deepEqual(outcome, { type: "close", exitCode: 0, signal: null });
});

test("selects complete nested isolation and caches it by ownership mode", () => {
  const calls = [];
  const cache = new Map();
  const options = {
    bubblewrap: "/system/bwrap",
    cache,
    namespaceId: INITIAL_PID_NAMESPACE,
    ownershipMode: "native-sandbox-provider",
    probe(file, argumentsList) {
      calls.push({ file, argumentsList });
      return { status: 0 };
    },
  };

  const first = resolveOwnedProcessLauncher(process.cwd(), options);
  const second = resolveOwnedProcessLauncher(process.cwd(), options);

  assert.equal(first.isolatedNamespace, true);
  assert.equal(first.hostSession, false);
  assert.equal(second.isolatedNamespace, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].file, "/system/bwrap");
  assert.deepEqual(
    calls[0].argumentsList.filter((argument) => argument === "--unshare-pid"),
    ["--unshare-pid", "--unshare-pid"],
  );
  assert.ok(calls[0].argumentsList.includes("--unshare-user"));
  assert.ok(calls[0].argumentsList.includes("--unshare-net"));
  assert.ok(calls[0].argumentsList.includes("/system/bwrap"));
  assert.equal(
    calls[0].argumentsList[calls[0].argumentsList.indexOf("--chdir") + 1],
    "/",
  );
  assert.ok(first.arguments.includes("--bind"));

  const ordinary = resolveOwnedProcessLauncher(process.cwd(), {
    ...options,
    ownershipMode: "ordinary",
  });
  assert.equal(calls.length, 2);
  assert.ok(calls[1].argumentsList.includes("--ro-bind"));
  assert.ok(ordinary.arguments.includes("--bind"));
  assert.equal(ordinary.arguments.includes("--ro-bind"), false);
});

test("allows failed nesting only for provider or enclosing sessions", () => {
  const unsupported = () => ({ status: 1 });
  const provider = resolveOwnedProcessLauncher(process.cwd(), {
    bubblewrap: "/system/bwrap",
    cache: new Map(),
    namespaceId: INITIAL_PID_NAMESPACE,
    ownershipMode: "native-sandbox-provider",
    probe: unsupported,
  });
  assert.equal(provider.isolatedNamespace, false);
  assert.equal(provider.hostSession, true);
  assert.deepEqual(provider.arguments.slice(-1), ["session"]);

  const standalone = resolveOwnedProcessLauncher(process.cwd(), {
    bubblewrap: null,
    namespaceId: INITIAL_PID_NAMESPACE,
    ownershipMode: "standalone-native-sandbox-provider",
  });
  assert.deepEqual(standalone, provider);

  assert.throws(
    () =>
      resolveOwnedProcessLauncher(process.cwd(), {
        bubblewrap: "/system/bwrap",
        cache: new Map(),
        namespaceId: INITIAL_PID_NAMESPACE,
        probe: unsupported,
      }),
    { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
  );

  const enclosing = resolveOwnedProcessLauncher(process.cwd(), {
    bubblewrap: "/system/bwrap",
    cache: new Map(),
    namespaceId: "pid:[987654321]",
    probe: unsupported,
  });
  assert.equal(enclosing.isolatedNamespace, false);
  assert.equal(enclosing.hostSession, false);
});

test("rejects indeterminate namespace capability evidence", () => {
  assert.throws(
    () =>
      resolveOwnedProcessLauncher(process.cwd(), {
        bubblewrap: "/system/bwrap",
        cache: new Map(),
        namespaceId: INITIAL_PID_NAMESPACE,
        ownershipMode: "native-sandbox-provider",
        probe: () => ({ error: new Error("probe failed"), status: null }),
      }),
    { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
  );
});

test("uses available ancestry without requiring unrelated metadata", () => {
  const ownerToken = "a".repeat(64);
  const options = {
    ancestryBaseline: ancestryBaseline([1, "1"]),
    getuid: () => 1000,
    list: () => ["101"],
    read(path) {
      if (path === "/proc/sys/kernel/random/boot_id") return `${BOOT_ID}\n`;
      if (path === "/proc/1/stat") return processStat(1, 0, 1, "1");
      if (path === "/proc/1/environ") return "";
      if (path.endsWith("/stat")) return processStat(101, 44, 3);
      if (path.endsWith("/status")) return "Uid:\t1000\t1000\t1000\t1000\n";
      throw Object.assign(new Error("denied"), { code: "EACCES" });
    },
  };

  assert.deepEqual(
    inspectOwnedSessionProcesses(44, ownerToken, options),
    [101],
  );

  assert.deepEqual(
    inspectOwnedSessionProcesses(44, ownerToken, {
      ...options,
      read(path) {
        if (path.endsWith("/stat")) return processStat(101, 44, 3);
        if (path.endsWith("/environ")) return "";
        return options.read(path);
      },
    }),
    [101],
  );

  assert.deepEqual(
    inspectOwnedSessionProcesses(44, ownerToken, {
      ...options,
      read(path) {
        return path.endsWith("/stat")
          ? processStat(101, 1, 3)
          : options.read(path);
      },
    }),
    [],
  );

  assert.deepEqual(
    inspectOwnedSessionProcesses(44, ownerToken, {
      ...options,
      read(path) {
        if (path === "/proc/101/stat") return processStat(101, 202, 3);
        if (path === "/proc/202/stat") return processStat(202, 44, 3);
        if (path === "/proc/202/environ") {
          return `AGENT_RUNNER_OWNED_PROCESS=${"b".repeat(64)}\0`;
        }
        return options.read(path);
      },
    }),
    [101],
  );

  assert.deepEqual(
    inspectOwnedSessionProcesses(44, ownerToken, {
      ...options,
      read(path) {
        if (path === "/proc/101/stat") return processStat(101, 202, 3);
        if (path === "/proc/101/environ") return "";
        if (path === "/proc/202/stat") return processStat(202, 1, 3);
        if (path === "/proc/202/environ") {
          return `AGENT_RUNNER_OWNED_PROCESS=${"b".repeat(64)}\0`;
        }
        return options.read(path);
      },
    }),
    [],
  );

  assert.deepEqual(
    inspectOwnedSessionProcesses(44, ownerToken, {
      ...options,
      read(path) {
        if (path === "/proc/101/stat") return processStat(101, 202, 3);
        if (path === "/proc/101/environ") return "";
        if (path === "/proc/202/stat") return processStat(202, 1, 3);
        if (path === "/proc/202/environ") return "";
        return options.read(path);
      },
    }),
    [],
  );
});

test("retries process churn from each current and ancestry read", async (t) => {
  const stableCurrent = processStat(101, 202, 3);
  const stableAncestor = processStat(202, 1, 3, "5678");
  const cases = [
    {
      name: "current status",
      sequences: {
        "/proc/101/status": [
          processRaceError(),
          "Uid:\t1000\t1000\t1000\t1000\n",
        ],
      },
    },
    {
      name: "current environment",
      sequences: { "/proc/101/environ": [processRaceError(), ""] },
    },
    {
      name: "ancestor stat",
      sequences: {
        "/proc/202/stat": [processRaceError(), stableAncestor, stableAncestor],
      },
    },
    {
      name: "ancestor environment",
      sequences: { "/proc/202/environ": [processRaceError(), ""] },
    },
    {
      name: "ancestor verification",
      sequences: {
        "/proc/202/stat": [
          stableAncestor,
          processRaceError(),
          stableAncestor,
          stableAncestor,
        ],
      },
    },
    {
      name: "current verification",
      sequences: {
        "/proc/101/stat": [
          stableCurrent,
          processRaceError(),
          stableCurrent,
          stableCurrent,
        ],
      },
    },
  ];

  for (const fixture of cases) {
    await t.test(fixture.name, () => {
      const { options, ownerToken } = processRaceOptions(fixture.sequences);
      assert.deepEqual(
        inspectOwnedSessionProcesses(44, ownerToken, options),
        [],
      );
    });
  }
});

test("restarts classification after current or ancestor reparenting", async (t) => {
  const currentAt202 = processStat(101, 202, 3);
  const currentAt303 = processStat(101, 303, 3);
  const ancestorAtOne = processStat(202, 1, 3, "5678");
  const ancestorAt303 = processStat(202, 303, 3, "5678");
  for (const fixture of [
    {
      name: "current process",
      sequences: {
        "/proc/101/stat": [
          currentAt202,
          currentAt303,
          currentAt303,
          currentAt303,
        ],
      },
    },
    {
      name: "ancestor process",
      sequences: {
        "/proc/202/stat": [
          ancestorAtOne,
          ancestorAt303,
          ancestorAt303,
          ancestorAt303,
        ],
      },
    },
  ]) {
    await t.test(fixture.name, () => {
      const { options, ownerToken } = processRaceOptions(fixture.sequences);
      assert.deepEqual(
        inspectOwnedSessionProcesses(44, ownerToken, options),
        [],
      );
    });
  }
});

test("bounds unassociated process churn without claiming ownership", async (t) => {
  const stableCurrent = processStat(101, 202, 3);
  for (const fixture of [
    {
      name: "current PID exits before its first read",
      sequences: { "/proc/101/stat": [processRaceError()] },
      expected: [],
    },
    {
      name: "current PID exits during classification",
      sequences: {
        "/proc/101/stat": [stableCurrent, processRaceError()],
        "/proc/101/status": [processRaceError()],
      },
      expected: [],
    },
    {
      name: "current PID is reused",
      sequences: {
        "/proc/101/stat": [stableCurrent, processStat(101, 202, 3, "9999")],
        "/proc/101/status": [processRaceError()],
      },
      expected: [],
    },
    {
      name: "ancestor PID is reused",
      sequences: {
        "/proc/202/stat": [
          processStat(202, 1, 3, "5678"),
          processStat(202, 1, 3, "9999"),
        ],
      },
      expected: [],
    },
    {
      name: "churn exhausts its attempt bound",
      sequences: { "/proc/101/status": [processRaceError()] },
      expected: [],
      expectedStatusReads: 3,
    },
  ]) {
    await t.test(fixture.name, () => {
      const { options, ownerToken, reads } = processRaceOptions(
        fixture.sequences,
      );
      assert.deepEqual(
        inspectOwnedSessionProcesses(44, ownerToken, options),
        fixture.expected,
      );
      if (fixture.expectedStatusReads !== undefined) {
        assert.equal(
          reads.get("/proc/101/status"),
          fixture.expectedStatusReads,
        );
      }
    });
  }
});

test("retains an owned descendant that survives ancestry churn", () => {
  const ownedAncestor = processStat(303, 1, 44, "6789");
  const { options, ownerToken } = processRaceOptions({
    "/proc/101/stat": [
      processStat(101, 202, 3),
      processStat(101, 303, 3),
      processStat(101, 303, 3),
    ],
    "/proc/202/stat": [processRaceError()],
    "/proc/303/stat": [ownedAncestor],
  });
  assert.deepEqual(
    inspectOwnedSessionProcesses(44, ownerToken, options),
    [101],
  );
});

test(
  "classifies an unrelated process tree during process churn",
  { timeout: 5_000 },
  async (t) => {
    const churn = spawnUnrelatedProcessChurn();
    t.after(() => {
      try {
        churn.kill("SIGKILL");
      } catch {}
    });
    await waitForChurn(churn);

    for (let index = 0; index < 25; index += 1) {
      assert.deepEqual(
        inspectOwnedSessionProcesses(Number.MAX_SAFE_INTEGER, "f".repeat(64), {
          list: () => churnProcessList(churn),
        }),
        [],
      );
      await new Promise(setImmediate);
    }
  },
);

test(
  "host-session supervision completes during unrelated process churn",
  { timeout: 5_000 },
  async (t) => {
    const churn = spawnUnrelatedProcessChurn();
    t.after(() => {
      try {
        churn.kill("SIGKILL");
      } catch {}
    });
    await waitForChurn(churn);
    const registrations = [];
    const child = spawnOwnedProcess(process.execPath, ["-e", ""], {
      onProcess: async (pid) => registrations.push(pid),
      ownershipMode: "native-sandbox-provider",
      resolveLauncher: hostSessionLauncher,
      stdio: "ignore",
    });

    const result = await child.ownedCompletion;
    assert.equal(result.inspectionComplete, true);
    assert.equal(result.descendantsActive, false);
    assert.deepEqual(registrations, [child.pid, null]);
  },
);

test("positive ownership survives inaccessible ancestry and descendants are scanned independently", async (t) => {
  const marker = `AGENT_RUNNER_OWNED_PROCESS=${"a".repeat(64)}\0`;
  for (const [name, inspect] of SESSION_INSPECTORS) {
    await t.test(name, () => {
      for (const reads of [
        { "/proc/101/stat": [processStat(101, 202, 44)] },
        { "/proc/101/environ": [marker] },
        { "/proc/202/environ": [marker] },
        { "/proc/202/stat": [processStat(202, 1, 44, "5678")] },
        { "/proc/202/stat": [processStat(202, 44, 3, "5678")] },
        { "/proc/303/environ": [marker] },
      ]) {
        const { options, ownerToken } = unassociatedSessionFixture();
        const original = options.read;
        options.read = (path) => reads[path]?.[0] ?? original(path);
        assert.deepEqual(inspect(ownerToken, options), [101]);
      }
      const { options, ownerToken } = unassociatedSessionFixture();
      const original = options.read;
      options.list = () => ["101", "404"];
      options.read = (path) => {
        if (path === "/proc/404/stat") return processStat(404, 101, 404);
        if (path === "/proc/404/status")
          return "Uid:\t1000\t1000\t1000\t1000\n";
        if (path === "/proc/404/environ") return marker;
        return original(path);
      };
      assert.deepEqual(inspect(ownerToken, options), [404]);
    });
  }
});

test("retains observed ownership after evidence changes or becomes inaccessible", async (t) => {
  for (const [name, inspect] of SESSION_INSPECTORS) {
    await t.test(name, () => {
      for (const firstEvidence of ["session", "token", "ancestry"]) {
        const { options, ownerToken } = processRaceOptions({
          "/proc/101/stat": [
            processStat(101, 202, firstEvidence === "session" ? 44 : 3),
            processStat(101, 303, 3),
          ],
          "/proc/101/environ":
            firstEvidence === "token"
              ? [
                  `AGENT_RUNNER_OWNED_PROCESS=${"a".repeat(64)}\0`,
                  processRaceError("EACCES"),
                ]
              : [processRaceError("EACCES")],
          "/proc/202/stat": [processStat(202, 1, 44, "5678")],
        });
        options.now = () => 0;
        assert.deepEqual(inspect(ownerToken, options), [101]);
      }
      for (const changed of [
        processRaceError("EPERM"),
        processRaceError("EIO"),
        processStat(101, 202, 44, "9999"),
      ]) {
        const { options, ownerToken } = processRaceOptions({
          "/proc/101/stat": [processStat(101, 202, 44), changed],
        });
        options.now = () => 0;
        assert.equal(inspect(ownerToken, options), null);
      }
    });
  }
});

test("retains known members across scans until their exact PID is absent", async (t) => {
  for (const [name, inspect] of SESSION_INSPECTORS) {
    await t.test(name, () => {
      for (const outcome of ["retained", "unreadable", "replaced", "absent"]) {
        let rescanning = false;
        const { options, ownerToken } = processRaceOptions();
        const read = options.read;
        options.now = () => 0;
        options.list = () => (rescanning ? [] : ["101"]);
        options.next = (first) => {
          assert.deepEqual(Array.from(first), [101]);
          rescanning = true;
        };
        options.read = (path) => {
          if (path === "/proc/101/stat") {
            if (rescanning && ["unreadable", "absent"].includes(outcome))
              throw processRaceError(
                outcome === "absent" ? "ENOENT" : "EACCES",
              );
            return processStat(
              101,
              202,
              rescanning ? 101 : 44,
              rescanning && outcome === "replaced" ? "9999" : "1234",
            );
          }
          return read(path);
        };
        assert.deepEqual(
          inspect(ownerToken, options),
          outcome === "retained" ? [101] : outcome === "absent" ? [] : null,
        );
      }
      const ancestor = processStat(202, 1, 44, "5678");
      const { options, ownerToken } = processRaceOptions({
        "/proc/202/stat": [ancestor, processStat(202, 1, 44, "9999")],
      });
      options.now = () => 0;
      assert.equal(inspect(ownerToken, options), null);
    });
  }
});

test("failed ancestor identity cannot associate a new child across scans", async (t) => {
  for (const [name, inspect] of SESSION_INSPECTORS) {
    await t.test(name, async (t) => {
      const ancestor = processStat(202, 1, 44, "5678");
      const reused = processStat(202, 1, 202, "9999");
      for (const [failure, observations] of [
        ["reused", [reused]],
        ["unreadable", [processRaceError("EACCES")]],
        ["malformed", ["invalid stat"]],
        ["reused during verification", [ancestor, reused]],
        [
          "unreadable during verification",
          [ancestor, processRaceError("EPERM")],
        ],
      ]) {
        await t.test(failure, () => {
          let scan = 0;
          let ancestorReads = 0;
          const { options, ownerToken } = processRaceOptions();
          const read = options.read;
          options.now = () => 0;
          options.list = () => (scan === 0 ? ["202"] : ["101"]);
          options.read = (path) => {
            if (path === "/proc/202/stat") {
              if (scan === 0) return ancestor;
              if (scan === 2) throw processRaceError();
              const value =
                observations[
                  Math.min(ancestorReads++, observations.length - 1)
                ];
              if (value instanceof Error) throw value;
              return value;
            }
            if (path === "/proc/101/stat")
              return processStat(101, scan === 2 ? 1 : 202, 101);
            return read(path);
          };
          options.next = [
            (first) => {
              assert.deepEqual(Array.from(first), [202]);
              scan = 1;
            },
            (failed) => {
              assert.equal(failed, null);
              // The unrelated ancestor exits; its unassociated child survives.
              scan = 2;
            },
          ];
          assert.deepEqual(inspect(ownerToken, options), []);
        });
      }
    });
  }
});

test("retains intermediate ancestry after reparenting and the other owned processes exit", async (t) => {
  for (const [name, inspect] of SESSION_INSPECTORS) {
    await t.test(name, () => {
      let reparented = false;
      let rescanning = false;
      let childReads = 0;
      const { options, ownerToken } = processRaceOptions();
      const read = options.read;
      options.now = () => 0;
      options.list = () => (rescanning ? ["202"] : ["101", "202", "303"]);
      options.read = (path) => {
        if (path === "/proc/101/stat") {
          if (rescanning) throw processRaceError();
          const stat = read(path);
          // Reparent after ancestry discovery, before independent inspection.
          childReads += 1;
          if (childReads === 2) reparented = true;
          return stat;
        }
        if (path === "/proc/202/stat") {
          return processStat(202, reparented ? 1 : 303, 202, "5678");
        }
        if (path === "/proc/303/stat") {
          if (rescanning) throw processRaceError();
          return processStat(303, 1, 44, "6789");
        }
        return read(path);
      };
      options.next = (first) => {
        assert.ok(Array.from(first).includes(101));
        assert.ok(Array.from(first).includes(303));
        rescanning = true;
      };
      assert.deepEqual(inspect(ownerToken, options), [202]);
    });
  }
});

test("reconciles newly owned ancestors when the inspected child exits during verification", async (t) => {
  for (const [name, inspect] of SESSION_INSPECTORS) {
    await t.test(name, () => {
      for (const listedParent of [false, true]) {
        let childInspected = false;
        let childExited = false;
        const { options, ownerToken } = processRaceOptions({
          "/proc/101/stat": [
            () => {
              if (childInspected) {
                childExited = true;
                throw processRaceError();
              }
              childInspected = true;
              return processStat(101, 202, 101);
            },
          ],
          "/proc/202/stat": [
            () =>
              processStat(
                202,
                childInspected && !childExited ? 303 : 1,
                202,
                "5678",
              ),
          ],
          "/proc/303/stat": [processStat(303, 1, 44, "6789")],
        });
        options.now = () => 0;
        // The parent is either omitted or classified before ownership is found.
        options.list = () => (listedParent ? ["202", "101"] : ["101"]);
        assert.deepEqual(
          inspect(ownerToken, options)?.sort((left, right) => left - right),
          [202, 303],
        );
      }
    });
  }
});

test("supervisor failure carries retained ownership into parent cleanup", () => {
  let inaccessible = false;
  let retained;
  const { options, ownerToken } = processRaceOptions();
  const read = options.read;
  options.now = () => 0;
  options.read = (path) => {
    if (path === "/proc/101/stat") {
      if (inaccessible) throw processRaceError("EACCES");
      return processStat(101, 202, 44);
    }
    return read(path);
  };
  options.next = () => {
    inaccessible = true;
  };
  options.onFailure = (message) => {
    if (message.type === "containment-failure") retained = message;
  };
  assert.equal(inspectEmbeddedSession(ownerToken, options), null);
  const observedProcesses = new Map(retained.observedProcesses);
  assert.equal(observedProcesses.get(101), "1234");
  assert.equal(
    inspectOwnedSessionProcesses(44, ownerToken, {
      ...options,
      observedProcesses,
    }),
    null,
  );
});

test("watchdog cleanup requires the supervisor's retained ownership before clearing registration", async (t) => {
  for (const [name, transfer, survives, watchdog] of [
    ["ordinary termination retains the descendant", true, true, false],
    ["watchdog termination retains the descendant", true, true, true],
    ["handoff is missing", false, true, true],
    ["retained descendant exits", true, false, true],
  ]) {
    await t.test(name, async () => {
      let detached = false;
      let absent = false;
      const { options, ownerToken } = processRaceOptions();
      const read = options.read;
      options.now = () => 0;
      options.read = (path) => {
        if (path === "/proc/101/stat") {
          if (absent) throw processRaceError();
          return processStat(101, 1, detached ? 101 : 44);
        }
        if (path === "/proc/101/environ" && detached)
          throw processRaceError("EACCES");
        return read(path);
      };
      const registrations = [];
      const signals = [];
      const watchdogs = [];
      const supervisorTimers = [];
      const supervisorHandlers = new Map();
      const started = Promise.withResolvers();
      const payload = Object.assign(new EventEmitter(), {
        pid: 55,
        kill() {},
      });
      const child = new EventEmitter();
      Object.assign(child, {
        pid: 44,
        connected: true,
        exitCode: null,
        signalCode: null,
        kill(signal) {
          child.signalCode = signal;
          child.emit("close");
          return true;
        },
        send(message, complete) {
          supervisorHandlers.get("message")(message);
          complete();
        },
      });
      const context = {
        Buffer,
        osConstants,
        createOwnershipDiagnostic: (site, options) =>
          createOwnershipDiagnostic(site, structuredClone(options)),
        createHash,
        randomUUID: () => ownerToken,
        spawn: () => child,
        readProcessChildren: async () => [],
        readProcessIdentity: async () => ({
          bootId: BOOT_ID,
          startTicks: "44",
        }),
        readProcessNamespace: async () => "pid:[1]",
        readFileSync: options.read,
        readdirSync: options.list,
        performance: { now: options.now },
        setTimeout(callback) {
          watchdogs.push(callback);
          return { unref() {} };
        },
        clearTimeout() {},
        process: {
          pid: 9,
          execPath: process.execPath,
          cwd: () => process.cwd(),
          getuid: options.getuid,
          hrtime: process.hrtime,
          kill: (pid, signal) => signals.push({ pid, signal }),
        },
      };
      // Exercise the actual parent with injected effects, alongside the actual
      // embedded supervisor. No processes, signals or timers reach the host.
      const source = readFileSync(
        new URL("../../src/platform/linux/owned-process.js", import.meta.url),
        "utf8",
      )
        .replace(/^import[\s\S]*?;\n/gmu, "")
        .replace(/^export /gmu, "");
      runInNewContext(
        `${source}\nglobalThis.launch = spawnOwnedProcess;`,
        context,
      );
      context.launch("unused", [], {
        descendantGraceMs: 25,
        onProcess: async (pid) => registrations.push(pid),
        resolveLauncher: () => ({
          file: "unused",
          arguments: [],
          isolatedNamespace: false,
        }),
      });
      const supervisor = embeddedSession(ownerToken, {
        ...options,
        setTimeout(callback) {
          supervisorTimers.push(callback);
          return { unref() {} };
        },
        spawn() {
          started.resolve();
          return payload;
        },
        process: {
          connected: true,
          on: (event, handler) => supervisorHandlers.set(event, handler),
          kill: (pid, signal) => signals.push({ pid, signal }),
          exit(code) {
            child.exitCode = code;
            child.emit("close");
          },
          send(message, complete) {
            if (message.type === "ready" || transfer)
              child.emit("message", message);
            complete?.();
          },
        },
      });
      await started.promise;
      assert.deepEqual(Array.from(supervisor.ownedMembers()), [101]);
      payload.emit("exit", 0, null);
      detached = true;
      child.kill("SIGTERM");
      assert.ok(
        signals.some(({ pid, signal }) => pid === 101 && signal === "SIGTERM"),
      );
      const handedOffSignals = signals.length;
      // Completion queued before termination must stop using the handed-off cache.
      supervisorTimers[0]();
      assert.equal(signals.length, handedOffSignals);
      absent = !survives;
      // Either close the supervisor normally or expire the parent's watchdog
      // before any supervisor failure report.
      if (watchdog) watchdogs[0]();
      else supervisorTimers[1]();
      const result = await child.ownedCompletion.then(
        (value) => ({ value }),
        (error) => ({ error }),
      );
      if (survives) {
        assert.deepEqual(registrations, [44]);
        assert.equal(result.error?.code, "ERR_EXECUTION_PROCESS_UNVERIFIABLE");
        assert.equal(
          result.error.ownershipDiagnostic.site,
          "parent-missing-descendant-proof",
        );
        assert.equal(result.error.ownershipDiagnostic.startRequested, true);
        assert.equal(
          result.error.ownershipDiagnostic.terminationRequested,
          true,
        );
        assert.equal(
          result.error.ownershipDiagnostic.ownershipHandedOff,
          transfer,
        );
      } else {
        assert.deepEqual(registrations, [44, null]);
        assert.equal(result.value?.descendantsStopped, true);
      }
    });
  }
});

test("parent loss after handoff resumes verified cleanup with retained ownership", async (t) => {
  for (const outcome of ["survives", "unreadable", "exits"]) {
    await t.test(outcome, () => {
      let detached = false;
      let disconnected = false;
      let absent = false;
      const { options, ownerToken } = processRaceOptions();
      const read = options.read;
      options.now = () => 0;
      options.read = (path) => {
        if (path === "/proc/101/stat") {
          if (absent) throw processRaceError();
          if (disconnected && outcome === "unreadable")
            throw processRaceError("EACCES");
          return processStat(101, 1, detached ? 101 : 44);
        }
        if (path === "/proc/101/environ" && detached)
          throw processRaceError("EACCES");
        return read(path);
      };
      const handlers = new Map();
      const messages = [];
      const signals = [];
      const exits = [];
      const timers = [];
      const supervisor = embeddedSession(ownerToken, {
        ...options,
        setTimeout(callback) {
          const timer = {
            callback,
            referenced: true,
            ref() {
              this.referenced = true;
            },
            unref() {
              this.referenced = false;
            },
          };
          timers.push(timer);
          return timer;
        },
        spawn: () => ({ pid: 55, once() {}, kill() {} }),
        process: {
          connected: true,
          on: (event, handler) => handlers.set(event, handler),
          send: (message) => messages.push(message),
          exit: (code) => exits.push(code),
          kill(pid, signal) {
            signals.push({ pid, signal });
            if (pid === 101 && signal === "SIGKILL" && outcome === "exits")
              absent = true;
          },
        },
      });
      handlers.get("message")({ type: "start", ownerToken });
      assert.deepEqual(Array.from(supervisor.ownedMembers()), [101]);
      detached = true;
      assert.deepEqual(
        inspectOwnedSessionProcesses(44, ownerToken, options),
        [],
      );
      handlers.get("message")({ type: "terminate", signal: "SIGTERM" });
      const handoff = messages.find(({ type }) => type === "ownership-handoff");
      assert.equal(handoff.observedProcesses[0][0], 101);
      assert.equal(timers[0].referenced, false);

      // Lose the parent before its watchdog can use the handed-off identities.
      supervisor.process.connected = false;
      disconnected = true;
      handlers.get("disconnect")();
      // The original unchecked exit must become the bounded verification step.
      timers[0].callback();
      assert.deepEqual(
        {
          descendantSignaled: signals.some(
            ({ pid, signal }) => pid === 101 && signal === "SIGKILL",
          ),
          descendantPresent: !absent,
          supervisorExits: exits,
          referenced: timers[0].referenced,
          timers: timers.length,
        },
        {
          descendantSignaled: outcome !== "unreadable",
          descendantPresent: outcome !== "exits",
          supervisorExits: outcome === "exits" ? [124] : [],
          referenced: true,
          timers: 1,
        },
      );
    });
  }
});

test("embedded cleanup never signals unassociated processes", () => {
  const { options, ownerToken } = unassociatedSessionFixture();
  const signaled = [];
  assert.equal(
    inspectEmbeddedSession(ownerToken, {
      ...options,
      signal: true,
      onSignal: (pid, signal) => signaled.push({ pid, signal }),
    }),
    true,
  );
  assert.deepEqual(signaled, []);
});

test("embedded cleanup signals only the owned descendant beside independent readers", () => {
  const { options, ownerToken } = independentReadersFixture();
  const signaled = [];
  const context = embeddedSession(ownerToken, {
    ...options,
    onSignal: (pid, signal) => signaled.push({ pid, signal }),
  });
  for (const signal of ["SIGTERM", "SIGKILL"]) {
    assert.equal(
      runInNewContext(`signalDescendants(${JSON.stringify(signal)})`, context),
      true,
    );
  }
  assert.deepEqual(signaled, [
    { pid: 505, signal: "SIGTERM" },
    { pid: 505, signal: "SIGKILL" },
  ]);
});

test("unassociated inaccessible metadata is ignored while inspection failures remain bounded", async (t) => {
  for (const [name, inspect] of SESSION_INSPECTORS) {
    await t.test(name, () => {
      for (const path of ["stat", "status", "environ"]) {
        for (const code of ["EACCES", "EPERM", "EIO"]) {
          const { options, ownerToken } = processRaceOptions({
            [`/proc/101/${path}`]: [processRaceError(code)],
          });
          options.now = () => 0;
          assert.deepEqual(inspect(ownerToken, options), []);
        }
      }
      for (const mutate of [
        (options) => {
          options.list = () => {
            throw processRaceError("EACCES");
          };
        },
        (options) => {
          options.list = () => Array(65_537).fill("101");
        },
        (options) => {
          let elapsed = 0;
          const read = options.read;
          options.now = () => elapsed;
          options.read = (path) => {
            const result = read(path);
            elapsed = 250;
            return result;
          };
        },
      ]) {
        const { options, ownerToken } = processRaceOptions();
        options.now = () => 0;
        mutate(options);
        assert.equal(inspect(ownerToken, options), null);
      }
    });
  }
});

test(
  "recovers from a transient incomplete completion inspection",
  { timeout: 5_000 },
  async (t) => {
    const registrations = [];
    const child = spawnOwnedProcess(
      process.execPath,
      ["-e", detachedDescendantCommand()],
      {
        descendantGraceMs: 50,
        env: await inspectionSequenceEnvironment(t, [
          "complete",
          "incomplete",
          "complete",
        ]),
        onProcess: async (pid) => registrations.push(pid),
        ownershipMode: "native-sandbox-provider",
        resolveLauncher: hostSessionLauncher,
      },
    );

    const result = await child.ownedCompletion;
    assert.equal(result.descendantsStopped, true);
    assert.equal(Number.isSafeInteger(registrations[0]), true);
    assert.equal(registrations.at(-1), null);
  },
);

test(
  "bounds persistent incomplete inspection and retires an empty supervisor",
  { timeout: 5_000 },
  async (t) => {
    // Drive the parent's watchdog separately from the real supervisor's
    // inspection grace; host load must not decide which proof is observed.
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const registrations = [];
    const deregistrationStarted = Promise.withResolvers();
    const releaseDeregistration = Promise.withResolvers();
    const inspection = await inspectionSequenceFixture(t, ["incomplete"], {
      record: true,
    });
    let registeredIdentity;
    const child = spawnOwnedProcess(
      process.execPath,
      ["-e", "process.exit(0)"],
      {
        descendantGraceMs: 50,
        env: inspection.environment,
        onProcess: async (pid, proof) => {
          if (pid === null) {
            deregistrationStarted.resolve();
            await releaseDeregistration.promise;
          }
          registrations.push(pid);
          if (pid !== null) registeredIdentity = proof.processIdentity;
        },
        ownershipMode: "native-sandbox-provider",
        resolveLauncher: hostSessionLauncher,
        stdio: "ignore",
      },
    );
    t.after(async () => {
      const currentIdentity = await readProcessIdentity(child.pid);
      if (
        registeredIdentity !== undefined &&
        currentIdentity?.bootId === registeredIdentity.bootId &&
        currentIdentity.startTicks === registeredIdentity.startTicks
      ) {
        try {
          process.kill(child.pid, "SIGKILL");
        } catch {}
      }
    });
    let completed = false;
    const completion = assert
      .rejects(child.ownedCompletion, {
        code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
      })
      .then(() => {
        completed = true;
      });
    await deregistrationStarted.promise;
    try {
      await new Promise(setImmediate);
      assert.equal(
        completed,
        false,
        "completion must await durable deregistration",
      );
      assert.throws(() => process.kill(child.pid, 0), { code: "ESRCH" });
    } finally {
      releaseDeregistration.resolve();
    }
    await completion;
    assert.ok(
      (await readFile(inspection.inspectionPath, "utf8"))
        .split("\n")
        .filter(Boolean).length > 1,
      "persistent uncertainty must consume the bounded retry window",
    );
    assert.deepEqual(registrations, [child.ownedPid, null]);
    assert.equal(child.ownedContainmentRetained, true);
    assert.throws(() => process.kill(child.pid, 0), { code: "ESRCH" });
  },
);

test(
  "retires a retained supervisor when parent descendant inspection is unavailable",
  { timeout: 5_000 },
  async (t) => {
    const registrations = [];
    let registeredIdentity;
    const child = spawnOwnedProcess(
      process.execPath,
      ["-e", "process.exit(0)"],
      {
        descendantGraceMs: 50,
        env: await inspectionSequenceEnvironment(t, ["incomplete"]),
        inspectSessionProcesses: () => null,
        onProcess: async (pid, proof) => {
          registrations.push(pid);
          if (pid !== null) registeredIdentity = proof.processIdentity;
        },
        ownershipMode: "native-sandbox-provider",
        resolveLauncher: hostSessionLauncher,
        stdio: "ignore",
      },
    );
    t.after(async () => {
      const currentIdentity = await readProcessIdentity(child.pid);
      if (
        registeredIdentity !== undefined &&
        currentIdentity?.bootId === registeredIdentity.bootId &&
        currentIdentity.startTicks === registeredIdentity.startTicks
      ) {
        try {
          process.kill(child.pid, "SIGKILL");
        } catch {}
      }
    });

    await assert.rejects(child.ownedCompletion, {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    });
    assert.deepEqual(registrations, [child.ownedPid]);
    assert.equal(child.ownedContainmentRetained, true);
    assert.throws(() => process.kill(child.pid, 0), { code: "ESRCH" });
  },
);

test(
  "rechecks descendant absence after a transient parent inspection failure",
  { timeout: 5_000 },
  async (t) => {
    const registrations = [];
    let inspections = 0;
    let registeredIdentity;
    const child = spawnOwnedProcess(
      process.execPath,
      ["-e", "process.exit(0)"],
      {
        descendantGraceMs: 50,
        env: await inspectionSequenceEnvironment(t, ["incomplete"]),
        inspectSessionProcesses() {
          inspections += 1;
          return inspections === 1 ? null : [];
        },
        onProcess: async (pid, proof) => {
          registrations.push(pid);
          if (pid !== null) registeredIdentity = proof.processIdentity;
        },
        ownershipMode: "native-sandbox-provider",
        resolveLauncher: hostSessionLauncher,
        stdio: "ignore",
      },
    );
    t.after(async () => {
      const currentIdentity = await readProcessIdentity(child.pid);
      if (
        registeredIdentity !== undefined &&
        currentIdentity?.bootId === registeredIdentity.bootId &&
        currentIdentity.startTicks === registeredIdentity.startTicks
      ) {
        try {
          process.kill(child.pid, "SIGKILL");
        } catch {}
      }
    });

    await assert.rejects(child.ownedCompletion, {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    });
    assert.equal(inspections, 2);
    assert.deepEqual(registrations, [child.ownedPid, null]);
    assert.throws(() => process.kill(child.pid, 0), { code: "ESRCH" });
  },
);

test(
  "retires an inert shared-host supervisor when its owner exits during registration",
  { timeout: 5_000 },
  async (t) => {
    const directory = await mkdtemp(
      join(tmpdir(), "owned-process-registration-exit-"),
    );
    t.after(() => rm(directory, { force: true, recursive: true }));
    const environment = await inspectionSequenceEnvironment(t, ["incomplete"]);
    const owners = [];
    const supervisors = [];
    t.after(async () => {
      for (const owner of owners) {
        try {
          owner.kill("SIGKILL");
        } catch {}
      }
      for (const { pid, processIdentity } of supervisors) {
        const current = await readProcessIdentity(pid);
        if (
          current?.bootId === processIdentity.bootId &&
          current.startTicks === processIdentity.startTicks
        ) {
          try {
            process.kill(pid, "SIGKILL");
          } catch {}
        }
      }
    });

    // The after-registration marker models a durable journal side effect that
    // completed immediately before the owner died and its callback returned.
    for (const phase of ["before", "after"]) {
      const ownerPath = join(directory, `${phase}-owner.mjs`);
      const supervisorPath = join(directory, `${phase}-supervisor.json`);
      const registrationPath = join(directory, `${phase}-registration.json`);
      const startedPath = join(directory, `${phase}-started.txt`);
      await writeFile(
        ownerPath,
        `import { rename, writeFile } from "node:fs/promises";
async function publishJson(path, value) {
  const temporary = path + ".tmp";
  await writeFile(temporary, JSON.stringify(value), { flag: "wx" });
  await rename(temporary, path);
}
const { resolveOwnedProcessLauncher, spawnOwnedProcess } = await import(process.argv[2]);
const child = spawnOwnedProcess(
  process.execPath,
  ["-e", ${JSON.stringify(
    `require("node:fs").writeFileSync(${JSON.stringify(startedPath)}, "started")`,
  )}],
  {
    descendantGraceMs: 50,
    env: process.env,
    onProcess: async (pid, proof) => {
      if (pid !== null && ${JSON.stringify(phase)} === "after") {
        await publishJson(
          ${JSON.stringify(registrationPath)},
          { pid, processIdentity: proof.processIdentity },
        );
      }
      await new Promise(() => {});
    },
    ownershipMode: "native-sandbox-provider",
    resolveLauncher(cwd, { ownershipMode }) {
      return resolveOwnedProcessLauncher(cwd, {
        bubblewrap: process.execPath,
        cache: new Map(),
        namespaceId: ${JSON.stringify(INITIAL_PID_NAMESPACE)},
        ownershipMode,
        probe: () => ({ status: 1 }),
      });
    },
    stdio: "ignore",
  },
);
await publishJson(${JSON.stringify(supervisorPath)}, { pid: child.pid });
await child.ownedCompletion;
`,
      );
      const owner = spawn(
        process.execPath,
        [ownerPath, pathToFileURL(OWNED_PROCESS_MODULE).href],
        { env: environment, stdio: "ignore" },
      );
      owners.push(owner);
      const ownerExit = new Promise((resolve, reject) => {
        owner.once("error", reject);
        owner.once("exit", (code, signal) => resolve({ code, signal }));
      });
      const { pid } = JSON.parse(await waitForFile(supervisorPath));
      if (phase === "after") await waitForFile(registrationPath);
      const processIdentity = await readProcessIdentity(pid);
      assert.notEqual(processIdentity, null);
      supervisors.push({ pid, processIdentity });

      owner.kill("SIGKILL");
      assert.deepEqual(await ownerExit, { code: null, signal: "SIGKILL" });
      await waitForProcessRetirement(pid, processIdentity);
      await assert.rejects(access(startedPath), { code: "ENOENT" });
    }
  },
);

test(
  "retained containment does not keep the run owner alive",
  { timeout: 5_000 },
  async (t) => {
    const directory = await mkdtemp(
      join(tmpdir(), "owned-process-owner-exit-"),
    );
    t.after(() => rm(directory, { force: true, recursive: true }));
    const ownerPath = join(directory, "owner.mjs");
    const registrationPath = join(directory, "registration.txt");
    const failurePath = join(directory, "failure.txt");
    const environment = await inspectionSequenceEnvironment(t, ["incomplete"]);
    await writeFile(
      ownerPath,
      `import { writeFile } from "node:fs/promises";
const { resolveOwnedProcessLauncher, spawnOwnedProcess } = await import(process.argv[2]);
const child = spawnOwnedProcess(process.execPath, ["-e", "process.exit(0)"], {
  descendantGraceMs: 50,
  env: process.env,
  onProcess: async (pid, proof) => {
    if (pid !== null) {
      await writeFile(
        process.argv[3],
        JSON.stringify({ pid, processIdentity: proof.processIdentity }),
      );
    }
  },
  ownershipMode: "native-sandbox-provider",
  resolveLauncher(cwd, { ownershipMode }) {
    return resolveOwnedProcessLauncher(cwd, {
      bubblewrap: process.execPath,
      cache: new Map(),
      namespaceId: ${JSON.stringify(INITIAL_PID_NAMESPACE)},
      ownershipMode,
      probe: () => ({ status: 1 }),
    });
  },
  stdio: "ignore",
});
try {
  await child.ownedCompletion;
} catch (cause) {
  await writeFile(process.argv[4], cause.code);
}
`,
    );
    const owner = spawn(
      process.execPath,
      [
        ownerPath,
        pathToFileURL(OWNED_PROCESS_MODULE).href,
        registrationPath,
        failurePath,
      ],
      { env: environment, stdio: "ignore" },
    );
    const exitCode = await new Promise((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error("run owner did not exit within its bound")),
        2_000,
      );
      owner.once("error", reject);
      owner.once("exit", (code) => {
        clearTimeout(timer);
        resolve(code);
      });
    });
    const registration = JSON.parse(await readFile(registrationPath, "utf8"));
    t.after(async () => {
      const currentIdentity = await readProcessIdentity(registration.pid);
      if (
        currentIdentity?.bootId === registration.processIdentity.bootId &&
        currentIdentity.startTicks === registration.processIdentity.startTicks
      ) {
        try {
          process.kill(registration.pid, "SIGKILL");
        } catch {}
      }
    });

    assert.equal(exitCode, 0);
    assert.equal(
      await readFile(failurePath, "utf8"),
      "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    );
    assert.throws(() => process.kill(registration.pid, 0), { code: "ESRCH" });
  },
);

test(
  "cleans detached descendants and supports cancellation",
  {
    timeout: 5_000,
  },
  async () => {
    const detached = spawnOwnedProcess(
      process.execPath,
      [
        "-e",
        `const { spawn } = require("node:child_process");
       const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"],
         { detached: true, stdio: "ignore" });
       child.unref();`,
      ],
      { descendantGraceMs: 25, onProcess: async () => {} },
    );
    const cleanup = await detached.ownedCompletion;
    assert.equal(cleanup.descendantsStopped, true);

    const controller = new AbortController();
    const registrations = [];
    const registered = Promise.withResolvers();
    const canceled = spawnOwnedProcess(
      process.execPath,
      ["-e", "setInterval(() => {}, 1000)"],
      {
        descendantGraceMs: 25,
        onProcess: async (pid) => {
          registrations.push(pid);
          if (pid !== null) registered.resolve();
        },
        signal: controller.signal,
      },
    );
    await registered.promise;
    controller.abort();
    await canceled.ownedCompletion;
    assert.equal(Number.isSafeInteger(registrations[0]), true);
    assert.equal(registrations.at(-1), null);
  },
);

test(
  "settles cancellation while durable registration is pending",
  {
    timeout: 5_000,
  },
  async (t) => {
    const directory = await mkdtemp(
      join(tmpdir(), "owned-process-registration-cancel-"),
    );
    t.after(() => rm(directory, { force: true, recursive: true }));
    const startedPath = join(directory, "started.txt");
    const controller = new AbortController();
    const registrations = [];
    let inspections = 0;
    let releaseRegistration;
    let registrationStarted;
    const registrationPending = new Promise((resolve) => {
      releaseRegistration = resolve;
    });
    const registrationObserved = new Promise((resolve) => {
      registrationStarted = resolve;
    });
    const child = spawnOwnedProcess(
      process.execPath,
      [
        "-e",
        `require("node:fs").writeFileSync(${JSON.stringify(startedPath)}, "started")`,
      ],
      {
        descendantGraceMs: 25,
        inspectSessionProcesses() {
          inspections += 1;
          return null;
        },
        onProcess: async (pid) => {
          registrations.push(pid);
          if (pid === null) return;
          registrationStarted();
          await registrationPending;
        },
        ownershipMode: "native-sandbox-provider",
        resolveLauncher: hostSessionLauncher,
        signal: controller.signal,
        stdio: "ignore",
      },
    );

    await registrationObserved;
    controller.abort();
    releaseRegistration();

    await child.ownedCompletion;
    assert.deepEqual(registrations, [child.pid, null]);
    assert.equal(inspections, 0);
    await assert.rejects(access(startedPath), { code: "ENOENT" });
  },
);

test(
  "retires an inert supervisor before reporting failed registration",
  {
    timeout: 5_000,
  },
  async () => {
    const failure = Object.assign(new Error("registration failed"), {
      code: "ERR_TEST_REGISTRATION",
    });
    const child = spawnOwnedProcess(
      process.execPath,
      ["-e", "process.exit(0)"],
      {
        descendantGraceMs: 100,
        onProcess: async (pid) => {
          if (pid !== null) throw failure;
        },
      },
    );

    await assert.rejects(child.ownedCompletion, failure);
    assert.throws(() => process.kill(child.pid, 0), { code: "ESRCH" });
  },
);

test(
  "registers identity before provider work without global exclusion proofs",
  {
    timeout: 5_000,
  },
  async (t) => {
    const directory = await mkdtemp(join(tmpdir(), "owned-process-baseline-"));
    t.after(() => rm(directory, { force: true, recursive: true }));
    const startedPath = join(directory, "started.txt");
    const registrations = [];
    const child = spawnOwnedProcess(
      process.execPath,
      [
        "-e",
        `require("node:fs").writeFileSync(${JSON.stringify(startedPath)}, "started")`,
      ],
      {
        descendantGraceMs: 100,
        onProcess: async (pid, proof) => {
          registrations.push(pid);
          if (pid === null) return;
          await assert.rejects(access(startedPath), { code: "ENOENT" });
          assert.deepEqual(proof.launchCutoff, proof.processIdentity);
          assert.equal(proof.ancestryBaseline, null);
          assert.equal(proof.controlGroup, null);
        },
        ownershipMode: "native-sandbox-provider",
        resolveLauncher(cwd, { ownershipMode }) {
          return resolveOwnedProcessLauncher(cwd, {
            bubblewrap: process.execPath,
            cache: new Map(),
            namespaceId: INITIAL_PID_NAMESPACE,
            ownershipMode,
            probe: () => ({ status: 1 }),
          });
        },
      },
    );

    await child.ownedCompletion;
    assert.deepEqual(registrations, [child.pid, null]);
    assert.equal(await readFile(startedPath, "utf8"), "started");
  },
);

test(
  "does not signal through a completed owned-process handle",
  {
    timeout: 5_000,
  },
  async () => {
    const child = spawnOwnedProcess(
      process.execPath,
      ["-e", "process.exit(0)"],
      {
        onProcess: async () => {},
      },
    );

    await child.ownedCompletion;
    assert.equal(child.kill("SIGKILL"), false);
  },
);

test("recovery clears absent and previous-boot owners", async () => {
  for (const owner of [null, { status: "unverifiable", previousBoot: true }]) {
    let inspections = 0;
    await terminateOwnedProcess(987_654, async () => {
      inspections += 1;
      return owner;
    });
    assert.equal(inspections, 1);
  }
});

test("recovery clears a dead session only after proving descendants absent", async () => {
  const ownerPid = 987_654;
  const processIdentity = { bootId: BOOT_ID, startTicks: "1234" };
  const frozenBaseline = ancestryBaseline([1, "1"]);
  await terminateOwnedProcess(
    ownerPid,
    async () => ({
      namespaceId: readlinkSync("/proc/self/ns/pid"),
      pid: ownerPid,
      previousBoot: false,
      processIdentity,
      launchCutoff: processIdentity,
      ancestryBaseline: frozenBaseline,
      status: "dead",
    }),
    {
      inspectSessionProcesses(sessionId, _token, options) {
        assert.equal(sessionId, ownerPid);
        const { onInspection, ...inspectionOptions } = options;
        assert.equal(typeof onInspection, "function");
        assert.deepEqual(inspectionOptions, {
          includeSession: true,
        });
        return [];
      },
    },
  );
});

test("recovery retains a dead session owner while descendants remain", async () => {
  const ownerPid = 987_654;
  const processIdentity = { bootId: BOOT_ID, startTicks: "1234" };
  const frozenBaseline = ancestryBaseline([1, "1"]);
  const ownerToken = createHash("sha256")
    .update(
      `${ownerPid}\0${processIdentity.bootId}\0${processIdentity.startTicks}`,
      "utf8",
    )
    .digest("hex");
  await assert.rejects(
    terminateOwnedProcess(
      ownerPid,
      async () => ({
        namespaceId: readlinkSync("/proc/self/ns/pid"),
        pid: ownerPid,
        previousBoot: false,
        processIdentity,
        launchCutoff: processIdentity,
        ancestryBaseline: frozenBaseline,
        status: "dead",
      }),
      {
        inspectSessionProcesses(sessionId, token, options) {
          assert.equal(sessionId, ownerPid);
          assert.equal(token, ownerToken);
          const { onInspection, ...inspectionOptions } = options;
          assert.equal(typeof onInspection, "function");
          assert.deepEqual(inspectionOptions, {
            includeSession: true,
          });
          onInspection({
            work: 17,
            elapsedMs: 9,
            maxWork: 65_536,
            maxElapsedMs: 250,
            maxAttempts: 3,
          });
          return [123_456];
        },
      },
    ),
    (cause) => {
      assert.equal(cause.code, "ERR_EXECUTION_PROCESS_ACTIVE");
      assert.equal(cause.ownershipDiagnostic.site, "recovery-active");
      assert.equal(cause.ownershipDiagnostic.startRequested, null);
      assert.deepEqual(cause.ownershipDiagnostic.inspection, {
        work: 17,
        elapsedMs: 9,
        maxWork: 65_536,
        maxElapsedMs: 250,
        maxAttempts: 3,
      });
      return true;
    },
  );
});

test("recovery inspects a dead owner beside independent readers without signaling", async (t) => {
  const kill = t.mock.method(process, "kill", () => true);
  const fixture = independentReadersFixture();
  const owner = {
    ancestryBaseline: fixture.options.ancestryBaseline,
    controlGroup: fixture.options.controlGroup,
    launchCutoff: SUPERVISOR_IDENTITY,
    namespaceId: readlinkSync("/proc/self/ns/pid"),
    pid: 44,
    previousBoot: false,
    processIdentity: SUPERVISOR_IDENTITY,
    status: "dead",
  };
  const recover = () =>
    terminateOwnedProcess(44, async () => owner, {
      inspectSessionProcesses: (sessionId, token, options) =>
        inspectOwnedSessionProcesses(sessionId, token, {
          ...fixture.options,
          ...options,
        }),
    });
  await assert.rejects(recover(), { code: "ERR_EXECUTION_PROCESS_ACTIVE" });
  fixture.listed.delete("505");
  await recover();
  assert.equal(kill.mock.callCount(), 0);
});

test("recovery accepts historical records without optional exclusion proofs", async () => {
  await terminateOwnedProcess(
    987_654,
    async () => ({
      ancestryBaseline: null,
      controlGroup: null,
      namespaceId: readlinkSync("/proc/self/ns/pid"),
      pid: 987_654,
      previousBoot: false,
      processIdentity: { bootId: BOOT_ID, startTicks: "1234" },
      status: "dead",
    }),
    { inspectSessionProcesses: () => [] },
  );
});

test("recovery rejects a dead owner from another PID namespace", async () => {
  let scanned = false;
  await assert.rejects(
    terminateOwnedProcess(
      987_654,
      async () => ({
        ancestryBaseline: ancestryBaseline([1, "1"]),
        namespaceId: "pid:[987654321]",
        pid: 987_654,
        previousBoot: false,
        processIdentity: { bootId: BOOT_ID, startTicks: "1234" },
        status: "dead",
      }),
      {
        inspectSessionProcesses() {
          scanned = true;
          return [];
        },
      },
    ),
    {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
      message: "Owned execution process namespace does not match recovery.",
    },
  );
  assert.equal(scanned, false);
});

test("recovery retains exclusion for live or unverifiable owners", async () => {
  for (const [status, code] of [
    ["live", "ERR_EXECUTION_PROCESS_ACTIVE"],
    ["unverifiable", "ERR_EXECUTION_PROCESS_UNVERIFIABLE"],
  ]) {
    await assert.rejects(
      terminateOwnedProcess(987_654, async () => ({
        status,
        previousBoot: false,
      })),
      { code },
    );
  }
});

test("recovery rejects replaced and incompletely recorded owners", async () => {
  for (const owner of [
    { status: "replaced", previousBoot: false },
    {
      namespaceId: null,
      processIdentity: null,
      status: "dead",
      previousBoot: false,
    },
  ]) {
    await assert.rejects(
      terminateOwnedProcess(987_654, async () => owner),
      { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
    );
  }
});

test("bounds inspection work and elapsed time across ancestry and process churn", () => {
  const { options, ownerToken } = processRaceOptions();
  assert.deepEqual(
    inspectOwnedSessionProcesses(44, ownerToken, { ...options, now: () => 0 }),
    [],
  );
  for (const mutation of [
    { maxWork: 3 },
    { list: () => Array.from({ length: 65_537 }, () => "101") },
    {
      now: (() => {
        let ticks = 0;
        return () => ticks++ * 100;
      })(),
    },
    {
      maxWork: 16,
      read(path) {
        if (path.endsWith("/stat")) {
          const pid = Number(path.split("/")[2]);
          return processStat(pid, pid + 1, 3);
        }
        return options.read(path);
      },
    },
  ])
    assert.equal(
      inspectOwnedSessionProcesses(44, ownerToken, {
        ...options,
        now: () => 0,
        ...mutation,
      }),
      null,
    );

  let elapsed = 0;
  assert.equal(
    inspectOwnedSessionProcesses(44, ownerToken, {
      ...options,
      now: () => elapsed,
      read(path) {
        if (path === "/proc/101/stat") {
          elapsed = 250;
          throw processRaceError("ENOENT");
        }
        return options.read(path);
      },
    }),
    null,
    "a disappearing final process cannot hide budget exhaustion",
  );
});

test("embedded diagnostics distinguish failing supervisor branches and preserve budget samples through teardown", () => {
  for (const branch of [
    "finish-inspection-deadline",
    "terminate-signal",
    "terminate-check",
  ]) {
    let elapsed = 0;
    const messages = [],
      timers = [];
    const context = embeddedSession("a".repeat(64), {
      now: () => elapsed,
      getuid: () => 1000,
      list: () => {
        elapsed += 317;
        return [];
      },
      read: () => assert.fail("post-list budget must refuse before a read"),
      setTimeout: (callback) => {
        timers.push(callback);
        return { unref() {}, ref() {} };
      },
      process: {
        connected: true,
        send: (message) => messages.push(structuredClone(message)),
        exit: () => assert.fail("uncertain descendants cannot retire"),
      },
    });
    if (branch === "finish-inspection-deadline") {
      context.Date = { now: () => 0 };
      runInNewContext("finish()", context);
      context.Date = { now: () => 1_000 };
      timers.shift()();
    } else if (branch === "terminate-signal") {
      runInNewContext("target = { pid: 55, kill() {} }; terminate()", context);
    } else {
      // Initial signal inspection succeeds; the existing termination check is
      // the failing inspection. No extra discovery or timers are introduced.
      context.require("node:fs").readdirSync = () => [];
      runInNewContext(
        "target = { pid: 55, kill() {} }; signalDescendants = () => true; terminate('SIGKILL', true)",
        context,
      );
      timers.shift()();
    }
    const failure = messages.find(({ type }) => type === "containment-failure");
    assert.equal(failure.branch, branch);
    assert.deepEqual(failure.inspection, {
      work: 1,
      elapsedMs: 317,
      maxWork: 65_536,
      maxElapsedMs: 250,
      maxAttempts: 3,
    });
    const retained = structuredClone(failure.inspection);
    elapsed += 10_000;
    runInNewContext("ownedMembers()", context);
    assert.deepEqual(failure.inspection, retained);
  }
});

// Actual parent code with injected process/IPC effects. This is simulated
// transport evidence, separate from operator Source/Installed native acceptance.
function diagnosticParent({
  inspect = () => [],
  identityAvailable = true,
  readIdentity = async () =>
    identityAvailable ? { bootId: BOOT_ID, startTicks: "44" } : null,
  register,
  closeOnKill = true,
  deadlineNs,
  deferReady = false,
  buffered = false,
  file = "unused",
  argumentsList = [],
  ownershipMode,
  timeout,
  monotonicNow,
} = {}) {
  const started = Promise.withResolvers();
  const registrations = [];
  const signals = [];
  const sent = [];
  const spawnOptions = [];
  const timers = [];
  const child = Object.assign(new EventEmitter(), {
    pid: 44,
    connected: true,
    exitCode: null,
    signalCode: null,
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    stdin: { end() {} },
    kill(signal) {
      signals.push(signal);
      child.signalCode = signal;
      if (closeOnKill) child.emit("close");
      return true;
    },
    send(message, complete) {
      sent.push(message);
      if (message.type === "start") started.resolve(message);
      complete();
    },
  });
  const context = {
    Buffer,
    osConstants,
    createHash,
    isAbsolute,
    randomUUID: () => "a".repeat(64),
    createOwnershipDiagnostic: (site, options) =>
      createOwnershipDiagnostic(site, structuredClone(options)),
    spawn: (_file, _arguments, options) => {
      spawnOptions.push(options);
      return child;
    },
    readProcessChildren: async () => [],
    readProcessIdentity: readIdentity,
    readProcessNamespace: async () => "pid:[1]",
    setTimeout: (callback, delay) => {
      const timer = { callback, delay, cleared: false, unref() {} };
      timers.push(timer);
      return timer;
    },
    clearTimeout(timer) {
      if (timer !== undefined) timer.cleared = true;
    },
    process: {
      pid: 9,
      execPath: process.execPath,
      cwd: () => process.cwd(),
      hrtime: process.hrtime,
      kill() {},
    },
  };
  const source = readFileSync(
    new URL("../../src/platform/linux/owned-process.js", import.meta.url),
    "utf8",
  )
    .replace(/^import[\s\S]*?;\n/gmu, "")
    .replace(/^export /gmu, "");
  runInNewContext(
    `${source}\nglobalThis.launch = spawnOwnedProcess;\nglobalThis.execute = executeOwnedProcess;`,
    context,
  );
  const execution = (buffered ? context.execute : context.launch)(
    file,
    argumentsList,
    {
      deadlineNs,
      monotonicNow,
      ownershipMode,
      timeout,
      inspectSessionProcesses: inspect,
      onProcess: async (pid, _proof, options) => {
        registrations.push(pid);
        return register?.(pid, options?.canRelease);
      },
      resolveLauncher: () => ({
        file: "unused",
        arguments: [],
        isolatedNamespace: false,
      }),
    },
  );
  // The listener's promise settles after the registration continuation.
  const deliverReady = () => child.listeners("message")[0]({ type: "ready" });
  if (!deferReady) child.emit("message", { type: "ready" });
  return {
    child,
    started: started.promise,
    registrations,
    signals,
    sent,
    spawnOptions,
    timers,
    deliverReady,
    buffered: buffered ? execution : null,
    observeExit({ exitCode = null, signal = null }) {
      child.exitCode = exitCode;
      child.signalCode = signal;
      child.emit("exit", exitCode, signal);
    },
  };
}

test("an inert launcher proves retirement after closure despite rejected registration", async () => {
  const refused = new Error("A durable stop refused registration.");
  const attempted = Promise.withResolvers();
  const f = diagnosticParent({
    closeOnKill: false,
    register(pid) {
      assert.equal(pid, 44);
      attempted.resolve();
      throw refused;
    },
  });
  const result = assert.rejects(
    f.child.ownedCompletion,
    (cause) => cause === refused,
  );
  await attempted.promise;
  assert.equal(f.child.ownedLauncherRetiredBeforeRelease, false);
  f.child.emit("close");
  await result;
  assert.equal(f.child.ownedLauncherRetiredBeforeRelease, true);
  assert.equal(f.child.ownedPayloadRequested, false);
  assert.deepEqual(f.registrations, [44]);
});

test("parent accepts supervisor expiry when a requested start reaches its deadline before target spawn", async () => {
  const f = diagnosticParent({
    deadlineNs: "10",
    monotonicNow: () => 0n,
    inspect: () =>
      assert.fail("pre-spawn expiry requires no session inspection"),
  });
  const start = await f.started;
  assert.equal(f.child.ownedPayloadRequested, true);
  assert.deepEqual(f.registrations, [44]);
  let now = 0n;
  let targetStarts = 0;
  const handlers = new Map();
  const messages = [];
  const exits = [];
  embeddedSession(start.ownerToken, {
    spawn() {
      targetStarts++;
      return new EventEmitter();
    },
    process: {
      argv: [
        "node",
        "session",
        "1000",
        "unused",
        "[]",
        "0",
        start.ownerToken,
        "10",
      ],
      hrtime: { bigint: () => now },
      connected: true,
      on: (event, handler) => handlers.set(event, handler),
      send(message, complete) {
        messages.push(structuredClone(message));
        f.child.emit("message", message);
        complete?.();
      },
      exit: (code) => exits.push(code),
    },
  });
  // Delay delivery, not the parent request. Equality expires the absolute
  // deadline in the actual supervisor handler without any target effect.
  now = 10n;
  handlers.get("message")(start);
  assert.equal(targetStarts, 0);
  assert.deepEqual(messages, [
    { type: "ready" },
    { type: "preparation-expired" },
  ]);
  assert.deepEqual(exits, [124]);
  assert.equal(f.child.ownedPreparationExpired, true);
  assert.deepEqual(f.signals, []);
  assert.deepEqual(
    f.registrations,
    [44],
    "expiry alone cannot release custody before close",
  );
  f.child.emit("close");
  const result = structuredClone(await f.child.ownedCompletion);
  assert.equal(f.child.ownedLauncherRetiredBeforeRelease, false);
  assert.deepEqual(result, {
    outcome: { type: "close", exitCode: null, signal: null },
    descendantsStopped: false,
    descendantsActive: false,
    inspectionComplete: true,
  });
  assert.deepEqual(
    f.registrations,
    [44, null],
    "verified close retires and deregisters the supervisor",
  );
});

test("owned Git preflight keeps the launcher timeout out of spawn and classifies expiry", async () => {
  const deadline = 10_000_000_000n;
  const identity = () => ({ bootId: BOOT_ID, startTicks: "44" });
  let now = 0n;
  const gitParent = (options = {}) => {
    now = 0n;
    return diagnosticParent({
      file: "git",
      argumentsList: [
        "-C",
        "/workspace/project",
        "rev-parse",
        "--absolute-git-dir",
        "--git-common-dir",
      ],
      ownershipMode: "claude-git-metadata",
      timeout: 1_234,
      monotonicNow: () => now,
      ...options,
    });
  };
  const deadlineFailure = (cause) => {
    assert.equal(cause.code, "ERR_OWNED_PROCESS_DEADLINE");
    assert.equal(cause.ownershipDiagnostic.site, "registration");
    assert.equal(cause.ownershipDiagnostic.startRequested, false);
    return true;
  };
  const startSent = (f) => f.sent.some(({ type }) => type === "start");

  // The command budget is armed only at release, never by spawn.
  {
    const gate = Promise.withResolvers();
    const entered = Promise.withResolvers();
    const f = gitParent({
      register() {
        entered.resolve();
        return gate.promise;
      },
    });
    assert.equal(Object.hasOwn(f.spawnOptions[0], "timeout"), false);
    await entered.promise;
    const commandTimers = () => f.timers.filter(({ delay }) => delay === 1_234);
    assert.deepEqual(commandTimers(), []);
    gate.resolve();
    await f.started;
    assert.equal(commandTimers().length, 1);
    assert.equal(f.timers[0].cleared, true);
    commandTimers()[0].callback();
    assert.deepEqual(structuredClone(f.sent.at(-1)), {
      type: "terminate",
      signal: "SIGTERM",
    });
    const outcome = {
      type: "outcome",
      outcome: { type: "close", exitCode: null, signal: "SIGTERM" },
      descendantsStopped: true,
      descendantsActive: false,
      inspectionComplete: true,
    };
    f.child.emit("message", outcome);
    f.child.emit("close");
    assert.deepEqual(structuredClone(await f.child.ownedCompletion), outcome);
    assert.deepEqual(f.registrations, [44, null]);
  }

  // Expiry before ready, by the timer or by a late ready frame.
  for (const timerFires of [true, false]) {
    let reads = 0;
    const f = gitParent({
      deferReady: true,
      closeOnKill: false,
      readIdentity: async () => {
        reads++;
        return identity();
      },
    });
    const [preparation] = f.timers;
    assert.equal(preparation.delay, 10_000);
    if (timerFires) {
      now = deadline - 1_000_000n;
      preparation.callback();
      assert.deepEqual(f.signals, []);
      assert.equal(f.child.ownedPreparationExpired, undefined);
      const rearmed = f.timers.at(-1);
      assert.equal(rearmed.delay, 1);
      now = deadline;
      rearmed.callback();
      assert.deepEqual(f.signals, ["SIGKILL"]);
    } else {
      now = deadline + 1n;
    }
    await f.deliverReady();
    assert.deepEqual(f.signals, ["SIGKILL"]);
    assert.equal(reads, 0);
    f.child.emit("close");
    await assert.rejects(f.child.ownedCompletion, deadlineFailure);
    assert.deepEqual(f.registrations, []);
    assert.equal(f.child.ownedLauncherExitBeforeRelease, null);
  }

  // Admission is decided in the same synchronous turn that uses the read
  // facts, so a deadline or stop cannot intervene before Runner registration.
  {
    let fresh = false;
    const checked = Promise.withResolvers();
    const f = gitParent({
      monotonicNow() {
        fresh = true;
        queueMicrotask(() => {
          fresh = false;
        });
        return now;
      },
      register(pid) {
        if (pid !== null) checked.resolve(fresh);
        return false;
      },
    });
    assert.equal(await checked.promise, true);
    await f.child.ownedCompletion;
    assert.deepEqual(f.registrations, [44, null]);
  }

  // Expiry during an identity read never starts registration, and a read
  // that rejects after admission closed cannot mask the deadline.
  for (const [timerFires, rejects] of [
    [true, false],
    [false, false],
    [false, true],
  ]) {
    const read = Promise.withResolvers();
    const reading = Promise.withResolvers();
    const f = gitParent({
      deferReady: true,
      closeOnKill: false,
      readIdentity() {
        reading.resolve();
        return read.promise;
      },
    });
    const barrier = f.deliverReady();
    await reading.promise;
    now = deadline;
    if (timerFires) f.timers[0].callback();
    if (rejects) read.reject(new Error("EMFILE"));
    else read.resolve(identity());
    await barrier;
    assert.deepEqual(f.signals, ["SIGKILL"]);
    assert.deepEqual(f.registrations, []);
    f.child.emit("close");
    await assert.rejects(f.child.ownedCompletion, deadlineFailure);
    assert.deepEqual(f.registrations, []);
  }

  // Expiry during pending Runner registration stops the launcher promptly;
  // a later Runner refusal remains the identical authoritative failure.
  for (const refused of [false, true]) {
    const gate = Promise.withResolvers();
    const entered = Promise.withResolvers();
    const f = gitParent({
      register() {
        entered.resolve();
        return gate.promise;
      },
    });
    await entered.promise;
    now = deadline;
    f.timers[0].callback();
    assert.deepEqual(f.signals, ["SIGKILL"]);
    assert.equal(f.child.ownedPreparationExpired, true);
    assert.deepEqual(f.registrations, [44]);
    if (!refused) {
      gate.resolve();
      await assert.rejects(f.child.ownedCompletion, deadlineFailure);
      assert.deepEqual(f.registrations, [44, null]);
      continue;
    }
    const refusal = Object.assign(
      new Error("Execution identity changed before registration."),
      {
        code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
        ownershipDiagnostic: createOwnershipDiagnostic("state-registration"),
      },
    );
    const keys = Reflect.ownKeys(refusal);
    gate.reject(refusal);
    await assert.rejects(f.child.ownedCompletion, (cause) => cause === refusal);
    assert.deepEqual(Reflect.ownKeys(refusal), keys);
    assert.equal(refusal.code, "ERR_EXECUTION_PROCESS_UNVERIFIABLE");
    assert.deepEqual(
      ownershipDiagnosticFrom(refusal),
      createOwnershipDiagnostic("state-registration"),
    );
    assert.deepEqual(f.registrations, [44]);
  }

  const causes = [{ exitCode: 1 }, { signal: "SIGTERM" }];
  const observed = (cause) => ({
    exitCode: cause.exitCode ?? null,
    signal: cause.signal ?? null,
  });
  const settledFailure = (f) =>
    f.buffered.then(
      () => assert.fail("The query must not succeed."),
      (error) => error,
    );

  // An observed launcher exit wins at dispatch on either side of the deadline.
  for (const cause of causes) {
    for (const afterDeadline of [false, true]) {
      const gate = Promise.withResolvers();
      const entered = Promise.withResolvers();
      const f = gitParent({
        buffered: true,
        closeOnKill: false,
        deferReady: true,
        register(_pid, canRelease) {
          entered.resolve(canRelease);
          return gate.promise;
        },
      });
      const failed = settledFailure(f);
      const barrier = f.deliverReady();
      const canRelease = await entered.promise;
      if (afterDeadline) {
        f.observeExit(cause);
        now = deadline + 1n;
      } else {
        assert.equal(canRelease(), true);
        f.observeExit(cause);
      }
      assert.equal(canRelease(), false);
      gate.resolve({ custody: true });
      await barrier;
      assert.equal(startSent(f), false);
      assert.equal(f.child.ownedPayloadRequested, false);
      assert.deepEqual(f.signals, []);
      assert.equal(f.child.ownedPreparationExpired, undefined);
      assert.deepEqual(
        structuredClone(f.child.ownedLauncherExitBeforeRelease),
        observed(cause),
      );
      f.child.emit("close");
      assert.deepEqual(structuredClone(await f.child.ownedCompletion), {
        outcome: { type: "close", exitCode: null, signal: null },
        descendantsStopped: true,
      });
      assert.deepEqual(f.registrations, [44, null]);
      const error = await failed;
      assert.equal(error.code, "ERR_OWNED_PROCESS_FAILED");
      assert.equal(error.signal, null);
      assert.equal(error.stdout, "");
      assert.equal(error.stderr, "");
      assert.deepEqual(structuredClone(error.launcherExit), observed(cause));
    }
  }

  // An observed launcher exit before or during registration keeps its
  // existing classification and carries separate launcher evidence.
  for (const cause of causes) {
    for (const variant of [
      "no-ready",
      "queued-ready",
      "identity-read",
      "identity-read-rejected",
      "pending-registration",
    ]) {
      let reads = 0;
      const read = Promise.withResolvers();
      const reading = Promise.withResolvers();
      const gate = Promise.withResolvers();
      const entered = Promise.withResolvers();
      const gatedRead = variant.startsWith("identity-read");
      const f = gitParent({
        buffered: true,
        closeOnKill: false,
        deferReady: true,
        readIdentity() {
          reads++;
          reading.resolve();
          return gatedRead ? read.promise : identity();
        },
        register() {
          entered.resolve();
          return gate.promise;
        },
      });
      const failed = settledFailure(f);
      if (variant === "no-ready") {
        f.observeExit(cause);
      } else if (variant === "queued-ready") {
        f.observeExit(cause);
        await f.deliverReady();
      } else if (gatedRead) {
        const barrier = f.deliverReady();
        await reading.promise;
        f.observeExit(cause);
        if (variant === "identity-read-rejected")
          read.reject(new Error("EMFILE"));
        else read.resolve(identity());
        await barrier;
      } else {
        const barrier = f.deliverReady();
        await entered.promise;
        f.observeExit(cause);
        f.child.emit("close");
        gate.resolve({ custody: true });
        await barrier;
      }
      if (variant !== "pending-registration") f.child.emit("close");
      const error = await failed;
      assert.equal(startSent(f), false);
      assert.equal(f.child.ownedPayloadRequested, false);
      assert.deepEqual(structuredClone(error.launcherExit), observed(cause));
      if (variant === "pending-registration") {
        assert.equal(error.code, "ERR_OWNED_PROCESS_FAILED");
        assert.equal(error.signal, null);
        assert.deepEqual(f.registrations, [44, null]);
        continue;
      }
      assert.equal(error.code, "ERR_EXECUTION_PROCESS_UNVERIFIABLE");
      assert.equal(
        error.ownershipDiagnostic.site,
        "parent-missing-supervision",
      );
      assert.deepEqual(f.registrations, []);
      assert.equal(reads, gatedRead ? 1 : 0);
    }
  }
});

test("parent diagnostics preserve the relayed failing sample and pre-cleanup flags while refusing malformed evidence", async () => {
  const sample = {
    work: 24,
    elapsedMs: 318,
    maxWork: 65_536,
    maxElapsedMs: 250,
    maxAttempts: 3,
  };
  for (const supplemental of [
    { branch: "finish-inspection-deadline", inspection: sample },
    { branch: "terminate-check", inspection: { ...sample, raw: "discarded" } },
    { branch: "terminate-check", inspection: { ...sample, maxWork: 1 } },
    { branch: "finish-retirement-deadline", inspection: sample },
    {},
  ]) {
    let inspections = 0;
    const f = diagnosticParent({
      inspect: (_pid, _token, options) => {
        inspections++;
        options.onInspection?.({ ...sample, work: 1, elapsedMs: 2 });
        return [];
      },
    });
    await f.started;
    f.child.emit("message", {
      type: "containment-failure",
      code: "unverifiable",
      observedProcesses: [],
      ...supplemental,
    });
    const failure = await f.child.ownedCompletion.catch((error) => error);
    assert.equal(failure.code, "ERR_EXECUTION_PROCESS_UNVERIFIABLE");
    if (
      !supplemental.branch ||
      supplemental.branch === "finish-retirement-deadline"
    ) {
      assert.equal(failure.ownershipDiagnostic, null);
    } else {
      assert.equal(
        failure.ownershipDiagnostic.site,
        "parent-containment-relay",
      );
      assert.equal(failure.ownershipDiagnostic.branch, supplemental.branch);
      assert.equal(failure.ownershipDiagnostic.startRequested, true);
      assert.equal(failure.ownershipDiagnostic.terminationRequested, false);
      assert.equal(failure.ownershipDiagnostic.ownershipHandedOff, false);
      assert.deepEqual(
        failure.ownershipDiagnostic.inspection,
        supplemental.inspection.raw ||
          supplemental.inspection.maxWork !== 65_536
          ? null
          : sample,
      );
    }
    assert.deepEqual(f.registrations, [44, null]);
    assert.equal(
      inspections,
      2,
      "only the existing signal and completion inspections run",
    );
  }
});

test("parent raising sites reject malformed outcomes without weakening retirement and retain injected-consumer compatibility", async () => {
  for (const [site, message] of [
    [
      "parent-invalid-observations",
      { type: "ownership-handoff", observedProcesses: [[44, null]] },
    ],
    [
      "parent-outcome-incomplete",
      {
        type: "outcome",
        outcome: { type: "close", exitCode: 0, signal: null },
        descendantsStopped: false,
        descendantsActive: false,
        inspectionComplete: false,
      },
    ],
    [
      "parent-invalid-frame",
      {
        type: "outcome",
        outcome: { type: "close", exitCode: 0, signal: null },
        descendantsStopped: false,
        descendantsActive: "false",
        inspectionComplete: true,
      },
    ],
    [
      "parent-invalid-frame",
      {
        type: "outcome",
        outcome: { type: "close", exitCode: null, signal: ["SIGTERM"] },
        descendantsStopped: false,
        descendantsActive: false,
        inspectionComplete: true,
      },
    ],
    [
      "parent-invalid-frame",
      {
        type: "outcome",
        outcome: {
          type: "close",
          exitCode: null,
          signal: { toString: null, valueOf: null },
        },
        descendantsStopped: false,
        descendantsActive: false,
        inspectionComplete: true,
      },
    ],
    ["parent-invalid-frame", { type: "preparation-expired", unexpected: true }],
    ["parent-missing-descendant-proof", null],
  ]) {
    const f = diagnosticParent();
    await f.started;
    if (message) f.child.emit("message", message);
    f.child.emit("close");
    const failure = await f.child.ownedCompletion.catch((error) => error);
    assert.equal(failure.code, "ERR_EXECUTION_PROCESS_UNVERIFIABLE");
    assert.equal(failure.ownershipDiagnostic.site, site);
    assert.deepEqual(
      f.registrations,
      [44],
      "no malformed or missing proof releases custody",
    );
  }
  for (const site of [
    "parent-session-signal",
    "parent-completion-inspection",
  ]) {
    const f = diagnosticParent({ inspect: () => null });
    await f.started;
    if (site === "parent-completion-inspection")
      f.child.emit("message", {
        type: "ownership-handoff",
        observedProcesses: [],
      });
    else f.child.connected = false;
    f.child.kill("SIGKILL");
    f.child.emit("close");
    const failure = await f.child.ownedCompletion.catch((error) => error);
    assert.equal(failure.ownershipDiagnostic.site, site);
    assert.equal(
      failure.ownershipDiagnostic.inspection,
      null,
      "legacy injected inspectors need no new return shape",
    );
    assert.deepEqual(f.registrations, [44]);
  }
  const registration = diagnosticParent({ identityAvailable: false });
  const failure = await registration.child.ownedCompletion.catch(
    (error) => error,
  );
  assert.equal(failure.ownershipDiagnostic.site, "registration");
  assert.equal(failure.ownershipDiagnostic.startRequested, false);
  assert.equal(failure.ownershipDiagnostic.terminationRequested, false);
  assert.deepEqual(registration.registrations, []);
  const completed = diagnosticParent();
  await completed.started;
  const outcome = {
    type: "outcome",
    outcome: { type: "close", exitCode: 0, signal: null },
    descendantsStopped: false,
    descendantsActive: false,
    inspectionComplete: true,
  };
  completed.child.emit("message", {
    ...outcome,
    inspection: { raw: "discarded" },
  });
  completed.child.emit("close");
  assert.deepEqual(
    structuredClone(await completed.child.ownedCompletion),
    outcome,
    "supplemental samples cross the boundary only through validated diagnostics",
  );
  assert.deepEqual(completed.registrations, [44, null]);
});

function auxv(entries) {
  const buffer = Buffer.alloc(entries.length * 16);
  for (const [index, [type, value]] of entries.entries()) {
    buffer.writeBigUInt64LE(type, index * 16);
    buffer.writeBigUInt64LE(value, index * 16 + 8);
  }
  return buffer;
}

test("derives the owned argument capacity from the auxiliary page size", () => {
  const entries = (pageSize) => [
    [33n, 0x7fff0000n],
    [6n, pageSize],
    [0n, 0n],
  ];
  assert.equal(argumentCapacityFromAuxv(auxv(entries(4096n))), 131_071);
  assert.equal(argumentCapacityFromAuxv(auxv(entries(65_536n))), 2_097_151);
  for (const malformed of [
    Buffer.alloc(0),
    auxv([
      [33n, 0x7fff0000n],
      [0n, 0n],
    ]),
    // A terminator before the page size ends the vector.
    auxv([
      [0n, 0n],
      [6n, 4096n],
    ]),
    auxv(entries(4096n)).subarray(0, 24),
    auxv(entries(4096n)).subarray(0, 16),
    // Entry-aligned truncation can retain the page size and lose the terminator.
    auxv(entries(4096n)).subarray(0, 32),
    auxv([...entries(4096n), [33n, 0x7fff0000n]]),
    auxv([[6n, 4096n], ...entries(65_536n)]),
    auxv(entries(0n)),
    auxv(entries(4097n)),
    "not a buffer",
  ])
    assert.equal(argumentCapacityFromAuxv(malformed), null);
});

// Linux charges execve strings with terminators plus argument and environment
// pointers; the filename is copied separately.
function argumentFootprint(file, argumentsList, environment) {
  const strings = [
    file,
    ...argumentsList,
    ...Object.entries(environment).map(([name, value]) => `${name}=${value}`),
  ];
  return (
    strings.reduce((total, value) => total + Buffer.byteLength(value) + 1, 0) +
    (argumentsList.length + Object.keys(environment).length + 2) * 8
  );
}

function aggregateArgumentBudget() {
  const soft = readFileSync("/proc/self/limits", "utf8").match(
    /^Max stack size\s+(\S+)/mu,
  )?.[1];
  const stack = soft === "unlimited" ? Number.POSITIVE_INFINITY : Number(soft);
  if (!(stack > 0)) return 0;
  // Linux caps a quarter of the stack soft limit at 6 MiB and floors it at ARG_MAX.
  return Math.max(Math.min(stack / 4, 6 * 1024 * 1024), 128 * 1024);
}

test("owned launch fails with E2BIG only above the per-string capacity", async (t) => {
  const capacity = ownedArgumentCapacity();
  if (capacity === null) {
    t.skip("The host per-string argument capacity is unavailable.");
    return;
  }
  // Keep the environment isolated even when the test runner enables coverage.
  const environment = { NODE_V8_COVERAGE: "" };
  const ownershipMode = "native-sandbox-provider";
  const launcher = hostSessionLauncher(process.cwd(), { ownershipMode });
  const vector = (length) => ["-e", "", "x".repeat(length)];
  const fitting = vector(capacity - ownedArgumentVectorBytes(vector(0)));
  const oversized = vector(fitting[2].length + 1);
  assert.equal(ownedArgumentVectorBytes(fitting), capacity);
  // The supervisor receives grace, target, encoded vector, extra descriptors,
  // a UUID owner token and the deadline marker after the launcher arguments.
  const launchArguments = (target) => [
    ...launcher.arguments,
    "1000",
    process.execPath,
    JSON.stringify(target),
    "0",
    "0".repeat(36),
    "-",
  ];
  // Node adds these variables when spawn opens the supervisor's IPC channel.
  const supervisorEnvironment = {
    ...environment,
    NODE_CHANNEL_FD: "3",
    NODE_CHANNEL_SERIALIZATION_MODE: "json",
  };
  const launcherFootprint = (target) =>
    argumentFootprint(
      launcher.file,
      [launcher.file, ...launchArguments(target)],
      supervisorEnvironment,
    );
  const oversizedFootprint = launcherFootprint(oversized);
  assert.equal(oversizedFootprint, launcherFootprint(fitting) + 1);
  if (oversizedFootprint >= aggregateArgumentBudget()) {
    t.skip("The stack soft limit leaves no aggregate argument headroom.");
    return;
  }
  const launch = (target) =>
    executeOwnedProcess(process.execPath, target, {
      env: environment,
      onProcess: async () => {},
      ownershipMode,
      resolveLauncher: hostSessionLauncher,
    });
  assert.deepEqual(await launch(fitting), { stdout: "", stderr: "" });
  await assert.rejects(launch(oversized), { code: "E2BIG" });
  // The same aggregate footprint split below the per-string limit launches.
  const base = [process.execPath, "-e", ""];
  let remaining =
    oversizedFootprint - argumentFootprint(process.execPath, base, environment);
  const count = Math.ceil(remaining / capacity) + 1;
  const chunks = [];
  for (let index = count; index > 0; index -= 1) {
    const length = Math.floor(remaining / index) - 9;
    chunks.push("y".repeat(length));
    remaining -= length + 9;
  }
  const control = [...base, ...chunks];
  assert.equal(
    argumentFootprint(process.execPath, control, environment),
    oversizedFootprint,
  );
  assert.ok(chunks.every((chunk) => Buffer.byteLength(chunk) < capacity));
  const child = spawn(process.execPath, control.slice(1), {
    env: environment,
    stdio: "ignore",
  });
  assert.deepEqual(await once(child, "close"), [0, null]);
});

test(
  "the managed Codex query deadline retires an already started silent command",
  { timeout: 5_000 },
  async (t) => {
    const directory = await mkdtemp(join(tmpdir(), "owned-codex-discovery-"));
    t.after(() => rm(directory, { recursive: true, force: true }));
    const cwd = `${directory}/`;
    const executable = join(directory, "codex");
    await writeFile(
      executable,
      '#!/bin/sh\nprintf "started\\n" >&2\nexec sleep 60\n',
      { mode: 0o700 },
    );
    const start = process.hrtime.bigint();
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const processes = [];
    const child = spawnOwnedProcess(
      executable,
      ["-C", cwd, "mcp", "list", "--json"],
      {
        cwd,
        ownershipMode: "codex-mcp-discovery",
        resolveLauncher: hostSessionLauncher,
        deadlineNs: String(start + 30_000_000_000n),
        monotonicNow: () => start,
        onProcess: async (pid) => {
          processes.push(pid);
        },
      },
    );
    t.after(() => child.kill("SIGKILL"));
    const [started] = await Promise.race([
      once(child.stderr, "data"),
      child.ownedCompletion.then(() =>
        assert.fail("Query exited before its deadline."),
      ),
    ]);
    assert.equal(String(started), "started\n");
    assert.deepEqual(processes, [child.ownedPid]);
    t.mock.timers.tick(30_000);
    await child.ownedCompletion;
    assert.deepEqual(processes, [child.ownedPid, null]);
  },
);

test(
  "owned Git preflight runs after registration outlasts its command budget",
  { timeout: 5_000 },
  async (t) => {
    const directory = await mkdtemp(join(tmpdir(), "owned-git-preflight-"));
    const controller = new AbortController();
    const gate = Promise.withResolvers();
    let execution;
    t.after(async () => {
      controller.abort();
      gate.resolve();
      await execution?.catch(() => {});
      await rm(directory, { recursive: true, force: true });
    });
    const repo = realpathSync(directory);
    // Ambient Git settings cannot redirect the fixture or the owned query.
    const env = {
      ...Object.fromEntries(
        Object.entries(process.env).filter(
          ([name]) => !name.startsWith("GIT_"),
        ),
      ),
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: "/dev/null",
    };
    assert.equal(
      spawnSync("git", ["init", "--quiet", "--template=", repo], {
        env,
        stdio: "ignore",
      }).status,
      0,
    );
    let now = process.hrtime.bigint();
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const entered = Promise.withResolvers();
    const registrations = [];
    execution = executeOwnedProcess(
      "git",
      ["-C", repo, "rev-parse", "--absolute-git-dir", "--git-common-dir"],
      {
        cwd: repo,
        env,
        ownershipMode: "claude-git-metadata",
        timeout: 1_000,
        signal: controller.signal,
        monotonicNow: () => now,
        resolveLauncher: (cwd, options) =>
          resolveOwnedProcessLauncher(cwd, {
            ...options,
            bubblewrap: process.execPath,
            cache: new Map(),
            namespaceId: "pid:[987654321]",
            probe: () => ({ status: 1 }),
          }),
        async onProcess(pid) {
          registrations.push(pid);
          if (pid === null) return;
          entered.resolve();
          await gate.promise;
        },
      },
    );
    await Promise.race([
      entered.promise,
      execution.then(() =>
        assert.fail("The query settled before registration."),
      ),
    ]);
    // Registration outlasts the command budget but stays within preparation.
    now += 2_000_000_000n;
    t.mock.timers.tick(2_000);
    gate.resolve();
    const { stdout } = await execution;
    const lines = stdout.trim().split("\n");
    assert.equal(lines.length, 2);
    for (const line of lines)
      assert.equal(resolve(repo, line), realpathSync(join(repo, ".git")));
    assert.equal(registrations.length, 2);
    assert.ok(Number.isSafeInteger(registrations[0]));
    assert.equal(registrations[1], null);
  },
);

test("the standalone Codex query retires without bubblewrap or a canonical cwd spelling", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "standalone-codex-query-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const executable = join(directory, "codex");
  await writeFile(executable, "#!/bin/sh\nprintf '[]\\n'\n", { mode: 0o700 });
  const cwd = `${directory}/.`;
  const registrations = [];
  const result = await executeOwnedProcess(
    executable,
    ["-C", cwd, "mcp", "list", "--json"],
    {
      cwd,
      ownershipMode: "standalone-codex-mcp-discovery",
      deadlineNs: String(process.hrtime.bigint() + 30_000_000_000n),
      resolveLauncher: (cwd, options) =>
        resolveOwnedProcessLauncher(cwd, { ...options, bubblewrap: null }),
      async onProcess(pid) {
        registrations.push(pid);
      },
    },
  );
  assert.deepEqual(result, { stdout: "[]\n", stderr: "" });
  assert.equal(registrations.length, 2);
  assert.ok(Number.isSafeInteger(registrations[0]));
  assert.equal(registrations[1], null);
});

test("scratch moves use the executable bound before the writable checkout changed", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "owned-scratch-move-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const attemptName =
    "agent-runner-codex-workspace-11111111-1111-4111-8111-111111111111";
  const attempt = join(directory, attemptName);
  const retirement = join(directory, "retirement");
  const parked = join(retirement, "entry");
  const checkout = join(directory, "checkout");
  await Promise.all([mkdir(attempt), mkdir(retirement), mkdir(checkout)]);
  const runtimeHelper = join(checkout, "scratch-rename");
  await copyFile(
    new URL(
      `../../src/platform/linux/native/scratch-rename-${process.arch}`,
      import.meta.url,
    ),
    runtimeHelper,
  );
  // Model a runtime path that can be read but cannot be directly executed.
  await chmod(runtimeHelper, 0o400);
  await assert.rejects(access(runtimeHelper, constants.X_OK), {
    code: "EACCES",
  });
  const options = {
    source: runtimeHelper,
    roots: [directory],
    assertOutside(path) {
      assert.equal(dirname(path), directory);
    },
  };
  const executable = await bindScratchExecutable(options);
  t.after(() => executable.close());
  const replacement = join(checkout, "replacement");
  await writeFile(replacement, "#!/bin/sh\nexit 87\n", { mode: 0o700 });
  await rename(replacement, runtimeHelper);
  assert.equal(await bindScratchExecutable(options), null);
  const handles = await Promise.all(
    [directory, attempt, retirement].map((path) => open(path)),
  );
  t.after(() => Promise.all(handles.map((handle) => handle.close())));
  const [parent, root, slot] = handles.map(({ fd }) => fd);
  const owner = await handles[1].stat({ bigint: true });
  const registrations = [];
  await withScratchRetirement(
    {
      attemptName,
      parent,
      root,
      retirement: slot,
      executable,
      async onProcess(pid) {
        registrations.push(pid);
      },
    },
    async (move) => {
      for (const name of ["first", "second"]) {
        const source = join(attempt, name);
        await mkdir(source);
        await writeFile(join(source, "payload"), name);
        const original = await lstat(source, { bigint: true });
        const request = {
          root: false,
          parent: [],
          name,
          device: String(owner.dev),
          inode: String(owner.ino),
        };
        if (name === "first") {
          await mkdir(parked);
          const existing = await lstat(parked, { bigint: true });
          await assert.rejects(move(request), /rename was refused/u);
          assert.equal(
            (await lstat(parked, { bigint: true })).ino,
            existing.ino,
          );
          assert.equal(
            (await lstat(source, { bigint: true })).ino,
            original.ino,
          );
          assert.equal(await readFile(join(source, "payload"), "utf8"), name);
          await rm(parked, { recursive: true });
        }
        await move(request);
        await assert.rejects(lstat(source), { code: "ENOENT" });
        assert.equal((await lstat(parked, { bigint: true })).ino, original.ino);
        await rm(parked, { recursive: true });
      }
    },
    {
      spawn(file, args, options) {
        assert.equal(file, "/proc/self/fd/6");
        assert.deepEqual(options.env, {});
        return spawnOwnedProcess(file, args, options);
      },
    },
  );
  assert.equal(registrations.length, 2);
  assert.ok(Number.isSafeInteger(registrations[0]));
  assert.equal(registrations[1], null);
});

test("scratch helper refusal leaves no named preparation entries", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "scratch-helper-refusal-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  let probes = 0;
  let staged;
  const binding = await bindScratchExecutable({
    roots: [directory],
    openTemporary() {
      throw Object.assign(new Error("Anonymous files unsupported"), {
        code: "EOPNOTSUPP",
      });
    },
    beforeUnlink(entry) {
      staged = entry;
    },
    probeExecutable() {
      probes++;
      assert.throws(() => lstatSync(staged), { code: "ENOENT" });
      return {
        status: null,
        error: Object.assign(new Error("No execution"), { code: "EACCES" }),
      };
    },
  });
  assert.equal(binding, null);
  assert.equal(probes, 1);
  assert.deepEqual(await readdir(directory), []);
});

test("scratch helper deadline fences named staging after a late anonymous open", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "scratch-deadline-open-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const opening = Promise.withResolvers();
  const finish = Promise.withResolvers();
  const staging = bindScratchExecutable({
    roots: [directory],
    async openTemporary() {
      opening.resolve();
      await finish.promise;
      throw Object.assign(new Error("Anonymous files unsupported"), {
        code: "EOPNOTSUPP",
      });
    },
    beforeUnlink() {
      assert.fail("Expired staging cannot issue a named fallback.");
    },
    probeExecutable() {
      assert.fail("Expired staging cannot launch a probe.");
    },
  });
  const rejected = assert.rejects(staging, /preparation did not settle/u);
  try {
    await opening.promise;
    t.mock.timers.tick(10_000);
    await rejected;
  } finally {
    finish.resolve();
  }
  assert.deepEqual(await readdir(directory), []);
});

test("scratch helper teardown rejects an unconfirmed descriptor close", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "scratch-deadline-close-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const closing = Promise.withResolvers();
  const closed = Promise.withResolvers();
  const staging = bindScratchExecutable({
    roots: [directory],
    openTemporary() {
      return {
        stat() {
          throw new Error("Cannot verify the anonymous copy.");
        },
        close() {
          closing.resolve();
          return closed.promise;
        },
      };
    },
    probeExecutable() {
      assert.fail("Uncertain teardown cannot launch a probe.");
    },
  });
  const rejected = assert.rejects(staging, /teardown did not settle/u);
  try {
    await closing.promise;
    t.mock.timers.tick(5_000);
    await rejected;
  } finally {
    closed.resolve();
  }
});

test("named scratch staging uses a protected parent and leaves it empty", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "scratch-helper-staging-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const shared = join(directory, "shared");
  const privateRoot = join(directory, "private");
  await Promise.all([mkdir(shared), mkdir(privateRoot, { mode: 0o700 })]);
  await chmod(shared, 0o777);
  const staged = [];
  const executable = await bindScratchExecutable({
    roots: [shared, privateRoot],
    openTemporary() {
      throw Object.assign(new Error("Anonymous files unsupported"), {
        code: "EOPNOTSUPP",
      });
    },
    beforeUnlink(entry) {
      staged.push(dirname(entry));
    },
  });
  t.after(() => executable.close());
  assert.deepEqual(staged, [privateRoot]);
  assert.deepEqual(await readdir(shared), []);
  assert.deepEqual(await readdir(privateRoot), []);
});

test("scratch executable cleanup does not unlink through a substituted private directory name", async (t) => {
  const directory = await mkdtemp(
    join(tmpdir(), "scratch-helper-substitution-"),
  );
  t.after(() => rm(directory, { recursive: true, force: true }));
  await chmod(directory, 0o1777);
  const displaced = join(directory, "displaced");
  let replacement;
  await assert.rejects(
    bindScratchExecutable({
      roots: [directory],
      openTemporary() {
        throw Object.assign(new Error("Anonymous files unsupported"), {
          code: "EOPNOTSUPP",
        });
      },
      beforeUnlink(entry) {
        renameSync(entry, displaced);
        mkdirSync(entry);
        replacement = join(entry, "helper");
        writeFileSync(replacement, "unrelated");
      },
    }),
    /Scratch executable staging directory changed/u,
  );
  assert.equal(await readFile(replacement, "utf8"), "unrelated");
  await access(join(displaced, "helper"));
});

test(
  "owner loss retires an in-flight scratch move",
  { timeout: 8_000 },
  async (t) => {
    const directory = await mkdtemp(
      join(tmpdir(), "owned-scratch-owner-loss-"),
    );
    t.after(() => rm(directory, { recursive: true, force: true }));
    const attemptName =
      "agent-runner-codex-workspace-11111111-1111-4111-8111-111111111111";
    const attempt = join(directory, attemptName);
    const source = join(attempt, "source");
    const retirement = join(directory, "retirement");
    const started = join(directory, "started");
    const preload = join(directory, "mover.cjs");
    await Promise.all([mkdir(source, { recursive: true }), mkdir(retirement)]);
    const original = await lstat(source, { bigint: true });
    // Hold a synthetic move through the real supervisor until the owner dies.
    const payload = `
    process.stdin.once("data", () => {
      require("node:fs").writeFileSync(${JSON.stringify(started)}, String(process.pid));
      setTimeout(() => {}, 4_000);
    });
  `;
    await writeFile(
      preload,
      `
    if (process.argv[1] === "session") {
      const child = require("node:child_process");
      const spawn = child.spawn;
      child.spawn = (file, args, options) => file === "/proc/self/fd/6"
        ? spawn(process.execPath, ["-e", ${JSON.stringify(payload)}], options)
        : spawn(file, args, options);
    }
  `,
    );
    const script = `
    import { open } from "node:fs/promises";
    import { bindScratchExecutable, withScratchRetirement, spawnOwnedProcess } from ${JSON.stringify(pathToFileURL(OWNED_PROCESS_MODULE).href)};
    const parent = await open(${JSON.stringify(directory)});
    const root = await open(${JSON.stringify(attempt)});
    const retirement = await open(${JSON.stringify(retirement)});
    const { dev, ino } = await root.stat({ bigint: true });
    const executable = await bindScratchExecutable({ roots: [${JSON.stringify(directory)}] });
    await withScratchRetirement({
      attemptName: ${JSON.stringify(attemptName)}, parent: parent.fd,
      root: root.fd, retirement: retirement.fd, executable,
      onProcess: async (pid, proof) => {
        if (pid !== null) process.send({ pid, identity: proof.processIdentity });
      },
    }, (move) => move({ root: false, parent: [], name: "source", device: String(dev), inode: String(ino) }), {
      spawn: (file, args, options) => spawnOwnedProcess(file, args, {
        ...options, descendantGraceMs: 100,
        env: { NODE_OPTIONS: ${JSON.stringify(`--require="${preload}"`)} },
      }),
    });
  `;
    const owner = spawn(
      process.execPath,
      ["--input-type=module", "-e", script],
      {
        stdio: ["ignore", "ignore", "ignore", "ipc"],
      },
    );
    t.after(() => owner.kill("SIGKILL"));
    const exit = once(owner, "exit");
    const [{ pid, identity }] = await Promise.race([
      once(owner, "message"),
      exit.then(() => assert.fail("Scratch owner exited before registration.")),
    ]);
    const moverPid = Number(await waitForFile(started, 3_000));
    const moverIdentity = await readProcessIdentity(moverPid);
    assert.ok(moverIdentity);
    owner.kill("SIGKILL");
    assert.deepEqual(await exit, [null, "SIGKILL"]);
    await Promise.all([
      waitForProcessRetirement(pid, identity, 3_000),
      waitForProcessRetirement(moverPid, moverIdentity, 3_000),
    ]);
    assert.equal((await lstat(source, { bigint: true })).ino, original.ino);
    await assert.rejects(lstat(join(retirement, "entry")), { code: "ENOENT" });
  },
);
