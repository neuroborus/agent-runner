import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  chmod,
  mkdir,
  open,
  readFile,
  rename,
  unlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import { hostname } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  createRuntimeAdmission,
  prepareRuntime,
} from "../src/runtime/index.js";
import { readRuntimeSelection } from "../src/runtime/selection.js";
import { createRunStore } from "../src/state/index.js";
import { runtimeFixture, runtimeFixtureDirectory } from "./support/index.js";

const APPLICATION = `
import { readFile, writeFile } from "node:fs/promises";
import { getRuntimeContext, RUNTIME_PAYLOAD_ENV } from "./runtime/index.js";
async function report() {
  return { marker: (await import("./late.js")).marker,
    dependency: await (await import("sample-dependency")).value(),
    guide: await readFile(new URL("../docs/OPERATOR_GUIDE.md", import.meta.url), "utf8"),
    context: getRuntimeContext(), consumed: process.env[RUNTIME_PAYLOAD_ENV] === undefined };
}
export async function main() {
  if (process.argv[2] === "resume") {
    await writeFile(process.env.FIXTURE_RECEIPT, JSON.stringify(await report()));
    return 0;
  }
  process.on("message", () => {});
  const command = new Promise(resolve => process.once("message", resolve));
  process.send({ type: "ready", context: getRuntimeContext() });
  const action = await command;
  try {
    const before = await report();
    if (action === "detach") {
      const { createDetachedLauncher } = await import("./mcp/index.js");
      const exited = Promise.withResolvers();
      await createDetachedLauncher()("00000000-0000-4000-8000-000000000001", null,
        { onExit(code, signal) { exited.resolve({ code, signal }); } });
      const exit = await exited.promise;
      process.send({ type: "complete", before, child: JSON.parse(await readFile(process.env.FIXTURE_RECEIPT, "utf8")), exit });
    } else {
      const { createDetachedLauncher } = await import("./mcp/index.js");
      await createDetachedLauncher({ spawnProcess() {
        process.send({ type: "unexpected-spawn" });
        throw new Error("A damaged payload must not spawn a child");
      } })("00000000-0000-4000-8000-000000000001");
      process.send({ type: "unexpected-launch" });
    }
  } catch (error) { process.send({ type: "rejected", code: error.code }); }
  process.disconnect();
  return 0;
}
`;

test("running and detached processes stay pinned after outer replacement; drift rejects another launch", async (t) => {
  for (const scenario of ["replace", "drift"]) {
    await t.test(scenario, async (t) => {
      const f = await runtimeFixture(t, {
        application: APPLICATION,
        extraFiles: {
          "src/mcp/index.js":
            'export { createDetachedLauncher } from "./detached.js";\n',
          "src/mcp/detached.js": await readFile(
            new URL("../src/mcp/detached.js", import.meta.url),
          ),
          // The real Linux transport performs the undispatched launch.
          "src/platform/index.js":
            'export { launchDetachedProcess, receiveDetachedDispatch } from "./linux/detached-process.js";\nexport function assertOwnedLaunchAvailable() { throw new Error("No dispatch expected"); }\nexport async function readProcessIdentity() { throw new Error("No dispatch expected"); }\n',
          "src/platform/linux/detached-process.js": await readFile(
            new URL(
              "../src/platform/linux/detached-process.js",
              import.meta.url,
            ),
          ),
          "src/state/index.js":
            "export const normalizeRecoveryDispatch = value => value; export class RunStoreError extends Error { constructor(message, options) { super(message); this.code = options.code; } }\n",
          "src/pipeline-registry.js":
            'export const DETACHED_RUNTIME_COMPATIBILITY_TOKEN = "fixture-runtime";\n',
        },
      });
      const logPath = join(f.directory, "child.stderr");
      const log = await open(logPath, "wx", 0o600);
      const child = spawn(
        process.execPath,
        [join(f.rootPath, "bin/agent-run.js")],
        {
          env: {
            ...process.env,
            HOME: join(f.directory, "home"),
            XDG_DATA_HOME: join(f.directory, "data"),
            FIXTURE_RECEIPT: join(f.directory, "receipt.json"),
          },
          stdio: ["ignore", "ignore", log.fd, "ipc"],
        },
      );
      const exit = new Promise((resolve, reject) => {
        child.once("error", reject);
        child.once("exit", (code, signal) => resolve({ code, signal }));
      });
      const message = () =>
        new Promise((resolve, reject) => {
          const clear = () => {
            child.removeListener("message", receive);
            child.removeListener("exit", stopped);
            child.removeListener("error", failed);
          };
          const receive = (value) => {
            clear();
            resolve(value);
          };
          const failed = (error) => {
            clear();
            reject(error);
          };
          const stopped = async () => {
            clear();
            try {
              reject(
                new Error(
                  (await readFile(logPath, "utf8")) ||
                    "Fixture exited before its message",
                ),
              );
            } catch (error) {
              reject(error);
            }
          };
          child.once("message", receive);
          child.once("exit", stopped);
          child.once("error", failed);
        });
      try {
        const ready = await message();
        assert.equal(ready.type, "ready");
        assert.equal(ready.context.mode, "pinned");
        if (scenario === "replace") {
          await rename(f.rootPath, join(f.directory, "old-installation"));
          await mkdir(f.rootPath);
          await writeFile(
            join(f.rootPath, "package.json"),
            "unusable outer replacement\n",
          );
        } else {
          const path = join(ready.context.rootPath, "src/late.js");
          await chmod(path, 0o600);
          await writeFile(path, 'export const marker = "changed";\n');
          await chmod(path, 0o400);
        }
        const complete = message();
        child.send(scenario === "replace" ? "detach" : "verify");
        const result = await complete;
        if (scenario === "replace") {
          assert.equal(result.type, "complete");
          assert.deepEqual(result.exit, { code: 0, signal: null });
          for (const report of [result.before, result.child]) {
            assert.equal(report.marker, "original");
            assert.equal(report.dependency, "original dependency");
            assert.equal(report.guide, "# Original complete guide\n");
            assert.equal(report.context.rootPath, ready.context.rootPath);
            assert.equal(report.context.payloadId, ready.context.payloadId);
            assert.equal(report.context.installationPath, f.rootPath);
            assert.equal(report.consumed, true);
          }
        } else
          assert.deepEqual(result, {
            type: "rejected",
            code: "ERR_RUNTIME_PAYLOAD",
          });
        assert.deepEqual(await exit, { code: 0, signal: null });
      } finally {
        try {
          if (child.exitCode === null && child.signalCode === null)
            child.kill();
          await exit;
        } finally {
          await log.close();
        }
      }
    });
  }
});

// Each payload reports its frozen identity, then runs this checkout's real
// model-free CLI and STDIO MCP entry under the payload's runtime context. A
// gated launch holds after selection, before admission, until its one-shot IPC
// release, then closes the channel before the application starts.
const DELEGATE = (marker) => `
export async function main() {
  const context = globalThis[Symbol.for("agent-runner.runtime-context")];
  process.stderr.write("fixture-payload ${marker} " + context.payloadId + "\\n");
  if (process.send) {
    await new Promise((resolve) => process.once("message", resolve));
    process.disconnect();
  }
  return (await import(process.env.FIXTURE_APPLICATION)).main();
}
`;
const BOOTSTRAP_MODULES = [
  "src/runtime/capture.js",
  "src/state/runtime-selection/index.js",
  "src/platform/process-facts/index.js",
  "src/platform/linux/process-facts/index.js",
  "src/platform/windows/process-facts/index.js",
  "src/platform/windows/process-facts/powershell.js",
  "src/state/record-publication-contract.js",
  "src/platform/windows/filesystem-host.js",
  "src/platform/windows/filesystem.js",
  "src/platform/windows/private-security.js",
  "src/platform/windows/provider-image-host.js",
  "src/platform/windows/query-creation.js",
  "src/platform/windows/query-image-security.js",
  "src/platform/windows/query-native-open.js",
  "src/platform/windows/query-package-batch.js",
  "src/platform/windows/query-package-fences.js",
  "src/platform/windows/query-package-guards.js",
  "src/platform/windows/query-packages.js",
  "src/platform/windows/query-stock-directory.js",
  "src/platform/windows/query-stock-seal-fixture.js",
  "src/platform/windows/query-stock-seal-security.js",
  "src/platform/windows/query-stock-seal.js",
  "src/platform/windows/query-stock-timestamps.js",
  "src/platform/windows/runtime-package/index.js",
  "src/platform/windows/runtime-package/inventory.js",
  "src/platform/windows/runtime-package/materialization.js",
  "src/platform/windows/runtime-package/observation.js",
  "src/platform/windows/runtime-package/preparation.js",
  "src/platform/windows/runtime-package/publication.js",
  "src/platform/windows/runtime-package/refusal.js",
  "src/platform/windows/state-file-creation-host.js",
  "src/platform/windows/state-filesystem-host.js",
  "src/platform/windows/state-replacement-host.js",
  "src/platform/windows/state-seal-host.js",
  "src/platform/windows/state-storage.js",
];
const identity = (context) =>
  Object.fromEntries(
    [
      "payloadId",
      "rootPath",
      "executablePath",
      "nodePath",
      "nodeVersion",
      "nodeIdentity",
    ].map((key) => [key, context[key]]),
  );

// Isolated model-free child environment without inherited runner bindings.
const fixtureEnvironment = (directory, extra = {}) => ({
  ...Object.fromEntries(
    Object.entries(process.env).filter(
      ([key]) => !key.startsWith("AGENT_RUNNER_"),
    ),
  ),
  HOME: join(directory, "home"),
  XDG_CONFIG_HOME: join(directory, "config"),
  XDG_DATA_HOME: join(directory, "data"),
  XDG_STATE_HOME: join(directory, "state"),
  ...extra,
});

// Every child is killed at this deadline, so each wait on it stays bounded.
const CHILD_DEADLINE_MS = 60_000;

function launch(executable, args, env, { gated = false } = {}) {
  const child = spawn(process.execPath, [executable, ...args], {
    env,
    stdio: ["pipe", "pipe", "pipe", ...(gated ? ["ipc"] : [])],
  });
  const deadline = setTimeout(() => child.kill("SIGKILL"), CHILD_DEADLINE_MS);
  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8").on("data", (chunk) => (stdout += chunk));
  child.stderr.setEncoding("utf8").on("data", (chunk) => (stderr += chunk));
  const closed = new Promise((resolve, reject) => {
    child.once("error", (error) => {
      clearTimeout(deadline);
      reject(error);
    });
    child.once("close", (code, signal) => {
      clearTimeout(deadline);
      resolve({ code, signal, stdout, stderr });
    });
  });
  // Resolves with the first defined `ready()` value; closing first rejects.
  const until = (stream, ready) =>
    new Promise((resolve, reject) => {
      const scan = () => {
        const value = ready();
        if (value === undefined) return;
        stream.off("data", scan);
        resolve(value);
      };
      stream.on("data", scan);
      scan();
      closed.then(
        (result) =>
          reject(new Error(`Fixture closed while waiting: ${result.stderr}`)),
        reject,
      );
    });
  return {
    child,
    closed,
    stderrIncludes: (text) =>
      until(child.stderr, () => (stderr.includes(text) ? true : undefined)),
    release: () =>
      new Promise((resolve, reject) =>
        child.send("release", (error) => (error ? reject(error) : resolve())),
      ),
    async initialize() {
      child.stdin.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-11-25",
            capabilities: {},
            clientInfo: { name: "runtime-fixture", version: "1.0.0" },
          },
        })}\n`,
      );
      const message = await until(child.stdout, () =>
        stdout
          .split("\n")
          .slice(0, -1)
          .map((line) => JSON.parse(line))
          .find(({ id }) => id === 1),
      );
      if (message.error) throw new Error(JSON.stringify(message.error));
      return message.result;
    },
    async retire() {
      child.stdin.end();
      return closed;
    },
    // SIGKILL cannot be handled, so failed-test teardown stays bounded.
    async dispose() {
      if (child.exitCode === null && child.signalCode === null)
        child.kill("SIGKILL");
      await closed.catch(() => {});
    },
  };
}

test("deferred activation keeps the older active payload for overlapping CLI and STDIO MCP owners until the last retires", async (t) => {
  const launcher = await runtimeFixture(t, {
    application: DELEGATE("launcher"),
  });
  const older = await runtimeFixture(t, {
    application: DELEGATE("older"),
    legacyBootstrap: true,
  });
  const next = await runtimeFixture(t, { application: DELEGATE("candidate") });
  const paths = (manifest) => manifest.files.map(({ path }) => path);
  for (const fixture of [launcher, older])
    for (const path of [
      "src/platform/host.js",
      "src/platform/runtime-package/index.js",
      "src/platform/runtime-location/index.js",
      "src/platform/windows/runtime-location/index.js",
    ])
      assert.ok(paths(fixture.manifest).includes(path));
  for (const path of BOOTSTRAP_MODULES) {
    assert.ok(paths(launcher.manifest).includes(path));
    assert.ok(!paths(older.manifest).includes(path));
  }
  const env = fixtureEnvironment(launcher.directory, {
    FIXTURE_APPLICATION: new URL("../src/index.js", import.meta.url).href,
  });
  const stateRoot = join(launcher.directory, "state/agent-runner");
  const selection = async () =>
    JSON.parse(
      await readFile(join(stateRoot, "runtime-admission/runtime.json"), "utf8"),
    );
  const executable = join(launcher.rootPath, "bin/agent-run.js");
  const store = createRunStore({ stateRoot });
  const olderContext = await prepareRuntime(older);
  const candidate = await prepareRuntime(next);
  assert.equal(
    (
      await createRuntimeAdmission({
        runStore: store,
        context: olderContext,
      }).activate(olderContext)
    ).status,
    "active",
  );
  const marker = (name, context) =>
    `fixture-payload ${name} ${context.payloadId}\n`;
  const children = [];
  const start = (args, options) => {
    const child = launch(executable, args, env, options);
    children.push(child);
    return child;
  };
  const assertHelp = (result, name, context) => {
    assert.deepEqual(
      { code: result.code, signal: result.signal, stderr: result.stderr },
      { code: 0, signal: null, stderr: marker(name, context) },
    );
    assert.match(result.stdout, /agent-run mcp/u);
  };
  const cli = async (name, context) =>
    assertHelp(await start(["--help"]).closed, name, context);
  // An in-process older-payload user defers the candidate before any child
  // starts.
  const holding = Promise.withResolvers();
  const leave = Promise.withResolvers();
  const holder = createRuntimeAdmission({
    runStore: store,
    context: olderContext,
  }).withAdmission("cli", async () => {
    holding.resolve();
    await leave.promise;
  });
  try {
    await Promise.race([holding.promise, holder]);
    // Exercise the older bootstrap with its own manifest and isolated state.
    const olderLaunch = launch(
      join(older.rootPath, "bin/agent-run.js"),
      ["--help"],
      fixtureEnvironment(older.directory, {
        FIXTURE_APPLICATION: env.FIXTURE_APPLICATION,
      }),
    );
    children.push(olderLaunch);
    assertHelp(await olderLaunch.closed, "older", olderContext);

    const operation = randomUUID();
    const deferred = await createRuntimeAdmission({
      runStore: store,
      context: candidate,
    }).activate(candidate, { id: operation });
    assert.equal(deferred.status, "deferred");
    const assertDeferred = async (users) => {
      const state = await selection();
      assert.deepEqual(state.active, identity(olderContext));
      assert.deepEqual(state.pending, identity(candidate));
      assert.equal(state.pendingOperation, operation);
      assert.equal(state.users.length, users);
    };
    await assertDeferred(1);
    // A real admission publication that replaces the projection during a
    // startup read is proved by the reader and retried, so the startup still
    // selects and admits the active payload while the operation stays bound.
    const { revision } = await selection();
    let reads = 0;
    const raced = await readRuntimeSelection(stateRoot, {
      onProjectionBoundary: async (stage) => {
        if (stage !== "read" || (reads += 1) > 1) return;
        await createRuntimeAdmission({
          runStore: store,
          context: olderContext,
        }).withAdmission("cli", async () => {});
      },
    });
    assert.equal(reads, 2);
    assert.deepEqual(raced, identity(olderContext));
    assert.ok((await selection()).revision > revision);
    assert.equal(
      await createRuntimeAdmission({
        runStore: store,
        context: olderContext,
      }).withAdmission("cli", async () => "admitted"),
      "admitted",
    );
    await assertDeferred(1);
    // A fresh CLI launch selects the active payload and stays in flight across
    // two independent STDIO MCP initializations; only then does it admit. Each
    // release follows every startup read it could race, because admission
    // atomically replaces the selection file.
    const gated = start(["--help"], { gated: true });
    await gated.stderrIncludes(marker("older", olderContext));
    const owners = [
      start(["mcp"], { gated: true }),
      start(["mcp"], { gated: true }),
    ];
    await Promise.all(
      owners.map((owner) =>
        owner.stderrIncludes(marker("older", olderContext)),
      ),
    );
    await Promise.all(owners.map((owner) => owner.release()));
    for (const result of await Promise.all(
      owners.map((owner) => owner.initialize()),
    ))
      assert.equal(result.protocolVersion, "2025-11-25");
    assert.equal(gated.child.exitCode, null, "The CLI launch is still open");
    await assertDeferred(3);
    await gated.release();
    assertHelp(await gated.closed, "older", olderContext);
    await assertDeferred(3);
    leave.resolve();
    await holder;
    await assertDeferred(2);
    const first = await owners[0].retire();
    assert.deepEqual([first.code, first.signal], [0, null]);
    assert.equal(first.stderr, marker("older", olderContext));
    await assertDeferred(1);
    await cli("older", olderContext);
    await assertDeferred(1);
    const last = await owners[1].retire();
    assert.deepEqual([last.code, last.signal], [0, null]);
    assert.equal(last.stderr, marker("older", olderContext));
    await assertDeferred(0);
    await cli("candidate", candidate);
    const admitted = await selection();
    assert.deepEqual(admitted.active, identity(candidate));
    assert.equal(admitted.pending, null);
    assert.equal(admitted.pendingOperation, null);
    assert.equal(admitted.activeOperation, operation);
    assert.deepEqual(admitted.users, []);
  } finally {
    // Settle every child and the holder before fixture-directory cleanup.
    await Promise.allSettled(children.map((child) => child.dispose()));
    leave.resolve();
    await Promise.allSettled([holder]);
  }
});

test("startup selection classifies controlled owners and rejects malformed bindings before peer probes or application import", async (t) => {
  const BOOT = "11111111-1111-4111-8111-111111111111";
  const runtime = (id) => ({
    payloadId: id.repeat(64),
    rootPath: `/payloads/${id}`,
    executablePath: `/payloads/${id}/bin/agent-run.js`,
    nodePath: "/node/bin/node",
    nodeVersion: "v24.1.0",
    nodeIdentity: { dev: "1", ino: "2", size: "3", mtimeNs: "4", ctimeNs: "5" },
  });
  const owner = (pid, overrides = {}) => ({
    pid,
    hostname: "fixture-host",
    processIdentity: { bootId: BOOT, startTicks: String(pid) },
    namespace: "pid:[42]",
    ...overrides,
  });
  const user = (pid, overrides = {}) => ({
    id: randomUUID(),
    runtime: runtime("a"),
    kind: "mcp",
    owner: owner(pid),
    ...overrides,
  });
  const record = (overrides = {}) => ({
    schemaVersion: 2,
    revision: 3,
    lastOperation: `activate:${randomUUID()}`,
    active: runtime("a"),
    activeOperation: randomUUID(),
    pending: runtime("b"),
    pendingOperation: randomUUID(),
    users: [],
    ...overrides,
  });
  const root = await runtimeFixtureDirectory(t);
  const stateRoot = join(root, "state");
  await mkdir(join(stateRoot, "runtime-admission"), {
    recursive: true,
    mode: 0o700,
  });
  const path = join(stateRoot, "runtime-admission/runtime.json");
  const live = new Set([101, 202]);
  const replaced = new Set();
  const unavailable = new Set();
  const probes = [];
  const observations = {
    hostName: "fixture-host",
    processId: 101,
    processIsAlive: async (pid) => {
      probes.push(pid);
      return live.has(pid);
    },
    processIdentity: async (pid) => {
      if (pid !== 101) probes.push(pid);
      return unavailable.has(pid)
        ? null
        : {
            bootId: BOOT,
            startTicks: String(pid + (replaced.has(pid) ? 1 : 0)),
          };
    },
    processNamespace: async () => "pid:[42]",
  };
  const select = async (value) => {
    await writeFile(path, JSON.stringify(value), { mode: 0o600 });
    probes.length = 0;
    live.clear();
    live.add(101).add(202);
    replaced.clear();
    unavailable.clear();
    return readRuntimeSelection(stateRoot, observations);
  };

  const v1 = record();
  delete v1.activeOperation;
  delete v1.pendingOperation;
  assert.deepEqual(
    await select({ ...v1, schemaVersion: 1, users: [user(202)] }),
    runtime("a"),
  );
  assert.deepEqual(probes, []);
  assert.deepEqual(
    await select(
      record({ pendingOperation: null, pending: null, users: [user(202)] }),
    ),
    runtime("a"),
  );
  assert.deepEqual(probes, []);
  assert.deepEqual(await select(record()), runtime("b"));
  assert.deepEqual(probes, []);
  assert.deepEqual(await select(record({ users: [user(202)] })), runtime("a"));
  assert.deepEqual(probes, [202, 202]);

  const bound = record({ users: [user(202)] });
  for (const [name, change, expected] of [
    ["dead", () => live.delete(202), [202]],
    ["reused", () => replaced.add(202), [202, 202]],
  ]) {
    await writeFile(path, JSON.stringify(bound), { mode: 0o600 });
    probes.length = 0;
    change();
    assert.deepEqual(
      await readRuntimeSelection(stateRoot, observations),
      runtime("b"),
      name,
    );
    assert.deepEqual(probes, expected, name);
    live.add(202);
    replaced.clear();
  }
  assert.deepEqual(
    await select(
      record({
        users: [
          user(202, {
            owner: owner(202, {
              processIdentity: {
                bootId: "22222222-2222-4222-8222-222222222222",
                startTicks: "202",
              },
            }),
          }),
        ],
      }),
    ),
    runtime("b"),
    "a same-host prior boot retires its owner without a PID probe",
  );
  assert.deepEqual(probes, []);

  await writeFile(path, JSON.stringify(bound), { mode: 0o600 });
  probes.length = 0;
  unavailable.add(202);
  await assert.rejects(readRuntimeSelection(stateRoot, observations), {
    code: "ERR_RUNTIME_OWNER_UNVERIFIABLE",
  });
  unavailable.clear();
  for (const overrides of [
    { namespace: "pid:[7]" },
    { hostname: "other-host" },
  ]) {
    await assert.rejects(
      select(record({ users: [user(202, { owner: owner(202, overrides) })] })),
      { code: "ERR_RUNTIME_OWNER_UNVERIFIABLE" },
    );
    assert.deepEqual(probes, [], JSON.stringify(overrides));
  }

  const malformed = [
    record({ pendingOperation: "operation" }),
    record({ pending: null }),
    record({ active: null, activeOperation: null }),
    record({ pending: runtime("a"), users: [user(202)] }),
    record({ users: [user(202), user(303, { runtime: runtime("b") })] }),
    record({ users: [user(202), user(303, { kind: "daemon" })] }),
    record({ users: [user(202), user(303, { id: "user" })] }),
    (() => {
      const duplicate = user(303);
      return record({ users: [user(202), duplicate, duplicate] });
    })(),
    record({
      users: [user(202), user(303, { owner: owner(303, { pid: 0 }) })],
    }),
    record({
      users: [user(202), user(303, { owner: owner(303, { pid: 2 ** 31 }) })],
    }),
    record({ lastOperation: `activate:${"-".repeat(36)}`, users: [user(202)] }),
    record({
      pending: { ...runtime("b"), payloadId: ["b".repeat(64)] },
      users: [user(202)],
    }),
    (() => {
      const operation = randomUUID();
      return record({
        activeOperation: operation,
        pendingOperation: operation,
        users: [user(202)],
      });
    })(),
  ];
  for (const value of malformed) {
    await assert.rejects(select(value));
    assert.deepEqual(probes, [], JSON.stringify(value));
  }

  // The reader proves each retried replacement from fresh observations at
  // every boundary: after open, after the read and between the descriptor and
  // path checks. In-place changes, including a same-length edit with restored
  // mtime before a rename, disappearance after a retry and endless replacement
  // all fail closed.
  const content = JSON.stringify(bound);
  const replacement = join(stateRoot, "runtime-admission/.runtime.json.tmp");
  const publish = async () => {
    await writeFile(replacement, content, { mode: 0o600 });
    await rename(replacement, path);
  };
  const rewrite = () => writeFile(path, ` ${content}`);
  const editRetired = async () => {
    const edited = content.replace('"revision":3', '"revision":4');
    assert.equal(edited.length, content.length);
    await writeFile(path, edited);
    await utimes(path, 1000, 1000);
    await publish();
  };
  // Restores the original bytes and mtime after the descriptor observed an
  // in-place change, then replaces the path.
  const restoreAndPublish = async () => {
    await writeFile(path, content);
    await utimes(path, 1000, 1000);
    await publish();
  };
  // Each entry holds one attempt's boundary actions.
  const readWith = async (attempts) => {
    await writeFile(path, content, { mode: 0o600 });
    await utimes(path, 1000, 1000);
    let opened = 0;
    try {
      return {
        value: await readRuntimeSelection(stateRoot, {
          ...observations,
          onProjectionBoundary: async (stage) => {
            if (stage === "opened") opened += 1;
            await attempts[opened - 1]?.[stage]?.();
          },
        }),
        opened,
      };
    } catch (error) {
      return { error, opened };
    }
  };
  for (const stage of ["opened", "read", "inspected"])
    assert.deepEqual(
      await readWith([{ [stage]: publish }]),
      { value: runtime("a"), opened: 2 },
      stage,
    );
  const changed = (error) =>
    error?.code === "ERR_RUNTIME_PAYLOAD" &&
    error.message === "Runtime input changed while reading.";
  for (const attempts of [
    [{ read: rewrite }],
    [{ read: publish }, { read: rewrite }],
    [{ read: editRetired }],
    [{ read: rewrite, inspected: restoreAndPublish }],
  ]) {
    const { error, opened } = await readWith(attempts);
    assert.ok(changed(error), String(error));
    assert.equal(opened, attempts.length);
  }
  let read = await readWith([{ read: publish }, { read: () => unlink(path) }]);
  assert.equal(read.error?.message, "Runtime input disappeared while reading.");
  assert.equal(read.opened, 2);
  read = await readWith(Array(9).fill({ read: publish }));
  assert.equal(
    read.error?.message,
    "Runtime input was replaced while reading.",
  );
  assert.equal(read.error.code, "ERR_RUNTIME_PAYLOAD");
  assert.equal(read.opened, 9);
  // The descriptor-bound read survives a moved admission directory, but the
  // final binding check then fails instead of reporting no selection.
  const directory = join(stateRoot, "runtime-admission");
  try {
    read = await readWith([
      { read: () => rename(directory, `${directory}.moved`) },
    ]);
  } finally {
    await rename(`${directory}.moved`, directory).catch(() => {});
  }
  assert.equal(
    read.error?.message,
    "Runtime selection disappeared after it was read.",
  );
  assert.equal(read.opened, 1);

  // Real verified active and pending payloads report their module load, so a
  // rejected launch proves failure before any application import.
  const LOADED = (name) =>
    `process.stderr.write("fixture-loaded ${name}\\n");\nexport async function main() { return 0; }\n`;
  const launcher = await runtimeFixture(t, { application: LOADED("launcher") });
  const [active, pending] = await Promise.all(
    ["active", "pending"].map(async (name) =>
      identity(
        await prepareRuntime(
          await runtimeFixture(t, { application: LOADED(name) }),
        ),
      ),
    ),
  );
  const bootId = (
    await readFile("/proc/sys/kernel/random/boot_id", "utf8")
  ).trim();
  // A same-host prior-boot owner retires without a peer probe.
  const retired = {
    pid: 1,
    hostname: hostname(),
    processIdentity: {
      bootId: `${bootId.startsWith("0") ? "1" : "0"}${bootId.slice(1)}`,
      startTicks: "1",
    },
    namespace: "pid:[1]",
  };
  const launchRecord = (overrides = {}) => ({
    schemaVersion: 2,
    revision: 3,
    lastOperation: `activate:${randomUUID()}`,
    active,
    activeOperation: randomUUID(),
    pending,
    pendingOperation: randomUUID(),
    users: [{ id: randomUUID(), runtime: active, kind: "mcp", owner: retired }],
    ...overrides,
  });
  const launchState = join(
    launcher.directory,
    "state/agent-runner/runtime-admission",
  );
  await mkdir(launchState, { recursive: true, mode: 0o700 });
  const rejected = {
    code: 1,
    signal: null,
    stdout: "",
    stderr:
      "Application payload could not be verified; no command was started.\n",
  };
  for (const [value, expected] of [
    [
      launchRecord(),
      { ...rejected, code: 0, stderr: "fixture-loaded pending\n" },
    ],
    [launchRecord({ pendingOperation: "operation" }), rejected],
    [
      (() => {
        const operation = randomUUID();
        return launchRecord({
          activeOperation: operation,
          pendingOperation: operation,
        });
      })(),
      rejected,
    ],
    [
      launchRecord({
        users: [
          { id: randomUUID(), runtime: pending, kind: "mcp", owner: retired },
        ],
      }),
      rejected,
    ],
  ]) {
    await writeFile(join(launchState, "runtime.json"), JSON.stringify(value), {
      mode: 0o600,
    });
    assert.deepEqual(
      await launch(
        join(launcher.rootPath, "bin/agent-run.js"),
        ["--help"],
        fixtureEnvironment(launcher.directory),
      ).closed,
      expected,
    );
  }
});
