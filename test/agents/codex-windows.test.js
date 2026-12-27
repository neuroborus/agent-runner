import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { rename, writeFile } from "node:fs/promises";
import { join, win32 } from "node:path";
import { createInterface } from "node:readline";
import { PassThrough } from "node:stream";
import test from "node:test";

import {
  CodexAdapterError,
  createCodexAdapter,
} from "../../src/agents/codex/index.js";
import {
  completedTurn,
  directoryWorkspace,
  isolatedConfiguration,
  request,
} from "./codex-fixture.js";

const IMAGE_DIRECTORY = "C:\\tools";
const IMAGE_PATH = win32.join(IMAGE_DIRECTORY, "codex.exe");
const IMAGE = Object.freeze({
  volume: 1n,
  fileId: 2n,
  size: 3n,
  lastWrite: 4n,
});
const HELP =
  "--disable --enable --listen --strict-config --print-startup-config";
const PROFILE_ARGS = [
  "app-server",
  "--strict-config",
  "--print-startup-config",
];
const READ_ONLY = {
  code: "ERR_UNSUPPORTED_CODEX_CAPABILITY",
  diagnosticClass: "capability_windows_read_only",
};
const POLICY = {
  code: "ERR_CODEX_ISOLATION",
  diagnosticClass: "isolation_workspace_policy",
};
const INVALID_OPTIONS = { code: "ERR_INVALID_CODEX_OPTIONS" };
const PROFILE = "agent_runner_directory";
const MXC = {
  code: "ERR_CODEX_ISOLATION",
  diagnosticClass: "isolation_windows_sandbox",
};
const RETIRED = Object.freeze({ state: "retired", receipt: {}, cleared: true });
const SYSTEM_ENVIRONMENT = Object.freeze({ SYSTEMROOT: "C:\\Windows" });
const SHELL_POLICY =
  'shell_environment_policy={inherit="all",ignore_default_excludes=false,' +
  'exclude=[],set={SYSTEMROOT="C:\\\\Windows"},include_only=["HOME",' +
  '"LOGNAME","PATH","SHELL","USER","AGENT_RUNNER_OWNED_PROCESS",' +
  '"SYSTEMROOT"],experimental_use_profile=false}';
const SHELL_ENVIRONMENT = {
  code: "ERR_CODEX_ISOLATION",
  diagnosticClass: "isolation_shell_environment",
};

function appServer(options, messages, { respond, retainedFailure }) {
  const child = new EventEmitter();
  child.stdin = new PassThrough();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  const lines = createInterface({ input: child.stdin });
  const send = (message) => child.stdout.write(`${JSON.stringify(message)}\n`);

  lines.on("line", (line) => {
    const message = JSON.parse(line);
    messages.push(message);
    const { id, method, params } = message;
    if (id === undefined) return;

    let result;
    switch (method) {
      case "initialize":
        result = {};
        break;
      case "config/read":
        result = {
          config: {
            ...isolatedConfiguration(SYSTEM_ENVIRONMENT),
            windows: { sandbox: "mxc" },
            default_permissions: PROFILE,
            permissions: {
              [PROFILE]: {
                filesystem: {
                  ":root": "read",
                  ":workspace_roots": { ".": "read" },
                },
                network: { enabled: false },
              },
            },
          },
        };
        break;
      case "thread/start":
      case "thread/resume":
      case "thread/fork":
        result = {
          cwd: options.cwd,
          activePermissionProfile: { id: PROFILE, extends: null },
          thread:
            method === "thread/fork"
              ? { id: "child", forkedFromId: params.threadId }
              : { id: params.threadId ?? "fresh-thread" },
        };
        break;
      case "turn/start":
        result = { turn: { id: "turn" } };
        break;
      default:
        assert.fail(`Unexpected App Server request: ${method}`);
    }
    const reply = respond?.(message, result) ?? { result };
    send({ id, ...reply });
    if (method === "turn/start" && reply.result !== undefined)
      send(completedTurn(params.threadId, "turn"));
  });

  const eof = new Promise((resolve) => lines.once("close", resolve));
  child.kill = () => child.stdin.end();
  child.ownedCompletion = Promise.resolve().then(async () => {
    await options.onProcess(456);
    if (retainedFailure !== undefined) {
      child.ownedContainmentRetained = true;
      child.ownedDisposition = { state: "retained" };
      throw retainedFailure;
    }
    await eof;
    const outcome = { type: "close", exitCode: 0, signal: null };
    child.ownedOutcomeBeforeTermination = outcome;
    child.emit("exit", 0, null);
    await options.onProcess(null);
    child.stdout.end();
    child.stderr.end();
    child.emit("close", 0, null);
    child.ownedDisposition = RETIRED;
    return { outcome };
  });
  return child;
}

function createFixture({
  afterBind,
  bindFailure,
  executeProbe,
  executeDiscovery,
  env = { Path: IMAGE_DIRECTORY, GIT_DIR: "ignored" },
  identity = () => IMAGE,
  respond,
  retainedFailure,
  retirementFailure,
  spawnFailure,
  version = "0.179.0",
} = {}) {
  const bindings = [];
  const calls = [];
  const spawns = [];
  const adapter = createCodexAdapter({
    env,
    resolveExecutable(provider) {
      assert.equal(provider, "codex");
      return {
        platform: "windows",
        async bind(options) {
          if (bindFailure) throw bindFailure;
          let state = "active";
          const record = {
            options,
            retireCalls: 0,
            verifyCalls: 0,
            lose() {
              state = "lost";
            },
            retain() {
              state = "custody-retained";
            },
            binding: Object.freeze({
              path: IMAGE_PATH,
              platform: "windows",
              imageDirectory: IMAGE_DIRECTORY,
              workingDirectory: options.workingDirectory?.path ?? null,
              identity: identity(),
              systemEnvironment: SYSTEM_ENVIRONMENT,
              get state() {
                return state;
              },
              async verify() {
                assert.equal(state, "active");
                record.verifyCalls += 1;
              },
              async retire() {
                record.retireCalls += 1;
                if (retirementFailure) {
                  state = "retirement-unproved";
                  throw retirementFailure;
                }
                state = "retired";
              },
            }),
          };
          bindings.push(record);
          await afterBind?.(record);
          return record.binding;
        },
      };
    },
    execute() {
      assert.fail("Windows probes must never use bare execution.");
    },
    spawnProcess(file, args, options) {
      const record = bindings.find(
        ({ binding }) => binding === options.executableBinding,
      );
      assert.equal(record.binding.state, "active");
      const messages = [];
      spawns.push({ file, args, options, messages });
      if (spawnFailure !== undefined) throw spawnFailure;
      if (retainedFailure !== undefined) record.retain();
      return appServer(options, messages, { respond, retainedFailure });
    },
    async executeOwnedDiscovery(file, args, options) {
      const record = bindings.find(
        ({ binding }) => binding === options.executableBinding,
      );
      assert.equal(record.binding.state, "active");
      calls.push({ file, args, options, verifyCalls: record.verifyCalls });
      if (options.ownershipMode === "codex-mcp-discovery") {
        return executeDiscovery === undefined
          ? completeDiscovery(options)
          : executeDiscovery(options, record);
      }
      if (executeProbe) return executeProbe(args, options, record);
      assert.equal(await options.onProcess(123), true);
      await options.onProcess(null);
      options.onDisposition(RETIRED);
      return {
        stdout: args[0] === "--version" ? `codex-cli ${version}\n` : HELP,
        stderr: "",
      };
    },
  });
  return { adapter, bindings, calls, spawns };
}

async function completeDiscovery({ onProcess, onDisposition }) {
  await onProcess(123);
  await onProcess(null);
  onDisposition(RETIRED);
  return {
    stdout: '[{"name":"configured-server","enabled":true}]',
    stderr: "",
  };
}

test("Windows Codex refuses run and ineligible probes before workspace inspection", async (t) => {
  const { cwd, workspacePolicy } = await directoryWorkspace(t);
  const { adapter, bindings, calls, spawns } = createFixture();
  await rename(cwd, `${cwd}-moved`);

  await assert.rejects(
    adapter.run(request({ cwd, workspacePolicy })),
    READ_ONLY,
  );
  const options = { cwd, workspacePolicy, onProcess() {} };
  for (const ineligible of [
    { workspacePolicy: undefined },
    { access: "workspace-write" },
    {
      access: "local-commit",
      authorizationId: "fixture-authorization",
      commit: {
        expectedHead: "a".repeat(40),
        message: "fix(test): correct fixture",
      },
    },
  ])
    await assert.rejects(
      adapter.run(request({ ...options, ...ineligible })),
      READ_ONLY,
    );
  await assert.rejects(adapter.run(request(options)), POLICY);
  await assert.rejects(adapter.probe(), READ_ONLY);
  await assert.rejects(adapter.probe({ access: "read-only" }), READ_ONLY);
  assert.equal(await adapter.canReadFiles({ access: "read-only" }), false);
  for (const access of [undefined, "local-commit", "workspace-write"]) {
    const options = { access, workspacePolicy };
    await assert.rejects(() => adapter.probe(options), READ_ONLY);
    assert.equal(await adapter.canReadFiles(options), false);
  }
  for (const options of [
    { access: "unknown", workspacePolicy },
    {
      access: "local-commit",
      workspacePolicy: { ...workspacePolicy, stateRoot: "relative" },
    },
  ]) {
    assert.throws(() => adapter.probe(options), INVALID_OPTIONS);
    await assert.rejects(adapter.canReadFiles(options), INVALID_OPTIONS);
  }
  await assert.rejects(
    adapter.probe({ access: "read-only", workspacePolicy }),
    POLICY,
  );
  assert.deepEqual(bindings, []);
  assert.deepEqual(calls, []);
  assert.deepEqual(spawns, []);
});

test("Windows Codex probes one held image and exposes only directory read access", async (t) => {
  const { workspacePolicy, input, source, configuration, control } =
    await directoryWorkspace(t, { sourceName: "[reference].md" });
  const { adapter, bindings, calls } = createFixture();
  const options = { access: "read-only", workspacePolicy };
  const capabilities = await adapter.probe({
    ...options,
    profile: "lab",
    model: "fixture-model",
    effort: "high",
    contextSize: "200000",
  });
  const [{ binding, options: bindingOptions, retireCalls }] = bindings;
  assert.deepEqual(bindingOptions.env, {
    Path: IMAGE_DIRECTORY,
    GIT_TERMINAL_PROMPT: "0",
  });
  assert.equal(Object.hasOwn(bindingOptions, "workingDirectory"), false);
  const forbidden = new Set(bindingOptions.forbiddenPaths);
  for (const path of [
    workspacePolicy.workspacePath,
    workspacePolicy.stateRoot,
    workspacePolicy.taskPath,
    input,
    source,
    configuration,
    control,
    ...workspacePolicy.artifactPaths,
    ...workspacePolicy.infrastructurePaths,
  ])
    assert.ok(forbidden.has(path), path);
  assert.deepEqual(
    calls.map(({ args }) => args),
    [
      ["--version"],
      ["app-server", "--help"],
      ["--profile", "lab", ...PROFILE_ARGS],
    ],
  );
  for (const { file, options } of calls) {
    assert.equal(file, IMAGE_PATH);
    assert.equal(options.cwd, IMAGE_DIRECTORY);
    assert.equal(options.ownershipMode, "ordinary");
    assert.equal(options.executableBinding, binding);
    assert.equal(options.timeout, 10_000);
    assert.equal(options.maxBuffer, 1024 * 1024);
    assert.deepEqual(options.env, bindingOptions.env);
  }
  assert.equal(retireCalls, 1);
  assert.equal(binding.state, "retired");
  assert.equal(capabilities.version, "0.179.0");
  for (const key of ["readOnly", "declaredWorkspace", "structuredOutput"])
    assert.equal(capabilities[key], true);
  for (const key of ["workspaceWrite", "autonomousWrite", "localCommit"])
    assert.equal(capabilities[key], false);
  assert.deepEqual(capabilities.policyReceipt.supportedAccess, ["read-only"]);
  assert.equal(
    await adapter.canReadFiles({ ...options, paths: [input] }),
    true,
  );
  assert.equal(calls.length, 3);
  assert.ok(bindings.every(({ binding }) => binding.state === "retired"));
});

test("Windows Codex translates an executable refusal before probing", async (t) => {
  const { workspacePolicy } = await directoryWorkspace(t);
  const { adapter, calls } = createFixture({
    bindFailure: Object.assign(new Error("Fixture resolution failure"), {
      code: "ERR_PROVIDER_EXECUTABLE_UNAVAILABLE",
      reason: "forbidden",
    }),
  });
  await assert.rejects(
    adapter.probe({ access: "read-only", workspacePolicy }),
    {
      code: "ERR_UNSUPPORTED_CODEX_CAPABILITY",
      diagnosticClass: "capability_windows_executable",
      message: "Windows Codex executable unavailable: forbidden.",
    },
  );
  assert.deepEqual(calls, []);
});

test("Windows Codex retires an unused binding after profile snapshot failure", async (t) => {
  const { cwd, workspacePolicy } = await directoryWorkspace(t);
  const { adapter, bindings, calls } = createFixture({
    afterBind: () => rename(cwd, `${cwd}-moved`),
  });
  await assert.rejects(
    adapter.probe({ access: "read-only", workspacePolicy }),
    POLICY,
  );
  assert.equal(bindings[0].retireCalls, 1);
  assert.equal(bindings[0].binding.state, "retired");
  assert.deepEqual(calls, []);
});

test("Windows Codex verifies the workspace snapshot after native probes", async (t) => {
  const { input, workspacePolicy } = await directoryWorkspace(t);
  const { adapter, bindings } = createFixture({
    async executeProbe(args, options) {
      if (args[0] === "app-server")
        await writeFile(input, "Unexpected change\n");
      options.onDisposition({ state: "retired", receipt: {}, cleared: true });
      return { stdout: args[0] === "--version" ? "codex-cli 0.179.0" : HELP };
    },
  });
  await assert.rejects(
    adapter.probe({ access: "read-only", workspacePolicy }),
    POLICY,
  );
  assert.equal(bindings[0].binding.state, "retired");
});

test("Windows Codex rejects an old version before querying App Server help", async (t) => {
  const { workspacePolicy } = await directoryWorkspace(t);
  const { adapter, bindings, calls } = createFixture({ version: "0.178.9" });
  await assert.rejects(
    adapter.probe({ access: "read-only", workspacePolicy }),
    {
      code: "ERR_UNSUPPORTED_CODEX_VERSION",
    },
  );
  assert.deepEqual(
    calls.map(({ args }) => args),
    [["--version"]],
  );
  assert.equal(bindings[0].binding.state, "retired");
});

test("Windows Codex settles a failed probe by its disposition", async (t) => {
  const { workspacePolicy } = await directoryWorkspace(t);
  for (const state of ["not-started", "retired", "retained"]) {
    await t.test(state, async () => {
      const refusal = new Error("Fixture launch failure");
      const { adapter, bindings, calls } = createFixture({
        executeProbe(_args, { onDisposition }, record) {
          if (state === "retained") record.retain();
          onDisposition({ state });
          throw refusal;
        },
      });
      await assert.rejects(
        adapter.probe({ access: "read-only", workspacePolicy, profile: "lab" }),
        (error) => {
          assert.equal(error.cause, refusal);
          assert.equal(
            error.code,
            state === "retained"
              ? "ERR_CODEX_ISOLATION"
              : "ERR_CODEX_UNAVAILABLE",
          );
          if (state === "retained")
            assert.equal(
              error.ownershipDiagnostic.site,
              "adapter-resource-custody",
            );
          return true;
        },
      );
      assert.equal(calls.length, 1);
      assert.equal(bindings[0].retireCalls, state === "retained" ? 0 : 1);
      assert.equal(
        bindings[0].binding.state,
        state === "retained" ? "custody-retained" : "retired",
      );
    });
  }
});

test("Windows Codex refuses successful probes when binding retirement is unproved", async (t) => {
  const { workspacePolicy } = await directoryWorkspace(t);
  const retirementFailure = new Error("Fixture anchor retirement failure");
  const { adapter, bindings } = createFixture({ retirementFailure });
  await assert.rejects(
    adapter.probe({ access: "read-only", workspacePolicy }),
    (error) => {
      assert.equal(error.code, "ERR_CODEX_ISOLATION");
      assert.equal(error.cause, retirementFailure);
      assert.equal(error.ownershipDiagnostic.site, "adapter-resource-custody");
      return true;
    },
  );
  assert.equal(bindings[0].binding.state, "retirement-unproved");
});

test("Windows Codex caches capability and selected profile proofs by image identity", async (t) => {
  const { workspacePolicy } = await directoryWorkspace(t);
  let identity = IMAGE;
  const { adapter, bindings, calls } = createFixture({
    identity: () => identity,
    afterBind({ options }) {
      assert.equal(options.forbiddenPaths.includes(null), false);
    },
  });
  const options = {
    access: "read-only",
    workspacePolicy: { ...workspacePolicy, taskPath: undefined },
  };
  const probe = (profile) => adapter.probe({ ...options, profile });
  await probe("first");
  identity = { ...IMAGE };
  await probe("first");
  await probe("second");
  for (const key of Object.keys(IMAGE)) {
    identity = { ...IMAGE, [key]: IMAGE[key] + 1n };
    await probe("first");
  }
  const firstProfile = ["--profile", "first", ...PROFILE_ARGS];
  const fullProbe = [["--version"], ["app-server", "--help"], firstProfile];
  assert.deepEqual(
    calls.map(({ args }) => args),
    [
      ...fullProbe,
      ["--profile", "second", ...PROFILE_ARGS],
      ...Object.keys(IMAGE).flatMap(() => fullProbe),
    ],
  );
  assert.ok(
    bindings.every(
      ({ binding, retireCalls }) =>
        binding.state === "retired" && retireCalls === 1,
    ),
  );
});

test("Windows Codex runs the read-only App Server with explicit MXC and one bound image", async (t) => {
  const { cwd, workspacePolicy } = await directoryWorkspace(t);
  const { adapter, bindings, calls, spawns } = createFixture();
  const storageForbiddenPaths = [join(cwd, "additional-protected-path")];
  const registrations = [];
  const result = await adapter.run(
    request({
      cwd,
      workspacePolicy,
      storageForbiddenPaths,
      profile: "lab",
      onProcess(pid) {
        registrations.push(pid);
      },
    }),
  );
  assert.equal(result.output, "done");
  assert.deepEqual(registrations, [123, null, 456, null]);
  assert.equal(bindings.length, 1);
  const [record] = bindings;
  assert.equal(record.options.workingDirectory.path, cwd);
  assert.equal(typeof record.options.workingDirectory.identity.inode, "string");
  assert.ok(record.options.forbiddenPaths.includes(storageForbiddenPaths[0]));
  assert.equal(record.retireCalls, 1);
  assert.equal(record.binding.state, "retired");
  assert.deepEqual(
    calls.map(({ args }) => args),
    [
      ["--version"],
      ["app-server", "--help"],
      ["--profile", "lab", ...PROFILE_ARGS],
      ["--profile", "lab", "-C", cwd, "mcp", "list", "--json"],
    ],
  );
  const discovery = calls.at(-1);
  assert.equal(discovery.verifyCalls, 2);
  assert.equal(discovery.options.ownershipMode, "codex-mcp-discovery");
  assert.ok(BigInt(discovery.options.deadlineNs) > 0n);
  assert.equal(spawns.length, 1);
  const [spawn] = spawns;
  assert.equal(spawn.options.ownershipMode, "native-sandbox-provider");
  assert.deepEqual(spawn.options.stdio, ["pipe", "pipe", "pipe"]);
  for (const launch of [...calls, spawn]) {
    assert.equal(launch.file, IMAGE_PATH);
    assert.equal(launch.options.executableBinding, record.binding);
    assert.equal(
      launch.options.cwd,
      launch.options.ownershipMode === "ordinary" ? IMAGE_DIRECTORY : cwd,
    );
  }
  assert.deepEqual(spawn.args.slice(-2), ["-c", 'windows.sandbox="mxc"']);
  assert.ok(spawn.args.includes(SHELL_POLICY));
  assert.ok(spawn.args.includes("mcp_servers.configured-server.enabled=false"));
  const thread = spawn.messages.find(({ method }) => method === "thread/start");
  assert.equal(thread.params.approvalPolicy, "never");
  const turn = spawn.messages.find(({ method }) => method === "turn/start");
  assert.equal(turn.params.permissions, PROFILE);
  assert.equal(Object.hasOwn(turn.params, "sandboxPolicy"), false);
  assert.equal(
    spawn.messages.some(({ method }) => method === "windowsSandbox/readiness"),
    false,
  );

  await adapter.probe({ access: "read-only", workspacePolicy, profile: "lab" });
  assert.equal(calls.length, 4);
  assert.equal(bindings[1].binding.workingDirectory, null);
});

test("Windows Codex keeps an ambient SystemRoot out of the shell policy", async (t) => {
  const { cwd, workspacePolicy } = await directoryWorkspace(t);
  const { adapter, bindings, calls, spawns } = createFixture({
    env: { Path: IMAGE_DIRECTORY, SystemRoot: "D:\\ambient" },
  });
  const result = await adapter.run(
    request({ cwd, workspacePolicy, onProcess() {} }),
  );
  assert.equal(result.output, "done");
  const env = {
    Path: IMAGE_DIRECTORY,
    SystemRoot: "D:\\ambient",
    GIT_TERMINAL_PROMPT: "0",
  };
  assert.deepEqual(bindings[0].options.env, env);
  assert.deepEqual(
    [...new Set(calls.map(({ options }) => options.ownershipMode))],
    ["ordinary", "codex-mcp-discovery"],
  );
  assert.equal(spawns.length, 1);
  for (const launch of [...calls, ...spawns])
    assert.deepEqual(launch.options.env, env);
  assert.deepEqual(
    spawns[0].args.filter((argument) =>
      argument.startsWith("shell_environment_policy="),
    ),
    [SHELL_POLICY],
  );
});

test("Windows Codex verifies the same binding before fresh reconstruction", async (t) => {
  const { cwd, workspacePolicy } = await directoryWorkspace(t);
  const { adapter, bindings, calls, spawns } = createFixture({
    respond({ method }) {
      if (method === "thread/resume")
        return { error: { code: -32000, message: "missing" } };
    },
  });
  let freshCalls = 0;
  const result = await adapter.run(
    request({
      cwd,
      workspacePolicy,
      onProcess() {},
      onFreshSession() {
        freshCalls += 1;
      },
      session: { mode: "continue", id: "previous" },
    }),
  );
  assert.equal(result.sessionId, "fresh-thread");
  assert.equal(freshCalls, 1);
  assert.equal(bindings.length, 1);
  assert.equal(bindings[0].retireCalls, 1);
  const discovery = calls.filter(
    ({ options }) => options.ownershipMode === "codex-mcp-discovery",
  );
  assert.deepEqual(
    discovery.map(({ verifyCalls }) => verifyCalls),
    [2, 3],
  );
  assert.equal(spawns.length, 2);
  for (const launch of [...discovery, ...spawns])
    assert.equal(launch.options.executableBinding, bindings[0].binding);
});

test("Windows Codex retires the binding after a run profile or synchronous spawn refusal", async (t) => {
  await t.test("profile snapshot fails before any launch", async (t) => {
    const { cwd, workspacePolicy } = await directoryWorkspace(t);
    const { adapter, bindings, calls, spawns } = createFixture({
      afterBind: () => rename(cwd, `${cwd}-moved`),
    });
    await assert.rejects(
      adapter.run(request({ cwd, workspacePolicy, onProcess() {} })),
      POLICY,
    );
    assert.deepEqual(calls, []);
    assert.deepEqual(spawns, []);
    assert.equal(bindings[0].retireCalls, 1);
  });

  await t.test(
    "App Server spawn refuses before a child is returned",
    async (t) => {
      const { cwd, workspacePolicy } = await directoryWorkspace(t);
      const spawnFailure = Object.assign(
        new Error("Fixture pre-launch refusal"),
        { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
      );
      const { adapter, bindings, spawns } = createFixture({ spawnFailure });
      await assert.rejects(
        adapter.run(request({ cwd, workspacePolicy, onProcess() {} })),
        { cause: spawnFailure },
      );
      assert.equal(spawns.length, 1);
      assert.equal(bindings[0].retireCalls, 1);
      assert.equal(bindings[0].binding.state, "retired");
    },
  );
});

test("Windows Codex retries MCP discovery only with retryable failure and settled custody", async (t) => {
  const { cwd, workspacePolicy } = await directoryWorkspace(t);
  const cases = [
    { name: "proved non-start", state: "not-started", retry: true },
    {
      name: "retired and cleared",
      state: "retired",
      cleared: true,
      retry: true,
    },
    { name: "clear failed", state: "retired", cleared: false },
    {
      name: "registration still pending",
      state: "retired",
      cleared: true,
      pending: true,
    },
    {
      name: "post-retirement verification failed",
      state: "retired",
      cleared: true,
      reason: "changed",
    },
    { name: "anchor lost", state: "retired", cleared: true, reason: "lost" },
    { name: "retained custody", state: "retained" },
  ];
  for (const { name, state, cleared, pending, reason, retry } of cases) {
    await t.test(name, async () => {
      const failure = new Error("Fixture MCP discovery failure");
      if (reason !== undefined)
        Object.assign(failure, {
          code: "ERR_PROVIDER_EXECUTABLE_UNAVAILABLE",
          reason,
        });
      let attempts = 0;
      const { adapter, bindings, spawns } = createFixture({
        async executeDiscovery(options, record) {
          attempts += 1;
          if (attempts === 2) return completeDiscovery(options);
          if (state === "retained") record.retain();
          try {
            if (state === "retired") {
              await options.onProcess(123);
              if (!pending) await options.onProcess(null);
            }
            if (reason === "lost") record.lose();
          } finally {
            options.onDisposition({ state, cleared });
          }
          throw failure;
        },
      });
      const run = adapter.run(
        request({
          cwd,
          workspacePolicy,
          onProcess(pid) {
            if (pid === null && cleared === false) throw failure;
          },
        }),
      );
      if (retry) {
        assert.equal((await run).output, "done");
      } else {
        await assert.rejects(run, (error) => {
          if (pending) {
            assert.equal(error.code, "ERR_EXECUTION_PROCESS_UNVERIFIABLE");
            assert.equal(error.cause, failure);
          } else {
            assert.equal(error, failure);
          }
          return true;
        });
      }
      assert.equal(attempts, retry ? 2 : 1);
      assert.equal(spawns.length, retry ? 1 : 0);
      assert.equal(bindings[0].retireCalls, state === "retained" ? 0 : 1);
    });
  }
});

test("Windows Codex preserves App Server custody failure and prevents fresh reconstruction", async (t) => {
  const { cwd, workspacePolicy } = await directoryWorkspace(t);
  const retainedFailure = new CodexAdapterError("Fixture custody failure", {
    code: "ERR_CODEX_SESSION_UNAVAILABLE",
    recoverable: true,
  });
  const { adapter, bindings, spawns } = createFixture({ retainedFailure });
  await assert.rejects(
    adapter.run(
      request({
        cwd,
        workspacePolicy,
        onProcess() {},
        onFreshSession() {
          assert.fail("Unproved custody cannot be retried.");
        },
      }),
    ),
    (error) => error === retainedFailure,
  );
  assert.equal(spawns.length, 1);
  assert.equal(bindings[0].binding.state, "custody-retained");
  assert.equal(bindings[0].retireCalls, 0);
});

test("Windows Codex refuses a successful turn when binding retirement is unproved", async (t) => {
  const { cwd, workspacePolicy } = await directoryWorkspace(t);
  const retirementFailure = new Error("Fixture anchor retirement failure");
  const { adapter, bindings, spawns } = createFixture({ retirementFailure });
  await assert.rejects(
    adapter.run(request({ cwd, workspacePolicy, onProcess() {} })),
    (error) => {
      assert.equal(error.code, "ERR_CODEX_ISOLATION");
      assert.equal(error.cause, retirementFailure);
      assert.equal(error.ownershipDiagnostic.site, "adapter-resource-custody");
      return true;
    },
  );
  assert.ok(spawns[0].messages.some(({ method }) => method === "turn/start"));
  assert.equal(bindings[0].binding.state, "retirement-unproved");
});

test("Windows Codex verifies the shell policy, MXC and the exact profile before selecting a thread", async (t) => {
  const { cwd, workspacePolicy } = await directoryWorkspace(t);
  for (const { name, change, error } of [
    {
      name: "shell policy without SYSTEMROOT",
      change(config) {
        config.shell_environment_policy =
          isolatedConfiguration().shell_environment_policy;
      },
      error: SHELL_ENVIRONMENT,
    },
    {
      name: "shell policy with an ambient SYSTEMROOT",
      change(config) {
        config.shell_environment_policy = isolatedConfiguration({
          SYSTEMROOT: "D:\\ambient",
        }).shell_environment_policy;
      },
      error: SHELL_ENVIRONMENT,
    },
    {
      name: "missing MXC",
      change: (config) => delete config.windows,
      error: MXC,
    },
    {
      name: "legacy sandbox",
      change(config) {
        config.windows.sandbox = "elevated";
      },
      error: MXC,
    },
    {
      name: "wrong profile",
      change(config) {
        config.default_permissions = "other";
      },
      error: POLICY,
    },
    {
      name: "non-null credentials",
      change(config) {
        config.permissions[PROFILE].credentials = { source: "synthetic" };
      },
      error: POLICY,
    },
  ]) {
    await t.test(name, async () => {
      const { adapter, spawns, bindings } = createFixture({
        respond({ method }, result) {
          if (method !== "config/read") return;
          change(result.config);
          return { result };
        },
      });
      await assert.rejects(
        adapter.run(request({ cwd, workspacePolicy, onProcess() {} })),
        error,
      );
      assert.deepEqual(
        spawns[0].messages.map(({ method }) => method),
        ["initialize", "initialized", "config/read"],
      );
      assert.equal(bindings[0].binding.state, "retired");
    });
  }
});

test("Windows Codex treats unset profile credentials as omitted", async (t) => {
  const { cwd, workspacePolicy } = await directoryWorkspace(t);
  const { adapter, spawns } = createFixture({
    respond({ method }, result) {
      if (method !== "config/read") return;
      result.config.permissions[PROFILE].credentials = null;
      return { result };
    },
  });
  const result = await adapter.run(
    request({ cwd, workspacePolicy, onProcess() {} }),
  );
  assert.equal(result.output, "done");
  assert.ok(spawns[0].messages.some(({ method }) => method === "thread/start"));
});

test("Windows Codex checks profile selection and cwd on thread start, fork and resume", async (t) => {
  const { cwd, workspacePolicy } = await directoryWorkspace(t);
  for (const { method, mode, change } of [
    {
      method: "thread/start",
      change(result) {
        result.activePermissionProfile.id = "other";
      },
    },
    {
      method: "thread/fork",
      mode: "fork",
      change(result) {
        result.activePermissionProfile.extends = "other";
      },
    },
    {
      method: "thread/resume",
      mode: "continue",
      change(result) {
        result.cwd = join(result.cwd, "other");
      },
    },
  ]) {
    await t.test(method, async () => {
      const { adapter, spawns, bindings } = createFixture({
        respond(message, result) {
          if (message.method !== method) return;
          assert.equal(message.params.permissions, PROFILE);
          assert.equal(message.params.cwd, cwd);
          change(result);
          return { result };
        },
      });
      await assert.rejects(
        adapter.run(
          request({
            cwd,
            workspacePolicy,
            onProcess() {},
            session: mode === undefined ? undefined : { mode, id: "source" },
          }),
        ),
        POLICY,
      );
      assert.equal(spawns.length, 1);
      assert.equal(spawns[0].messages.at(-1).method, method);
      assert.equal(bindings[0].binding.state, "retired");
    });
  }
});

if (process.platform === "linux") {
  test("A null executable resolver keeps Codex launches and permissions on the Linux route", async (t) => {
    const { cwd, workspacePolicy, permissions } = await directoryWorkspace(t);
    const calls = [];
    const adapter = createCodexAdapter({
      resolveExecutable: () => null,
      async execute(file, args) {
        assert.equal(file, "codex");
        if (args[0] === "--version")
          return { stdout: "codex-cli 0.179.0", stderr: "" };
        if (args.includes("mcp"))
          return {
            stdout: '[{"name":"configured-server","enabled":true}]',
            stderr: "",
          };
        return { stdout: HELP, stderr: "" };
      },
      spawnProcess(file, args, options) {
        assert.equal(file, "codex");
        assert.equal(options.executableBinding, undefined);
        assert.ok(args.every((arg) => !arg.startsWith("windows.sandbox=")));
        return appServer(options, calls, {
          respond({ method }, result) {
            if (method !== "config/read") return;
            delete result.config.windows;
            result.config.shell_environment_policy =
              isolatedConfiguration().shell_environment_policy;
            Object.assign(result.config, permissions("read-only"));
            return { result };
          },
        });
      },
    });
    const result = await adapter.run(
      request({ cwd, workspacePolicy, onProcess() {} }),
    );
    assert.equal(result.output, "done");
  });

  test("a null executable resolver keeps Codex probes on the bare CLI route", async (t) => {
    const { workspacePolicy, input } = await directoryWorkspace(t);
    const calls = [];
    const adapter = createCodexAdapter({
      resolveExecutable: () => null,
      async execute(file, args) {
        calls.push([file, ...args]);
        return { stdout: args[0] === "--version" ? "codex-cli 0.164.0" : HELP };
      },
      executeOwnedDiscovery() {
        assert.fail("Linux capability probes must keep the existing executor.");
      },
    });
    const options = { access: "read-only", workspacePolicy };
    for (const access of [undefined, "local-commit"]) {
      assert.throws(
        () => adapter.probe({ access, workspacePolicy }),
        INVALID_OPTIONS,
      );
      await assert.rejects(
        adapter.canReadFiles({ access, workspacePolicy, paths: [input] }),
        INVALID_OPTIONS,
      );
    }
    assert.equal(
      (await adapter.probe({ ...options, profile: "lab" })).readOnly,
      true,
    );
    assert.equal(
      await adapter.canReadFiles({ ...options, paths: [input] }),
      true,
    );
    assert.deepEqual(calls, [
      ["codex", "--version"],
      ["codex", "app-server", "--help"],
      ["codex", "--profile", "lab", ...PROFILE_ARGS],
    ]);
  });
}
