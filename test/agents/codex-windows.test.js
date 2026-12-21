import assert from "node:assert/strict";
import { rename, writeFile } from "node:fs/promises";
import { win32 } from "node:path";
import test from "node:test";

import { createCodexAdapter } from "../../src/agents/codex/index.js";
import { directoryWorkspace, request } from "./codex-fixture.js";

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

function createFixture({
  afterBind,
  bindFailure,
  executeProbe,
  identity = () => IMAGE,
  retirementFailure,
  version = "0.179.0",
} = {}) {
  const bindings = [];
  const calls = [];
  const adapter = createCodexAdapter({
    env: { Path: IMAGE_DIRECTORY, GIT_DIR: "ignored" },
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
            retain() {
              state = "custody-retained";
            },
            binding: Object.freeze({
              path: IMAGE_PATH,
              platform: "windows",
              imageDirectory: IMAGE_DIRECTORY,
              workingDirectory: null,
              identity: identity(),
              get state() {
                return state;
              },
              async verify() {
                assert.equal(state, "active");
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
    spawnProcess() {
      assert.fail("Windows probes must never spawn an App Server.");
    },
    async executeOwnedDiscovery(file, args, options) {
      const record = bindings.find(
        ({ binding }) => binding === options.executableBinding,
      );
      assert.equal(record.binding.state, "active");
      calls.push({ file, args, options });
      if (executeProbe) return executeProbe(args, options, record);
      assert.equal(await options.onProcess(123), true);
      await options.onProcess(null);
      options.onDisposition({ state: "retired", receipt: {}, cleared: true });
      return {
        stdout: args[0] === "--version" ? `codex-cli ${version}\n` : HELP,
        stderr: "",
      };
    },
  });
  return { adapter, bindings, calls };
}

test("Windows Codex refuses run and ineligible probes before workspace inspection", async (t) => {
  const { cwd, workspacePolicy } = await directoryWorkspace(t);
  const { adapter, bindings, calls } = createFixture();
  await rename(cwd, `${cwd}-moved`);

  await assert.rejects(
    adapter.run(request({ cwd, workspacePolicy })),
    READ_ONLY,
  );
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

for (const state of ["not-started", "retired", "retained"]) {
  test(`Windows Codex settles a failed probe with disposition ${state}`, async (t) => {
    const { workspacePolicy } = await directoryWorkspace(t);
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
