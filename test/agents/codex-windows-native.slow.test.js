import assert from "node:assert/strict";
import { realpathSync } from "node:fs";
import {
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import test from "node:test";

import { assertDirectoryConfiguration } from "../../src/agents/codex/directory-policy.js";
import {
  CodexAdapterError,
  createCodexAdapter,
} from "../../src/agents/codex/index.js";
import {
  executeOwnedProcess,
  providerExecutableResolver,
  spawnOwnedProcess,
} from "../../src/platform/index.js";
import { createWorkspaceService } from "../../src/workspace/index.js";

const windowsX64 = process.platform === "win32" && process.arch === "x64";
const input = "sample.txt";
const sample = "windows-codex-sample";
const marker = "write-marker.txt";
const server = "fixture-server";
const profile = "agent_runner_directory";

async function createLab(t) {
  const parent = realpathSync
    .native(tmpdir())
    .replace(/^[a-z](?=:)/u, (drive) => drive.toUpperCase());
  const root = await mkdtemp(join(parent, "agent-runner-codex-"));
  let safeToRemove = true;
  t.after(async () => {
    if (!safeToRemove) {
      t.diagnostic(`Retained lab pending retirement evidence: ${root}`);
      return;
    }
    await rm(root, { recursive: true });
    await assert.rejects(lstat(root), { code: "ENOENT" });
  });
  const cwd = join(root, "workspace");
  await mkdir(cwd);
  await writeFile(join(cwd, input), sample);
  return {
    root,
    request: {
      access: "read-only",
      cwd,
      signal: t.signal,
      workspacePolicy: {
        kind: "directory",
        workspacePath: cwd,
        inputPaths: [join(cwd, input)],
        stateRoot: join(root, "state"),
      },
    },
    async withCustody(operation, bindings) {
      const firstBinding = bindings?.length;
      safeToRemove = false;
      // Workspace inspection and snapshots close separate anchor sessions.
      // A rejected adapter call can leave their retirement unproved even
      // when the executable binding retired.
      const result = await operation();
      const issued = bindings?.slice(firstBinding);
      safeToRemove =
        issued === undefined ||
        (issued.length > 0 && issued.every(({ state }) => state === "retired"));
      return result;
    },
  };
}

function codexEnvironment(home) {
  const env = { ...process.env };
  for (const name of Object.keys(env)) {
    if (
      ["CODEX_HOME", "CODEX_API_KEY", "OPENAI_API_KEY"].includes(
        name.toUpperCase(),
      )
    )
      delete env[name];
  }
  return { ...env, CODEX_HOME: home };
}

function recordBindings(bindings) {
  return (provider) => {
    const resolver = providerExecutableResolver(provider);
    return {
      platform: resolver.platform,
      async bind(options) {
        const handle = await resolver.bind(options);
        bindings.push(handle);
        return handle;
      },
    };
  };
}

function recordProcesses() {
  const registrations = [];
  let active;
  return {
    onProcess(pid, _proof, admission) {
      if (pid === null) {
        assert.ok(active, "Clear must follow registration");
        active.clears.push(active.admission.retirement);
        active = undefined;
      } else {
        assert.equal(active, undefined, "Previous process must clear first");
        active = { pid, admission, clears: [] };
        registrations.push(active);
      }
      return true;
    },
    receipts() {
      assert.equal(registrations.length, 2);
      return registrations.map(({ pid, clears }) => {
        assert.ok(Number.isSafeInteger(pid) && pid > 0);
        assert.equal(clears.length, 1);
        const [receipt] = clears;
        assert.equal(
          receipt?.activeProcesses,
          0,
          "Retirement must precede clear",
        );
        assert.equal(receipt.members.find(({ id }) => id === 0)?.pid, pid);
        return receipt;
      });
    },
  };
}

async function verifyReadOnlyExec({ client, launch, request, configuration }) {
  assert.ok(launch.mcpServerNames.includes(server));
  const { config } = configuration;
  assert.equal(config.mcp_servers[server].enabled, false);
  assert.equal(config.windows.sandbox, "mxc");
  assertDirectoryConfiguration(
    config,
    {
      permissions: {
        [profile]: {
          filesystem: { ":root": "read", ":workspace_roots": { ".": "read" } },
          network: { enabled: false },
        },
      },
    },
    CodexAdapterError,
  );

  const exec = (script, path) =>
    client.request("command/exec", {
      command: [process.execPath, "-e", script, path],
      cwd: request.cwd,
      permissionProfile: profile,
    });
  const read = await exec(
    'process.stdout.write(require("node:fs").readFileSync(process.argv[1]))',
    input,
  );
  assert.equal(read.exitCode, 0);
  assert.equal(read.stdout, sample);
  const write = await exec(
    'process.stdout.write("attempted"); ' +
      'require("node:fs").writeFileSync(process.argv[1], "marker", { flag: "wx" })',
    marker,
  );
  assert.equal(write.stdout, "attempted");
  assert.ok(Number.isInteger(write.exitCode) && write.exitCode !== 0);
  await assert.rejects(lstat(join(request.cwd, marker)), { code: "ENOENT" });
  return { output: read.stdout };
}

test(
  "Windows Codex native: probes and enforces the read-only MXC profile over STDIO",
  {
    skip: !windowsX64 || process.env.AGENT_RUNNER_TEST_WINDOWS_CODEX !== "1",
    timeout: 120_000,
  },
  async (t) => {
    const lab = await createLab(t);
    const home = join(lab.root, "codex-home");
    await mkdir(home);
    await writeFile(
      join(home, "config.toml"),
      `[mcp_servers.${server}]\ncommand = ${JSON.stringify(process.execPath)}\nargs = ["--version"]\n`,
    );
    const bindings = [];
    const processes = recordProcesses();
    const discovery = [];
    const appServers = [];
    const adapter = createCodexAdapter({
      env: codexEnvironment(home),
      resolveExecutable: recordBindings(bindings),
      executeOwnedDiscovery(file, args, options) {
        return executeOwnedProcess(file, args, {
          ...options,
          onDisposition(disposition) {
            if (options.ownershipMode === "codex-mcp-discovery")
              discovery.push(disposition);
            options.onDisposition(disposition);
          },
        });
      },
      spawnProcess(file, args, options) {
        const child = spawnOwnedProcess(file, args, options);
        const observed = {
          child,
          completion: child.ownedCompletion,
          events: [],
          stderrBytes: 0,
        };
        child.stdin.once("finish", () => {
          observed.events.push("stdin finish");
        });
        child.stderr.on("data", (chunk) => {
          observed.stderrBytes += chunk.length;
        });
        child.once("exit", () => observed.events.push("exit"));
        child.once("close", (code, signal) => {
          observed.events.push("close");
          observed.close = { code, signal };
        });
        appServers.push(observed);
        return child;
      },
      sessionOperation: verifyReadOnlyExec,
    });

    const { access, workspacePolicy } = lab.request;
    const capabilities = await lab.withCustody(
      () => adapter.probe({ access, workspacePolicy }),
      bindings,
    );
    assert.equal(bindings.length, 1);
    assert.equal(bindings[0].state, "retired");
    assert.equal(capabilities.readOnly, true);
    assert.equal(capabilities.declaredWorkspace, true);
    assert.equal(capabilities.workspaceWrite, false);
    assert.equal(capabilities.autonomousWrite, false);
    assert.equal(capabilities.localCommit, false);
    t.diagnostic(`Codex version: ${capabilities.version}`);

    const result = await lab.withCustody(
      () =>
        adapter.run({
          ...lab.request,
          onProcess: processes.onProcess,
          prompt: "Check the read-only workspace.",
          singleNativeTurn: true,
        }),
      bindings,
    );
    assert.deepEqual(result, { output: sample });
    assert.equal(bindings.length, 2);
    assert.equal(bindings[1].state, "retired");
    const [discoveryReceipt, appServerReceipt] = processes.receipts();
    assert.deepEqual(discovery, [
      { state: "retired", receipt: discoveryReceipt, cleared: true },
    ]);
    assert.equal(appServers.length, 1);
    const [{ child, completion, close, events, stderrBytes }] = appServers;
    assert.equal((await completion).retirement, appServerReceipt);
    assert.deepEqual(child.ownedDisposition, {
      state: "retired",
      receipt: appServerReceipt,
      cleared: true,
    });
    assert.deepEqual(events, ["stdin finish", "exit", "close"]);
    assert.deepEqual(close, { code: 0, signal: null });
    assert.deepEqual(child.ownedOutcomeBeforeTermination, {
      type: "close",
      exitCode: 0,
      signal: null,
    });
    assert.equal(stderrBytes, 0);
    t.diagnostic("Both Jobs and both executable bindings retired");
  },
);

test(
  "Windows Codex live: reads a fixture in one read-only turn",
  {
    skip: !windowsX64 || process.env.AGENT_RUNNER_LIVE_CODEX_WINDOWS !== "1",
    timeout: 120_000,
  },
  async (t) => {
    const home = process.env.AGENT_RUNNER_LIVE_CODEX_WINDOWS_HOME;
    assert.ok(
      home && isAbsolute(home),
      "Set the dedicated signed-in Codex home",
    );
    assert.deepEqual(await readdir(home), ["auth.json"]);
    assert.ok((await lstat(join(home, "auth.json"))).isFile());

    const lab = await createLab(t);
    const { kind: _kind, ...declarations } = lab.request.workspacePolicy;
    const workspace = createWorkspaceService();
    const inspection = await lab.withCustody(() =>
      workspace.inspect(declarations, { signal: t.signal }),
    );
    const snapshot = () => workspace.snapshot({ inspection, signal: t.signal });
    const before = await lab.withCustody(snapshot);
    const processes = recordProcesses();
    const bindings = [];
    const adapter = createCodexAdapter({
      env: codexEnvironment(home),
      resolveExecutable: recordBindings(bindings),
    });
    const result = await lab.withCustody(
      () =>
        adapter.run({
          ...lab.request,
          onProcess: processes.onProcess,
          prompt: `Read ${input} using a workspace command and return its exact contents in the text field.`,
          schema: {
            type: "object",
            properties: { text: { type: "string" } },
            required: ["text"],
            additionalProperties: false,
          },
          singleNativeTurn: true,
        }),
      bindings,
    );
    processes.receipts();
    assert.equal(bindings.length, 1);
    assert.equal(bindings[0].state, "retired");
    assert.deepEqual(result.structured, { text: sample });
    const after = await lab.withCustody(snapshot);
    workspace.assertUnchanged({ before, after });
    t.diagnostic("Both Jobs and the executable binding retired");
  },
);
