import assert from "node:assert/strict";
import { lstatSync, realpathSync, statSync } from "node:fs";
import {
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { isAbsolute, join, win32 } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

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
import {
  kernel32Prelude,
  resolveWindowsDirectory,
} from "../../src/platform/windows/process-facts/index.js";
import { workspaceInspection } from "../../src/platform/windows/workspace-inspection.js";
import { createWorkspaceService } from "../../src/workspace/index.js";
import {
  observeNativeHost,
  runFixtureScript,
} from "../support/windows/index.js";
import { removeBoundWindowsFixture } from "../support/windows/query-fixture.js";

const windowsX64 = process.platform === "win32" && process.arch === "x64";
const input = "sample.txt";
const sample = "windows-codex-sample";
const marker = "write-marker.txt";
const server = "fixture-server";
const profile = "agent_runner_directory";
const HOME_ROOT = "AGENT_RUNNER_TEST_WINDOWS_CODEX_HOME_ROOT";
const DRIVE_PATH = /^[A-Za-z]:\\/u;
const { parts, withinIgnoringCase } = workspaceInspection.paths;
const SYSTEM_TEMP_DIRECTORY = 70;
const SYSTEM_TEMP_ABSENT = 71;
const SYSTEM_TEMP_PROOF = String.raw`
function Get-SystemTempProof([uint32]$Attributes, [uint32]$ErrorCode) {
  if ($Attributes -eq [uint32]::MaxValue) {
    # ERROR_FILE_NOT_FOUND. ERROR_PATH_NOT_FOUND proves nothing about this leaf.
    if ($ErrorCode -eq 2) { return ${SYSTEM_TEMP_ABSENT} }
  } elseif (($Attributes -band 0x410) -eq 0x10) {
    # FILE_ATTRIBUTE_DIRECTORY set and FILE_ATTRIBUTE_REPARSE_POINT clear.
    return ${SYSTEM_TEMP_DIRECTORY}
  }
  return 2
}
`;
const SYSTEM_TEMP_ATTRIBUTES = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
${kernel32Prelude({ GetFileAttributesW: ["D", "H"] })}
${SYSTEM_TEMP_PROOF}
$path = $Marshal::StringToHGlobalUni($Reader.ReadLine())
try {
  $attributes, $errorCode = Invoke-Native GetFileAttributesW $path
  $State.code = Get-SystemTempProof $attributes $errorCode
} finally { $Marshal::FreeHGlobal($path) }
`;

async function createLab(t) {
  const parent = realpathSync
    .native(tmpdir())
    .replace(/^[a-z](?=:)/u, (drive) => drive.toUpperCase());
  const root = await mkdtemp(join(parent, "agent-runner-codex-"));
  let safeToRemove = true;
  const fixtures = [];
  async function removeLab() {
    if (!safeToRemove) {
      t.diagnostic(`Retained lab pending retirement evidence: ${root}`);
      return;
    }
    await rm(root, { recursive: true });
    await assert.rejects(lstat(root), { code: "ENOENT" });
  }
  // Node stops after hooks at the first failure, so one hook attempts every
  // cleanup and preserves each failure.
  t.after(async () => {
    const failures = [];
    for (const cleanup of [...fixtures, removeLab]) {
      try {
        await cleanup();
      } catch (error) {
        failures.push(error);
      }
    }
    if (failures.length > 1)
      throw new AggregateError(failures, "Codex fixture cleanup failed");
    if (failures.length === 1) throw failures[0];
  });
  const cwd = join(root, "workspace");
  await mkdir(cwd);
  await writeFile(join(cwd, input), sample);
  return {
    root,
    get safeToRemove() {
      return safeToRemove;
    },
    defer(cleanup) {
      fixtures.push(cleanup);
    },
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

// Codex refuses helper aliases for a CODEX_HOME under the system temporary
// directory and warns on stderr, so the model-free home needs its own root.
function protectedForms(
  path,
  { realpath = realpathSync.native, lstat = lstatSync } = {},
) {
  const lexical = win32.resolve(path);
  let candidate = lexical;
  for (;;) {
    let canonical;
    try {
      canonical = realpath(candidate);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      // Windows can also report ENOENT for an invalid path.
      parts(candidate);
      // Realpath also reports ENOENT for a dangling alias. Inspect each
      // unresolved component without following its final entry.
      assert.equal(
        lstat(candidate, { throwIfNoEntry: false }),
        undefined,
        `Unresolved entry at ${candidate}`,
      );
      const parent = win32.dirname(candidate);
      assert.notEqual(parent, candidate, `No verified ancestor for ${lexical}`);
      candidate = parent;
      continue;
    }
    if (candidate === lexical) return [lexical, canonical];
    assert.ok(
      lstat(canonical).isDirectory(),
      `${canonical} is not a directory`,
    );
    return [lexical];
  }
}

async function stockSystemTempForms(
  windowsDirectory,
  diagnostic,
  { realpath = realpathSync.native, runScript = runFixtureScript } = {},
) {
  const path = win32.join(windowsDirectory, "SystemTemp");
  try {
    return [path, realpath(path)];
  } catch (error) {
    if (error.code !== "EPERM" && error.code !== "ENOENT") throw error;
    const inaccessible = error.code === "EPERM";
    const proof = inaccessible ? "ordinary directory" : "ERROR_FILE_NOT_FOUND";
    const code = await runScript(
      observeNativeHost,
      SYSTEM_TEMP_ATTRIBUTES,
      `${win32.toNamespacedPath(path)}\n`,
    );
    assert.equal(
      code,
      inaccessible ? SYSTEM_TEMP_DIRECTORY : SYSTEM_TEMP_ABSENT,
      `SystemTemp realpath ${error.code}: expected GetFileAttributesW ${proof} proof`,
    );
    diagnostic(
      `SystemTemp realpath ${error.code}; GetFileAttributesW confirmed ${proof}`,
    );
    return [path];
  }
}

function assertOutside(path, protectedPaths, label) {
  for (const location of protectedPaths)
    assert.ok(
      !withinIgnoringCase(location, path),
      `${label} ${path} must be outside ${location}`,
    );
}

async function codexHomePreflight(t) {
  const root = process.env[HOME_ROOT];
  assert.ok(DRIVE_PATH.test(root ?? ""), `Set ${HOME_ROOT} to a fixture root`);
  assert.equal(realpathSync.native(root), root, `${HOME_ROOT} is canonical`);
  assert.ok(statSync(root).isDirectory(), `${HOME_ROOT} is a directory`);
  const temp = realpathSync.native(tmpdir());
  assert.ok(
    process.env.TEMP === temp && process.env.TMP === temp,
    "TEMP and TMP must equal the canonical temporary directory",
  );
  const windowsDirectory = resolveWindowsDirectory();
  const credentialHomes = Object.entries(process.env)
    .filter(([name]) => name.toUpperCase() === "CODEX_HOME")
    .map(([, value]) => value);
  const configuredPaths = [
    win32.join(windowsDirectory, "Temp"),
    homedir(),
    process.env.USERPROFILE,
    join(homedir(), ".codex"),
    ...credentialHomes,
    process.env.AGENT_RUNNER_LIVE_CODEX_WINDOWS_HOME,
    fileURLToPath(new URL("../..", import.meta.url)),
  ];
  const protectedPaths = [
    temp,
    ...configuredPaths.filter(Boolean).flatMap((path) => protectedForms(path)),
    ...(await stockSystemTempForms(windowsDirectory, (message) =>
      t.diagnostic(message),
    )),
  ];
  assertOutside(root, protectedPaths, "Codex home root");
  return { root, protectedPaths };
}

async function createCodexHome(t, lab, { root, protectedPaths }) {
  assertOutside(root, [lab.root], "Codex home root");
  const path = (await mkdtemp(join(root, "agent-runner-codex-home-"))).replace(
    /^[a-z](?=:)/u,
    (drive) => drive.toUpperCase(),
  );
  const custody = {
    path,
    stat: undefined,
    sessionRetired: false,
    reason: "identity-unverified",
  };
  lab.defer(() => retireCodexHome(t, lab, custody));
  try {
    assertOutside(path, [...protectedPaths, lab.root], "Codex home");
  } catch (error) {
    custody.reason = "placement-refused";
    throw error;
  }
  const session = await workspaceInspection.openSession();
  let failed = false;
  try {
    custody.stat = await (await session.openDirectory(path)).stat();
  } catch (error) {
    failed = true;
    throw error;
  } finally {
    try {
      await session.close();
      custody.sessionRetired = true;
    } catch (error) {
      custody.reason = "setup-session-unretired";
      if (!failed) throw error;
      t.diagnostic(`Codex home setup session retirement unproved: ${path}`);
    }
  }
  return path;
}

async function retireCodexHome(t, lab, custody) {
  const { path, stat, sessionRetired } = custody;
  const bound = stat !== undefined && sessionRetired;
  if (!bound || !lab.safeToRemove) {
    const reason = bound ? "retirement-unproved" : custody.reason;
    t.diagnostic(`Retained Codex home ${path}: ${reason}`);
    return;
  }
  try {
    await removeBoundWindowsFixture({ path, kind: "directory", stat });
    await assert.rejects(lstat(path), { code: "ENOENT" });
  } catch (error) {
    const reason = error.qualification?.reason ?? error.message;
    t.diagnostic(`Retained Codex home ${path}: ${reason}`);
    throw error;
  }
  t.diagnostic(`Codex home removed: ${path}`);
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

test("Windows Codex preflight: qualifies only stock SystemTemp on access refusal", async () => {
  const windowsDirectory = "C:\\Windows";
  const stock = win32.join(windowsDirectory, "SystemTemp");
  const canonical = "D:\\Temp";
  const configured = "C:\\Profile\\.codex";
  const unavailable = (code) => () => {
    throw Object.assign(new Error(code), { code });
  };
  const unexpected = () => assert.fail("Metadata fallback must not run");
  const canonicalForms = await stockSystemTempForms(
    windowsDirectory,
    unexpected,
    { realpath: () => canonical, runScript: unexpected },
  );
  assert.deepEqual(canonicalForms, [stock, canonical]);
  assert.throws(() => assertOutside("d:\\TEMP\\home", canonicalForms, "Home"));
  assert.throws(() =>
    assertOutside("c:\\windows\\SYSTEMTEMP\\home", canonicalForms, "Home"),
  );
  assertOutside("C:\\Windows\\SystemTempSibling\\home", canonicalForms, "Home");
  assert.deepEqual(protectedForms(configured, { realpath: () => canonical }), [
    configured,
    canonical,
  ]);

  const diagnostics = [];
  for (const [error, proof] of [
    ["EPERM", 70],
    ["ENOENT", 71],
  ]) {
    const forms = await stockSystemTempForms(
      windowsDirectory,
      (message) => diagnostics.push(message),
      {
        realpath: unavailable(error),
        async runScript(_observe, _script, input) {
          assert.equal(input, `${win32.toNamespacedPath(stock)}\n`);
          return proof;
        },
      },
    );
    assert.deepEqual(forms, [stock]);
    assert.throws(() =>
      assertOutside("c:\\WINDOWS\\systemtemp", forms, "Home"),
    );
  }
  assert.match(diagnostics[0], /EPERM.*ordinary directory/u);
  assert.match(diagnostics[1], /ENOENT.*ERROR_FILE_NOT_FOUND/u);

  if (windowsX64) {
    const code = await runFixtureScript(
      observeNativeHost,
      String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
${SYSTEM_TEMP_PROOF}
if ((Get-SystemTempProof 0x10 0) -ne 70) { throw 'Directory rejected' }
if ((Get-SystemTempProof 0x410 0) -ne 2) { throw 'Reparse directory accepted' }
if ((Get-SystemTempProof 0x20 0) -ne 2) { throw 'File accepted' }
if ((Get-SystemTempProof ([uint32]::MaxValue) 2) -ne 71) { throw 'Absence rejected' }
if ((Get-SystemTempProof ([uint32]::MaxValue) 3) -ne 2) { throw 'Missing ancestor accepted' }
if ((Get-SystemTempProof ([uint32]::MaxValue) 123) -ne 2) { throw 'Invalid name accepted' }
$State.code = 72
`,
    );
    assert.equal(code, 72, "Raw SystemTemp metadata classification failed");
  }

  for (const [label, error, code] of [
    ["bootstrap refusal", "EPERM", 0],
    ["metadata refusal", "EPERM", 2],
    ["file not found after access refusal", "EPERM", 71],
    ["directory present after missing path", "ENOENT", 70],
  ]) {
    await assert.rejects(
      stockSystemTempForms(windowsDirectory, unexpected, {
        realpath: unavailable(error),
        runScript: async () => code,
      }),
      /expected GetFileAttributesW/u,
      label,
    );
  }

  const ancestor = "C:\\Profile";
  const missing = win32.join(configured, "nested");
  const realpath = (path) =>
    path === ancestor ? canonical : unavailable("ENOENT")();
  const lstat = (path) =>
    path === canonical ? { isDirectory: () => true } : undefined;
  assert.deepEqual(protectedForms(missing, { realpath, lstat }), [missing]);
  for (const component of ["invalid*", "NUL.txt", "trailing."])
    assert.throws(
      () =>
        protectedForms(win32.join(ancestor, component, "nested"), {
          realpath,
          lstat,
        }),
      { code: "ERR_WINDOWS_FILESYSTEM_ANCHOR", reason: "path" },
    );
  for (const path of [configured, missing]) {
    assert.throws(
      () =>
        protectedForms(path, {
          realpath,
          lstat: (candidate) =>
            candidate === configured
              ? { isSymbolicLink: () => true }
              : lstat(candidate),
        }),
      /Unresolved entry/u,
    );
  }
  assert.throws(
    () =>
      protectedForms(missing, {
        realpath: unavailable("ENOENT"),
        lstat: () => undefined,
      }),
    /No verified ancestor/u,
  );
  assert.throws(
    () => protectedForms(missing, { realpath, lstat: unavailable("EPERM") }),
    { code: "EPERM" },
  );
  assert.throws(
    () =>
      protectedForms(configured, {
        realpath: unavailable("EPERM"),
        lstat: unexpected,
      }),
    { code: "EPERM" },
  );
});

test(
  "Windows Codex native: probes and enforces the read-only MXC profile over STDIO",
  {
    skip: !windowsX64 || process.env.AGENT_RUNNER_TEST_WINDOWS_CODEX !== "1",
    timeout: 120_000,
  },
  async (t) => {
    const preflight = await codexHomePreflight(t);
    const lab = await createLab(t);
    const home = await createCodexHome(t, lab, preflight);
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
