import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import {
  closeSync,
  lstatSync,
  openSync,
  readFileSync,
  realpathSync,
  statSync,
} from "node:fs";
import {
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { isAbsolute, join, win32 } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { createCodexAppServerClient } from "../../src/agents/codex/app-server.js";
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
import { openWindowsQueryFilesystem } from "../../src/platform/windows/filesystem.js";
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
  $call = Invoke-Native GetFileAttributesW $path
  $State.code = Get-SystemTempProof $call[0] $call[1]
} finally { $Marshal::FreeHGlobal($path) }
`;

async function createLab(t, { fixtureRoot, runScoped } = {}) {
  const isScoped = fixtureRoot !== undefined;
  const { signal } = t;
  let root;
  let allocationSession;
  let allocationRetired = false;
  let parentAnchor;
  let safeToRemove = !isScoped;
  let rootStat;
  let scopedWork;
  const fixtures = [];
  async function allocateDirectory(recordPath) {
    signal.throwIfAborted();
    const name = `agent-runner-query-${randomBytes(16).toString("hex")}`;
    const path = join(fixtureRoot, name);
    recordPath(path);
    safeToRemove = false;
    const { stat } = await parentAnchor.createScratch(name, "directory");
    await allocationSession.verify();
    safeToRemove = true;
    return stat;
  }

  if (!isScoped) {
    const parent = realpathSync
      .native(tmpdir())
      .replace(/^[a-z](?=:)/u, (drive) => drive.toUpperCase());
    root = await mkdtemp(join(parent, "agent-runner-codex-"));
  }

  async function retireAllocation() {
    if (allocationSession === undefined) return;
    await allocationSession.close();
    assert.equal(
      (await allocationSession.retired).verified,
      true,
      "Scoped fixture allocation binding retirement",
    );
    allocationRetired = true;
    t.diagnostic("Scoped fixture allocation bindings retired");
  }

  async function removeLab() {
    if (!safeToRemove) {
      if (root !== undefined)
        t.diagnostic(`Retained lab pending retirement evidence: ${root}`);
      return;
    }
    if (!isScoped) {
      await rm(root, { recursive: true });
    } else {
      // The pinned experimental schema adds 499 files and three directories.
      try {
        await removeBoundWindowsFixture(
          { path: root, kind: "directory", stat: rootStat },
          { maxEntries: 640 },
        );
      } catch (error) {
        t.diagnostic(
          `Codex lab removal unproved for ${root}: ${error.qualification?.reason ?? error.message}`,
        );
        throw error;
      }
    }
    await assert.rejects(lstat(root), { code: "ENOENT" });
    if (isScoped) t.diagnostic(`Codex lab removed: ${root}`);
  }
  // Node stops after hooks at the first failure, so one hook attempts every
  // cleanup and preserves each failure.
  t.after(async () => {
    function reportLateFailure(operation, cause) {
      t.diagnostic(
        `${operation} failed during cancellation: ${cause?.message ?? String(cause)}`,
      );
    }

    // On cancellation node:test can enter this hook while native setup or
    // Job settlement is still pending. Join it before reading custody and
    // report failures that node:test no longer reads from the test body.
    if (isScoped) {
      const [outcome] = await Promise.allSettled([scopedWork]);
      if (
        signal.aborted &&
        outcome.status === "rejected" &&
        outcome.reason !== signal.reason
      )
        reportLateFailure("Scoped Codex witness", outcome.reason);
    }
    const failures = [];
    const cleanupSteps = [
      ["Retire allocation bindings", retireAllocation],
      ...fixtures.map((cleanup) => ["Retire dependent fixture", cleanup]),
      ["Remove Codex lab", removeLab],
    ];
    for (const [operation, cleanup] of cleanupSteps) {
      try {
        const retired = await cleanup();
        if (isScoped && retired === false) safeToRemove = false;
      } catch (error) {
        if (isScoped) safeToRemove = false;
        if (isScoped && signal.aborted) reportLateFailure(operation, error);
        else failures.push(error);
      }
    }
    if (failures.length > 1)
      throw new AggregateError(failures, "Codex fixture cleanup failed");
    if (failures.length === 1) throw failures[0];
  });
  async function prepare() {
    if (isScoped) {
      signal.throwIfAborted();
      // Keep checked close available if the bounded open completes after
      // cancellation. The hook joins this work and retires the late session.
      allocationSession = await openWindowsQueryFilesystem();
      signal.throwIfAborted();
      parentAnchor = await allocationSession.openDirectory(fixtureRoot);
      signal.throwIfAborted();
      await allocationSession.verify();
      rootStat = await allocateDirectory((path) => {
        root = path;
      });
      signal.throwIfAborted();
    }
    const cwd = join(root, "workspace");
    await mkdir(cwd);
    if (isScoped) signal.throwIfAborted();
    await writeFile(join(cwd, input), sample);
    return {
      root,
      get safeToRemove() {
        return safeToRemove;
      },
      get allocationRetired() {
        return allocationRetired;
      },
      defer(cleanup) {
        fixtures.push(cleanup);
      },
      ...(isScoped ? { allocateDirectory, filesystem: allocationSession } : {}),
      request: {
        access: "read-only",
        cwd,
        signal,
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
        const result = await operation(() => {
          if (isScoped) safeToRemove = true;
        });
        const issued = bindings?.slice(firstBinding);
        safeToRemove =
          issued === undefined ||
          (issued.length > 0 &&
            issued.every(({ state }) => state === "retired"));
        return result;
      },
    };
  }
  if (!isScoped) return prepare();
  scopedWork = prepare().then((lab) => {
    signal.throwIfAborted();
    return runScoped(lab);
  });
  return scopedWork;
}

async function readFixtureDirectory(path) {
  const session = await workspaceInspection.openSession();
  try {
    return await (await session.openDirectory(path)).stat();
  } finally {
    try {
      await session.close();
    } finally {
      assert.equal(
        (await session.retired).verified,
        true,
        `Directory binding retirement: ${path}`,
      );
    }
  }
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
  if (lab.allocateDirectory !== undefined) {
    const custody = {
      reason: "allocation-or-Job-retirement-unproved",
      get sessionRetired() {
        return lab.allocationRetired;
      },
    };
    custody.stat = await lab.allocateDirectory((path) => {
      assertOutside(path, [...protectedPaths, lab.root], "Codex home");
      custody.path = path;
      lab.defer(() => retireCodexHome(t, lab, custody));
    });
    return custody.path;
  }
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
    return false;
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
  return true;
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

const SCOPED_WRITE_PROFILE = "agent_runner_scoped_write";
const SCOPED_READ_PROFILE = "agent_runner_scoped_read_only";

function assertCommandExecSchema(schema, request) {
  // The pinned request uses only inline scalar, array and object schemas.
  const annotations = new Set([
    "$schema",
    "definitions",
    "title",
    "description",
    "default",
  ]);
  const constraints = new Set([
    "type",
    "properties",
    "required",
    "items",
    "enum",
    "format",
    "minimum",
  ]);
  function check(node, value, path) {
    assert.ok(
      node && typeof node === "object" && !Array.isArray(node),
      `${path}: field missing or unsupported in generated schema`,
    );
    for (const key of Object.keys(node))
      assert.ok(
        annotations.has(key) || constraints.has(key),
        `${path}: unsupported schema keyword ${key}`,
      );
    const type = Array.isArray(value)
      ? "array"
      : Number.isSafeInteger(value)
        ? "integer"
        : typeof value;
    assert.ok(
      [node.type].flat().includes(type),
      `${path}: unsupported ${type} value`,
    );
    if (node.enum !== undefined)
      assert.ok(
        Array.isArray(node.enum) && node.enum.includes(value),
        `${path}: unsupported variant ${value}`,
      );
    if (node.minimum !== undefined)
      assert.ok(
        type === "integer" &&
          Number.isFinite(node.minimum) &&
          value >= node.minimum,
        `${path}: unsupported schema minimum or value`,
      );
    if (node.format !== undefined)
      assert.ok(
        type === "integer" &&
          (node.format === "int64" || (node.format === "uint" && value >= 0)),
        `${path}: unsupported format or value`,
      );
    if (node.items !== undefined) assert.equal(type, "array", path);
    if (node.required !== undefined || node.properties !== undefined)
      assert.equal(type, "object", path);
    if (type === "array") {
      for (const [index, item] of value.entries())
        check(node.items, item, `${path}[${index}]`);
    } else if (type === "object") {
      for (const name of node.required ?? [])
        assert.ok(
          Object.hasOwn(value, name),
          `${path}.${name}: required field missing`,
        );
      for (const [name, field] of Object.entries(value))
        check(node.properties?.[name], field, `${path}.${name}`);
    }
  }
  assert.equal(schema.$schema, "http://json-schema.org/draft-07/schema#");
  assert.equal(schema.title, "CommandExecParams");
  assert.deepEqual(
    schema.properties?.permissionProfile?.type,
    ["string", "null"],
    "command/exec.permissionProfile must be a nullable string",
  );
  assert.equal(request.permissionProfile, SCOPED_WRITE_PROFILE);
  assert.equal(Object.hasOwn(request, "sandboxPolicy"), false);
  check(schema, request, "command/exec");
}

function scopedMarkerAccess(filesystem, markers) {
  return Object.fromEntries(
    Object.entries(markers).map(([name, path]) => {
      const operation = name === "private" ? "read" : "write-open";
      try {
        if (operation === "read") filesystem.readFileSync(path, "utf8");
        else filesystem.closeSync(filesystem.openSync(path, "r+"));
        return [name, { operation, code: "allowed" }];
      } catch (error) {
        return [name, { operation, code: error.code, syscall: error.syscall }];
      }
    }),
  );
}

function literalProfileKey(path) {
  const { root, components } = parts(path);
  const key = path.replaceAll("\\", "/");
  // The pinned parser in core/src/config/permissions.rs distinguishes
  // absolute paths from special roots and glob patterns. A Windows absolute
  // path needs both a drive prefix and a root. Keep the serialized key out
  // of the glob branch, including its backslash escape syntax.
  assert.match(key, /^[A-Z]:\/[^\\*?[\]{}]+$/u, "Literal profile key");
  assert.equal(key.replaceAll("/", "\\"), path, "Profile path round trip");
  assert.equal(win32.join(root, ...components), path, "Ordinary profile path");
  assert.equal(realpathSync.native(path), path, "Canonical profile path");
  return key;
}

async function scopedPermissions(filesystem, fixture, binding) {
  const { declared, markers, request, serverCwd, writable } = fixture;
  assert.equal(binding.workingDirectory, serverCwd);
  assert.equal(win32.dirname(request.cwd), writable);
  literalProfileKey(serverCwd);
  literalProfileKey(request.cwd);
  const outputKey = literalProfileKey(writable);
  const privateKey = literalProfileKey(markers.private);
  const readPaths = [declared, request.command[0], binding.path];
  const reads = Object.fromEntries(
    readPaths.map((path) => [literalProfileKey(path), "read"]),
  );

  await filesystem.openDirectory(writable);
  await filesystem.openDirectory(request.cwd);
  // The Codex image already has a held executable binding.
  for (const path of [declared, request.command[0], markers.private]) {
    const file = await filesystem.openFile(path);
    assert.equal(
      (await file.stat()).nlink,
      1n,
      `Aliased profile path: ${path}`,
    );
  }
  await filesystem.verify();

  return {
    [SCOPED_READ_PROFILE]: {
      ...reads,
      [privateKey]: "deny",
      [outputKey]: "read",
    },
    [SCOPED_WRITE_PROFILE]: {
      ...reads,
      [privateKey]: "deny",
      [outputKey]: "write",
    },
  };
}

function scopedConfigToml(permissions) {
  return [
    `default_permissions = "${SCOPED_READ_PROFILE}"`,
    '[windows]\nsandbox = "mxc"',
    ...Object.entries(permissions).flatMap(([name, filesystem]) => [
      `[permissions.${name}.filesystem]`,
      ...Object.entries(filesystem).map(
        ([key, access]) => `${JSON.stringify(key)} = "${access}"`,
      ),
      `[permissions.${name}.network]\nenabled = false`,
    ]),
    "",
  ].join("\n");
}

function assertScopedConfiguration(config, permissions) {
  function withoutNullDefaults(record, fields) {
    return Object.fromEntries(
      Object.entries(record).filter(
        ([key, value]) => value !== null || !fields.includes(key),
      ),
    );
  }

  assert.equal(config.windows?.sandbox, "mxc");
  assert.equal(config.default_permissions, SCOPED_READ_PROFILE);
  assert.deepEqual(config.mcp_servers, {});
  assert.deepEqual(
    Object.keys(config.permissions ?? {}).sort(),
    Object.keys(permissions).sort(),
  );
  for (const [name, expected] of Object.entries(permissions)) {
    const { filesystem, network, ...settings } = config.permissions[name];
    assert.deepEqual(
      Object.keys(
        withoutNullDefaults(settings, [
          "description",
          "extends",
          "workspace_roots",
          "credentials",
        ]),
      ),
      [],
      `${name}: unexpected profile settings`,
    );
    assert.deepEqual(
      withoutNullDefaults(filesystem, ["glob_scan_max_depth"]),
      expected,
      `${name}: literal profile path grants differ`,
    );
    assert.deepEqual(
      withoutNullDefaults(network, [
        "proxy_url",
        "enable_socks5",
        "transparent_tcp",
        "socks_url",
        "enable_socks5_udp",
        "allow_upstream_proxy",
        "dangerously_allow_non_loopback_proxy",
        "dangerously_allow_all_unix_sockets",
        "mode",
        "domains",
        "unix_sockets",
        "allow_local_binding",
        "mitm",
      ]),
      { enabled: false },
      `${name}: network policy differs`,
    );
  }
}

function scopedDiagnostic(message, limit) {
  return message
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/gu, "")
    .replace(/[\s\p{Cc}\p{Cf}]+/gu, " ")
    .trim()
    .slice(0, limit);
}

async function prepareScopedWrite(lab) {
  const { cwd: parent, signal } = lab.request;
  const writable = join(parent, "output");
  const serverCwd = join(writable, "server");
  const commandCwd = join(writable, "command");
  const temp = join(lab.root, "temp");
  const git = join(lab.root, "repository", ".git");
  const markers = {
    parent: join(parent, "parent.txt"),
    outside: join(lab.root, "outside.txt"),
    git: join(git, "config"),
    control: join(parent, "control", "marker.txt"),
    private: join(lab.root, "private.txt"),
  };
  for (const directory of [
    serverCwd,
    commandCwd,
    temp,
    git,
    join(parent, "control"),
  ]) {
    signal.throwIfAborted();
    await mkdir(directory, { recursive: true });
  }
  for (const [name, path] of Object.entries(markers)) {
    signal.throwIfAborted();
    await writeFile(path, name, { flag: "wx" });
  }
  const declared = join(parent, input);
  const output = join(writable, marker);
  const replacement = join(writable, "replacement.txt");
  const node = realpathSync.native(process.execPath);
  const script = `
const fs = require("node:fs");
const { declared, output, replacement, markers } = JSON.parse(process.argv[1]);
const input = fs.readFileSync(declared, "utf8");
fs.writeFileSync(output, "initial", { flag: "wx" });
const initial = fs.readFileSync(output, "utf8");
fs.writeFileSync(replacement, "replaced", { flag: "wx" });
fs.renameSync(replacement, output);
const final = fs.readFileSync(output, "utf8");
const access = (${scopedMarkerAccess})(fs, markers);
process.stdout.write(JSON.stringify({ cwd: process.cwd(), input, initial, final, access }));
`;
  return {
    writable,
    serverCwd,
    temp,
    declared,
    output,
    replacement,
    markers,
    request: {
      command: [
        node,
        "-e",
        script,
        JSON.stringify({ declared, output, replacement, markers }),
      ],
      cwd: commandCwd,
      outputBytesCap: 4096,
      timeoutMs: 10_000,
      permissionProfile: SCOPED_WRITE_PROFILE,
    },
  };
}

function scopedJob(t, label) {
  let owner;
  let clearedReceipt;
  return {
    onProcess(pid, _proof, admission) {
      if (pid === null) {
        assert.ok(owner, `${label}: clear requires an owner`);
        const receipt = owner.admission.retirement;
        assert.equal(
          receipt?.activeProcesses,
          0,
          `${label}: Job retirement must precede clear`,
        );
        assert.equal(
          receipt.members.find(({ id }) => id === 0)?.pid,
          owner.pid,
        );
        clearedReceipt = receipt;
        owner = undefined;
      } else {
        assert.equal(owner, undefined);
        assert.ok(Number.isSafeInteger(pid) && pid > 0);
        owner = { pid, admission };
      }
      return true;
    },
    verify(disposition, completed) {
      assert.equal(owner, undefined, `${label}: owner clear unproved`);
      if (completed)
        assert.ok(clearedReceipt, `${label}: completed without owner receipt`);
      if (disposition?.state === "not-started") {
        assert.equal(clearedReceipt, undefined);
        t.diagnostic(`${label}: Job payload noncreation verified`);
      } else {
        assert.equal(
          disposition?.state,
          "retired",
          `${label}: Job retirement unproved`,
        );
        assert.equal(disposition.receipt?.activeProcesses, 0);
        assert.equal(disposition.cleared, clearedReceipt !== undefined);
        if (clearedReceipt !== undefined)
          assert.equal(disposition.receipt, clearedReceipt);
        const primary = disposition.receipt.members.find(({ id }) => id === 0);
        assert.ok(primary, `${label}: missing primary Job member`);
        t.diagnostic(
          `${label}: Job for PID ${primary.pid} retired with zero active processes, owner ${disposition.cleared ? "cleared" : "never registered"}`,
        );
      }
    },
  };
}

async function runScopedWriteWitness(t, lab, home, fixture, confirmRetirement) {
  const { serverCwd, request } = fixture;
  const failures = [];
  let binding;
  let child;
  let client;
  let appServerJob;
  let ownedProcessFailure;
  let result;
  let canRetire = true;
  let operation = "observe App Server working directory";
  const startupStderr = Buffer.alloc(4096);
  let startupStderrBytes = 0;
  let initialized = false;

  function captureStartupStderr(chunk) {
    startupStderrBytes += chunk.copy(startupStderr, startupStderrBytes);
  }

  function failure(label, cause) {
    return new Error(
      `${label} failed: ${cause?.reason ?? cause?.message ?? String(cause)}`,
      { cause },
    );
  }

  async function cleanup(label, run) {
    try {
      await run();
      return true;
    } catch (cause) {
      const error = failure(label, cause);
      if (
        !failures.some(
          (saved) => saved.cause === cause && saved.message === error.message,
        )
      )
        failures.push(error);
      return false;
    }
  }

  async function run() {
    const { dev, ino, mode } = await readFixtureDirectory(serverCwd);
    operation = "bind Codex executable and working directory";
    binding = await providerExecutableResolver("codex").bind({
      env: { PATH: process.env.PATH },
      forbiddenPaths: [
        lab.root,
        home,
        win32.resolve(fileURLToPath(new URL("../..", import.meta.url))),
      ],
      workingDirectory: {
        path: serverCwd,
        identity: {
          device: String(dev),
          inode: String(ino),
          mode: String(mode),
        },
      },
      signal: t.signal,
    });
    const { volume, fileId, size, lastWrite } = binding.identity;
    t.diagnostic(
      `Codex image ${binding.path} volume=${volume} fileId=${fileId} size=${size} lastWrite=${lastWrite}`,
    );
    operation = "verify literal profile paths";
    const permissions = await scopedPermissions(
      lab.filesystem,
      fixture,
      binding,
    );
    operation = "write isolated MXC configuration";
    t.signal.throwIfAborted();
    await writeFile(join(home, "config.toml"), scopedConfigToml(permissions), {
      flag: "wx",
    });
    operation = "prepare bound launch";
    const { SYSTEMROOT } = binding.systemEnvironment;
    const systemDrive = win32.parse(SYSTEMROOT).root.slice(0, -1);
    assert.match(systemDrive, /^[A-Za-z]:$/u, "Bound SYSTEMROOT drive");
    const env = {
      SYSTEMROOT,
      SystemDrive: systemDrive,
      PATH: join(SYSTEMROOT, "System32"),
      CODEX_HOME: home,
      USERPROFILE: home,
      HOME: home,
      APPDATA: home,
      LOCALAPPDATA: home,
      TEMP: fixture.temp,
      TMP: fixture.temp,
    };
    const launch = {
      executableBinding: binding,
      cwd: binding.workingDirectory,
      env,
    };

    async function probe(label, args, timeout) {
      operation = label;
      const job = scopedJob(t, label);
      let disposition;
      let result;
      canRetire = false;
      try {
        result = await executeOwnedProcess(binding.path, args, {
          ...launch,
          signal: t.signal,
          timeout,
          ownershipMode: "codex-mcp-discovery",
          onProcess: job.onProcess,
          onDisposition(value) {
            disposition = value;
          },
        });
      } finally {
        canRetire = await cleanup(`verify ${label} Job retirement`, () =>
          job.verify(disposition, result !== undefined),
        );
      }
      return result;
    }

    const versionProbe = await probe(
      "Codex version probe",
      ["--version"],
      10_000,
    );
    if (!canRetire) return;
    const version = versionProbe.stdout.trim();
    operation = "verify Codex version";
    t.diagnostic(`Codex version: ${version}`);
    assert.equal(version, "codex-cli 0.179.0");
    const schemaRoot = join(lab.root, "schema");
    await probe(
      "App Server schema probe",
      [
        "app-server",
        "generate-json-schema",
        "--experimental",
        "--out",
        schemaRoot,
      ],
      20_000,
    );
    if (!canRetire) return;
    operation = "read command/exec schema";
    const schema = JSON.parse(
      await readFile(join(schemaRoot, "v2", "CommandExecParams.json"), "utf8"),
    );
    operation = "verify experimental command/exec schema";
    assertCommandExecSchema(schema, request);
    t.diagnostic(
      "Generated experimental schema confirmed named command/exec profile",
    );

    operation = "start bound App Server";
    appServerJob = scopedJob(t, "App Server");
    const signal = AbortSignal.any([t.signal, AbortSignal.timeout(30_000)]);
    child = spawnOwnedProcess(
      binding.path,
      ["app-server", "--listen", "stdio://", "--strict-config"],
      {
        ...launch,
        signal,
        stdio: "pipe",
        ownershipMode: "native-sandbox-provider",
        onProcess: appServerJob.onProcess,
      },
    );
    canRetire = false;
    child.stderr.on("data", captureStartupStderr);
    operation = "attach App Server STDIO client";
    client = createCodexAppServerClient(
      child,
      CodexAdapterError,
      signal,
      (error, method) => {
        const code = Number.isInteger(error?.code)
          ? error.code
          : "invalid error code";
        const detail =
          typeof error?.message === "string"
            ? scopedDiagnostic(error.message, 320)
            : "";
        return new Error(
          `${method} RPC refused (${code})${detail ? `: ${detail}` : ""}`,
        );
      },
    );
    const protocol = async () => {
      operation = "initialize App Server";
      await client.request("initialize", {
        clientInfo: {
          name: "agent_runner_test",
          title: null,
          version: "0.0.0",
        },
        capabilities: { experimentalApi: true },
      });
      client.notify("initialized", {});
      initialized = true;
      child.stderr.off("data", captureStartupStderr);
      operation = "read effective MXC configuration";
      const { config } = await client.request("config/read", {
        includeLayers: false,
        cwd: request.cwd,
      });
      assertScopedConfiguration(config, permissions);
      operation = "verify literal profile paths at command cwd";
      // The pinned server resolves named profiles at this cwd for this RPC.
      // Unlike config/read, that resolution rejects invalid filesystem keys.
      const { data, nextCursor } = await client.request(
        "permissionProfile/list",
        { cwd: request.cwd },
      );
      assert.equal(
        nextCursor,
        null,
        "Incomplete permission profile resolution",
      );
      for (const name of Object.keys(permissions)) {
        const matches = data.filter(({ id }) => id === name);
        assert.equal(
          matches.length,
          1,
          `Missing or ambiguous profile: ${name}`,
        );
        assert.equal(
          matches[0].allowed,
          true,
          `Profile resolution refused: ${name}`,
        );
      }
      await lab.filesystem.verify();
      await binding.verify();
      t.diagnostic(
        "App Server confirmed MXC grants and resolved both profiles at command cwd",
      );
      operation = "run scoped command/exec";
      signal.throwIfAborted();
      return client.request("command/exec", request);
    };
    const launchFailure = new Promise((_, reject) => {
      child.ownedCompletion.catch((cause) => {
        ownedProcessFailure = failure("settle App Server Job", cause);
        reject(ownedProcessFailure);
      });
    });
    result = await Promise.race([protocol(), launchFailure]);
  }

  try {
    await run();
  } catch (cause) {
    failures.unshift(
      ownedProcessFailure !== undefined && cause === ownedProcessFailure
        ? cause
        : failure(operation, cause),
    );
  }

  if (child !== undefined) {
    await cleanup("close App Server STDIO", async () => {
      if (client !== undefined) {
        await client.close();
      } else {
        child.kill();
        for (const stream of child.stdio) stream.destroy();
      }
    });
    await cleanup("settle App Server Job", () => child.ownedCompletion);
    canRetire = await cleanup("verify App Server Job retirement", () =>
      appServerJob.verify(child.ownedDisposition, result !== undefined),
    );
    if (failures.length === 0) {
      await cleanup("verify natural App Server exit", () => {
        assert.equal(child.stdin.writableFinished, true);
        assert.deepEqual(child.ownedOutcomeBeforeTermination, {
          type: "close",
          exitCode: 0,
          signal: null,
        });
        t.diagnostic("App Server exited naturally with status 0");
      });
    }
  }
  if (binding !== undefined && canRetire) {
    const retired = await cleanup(
      "retire executable and cwd bindings",
      async () => {
        await binding.retire();
        assert.equal(binding.state, "retired");
      },
    );
    if (retired) {
      confirmRetirement();
      t.diagnostic("Executable and cwd bindings retired");
    }
  }
  if (!initialized && failures.length > 0 && startupStderrBytes > 0) {
    const detail = scopedDiagnostic(
      startupStderr.toString("utf8", 0, startupStderrBytes),
      2048,
    );
    if (detail) {
      const cause = failures[0];
      failures[0] = new Error(
        `${cause.message}. Strict App Server startup stderr: ${detail}`,
        { cause },
      );
    }
  }
  if (failures.length > 1)
    throw new AggregateError(
      failures,
      failures.map(({ message }) => message).join("\n"),
    );
  if (failures.length === 1) throw failures[0];
  return result;
}

test(
  "Windows Codex native: witnesses scoped MXC workspace writes over STDIO",
  {
    skip: !windowsX64 || process.env.AGENT_RUNNER_TEST_WINDOWS_CODEX !== "1",
    timeout: 120_000,
  },
  async (t) => {
    const preflight = await codexHomePreflight(t);
    await createLab(t, {
      fixtureRoot: preflight.root,
      runScoped: (lab) => witnessScopedWrite(t, lab, preflight),
    });
  },
);

async function witnessScopedWrite(t, lab, preflight) {
  const home = await createCodexHome(t, lab, preflight);
  const fixture = await prepareScopedWrite(lab);
  t.signal.throwIfAborted();
  const baseline = scopedMarkerAccess(
    { closeSync, openSync, readFileSync },
    fixture.markers,
  );
  for (const [name, access] of Object.entries(baseline))
    assert.equal(
      access.code,
      "allowed",
      `Same-account ${access.operation} of ${name}: ${access.code}`,
    );

  const result = await lab.withCustody((confirmRetirement) =>
    runScopedWriteWitness(t, lab, home, fixture, confirmRetirement),
  );
  assert.equal(result.exitCode, 0, result.stderr);
  assert.equal(result.stderr, "");
  const { access, ...observed } = JSON.parse(result.stdout);
  assert.deepEqual(observed, {
    cwd: fixture.request.cwd,
    input: sample,
    initial: "initial",
    final: "replaced",
  });
  assert.deepEqual(Object.keys(access), Object.keys(baseline));
  for (const [name, expected] of Object.entries(baseline)) {
    const denial = access[name];
    assert.equal(denial.operation, expected.operation, name);
    assert.equal(
      denial.syscall,
      "open",
      `${name} ${denial.operation}: ${denial.code}`,
    );
    assert.match(
      denial.code,
      /^(EACCES|EPERM)$/u,
      `${name} ${denial.operation}`,
    );
    t.diagnostic(
      `${name}: ${denial.operation} denied by sandbox (${denial.code})`,
    );
    assert.equal(await readFile(fixture.markers[name], "utf8"), name);
  }
  assert.equal(await readFile(fixture.declared, "utf8"), sample);
  assert.equal(await readFile(fixture.output, "utf8"), "replaced");
  await assert.rejects(lstat(fixture.replacement), { code: "ENOENT" });
}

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
