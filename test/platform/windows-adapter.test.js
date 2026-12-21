import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { EventEmitter, once } from "node:events";
import { realpathSync, watch } from "node:fs";
import {
  copyFile,
  mkdir,
  mkdtemp,
  readFile,
  rename,
  rm,
  stat,
} from "node:fs/promises";
import { hostname, tmpdir } from "node:os";
import { basename, join, win32 } from "node:path";
import { PassThrough } from "node:stream";
import { finished } from "node:stream/promises";
import test from "node:test";

import { createCodexAppServerClient } from "../../src/agents/codex/app-server.js";
import { CodexAdapterError } from "../../src/agents/codex/index.js";
import { selectPlatformHost } from "../../src/platform/host.js";
import * as platform from "../../src/platform/index.js";
import * as linux from "../../src/platform/linux/index.js";
import * as windows from "../../src/platform/windows/index.js";
import { openWindowsFilesystem } from "../../src/platform/windows/filesystem.js";
import { anchorError } from "../../src/platform/windows/filesystem-host.js";
import {
  launchJobProcess,
  provedNoJobPayload,
} from "../../src/platform/windows/job-launch.js";
import { createWindowsOwnedProcesses } from "../../src/platform/windows/owned-process.js";
import * as facts from "../../src/platform/windows/process-facts/index.js";
import {
  BOOTSTRAP_SCRIPT,
  IDENTITY_SCRIPT,
  kernel32Prelude,
  nativePrelude,
  resolveWindowsDirectory,
} from "../../src/platform/windows/process-facts/powershell.js";
import {
  activeProviderBinding,
  createProviderExecutableResolver,
  providerLaunchFenced,
  retainedProviderBindingOwners,
} from "../../src/platform/windows/provider-executable.js";
import {
  inspectProcessOwner,
  readProcessIdentity,
  verifyRegistrationIdentity,
} from "../../src/state/process-owner.js";
import { validateProcessIdentity } from "../../src/state/validation.js";

import {
  createFakeConnector,
  createFakeJobHost,
  custodyFrame,
  line,
  primaryReceipt,
} from "./windows-job-host.js";

const windowsX64 = process.platform === "win32" && process.arch === "x64";
const expectedWindowsBuild = 26300;
const spy = (name) => () => assert.fail(`${name} must not be called.`);

function owned(code, site) {
  return (error) =>
    error.code === code &&
    platform.ownershipDiagnosticFrom(error)?.site === site;
}

test("only win32 selects the Windows adapter", () => {
  assert.equal(selectPlatformHost("win32"), "windows");
  for (const host of ["linux", "darwin", "freebsd"])
    assert.equal(selectPlatformHost(host), "linux");
});

test("Windows liveness establishes absence only from ESRCH", async () => {
  // Each probe must be exactly one signal-0 call for the supplied PID.
  const probe = (pid, code) => {
    const calls = [];
    const kill = (...args) => {
      calls.push(args);
      if (code !== undefined) throw Object.assign(new Error(code), { code });
    };
    try {
      return facts.processIsAlive(pid, { kill });
    } finally {
      assert.deepEqual(calls, [[pid, 0]]);
    }
  };
  assert.equal(probe(2_147_483_647), true);
  assert.equal(probe(4, "ESRCH"), false);
  for (const code of ["EACCES", "EPERM"]) assert.equal(probe(4, code), true);
  assert.throws(() => probe(4, "EINVAL"), { code: "EINVAL" });
  // A later probe that reports ESRCH still establishes absence.
  assert.equal(probe(4, "EACCES"), true);
  assert.equal(probe(4, "ESRCH"), false);
  for (const pid of [0, -1, 1.5, 2_147_483_648])
    assert.throws(
      () => facts.processIsAlive(pid, { kill: spy("kill") }),
      TypeError,
    );
  // The upper bound matches Node 24's validation before its native call.
  assert.throws(() => process.kill(2_147_483_648, 0), {
    code: "ERR_INVALID_ARG_TYPE",
  });
  if (!windowsX64)
    assert.equal(await facts.readProcessIdentity(process.pid), null);
  for (const read of [facts.readProcessNamespace, facts.readProcessChildren])
    assert.equal(await read(process.pid), null);
});

test("Windows identity evidence maps to a format-1 generation", () => {
  const build = expectedWindowsBuild;
  assert.deepEqual(facts.SUPPORTED_BOOT_BUILDS, [build]);
  const evidence = { build, bootSequence: 0x1234, creationTime: "1" };
  const identity = facts.windowsProcessIdentity(evidence);
  assert.ok(Object.isFrozen(identity));
  assert.deepEqual(identity, {
    bootId: "00000001-66bc-0000-0000-000000001234",
    startTicks: "1",
  });
  assert.deepEqual(validateProcessIdentity(identity), identity);
  assert.deepEqual(facts.parseWindowsBootId(identity.bootId), {
    build,
    bootSequence: 0x1234,
  });
  const maximum = facts.windowsProcessIdentity({
    build,
    bootSequence: 0xffff_ffff,
    creationTime: "18446744073709551615",
  });
  assert.deepEqual(validateProcessIdentity(maximum), maximum);
  assert.equal(
    facts.parseWindowsBootId(maximum.bootId).bootSequence,
    2 ** 32 - 1,
  );
  for (const invalid of [
    { build: 26100 },
    { build: String(build) },
    { bootSequence: 0 },
    { bootSequence: 2 ** 32 },
    { creationTime: "0" },
    { creationTime: "01" },
    { creationTime: 1 },
    { creationTime: "18446744073709551616" },
  ])
    assert.throws(
      () => facts.windowsProcessIdentity({ ...evidence, ...invalid }),
      TypeError,
    );
  for (const bootId of [
    "00000001-66bc-4000-8000-000000001234",
    "00000002-66bc-0000-0000-000000001234",
    "00000001-65f4-0000-0000-000000001234",
    "00000001-66bc-0000-0000-000000000000",
    "00000001-66bc-0000-0000-000100000000",
    "00000001-66BC-0000-0000-000000001234",
    null,
  ])
    assert.equal(facts.parseWindowsBootId(bootId), null);
});

test("Windows boot comparison proves only in-scope format-1 relations", () => {
  const first = "00000001-66bc-0000-0000-000000000001";
  const second = "00000001-66bc-0000-0000-000000000002";
  assert.equal(facts.compareBootEvidence(first, first), "same");
  assert.equal(facts.compareBootEvidence(first, second), "previous");
  for (const other of [
    "00000001-66bd-0000-0000-000000000001",
    "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    "00000001-66BC-0000-0000-000000000001",
    "00000001-66bc-0000-0000-000000000000",
    undefined,
    1,
  ]) {
    assert.equal(facts.compareBootEvidence(first, other), "unknown");
    assert.equal(facts.compareBootEvidence(other, first), "unknown");
  }
});

test("the Windows owner wire shape is exact and has no build allowlist", () => {
  const valid = (bootId, startTicks = "1") => ({ bootId, startTicks });
  for (const value of [
    valid("00000001-0001-0000-0000-000000000001"),
    valid("00000001-ffff-0000-0000-0000ffffffff", "18446744073709551615"),
    valid("00000001-66bd-0000-0000-000000001234"),
  ])
    assert.equal(facts.isWindowsProcessIdentity(value), true);
  const bootId = "00000001-66bc-0000-0000-000000001234";
  for (const value of [
    valid("00000001-0000-0000-0000-000000001234"),
    valid("00000001-66bc-0000-0000-000000000000"),
    valid("00000001-66bc-0000-0000-000100000000"),
    valid(bootId, "0"),
    valid(bootId, "01"),
    valid(bootId, "18446744073709551616"),
    valid(bootId, 1),
    { ...valid(bootId), namespace: null },
    { bootId },
    // A hidden required field cannot stand in for an extra serialized one.
    Object.defineProperty({ bootId, extra: "1" }, "startTicks", {
      value: "1",
    }),
    valid("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
    null,
  ])
    assert.equal(facts.isWindowsProcessIdentity(value), false);
});

test("Windows identity frames are strict and unavailable stages prove nothing", () => {
  const build = expectedWindowsBuild;
  const parse = (text) => facts.parseIdentityOutput(Buffer.from(text));
  const frame = `{"type":"identity","build":${build},"bootSequence":7,"creationTime":"133"}`;
  assert.deepEqual(
    parse(`${frame}\n`),
    facts.windowsProcessIdentity({
      build,
      bootSequence: 7,
      creationTime: "133",
    }),
  );
  assert.deepEqual(parse(`${frame}\r\n`), parse(`${frame}\n`));
  for (const stage of ["host", "open", "times", "boot"])
    assert.equal(
      parse(`{"type":"unavailable","stage":"${stage}","error":5}\n`),
      null,
    );
  for (const output of [
    "",
    frame,
    `${String.fromCharCode(0xfeff)}${frame}\n`,
    "{\n",
    `${frame}\n${frame}\n`,
    `{"type":"identity","build":${build},"build":${build},"bootSequence":7,"creationTime":"133"}\n`,
    `{"type":"identity","build":${build},"bootSequence":7,"creationTime":"133","extra":1}\n`,
    `{"type":"identity","build":${build},"bootSequence":7,"creationTime":"0"}\n`,
    '{"type":"unavailable","stage":"other","error":5}\n',
    '{"type":"unavailable","stage":"open","error":-1}\n',
    '{"type":"unavailable","stage":"open","error":5,"raw":"x"}\n',
  ])
    assert.throws(
      () => parse(output),
      (error) =>
        error.code === "ERR_WINDOWS_PROCESS_FACTS" &&
        error.reason === "frame" &&
        error.message === "Windows process facts are unavailable.",
    );
});

test("Windows identity capture refuses output over its byte limit", async () => {
  const limit = 16;
  const capture = (bytes) => {
    const stream = new PassThrough();
    const captured = facts.captureFrame(stream, limit);
    stream.end(Buffer.from(bytes));
    return captured;
  };
  assert.deepEqual(
    await capture("x".repeat(limit)),
    Buffer.from("x".repeat(limit)),
  );
  const secret = "private".padEnd(limit + 1, "x");
  assert.equal(Buffer.byteLength(secret), limit + 1);
  await assert.rejects(capture(secret), (error) => {
    assert.equal(error.code, "ERR_WINDOWS_PROCESS_FACTS");
    assert.equal(error.reason, "overflow");
    assert.doesNotMatch(
      JSON.stringify({ ...error, message: error.message }),
      /private/u,
    );
    return true;
  });
});

test("the Windows reader requires native AMD64 before reading boot evidence", () => {
  // Inspect the exact emitted guard on hosts that cannot run PowerShell.
  assert.match(
    IDENTITY_SCRIPT,
    /Invoke-Native IsWow64Process2 \(\[IntPtr\]\(-1\)\) \$machines \(\[IntPtr\]::Add\(\$machines, 2\)\)/u,
  );
  assert.match(
    IDENTITY_SCRIPT,
    /\$call\[0\] -ne 0 -and \$Marshal::ReadInt16\(\$machines, 0\) -eq 0 -and\s+\(\$Marshal::ReadInt16\(\$machines, 2\) -band 0xFFFF\) -eq 0x8664/u,
  );
  assert.match(
    IDENTITY_SCRIPT,
    /function Get-BootSequence \{\s+if \(-not \(Test-NativeX64\)\) \{ return \$null \}\s+\$shared = /u,
  );
});

test("the native prelude binds each library to its own DLL and type", () => {
  const close = { CloseHandle: ["B", "H"] };
  const prelude = nativePrelude({
    kernel32: close,
    ntdll: { NtClose: ["D", "H"] },
    user32: { GetProcessWindowStation: ["H"] },
    ole32: { CoTaskMemFree: ["V", "H"] },
    ktmw32: { CommitTransaction: ["B", "H"] },
  });
  // Each signature sits in its own library's entry and binds that DLL.
  assert.match(
    prelude,
    /@\{ type = 'AgentRunnerJobHost\.Kernel32'; dll = 'kernel32\.dll'; signatures = \[ordered\]@\{\s+CloseHandle = @\(\$B, \$H\)\s+\} \}/u,
  );
  assert.match(
    prelude,
    /@\{ type = 'AgentRunnerJobHost\.Ntdll'; dll = 'ntdll\.dll'; signatures = \[ordered\]@\{\s+NtClose = @\(\$D, \$H\)\s+\} \}/u,
  );
  assert.match(
    prelude,
    /@\{ type = 'AgentRunnerJobHost\.User32'; dll = 'user32\.dll'; signatures = \[ordered\]@\{\s+GetProcessWindowStation = @\(\$H\)\s+\} \}/u,
  );
  assert.match(
    prelude,
    /@\{ type = 'AgentRunnerJobHost\.Ole32'; dll = 'ole32\.dll'; signatures = \[ordered\]@\{\s+CoTaskMemFree = @\(\$V, \$H\)\s+\} \}/u,
  );
  assert.match(
    prelude,
    /dll = \[IO\.Path\]::Combine\(\[Environment\]::SystemDirectory, 'ktmw32\.dll'\); signatures = \[ordered\]@\{\s+CommitTransaction = @\(\$B, \$H\)/u,
  );
  assert.equal(kernel32Prelude(close), nativePrelude({ kernel32: close }));
  // Both hosts share the bootstrap and its exact language-mode refusal.
  assert.equal(facts.BOOTSTRAP_SCRIPT, BOOTSTRAP_SCRIPT);
  assert.equal(facts.nativePrelude, nativePrelude);
  assert.ok(
    BOOTSTRAP_SCRIPT.includes(
      `Write-Output '{"type":"refused","stage":"host","error":0,"reason":"language-mode"}'`,
    ),
  );
});

test("the native prelude refuses unknown libraries, invalid signatures and repeated names", () => {
  for (const libraries of [
    { unlisted: { CloseHandle: ["B", "H"] } },
    { toString: { CloseHandle: ["B", "H"] } },
    { kernel32: { "Close-Handle": ["B", "H"] } },
    { kernel32: { CloseHandle: ["B", "Q"] } },
    { kernel32: { CloseHandle: [] } },
    { kernel32: { CloseHandle: ["B", , "H"] } },
    { kernel32: { CloseHandle: ["B", "V"] } },
    { kernel32: { CloseHandle: "BH" } },
    {
      kernel32: { CloseHandle: ["B", "H"] },
      ntdll: { closehandle: ["D", "H"] },
    },
  ])
    assert.throws(() => nativePrelude(libraries), TypeError);
});

test("the Windows identity reader redacts a spawn failure without pipes", async () => {
  const child = new EventEmitter();
  child.stdin = null;
  child.stdout = null;
  child.kill = () => false;
  await assert.rejects(
    facts.queryProcessIdentity(42, {
      resolveHost: () => ({ path: "powershell.exe", env: {} }),
      spawnReader() {
        process.nextTick(() => {
          child.emit(
            "error",
            Object.assign(new Error("spawn details"), { code: "EMFILE" }),
          );
        });
        return child;
      },
    }),
    {
      code: "ERR_WINDOWS_PROCESS_FACTS",
      reason: "spawn",
      message: "Windows process facts are unavailable.",
    },
  );
  await new Promise((resolve) => process.nextTick(resolve));
});

test("the Windows identity deadline charges host binding and refuses late frames", async (t) => {
  const timeout = { code: "ERR_WINDOWS_PROCESS_FACTS", reason: "timeout" };
  const host = { path: "powershell.exe", env: {} };
  let time = 0;
  const now = () => time;
  await assert.rejects(
    facts.queryProcessIdentity(42, {
      now,
      resolveHost() {
        time = 4_000;
        return host;
      },
      spawnReader: spy("spawnReader"),
    }),
    timeout,
  );

  for (const [millisecondsAtSpawn, millisecondsAtClose] of [
    [4_000, 4_000],
    [3_000, 4_000],
  ]) {
    time = 0;
    const child = Object.assign(new EventEmitter(), {
      stdin: new PassThrough(),
      stdout: new PassThrough(),
      kill: t.mock.fn(),
    });
    await assert.rejects(
      facts.queryProcessIdentity(42, {
        now,
        resolveHost: () => host,
        spawnReader() {
          time = millisecondsAtSpawn;
          queueMicrotask(() => {
            time = millisecondsAtClose;
            child.stdout.end(
              `{"type":"identity","build":${expectedWindowsBuild},"bootSequence":7,"creationTime":"133"}\n`,
            );
            child.emit("close", 0, null);
          });
          return child;
        },
      }),
      timeout,
    );
    assert.equal(child.kill.mock.callCount(), 1);
  }
});

test("the Windows identity reader uses only the remaining time for a pending frame", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let time = 0;
  const child = Object.assign(new EventEmitter(), {
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    kill: t.mock.fn(),
  });
  const reading = facts.queryProcessIdentity(42, {
    now: () => time,
    resolveHost() {
      time = 3_000;
      return { path: "powershell.exe", env: {} };
    },
    spawnReader: () => child,
  });
  const rejected = assert.rejects(reading, {
    code: "ERR_WINDOWS_PROCESS_FACTS",
    reason: "timeout",
  });
  time += 1_000;
  t.mock.timers.tick(1_000);
  await rejected;
  assert.equal(child.kill.mock.callCount(), 1);
});

test(
  "Windows x64 build 26300 returns repeatable process identities within one boot",
  { skip: !windowsX64 },
  async (t) => {
    // Node retains the child's process handle while it runs.
    const child = spawn(
      process.execPath,
      ["-e", "setInterval(() => {}, 1000)"],
      { stdio: "ignore", windowsHide: true },
    );
    const closed = once(child, "close");
    t.after(async () => {
      child.kill();
      await closed;
    });
    await once(child, "spawn");
    const first = await facts.readProcessIdentity(child.pid);
    const second = await facts.readProcessIdentity(child.pid);
    assert.deepEqual(first, second);
    assert.deepEqual(validateProcessIdentity(first), first);
    assert.equal(
      facts.parseWindowsBootId(first.bootId)?.build,
      expectedWindowsBuild,
    );
    const own = await facts.readProcessIdentity(process.pid);
    assert.equal(first.bootId, own.bootId);
    assert.notEqual(first.startTicks, own.startTicks);
    t.diagnostic(
      JSON.stringify({
        childFirst: first,
        childSecond: second,
        runner: own,
      }),
    );
  },
);

test("the Windows start assertion fails closed with its distinct code", () => {
  assert.throws(
    () => windows.assertOwnedLaunchAvailable(),
    owned("ERR_OWNED_LAUNCH_UNAVAILABLE", "launcher-setup"),
  );
});

test(
  "Windows detached launches refuse the admission channel off Windows x64",
  { skip: windowsX64 },
  (t) => {
    const spawnProcess = t.mock.fn(() => assert.fail("Unexpected spawn."));
    assert.throws(
      () =>
        windows.launchDetachedProcess(process.execPath, [], {
          environment: {},
          ipc: true,
          spawnProcess,
        }),
      owned("ERR_OWNED_LAUNCH_UNAVAILABLE", "launcher-setup"),
    );
    assert.equal(spawnProcess.mock.callCount(), 0);
    assert.equal(windows.receiveDetachedDispatch(10_000), null);
  },
);

test("Windows detached launches strip removed names in any letter case", (t) => {
  const removed = [
    "AGENT_RUNNER_PARENT_DISPATCH",
    "AGENT_RUNNER_PARENT_RUNTIME_COMPATIBILITY",
    "AGENT_RUNNER_PARENT_STOP_CHECKPOINT",
    "AGENT_RUNNER_PARENT_PAYLOAD",
  ];
  const environment = { Path: "C:\\Windows" };
  for (const name of removed) {
    environment[name] = "inherited";
    environment[name.toLowerCase()] = "inherited";
    environment[name[0] + name.slice(1).toLowerCase()] = "inherited";
  }
  const bindings = {
    AGENT_RUNNER_PARENT_DISPATCH: "1",
    AGENT_RUNNER_PARENT_RUNTIME_COMPATIBILITY: "fixture-runtime",
  };
  // Only Windows x64 carries the admission channel.
  for (const ipc of windowsX64 ? [false, true] : [false]) {
    const child = new EventEmitter();
    child.pid = 4_242;
    child.kill = t.mock.fn();
    child.unref = t.mock.fn();
    const spawnProcess = t.mock.fn(() => child);
    const launched = windows.launchDetachedProcess(
      process.execPath,
      ["resume"],
      {
        environment,
        removed,
        bindings,
        ipc,
        spawnProcess,
        onStart() {},
        onListening() {},
        onExit() {},
        onError() {},
      },
    );
    assert.equal(launched.pid, 4_242);
    assert.deepEqual(spawnProcess.mock.calls[0].arguments, [
      process.execPath,
      ["resume"],
      {
        detached: true,
        env: { Path: "C:\\Windows", ...bindings },
        stdio: ipc ? ["ignore", "ignore", "ignore", "ipc"] : "ignore",
      },
    ]);
    assert.equal(child.listenerCount("message"), ipc ? 1 : 0);
    launched.release(false);
    assert.equal(child.kill.mock.callCount(), 0);
    assert.equal(child.unref.mock.callCount(), 1);
    assert.equal(child.listenerCount("message"), 0);
  }
});

test("Windows owned launches refuse without touching injected effects", async (t) => {
  const unverifiable = owned(
    "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    "launcher-setup",
  );
  const unexpectedEffect = t.mock.fn(() => assert.fail("Unexpected effect."));
  const options = {
    resolveLauncher: unexpectedEffect,
    onProcess: unexpectedEffect,
  };
  assert.throws(
    () => windows.spawnOwnedProcess(process.execPath, [], options),
    unverifiable,
  );
  assert.throws(
    () =>
      windows.resolveOwnedProcessLauncher(process.cwd(), {
        probe: unexpectedEffect,
      }),
    unverifiable,
  );
  assert.throws(
    () => windows.assertOwnedProcessLauncherProtected(process.execPath),
    unverifiable,
  );
  assert.throws(() => windows.ownedArgumentVectorBytes([]), unverifiable);
  await assert.rejects(
    windows.executeOwnedProcess("C:\\tools\\fixture.exe", [], {
      ...options,
      cwd: "C:\\work",
    }),
    unverifiable,
  );
  const buffered = { cwd: "C:\\work", onProcess: unexpectedEffect };
  const isolation = { ownershipMode: "native-sandbox-provider" };
  const { executeOwnedProcess } = createWindowsOwnedProcesses({
    launch: unexpectedEffect,
  });
  for (const request of [
    { ...buffered, ...isolation },
    Object.assign(Object.create(isolation), buffered),
    Object.defineProperty({ ...buffered }, "ownershipMode", {
      value: isolation.ownershipMode,
    }),
  ])
    await assert.rejects(
      executeOwnedProcess("C:\\tools\\fixture.exe", [], request),
      unverifiable,
    );
  const report = t.mock.fn();
  await assert.rejects(
    executeOwnedProcess(
      "C:\\tools\\fixture.exe",
      [],
      Object.defineProperty(
        { ...buffered, onDisposition: report },
        "executableBinding",
        {
          value: Object.freeze({}),
        },
      ),
    ),
    unverifiable,
  );
  assert.deepEqual(
    report.mock.calls.map(({ arguments: args }) => args),
    [[{ state: "not-started" }]],
  );
  await assert.rejects(
    windows.withScratchRetirement(
      { onProcess: unexpectedEffect },
      unexpectedEffect,
      { spawn: unexpectedEffect },
    ),
    unverifiable,
  );
  assert.equal(unexpectedEffect.mock.callCount(), 0);
});

test("Windows isolation and observations are unavailable", async (t) => {
  for (const check of [
    () => windows.verifyIsolationLauncher(process.execPath),
    () => windows.resolveIsolationLauncher(),
  ])
    assert.throws(check, (error) => error.reason === "unavailable");
  assert.throws(() => windows.createIsolatedCommand({}));
  assert.equal(windows.ownedArgumentCapacity(), null);
  assert.equal(windows.argumentCapacityFromAuxv(Buffer.alloc(16)), null);
  const samples = [];
  assert.equal(
    windows.inspectOwnedSessionProcesses(1, "token", {
      onInspection: (sample) => samples.push(sample),
    }),
    null,
  );
  assert.deepEqual(samples, [null]);
  const probeExecutable = t.mock.fn(() =>
    assert.fail("Unexpected scratch executable probe."),
  );
  assert.equal(await windows.bindScratchExecutable({ probeExecutable }), null);
  assert.equal(probeExecutable.mock.callCount(), 0);
  await assert.rejects(windows.verifyScratchExecutable({}), {
    message: "Scratch retirement executable is unbound.",
  });
  for (const paths of [
    windows.BUBBLEWRAP_CANDIDATES,
    windows.ISOLATION_SYSTEM_PATHS,
  ]) {
    assert.deepEqual(paths, []);
    assert.ok(Object.isFrozen(paths));
  }
  assert.equal(windows.PROCESS_GROUPS_AVAILABLE, false);
});

test("Windows termination reconciles only absent or proven previous-boot owners", async () => {
  const build = expectedWindowsBuild;
  const identity = (bootSequence) =>
    facts.windowsProcessIdentity({ build, bootSequence, creationTime: "100" });
  const previous = (processIdentity, host = hostname()) => ({
    pid: 1,
    status: "live",
    previousBoot: true,
    hostname: host,
    processIdentity,
  });
  let reads = 0;
  const terminate = (owner, current = identity(2)) =>
    windows.terminateOwnedProcess(1, async () => owner, {
      readCurrentIdentity: async () => {
        reads += 1;
        return current;
      },
    });
  assert.equal(await terminate(null), undefined);
  // Same host, format 1 on both sides and a differing boot sequence.
  assert.equal(await terminate(previous(identity(1))), undefined);
  assert.equal(reads, 1);
  const outsideBuild = (build + 1).toString(16).padStart(4, "0");
  // An out-of-scope or missing recorded boot ID refuses before any read.
  for (const owner of [
    previous({
      bootId: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
      startTicks: "100",
    }),
    previous({
      bootId: `00000001-${outsideBuild}-0000-0000-000000000001`,
      startTicks: "100",
    }),
    { pid: 1, status: "live", previousBoot: true, hostname: hostname() },
  ]) {
    reads = 0;
    await assert.rejects(
      terminate(owner),
      owned("ERR_EXECUTION_PROCESS_UNVERIFIABLE", "recovery-identity"),
    );
    assert.equal(reads, 0);
  }
  for (const [owner, current] of [
    [previous(identity(1), `${hostname()}-foreign`)],
    [previous(identity(1)), null],
    [previous(identity(2))],
    [{ pid: 1, status: "live", previousBoot: true }],
    [{ ...previous(identity(1)), pid: 2 }],
    [
      {
        ...previous({
          bootId: `00000001-${outsideBuild}-0000-0000-000000000001`,
        }),
        status: "dead",
      },
    ],
  ])
    await assert.rejects(
      terminate(owner, current),
      owned("ERR_EXECUTION_PROCESS_UNVERIFIABLE", "recovery-identity"),
    );
  await assert.rejects(
    windows.terminateOwnedProcess(1, async () => previous(identity(1)), {
      readCurrentIdentity: async () => {
        throw new Error("Unavailable current evidence.");
      },
    }),
    owned("ERR_EXECUTION_PROCESS_UNVERIFIABLE", "recovery-identity"),
  );
  await assert.rejects(
    windows.terminateOwnedProcess(1, async () => ({ pid: 1, status: "dead" })),
    owned("ERR_EXECUTION_PROCESS_UNVERIFIABLE", "recovery-inspection"),
  );
  for (const status of ["live", "replaced", "unverifiable"])
    await assert.rejects(
      windows.terminateOwnedProcess(1, async () => ({ pid: 1, status })),
      owned("ERR_EXECUTION_PROCESS_UNVERIFIABLE", "recovery-identity"),
    );
});

test(
  "non-Windows hosts keep the Linux adapter",
  { skip: selectPlatformHost() === "windows" },
  () => {
    for (const [name, value] of Object.entries(linux))
      assert.equal(platform[name], value, name);
    assert.equal(platform.PROCESS_GROUPS_AVAILABLE, true);
    assert.equal(platform.assertOwnedLaunchAvailable(), undefined);
  },
);

test("Windows owned launches reject unsupported options before abort or launch", (t) => {
  const launch = t.mock.fn();
  const onProcess = t.mock.fn();
  const { spawnOwnedProcess } = createWindowsOwnedProcesses({ launch });
  const signal = AbortSignal.abort(new Error("Already aborted."));
  const sparse = ["pipe"];
  sparse.length = 3;
  for (const invalid of [
    { stdio: undefined },
    { stdio: sparse },
    { stdio: ["pipe", "pipe", "pipe", "pipe"] },
    { stdio: ["pipe", "ignore", "pipe"] },
    { stdio: ["ignore", "pipe", "ignore"] },
    { ownershipMode: "namespaced" },
    { ownershipMode: "codex-mcp-discovery" },
    { ownershipMode: "native-sandbox-provider" },
    { ownershipMode: "standalone-native-sandbox-provider" },
    { ownershipMode: "claude-git-metadata" },
    { ownershipMode: "codex-storage-retirement" },
    { onProcess: undefined },
    { onProcess: true },
    { extra: true },
  ]) {
    const options = { stdio: "ignore", onProcess, signal, ...invalid };
    if (options.stdio === undefined) delete options.stdio;
    if (options.onProcess === undefined) delete options.onProcess;
    assert.throws(
      () => spawnOwnedProcess(process.execPath, [], options),
      owned("ERR_EXECUTION_PROCESS_UNVERIFIABLE", "launcher-setup"),
    );
  }
  assert.equal(launch.mock.callCount(), 0);
  assert.equal(onProcess.mock.callCount(), 0);
});

test("Windows owned launches preserve the pre-aborted reason", (t) => {
  const launch = t.mock.fn();
  const onProcess = t.mock.fn();
  const reason = new Error("Cancelled before launch.");
  const { spawnOwnedProcess } = createWindowsOwnedProcesses({ launch });
  assert.throws(
    () =>
      spawnOwnedProcess(process.execPath, [], {
        signal: AbortSignal.abort(reason),
        stdio: "ignore",
        onProcess,
      }),
    (error) => error === reason,
  );
  assert.equal(launch.mock.callCount(), 0);
  assert.equal(onProcess.mock.callCount(), 0);
});

test(
  "Windows owned launches with valid options refuse off Windows x64",
  { skip: windowsX64 },
  (t) => {
    const launch = t.mock.fn();
    const onProcess = t.mock.fn();
    const { spawnOwnedProcess } = createWindowsOwnedProcesses({ launch });
    for (const stdio of ["ignore", "pipe"])
      assert.throws(
        () => spawnOwnedProcess(process.execPath, [], { stdio, onProcess }),
        owned("ERR_EXECUTION_PROCESS_UNVERIFIABLE", "launcher-setup"),
      );
    assert.equal(launch.mock.callCount(), 0);
    assert.equal(onProcess.mock.callCount(), 0);
  },
);

const unverifiableAt = (site) =>
  owned("ERR_EXECUTION_PROCESS_UNVERIFIABLE", site);
function fakeWindowsTest(name, run) {
  test(name, { skip: !windowsX64, timeout: 30_000 }, run);
}

const releasedFrame = line({ type: "released" });
const exitedFrame = line({ type: "exited" });
const retirementFrame = (receipt) => line({ type: "settled", ...receipt });
const streamFailure = (cause) => (error) =>
  error.code === "ERR_WINDOWS_PAYLOAD_STREAM" && error.cause === cause;

test("Windows buffered launches bind absolute paths before inspecting arguments", async (t) => {
  const launch = t.mock.fn();
  const { executeOwnedProcess } = createWindowsOwnedProcesses({ launch });
  const file = "C:\\tools\\fixture.exe";
  const cwd = "\\\\server\\share\\work";
  const reason = new Error("Already cancelled.");
  const onProcess = t.mock.fn();
  const args = [];
  Object.defineProperty(args, 0, {
    get: () => assert.fail("Arguments were inspected before path binding."),
  });
  for (const [command, directory, field] of [
    ["git", cwd, "file"],
    ["C:fixture.exe", cwd, "file"],
    ['C:\\tools\\bad"name.exe', cwd, "file"],
    ["\\\\server", cwd, "file"],
    [file, "relative", "cwd"],
    [file, 'C:\\bad"name', "cwd"],
    [file, "\\\\server\\bad*share\\work", "cwd"],
    [file, "\\\\server\\..\\work", "cwd"],
    [file, "\\\\?\\C:\\work", "cwd"],
  ])
    await assert.rejects(
      executeOwnedProcess(command, args, { cwd: directory, onProcess }),
      { name: "TypeError", message: new RegExp("^" + field + " must be") },
    );
  await assert.rejects(
    executeOwnedProcess(file, [], {
      cwd,
      onProcess,
      signal: AbortSignal.abort(reason),
    }),
    (error) => error === reason,
  );
  await assert.rejects(
    executeOwnedProcess(file, [], { cwd, onProcess, deadlineNs: "0" }),
    { code: "ERR_OWNED_PROCESS_DEADLINE" },
  );
  assert.equal(launch.mock.callCount(), 0);
  assert.equal(onProcess.mock.callCount(), 0);
});

function bufferedJob(
  t,
  { monotonicNow, onRelease = () => {}, completeNaturally = false } = {},
) {
  const { connect, sockets } = createFakeConnector();
  const stopped = Promise.withResolvers();
  let forceClose;
  const fake = createFakeJobHost((command, reply, finish) => {
    if (command === null) {
      forceClose = finish;
      reply(line({ type: "ready" }));
    }
    if (command === "ready") reply(line(custodyFrame()));
    if (command === "release") {
      reply(releasedFrame);
      onRelease(sockets);
      if (completeNaturally) reply(exitedFrame);
    }
    if (command === "stop") stopped.resolve(finish);
  });
  let retired;
  const adapter = createWindowsOwnedProcesses({
    monotonicNow,
    async launch(file, args, options) {
      const job = await launchJobProcess(file, args, {
        ...options,
        spawn: fake.spawn,
        connect,
      });
      void job.settled.then(
        (receipt) => {
          retired = receipt;
        },
        () => {},
      );
      return job;
    },
  });
  const controller = new AbortController();
  let completion;
  let admission;
  t.after(async () => {
    controller.abort();
    forceClose?.();
    await completion?.catch(() => {});
  });
  return {
    fake,
    start(file, args, { onProcess, signal, ...options }) {
      completion = adapter.executeOwnedProcess(file, args, {
        env: {},
        ...options,
        signal: signal
          ? AbortSignal.any([signal, controller.signal])
          : controller.signal,
        onProcess(pid, proof, gate) {
          if (pid === null) {
            assert.equal(proof, undefined);
            assert.ok(retired);
            assert.equal(admission.retirement, retired);
          } else {
            assert.equal(gate.retirement, null);
            admission = gate;
          }
          return onProcess?.(pid, proof, gate);
        },
      });
      void completion.catch(() => {});
      return completion;
    },
    async settle() {
      const finish = await Promise.race([
        stopped.promise,
        completion.then(() => assert.fail("Expected Job stop.")),
      ]);
      for (const output of [sockets.stdout, sockets.stderr])
        if (!output.destroyed) output.push(null);
      finish(
        retirementFrame({
          ...primaryReceipt({
            exitCode: completeNaturally ? 0 : 0x4a4f4221,
            exitedBeforeStop: completeNaturally,
          }),
          resume: fake.commands.includes("release")
            ? "resumed"
            : "not-attempted",
        }),
      );
    },
  };
}

fakeWindowsTest(
  "Windows buffered command capacity uses the exact quoted UTF-16 launch",
  async (t) => {
    const cwd = process.cwd();
    const file = "\\\\server\\share\\test tools\\fixture.exe";
    const suffix = '😀 \\"\\';
    const prefix = '"' + file + '" "';
    const quotedSuffix = suffix.slice(0, -3) + '\\\\\\"\\\\"';
    const fitting = "a".repeat(32_766 - prefix.length - quotedSuffix.length);
    const tooLong = bufferedJob(t);
    const register = t.mock.fn(() => false);
    await assert.rejects(
      tooLong.start(file, [fitting + "a" + suffix], {
        cwd,
        onProcess: register,
      }),
      {
        name: "TypeError",
        message: "The command line exceeds the Windows limit.",
      },
    );
    assert.equal(tooLong.fake.host, undefined);
    assert.equal(register.mock.callCount(), 0);
    const exact = bufferedJob(t);
    const rejected = assert.rejects(
      exact.start(file, [fitting + suffix], { onProcess: register }),
      { code: "ERR_OWNED_PROCESS_FAILED" },
    );
    await exact.settle();
    await rejected;
    assert.equal(exact.fake.request.file, file);
    assert.equal(exact.fake.request.cwd, cwd);
    assert.equal(
      exact.fake.request.commandLine,
      prefix + fitting + quotedSuffix,
    );
    assert.equal(exact.fake.request.commandLine.length, 32_766);
    assert.deepEqual(exact.fake.commands, ["ready", "stop"]);
  },
);

fakeWindowsTest(
  "Windows buffered deadline and timeout stop before registration can release",
  async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout"] });
    for (const timeout of [false, true]) {
      let now = 0n;
      const job = bufferedJob(t, { monotonicNow: () => now });
      const registered = Promise.withResolvers();
      const acknowledge = Promise.withResolvers();
      const cleared = t.mock.fn();
      const result = job.start("C:\\tools\\fixture.exe", [], {
        ...(timeout ? { timeout: 20 } : { deadlineNs: "20000000" }),
        async onProcess(pid, _proof, gate) {
          if (pid === null) return cleared();
          registered.resolve(gate);
          await acknowledge.promise;
        },
      });
      const rejected = assert.rejects(result, {
        code: timeout ? "ETIMEDOUT" : "ERR_OWNED_PROCESS_DEADLINE",
      });
      try {
        const gate = await Promise.race([registered.promise, result]);
        assert.equal(gate.canRelease(), true);
        now = 20_000_000n;
        if (timeout) {
          t.mock.timers.tick(20);
          await job.settle();
          assert.equal(cleared.mock.callCount(), 0);
        }
      } finally {
        acknowledge.resolve();
      }
      if (!timeout) await job.settle();
      await rejected;
      assert.equal(cleared.mock.callCount(), 1);
      assert.deepEqual(job.fake.commands, ["ready", "stop"]);
    }
  },
);

fakeWindowsTest(
  "Windows buffered overflow counts stdout and stderr together",
  async (t) => {
    const job = bufferedJob(t, {
      onRelease({ stdout, stderr }) {
        stdout.push(Buffer.from("ab"));
        stderr.push(Buffer.from("cd"));
      },
    });
    const result = job.start("C:\\tools\\fixture.exe", [], { maxBuffer: 3 });
    const rejected = assert.rejects(result, {
      code: "ERR_CHILD_PROCESS_STDIO_MAXBUFFER",
      stdout: "ab",
      stderr: "",
    });
    await job.settle();
    await rejected;
    assert.deepEqual(job.fake.commands, ["ready", "release", "stop"]);
  },
);

fakeWindowsTest(
  "Windows buffered abort preserves its reason and denied registration never releases",
  async (t) => {
    const reason = new Error("Stop the buffered fixture.");
    for (const aborted of [false, true]) {
      const controller = new AbortController();
      const job = bufferedJob(t, { onRelease: () => controller.abort(reason) });
      const calls = [];
      const result = job.start("C:\\tools\\fixture.exe", [], {
        signal: controller.signal,
        onProcess(pid) {
          calls.push(pid);
          return aborted;
        },
      });
      const rejected = assert.rejects(
        result,
        aborted
          ? (error) => error === reason
          : { code: "ERR_OWNED_PROCESS_FAILED", stdout: "", stderr: "" },
      );
      await job.settle();
      await rejected;
      assert.deepEqual(calls, [custodyFrame().pid, null]);
      assert.deepEqual(
        job.fake.commands,
        aborted ? ["ready", "release", "stop"] : ["ready", "stop"],
      );
    }
  },
);

function destroyStreams(child) {
  for (const stream of child.stdio) stream?.destroy();
}

function fakeWindowsAdapter(t) {
  const cwd = resolveWindowsDirectory();
  const pending = new Set();
  t.after(async () => {
    await Promise.all([...pending].map((close) => close()));
  });

  let launch;
  const adapter = createWindowsOwnedProcesses({
    launch: (...args) => launch(...args),
  });
  function start({
    frame = custodyFrame(),
    sendCustody = (reply) => reply(line(frame)),
    onProcess,
    signal,
    observeRelease = false,
    stdio = ["ignore", "ignore", "ignore"],
    connect,
    executableBinding,
    ownershipMode,
    env = {},
  } = {}) {
    const commands = new Map(
      ["ready", "release", "stop"].map((command) => [
        command,
        Promise.withResolvers(),
      ]),
    );
    let finishHost;
    const fake = createFakeJobHost((command, reply, finish) => {
      if (command === null) {
        finishHost = finish;
        reply(line({ type: "ready" }));
      }
      commands.get(command)?.resolve({ reply, finish });
      if (command === "ready") sendCustody(reply, finish);
    });
    let launched;
    let release;
    launch = (file, args, options) => {
      launched = launchJobProcess(file, args, {
        ...options,
        spawn: fake.spawn,
        connect,
      });
      if (!observeRelease) return launched;
      return launched.then((job) => {
        release = t.mock.fn(job.release);
        return Object.create(job, { release: { value: release } });
      });
    };
    const calls = [];
    let owner;
    const child = adapter.spawnOwnedProcess(
      executableBinding?.path ?? join(cwd, "tool.exe"),
      [],
      {
        cwd: executableBinding?.workingDirectory ?? cwd,
        env,
        signal,
        stdio,
        executableBinding,
        ...(ownershipMode === undefined ? {} : { ownershipMode }),
        onProcess(pid, proof, gate) {
          calls.push([pid, child.ownedRetirement]);
          if (pid !== null)
            owner = {
              pid,
              hostname: hostname(),
              processIdentity: proof.processIdentity,
              status: "live",
            };
          return onProcess?.(pid, proof, gate);
        },
      },
    );
    const close = async () => {
      child.kill();
      finishHost?.();
      destroyStreams(child);
      await child.ownedCompletion.catch(() => {});
    };
    pending.add(close);
    void child.ownedCompletion.then(
      () => pending.delete(close),
      () => pending.delete(close),
    );
    return {
      child,
      fake,
      calls,
      launched,
      get owner() {
        return owner;
      },
      get release() {
        return release;
      },
      command: (name) =>
        Promise.race([
          commands.get(name).promise,
          child.ownedCompletion.then(() =>
            assert.fail(`Missing ${name} command.`),
          ),
        ]),
      receipt({
        exitCode = 0x4a4f4221,
        exitedBeforeStop = false,
        ...overrides
      } = {}) {
        return {
          ...primaryReceipt({
            pid: frame.pid,
            exitCode,
            exitedBeforeStop,
          }),
          ...overrides,
        };
      },
    };
  }
  const terminate = (owner, inspect = async () => owner) =>
    adapter.terminateOwnedProcess(owner.pid, inspect);
  return { terminate, start };
}

function childLifecycle(child) {
  const events = [];
  child.on("exit", (...args) => events.push(["exit", ...args]));
  child.on("close", (...args) => events.push(["close", ...args]));
  return events;
}

function appServerClient(child, signal) {
  return createCodexAppServerClient(
    child,
    CodexAdapterError,
    signal,
    undefined,
    undefined,
    undefined,
    { trackModelReroutes: true },
  );
}

fakeWindowsTest(
  "Windows App Server EOF emits exit before drained close",
  async (t) => {
    const { connect, sockets } = createFakeConnector();
    let admission;
    let retirementAtClear;
    const { child, command, receipt } = fakeWindowsAdapter(t).start({
      stdio: "pipe",
      connect,
      onProcess(pid, _proof, gate) {
        if (pid === null) retirementAtClear = admission.retirement;
        else {
          admission = gate;
          assert.equal(admission.retirement, null);
          assert.throws(() => {
            admission.retirement = {};
          }, TypeError);
        }
      },
    });
    const events = childLifecycle(child);
    const client = createCodexAppServerClient(child, CodexAdapterError);
    const { reply } = await command("release");
    reply(releasedFrame);
    const eof = once(sockets.stdin, "finish");
    const closing = client.close();
    void closing.catch(() => {});
    await eof;

    const exited = once(child, "exit", { signal: t.signal });
    reply(exitedFrame);
    const { finish } = await command("stop");
    // A kill after the natural exit cannot replace its ordering evidence.
    assert.equal(child.kill(), true);
    const retired = receipt({ exitCode: 0, exitedBeforeStop: true });
    finish(retirementFrame(retired));
    assert.deepEqual(await exited, [0, null]);
    assert.deepEqual(events, [["exit", 0, null]]);
    assert.strictEqual(retirementAtClear, child.ownedRetirement);
    assert.deepEqual(retirementAtClear, retired);

    const stdoutEnded = once(child.stdout, "end", { signal: t.signal });
    sockets.stdout.push('{"method":"fixture/late"}\n');
    sockets.stdout.push(null);
    await stdoutEnded;
    assert.deepEqual(events, [["exit", 0, null]]);
    sockets.stderr.push(null);
    await closing;
    const { outcome } = await child.ownedCompletion;
    assert.deepEqual(child.ownedOutcomeBeforeTermination, outcome);
    assert.deepEqual(client.exitOutcome, outcome);
    assert.deepEqual(events, [
      ["exit", 0, null],
      ["close", 0, null],
    ]);
  },
);

fakeWindowsTest(
  "Windows App Server unexpected close rejects pending requests even when clear fails",
  async (t) => {
    const { connect } = createFakeConnector();
    const clearError = new Error("Durable clear failed.");
    const { child, command, receipt } = fakeWindowsAdapter(t).start({
      stdio: "pipe",
      connect,
      onProcess(pid) {
        if (pid === null) throw clearError;
      },
    });
    const events = childLifecycle(child);
    const client = appServerClient(child);
    const { reply } = await command("release");
    reply(releasedFrame);
    const pending = assert.rejects(client.request("initialize", {}), {
      code: "ERR_CODEX_PROCESS_EXITED",
      diagnosticClass: "app_server_unexpected_close",
    });
    void pending.catch(() => {});
    reply(exitedFrame);
    const { finish } = await command("stop");
    finish(retirementFrame(receipt({ exitCode: 23, exitedBeforeStop: true })));
    await assert.rejects(
      child.ownedCompletion,
      (error) => error === clearError,
    );
    assert.deepEqual(events, [
      ["exit", 23, null],
      ["close", 23, null],
    ]);
    await pending;
    assert.equal(child.stdout.destroyed, true);
    assert.equal(child.stderr.destroyed, true);
    assert.deepEqual(client.orderedExit, client.exitOutcome);
  },
);

fakeWindowsTest(
  "Windows lifecycle listener exceptions preserve the clear failure",
  async (t) => {
    const clearError = new Error("Durable clear failed.");
    const { child, command, receipt } = fakeWindowsAdapter(t).start({
      onProcess(pid) {
        if (pid === null) throw clearError;
      },
    });
    const events = childLifecycle(child);
    for (const event of ["exit", "close"]) {
      child.once(event, () => {
        throw new Error(`Synthetic ${event} listener failure.`);
      });
    }

    const { reply } = await command("release");
    reply(releasedFrame + exitedFrame);
    const { finish } = await command("stop");
    finish(retirementFrame(receipt({ exitCode: 0, exitedBeforeStop: true })));
    await assert.rejects(
      child.ownedCompletion,
      (error) => error === clearError,
    );
    assert.deepEqual(events, [
      ["exit", 0, null],
      ["close", 0, null],
    ]);
  },
);

fakeWindowsTest(
  "Windows App Server kill signals request Job stop",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    for (const signal of [undefined, "SIGTERM", "SIGKILL"]) {
      const { connect, sockets } = createFakeConnector();
      const { child, command, receipt } = adapter.start({
        stdio: "pipe",
        connect,
      });
      const client = appServerClient(child);
      const { reply } = await command("release");
      reply(releasedFrame);
      assert.equal(child.kill(signal), true);
      const { finish } = await command("stop");
      const closing = client.close();
      void closing.catch(() => {});
      // Even if the receipt attributes the exit code to the primary, the
      // earlier kill prevents an ordered natural-exit claim.
      reply(exitedFrame);
      sockets.stdout.push(null);
      sockets.stderr.push(null);
      finish(retirementFrame(receipt({ exitCode: 7, exitedBeforeStop: true })));
      await closing;
      assert.deepEqual(
        client.exitOutcome,
        (await child.ownedCompletion).outcome,
      );
      assert.equal(client.exitOutcome.exitCode, 7);
      assert.equal(client.orderedExit, undefined);
    }
  },
);

fakeWindowsTest(
  "Windows exact-owner stop precedes a later primary exit report",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    const launch = adapter.start();
    const { reply } = await launch.command("release");
    reply(releasedFrame);
    const terminating = adapter.terminate(launch.owner);
    const { finish } = await launch.command("stop");
    reply(exitedFrame);
    const receipt = launch.receipt({ exitCode: 7, exitedBeforeStop: true });
    finish(retirementFrame(receipt));
    await terminating;
    const { outcome } = await launch.child.ownedCompletion;
    assert.equal(outcome.exitCode, 7);
    assert.equal(launch.child.ownedOutcomeBeforeTermination, undefined);
  },
);

fakeWindowsTest(
  "Windows App Server observes a launch error before custody",
  async (t) => {
    const cause = new TypeError("Synthetic launch refusal.");
    const { spawnOwnedProcess } = createWindowsOwnedProcesses({
      async launch() {
        throw cause;
      },
    });
    const child = spawnOwnedProcess(process.execPath, [], {
      stdio: "pipe",
      onProcess: spy("registration"),
    });
    const events = childLifecycle(child);
    const client = appServerClient(child);
    child.once("error", () => {
      throw new Error("Synthetic error listener failure.");
    });
    try {
      await Promise.all([
        assert.rejects(child.ownedCompletion, (error) => error === cause),
        assert.rejects(client.request("initialize", {}), {
          code: "ERR_CODEX_PROCESS_FAILED",
          cause,
        }),
      ]);
      assert.deepEqual(events, []);
    } finally {
      await client.close({ retainProcess: true });
    }
  },
);

fakeWindowsTest(
  "Windows stdio arrays select the ignored or piped launch",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    for (const mode of ["ignore", "pipe"]) {
      const { connect, sockets } = createFakeConnector();
      const { child, fake, command, receipt } = adapter.start({
        stdio: [mode, mode, mode],
        connect,
      });
      const { reply } = await command("release");
      assert.deepEqual(child.stdio, [child.stdin, child.stdout, child.stderr]);
      if (mode === "ignore") {
        assert.equal(Object.hasOwn(fake.request, "streams"), false);
        assert.deepEqual(child.stdio, [null, null, null]);
      } else {
        assert.ok(fake.request.streams);
        for (const [role, socket] of Object.entries(sockets)) {
          assert.ok(child[role]);
          assert.notEqual(child[role], socket);
        }
        destroyStreams(child);
      }
      reply(releasedFrame);
      reply(exitedFrame);
      const { finish } = await command("stop");
      const retired = receipt({ exitCode: 0, exitedBeforeStop: true });
      finish(retirementFrame(retired));
      assert.deepEqual((await child.ownedCompletion).retirement, retired);
    }
  },
);

fakeWindowsTest(
  "Windows payload stream failure during registration closes the release gate",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    for (const loseTransport of [false, true]) {
      const registering = Promise.withResolvers();
      const acknowledged = Promise.withResolvers();
      const { connect, sockets } = createFakeConnector();
      const launch = adapter.start({
        stdio: "pipe",
        connect,
        onProcess(pid, _proof, gate) {
          if (pid === null) return;
          registering.resolve(gate);
          return acknowledged.promise;
        },
      });
      const { child, fake, command, receipt } = launch;
      const cause = new Error("Synthetic output transport failure.");
      const retired = receipt({
        resume: loseTransport ? "not-attempted" : "resumed",
        exitCode: loseTransport ? 0x4a4f4221 : 0,
        exitedBeforeStop: !loseTransport,
      });
      try {
        const { canRelease } = await registering.promise;
        if (loseTransport) {
          const socketErrored = t.mock.fn();
          sockets.stdout.once("error", socketErrored);
          sockets.stdout.destroy(cause);
          acknowledged.resolve();
          // The registration continuation runs before the socket error event.
          await Promise.resolve();
          assert.equal(socketErrored.mock.callCount(), 0);
          assert.equal(child.stdout.destroyed, true);
        } else {
          const stdinFinished = finished(child.stdin, {
            cleanup: true,
            signal: t.signal,
          });
          child.stdin.end();
          await stdinFinished;
          assert.equal(child.stdin.writableFinished, true);
          child.stdout.destroy();
          child.stderr.destroy();
          assert.equal(canRelease(), true);
          acknowledged.resolve();
          const { reply } = await command("release");
          reply(releasedFrame);
          reply(exitedFrame);
        }
        const { finish } = await command("stop");
        finish(retirementFrame(retired));
      } finally {
        acknowledged.resolve(false);
      }

      if (loseTransport) {
        await assert.rejects(child.ownedCompletion, streamFailure(cause));
        const inspect = t.mock.fn(async () => null);
        inspect.mock.mockImplementationOnce(async () => launch.owner);
        await adapter.terminate(launch.owner, inspect);
        assert.equal(inspect.mock.callCount(), 2);
      } else {
        assert.deepEqual((await child.ownedCompletion).retirement, retired);
      }
      assert.equal(fake.commands.includes("release"), !loseTransport);
      assert.equal(child.ownedPayloadRequested, !loseTransport);
      assert.deepEqual(child.ownedRetirement, retired);
      assert.deepEqual(launch.calls, [
        [launch.owner.pid, null],
        [null, retired],
      ]);
    }

    const registering = Promise.withResolvers();
    const acknowledged = Promise.withResolvers();
    const { connect, sockets } = createFakeConnector();
    let finishWrite;
    const launch = adapter.start({
      stdio: "pipe",
      connect(options) {
        const socket = connect(options);
        if (socket === sockets.stdin)
          socket._write = (_chunk, _encoding, callback) => {
            finishWrite = callback;
          };
        return socket;
      },
      onProcess(pid) {
        if (pid === null) return;
        registering.resolve();
        return acknowledged.promise;
      },
    });
    const { child, fake, command, receipt } = launch;
    const retired = receipt({ resume: "not-attempted" });
    const cause = new Error("Synthetic broken stdin pipe.");
    const write = Promise.withResolvers();
    const written = t.mock.fn(write.resolve);
    const stdinError = t.mock.fn();
    child.stdin.on("error", stdinError);
    try {
      await registering.promise;
      child.stdin.write("pending", written);
      assert.equal(typeof finishWrite, "function");
      acknowledged.resolve(false);
      const { finish } = await command("stop");
      const callback = finishWrite;
      finishWrite = undefined;
      callback(cause);
      finish(retirementFrame(retired));
      child.stdout.destroy();
      child.stderr.destroy();
    } finally {
      acknowledged.resolve(false);
      finishWrite?.(new Error("Released held test write."));
    }
    assert.equal(await write.promise, cause);
    const completed = await child.ownedCompletion;
    assert.equal(completed.outcome.exitCode, null);
    assert.deepEqual(completed.retirement, retired);
    assert.equal(written.mock.callCount(), 1);
    assert.equal(stdinError.mock.callCount(), 0);
    assert.deepEqual(launch.calls, [
      [launch.owner.pid, null],
      [null, retired],
    ]);
    assert.equal(fake.commands.includes("release"), false);
  },
);

fakeWindowsTest(
  "Windows output failure during the clear rejects completion after recovery evidence",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    const clearing = Promise.withResolvers();
    const cleared = Promise.withResolvers();
    const { connect, sockets } = createFakeConnector();
    const launch = adapter.start({
      stdio: "pipe",
      connect,
      onProcess(pid) {
        if (pid !== null) return;
        clearing.resolve();
        return cleared.promise;
      },
    });
    const { child, command, receipt } = launch;
    const events = childLifecycle(child);
    const cause = new Error("Synthetic output loss during clear.");
    const retired = receipt({ exitCode: 0, exitedBeforeStop: true });
    let terminating;
    try {
      const { reply } = await command("release");
      reply(releasedFrame);
      reply(exitedFrame);
      const { finish } = await command("stop");
      finish(retirementFrame(retired));
      await clearing.promise;

      const closed = once(child.stdout, "close");
      sockets.stdout.destroy(cause);
      terminating = adapter.terminate(launch.owner);
      void terminating.catch(() => {});
      await closed;
      // Give a premature rejection a turn to surface before adding a waiter.
      await new Promise((resolve) => setImmediate(resolve));
      const finished = t.mock.fn();
      void child.ownedCompletion.then(finished, finished);
      void terminating.then(finished, finished);
      await Promise.resolve();
      assert.equal(finished.mock.callCount(), 0);
    } finally {
      cleared.resolve();
    }
    await terminating;
    await assert.rejects(child.ownedCompletion, streamFailure(cause));
    assert.deepEqual(events, [
      ["exit", 0, null],
      ["close", 0, null],
    ]);
    assert.deepEqual(child.ownedRetirement, retired);
    assert.deepEqual(launch.calls, [
      [launch.owner.pid, null],
      [null, retired],
    ]);
  },
);

fakeWindowsTest(
  "Windows host close after release retains containment and leaves the owner",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    const { connect } = createFakeConnector();
    const launch = adapter.start({ stdio: "pipe", connect });
    const events = childLifecycle(launch.child);
    const { reply, finish } = await launch.command("release");
    reply(releasedFrame);
    finish();

    await assert.rejects(
      launch.child.ownedCompletion,
      unverifiableAt("parent-invalid-frame"),
    );
    assert.deepEqual(events, []);
    assert.equal(launch.child.ownedContainmentRetained, true);
    assert.deepEqual(launch.calls, [[launch.owner.pid, null]]);
    await assert.rejects(
      adapter.terminate(launch.owner),
      unverifiableAt("recovery-identity"),
    );
  },
);

fakeWindowsTest(
  "Windows failed wait clears a retired owner but still rejects completion",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    const launch = adapter.start();
    const { reply } = await launch.command("release");
    reply(releasedFrame);
    const terminating = adapter.terminate(launch.owner);
    const { finish } = await launch.command("stop");
    const receipt = launch.receipt({ exitCode: 0, exitedBeforeStop: true });
    finish(
      line({ type: "failed", stage: "wait", error: 6, retirement: receipt }),
    );

    const job = await launch.launched;
    const error = await job.settled.catch((error) => error);
    assert.equal(error.code, "ERR_WINDOWS_JOB_SETUP");
    assert.equal(error.stage, "wait");
    await assert.rejects(
      launch.child.ownedCompletion,
      (cause) => cause === error,
    );
    await terminating;
    assert.deepEqual(launch.child.ownedRetirement, receipt);
    assert.deepEqual(launch.calls, [
      [launch.owner.pid, null],
      [null, receipt],
    ]);
  },
);

fakeWindowsTest(
  "Windows launch rejection before custody records only the launcher evidence",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    const retired = primaryReceipt({
      exitCode: 0x4a4f4221,
      exitedBeforeStop: false,
    });
    retired.resume = "not-attempted";

    for (const [result, code] of [
      [{ type: "failed", stage: "custody", error: 6, retirement: retired }, 0],
      [
        {
          type: "unsettled",
          stage: "custody",
          reason: "unsignaled-member",
          resume: "not-attempted",
        },
        1,
      ],
    ]) {
      const launch = adapter.start({
        sendCustody: (_reply, finish) => finish(line(result), { code }),
      });
      assert.equal(launch.child.listenerCount("error"), 0);
      const error = await launch.launched.catch((error) => error);
      await assert.rejects(
        launch.child.ownedCompletion,
        (cause) => cause === error,
      );
      assert.equal(error.stage, "custody");
      assert.deepEqual(launch.calls, []);
      assert.equal(launch.child.ownedPayloadRequested, false);
      if (code === 0) {
        assert.equal(error.code, "ERR_WINDOWS_JOB_SETUP");
        assert.deepEqual(launch.child.ownedRetirement, retired);
        assert.equal(launch.child.ownedContainmentRetained, false);
      } else {
        assert.ok(unverifiableAt("parent-missing-descendant-proof")(error));
        assert.equal(error.reason, "unsignaled-member");
        assert.equal(launch.child.ownedRetirement, null);
        assert.equal(launch.child.ownedContainmentRetained, true);
      }
    }
  },
);

fakeWindowsTest(
  "Windows abort before custody retires without registering",
  async (t) => {
    const controller = new AbortController();
    const reason = new Error("Cancelled before custody.");
    const launch = fakeWindowsAdapter(t).start({
      sendCustody: () => {},
      signal: controller.signal,
    });
    const { reply } = await launch.command("ready");
    controller.abort(reason);
    reply(line(custodyFrame()));
    const { finish } = await launch.command("stop");
    const receipt = launch.receipt({ resume: "not-attempted" });
    finish(line({ type: "settled", ...receipt }));

    await assert.rejects(
      launch.child.ownedCompletion,
      (error) => error === reason,
    );
    assert.deepEqual(launch.calls, []);
    assert.deepEqual(launch.child.ownedRetirement, receipt);
    assert.equal(launch.child.ownedPayloadRequested, false);
  },
);

fakeWindowsTest(
  "Windows cancellation during registration awaits late acknowledgement before clearing",
  async (t) => {
    const controller = new AbortController();
    const registering = Promise.withResolvers();
    const acknowledged = Promise.withResolvers();
    const launch = fakeWindowsAdapter(t).start({
      signal: controller.signal,
      onProcess(pid, _proof, gate) {
        if (pid !== null) {
          registering.resolve(gate);
          return acknowledged.promise;
        }
      },
    });
    const receipt = launch.receipt({ resume: "not-attempted" });
    try {
      const { canRelease } = await registering.promise;
      assert.equal(canRelease(), true);
      controller.abort(new Error("Cancelled during registration."));
      assert.equal(canRelease(), false);
      const { finish } = await launch.command("stop");
      finish(line({ type: "settled", ...receipt }));
      const job = await launch.launched;
      await job.settled;
      assert.deepEqual(launch.calls, [[launch.owner.pid, null]]);
    } finally {
      acknowledged.resolve();
    }
    assert.deepEqual(await launch.child.ownedCompletion, {
      outcome: { type: "close", exitCode: null, signal: null },
      descendantsStopped: false,
      retirement: receipt,
    });
    assert.deepEqual(launch.calls, [
      [launch.owner.pid, null],
      [null, receipt],
    ]);
    assert.equal(launch.fake.commands.includes("release"), false);
  },
);

fakeWindowsTest(
  "Windows stdout failure closes the release gate during registration",
  async (t) => {
    const registering = Promise.withResolvers();
    const acknowledged = Promise.withResolvers();
    const launch = fakeWindowsAdapter(t).start({
      onProcess(_pid, _proof, gate) {
        registering.resolve(gate);
        return acknowledged.promise;
      },
    });
    try {
      const { canRelease } = await registering.promise;
      assert.equal(canRelease(), true);
      launch.fake.host.stdout.emit("error", new Error("Lost receipt channel."));
      assert.equal(canRelease(), false);
      const { finish } = await launch.command("stop");
      finish();
    } finally {
      acknowledged.resolve();
    }
    await assert.rejects(
      launch.child.ownedCompletion,
      unverifiableAt("parent-invalid-frame"),
    );
    assert.equal(launch.fake.commands.includes("release"), false);
    assert.equal(launch.child.ownedPayloadRequested, false);
    assert.equal(launch.child.ownedContainmentRetained, true);
    assert.deepEqual(launch.calls, [[launch.owner.pid, null]]);
  },
);

fakeWindowsTest(
  "Windows release refusal during retirement yields to proven settlement",
  async (t) => {
    const launch = fakeWindowsAdapter(t).start({ observeRelease: true });
    const { reply } = await launch.command("release");
    assert.equal(launch.child.ownedPayloadRequested, true);
    launch.child.kill();
    launch.child.kill();
    await assert.rejects(launch.release.mock.calls[0].result, {
      code: "ERR_WINDOWS_JOB_STATE",
      reason: "retiring",
    });
    const { finish } = await launch.command("stop");
    reply(releasedFrame);
    const receipt = launch.receipt();
    finish(line({ type: "settled", ...receipt }));

    assert.deepEqual((await launch.child.ownedCompletion).retirement, receipt);
    assert.equal(launch.child.ownedPayloadRequested, true);
    assert.equal(
      launch.fake.commands.filter((command) => command === "stop").length,
      1,
    );
    assert.deepEqual(launch.calls, [
      [launch.owner.pid, null],
      [null, receipt],
    ]);
  },
);

fakeWindowsTest(
  "Windows lost release acknowledgement preserves read-only submission evidence",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    const launch = adapter.start();
    const { finish } = await launch.command("release");
    finish();

    await assert.rejects(
      launch.child.ownedCompletion,
      unverifiableAt("parent-invalid-frame"),
    );
    assert.equal(launch.child.ownedPayloadRequested, true);
    assert.equal(launch.child.ownedContainmentRetained, true);
    assert.throws(() => {
      launch.child.ownedRetirement = launch.receipt();
    }, TypeError);
    assert.equal(launch.child.ownedRetirement, null);
    await assert.rejects(
      adapter.terminate(launch.owner),
      unverifiableAt("recovery-identity"),
    );
  },
);

fakeWindowsTest(
  "Windows failed release clears registration and preserves error precedence",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    const clearError = new Error("Durable clear failed.");
    for (const clearFails of [false, true]) {
      const launch = adapter.start({
        onProcess(pid) {
          if (pid === null && clearFails) throw clearError;
        },
      });
      const { finish } = await launch.command("release");
      const receipt = launch.receipt({ resume: "uncertain" });
      finish(
        line({
          type: "failed",
          stage: "release",
          error: 6,
          retirement: receipt,
        }),
      );

      const job = await launch.launched;
      const failure = await job.settled.catch((error) => error);
      assert.equal(failure.code, "ERR_WINDOWS_JOB_SETUP");
      assert.equal(failure.stage, "release");
      await assert.rejects(
        launch.child.ownedCompletion,
        (error) => error === (clearFails ? clearError : failure),
      );
      assert.equal(launch.child.ownedPayloadRequested, true);
      assert.equal(launch.child.ownedContainmentRetained, false);
      assert.deepEqual(launch.child.ownedRetirement, receipt);
      assert.deepEqual(launch.calls, [
        [launch.owner.pid, null],
        [null, receipt],
      ]);
      if (clearFails)
        for (let retry = 0; retry < 2; retry += 1)
          await adapter.terminate(launch.owner);
    }
  },
);

fakeWindowsTest(
  "Windows registration rejection immediately retires and preserves the original error",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    const registrationError = new Error("Durable registration failed.");
    for (const proven of [true, false]) {
      const launch = adapter.start({
        frame: custodyFrame(proven ? 123 : 124),
        onProcess() {
          throw registrationError;
        },
      });
      const events = childLifecycle(launch.child);
      const { finish } = await launch.command("stop");
      const receipt = launch.receipt({ resume: "not-attempted" });
      const terminating = proven
        ? null
        : assert.rejects(
            adapter.terminate(launch.owner),
            unverifiableAt("parent-missing-descendant-proof"),
          );
      if (proven) finish(line({ type: "settled", ...receipt }));
      else
        finish(
          line({
            type: "unsettled",
            stage: "stop",
            reason: "unsignaled-member",
            resume: "not-attempted",
          }),
          { code: 1 },
        );

      await assert.rejects(
        launch.child.ownedCompletion,
        (error) => error === registrationError,
      );
      assert.deepEqual(
        events,
        proven
          ? [
              ["exit", null, null],
              ["close", null, null],
            ]
          : [],
      );
      assert.deepEqual(launch.child.ownedRetirement, proven ? receipt : null);
      assert.equal(launch.child.ownedContainmentRetained, !proven);
      assert.equal(launch.fake.commands.includes("release"), false);
      assert.deepEqual(launch.calls, [[launch.owner.pid, null]]);
      if (proven) await adapter.terminate(launch.owner);
      else await terminating;
    }
  },
);

fakeWindowsTest(
  "Windows successful clears cannot evict a retained receipt",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    const clearError = new Error("Durable clear failed.");
    let retainedOwner;
    for (let index = 0; index <= 64; index += 1) {
      const launch = adapter.start({
        frame: custodyFrame(
          123 + index,
          String(133000000000000000n + BigInt(index)),
        ),
        onProcess(pid) {
          if (pid === null && index === 0) throw clearError;
        },
      });
      const { reply } = await launch.command("release");
      reply(releasedFrame + exitedFrame);
      const { finish } = await launch.command("stop");
      const receipt = launch.receipt({ exitCode: 0, exitedBeforeStop: true });
      finish(line({ type: "settled", ...receipt }));

      if (index === 0) {
        await assert.rejects(
          launch.child.ownedCompletion,
          (error) => error === clearError,
        );
        retainedOwner = launch.owner;
      } else await launch.child.ownedCompletion;
      assert.equal(
        launch.child.ownedRetirement.members[0].pid,
        launch.owner.pid,
      );
    }
    await adapter.terminate(retainedOwner);
  },
);

fakeWindowsTest(
  "Windows termination rereads an owner inspected before the durable clear",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    let record;
    const launch = adapter.start({
      onProcess(pid) {
        if (pid === null) record = null;
      },
    });
    const { reply } = await launch.command("release");
    reply(releasedFrame);
    const inspected = Promise.withResolvers();
    let inspections = 0;
    record = launch.owner;
    const terminating = adapter.terminate(launch.owner, async () => {
      inspections += 1;
      const observed = record;
      if (inspections === 1) {
        inspected.resolve();
        await launch.child.ownedCompletion;
      }
      return observed;
    });
    await inspected.promise;
    reply(exitedFrame);
    const { finish } = await launch.command("stop");
    finish(
      line({
        type: "settled",
        ...launch.receipt({ exitCode: 0, exitedBeforeStop: true }),
      }),
    );
    await terminating;
    assert.equal(inspections, 2);

    const stillRecorded = t.mock.fn(async () => launch.owner);
    await assert.rejects(
      adapter.terminate(launch.owner, stillRecorded),
      unverifiableAt("recovery-identity"),
    );
    assert.equal(stillRecorded.mock.callCount(), 2);
  },
);

fakeWindowsTest(
  "Windows settlement reports incomplete or stopped descendants",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    for (const [memberExited, evidence, descendantsStopped] of [
      [false, {}, true],
      [true, { truncated: true, unverified: 1 }, true],
      [true, { totalProcesses: 3 }, true],
      [true, {}, false],
      [null, {}, true],
    ]) {
      const launch = adapter.start();
      const { reply } = await launch.command("release");
      reply(releasedFrame + exitedFrame);
      const { finish } = await launch.command("stop");
      const receipt = launch.receipt({
        exitCode: 0,
        exitedBeforeStop: true,
        totalProcesses: 2,
        ...evidence,
      });
      if (memberExited !== null)
        receipt.members.push({
          ...receipt.members[0],
          pid: launch.owner.pid + 1,
          id: 1,
          exitedBeforeStop: memberExited,
          exitCode: memberExited ? 0 : receipt.terminationCode,
        });
      finish(line({ type: "settled", ...receipt }));
      assert.deepEqual(await launch.child.ownedCompletion, {
        outcome: { type: "close", exitCode: 0, signal: null },
        descendantsStopped,
        retirement: receipt,
      });
    }
  },
);

function differentGeneration(owner) {
  return {
    ...owner,
    processIdentity: {
      ...owner.processIdentity,
      startTicks: String(BigInt(owner.processIdentity.startTicks) + 1n),
    },
  };
}

fakeWindowsTest(
  "Windows termination leaves foreign and reused PID generations untouched",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    const original = adapter.start({ frame: custodyFrame(123) });
    const unrelated = adapter.start({ frame: custodyFrame(124) });
    for (const launch of [original, unrelated]) {
      const { reply } = await launch.command("release");
      reply(releasedFrame);
    }

    const stale = differentGeneration(original.owner);
    for (const [first, current] of [
      [{ ...original.owner, hostname: `${hostname()}-foreign` }],
      [stale],
      [stale, unrelated.owner],
    ]) {
      let calls = 0;
      await assert.rejects(
        adapter.terminate(original.owner, async () =>
          ++calls === 1 ? first : (current ?? first),
        ),
        unverifiableAt("recovery-identity"),
      );
      assert.equal(calls, 2);
      assert.equal(original.fake.commands.includes("stop"), false);
      assert.equal(unrelated.fake.commands.includes("stop"), false);
    }
    for (const launch of [original, unrelated]) {
      const terminating = adapter.terminate(launch.owner);
      const { finish } = await launch.command("stop");
      finish(line({ type: "settled", ...launch.receipt() }));
      await terminating;
      assert.equal((await launch.child.ownedCompletion).outcome.exitCode, null);
    }
  },
);

function nativeWindowsTest(name, run) {
  test(name, { skip: process.platform !== "win32", timeout: 120_000 }, run);
}

async function nativeFixture(t) {
  const windowsDirectory = resolveWindowsDirectory();
  const fixture = await mkdtemp(join(tmpdir(), "agent-runner-windows-owned-"));
  const file = join(
    windowsDirectory,
    "System32",
    "WindowsPowerShell",
    "v1.0",
    "powershell.exe",
  );
  const nonce = randomBytes(16).toString("hex");
  const effect = join(fixture, "effect.txt");
  const launches = [];
  const buffered = [];
  const env = {
    SystemRoot: windowsDirectory,
    WINDIR: windowsDirectory,
    TEMP: fixture,
    TMP: fixture,
  };
  const argsFor = (payload) => [
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy",
    "Bypass",
    "-EncodedCommand",
    Buffer.from(payload.join("\n"), "utf16le").toString("base64"),
  ];
  function startProcess(
    executable,
    args,
    onProcess,
    { stdio = "ignore", signal } = {},
  ) {
    const child = platform.spawnOwnedProcess(executable, args, {
      cwd: fixture,
      env,
      stdio,
      signal,
      onProcess,
    });
    launches.push(child);
    return child;
  }
  t.after(async () => {
    for (const child of launches) {
      child.kill();
      destroyStreams(child);
    }
    const settled = await Promise.allSettled([
      ...launches.map((child) => child.ownedCompletion),
      ...buffered.map(({ completion }) => completion),
    ]);
    // A proven pre-custody refusal has no receipt and retains no containment.
    const uncertain = launches.findIndex(
      (child) => child.ownedContainmentRetained,
    );
    const unproved = buffered.findIndex(({ retirement }) => !retirement);
    if (uncertain !== -1 || unproved !== -1)
      throw new Error(
        `Windows owned-process fixture ${basename(fixture)} retained because retirement is unproven.`,
        {
          cause:
            settled[uncertain === -1 ? launches.length + unproved : uncertain]
              .reason,
        },
      );
    await rm(fixture, { recursive: true, force: true });
  });
  return {
    effect,
    nonce,
    fixture,
    startProcess,
    start(payload, onProcess, options) {
      return startProcess(file, argsFor(payload), onProcess, options);
    },
    execute(payload, { onProcess, ...options }) {
      const entry = { retirement: null };
      let registration;
      entry.completion = windows.executeOwnedProcess(file, argsFor(payload), {
        cwd: fixture,
        env,
        timeout: 45_000,
        ...options,
        async onProcess(pid, proof, admission) {
          if (pid !== null) registration = admission;
          const result = await onProcess(pid, proof, admission);
          if (pid === null) entry.retirement = registration?.retirement;
          return result;
        },
      });
      buffered.push(entry);
      return entry.completion;
    },
  };
}

async function nativeOwner(pid, proof) {
  const { identity } = await verifyRegistrationIdentity(pid, proof, {
    processIdentity: readProcessIdentity,
  });
  const record = { pid, hostname: hostname(), processIdentity: identity };
  const status = await inspectProcessOwner(record, {
    hostName: record.hostname,
    processIsAlive: platform.processIsAlive,
    processIdentity: readProcessIdentity,
  });
  assert.equal(status, "live");
  return { ...record, status };
}

function collectOutput(stream) {
  const chunks = [];
  stream.on("data", (chunk) => chunks.push(chunk));
  return once(stream, "end").then(() => Buffer.concat(chunks));
}

test(
  "Windows owned spawn native: exchanges App Server JSON lines and closes on EOF",
  { skip: !windowsX64, timeout: 120_000 },
  async (t) => {
    const { startProcess } = await nativeFixture(t);
    const fixtureProgram = `
      const { createInterface } = require("node:readline");
      const lines = createInterface({ input: process.stdin });
      lines.on("line", (line) => {
        const { id, method } = JSON.parse(line);
        if (method !== "initialize") throw new Error("Unexpected request.");
        process.stdout.write(JSON.stringify({ id, result: { ready: true } }) + "\\n");
      });
    `;
    const calls = [];
    let admission;
    const child = startProcess(
      process.execPath,
      ["--eval", fixtureProgram],
      (pid, _proof, gate) => {
        if (pid !== null) admission = gate;
        calls.push([pid, admission.retirement]);
      },
      { stdio: "pipe" },
    );
    const events = childLifecycle(child);
    const stderr = collectOutput(child.stderr);
    const client = appServerClient(child, t.signal);
    const initialized = await Promise.race([
      client.request("initialize", {}),
      child.ownedCompletion.then(() =>
        assert.fail("Missing initialize response."),
      ),
    ]);
    assert.deepEqual(initialized, { ready: true });
    await client.close();
    const { outcome, retirement } = await child.ownedCompletion;
    assert.deepEqual(events, [
      ["exit", 0, null],
      ["close", 0, null],
    ]);
    assert.deepEqual(client.orderedExit, outcome);
    assert.equal((await stderr).length, 0);
    assert.equal(retirement.activeProcesses, 0);
    assert.deepEqual(calls, [
      [child.pid, null],
      [null, retirement],
    ]);
  },
);

nativeWindowsTest(
  "owned Windows buffered execution preserves decoded output and exit after retirement",
  async (t) => {
    const { execute, nonce } = await nativeFixture(t);
    const encoding = "utf16le";
    const stdout = "stdin round trip Ω 😀";
    const stderr = "stderr " + nonce;
    const input = Buffer.from(stdout, encoding);
    for (const exitCode of [0, 23]) {
      const chunks = [];
      const calls = [];
      let owner;
      let admission;
      const result = execute(
        [
          "$ErrorActionPreference = 'Stop'",
          "$bytes = [Text.Encoding]::Unicode.GetBytes('" + stderr + "')",
          "[Console]::OpenStandardError().Write($bytes, 0, $bytes.Length)",
          "[Console]::OpenStandardInput().CopyTo([Console]::OpenStandardOutput())",
          "exit " + exitCode,
        ],
        {
          encoding,
          input,
          onStdout(chunk) {
            assert.ok(Buffer.isBuffer(chunk));
            chunks.push(chunk);
          },
          async onProcess(pid, proof, gate) {
            calls.push(pid);
            if (pid === null) {
              assert.equal(proof, undefined);
              const { retirement } = admission;
              assert.equal(retirement.activeProcesses, 0);
              assert.equal(retirement.resume, "resumed");
              const primary = retirement.members.find(({ id }) => id === 0);
              assert.equal(primary.pid, owner.pid);
              assert.equal(primary.exitedBeforeStop, true);
              assert.equal(primary.exitCode, exitCode);
              t.diagnostic(
                "Buffered exit " +
                  exitCode +
                  " had verified Job retirement before clear.",
              );
              return;
            }
            owner = await nativeOwner(pid, proof);
            assert.equal(gate.retirement, null);
            admission = gate;
            assert.equal(gate.canRelease(), true);
          },
        },
      );
      if (exitCode === 0) assert.deepEqual(await result, { stdout, stderr });
      else
        await assert.rejects(result, {
          code: exitCode,
          signal: null,
          stdout,
          stderr,
        });
      assert.deepEqual(Buffer.concat(chunks), input);
      assert.deepEqual(calls, [owner.pid, null]);
    }
  },
);

nativeWindowsTest(
  "owned Windows streams carry payload bytes in both directions",
  async (t) => {
    const { start, nonce } = await nativeFixture(t);
    const calls = [];
    const child = start(
      [
        "$ErrorActionPreference = 'Stop'",
        `$marker = [Text.Encoding]::ASCII.GetBytes('${nonce}')`,
        "[Console]::OpenStandardError().Write($marker, 0, $marker.Length)",
        "[Console]::OpenStandardInput().CopyTo([Console]::OpenStandardOutput())",
        "exit 0",
      ],
      async (pid, proof) => {
        if (pid !== null) await nativeOwner(pid, proof);
        calls.push([pid, child.ownedRetirement]);
      },
      { stdio: "pipe" },
    );
    const input = randomBytes(256 * 1024);
    const written = Promise.withResolvers();
    child.stdin.write(input, written.resolve);
    child.stdin.end();
    const [stdout, stderr, completed, writeError] = await Promise.all([
      collectOutput(child.stdout),
      collectOutput(child.stderr),
      child.ownedCompletion.then((result) => {
        assert.equal(child.stdout.readableEnded, true);
        assert.equal(child.stderr.readableEnded, true);
        return result;
      }),
      written.promise,
    ]);
    assert.deepEqual(stdout, input);
    assert.equal(stderr.toString("ascii"), nonce);
    assert.equal(writeError, null);
    assert.deepEqual(completed.outcome, {
      type: "close",
      exitCode: 0,
      signal: null,
    });
    assert.equal(completed.retirement.resume, "resumed");
    assert.deepEqual(calls, [
      [child.pid, null],
      [null, completed.retirement],
    ]);
  },
);

nativeWindowsTest(
  "owned Windows termination does not wait for a paused reader",
  async (t) => {
    const { start, nonce } = await nativeFixture(t);
    const clearing = Promise.withResolvers();
    const cleared = Promise.withResolvers();
    const marker = "ready";
    const repetitions = (32 * 1024) / nonce.length;
    let owner;
    const child = start(
      [
        "$ErrorActionPreference = 'Stop'",
        `$bytes = [Text.Encoding]::ASCII.GetBytes(('${nonce}' * ${repetitions}))`,
        "[Console]::OpenStandardOutput().Write($bytes, 0, $bytes.Length)",
        `$marker = [Text.Encoding]::ASCII.GetBytes('${marker}')`,
        "[Console]::OpenStandardError().Write($marker, 0, $marker.Length)",
        "exit 0",
      ],
      async (pid, proof) => {
        if (pid !== null) {
          owner = await nativeOwner(pid, proof);
          return;
        }
        clearing.resolve();
        await cleared.promise;
      },
      { stdio: "pipe" },
    );
    const stderr = collectOutput(child.stderr);
    const completed = t.mock.fn();
    void child.ownedCompletion.then(completed, completed);
    let terminating;
    try {
      await Promise.race([
        clearing.promise,
        child.ownedCompletion.then(() =>
          assert.fail("Completion preceded the clear."),
        ),
      ]);
      terminating = platform.terminateOwnedProcess(
        owner.pid,
        async () => owner,
      );
      void terminating.catch(() => {});
    } finally {
      cleared.resolve();
    }
    await terminating;
    assert.equal(completed.mock.callCount(), 0);
    assert.equal(child.ownedRetirement.activeProcesses, 0);
    const inspect = t.mock.fn(async () => owner);
    await assert.rejects(
      platform.terminateOwnedProcess(owner.pid, inspect),
      unverifiableAt("recovery-identity"),
    );
    assert.equal(inspect.mock.callCount(), 2);

    const [output, diagnostics] = await Promise.all([
      collectOutput(child.stdout),
      stderr,
      child.ownedCompletion.then(() =>
        assert.equal(child.stdout.readableEnded, true),
      ),
    ]);
    assert.deepEqual(output, Buffer.from(nonce.repeat(repetitions), "ascii"));
    assert.equal(diagnostics.toString("ascii"), marker);
  },
);

nativeWindowsTest(
  "owned Windows streams end on denied registration and cancellation",
  async (t) => {
    const { start, nonce, effect } = await nativeFixture(t);
    const denied = start(
      [`[IO.File]::WriteAllText('effect.txt', '${nonce}')`],
      async (pid, proof) => {
        if (pid === null) return;
        await nativeOwner(pid, proof);
        return false;
      },
      { stdio: "pipe" },
    );
    const written = Promise.withResolvers();
    denied.stdin.write("pending", written.resolve);
    denied.stdin.end();
    const [emptyOut, emptyErr, deniedResult] = await Promise.all([
      collectOutput(denied.stdout),
      collectOutput(denied.stderr),
      denied.ownedCompletion,
      written.promise,
    ]);
    assert.equal(emptyOut.length, 0);
    assert.equal(emptyErr.length, 0);
    assert.equal(denied.ownedPayloadRequested, false);
    assert.equal(deniedResult.retirement.resume, "not-attempted");
    await assert.rejects(stat(effect), { code: "ENOENT" });

    const controller = new AbortController();
    const cancelled = start(
      [
        "$ErrorActionPreference = 'Stop'",
        "[Console]::OpenStandardError().WriteByte(1)",
        "[void][Console]::OpenStandardInput().ReadByte()",
        "exit 0",
      ],
      async (pid, proof) => {
        if (pid !== null) await nativeOwner(pid, proof);
      },
      { stdio: "pipe", signal: controller.signal },
    );
    const drained = Promise.all([
      collectOutput(cancelled.stdout),
      collectOutput(cancelled.stderr),
    ]);
    void drained.catch(() => {});
    const ready = once(cancelled.stderr, "data");
    try {
      const [marker] = await Promise.race([
        ready,
        cancelled.ownedCompletion.then(() =>
          assert.fail("The payload closed before readiness."),
        ),
      ]);
      assert.deepEqual(marker, Buffer.of(1));
    } finally {
      controller.abort();
    }
    const [{ outcome, retirement }] = await Promise.all([
      cancelled.ownedCompletion,
      drained,
    ]);
    assert.equal(outcome.exitCode, null);
    assert.equal(retirement.activeProcesses, 0);
    assert.equal(
      retirement.members.find(({ id }) => id === 0)?.exitedBeforeStop,
      false,
    );
    assert.equal(cancelled.stdin.destroyed, true);
    assert.equal(cancelled.stdout.readableEnded, true);
    assert.equal(cancelled.stderr.readableEnded, true);
  },
);

nativeWindowsTest(
  "owned Windows process exits normally after verified registration",
  async (t) => {
    const { start, effect, nonce } = await nativeFixture(t);
    const calls = [];
    const child = start(
      [
        "$ErrorActionPreference = 'Stop'",
        `[IO.File]::WriteAllText('effect.txt', '${nonce}')`,
        "exit 0",
      ],
      async (pid, proof, gate) => {
        if (pid !== null) {
          const owner = await nativeOwner(pid, proof);
          assert.equal(child.pid, pid);
          assert.equal(child.ownedPid, pid);
          assert.deepEqual(proof, {
            processIdentity: owner.processIdentity,
            namespaceId: null,
            launchCutoff: owner.processIdentity,
            ancestryBaseline: null,
            controlGroup: null,
          });
          assert.equal(gate.canRelease(), true);
          calls.push({ pid, retirement: child.ownedRetirement });
        } else calls.push({ pid, retirement: child.ownedRetirement });
      },
    );

    const { outcome, retirement, descendantsStopped } =
      await child.ownedCompletion;
    assert.deepEqual(outcome, { type: "close", exitCode: 0, signal: null });
    assert.equal(retirement.activeProcesses, 0);
    assert.equal(retirement.resume, "resumed");
    const primary = retirement.members.find(({ id }) => id === 0);
    assert.equal(primary.pid, child.pid);
    assert.equal(primary.exitedBeforeStop, true);
    assert.equal(primary.exitCode, 0);
    assert.deepEqual(calls, [
      { pid: child.pid, retirement: null },
      { pid: null, retirement },
    ]);
    assert.equal(await readFile(effect, "utf8"), nonce);

    // TotalProcesses is lifetime Job accounting that includes failed
    // association attempts. A total above the retained members is incomplete
    // membership evidence, reported conservatively, not an identified child.
    const { members, truncated, capped, unverified, totalProcesses } =
      retirement;
    const membershipComplete =
      !truncated &&
      !capped &&
      unverified === 0 &&
      totalProcesses === members.length;
    const descendantsExited = members.every(
      ({ id, exitedBeforeStop }) => id === 0 || exitedBeforeStop,
    );
    assert.equal(
      descendantsStopped,
      !(membershipComplete && descendantsExited),
    );
  },
);

nativeWindowsTest(
  "owned Windows registration mismatch or denial never releases",
  async (t) => {
    const { start, effect, nonce } = await nativeFixture(t);
    for (const mismatch of [true, false]) {
      let cleared = 0;
      const child = start(
        [`[IO.File]::WriteAllText('effect.txt', '${nonce}')`],
        async (pid, proof) => {
          if (pid === null) {
            cleared += 1;
            assert.equal(child.ownedRetirement?.resume, "not-attempted");
            return;
          }
          if (mismatch) {
            const stale = differentGeneration({
              processIdentity: proof.processIdentity,
            });
            await verifyRegistrationIdentity(
              pid,
              { ...proof, ...stale },
              {
                processIdentity: readProcessIdentity,
              },
            );
          } else await nativeOwner(pid, proof);
          return false;
        },
      );

      if (mismatch)
        await assert.rejects(
          child.ownedCompletion,
          unverifiableAt("state-registration"),
        );
      else await child.ownedCompletion;
      assert.equal(child.ownedRetirement?.resume, "not-attempted");
      assert.equal(child.ownedPayloadRequested, false);
      assert.equal(cleared, mismatch ? 0 : 1);
      await assert.rejects(stat(effect), { code: "ENOENT" });
    }
  },
);

function awaitNonce(fixture, effect, nonce, signal) {
  return new Promise((resolve, reject) => {
    const watchSignal = AbortSignal.any([signal, AbortSignal.timeout(10_000)]);
    const watcher = watch(fixture, { signal: watchSignal });
    const finish = (error) => {
      watcher.close();
      watchSignal.removeEventListener("abort", onAbort);
      if (error) reject(error);
      else resolve();
    };
    const onAbort = () => finish(watchSignal.reason);
    const check = () =>
      readFile(effect, "utf8").then(
        (content) => content === nonce && finish(),
        (error) => error.code !== "ENOENT" && finish(error),
      );
    watchSignal.addEventListener("abort", onAbort, { once: true });
    watcher.on("error", finish);
    watcher.on("change", check);
    void check();
  });
}

nativeWindowsTest(
  "owned Windows termination retires a released tree with descendants",
  async (t) => {
    const { start, effect, nonce, fixture } = await nativeFixture(t);
    let owner;
    const child = start(
      [
        "$ErrorActionPreference = 'Stop'",
        "$info = [Diagnostics.ProcessStartInfo]::new()",
        "$info.FileName = [IO.Path]::Combine([Environment]::SystemDirectory, 'PING.EXE')",
        "$info.Arguments = '-n 600 127.0.0.1'",
        "$info.UseShellExecute = $false",
        "$child = [Diagnostics.Process]::Start($info)",
        "if ($null -eq $child -or $child.HasExited) { exit 3 }",
        `[IO.File]::WriteAllText('effect.txt', '${nonce}')`,
        "$child.WaitForExit()",
      ],
      async (pid, proof) => {
        owner = pid === null ? null : await nativeOwner(pid, proof);
      },
    );
    const controller = new AbortController();
    try {
      await Promise.race([
        awaitNonce(fixture, effect, nonce, controller.signal),
        child.ownedCompletion.then(() =>
          assert.fail("The payload closed before readiness."),
        ),
      ]);
    } finally {
      controller.abort();
    }
    const stale = differentGeneration(owner);
    await assert.rejects(
      platform.terminateOwnedProcess(stale.pid, async () => stale),
      unverifiableAt("recovery-identity"),
    );
    assert.equal(platform.processIsAlive(owner.pid), true);
    await platform.terminateOwnedProcess(owner.pid, async () => owner);

    const { outcome, retirement, descendantsStopped } =
      await child.ownedCompletion;
    assert.deepEqual(outcome, { type: "close", exitCode: null, signal: null });
    assert.equal(descendantsStopped, true);
    assert.equal(retirement.activeProcesses, 0);
    const pings = retirement.members.filter(({ image }) =>
      image?.toLowerCase().endsWith("\\ping.exe"),
    );
    assert.equal(pings.length, 1);
    assert.equal(pings[0].exitedBeforeStop, false);
    assert.equal(owner, null);
  },
);

const discoveryMode = "codex-mcp-discovery";
const appServerMode = "native-sandbox-provider";
const launcherSetup = unverifiableAt("launcher-setup");

// Register fake Job cleanup before creating its binding. The binding's
// retirement waits for each launched Job to publish its disposition.
async function fakeProviderBinding(t, { workspace = true } = {}) {
  const tuples = [
    ["C:\\", "directory", 1n],
    ["C:\\Tools", "directory", 2n],
    ["C:\\Tools\\codex.exe", "file", 3n],
    ["C:\\Workspace", "directory", 4n],
  ];
  const entries = new Map(
    tuples.map(([path, kind, ino]) => [
      path,
      {
        kind,
        name: win32.basename(path),
        admissible: true,
        ino,
        stat: {
          dev: 1n,
          ino,
          mode: 16n,
          isDirectory: () => kind === "directory",
        },
      },
    ]),
  );
  function anchor(path) {
    const { stat } = entries.get(path);
    return {
      stat: async () => stat,
      queryName: async (name) => ({
        stats: stat,
        entry: entries.get(win32.join(path, name)) ?? null,
      }),
      openDirectory: async (name) => anchor(win32.join(path, name)),
      openFile: async (name) => anchor(win32.join(path, name)),
      bindProviderImage: async () => ({
        volume: stat.dev,
        fileId: stat.ino,
        size: 12n,
        lastWrite: 20n,
      }),
    };
  }
  const retired = Promise.withResolvers();
  let verify = async () => {};
  let waitForClose;
  const close = t.mock.fn(async () => {
    await waitForClose;
    retired.resolve({ verified: true });
  });
  const resolver = createProviderExecutableResolver(
    async () => ({
      openDirectory: async (path) => anchor(path),
      verify: () => verify(),
      close,
      retired: retired.promise,
    }),
    { resolveWindowsDirectory: () => "C:\\Windows" },
  )("codex");
  const handle = await resolver.bind({
    env: { PATH: "C:\\Tools" },
    workingDirectory: workspace
      ? {
          path: "C:\\Workspace",
          identity: { device: "1", inode: "4", mode: "16" },
        }
      : undefined,
  });
  t.after(async () => {
    if (handle.state !== "custody-retained") await handle.retire();
  });
  return {
    handle,
    close,
    onVerify(callback) {
      verify = callback;
    },
    delayClose(promise) {
      waitForClose = promise;
    },
    loseHost() {
      retired.resolve({ verified: true });
    },
  };
}

fakeWindowsTest(
  "Windows bound launches require exact active operation scope",
  async (t) => {
    const { handle } = await fakeProviderBinding(t);
    const imageOnly = (await fakeProviderBinding(t, { workspace: false }))
      .handle;
    const lost = await fakeProviderBinding(t);
    lost.loseHost();
    await Promise.resolve();
    assert.equal(lost.handle.state, "lost");
    const retiring = await fakeProviderBinding(t);
    const { promise, resolve } = Promise.withResolvers();
    retiring.delayClose(promise);
    const retirement = retiring.handle.retire();

    const launch = t.mock.fn();
    const adapter = createWindowsOwnedProcesses({ launch });
    const options = { cwd: handle.workingDirectory, onProcess: () => {} };
    const cases = [
      [handle.path, {}, options.cwd],
      [handle.path, undefined, options.cwd],
      [handle.path, retiring.handle, options.cwd],
      [handle.path, lost.handle, options.cwd],
      [handle.path, imageOnly, options.cwd],
      [handle.path.toUpperCase(), handle, options.cwd],
      [handle.path, handle, handle.imageDirectory],
    ];

    async function refuse(file, executableBinding, cwd) {
      assert.throws(
        () =>
          adapter.spawnOwnedProcess(file, [], {
            ...options,
            cwd,
            stdio: "pipe",
            executableBinding,
            ownershipMode: appServerMode,
          }),
        launcherSetup,
      );
      const report = t.mock.fn();
      await assert.rejects(
        adapter.executeOwnedProcess(file, [], {
          ...options,
          cwd,
          executableBinding,
          ownershipMode: discoveryMode,
          onDisposition: report,
        }),
        launcherSetup,
      );
      assert.deepEqual(
        report.mock.calls.map(({ arguments: args }) => args),
        [[{ state: "not-started" }]],
      );
    }
    try {
      for (const [file, binding, cwd] of cases)
        await refuse(file, binding, cwd);
    } finally {
      resolve();
      await retirement;
    }
    await refuse(handle.path, retiring.handle, options.cwd);
    assert.throws(
      () =>
        adapter.spawnOwnedProcess(handle.path, [], {
          ...options,
          stdio: "ignore",
          ownershipMode: appServerMode,
          executableBinding: handle,
        }),
      launcherSetup,
    );
    await assert.rejects(
      adapter.executeOwnedProcess(handle.path, [], {
        ...options,
        executableBinding: handle,
      }),
      launcherSetup,
    );
    assert.equal(launch.mock.callCount(), 0);
  },
);

fakeWindowsTest(
  "Windows bound launches serialize held identities and release both modes",
  async (t) => {
    let now = 0n;
    const registered = Promise.withResolvers();
    const acknowledge = Promise.withResolvers();
    t.after(() => acknowledge.resolve());
    const adapter = fakeWindowsAdapter(t);
    const buffered = bufferedJob(t, { monotonicNow: () => now });
    const discovery = bufferedJob(t, {
      completeNaturally: true,
      onRelease(sockets) {
        sockets.stdout.push(Buffer.from("discovery"));
      },
    });
    const { handle } = await fakeProviderBinding(t);
    const env = { Path: "C:\\Tools", SystemRoot: "D:\\ambient" };
    const { connect, sockets } = createFakeConnector();
    const app = adapter.start({
      executableBinding: handle,
      ownershipMode: appServerMode,
      stdio: "pipe",
      connect,
      env,
    });
    app.child.stdout.resume();
    app.child.stderr.resume();
    const { reply } = await app.command("release");
    assert.deepEqual(app.fake.request.imageIdentity, {
      volume: "0000000000000001",
      fileId: "00000000000000000000000000000003",
    });
    assert.deepEqual(app.fake.request.cwdIdentity, {
      volume: "0000000000000001",
      fileId: "00000000000000000000000000000004",
    });
    // Only the bound App Server carries the binding's kernel-resolved value.
    assert.deepEqual(app.fake.request.env, [
      "Path=C:\\Tools",
      "SYSTEMROOT=C:\\Windows",
    ]);
    assert.equal(app.child.ownedDisposition, undefined);
    reply(releasedFrame);
    sockets.stdout.push(null);
    sockets.stderr.push(null);
    reply(exitedFrame);
    (await app.command("stop")).finish(
      retirementFrame(app.receipt({ exitCode: 0, exitedBeforeStop: true })),
    );
    const { retirement } = await app.child.ownedCompletion;
    assert.deepEqual(app.child.ownedDisposition, {
      state: "retired",
      receipt: retirement,
      cleared: true,
    });
    assert.equal(app.calls[1][1], retirement);
    assert.ok(Object.isFrozen(app.child.ownedDisposition));

    const report = t.mock.fn(() => {
      throw new Error("Reporting observer failed.");
    });
    const completion = buffered.start(handle.path, [], {
      cwd: handle.workingDirectory,
      executableBinding: handle,
      ownershipMode: discoveryMode,
      deadlineNs: "10000000000",
      onDisposition: report,
      onProcess(pid) {
        if (pid === null) return;
        registered.resolve();
        return acknowledge.promise;
      },
    });
    try {
      await Promise.race([registered.promise, completion]);
      now = 10_000_000_000n;
    } finally {
      acknowledge.resolve();
    }
    await buffered.settle();
    await assert.rejects(completion, { code: "ERR_OWNED_PROCESS_DEADLINE" });
    assert.deepEqual(buffered.fake.commands, ["ready", "stop"]);
    assert.equal(report.mock.callCount(), 1);
    assert.equal(report.mock.calls[0].arguments[0].cleared, true);

    const completed = discovery.start(handle.path, [], {
      cwd: handle.workingDirectory,
      env,
      executableBinding: handle,
      ownershipMode: discoveryMode,
    });
    await discovery.settle();
    assert.deepEqual(await completed, { stdout: "discovery", stderr: "" });
    assert.deepEqual(discovery.fake.commands, ["ready", "release", "stop"]);
    assert.deepEqual(discovery.fake.request.env, [
      "Path=C:\\Tools",
      "SystemRoot=D:\\ambient",
    ]);
  },
);

fakeWindowsTest(
  "Windows bound App Server environment failures prove non-start",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    const { handle } = await fakeProviderBinding(t);
    for (const env of [
      null,
      [],
      { SystemRoot: "D:\\ambient", SYSTEMROOT: "D:\\other" },
    ]) {
      const app = adapter.start({
        executableBinding: handle,
        ownershipMode: appServerMode,
        stdio: "pipe",
        env,
      });
      await assert.rejects(app.child.ownedCompletion, TypeError);
      assert.equal(app.fake.host, undefined);
      assert.deepEqual(app.child.ownedDisposition, { state: "not-started" });
      assert.equal(handle.state, "active");
      assert.deepEqual(retainedProviderBindingOwners(handle), []);
      assert.equal(providerLaunchFenced(), false);
    }
    await handle.retire();
    assert.equal(handle.state, "retired");
  },
);

fakeWindowsTest(
  "Windows bound release verifies acknowledged custody and preserves clear precedence",
  async (t) => {
    for (const [kind, failClear] of [
      ["changed", false],
      ["timeout", false],
      ["host", false],
      ["changed", true],
    ]) {
      const adapter = fakeWindowsAdapter(t);
      const binding = await fakeProviderBinding(t);
      const clearFailure = new Error("Owner clear failed.");
      const { connect } = createFakeConnector();
      const app = adapter.start({
        executableBinding: binding.handle,
        ownershipMode: appServerMode,
        stdio: "pipe",
        connect,
        onProcess(pid) {
          if (pid === null) {
            if (failClear) throw clearFailure;
          } else {
            binding.onVerify(async () => {
              if (kind === "host") binding.loseHost();
              throw anchorError(kind);
            });
          }
        },
      });
      const lifecycle = childLifecycle(app.child);
      const stopping = await app.command("stop");
      stopping.finish(
        retirementFrame(app.receipt({ resume: "not-attempted" })),
      );
      await assert.rejects(
        app.child.ownedCompletion,
        failClear
          ? (error) => error === clearFailure
          : {
              code: "ERR_PROVIDER_EXECUTABLE_UNAVAILABLE",
              reason: kind === "changed" ? "changed" : "lost",
            },
      );
      assert.equal(
        binding.handle.state,
        kind === "changed" ? "active" : "lost",
      );
      assert.deepEqual(lifecycle, [
        ["exit", null, null],
        ["close", null, null],
      ]);
      assert.equal(app.calls.length, 2);
      const receipt = app.calls[1][1];
      assert.deepEqual(app.child.ownedDisposition, {
        state: "retired",
        receipt,
        cleared: !failClear,
      });
      assert.equal(receipt, app.child.ownedRetirement);
      assert.deepEqual(app.fake.commands, ["ready", "stop"]);
      if (failClear) await adapter.terminate(app.owner);
    }
  },
);

fakeWindowsTest(
  "Windows bound post-clear verification preserves receipt and close evidence",
  async (t) => {
    const adapter = fakeWindowsAdapter(t);
    const binding = await fakeProviderBinding(t);
    const { connect } = createFakeConnector();
    const app = adapter.start({
      executableBinding: binding.handle,
      ownershipMode: appServerMode,
      stdio: "pipe",
      connect,
      onProcess(pid) {
        if (pid === null) binding.loseHost();
      },
    });
    const lifecycle = childLifecycle(app.child);
    const { reply } = await app.command("release");
    reply(releasedFrame);
    reply(exitedFrame);
    (await app.command("stop")).finish(
      retirementFrame(app.receipt({ exitCode: 0, exitedBeforeStop: true })),
    );
    await assert.rejects(app.child.ownedCompletion, {
      code: "ERR_PROVIDER_EXECUTABLE_UNAVAILABLE",
      reason: "lost",
    });
    assert.deepEqual(lifecycle, [
      ["exit", 0, null],
      ["close", 0, null],
    ]);
    assert.equal(app.child.ownedOutcomeBeforeTermination.exitCode, 0);
    assert.deepEqual(app.child.ownedDisposition, {
      state: "retired",
      receipt: app.calls[1][1],
      cleared: true,
    });
  },
);

fakeWindowsTest(
  "Windows bound non-start and settled aborts preserve caller reasons",
  async (t) => {
    const job = bufferedJob(t);
    const { handle } = await fakeProviderBinding(t, { workspace: false });
    const adapter = createWindowsOwnedProcesses({
      launch: (...args) => launchJobProcess(...args),
    });
    const options = {
      executableBinding: handle,
      cwd: handle.imageDirectory,
      onProcess: () => {},
    };
    const outcomes = [];
    const onDisposition = (outcome) => outcomes.push(outcome);
    await assert.rejects(
      adapter.executeOwnedProcess(handle.path, [null], {
        ...options,
        onDisposition,
      }),
      TypeError,
    );
    const early = Object.freeze({ reason: "cancelled before launch" });
    await assert.rejects(
      adapter.executeOwnedProcess(handle.path, [], {
        ...options,
        onDisposition,
        signal: AbortSignal.abort(early),
      }),
      (error) => error === early,
    );
    assert.deepEqual(outcomes, [
      { state: "not-started" },
      { state: "not-started" },
    ]);

    const controller = new AbortController();
    const reason = 42;
    const completion = job.start(handle.path, [], {
      ...options,
      signal: controller.signal,
      onDisposition,
      onProcess(pid) {
        if (pid !== null) controller.abort(reason);
      },
    });
    await job.settle();
    await assert.rejects(completion, (error) => error === reason);
    assert.equal(outcomes.length, 3);
    assert.equal(outcomes[2].state, "retired");
    assert.equal(outcomes[2].cleared, true);
    assert.equal(providerLaunchFenced(), false);
    await handle.retire();
    assert.equal(handle.state, "retired");
  },
);

async function nativeBoundLab(t) {
  const windowsDirectory = resolveWindowsDirectory();
  const parent = realpathSync.native(tmpdir());
  const lab = await mkdtemp(
    join(parent[0].toUpperCase() + parent.slice(1), "agent-runner-bound-job-"),
  );
  const tools = join(lab, "Tools");
  const cwd = join(lab, "Workspace");
  const image = join(tools, "codex.exe");
  const env = { PATH: tools, SystemRoot: windowsDirectory };
  let handle;
  let jobReleased;
  let anchorRetirementUnproved = false;
  t.after(async () => {
    const released = await jobReleased;
    if (handle !== undefined && released !== false) await handle.retire();
    assert.notEqual(
      released,
      false,
      "Job retirement or noncreation is unproved.",
    );
    assert.equal(anchorRetirementUnproved, false);
    await rm(lab, { recursive: true });
    await assert.rejects(stat(lab), { code: "ENOENT" });
  });
  await mkdir(tools);
  await mkdir(cwd);
  await copyFile(join(env.SystemRoot, "System32", "hostname.exe"), image);
  let identity;
  try {
    const session = await openWindowsFilesystem();
    try {
      const directory = await session.openDirectory(cwd);
      const { dev, ino, mode } = await directory.stat();
      identity = {
        device: String(dev),
        inode: String(ino),
        mode: String(mode),
      };
    } finally {
      try {
        await session.close();
      } finally {
        anchorRetirementUnproved = !(await session.retired).verified;
      }
    }
    handle = await platform.providerExecutableResolver("codex").bind({
      env,
      workingDirectory: { path: cwd, identity },
      signal: t.signal,
    });
  } catch (error) {
    anchorRetirementUnproved ||= error?.reason === "retirement";
    throw error;
  }
  return {
    lab,
    env,
    handle,
    trackJob(settlement) {
      jobReleased = settlement;
    },
  };
}

function nativeBoundWindowsTest(name, run) {
  // The Session 0 pull-request gate rejects unexpected skips.
  if (process.env.AGENT_RUNNER_TEST_WINDOWS_BOUND_CODEX === "1")
    test(name, { skip: !windowsX64, timeout: 120_000 }, run);
}

nativeBoundWindowsTest(
  "Windows bound launch native: verifies image and cwd and retires discovery",
  async (t) => {
    const { handle, env, trackJob } = await nativeBoundLab(t);
    const calls = [];
    let admission;
    let disposition;
    const completion = platform.executeOwnedProcess(handle.path, [], {
      cwd: handle.workingDirectory,
      executableBinding: handle,
      ownershipMode: discoveryMode,
      env,
      signal: t.signal,
      timeout: 45_000,
      onDisposition(outcome) {
        disposition = outcome;
      },
      onProcess(pid, _proof, gate) {
        calls.push(pid);
        if (pid === null) assert.ok(admission.retirement);
        else admission = gate;
      },
    });
    const safe = () => ["not-started", "retired"].includes(disposition?.state);
    trackJob(completion.then(safe, safe));
    const result = await completion;
    assert.ok(result.stdout.trim());
    assert.equal(result.stderr, "");
    assert.equal(calls.length, 2);
    assert.ok(calls[0] > 0);
    assert.equal(calls[1], null);
    assert.deepEqual(disposition, {
      state: "retired",
      receipt: admission.retirement,
      cleared: true,
    });
    await handle.retire();
    assert.equal(handle.state, "retired");
  },
);

nativeBoundWindowsTest(
  "Windows bound launch native: refuses a stale cwd identity before creation",
  async (t) => {
    const { handle, lab, env, trackJob } = await nativeBoundLab(t);
    const cwd = handle.workingDirectory;
    const identities = activeProviderBinding(
      handle,
      discoveryMode,
      handle.path,
      cwd,
    );
    await handle.retire();
    await rename(cwd, join(lab, "Moved"));
    await mkdir(cwd);

    // The held route prevents replacement during normal use. Feed the original
    // identities to the native host to exercise its independent pre-create check.
    const launch = launchJobProcess(handle.path, [], {
      ...identities,
      cwd,
      env,
      signal: t.signal,
    });
    trackJob(
      launch.then(
        (job) =>
          job.stop().then(
            () => true,
            () => false,
          ),
        (error) => provedNoJobPayload(error) || error?.retirement != null,
      ),
    );
    await assert.rejects(
      launch,
      (error) =>
        error.code === "ERR_WINDOWS_JOB_SETUP" &&
        error.stage === "create" &&
        error.retirement === null &&
        provedNoJobPayload(error),
    );
  },
);

// Retention fences every later bound launch in this process.
fakeWindowsTest(
  "Windows retained launches permanently fence another suspended bound Job",
  async (t) => {
    const verifying = Promise.withResolvers();
    const allowVerify = Promise.withResolvers();
    t.after(() => allowVerify.resolve());
    const adapter = fakeWindowsAdapter(t);
    const suspended = await fakeProviderBinding(t);
    const releasedBinding = await fakeProviderBinding(t);
    const handoffBinding = await fakeProviderBinding(t);
    const unconfirmedBindings = [
      await fakeProviderBinding(t),
      await fakeProviderBinding(t),
    ];
    const start = (
      binding,
      frame,
      { connect = createFakeConnector().connect, ...options } = {},
    ) =>
      adapter.start({
        executableBinding: binding.handle,
        ownershipMode: appServerMode,
        stdio: "pipe",
        connect,
        frame,
        ...options,
      });
    const generation = (pid) =>
      custodyFrame(pid, String(133_000_000_000_000_000n + BigInt(pid)));
    const exactOwner = (frame) => {
      const { bootId, startTicks } = facts.windowsProcessIdentity(frame);
      return JSON.stringify([hostname(), frame.pid, bootId, startTicks]);
    };
    const unproven = { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" };
    suspended.onVerify(() => {
      verifying.resolve();
      return allowVerify.promise;
    });
    const waiting = start(suspended, generation(101));
    try {
      await Promise.race([verifying.promise, waiting.child.ownedCompletion]);
      const releasedCustody = generation(102);
      const released = start(releasedBinding, releasedCustody);
      const started = await released.command("release");
      started.reply(releasedFrame);

      const handoffFrame = generation(103);
      const { connect, sockets } = createFakeConnector();
      const handoff = start(handoffBinding, handoffFrame, {
        connect,
        sendCustody() {},
      });
      const { reply } = await handoff.command("ready");
      const unconfirmed = unconfirmedBindings.map((binding, index) =>
        start(binding, generation(104 + index), {
          sendCustody(_reply, finish) {
            finish();
          },
        }),
      );
      const tokens = [];
      for (const [index, attempt] of unconfirmed.entries()) {
        await assert.rejects(attempt.child.ownedCompletion, unproven);
        assert.deepEqual(attempt.calls, []);
        assert.deepEqual(attempt.child.ownedDisposition, { state: "retained" });
        const { handle, close } = unconfirmedBindings[index];
        assert.equal(handle.state, "custody-retained");
        assert.equal(close.mock.callCount(), 0);
        const owners = retainedProviderBindingOwners(handle);
        assert.equal(owners.length, 1);
        assert.equal(typeof owners[0], "symbol");
        tokens.push(owners[0]);
      }
      assert.notEqual(tokens[0], tokens[1]);
      assert.equal(providerLaunchFenced(), true);

      // The launcher validates this custody frame, then finds a dead socket
      // before it can return the Job to the adapter for registration.
      sockets.stdout.destroy();
      reply(line(handoffFrame));
      (await handoff.command("stop")).finish();
      await assert.rejects(handoff.child.ownedCompletion, unproven);
      assert.deepEqual(handoff.calls, []);
      assert.deepEqual(handoff.child.ownedDisposition, { state: "retained" });
      assert.deepEqual(retainedProviderBindingOwners(handoffBinding.handle), [
        exactOwner(handoffFrame),
      ]);

      const pendingRetirement = releasedBinding.handle.retire();
      const refusedRetirement = assert.rejects(pendingRetirement, {
        code: "ERR_PROVIDER_EXECUTABLE_UNAVAILABLE",
        reason: "custody-retained",
      });
      assert.equal(releasedBinding.handle.state, "retiring");
      started.finish();
      await assert.rejects(released.child.ownedCompletion, unproven);
      await refusedRetirement;
      assert.equal(released.calls.length, 1);
      assert.deepEqual(released.child.ownedDisposition, { state: "retained" });
      assert.equal(releasedBinding.handle.state, "custody-retained");
      assert.equal(releasedBinding.close.mock.callCount(), 0);
      assert.deepEqual(retainedProviderBindingOwners(releasedBinding.handle), [
        exactOwner(releasedCustody),
      ]);
      let observations = 0;
      await adapter.terminate(released.owner, async () =>
        observations++ === 0 ? released.owner : null,
      );
      assert.equal(observations, 2);
      assert.equal(providerLaunchFenced(), true);
    } finally {
      allowVerify.resolve();
    }
    (await waiting.command("stop")).finish(
      retirementFrame(waiting.receipt({ resume: "not-attempted" })),
    );
    await assert.rejects(
      waiting.child.ownedCompletion,
      unverifiableAt("registration"),
    );
    assert.deepEqual(waiting.fake.commands, ["ready", "stop"]);
    assert.equal(waiting.calls.length, 2);
    assert.deepEqual(waiting.child.ownedDisposition, {
      state: "retired",
      receipt: waiting.calls[1][1],
      cleared: true,
    });
    assert.equal(suspended.handle.state, "active");
    assert.deepEqual(retainedProviderBindingOwners(suspended.handle), []);
    const fenced = createWindowsOwnedProcesses({ launch: spy("launcher") });
    assert.throws(
      () =>
        fenced.spawnOwnedProcess(suspended.handle.path, [], {
          ownershipMode: appServerMode,
          executableBinding: suspended.handle,
          cwd: suspended.handle.workingDirectory,
          stdio: "pipe",
          onProcess: spy("registration"),
        }),
      launcherSetup,
    );
    const dispositions = [];
    await assert.rejects(
      fenced.executeOwnedProcess(suspended.handle.path, [], {
        ownershipMode: discoveryMode,
        executableBinding: suspended.handle,
        cwd: suspended.handle.workingDirectory,
        onProcess: spy("registration"),
        onDisposition: (outcome) => dispositions.push(outcome),
      }),
      launcherSetup,
    );
    assert.deepEqual(dispositions, [{ state: "not-started" }]);
  },
);
