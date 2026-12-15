import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { EventEmitter, once } from "node:events";
import { hostname } from "node:os";
import { PassThrough } from "node:stream";
import test from "node:test";

import { selectPlatformHost } from "../../src/platform/host.js";
import * as platform from "../../src/platform/index.js";
import * as linux from "../../src/platform/linux/index.js";
import * as windows from "../../src/platform/windows/index.js";
import * as facts from "../../src/platform/windows/process-facts/index.js";
import { IDENTITY_SCRIPT } from "../../src/platform/windows/process-facts/powershell.js";
import { validateProcessIdentity } from "../../src/state/validation.js";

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
    windows.executeOwnedProcess(process.execPath, [], options),
    unverifiable,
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
    status: "live",
    previousBoot: true,
    hostname: host,
    processIdentity,
  });
  const terminate = (owner, current = identity(2)) =>
    windows.terminateOwnedProcess(1, async () => owner, {
      readCurrentIdentity: async () => current,
    });
  assert.equal(await terminate(null), undefined);
  // Same host, format 1 on both sides and a differing boot sequence.
  assert.equal(await terminate(previous(identity(1))), undefined);
  const outsideBuild = (build + 1).toString(16).padStart(4, "0");
  for (const [owner, current] of [
    [previous(identity(1), `${hostname()}-foreign`)],
    [
      previous({
        bootId: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        startTicks: "100",
      }),
    ],
    [
      previous({
        bootId: `00000001-${outsideBuild}-0000-0000-000000000001`,
        startTicks: "100",
      }),
    ],
    [previous(identity(1)), null],
    [previous(identity(2))],
    [{ status: "live", previousBoot: true }],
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
    windows.terminateOwnedProcess(1, async () => ({ status: "dead" })),
    owned("ERR_EXECUTION_PROCESS_UNVERIFIABLE", "recovery-inspection"),
  );
  for (const status of ["live", "replaced", "unverifiable"])
    await assert.rejects(
      windows.terminateOwnedProcess(1, async () => ({ status })),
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
