import assert from "node:assert/strict";
import test from "node:test";

import { selectPlatformHost } from "../../src/platform/host.js";
import * as platform from "../../src/platform/index.js";
import * as linux from "../../src/platform/linux/index.js";
import * as windows from "../../src/platform/windows/index.js";
import * as facts from "../../src/platform/windows/process-facts/index.js";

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
  for (const read of [
    facts.readProcessIdentity,
    facts.readProcessNamespace,
    facts.readProcessChildren,
  ])
    assert.equal(await read(process.pid), null);
});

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

test("Windows termination reconciles only absent or previous-boot owners", async () => {
  for (const owner of [null, { status: "live", previousBoot: true }])
    assert.equal(
      await windows.terminateOwnedProcess(1, async () => owner),
      undefined,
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
