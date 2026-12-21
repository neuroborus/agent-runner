import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  closeSync,
  copyFileSync,
  linkSync,
  lstatSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  unlinkSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { win32 } from "node:path";
import test from "node:test";

import {
  openWindowsFilesystem,
  openWindowsQueryFilesystem,
  openWindowsStateFilesystem,
} from "../../src/platform/windows/filesystem.js";
import { spawnFilesystemHost } from "../../src/platform/windows/filesystem-host.js";
import { provedNoJobPayload } from "../../src/platform/windows/job-launch.js";
import { executeOwnedProcess } from "../../src/platform/windows/owned-process.js";
import {
  createFakeFilesystemHost,
  line,
  READY,
  startOnEmulatedWindows,
} from "./windows-filesystem-host.js";

const windowsX64 = process.platform === "win32" && process.arch === "x64";
const anchorFailure = (reason) => (error) =>
  error?.code === "ERR_WINDOWS_FILESYSTEM_ANCHOR" && error.reason === reason;
const OBSERVATION = Object.freeze({
  kind: "file",
  volume: "00000000000000a1",
  fileId: "000000000000000000000000000000b2",
  links: "1",
  size: "3",
  creationTime: "116444736000000001",
  lastWriteTime: "116444736000000002",
  changeTime: "116444736000000002",
  attributes: 32,
});
const IMAGE = Object.freeze({
  volume: OBSERVATION.volume,
  fileId: OBSERVATION.fileId,
  size: "3",
  lastWrite: "116444736000000002",
});

// A fake host that answers ready, opens, releases and close, and passes each
// provider image bind to `onBind`.
function providerHost(
  onBind,
  onClose = (reply, exit) => {
    reply({ type: "closed" });
    exit(0);
  },
) {
  return createFakeFilesystemHost((request, host) => {
    if (request === null) return host.reply(line(READY));
    const reply = (fields) => host.reply(line({ id: request.id, ...fields }));
    if (request.type === "open") {
      const directory = request.kind === "directory";
      return reply({
        type: "anchor",
        anchor: request.id,
        observation: directory
          ? { ...OBSERVATION, kind: "directory", attributes: 0x10 }
          : OBSERVATION,
      });
    }
    if (request.type === "provider-image-bind") return onBind(reply);
    if (request.type === "release") return reply({ type: "released" });
    if (request.type === "close") return onClose(reply, host.exit);
    assert.fail(`Unexpected ${request.type} request.`);
  });
}

function openFake(t, spawn, options, open = openWindowsFilesystem) {
  return startOnEmulatedWindows(t, () => open({ ...options, spawn }));
}

test("provider image binding needs a plain host and session", async (t) => {
  const spawn = t.mock.fn(() => assert.fail("Unexpected spawn."));
  for (const exclusive of [{ queryScratch: true }, { privateState: true }])
    startOnEmulatedWindows(t, () =>
      assert.throws(
        () => spawnFilesystemHost({ spawn, providerImage: true, ...exclusive }),
        TypeError,
      ),
    );
  for (const [open, providerImage] of [
    [openWindowsQueryFilesystem, true],
    [openWindowsStateFilesystem, true],
    [openWindowsFilesystem, "yes"],
  ])
    await assert.rejects(
      openFake(t, spawn, { providerImage }, open),
      TypeError,
    );
  assert.equal(spawn.mock.callCount(), 0);
});

test("only provider image sessions expose bindProviderImage", async (t) => {
  for (const [open, options, keys] of [
    [
      openWindowsFilesystem,
      { providerImage: true },
      ["bindProviderImage", "close", "stat"],
    ],
    [openWindowsFilesystem, {}, ["close", "read", "readDigest", "stat"]],
    [
      openWindowsQueryFilesystem,
      {},
      ["close", "proveProtectedImageSource", "read", "readDigest", "stat"],
    ],
  ]) {
    const fake = providerHost(() => assert.fail("Unexpected bind."));
    const filesystem = await openFake(t, fake.spawn, options, open);
    const directory = await filesystem.openDirectory("C:\\tools");
    const query = open === openWindowsQueryFilesystem;
    assert.equal(
      typeof directory.proveProtectedImageSource === "function",
      query,
    );
    assert.equal(typeof directory.createScratch === "function", query);
    await assert.rejects(
      directory.openFile("tool.exe", { create: true }),
      TypeError,
    );
    const file = await directory.openFile("tool.exe");
    assert.deepEqual(Object.keys(file).sort(), keys);
    assert.deepEqual(
      Object.keys(await filesystem.openFile("C:\\tools\\tool.exe")).sort(),
      keys,
    );
    await filesystem.close();
    assert.deepEqual(await filesystem.retired, { verified: true });
  }
});

test("provider image anchors stay releasable after local timeout rejection", async (t) => {
  const fake = providerHost(() => assert.fail("Unexpected bind."));
  const filesystem = await openFake(t, fake.spawn, { providerImage: true });
  t.after(() => filesystem.close());
  const file = await filesystem.openFile("C:\\tools\\tool.exe");
  const failure = new Error("Synthetic timeout callback failure.");
  await assert.rejects(
    file.bindProviderImage(() => {
      throw failure;
    }),
    (error) => error === failure,
  );
  await assert.rejects(
    file.bindProviderImage(() => 0),
    TypeError,
  );
  await file.close();
  assert.deepEqual(
    fake.requests.map(({ type }) => type),
    ["open", "release"],
  );
});

test("a provider image binds once and stays held until session close", async (t) => {
  const replies = [
    { type: "refused", reason: "busy" },
    { type: "provider-image-bound", ...IMAGE },
  ];
  const fake = providerHost((reply) => reply(replies.shift()));
  const filesystem = await openFake(t, fake.spawn, { providerImage: true });
  const file = await filesystem.openFile("C:\\tools\\tool.exe");
  await assert.rejects(file.bindProviderImage(), anchorFailure("busy"));
  const identity = await file.bindProviderImage(() => 1_000);
  assert.deepEqual(identity, {
    volume: 0xa1n,
    fileId: 0xb2n,
    size: 3n,
    lastWrite: 200n,
  });
  assert.ok(Object.isFrozen(identity));
  const requests = fake.requests.length;
  await assert.rejects(file.bindProviderImage(), TypeError);
  await assert.rejects(file.close(), TypeError);
  assert.equal(fake.requests.length, requests);
  assert.deepEqual(
    fake.requests
      .filter(({ type }) => type === "provider-image-bind")
      .map(({ type, anchor }) => ({ type, anchor })),
    [
      { type: "provider-image-bind", anchor: 1 },
      { type: "provider-image-bind", anchor: 1 },
    ],
  );
  await filesystem.close();
  assert.deepEqual(await filesystem.retired, { verified: true });
});

test("provider image refusals stay releasable and invalid identities are fatal", async (t) => {
  for (const reason of ["changed", "aliased", "untrusted"]) {
    const fake = providerHost((reply) => reply({ type: "refused", reason }));
    const filesystem = await openFake(t, fake.spawn, { providerImage: true });
    const file = await filesystem.openFile("C:\\tools\\tool.exe");
    await assert.rejects(file.bindProviderImage(), anchorFailure(reason));
    await file.close();
    await filesystem.close();
  }
  for (const reply of [
    { type: "refused", reason: "denied" },
    { type: "provider-image-bound", ...IMAGE, fileId: "b2" },
    { type: "provider-image-bound", ...IMAGE, size: "-1" },
  ]) {
    const fake = providerHost((send) => send(reply));
    const filesystem = await openFake(t, fake.spawn, { providerImage: true });
    const file = await filesystem.openFile("C:\\tools\\tool.exe");
    await assert.rejects(file.bindProviderImage(), anchorFailure("protocol"));
    assert.equal(fake.killed, true);
    await assert.rejects(file.close(), TypeError);
    await assert.rejects(filesystem.close(), anchorFailure("retirement"));
    assert.deepEqual(await filesystem.retired, { verified: true });
  }
});

test("provider image retirement requires both a close reply and a zero exit", async (t) => {
  for (const [acknowledged, code] of [
    [false, 0],
    [true, 2],
  ]) {
    const fake = providerHost(
      (reply) => reply({ type: "provider-image-bound", ...IMAGE }),
      (reply, exit) => {
        if (acknowledged) reply({ type: "closed" });
        exit(code);
      },
    );
    const filesystem = await openFake(t, fake.spawn, { providerImage: true });
    const file = await filesystem.openFile("C:\\tools\\tool.exe");
    await file.bindProviderImage();
    await assert.rejects(filesystem.close(), anchorFailure("host"));
    assert.deepEqual(await filesystem.retired, { verified: true });
  }
});

function verifyJobRetirement(attempt, readRetirement) {
  return attempt.then(
    () => readRetirement()?.activeProcesses === 0,
    (cause) =>
      readRetirement()?.activeProcesses === 0 ||
      (cause?.code === "ERR_WINDOWS_JOB_SETUP" &&
        cause.retirement?.activeProcesses === 0) ||
      provedNoJobPayload(cause),
  );
}

test("provider image lab cleanup requires proof after a Job rejection", async () => {
  const failure = new Error("Synthetic launch failure.");
  const { promise, reject } = Promise.withResolvers();
  let receipt;
  const pending = verifyJobRetirement(promise, () => receipt);
  assert.equal(
    await verifyJobRetirement(Promise.reject(failure), () => receipt),
    false,
  );

  receipt = { activeProcesses: 0 };
  reject(failure);
  assert.equal(await pending, true);
});

// The session holds the lab image through Job settlement. Teardown removes
// the lab only with proof that both owners have released it.
async function withLabImage(t, run) {
  const filesystem = await openWindowsFilesystem({ providerImage: true });
  let lab;
  let jobRetirement;
  t.after(async () => {
    const jobReleased = jobRetirement === undefined || (await jobRetirement);
    try {
      await filesystem.close();
    } finally {
      const { verified } = await filesystem.retired;
      if (lab !== undefined && (!verified || !jobReleased))
        t.diagnostic(`Retained lab with unverified retirement: ${lab}`);
      assert.equal(verified, true, "Filesystem host retirement is unproved.");
      assert.equal(
        jobReleased,
        true,
        "Job retirement or noncreation is unproved.",
      );
      if (lab !== undefined) {
        rmSync(lab, { recursive: true });
        assert.equal(lstatSync(lab, { throwIfNoEntry: false }), undefined);
      }
    }
  });
  lab = mkdtempSync(win32.join(tmpdir(), "agent-runner-provider-"));
  const system = win32.join(process.env.SystemRoot, "System32");
  const path = (name) => win32.join(lab, name);
  copyFileSync(win32.join(system, "hostname.exe"), path("tool.exe"));
  const grantUsersWrite = (file) =>
    execFileSync(win32.join(system, "icacls.exe"), [
      file,
      "/grant",
      "*S-1-5-32-545:(W)",
    ]);

  async function launchImage(image) {
    t.signal.throwIfAborted();
    assert.equal(jobRetirement, undefined);
    let registration;
    let pid;
    const attempt = executeOwnedProcess(image, [], {
      cwd: lab,
      env: { SystemRoot: process.env.SystemRoot },
      signal: t.signal,
      timeout: 45_000,
      onProcess(ownedPid, _proof, admission) {
        if (ownedPid === null) return;
        assert.equal(registration, undefined);
        registration = admission;
        pid = ownedPid;
        assert.equal(admission.canRelease(), true);
      },
    });
    jobRetirement = verifyJobRetirement(
      attempt,
      () => registration?.retirement,
    );
    const { stdout } = await attempt;
    return { stdout, pid, retirement: registration.retirement };
  }

  await run({ filesystem, lab, path, grantUsersWrite, launchImage });
}

const refusedOpen = (error) =>
  ["EBUSY", "EPERM", "EACCES"].includes(error?.code);

test(
  "a bound Windows provider image denies writers, launches and retires checked",
  { skip: !windowsX64, timeout: 120_000 },
  (t) =>
    withLabImage(t, async ({ filesystem, path, launchImage }) => {
      const image = path("tool.exe");
      const file = await filesystem.openFile(image);
      const stats = await file.stat();
      const identity = await file.bindProviderImage();
      assert.equal(identity.volume, stats.dev);
      assert.equal(identity.fileId, stats.ino);
      assert.equal(identity.size, stats.size);
      assert.equal(identity.lastWrite, stats.mtimeNs);
      let unexpectedWriter;
      try {
        assert.throws(() => {
          unexpectedWriter = openSync(image, "r+");
        }, refusedOpen);
      } finally {
        if (unexpectedWriter !== undefined) closeSync(unexpectedWriter);
      }
      assert.throws(() => unlinkSync(image), refusedOpen);
      assert.ok(readFileSync(image).length > 0);
      await filesystem.verify();

      const { stdout, pid, retirement } = await launchImage(image);
      assert.notEqual(stdout.trim(), "");
      const { activeProcesses, members, resume } = retirement;
      assert.equal(activeProcesses, 0);
      assert.equal(resume, "resumed");
      const primary = members.find(({ id }) => id === 0);
      assert.equal(primary.pid, pid);
      assert.equal(primary.exitCode, 0);

      await filesystem.close();
      assert.deepEqual(await filesystem.retired, { verified: true });
      closeSync(openSync(image, "r+"));
      unlinkSync(image);
    }),
);

test(
  "Windows provider image binding refuses writers, aliases and untrusted writers",
  { skip: !windowsX64, timeout: 120_000 },
  (t) =>
    withLabImage(t, async ({ filesystem, lab, path, grantUsersWrite }) => {
      const image = path("tool.exe");
      const writer = openSync(image, "r+");
      let busy;
      try {
        busy = await filesystem.openFile(image);
        await assert.rejects(busy.bindProviderImage(), anchorFailure("busy"));
      } finally {
        closeSync(writer);
      }
      await busy.close();

      copyFileSync(image, path("linked.exe"));
      linkSync(path("linked.exe"), path("alias.exe"));
      const aliased = await filesystem.openFile(path("linked.exe"));
      await assert.rejects(
        aliased.bindProviderImage(),
        anchorFailure("aliased"),
      );
      await aliased.close();

      copyFileSync(image, path("shared.exe"));
      grantUsersWrite(path("shared.exe"));
      const untrusted = await filesystem.openFile(path("shared.exe"));
      await assert.rejects(
        untrusted.bindProviderImage(),
        anchorFailure("untrusted"),
      );
      await untrusted.close();

      const bound = await filesystem.openFile(image);
      await bound.bindProviderImage();
      await filesystem.verify();
      grantUsersWrite(lab);
      await assert.rejects(filesystem.verify(), anchorFailure("changed"));
    }),
);
