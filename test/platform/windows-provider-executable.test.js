import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  closeSync,
  copyFileSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { win32 } from "node:path";
import test from "node:test";

import {
  openWindowsFilesystem,
  openWindowsQueryFilesystem,
  openWindowsStateFilesystem,
} from "../../src/platform/windows/filesystem.js";
import {
  anchorError,
  spawnFilesystemHost,
} from "../../src/platform/windows/filesystem-host.js";
import { provedNoJobPayload } from "../../src/platform/windows/job-launch.js";
import { executeOwnedProcess } from "../../src/platform/windows/owned-process.js";
import { resolveWindowsDirectory } from "../../src/platform/windows/process-facts/index.js";
import {
  activeProviderBinding,
  createProviderExecutableResolver,
  markProviderBindingLost,
  providerLaunchFenced,
  retainProviderBinding,
} from "../../src/platform/windows/provider-executable.js";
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

test("provider image name queries consume the host's complete ordinal result", async (t) => {
  const observation = { ...OBSERVATION, kind: "directory", attributes: 16 };
  const match = {
    name: "Long Tool.exe",
    shortName: "TOOL~1.EXE",
    kind: "file",
    fileId: IMAGE.fileId,
  };
  const fake = createFakeFilesystemHost((request, host) => {
    if (request === null) return host.reply(line(READY));
    const reply = (fields) => host.reply(line({ id: request.id, ...fields }));
    if (request.type === "open")
      return reply({ type: "anchor", anchor: request.id, observation });
    if (request.type === "query-name")
      return reply({
        type: "name-query",
        status: "no-more-files",
        match,
        observation,
      });
    assert.equal(request.type, "close");
    reply({ type: "closed" });
    host.exit(0);
  });
  const filesystem = await openFake(t, fake.spawn, { providerImage: true });
  try {
    const directory = await filesystem.openDirectory("C:\\Tools");
    const { entry } = await directory.queryName("tool~1.exe");
    assert.equal(entry.name, match.name);
    assert.equal(entry.ino, BigInt(`0x${match.fileId}`));
  } finally {
    await filesystem.close();
  }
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

const vendorImage = String.raw`node_modules\@openai\codex\node_modules\@openai\codex-win32-x64\vendor\x86_64-pc-windows-msvc\bin\codex.exe`;
const refused = (reason) => ({
  code: "ERR_PROVIDER_EXECUTABLE_UNAVAILABLE",
  reason,
});

function inspectedIdentity(stat) {
  return {
    device: String(stat.dev),
    inode: String(stat.ino),
    mode: String(stat.mode),
  };
}

function resolverFixture({
  verify = async () => {},
  close = async () => {},
  imageError,
  changedPath,
  windowsDirectory = () => "C:\\Windows",
} = {}) {
  const paths = new Map();
  let nextId = 0n;
  const opened = [];
  const bound = [];
  const signals = [];
  const retirements = [];

  function add(path, kind = "directory", shortName = null) {
    if (paths.has(path)) return;
    if (path !== win32.dirname(path)) add(win32.dirname(path));
    const stat = Object.freeze({
      dev: 1n,
      ino: ++nextId,
      mode: kind === "directory" ? 16n : 32n,
      nlink: 1n,
      size: 12n,
      birthtimeNs: 10n,
      mtimeNs: 20n,
      ctimeNs: 20n,
      isDirectory: () => kind === "directory",
    });
    paths.set(path, { kind, shortName, stat });
  }

  function anchor(path) {
    opened.push(path);
    const record = paths.get(path);
    if (!record) throw anchorError("missing");
    return {
      async stat() {
        return path === changedPath
          ? { ...record.stat, ino: record.stat.ino + 1_000n }
          : record.stat;
      },
      async queryName(name) {
        const folded = name.toUpperCase();
        const matches = [];
        for (const [candidate, item] of paths) {
          if (candidate === path || win32.dirname(candidate) !== path) continue;
          const long = win32.basename(candidate);
          if (
            long.toUpperCase() === folded ||
            item.shortName?.toUpperCase() === folded
          )
            matches.push({
              name: long,
              admissible: true,
              kind: item.kind,
              ino: item.stat.ino,
            });
        }
        if (matches.length > 1) throw anchorError("query");
        return { stats: record.stat, entry: matches[0] ?? null };
      },
      async openDirectory(name) {
        return anchor(win32.join(path, name));
      },
      async openFile(name) {
        return anchor(win32.join(path, name));
      },
      async bindProviderImage() {
        bound.push(path);
        if (imageError) throw imageError;
        return Object.freeze({
          volume: record.stat.dev,
          fileId: record.stat.ino,
          size: record.stat.size,
          lastWrite: record.stat.mtimeNs,
        });
      },
    };
  }

  const resolver = createProviderExecutableResolver(
    async (options) => {
      assert.equal(options.providerImage, true);
      signals.push(options.signal);
      const retire = Promise.withResolvers();
      retirements.push(retire);
      let closing;
      return {
        async openDirectory(path) {
          return anchor(path);
        },
        verify,
        close() {
          return (closing ??= close(retire.resolve));
        },
        retired: retire.promise,
      };
    },
    { resolveWindowsDirectory: windowsDirectory },
  );

  return {
    add,
    opened,
    bound,
    signals,
    resolver,
    retire: (receipt) => retirements.at(-1).resolve(receipt),
    identity: (path) => inspectedIdentity(paths.get(path).stat),
    bind: (options = {}) =>
      resolver("codex").bind({ env: { PATH: "C:\\Tools" }, ...options }),
  };
}

test("Windows Codex resolver portable: selects the first candidate by held canonical name", async () => {
  const fixture = resolverFixture();
  const first = "C:\\Tools\\CODEx.EXE";
  fixture.add("C:\\Empty");
  fixture.add(first, "file");
  fixture.add("C:\\Later\\codex.exe", "file");
  assert.throws(() => fixture.resolver("claude"), refused("unsupported"));
  await assert.rejects(
    fixture.bind({ env: { PATH: "C:\\Tools", Path: "C:\\Later" } }),
    refused("ambiguous"),
  );
  assert.equal(fixture.signals.length, 0);
  assert.ok(Object.isFrozen(fixture.resolver("codex")));

  const handle = await fixture.bind({
    env: {
      pAtH: ";relative;\\\\server\\share;\\\\?\\C:\\Tools;C:\\.\\Tools;C:\\Missing;c:\\empty;c:\\tOoLs;C:\\Later",
      SystemRoot: "D:\\ambient",
    },
  });
  fixture.retire({ verified: true });
  await handle.retire();
  assert.ok(Object.isFrozen(handle));
  assert.ok(Object.isFrozen(handle.systemEnvironment));
  assert.deepEqual(handle.systemEnvironment, { SYSTEMROOT: "C:\\Windows" });
  assert.equal(handle.path, first);
  assert.deepEqual(fixture.bound, [first]);
  assert.ok(fixture.opened.includes("C:\\Empty"));
  assert.ok(!fixture.opened.includes("C:\\Later"));
});

test("Windows Codex resolver portable: ambiguity and redirection stop PATH search", async () => {
  for (const [entries, reason] of [
    [[["C:\\Tools"], ["C:\\tools"]], "ambiguous"],
    [[["C:\\Tools", "reparse"]], "redirected"],
    [[["C:\\Tools\\codex.exe", "reparse"]], "redirected"],
    [[["C:\\Tools\\codex.cmd", "reparse"]], "redirected"],
    [
      [
        ["C:\\Tools\\codex.exe", "file"],
        ["C:\\Tools\\codex.cmd", "file"],
      ],
      "ambiguous",
    ],
  ]) {
    const fixture = resolverFixture({
      close: async (finish) => finish({ verified: true }),
    });
    for (const args of entries) fixture.add(...args);
    fixture.add("C:\\Later\\codex.exe", "file");
    await assert.rejects(
      fixture.bind({ env: { PATH: "C:\\Tools;C:\\Later" } }),
      refused(reason),
    );
    assert.deepEqual(fixture.bound, []);
    assert.ok(!fixture.opened.includes("C:\\Later"));
  }
});

test("Windows Codex resolver portable: a shim selects only the pinned vendor image", async () => {
  for (const relativePath of [
    null,
    vendorImage.replace("\\bin\\", "\\extra\\bin\\"),
    vendorImage,
  ]) {
    const fixture = resolverFixture({
      close: async (finish) => finish({ verified: true }),
    });
    const shim = "C:\\Tools\\codex.cmd";
    fixture.add(shim, "file");
    fixture.add("C:\\Later\\codex.exe", "file");
    const path = relativePath && win32.join("C:\\Tools", relativePath);
    if (path) fixture.add(path, "file");
    const attempt = fixture.bind({ env: { PATH: "C:\\Tools;C:\\Later" } });
    if (relativePath !== vendorImage) {
      await assert.rejects(attempt, refused("unsupported"));
      assert.deepEqual(fixture.bound, []);
    } else {
      const handle = await attempt;
      await handle.retire();
      assert.equal(handle.path, path);
      assert.deepEqual(fixture.bound, [path]);
    }
    assert.ok(fixture.opened.includes(shim));
    assert.ok(!fixture.opened.includes("C:\\Later"));
  }
});

test("Windows Codex resolver portable: refuses an image whose opened FileId differs", async () => {
  const path = "C:\\Tools\\codex.exe";
  const fixture = resolverFixture({
    changedPath: path,
    close: async (finish) => finish({ verified: true }),
  });
  fixture.add(path, "file");
  await assert.rejects(fixture.bind(), refused("changed"));
  assert.deepEqual(fixture.bound, []);
});

test("Windows Codex resolver portable: proves forbidden identity disjointness in both directions", async () => {
  const fixture = resolverFixture({
    close: async (finish) => finish({ verified: true }),
  });
  fixture.add("C:\\Tools", "directory", "TOOLS~1");
  fixture.add("C:\\Tools\\codex.exe", "file");
  fixture.add("C:\\Tools\\Child\\Protected", "file");
  fixture.add("C:\\Redirect", "reparse");
  fixture.add("C:\\Similar");
  fixture.add("C:\\similar");
  for (const [path, reason] of [
    ["C:\\tools~1", "forbidden"],
    ["C:\\Tools\\Child\\Protected", "forbidden"],
    ["C:\\Tools\\codex.exe", "forbidden"],
    ["C:\\Redirect", "forbidden-unresolved"],
    ["C:\\Similar", "forbidden-unresolved"],
    ["relative", "forbidden-unresolved"],
  ])
    await assert.rejects(
      fixture.bind({ forbiddenPaths: [path] }),
      refused(reason),
    );
  const handle = await fixture.bind({
    forbiddenPaths: ["C:\\Missing", "C:\\Other"],
  });
  await handle.retire();
});

test("Windows Codex resolver portable: scopes an issued handle to the exact operation, image and cwd", async () => {
  const fixture = resolverFixture({
    close: async (finish) => finish({ verified: true }),
  });
  fixture.add("C:\\Tools\\codex.exe", "file");
  fixture.add("C:\\Work");
  const workingDirectory = {
    path: "C:\\Work",
    identity: fixture.identity("C:\\Work"),
  };
  await assert.rejects(
    fixture.bind({
      workingDirectory: {
        ...workingDirectory,
        identity: { ...workingDirectory.identity, inode: "1000" },
      },
    }),
    refused("changed"),
  );
  const imageOnly = await fixture.bind();
  const handle = await fixture.bind({ workingDirectory });
  assert.equal(handle.workingDirectory, workingDirectory.path);
  for (const operation of ["codex-mcp-discovery", "native-sandbox-provider"]) {
    assert.equal(
      activeProviderBinding(imageOnly, operation, handle.path, "C:\\Work"),
      null,
    );
    assert.deepEqual(
      activeProviderBinding(handle, operation, handle.path, "C:\\Work"),
      {
        imageIdentity: {
          volume: handle.identity.volume,
          fileId: handle.identity.fileId,
        },
        cwdIdentity: {
          volume: 1n,
          fileId: BigInt(workingDirectory.identity.inode),
        },
        ...(operation === "native-sandbox-provider"
          ? { systemRoot: "C:\\Windows" }
          : {}),
      },
    );
  }
  for (const [binding, operation, file, cwd] of [
    [{ ...handle }, "ordinary", handle.path, handle.imageDirectory],
    [handle, "ordinary", handle.path, "C:\\Work"],
    [handle, "ordinary", "C:\\Else\\codex.exe", handle.imageDirectory],
    [handle, "standalone", handle.path, handle.imageDirectory],
    [handle, "codex-mcp-discovery", handle.path, "c:\\work"],
  ])
    assert.equal(activeProviderBinding(binding, operation, file, cwd), null);
  assert.ok(
    activeProviderBinding(
      imageOnly,
      "ordinary",
      imageOnly.path,
      imageOnly.imageDirectory,
    ),
  );
  markProviderBindingLost(handle);
  assert.equal(handle.state, "lost");
  assert.equal(
    activeProviderBinding(
      handle,
      "ordinary",
      handle.path,
      handle.imageDirectory,
    ),
    null,
  );
  await handle.retire();
  await imageOnly.retire();
});

test("Windows Codex resolver portable: pre-issue refusal waits for verified retirement", async () => {
  for (const verified of [true, false]) {
    const closing = Promise.withResolvers();
    const fixture = resolverFixture({
      imageError: anchorError("busy"),
      close: async () => closing.resolve(),
    });
    fixture.add("C:\\Tools\\codex.exe", "file");
    let settled = false;
    const failure = assert.rejects(
      fixture.bind().finally(() => {
        settled = true;
      }),
      verified ? refused("busy") : anchorFailure("retirement"),
    );
    await closing.promise;
    assert.equal(settled, false);
    fixture.retire({ verified });
    await failure;
  }
});

test("Windows Codex resolver portable: a system root failure refuses after verified retirement", async () => {
  let resolved = 0;
  const windowsDirectory = () => {
    resolved += 1;
    throw new Error("synthetic directory failure");
  };
  await assert.rejects(
    resolverFixture({
      windowsDirectory,
      close: async (finish) => finish({ verified: true }),
    }).bind(),
    refused("missing"),
  );
  assert.equal(resolved, 0);

  const closing = Promise.withResolvers();
  const fixture = resolverFixture({
    windowsDirectory,
    close: async () => closing.resolve(),
  });
  fixture.add("C:\\Tools\\codex.exe", "file");
  let settled = false;
  const failure = assert.rejects(
    fixture.bind().finally(() => {
      settled = true;
    }),
    refused("unsupported"),
  );
  await closing.promise;
  assert.equal(resolved, 1);
  assert.equal(settled, false);
  fixture.retire({ verified: true });
  await failure;
});

test("Windows Codex resolver portable: caller cancellation only bounds issuance", async () => {
  const controller = new AbortController();
  const started = Promise.withResolvers();
  const verification = Promise.withResolvers();
  const fixture = resolverFixture({
    verify: () => {
      started.resolve();
      return verification.promise;
    },
    close: async (finish) => {
      verification.resolve();
      finish({ verified: true });
    },
  });
  fixture.add("C:\\Tools\\codex.exe", "file");
  const reason = Object.freeze({ synthetic: "cancelled" });
  const result = assert.rejects(
    fixture.bind({ signal: controller.signal }),
    (cause) => cause === reason,
  );
  await started.promise;
  controller.abort(reason);
  await result;

  const late = new AbortController();
  const handle = await fixture.bind({ signal: late.signal });
  late.abort(reason);
  assert.equal(fixture.signals.at(-1).aborted, false);
  assert.equal(handle.state, "active");
  await handle.verify();
  await handle.retire();
});

test("Windows Codex resolver portable: verification loss is terminal and still joins retirement", async () => {
  let verificationFailure;
  const closeFailure = anchorError("retirement");
  const fixture = resolverFixture({
    verify: async () => {
      if (verificationFailure) throw verificationFailure;
    },
    close: async () => {
      throw closeFailure;
    },
  });
  fixture.add("C:\\Tools\\codex.exe", "file");
  const handle = await fixture.bind();
  verificationFailure = anchorError("changed");
  await assert.rejects(handle.verify(), refused("changed"));
  assert.equal(handle.state, "active");
  verificationFailure = anchorError("timeout");
  await assert.rejects(handle.verify(), refused("lost"));
  assert.equal(handle.state, "lost");
  assert.equal(
    activeProviderBinding(
      handle,
      "ordinary",
      handle.path,
      handle.imageDirectory,
    ),
    null,
  );
  const retirement = handle.retire();
  const rejected = assert.rejects(
    retirement,
    (cause) => cause === closeFailure,
  );
  assert.equal(handle.state, "retiring");
  fixture.retire({ verified: true });
  await rejected;
  assert.equal(handle.state, "retirement-unproved");
});

test("Windows Codex resolver portable: retirement disables launch before closure and requires proof", async () => {
  for (const verified of [true, false]) {
    const closing = Promise.withResolvers();
    const fixture = resolverFixture({ close: () => closing.promise });
    fixture.add("C:\\Tools\\codex.exe", "file");
    const handle = await fixture.bind();
    const retirement = handle.retire();
    const settled = verified
      ? retirement
      : assert.rejects(retirement, anchorFailure("retirement"));
    assert.equal(handle.state, "retiring");
    assert.equal(
      activeProviderBinding(
        handle,
        "ordinary",
        handle.path,
        handle.imageDirectory,
      ),
      null,
    );
    assert.equal(handle.retire(), retirement);
    closing.resolve();
    await Promise.resolve();
    assert.equal(handle.state, "retiring");
    fixture.retire({ verified });
    await settled;
    assert.equal(handle.state, verified ? "retired" : "retirement-unproved");
    assert.equal(
      activeProviderBinding(
        handle,
        "ordinary",
        handle.path,
        handle.imageDirectory,
      ),
      null,
    );
  }
});

test("Windows Codex resolver portable: retained custody makes the binding ineligible and fences launches", async () => {
  const fixture = resolverFixture();
  fixture.add("C:\\Tools\\codex.exe", "file");
  const handle = await fixture.bind();
  assert.equal(providerLaunchFenced(), false);
  assert.equal(retainProviderBinding({}, Symbol()), false);
  assert.equal(retainProviderBinding(handle, Symbol()), true);
  assert.equal(handle.state, "custody-retained");
  assert.equal(providerLaunchFenced(), true);
  assert.equal(
    activeProviderBinding(
      handle,
      "ordinary",
      handle.path,
      handle.imageDirectory,
    ),
    null,
  );
  await assert.rejects(handle.retire(), refused("custody-retained"));
});

const nativeResolverOptions = { skip: !windowsX64, timeout: 120_000 };

async function withResolverLab(t, run) {
  const parent = realpathSync.native(tmpdir());
  const lab = mkdtempSync(
    win32.join(
      parent[0].toUpperCase() + parent.slice(1),
      "agent-runner-provider-",
    ),
  );
  const path = (...parts) => win32.join(lab, ...parts);
  const sessions = [];
  let startupRetirementUnproved = false;
  async function open(options) {
    try {
      const session = await openWindowsFilesystem(options);
      sessions.push(session);
      return session;
    } catch (cause) {
      startupRetirementUnproved ||= cause?.reason === "retirement";
      throw cause;
    }
  }

  const resolver = createProviderExecutableResolver(open)("codex");
  const image = (destination) => {
    mkdirSync(win32.dirname(destination), { recursive: true });
    copyFileSync(
      win32.join(process.env.SystemRoot, "System32", "hostname.exe"),
      destination,
    );
    return destination;
  };
  t.after(async () => {
    try {
      const retirements = await Promise.allSettled(
        sessions.map(async (session) => {
          await session.close();
          assert.equal((await session.retired).verified, true);
        }),
      );
      for (const result of retirements)
        if (result.status === "rejected") throw result.reason;
      assert.equal(startupRetirementUnproved, false);
    } catch (cause) {
      t.diagnostic("Retained lab because anchor retirement was unproved.");
      throw cause;
    }
    rmSync(lab, { recursive: true });
    assert.equal(lstatSync(lab, { throwIfNoEntry: false }), undefined);
  });

  await run({
    path,
    image,
    inspect: () => open({ providerImage: true }),
    bind: (options = {}) =>
      resolver.bind({
        env: { PATH: path("Tools") },
        signal: t.signal,
        ...options,
      }),
  });
}

test(
  "Windows Codex resolver native: skips a candidate-free PATH directory",
  nativeResolverOptions,
  (t) =>
    withResolverLab(t, async ({ path, image, bind }) => {
      mkdirSync(path("Empty"));
      const expected = image(path("Tools", "codex.exe"));
      const handle = await bind({
        env: { Path: [path("Empty"), path("Tools")].join(";") },
      });
      assert.equal(handle.path, expected);
      assert.deepEqual(handle.systemEnvironment, {
        SYSTEMROOT: resolveWindowsDirectory(),
      });
      await handle.retire();
      assert.equal(handle.state, "retired");
    }),
);

test(
  "Windows Codex resolver native: opens a case-variant PATH entry by long name",
  nativeResolverOptions,
  (t) =>
    withResolverLab(t, async ({ path, image, bind }) => {
      const expected = image(path("Tools", "Codex.exe"));
      const handle = await bind({ env: { PATH: path("tOoLs") } });
      assert.equal(handle.path, expected);
      await handle.retire();
    }),
);

test(
  "Windows Codex resolver native: binds the shim's pinned vendor image",
  nativeResolverOptions,
  (t) =>
    withResolverLab(t, async ({ path, image, bind }) => {
      const expected = image(path("Tools", vendorImage));
      writeFileSync(path("Tools", "codex.cmd"), "exit /b 99\r\n");
      const handle = await bind();
      assert.equal(handle.path, expected);
      await handle.retire();
    }),
);

test(
  "Windows Codex resolver native: refuses a PATH junction without falling through",
  nativeResolverOptions,
  (t) =>
    withResolverLab(t, async ({ path, image, bind }) => {
      image(path("Tools", "codex.exe"));
      symlinkSync(path("Tools"), path("Junction"), "junction");
      await assert.rejects(
        bind({ env: { PATH: [path("Junction"), path("Tools")].join(";") } }),
        refused("redirected"),
      );
    }),
);

test(
  "Windows Codex resolver native: refuses a forbidden DOS short name",
  nativeResolverOptions,
  (t) =>
    withResolverLab(t, async ({ path, image, inspect, bind }) => {
      const longName = "Long Provider Install";
      image(path(longName, "codex.exe"));
      const session = await inspect();
      const parent = await session.openDirectory(path());
      const { entry } = await parent.queryName(longName);
      assert.ok(
        entry?.shortName,
        "The NTFS lab must generate DOS short names.",
      );
      const forbidden = path(entry.shortName);
      await session.close();
      await assert.rejects(
        bind({ env: { PATH: path(longName) }, forbiddenPaths: [forbidden] }),
        refused("forbidden"),
      );
    }),
);

test(
  "Windows Codex resolver native: refuses an unresolved forbidden junction",
  nativeResolverOptions,
  (t) =>
    withResolverLab(t, async ({ path, image, bind }) => {
      image(path("Tools", "codex.exe"));
      symlinkSync(path("Tools"), path("Junction"), "junction");
      await assert.rejects(
        bind({ forbiddenPaths: [path("Junction")] }),
        refused("forbidden-unresolved"),
      );
    }),
);

test(
  "Windows Codex resolver native: refuses a replaced working-directory route",
  nativeResolverOptions,
  (t) =>
    withResolverLab(t, async ({ path, image, inspect, bind }) => {
      image(path("Tools", "codex.exe"));
      const workspace = path("Workspace");
      mkdirSync(workspace);
      const session = await inspect();
      const directory = await session.openDirectory(workspace);
      const identity = inspectedIdentity(await directory.stat());
      await session.close();
      renameSync(workspace, path("Moved"));
      mkdirSync(workspace);
      await assert.rejects(
        bind({ workingDirectory: { path: workspace, identity } }),
        refused("changed"),
      );
    }),
);
