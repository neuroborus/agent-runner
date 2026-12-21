import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { win32 } from "node:path";
import test from "node:test";

import { READ_CHUNK } from "../../src/platform/windows/filesystem-host.js";
import { nativePrelude } from "../../src/platform/windows/process-facts/index.js";
import { sameObservation } from "../../src/platform/windows/runtime-package/observation.js";
import {
  bindPublication,
  inspectWindowsStoredPayload,
  settlePublication,
} from "../../src/platform/windows/runtime-package/publication.js";
import { privateStateRootFixture } from "../state/windows-private-state-fixture.js";
import { withPrivateStateHosts } from "../state/windows-state-host-fixture.js";
import {
  observeNativeHost,
  runFixtureScript,
} from "../support/windows/index.js";

const windowsX64 = process.platform === "win32" && process.arch === "x64";
const options = { skip: !windowsX64, timeout: 120_000 };
const MANIFEST = "release-manifest.json";
const FILETIME_EPOCH = 116_444_736_000_000_000n;
const read = (file, bytes) =>
  file.read({ maxBytes: bytes.length, links: "single" });

// Fixture only. Set a protected DACL on the same no-follow handle that
// proved the recorded volume, 128-bit file ID, kind and creation time.
const ACL_SCRIPT = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
$Marshal = [Runtime.InteropServices.Marshal]
$zero = [IntPtr]::Zero
${nativePrelude({
  kernel32: {
    CreateFileW: ["H", "H", "D", "D", "H", "D", "D", "H"],
    CloseHandle: ["B", "H"],
    GetFileInformationByHandleEx: ["B", "H", "D", "H", "D"],
  },
  advapi32: {
    SetSecurityInfo: ["D", "H", "D", "D", "H", "H", "H", "H"],
  },
})}

function Set-FixtureAcl($Handle, [string]$Rights, [string]$Flags) {
  $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new(
    "D:P(A;$Flags;$Rights;;;$account)")
  $acl = $descriptor.DiscretionaryAcl
  $bytes = [byte[]]::new($acl.BinaryLength)
  $acl.GetBinaryForm($bytes, 0)
  $buffer = $Marshal::AllocHGlobal($bytes.Length)
  try {
    $Marshal::Copy($bytes, 0, $buffer, $bytes.Length)
    # SE_FILE_OBJECT, PROTECTED_DACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
    if ((Invoke-Native SetSecurityInfo $Handle 1 0x80000004L $zero $zero $buffer $zero)[0] -ne 0) {
      throw 'Fixture DACL update failed.'
    }
  } finally { $Marshal::FreeHGlobal($buffer) }
}

$inputRecord = ConvertFrom-Json -InputObject ($Reader.ReadLine())
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$basic = $Marshal::AllocHGlobal(40)
$id = $Marshal::AllocHGlobal(24)
try {
  $account = $identity.User.Value
  foreach ($target in $inputRecord.targets) {
    $name = $Marshal::StringToHGlobalUni($target.path)
    try {
      # READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, share all, OPEN_EXISTING,
      # FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT.
      $handle = (Invoke-Native CreateFileW $name 0x60080 7 $zero 3 0x02200000 $zero)[0]
      if ($handle -eq [IntPtr](-1)) { throw 'Fixture target open failed.' }
      try {
        if ((Invoke-Native GetFileInformationByHandleEx $handle 0 $basic 40)[0] -eq 0 -or
            (Invoke-Native GetFileInformationByHandleEx $handle 18 $id 24)[0] -eq 0) {
          throw 'Fixture target observation failed.'
        }
        $volume = $Marshal::ReadInt64($id, 0).ToString('x16')
        $fileId = $Marshal::ReadInt64($id, 16).ToString('x16') + $Marshal::ReadInt64($id, 8).ToString('x16')
        $flags = $Marshal::ReadInt32($basic, 32) -band 0x410
        if ($volume -cne $target.volume -or $fileId -cne $target.fileId -or
            $Marshal::ReadInt64($basic, 0).ToString() -cne $target.creationTime -or
            $flags -ne $(if ($target.directory) { 0x10 } else { 0 })) {
          throw 'Fixture target binding changed.'
        }
        switch -CaseSensitive ($inputRecord.mode) {
          'seal' { Set-FixtureAcl $handle '0x1200a9' '' }
          'restore' {
            $inherit = if ($target.directory) { 'OICI' } else { '' }
            Set-FixtureAcl $handle 'FA' $inherit
          }
          'drift' {
            Set-FixtureAcl $handle 'FA' ''
            Set-FixtureAcl $handle '0x1200a9' ''
          }
          default { throw 'Unknown fixture DACL operation.' }
        }
      } finally { Close-Native $handle }
    } finally { $Marshal::FreeHGlobal($name) }
  }
  $State.code = 0
} finally {
  $Marshal::FreeHGlobal($id)
  $Marshal::FreeHGlobal($basic)
  $identity.Dispose()
}
`;

async function openRuntime(session, path, create = false) {
  const parent = await session.openDirectory(win32.dirname(path));
  const root = await parent.openState(win32.basename(path), "directory", {
    root: true,
  });
  const payloads = await root.openState("payloads", "directory", { create });
  return { root, payloads };
}

async function sealedFixture(t, native) {
  const targets = [];
  const retirements = [];
  let startupRetirementUnproved = false;
  let helperRetired = true;
  async function openSession() {
    try {
      const session = await native.openFilesystem();
      retirements.push(session.retired);
      return session;
    } catch (cause) {
      startupRetirementUnproved ||= cause?.reason === "retirement";
      throw cause;
    }
  }
  async function withSession(run) {
    const session = await openSession();
    try {
      return await run(session);
    } finally {
      try {
        await session.close();
      } finally {
        assert.equal((await session.retired).verified, true);
      }
    }
  }
  async function setAcl(mode, selected) {
    helperRetired = false;
    const code = await runFixtureScript(
      observeNativeHost,
      ACL_SCRIPT,
      JSON.stringify({ mode, targets: selected }) + "\n",
    );
    helperRetired = true;
    assert.equal(code, 0, `Could not ${mode} identity-bound fixture DACLs.`);
  }
  const { root } = await privateStateRootFixture(t, native, {
    async beforeRemove() {
      assert.ok(helperRetired, "Fixture ACL helper retirement was unproved.");
      assert.ok(!startupRetirementUnproved);
      for (const retirement of retirements)
        assert.equal((await retirement).verified, true);
      await setAcl("restore", targets.toReversed());
    },
  });
  const files = new Map([
    ["bin/x.js", Buffer.from("export {};\n")],
    ["lib/a/b.js", Buffer.alloc(200 * 1024, 0x61)],
  ]);
  const manifestBytes = Buffer.from(
    JSON.stringify(
      [...files].map(([path, bytes]) => [path, { size: bytes.length }]),
    ),
  );
  const declare = (bytes) => JSON.parse(bytes.toString("utf8"));
  const id = createHash("sha256").update(manifestBytes).digest("hex");
  const name = `.payload-${id}-${randomUUID()}`;
  const treePath = win32.join(root, "payloads", name);
  await withSession(async (session) => {
    const { payloads } = await openRuntime(session, root, true);
    async function create(parent, name, kind, bytes) {
      const anchor = await parent.openState(name, kind, {
        create: true,
        ...(kind === "file" && { access: "write" }),
      });
      const { dev, ino, birthtimeNs } = await anchor.stat();
      const path = win32.toNamespacedPath(session.anchorPath(anchor));
      targets.push({
        path,
        directory: kind === "directory",
        volume: dev.toString(16).padStart(16, "0"),
        fileId: ino.toString(16).padStart(32, "0"),
        creationTime: String(birthtimeNs / 100n + FILETIME_EPOCH),
      });
      if (bytes)
        for (let offset = 0; offset < bytes.length; offset += READ_CHUNK)
          await anchor.stateWrite(
            offset,
            bytes.subarray(offset, offset + READ_CHUNK),
          );
      return anchor;
    }
    const reference = await payloads.openState(id, "file", {
      access: "write",
      create: true,
    });
    await reference.stateWrite(0, Buffer.from(name));
    await reference.close();
    const tree = await create(payloads, name, "directory");
    await create(tree, MANIFEST, "file", manifestBytes);
    const bin = await create(tree, "bin", "directory");
    await create(bin, "x.js", "file", files.get("bin/x.js"));
    const lib = await create(tree, "lib", "directory");
    const a = await create(lib, "a", "directory");
    await create(a, "b.js", "file", files.get("lib/a/b.js"));
  });
  await setAcl("seal", targets.toReversed());

  const expect = (capture) => {
    assert.equal(capture.payloadId, id);
    assert.deepEqual(capture.manifestBytes, manifestBytes);
    assert.deepEqual(capture.files, files);
  };
  return {
    id,
    name,
    treePath,
    expect,
    files,
    manifestBytes,
    withSession,
    open: (session) => openRuntime(session, root),
    bind: (session, payloads) =>
      bindPublication(session, payloads, id, { name, declare }),
    inspect: () =>
      inspectWindowsStoredPayload(treePath, {
        declare,
        expect,
        openSession,
      }),
    drift: () => setAcl("drift", targets.slice(-1)),
  };
}

test(
  "Windows sealed payload bindings hold a nested sealed tree under its reference",
  options,
  (t) =>
    withPrivateStateHosts(async (native) => {
      const fixture = await sealedFixture(t, native);
      await fixture.withSession(async (session) => {
        const { payloads } = await fixture.open(session);
        const binding = await fixture.bind(session, payloads);
        assert.equal(
          await settlePublication(binding, fixture.expect),
          fixture.treePath,
        );
      });

      const observe = () =>
        fixture.withSession(async (session) => {
          const { root, payloads } = await fixture.open(session);
          const reference = await payloads.openState(fixture.id, "file");
          const binding = await fixture.bind(session, payloads);
          const observations = new Map([
            ["runtime", await root.stat()],
            ["payloads", await payloads.stat()],
            ["reference", await reference.stat()],
          ]);
          for (const [path, { stats }] of binding.members)
            observations.set(path, stats);
          return observations;
        });
      const before = await observe();
      const from = native.requestCount();
      const inspected = await fixture.inspect();
      const frames = native.requests(from);
      assert.equal(inspected.retirementVerified, true);
      fixture.expect(inspected);
      const readOnly = new Set([
        "open",
        "state-root",
        "state-open",
        "list",
        "list-next",
        "read",
        "read-next",
        "state-check",
        "state-stat",
        "state-reread",
        "state-reread-next",
        "release",
        "close",
      ]);
      for (const frame of frames) {
        assert.ok(readOnly.has(frame.type), frame.type);
        assert.ok(!frame.create, frame.type);
        assert.ok(
          [undefined, "read", "sealed"].includes(frame.access),
          frame.type,
        );
      }
      assert.ok(frames.some(({ type }) => type === "state-reread-next"));
      const after = await observe();
      assert.deepEqual([...before.keys()], [...after.keys()]);
      for (const [path, observation] of before)
        assert.ok(sameObservation(observation, after.get(path)), path);
    }),
);

test(
  "Windows sealed payload rechecks refuse restored DACL and byte drift",
  options,
  (t) =>
    withPrivateStateHosts(async (native) => {
      const fixture = await sealedFixture(t, native);
      await fixture.withSession(async (session) => {
        const { payloads } = await fixture.open(session);
        const sealed = { access: "sealed" };
        const { anchor: tree } = await payloads.openState(
          fixture.name,
          "directory",
          sealed,
        );
        const { anchor: bin } = await tree.openState(
          "bin",
          "directory",
          sealed,
        );
        const { anchor: faulted, stat } = await bin.openState("x.js", "file", {
          ...sealed,
          testFault: "verify-bytes",
        });
        const { anchor: lib } = await tree.openState(
          "lib",
          "directory",
          sealed,
        );
        const { anchor: a } = await lib.openState("a", "directory", sealed);
        const { anchor: large } = await a.openState("b.js", "file", sealed);
        const { anchor: manifest } = await tree.openState(
          MANIFEST,
          "file",
          sealed,
        );
        await read(faulted, fixture.files.get("bin/x.js"));
        await read(large, fixture.files.get("lib/a/b.js"));
        await read(manifest, fixture.manifestBytes);
        // Request order differs from handle order, and the faulted file stays
        // held outside the batch. Neither its bytes nor its observation is swept.
        await session.recheckReads([manifest, large]);
        const attributed = (file) => (error) =>
          error.reason === "changed" &&
          session.verificationFile(error) === file;
        const reread = session.recheckReads([large, manifest]);
        await Promise.all([
          assert.rejects(reread, attributed(manifest)),
          manifest.close(),
        ]);
        await faulted.verifyState();
        assert.ok(sameObservation(stat, await faulted.stat()));
        await assert.rejects(
          session.recheckReads([faulted]),
          attributed(faulted),
        );
        await session.recheckReads([large]);
      });

      await fixture.withSession(async (session) => {
        const { payloads } = await fixture.open(session);
        const before = await fixture.bind(session, payloads);
        await fixture.drift();
        const after = await fixture.bind(session, payloads);
        const path = "lib/a/b.js";
        assert.equal(
          before.members.get(path).daclDigest,
          after.members.get(path).daclDigest,
        );
        assert.notEqual(
          before.members.get(path).stats.ctimeNs,
          after.members.get(path).stats.ctimeNs,
        );
        await assert.rejects(before.recheck(), {
          code: "ERR_WINDOWS_RUNTIME_PACKAGE",
          reason: "changed",
          path,
        });
      });
    }),
);
