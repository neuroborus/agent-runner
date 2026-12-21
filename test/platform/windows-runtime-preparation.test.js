import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import {
  anchorError,
  READ_CHUNK,
} from "../../src/platform/windows/filesystem-host.js";
import { publishWindowsRuntimePayload } from "../../src/platform/windows/runtime-package/materialization.js";
import { prepareWindowsRuntimePayload } from "../../src/platform/windows/runtime-package/preparation.js";
import { STATE_FILE_CREATION_SCRIPT } from "../../src/platform/windows/state-file-creation-host.js";
import { STATE_FILESYSTEM_SCRIPT } from "../../src/platform/windows/state-filesystem-host.js";
import {
  STATE_ENTRY_SEAL_SCRIPT,
  STATE_SEAL_SCRIPT,
} from "../../src/platform/windows/state-seal-host.js";
import {
  observeNativeHost,
  runFixtureScript,
} from "../support/windows/index.js";

const MANIFEST = "release-manifest.json";
const DACL = "a".repeat(64);
const windowsX64 = process.platform === "win32" && process.arch === "x64";
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const inputs = () => {
  const manifestBytes = Buffer.from("manifest");
  return {
    id: sha256(manifestBytes),
    manifestBytes,
    files: new Map([
      ["shallow/a.js", Buffer.alloc(0)],
      ["deep/nested/b.js", Buffer.alloc(READ_CHUNK + 1, 0x61)],
      ["deep/c.js", Buffer.from("c")],
    ]),
  };
};

// Files of 1..READ_CHUNK bytes take the single-request path.
const BATCHED = new Set([MANIFEST, "deep/c.js"]);

// `wrongContinuity` names the file whose continuity stat reports another
// identity. `memberFault` stores a partial or same-size changed member.
function driver({
  wrongContinuity,
  memberFault,
  beforeCustody,
  afterSeal,
  onEvent,
} = {}) {
  const frames = [];
  let nextIno = 0n;
  const handles = new Map();
  const add = (kind, path, parent = null) => {
    const node = {
      path,
      parent,
      kind,
      ino: ++nextIno,
      ctimeNs: 1n,
      nlink: 1n,
      streams: new Set(),
      bytes: Buffer.alloc(0),
      children: new Map(),
    };
    return node;
  };
  const pathOf = (node) => (node.parent?.parent === null ? "" : node.path);
  function event(type, node, value) {
    const path = pathOf(node);
    frames.push([type, path, value]);
    onEvent?.(type, path);
  }
  const stat = (node) => ({
    dev: 1n,
    ino: node.ino,
    birthtimeNs: 1n,
    ctimeNs: node.ctimeNs,
    mtimeNs: 1n,
    mode: 0n,
    nlink: node.nlink,
    size: BigInt(node.bytes.length),
    isDirectory: () => node.kind === "directory",
    isFile: () => node.kind === "file",
  });

  function bind(node, access) {
    const handle = {
      async openState(name, kind, { create, access = "read", writer } = {}) {
        let child = node.children.get(name);
        if (create) {
          assert.equal(child, undefined);
          child = add(
            kind,
            pathOf(node) ? `${pathOf(node)}/${name}` : name,
            node,
          );
          node.children.set(name, child);
        }
        if (child === undefined) throw anchorError("missing");
        if (writer !== undefined)
          assert.deepEqual(handles.get(writer), {
            node: child,
            access: "write",
          });
        event(create ? "create" : "continuity", child, access);
        return bind(child, access);
      },
      async stat() {
        const observed = stat(node);
        if (access === "read" && pathOf(node) === wrongContinuity)
          observed.ino++;
        return observed;
      },
      async stateWrite(offset, bytes) {
        assert.equal(access, "write");
        assert.equal(node.bytes.length, offset);
        assert.ok(bytes.length <= READ_CHUNK);
        node.bytes = Buffer.concat([node.bytes, bytes]);
        event("write", node, bytes.length);
      },
      async stateSync() {
        assert.equal(access, "write");
        event("file-flush", node);
      },
      async createStateFile(name, bytes) {
        assert.equal(node.children.get(name), undefined);
        assert.ok(bytes.length >= 1 && bytes.length <= READ_CHUNK);
        const child = add(
          "file",
          pathOf(node) ? `${pathOf(node)}/${name}` : name,
          node,
        );
        node.children.set(name, child);
        event("create-file", child, bytes.length);
        child.bytes = Buffer.from(bytes);
        if (memberFault?.path === child.path) {
          if (memberFault.kind === "partial")
            child.bytes = child.bytes.subarray(0, -1);
          else child.bytes[0] ^= 1;
        }
        event("file-flush", child);
        const written = stat(child);
        event("continuity", child, "read");
        const anchor = bind(child, "read");
        return { anchor, written, stat: await anchor.stat() };
      },
      async syncState() {
        event("directory-flush-open", node);
        event("directory-flush-close", node);
      },
      async list() {
        event("list", node);
        return {
          stats: stat(node),
          entries: [...node.children].map(([name, { ino, kind }]) => ({
            name,
            ino,
            kind,
          })),
        };
      },
      async close() {
        assert.ok(handles.delete(handle));
        event("close", node, access);
      },
    };
    handles.set(handle, { node, access });
    return handle;
  }

  const payloads = add("directory", "payloads");
  const manifest = (name) => payloads.children.get(name).children.get(MANIFEST);
  return {
    frames,
    payloads: bind(payloads, "read"),
    payloadNames: () => [...payloads.children.keys()],
    insert(name) {
      const root = payloads.children.get(name);
      root.children.set("extra", add("file", "extra", root));
    },
    openWriter(name) {
      return bind(manifest(name), "write");
    },
    addHardLink(name) {
      // The alias is outside the preparation, so its membership is stable.
      manifest(name).nlink++;
    },
    addNamedStream(name) {
      manifest(name).streams.add("extra");
    },
    replaceManifest(node) {
      // Only the file ID changes. Bytes, seal-time change time and the
      // original continuity handle all survive the modeled replacement.
      const replacement = add(node.kind, node.path, node.parent);
      replacement.bytes = node.bytes;
      replacement.ctimeNs = node.ctimeNs;
      node.parent.children.set(MANIFEST, replacement);
    },
    breakContinuity(name, released) {
      const file = manifest(name);
      if (released) {
        const [handle] = [...handles].find(([, { node }]) => node === file);
        return handle.close();
      }
      // The listing still presents the recorded file ID, but the selected
      // anchor no longer lies in the preparation's held chain.
      file.parent = payloads;
    },
    session: {
      async sealState(root, anchor, proof) {
        const rootNode = handles.get(root)?.node;
        const target = handles.get(anchor);
        if (target === undefined || rootNode?.parent !== payloads)
          throw anchorError("changed");
        const { node, access } = target;
        let ancestor = node;
        while (ancestor !== null && ancestor !== rootNode)
          ancestor = ancestor.parent;
        if (ancestor === null || access !== "read")
          throw anchorError("changed");
        event("seal", node);
        for (const held of handles.values())
          if (held.node === node && held.access === "write")
            throw anchorError("sharing");
        if (node.kind === "file" && node.nlink !== 1n)
          throw anchorError("links");
        if (node.streams.size !== 0) throw anchorError("streams");
        // The host's content proof refuses before the DACL change.
        if (
          proof &&
          (proof.size !== node.bytes.length ||
            proof.digest !== sha256(node.bytes))
        )
          throw anchorError("changed");
        event("dacl", node);
        node.ctimeNs++;
        event("seal-flush", node);
        const sealed = stat(node);
        event("seal-close", node);
        beforeCustody?.(node);
        const reopened = node.parent.children.get(node.path.split("/").at(-1));
        const observed = stat(reopened);
        event("custody-open", reopened, observed.ino);
        if (observed.ino !== sealed.ino || observed.ctimeNs !== sealed.ctimeNs)
          throw anchorError("changed");
        event("custody", reopened);
        const custody = {
          anchor: proof ? bind(reopened, "sealed") : anchor,
          stat: observed,
          daclDigest: DACL,
        };
        afterSeal?.(payloads.children, pathOf(node));
        return custody;
      },
    },
  };
}

test("fresh publication leaves unconfirmed preparations inert without a reference", async () => {
  const base = "C:\\fixture";
  const source = inputs();
  for (const [phase, path, reason = "timeout"] of [
    ["file-flush", MANIFEST],
    ["file-flush", MANIFEST, "flush"],
    ["continuity", MANIFEST, "protocol"],
    ["directory-flush-open", ""],
    ["seal-flush", MANIFEST],
    ["directory-flush-open", "payloads"],
  ]) {
    const events = [];
    const { session, payloads, frames, payloadNames } = driver({
      onEvent(type, member) {
        if (type === phase && member === path) throw anchorError(reason);
      },
    });
    const runtime = {
      stateChain: async () => ["drive", "fixture", "runtime"],
      async openState(name, kind) {
        assert.deepEqual([name, kind], ["payloads", "directory"]);
        return payloads;
      },
    };
    const openSession = async () => ({
      ...session,
      async openDirectory(path) {
        assert.equal(path, base);
        return {
          async openState(name, kind, { create }) {
            assert.deepEqual([name, kind], ["runtime", "directory"]);
            if (phase === "seal-flush" && !create) throw anchorError("missing");
            return runtime;
          },
          async close() {},
        };
      },
      async close() {
        events.push("close");
      },
      get retired() {
        events.push("retire");
        return Promise.resolve({ verified: true });
      },
    });
    await assert.rejects(
      publishWindowsRuntimePayload({ base, path: `${base}\\runtime` }, source, {
        openSession,
      }),
      {
        code: "ERR_STATE_SYNC_UNCONFIRMED",
        reason: "flush",
        path: null,
        retirementVerified: true,
      },
    );
    assert.ok(
      frames.some(([type, member]) => type === phase && member === path),
    );
    const [name] = payloadNames();
    assert.ok(name.startsWith(`.payload-${source.id}-`));
    assert.deepEqual(payloadNames(), [name]);
    if (path === MANIFEST && phase !== "seal-flush") {
      assert.ok(
        frames.every(([type]) => type !== "seal" && type !== "custody"),
      );
    }
    assert.deepEqual(events, ["close", "retire"]);
  }
});

test("preparation validates manifest bytes, digest, bound and reserved names before any create", async () => {
  const { session, payloads, frames } = driver();
  const options = inputs();
  const invalidManifest = (error) =>
    error.code === "ERR_WINDOWS_RUNTIME_PACKAGE" &&
    error.reason === "identity" &&
    error.path === MANIFEST &&
    !Object.hasOwn(error, "cause");
  await assert.rejects(
    prepareWindowsRuntimePayload(session, payloads, {
      ...options,
      manifestBytes: {},
    }),
    invalidManifest,
  );
  await assert.rejects(
    prepareWindowsRuntimePayload(session, payloads, {
      ...options,
      id: "0".repeat(64),
    }),
    {
      reason: "identity",
      path: MANIFEST,
    },
  );
  const oversized = new ArrayBuffer(2 * 1024 * 1024 + 1);
  const oversizedId = sha256(Buffer.from(oversized));
  for (const manifestBytes of [oversized, Buffer.from(oversized)])
    await assert.rejects(
      prepareWindowsRuntimePayload(session, payloads, {
        ...options,
        id: oversizedId,
        manifestBytes,
      }),
      invalidManifest,
    );
  options.files.set(MANIFEST, Buffer.alloc(0));
  await assert.rejects(
    prepareWindowsRuntimePayload(session, payloads, options),
    {
      reason: "unsupported",
      path: MANIFEST,
    },
  );
  assert.deepEqual(frames, []);
});

test("preparation rejects duplicate file declarations before any create", async () => {
  const { session, payloads, frames } = driver();
  await assert.rejects(
    prepareWindowsRuntimePayload(session, payloads, {
      ...inputs(),
      files: [
        ["data.js", Buffer.from("a")],
        ["data.js", Buffer.from("bc")],
      ],
    }),
    {
      code: "ERR_WINDOWS_RUNTIME_PACKAGE",
      reason: "unsupported",
      path: "data.js",
    },
  );
  assert.deepEqual(frames, []);
});

test("preparation writes and seals a snapshot of a caller-owned ArrayBuffer", async () => {
  const bytes = Uint8Array.of(0x41);
  const path = "data";
  let written;
  const { session, payloads } = driver({
    afterSeal(children, sealedPath) {
      if (sealedPath === path)
        written = children.values().next().value.children.get(path).bytes;
    },
  });
  const result = prepareWindowsRuntimePayload(session, payloads, {
    ...inputs(),
    files: new Map([[path, bytes.buffer]]),
  });
  bytes[0] = 0x42;
  assert.equal((await result).records.get(path).stats.size, 1n);
  assert.deepEqual(written, Buffer.from([0x41]));
});

test("preparation holds writer continuity, retires flushes and returns post-custody records in seal order", async () => {
  const { session, payloads, frames } = driver();
  const options = inputs();
  const { name, tree, records } = await prepareWindowsRuntimePayload(
    session,
    payloads,
    options,
  );
  assert.match(
    name,
    new RegExp(`^\\.payload-${options.id}-[0-9a-f-]{36}$`, "u"),
  );
  assert.equal(tree.payloadsAnchor, payloads);
  assert.equal(tree.name, name);
  assert.equal(tree.anchor, tree.members[""]);
  const order = [
    MANIFEST,
    "shallow/a.js",
    "deep/nested/b.js",
    "deep/c.js",
    "deep/nested",
    "shallow",
    "deep",
    "",
  ];
  assert.deepEqual(
    frames.filter(([type]) => type === "seal").map(([, path]) => path),
    order,
  );
  assert.deepEqual([...records.keys()], order);
  const firstSeal = frames.findIndex(([type]) => type === "seal");
  const chunks = new Map([
    ["shallow/a.js", []],
    ["deep/nested/b.js", [READ_CHUNK, 1]],
  ]);
  for (const [path, record] of records) {
    const steps = frames.filter(([, target]) => target === path);
    if (record.stats.isFile()) {
      const size = Number(record.stats.size);
      assert.deepEqual(steps, [
        ...(BATCHED.has(path)
          ? [
              ["create-file", path, size],
              ["file-flush", path, undefined],
              ["continuity", path, "read"],
            ]
          : [
              ["create", path, "write"],
              ...chunks.get(path).map((length) => ["write", path, length]),
              ["file-flush", path, undefined],
              ["continuity", path, "read"],
              ["close", path, "write"],
            ]),
        ["seal", path, undefined],
        ["dacl", path, undefined],
        ["seal-flush", path, undefined],
        ["seal-close", path, undefined],
        ["custody-open", path, record.stats.ino],
        ["custody", path, undefined],
        ["close", path, "read"],
      ]);
    } else {
      assert.ok(
        frames.findIndex(
          ([type, target]) =>
            type === "directory-flush-close" && target === path,
        ) < firstSeal,
      );
      assert.equal(steps.filter(([type]) => type === "list").length, 2);
    }
    assert.equal(record.stats.ctimeNs, 2n);
    assert.equal(record.daclDigest, DACL);
    assert.ok(tree.members[path]);
  }
  assert.deepEqual(frames.at(-1), [
    "directory-flush-close",
    "payloads",
    undefined,
  ]);
});

test("preparation rejects a changed continuity identity and extra members before sealing", async () => {
  const chunked = "deep/nested/b.js";
  const wrong = driver({ wrongContinuity: chunked });
  await assert.rejects(
    prepareWindowsRuntimePayload(wrong.session, wrong.payloads, inputs()),
    { reason: "changed", path: chunked },
  );
  assert.deepEqual(wrong.frames.at(-1), ["close", chunked, "write"]);
  assert.ok(wrong.frames.every(([type]) => type !== "seal"));

  const batched = driver({ wrongContinuity: MANIFEST });
  await assert.rejects(
    prepareWindowsRuntimePayload(batched.session, batched.payloads, inputs()),
    { reason: "changed", path: MANIFEST },
  );
  assert.ok(batched.frames.every(([type]) => type !== "seal"));

  const extra = driver();
  await assert.rejects(
    prepareWindowsRuntimePayload(extra.session, extra.payloads, {
      ...inputs(),
      beforeSeal: extra.insert,
    }),
    { reason: "undeclared", path: "" },
  );
  assert.ok(extra.frames.every(([type]) => type !== "seal"));
});

test("a refused, partial or changed single-request member never reaches custody", async () => {
  const exists = driver({
    onEvent(type, path) {
      if (type === "create-file" && path === "deep/c.js")
        throw anchorError("exists");
    },
  });
  await assert.rejects(
    prepareWindowsRuntimePayload(exists.session, exists.payloads, inputs()),
    { reason: "exists", path: "deep/c.js" },
  );

  const partial = driver({ memberFault: { path: MANIFEST, kind: "partial" } });
  await assert.rejects(
    prepareWindowsRuntimePayload(partial.session, partial.payloads, inputs()),
    { reason: "changed", path: MANIFEST },
  );
  assert.ok(partial.frames.every(([type]) => type !== "seal"));

  const path = "deep/c.js";
  const changed = driver({ memberFault: { path, kind: "changed" } });
  await assert.rejects(
    prepareWindowsRuntimePayload(changed.session, changed.payloads, inputs()),
    { reason: "changed", path },
  );
  const steps = changed.frames.filter(([, target]) => target === path);
  assert.deepEqual(steps.at(-1), ["seal", path, undefined]);
  assert.ok(steps.every(([type]) => type !== "dacl" && type !== "custody"));
});

test("preparation checks exact membership again under custody", async () => {
  const { session, payloads, frames } = driver({
    afterSeal(children, path) {
      if (path === "")
        children
          .values()
          .next()
          .value.children.set("extra", { kind: "file", ino: 90n });
    },
  });
  await assert.rejects(
    prepareWindowsRuntimePayload(session, payloads, inputs()),
    {
      reason: "undeclared",
      path: "",
    },
  );
  assert.ok(frames.some(([type, path]) => type === "custody" && path === ""));
  assert.ok(
    !frames.some(
      ([type, path]) => type === "directory-flush-open" && path === "payloads",
    ),
  );
});

test("a link or stream added before sealing prevents DACL mutation and custody", async () => {
  const cases = [
    ["links", "addHardLink"],
    ["streams", "addNamedStream"],
  ];
  for (const [reason, add] of cases) {
    const fixture = driver();
    const { session, payloads, frames } = fixture;
    await assert.rejects(
      prepareWindowsRuntimePayload(session, payloads, {
        ...inputs(),
        beforeSeal: fixture[add],
      }),
      (error) =>
        error.reason === reason &&
        error.path === MANIFEST &&
        !Object.hasOwn(error, "cause"),
    );
    assert.deepEqual(
      frames.filter(([type]) => type === "seal"),
      [["seal", MANIFEST, undefined]],
    );
    assert.ok(frames.every(([type]) => type !== "dacl" && type !== "custody"));
  }
});

test("a writer held across the seal request prevents the DACL change", async () => {
  const { session, payloads, frames, openWriter } = driver();
  let writer;
  try {
    await assert.rejects(
      prepareWindowsRuntimePayload(session, payloads, {
        ...inputs(),
        beforeSeal(name) {
          writer = openWriter(name);
        },
      }),
      { reason: "sharing", path: MANIFEST },
    );
    assert.deepEqual(frames.at(-1), ["seal", MANIFEST, undefined]);
    assert.ok(frames.every(([type]) => type !== "dacl"));
  } finally {
    await writer?.close();
  }
});

test("a replacement after seal retirement prevents a custody record", async () => {
  let sealedId;
  const fixture = driver({
    beforeCustody(node) {
      sealedId = node.ino;
      fixture.replaceManifest(node);
    },
  });
  const { session, payloads, frames } = fixture;
  await assert.rejects(
    prepareWindowsRuntimePayload(session, payloads, inputs()),
    {
      reason: "changed",
      path: MANIFEST,
    },
  );
  assert.deepEqual(frames.at(-2), ["seal-close", MANIFEST, undefined]);
  const [type, path, reopenedId] = frames.at(-1);
  assert.deepEqual([type, path], ["custody-open", MANIFEST]);
  assert.notEqual(reopenedId, sealedId);
  assert.ok(frames.every(([type]) => type !== "custody"));
});

test("preparation cannot record a released or out-of-scope continuity anchor", async () => {
  for (const released of [true, false]) {
    const { session, payloads, frames, breakContinuity } = driver();
    await assert.rejects(
      prepareWindowsRuntimePayload(session, payloads, {
        ...inputs(),
        beforeSeal: (name) => breakContinuity(name, released),
      }),
      { reason: "changed", path: MANIFEST },
    );
    assert.ok(frames.every(([type]) => type !== "dacl" && type !== "custody"));
  }
});

function ordered(script, fragments) {
  let last = -1;
  for (const fragment of fragments) {
    const next = script.indexOf(fragment, last + 1);
    assert.ok(next > last, fragment);
    last = next;
  }
}

// Check the emitted host sequence as well as adapter behavior. Actual NTFS
// enforcement and access compatibility belong to the separate native case.
const sealWrapper = STATE_SEAL_SCRIPT.slice(
  STATE_SEAL_SCRIPT.indexOf("function Seal-StateEntry("),
  STATE_SEAL_SCRIPT.indexOf("# Check exact membership"),
);

test("host seal guards confinement and contents before DACL mutation and observes custody after retirement", () => {
  ordered(sealWrapper, [
    "-not $Anchors.ContainsKey($rootId)",
    "-not $Anchors.ContainsKey($anchorId)",
    "-not $root.scratch",
    "$root.parent.name -cne 'payloads'",
    "-not $anchor.chain.Contains($root)",
    "$anchor.writeAccess -ne 0",
    "$entry['continuity'] -ne $true",
    "Invalid state seal proof.",
    "Initialize-StateTypedOperations",
    ".Seal($parentChain.chain, $StateRoot.entry",
    "Get-OpenRefusal $sealing.status",
    "Send-Refusal $id $reason",
    "Send-Refusal $id $sealing.refusal",
    "$Marshal::FreeHGlobal($sealing.dacl)",
    "$seal.Retire(",
    "$seal.Custody(",
    "Send-Refusal $id 'changed'",
    "Format-Observation $custody.raw -CaptureStateBinding",
    "$entry[$field] = $custody[$field]",
    "$Anchors.Add(",
    "Send-Line",
    "$seal.Close(",
  ]);
  assert.match(
    sealWrapper,
    /\(\$access -bor 0x40060000\), \(\$OpenOptions -bor \$kind\)/u,
  );
  ordered(STATE_ENTRY_SEAL_SCRIPT, [
    "[bool] FullAccess(",
    "WriteIntPtr($buffer, [IntPtr]::Zero)",
    "DuplicateToken($Token, [uint32]2, $buffer) -eq 0) { return $false }",
    "$duplicate = [Runtime.InteropServices.Marshal]::ReadIntPtr($buffer)",
    "finally { $this.Close($duplicate) }",
    "[bool] CheckSecurity(",
    "if ($Sealed)",
    "$this.SealedDigest($Entry)",
    "$this.DaclProtected",
    "$this.AceAllowed",
    "$this.AceDenied",
    "$this.AceInheritOnly",
    "[object] SealedDigest(",
    "$this.DaclProtected",
    "$this.AceAllowed",
    "$this.AceInheritOnly",
    "$this.SealedAccess",
    "$this.DaclHash.hash.ComputeHash(",
    "[bool] Contents(",
    "if ($Raw[5] -ne $Size) { return $false }",
    "Copy($this.OverlappedZeros",
    "WriteInt64($overlapped, 16, $offset)",
    "WriteInt32($byteCount, 0)",
    "ReadFile(",
    "GetLastWin32Error()",
    "Invalid read byte count.",
    "TransformFinalBlock(",
    "if ($actual -cne $Digest) { return $false }",
    "$this.Observe($Handle)",
    "finally { $hash.Dispose() }",
    "[hashtable] Seal(",
    "$this.Open(",
    "$this.CheckChain(",
    "$this.MatchesPath(",
    "$before = $this.Observe(",
    "$this.Probe(",
    "$this.CheckSecurity(",
    "$receipt.refusal = 'links'",
    "$this.CheckStreams(",
    "SameBinding($Entry.stateBinding, $before)",
    "$this.Contents(",
    "$NewSealedSecurity.InvokeReturnAsIs()",
    "SetSecurityInfo(",
    "$receipt.dacl = $dacl",
    "finally {\n        if ($dacl -ne $zero) { [Runtime.InteropServices.Marshal]::FreeHGlobal($dacl) }",
    "$candidate.daclDigest = $this.SealedDigest(",
    "$candidate.statePolicy = 'sealed'",
    "$this.CheckEntry(",
    "$this.Flush(",
    "$sealed = $this.Observe(",
    "$sealedDigest = $this.SealedDigest(",
    "SameBinding($Entry.stateBinding, $sealed)",
    "finally {\n      if ($handle -ne $zero -and $null -eq $receipt)",
    "$this.Retire(",
    "[hashtable] Custody(",
    "$this.CheckChain(",
    "$this.Open(",
    "$this.Bind(",
    "SameObservation($SealedRaw, $custody.raw)",
    "$custody.statePolicy = 'sealed'",
    "$this.CheckEntry(",
    "$this.Contents(",
    "SameObservation($SealedRaw, $this.Observe(",
    "$this.Close(",
  ]);
  assert.doesNotMatch(
    STATE_ENTRY_SEAL_SCRIPT,
    /\[Security\.AccessControl\.(?:AceQualifier|AceFlags|ControlFlags)\]/u,
  );
});

const typedInitializer = STATE_FILESYSTEM_SCRIPT.slice(
  STATE_FILESYSTEM_SCRIPT.indexOf("function Initialize-StateTypedOperations"),
  STATE_FILESYSTEM_SCRIPT.indexOf("# The typed operation returns"),
);

const creationWrapper = STATE_FILESYSTEM_SCRIPT.slice(
  STATE_FILESYSTEM_SCRIPT.indexOf("function New-StateFile("),
  STATE_FILESYSTEM_SCRIPT.indexOf("function Confirm-State("),
);

test("the small-file host replies after the typed operation and continuity registration", () => {
  ordered(creationWrapper, [
    "-not $parent.chain.Contains($StateRoot.entry)",
    "Initialize-StateTypedOperations",
    "$creation.Create(",
    "Send-Refusal $id",
    "Format-Observation $receipt.written",
    "Format-Observation $receipt.observed",
    "$continuity.continuity = $true",
    "Add-StateAnchor $parent.chain $continuity 0 $false",
    "} finally {",
    "$creation.Close($handle)",
    "Send-Line",
  ]);
  assert.doesNotMatch(
    creationWrapper,
    /\$(?:reader|writer|encoding|state)\s*=/iu,
  );
});

test(
  "Windows typed creation requires exact stream names and checks directories without a policy tag",
  { skip: !windowsX64 },
  async () => {
    const script = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
${STATE_FILE_CREATION_SCRIPT}

class CreationStreamNative {
  static [string] $Name

  static [int] WriteStream([IntPtr]$Buffer) {
    $bytes = [Text.Encoding]::Unicode.GetBytes([CreationStreamNative]::Name)
    [Runtime.InteropServices.Marshal]::WriteInt32($Buffer, 0, 0)
    [Runtime.InteropServices.Marshal]::WriteInt32($Buffer, 4, $bytes.Length)
    [Runtime.InteropServices.Marshal]::Copy($bytes, 0, [IntPtr]::Add($Buffer, 24), $bytes.Length)
    return (24 + $bytes.Length)
  }

  static [int] GetFileInformationByHandleEx([IntPtr]$Handle, [uint32]$Class, [IntPtr]$Buffer, [uint32]$Size) {
    if ($Class -ne 7) { throw 'Wrong file query.' }
    $null = [CreationStreamNative]::WriteStream($Buffer)
    return 1
  }

  static [uint32] NtQueryInformationFile([IntPtr]$Handle, [IntPtr]$Status, [IntPtr]$Buffer, [uint32]$Size, [uint32]$Class) {
    if ($Class -ne 22) { throw 'Wrong directory query.' }
    $length = [CreationStreamNative]::WriteStream($Buffer)
    [Runtime.InteropServices.Marshal]::WriteInt64($Status, 8, $length)
    return 0
  }
}

class CreationPolicyFixture : StateFileCreation {
  [bool] $AccessProbed

  [long] BindingLinks([hashtable]$Entry, [IntPtr]$Handle, [bool]$Path, [bool]$Creation) { return 1 }

  [bool] CheckSecurity([hashtable]$Entry, [bool]$Private, [bool]$Sealed) {
    if (-not $Private -or $Sealed) { throw 'Wrong policy for an untagged directory.' }
    return $true
  }

  [bool] Probe([hashtable]$Entry, [bool]$DirectoryAccess) {
    if ($DirectoryAccess) {
      $this.AccessProbed = $true
      return $false
    }
    return $true
  }
}

$creation = [CreationPolicyFixture]::new()
$creation.KernelNative = [CreationStreamNative]
$creation.NtNative = [CreationStreamNative]
$creation.StreamCapacity = 64
$creation.StreamZeros = [byte[]]::new($creation.StreamCapacity)
$creation.Streams = [Runtime.InteropServices.Marshal]::AllocHGlobal($creation.StreamCapacity + 16)
try {
  $handle = [IntPtr]1
  [CreationStreamNative]::Name = '::$DATA'
  if (-not $creation.CheckStreams($handle, $false) -or -not $creation.CheckStreams($handle, $true)) {
    $State.code = 3; return
  }
  $directory = @{ handle = $handle; stateBinding = @{ kindBits = 0x10 } }
  if ($creation.CheckEntry($directory, $true) -or -not $creation.AccessProbed) { $State.code = 4; return }
  # Invariant culture ignores an embedded null. The native record length
  # includes the null, so only ordinal equality rejects this file stream.
  [CreationStreamNative]::Name = '::$DA' + [char]0 + 'TA'
  if ($creation.CheckStreams($handle, $false)) { $State.code = 5; return }
  [CreationStreamNative]::Name = '::$Data'
  if ($creation.CheckStreams($handle, $true)) { $State.code = 6; return }
} finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($creation.Streams) }
$State.code = 0
`;
    assert.equal(
      await runFixtureScript(observeNativeHost, script),
      0,
      "Typed creation policy failed (3: default stream, 4: untagged directory, 5: noncanonical file stream, 6: noncanonical directory stream).",
    );
  },
);

test(
  "Windows typed file creation checks effect order and cleans up before replying or failing",
  { skip: !windowsX64 },
  async () => {
    const script = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
${STATE_FILE_CREATION_SCRIPT}
${STATE_ENTRY_SEAL_SCRIPT}
${typedInitializer}
${creationWrapper}
${sealWrapper}

class CreationCloseNative {
  static [Collections.Generic.List[string]] $Trace
  static [string] $Fault

  static [int] CloseHandle([IntPtr]$Handle) {
    [CreationCloseNative]::Trace.Add("close-$Handle")
    $activeFault = [CreationCloseNative]::Fault
    if (($Handle -eq [IntPtr]1 -and $activeFault -cin @('close', 'cleanup')) -or
        ($Handle -eq [IntPtr]3 -and $activeFault -ceq 'probe-close') -or
        ($Handle -eq [IntPtr]4 -and $activeFault -ceq 'token-close')) { return 0 }
    return 1
  }

  static [int] DuplicateToken([IntPtr]$Token, [uint32]$Level, [IntPtr]$Duplicate) {
    [CreationCloseNative]::Trace.Add('duplicate-token')
    [Runtime.InteropServices.Marshal]::WriteIntPtr($Duplicate, [IntPtr]4)
    return 1
  }

  static [int] AccessCheck([IntPtr]$Descriptor, [IntPtr]$Token, [uint32]$Rights, [IntPtr]$Mapping,
      [IntPtr]$Privileges, [IntPtr]$Length, [IntPtr]$Granted, [IntPtr]$Allowed) {
    if ($Token -ne [IntPtr]4) { throw 'Wrong access token.' }
    [CreationCloseNative]::Trace.Add('access-check')
    return 0
  }
}

class CreationFixture : StateFileCreation {
  [Collections.Generic.List[string]] $Trace
  [string] $Fault
  [int] $Checks

  [bool] CheckChain([Collections.Generic.List[object]]$Chain, [hashtable]$Root, [hashtable]$Leaf) {
    $this.Checks++
    $this.Trace.Add("chain-$($this.Checks)")
    return ($this.Fault -cne "chain-$($this.Checks)")
  }

  [uint32] Open([IntPtr]$Parent, [string]$Name, [uint32]$Access, [uint32]$Share,
      [uint32]$Options, [uint32]$Disposition, [IntPtr]$Security, [ref]$Handle) {
    if ($Parent -eq [IntPtr]9 -and $Name -ceq 'member' -and $Access -eq 0x80 -and
        $Share -eq 7 -and $Options -eq 0x200000 -and $Disposition -eq 1 -and $Security -eq [IntPtr]::Zero) {
      $this.Trace.Add('probe')
      $Handle.Value = [IntPtr]3
      return 0
    }
    if ($Parent -ne [IntPtr]9 -or $Name -cne 'member' -or $Options -ne 0x200060) { throw 'Wrong open.' }
    if ($Disposition -eq 2 -and $Access -eq 0x120083 -and $Share -eq 1 -and $Security -ne [IntPtr]::Zero) {
      $this.Trace.Add('create')
      $Handle.Value = [IntPtr]1
      if ($this.Fault -ceq 'create-receipt') { throw 'Invalid create receipt.' }
    } elseif ($Disposition -eq 1 -and $Access -eq 0x120081 -and $Share -eq 3 -and $Security -eq [IntPtr]::Zero) {
      $this.Trace.Add('reopen')
      $Handle.Value = [IntPtr]2
    } else { throw 'Wrong access or disposition.' }
    return 0
  }

  [hashtable] Bind([hashtable]$Base, [IntPtr]$Handle, [string]$Name, [string]$Path) {
    $this.Trace.Add("bind-$Handle")
    if ($Handle -eq [IntPtr]2 -and $this.Fault -cin @('alias', 'cleanup')) { return @{ refusal = 'alias' } }
    $memberId = 4
    if ($Handle -eq [IntPtr]2 -and $this.Fault -ceq 'identity') { $memberId = 5 }
    return @{
      handle = $Handle; parent = $Base; name = $Name
      raw = [long[]]@(0, 3, $memberId, 0, 1, 1, 2, 2, 2, 2)
      stateBinding = @{ volume = 3; fileIdLow = $memberId; fileIdHigh = 0; creationTime = 2 }
    }
  }

  [bool] CheckEntry([hashtable]$Entry, [bool]$Private) {
    $this.Trace.Add("entry-$($Entry.handle)")
    # Inject after the continuity open, when both creation handles are held.
    if ($Entry.handle -eq [IntPtr]2) {
      if ($this.Fault -ceq 'probe-close') { return $this.Probe($Entry, $false) }
      if ($this.Fault -ceq 'token-close') { return $this.FullAccess([IntPtr]::Zero, [IntPtr]5) }
    }
    return $Private
  }

  [long] BindingLinks([hashtable]$Entry, [IntPtr]$Handle, [bool]$Path, [bool]$Creation) {
    if ($Handle -ne [IntPtr]3 -or $Path -or $Creation) { throw 'Wrong probe binding.' }
    $this.Trace.Add('probe-binding')
    return 1
  }

  [bool] Write([IntPtr]$Handle, [byte[]]$Bytes) {
    if ($Handle -ne [IntPtr]1 -or $Bytes.Length -ne 1 -or $Bytes[0] -ne 7) { throw 'Wrong write.' }
    $this.Trace.Add('write')
    return ($this.Fault -cne 'write')
  }

  [bool] Flush([IntPtr]$Handle) {
    if ($Handle -ne [IntPtr]1) { throw 'Wrong flush.' }
    $this.Trace.Add('flush')
    return ($this.Fault -cne 'flush')
  }

  [long[]] Observe([IntPtr]$Handle) {
    $this.Trace.Add("observe-$Handle")
    return [long[]]@(0, 3, 4, 0, 1, 1, 2, 2, 2, 2)
  }
}

class SealNative {
  static [Collections.Generic.List[string]] $Trace
  static [string] $Fault
  static [byte[]] $PrivateDescriptor
  static [byte[]] $SealedDescriptor

  static [int] CloseHandle([IntPtr]$Handle) {
    [SealNative]::Trace.Add("close-$Handle")
    if (($Handle -eq [IntPtr]1 -and [SealNative]::Fault -ceq 'links-close') -or
        ($Handle -eq [IntPtr]3 -and [SealNative]::Fault -ceq 'probe-close')) { return 0 }
    return 1
  }

  static [uint32] GetSecurityInfo([IntPtr]$Handle, [uint32]$Type, [uint32]$Flags,
      [IntPtr]$Owner, [IntPtr]$Group, [IntPtr]$Dacl, [IntPtr]$Sacl, [IntPtr]$Descriptor) {
    if ($Type -ne 1 -or $Flags -notin @(5, 7)) { throw 'Wrong security query.' }
    $bytes = [SealNative]::PrivateDescriptor
    if ($Flags -eq 5) {
      [SealNative]::Trace.Add("digest-$Handle")
      $bytes = [SealNative]::SealedDescriptor
    } else { [SealNative]::Trace.Add("security-$Handle") }
    $buffer = [Runtime.InteropServices.Marshal]::AllocHGlobal($bytes.Length)
    [Runtime.InteropServices.Marshal]::Copy($bytes, 0, $buffer, $bytes.Length)
    [Runtime.InteropServices.Marshal]::WriteIntPtr($Descriptor, $buffer)
    if ($Flags -eq 5) {
      $offset = [Runtime.InteropServices.Marshal]::ReadInt32($buffer, 16)
      [Runtime.InteropServices.Marshal]::WriteIntPtr($Dacl, [IntPtr]::Add($buffer, $offset))
    }
    return 0
  }

  static [uint32] GetSecurityDescriptorLength([IntPtr]$Descriptor) {
    $offset = [Runtime.InteropServices.Marshal]::ReadInt32($Descriptor, 16)
    return ($offset + [Runtime.InteropServices.Marshal]::ReadInt16($Descriptor, $offset + 2))
  }

  static [IntPtr] LocalFree([IntPtr]$Descriptor) {
    [Runtime.InteropServices.Marshal]::FreeHGlobal($Descriptor)
    return [IntPtr]::Zero
  }

  static [int] DuplicateToken([IntPtr]$Token, [uint32]$Level, [IntPtr]$Duplicate) {
    [SealNative]::Trace.Add('duplicate-token')
    [Runtime.InteropServices.Marshal]::WriteIntPtr($Duplicate, [IntPtr]4)
    if ([SealNative]::Fault -ceq 'duplicate') { return 0 }
    return 1
  }

  static [int] AccessCheck([IntPtr]$Descriptor, [IntPtr]$Token, [uint32]$Rights, [IntPtr]$Mapping,
      [IntPtr]$Privileges, [IntPtr]$Length, [IntPtr]$Granted, [IntPtr]$Allowed) {
    [SealNative]::Trace.Add('access-check')
    if ($Token -ne [IntPtr]4 -or $Rights -ne 0x1f01ff) { throw 'Wrong access check.' }
    [Runtime.InteropServices.Marshal]::WriteInt32($Granted, [int]$Rights)
    [Runtime.InteropServices.Marshal]::WriteInt32($Allowed, 1)
    return 1
  }

  static [int] ReadFile([IntPtr]$Handle, [IntPtr]$Buffer, [uint32]$Length, [IntPtr]$Count, [IntPtr]$Overlapped) {
    [SealNative]::Trace.Add("read-$Handle")
    if ($Length -ne 1 -or $Overlapped -ne [IntPtr]::Add($Buffer, 8) -or
        $Count -ne [IntPtr]::Add($Overlapped, 32) -or [Runtime.InteropServices.Marshal]::ReadInt32($Count) -ne 0 -or
        [Runtime.InteropServices.Marshal]::ReadInt64($Overlapped, 16) -ne 0) { throw 'Wrong read layout.' }
    [Runtime.InteropServices.Marshal]::WriteByte($Buffer, 7)
    if ([SealNative]::Fault -ceq 'short-read') { return 1 }
    $read = 1
    if ([SealNative]::Fault -ceq 'invalid-count') { $read = 2 }
    [Runtime.InteropServices.Marshal]::WriteInt32($Count, $read)
    return 1
  }

  static [uint32] SetSecurityInfo([IntPtr]$Handle, [uint32]$Type, [uint32]$Flags,
      [IntPtr]$Owner, [IntPtr]$Group, [IntPtr]$Dacl, [IntPtr]$Sacl) {
    [SealNative]::Trace.Add('set-dacl')
    if ($Handle -ne [IntPtr]1 -or $Type -ne 1 -or $Flags -ne 2147483652L -or
        $Dacl -eq [IntPtr]::Zero) { throw 'Wrong DACL write.' }
    if ([SealNative]::Fault -ceq 'dacl-write') { return 5 }
    return 0
  }

  static [void] FreeHGlobal([IntPtr]$Dacl) {
    [SealNative]::Trace.Add('free-dacl')
    [Runtime.InteropServices.Marshal]::FreeHGlobal($Dacl)
  }

  static [int] FlushFileBuffers([IntPtr]$Handle) {
    if ($Handle -ne [IntPtr]1) { throw 'Wrong seal flush.' }
    [SealNative]::Trace.Add('flush')
    return 1
  }
}

class SealFixture : StateEntrySeal {
  [bool] CheckChain([Collections.Generic.List[object]]$Chain, [hashtable]$Root, [hashtable]$Leaf) {
    if ($Chain.Count -ne 3 -or -not [object]::ReferenceEquals($Chain[0], $Root) -or $null -ne $Leaf) {
      throw 'Wrong seal parent chain.'
    }
    [SealNative]::Trace.Add('chain')
    return $true
  }

  [uint32] Open([IntPtr]$Parent, [string]$Name, [uint32]$Access, [uint32]$Share,
      [uint32]$Options, [uint32]$Disposition, [IntPtr]$Security, [ref]$Handle) {
    if ($Parent -ne [IntPtr]9 -or $Name -cne 'member' -or
        $Disposition -ne 1 -or $Security -ne [IntPtr]::Zero) { throw 'Wrong seal open.' }
    if ($Share -eq 7 -and $Options -eq 0x200000 -and $Access -eq 0x80) {
      [SealNative]::Trace.Add('probe')
      $Handle.Value = [IntPtr]3
    } elseif ($Share -eq 1 -and $Options -eq 0x200060 -and $Access -eq 0x40160081) {
      [SealNative]::Trace.Add('seal-open')
      if ([SealNative]::Fault -ceq 'open') { return 0xc0000034L }
      $Handle.Value = [IntPtr]1
    } elseif ($Share -eq 1 -and $Options -eq 0x200060 -and $Access -eq 0x120081) {
      [SealNative]::Trace.Add('custody-open')
      $Handle.Value = [IntPtr]2
    } else { throw 'Wrong seal rights or sharing.' }
    return 0
  }

  [bool] MatchesPath([IntPtr]$Handle, [string]$Path) {
    [SealNative]::Trace.Add("path-$Handle")
    return ($Path -ceq 'C:\fixture\member')
  }

  [long] BindingLinks([hashtable]$Entry, [IntPtr]$Handle, [bool]$Path, [bool]$Creation) {
    [SealNative]::Trace.Add("binding-$Handle")
    if ($Path -ne $Creation -or $Path -eq ($Handle -eq [IntPtr]3)) { throw 'Wrong state binding check.' }
    return 1
  }

  [bool] CheckStreams([IntPtr]$Handle, [bool]$Directory) {
    [SealNative]::Trace.Add("streams-$Handle")
    return (-not $Directory)
  }

  [long[]] Observe([IntPtr]$Handle) {
    [SealNative]::Trace.Add("observe-$Handle")
    if ([SealNative]::Fault -ceq 'observe') { throw 'Injected observation failure.' }
    $raw = [long[]]@(0, 3, 4, 0, 1, 1, 2, 2, 2, $Handle.ToInt64())
    if ([SealNative]::Fault -cin @('links', 'links-close')) { $raw[4] = 2 }
    if ($Handle -eq [IntPtr]2 -and [SealNative]::Fault -ceq 'custody-drift') { $raw[8] = 3 }
    return $raw
  }
}

function Get-Anchor($Id, $Kind) { return @{ chain = $chain } }
function Get-Leaf($Anchor) { return $Anchor.chain[$Anchor.chain.Count - 1] }
function Test-Same($Left, $Right) { return $Left -ceq $Right }
function Join-Component($Path, $Name) { return "$Path\$Name" }
function New-PrivateSecurity($Directory) { return [Runtime.InteropServices.Marshal]::AllocHGlobal(1) }
function Format-Observation($Raw, [switch]$CaptureStateBinding) {
  $observation = @{ kind = 'file'; json = '{}' }
  if ($CaptureStateBinding) {
    $observation.volume = '0000000000000003'
    $observation.fileId = '00000000000000000000000000000004'
    $observation.creationTime = '2'
    $observation.links = '1'
    $observation.raw = $Raw
    $observation.stateBinding = @{
      volume = $Raw[1]; fileIdLow = $Raw[2]; fileIdHigh = $Raw[3]; creationTime = $Raw[6]; kindBits = 0
    }
  }
  return $observation
}
function Add-StateAnchor($Chain, $Entry, $Access, $Protect) {
  if (-not $Entry.continuity -or $Entry.handle -ne [IntPtr]2) { throw 'Wrong custody.' }
  $StateFileCreation.Trace.Add('register')
  if ($StateFileCreation.Fault -ceq 'register') { throw 'Registration failed.' }
  return 3
}
function Send-Refusal($Id, $Reason) { $StateFileCreation.Trace.Add("refused-$Reason") }
function Send-Line($Json) {
  if ($Json.StartsWith('{"id":8,')) {
    if ($Entries.Count -ne 1 -or $Entries[0].handle -ne [IntPtr]2 -or
        $Entries[0].statePolicy -cne 'sealed' -or $Entries[0].sealedDigest -cne $proof -or
        -not [object]::ReferenceEquals((Get-Leaf $Anchors[[long]3]), $Entries[0]) -or
        $root.sealedAnchors.Count -ne 1 -or $root.sealedAnchors[0] -ne 3) { throw 'Wrong seal registration.' }
    $StateFileCreation.Trace.Add('register')
    if ($Json -cne ('{"id":8,"type":"anchor","anchor":3,"observation":{},"daclDigest":"' + $daclDigest + '"}')) {
      throw 'Wrong seal receipt.'
    }
  } elseif ($Json -cne '{"id":7,"type":"state-file","anchor":3,"written":{},"observation":{}}') {
    throw 'Wrong receipt.'
  }
  $StateFileCreation.Trace.Add('reply')
}

$Zero = [IntPtr]::Zero
$base = @{ handle = [IntPtr]9; path = 'C:\fixture'; statePolicy = 'private' }
$chain = [Collections.Generic.List[object]]::new()
$chain.Add($base)
$StateRoot = @{ entry = $base }
$beforeFlush = 'chain-1 create bind-1 entry-1 chain-2 write chain-3 flush'
$reopened = "$beforeFlush chain-4 observe-1 reopen bind-2 entry-2"
$beforeClose = "$reopened observe-2"
foreach ($case in @(
    @('', "$beforeClose close-1 chain-5 register reply"),
    @('chain-1', 'chain-1 refused-changed'),
    @('create-receipt', 'chain-1 create close-1 fatal'),
    @('write', 'chain-1 create bind-1 entry-1 chain-2 write close-1 refused-denied'),
    @('flush', "$beforeFlush close-1 refused-flush"),
    @('chain-4', "$beforeFlush chain-4 close-1 refused-changed"),
    @('alias', "$beforeFlush chain-4 observe-1 reopen bind-2 close-1 close-2 refused-alias"),
    @('identity', "$beforeFlush chain-4 observe-1 reopen bind-2 entry-2 close-1 close-2 refused-changed"),
    @('cleanup', "$beforeFlush chain-4 observe-1 reopen bind-2 close-1 close-2 fatal"),
    @('probe-close', "$reopened probe probe-binding close-3 close-1 close-2 fatal"),
    @('token-close', "$reopened duplicate-token access-check close-4 close-1 close-2 fatal"),
    @('close', "$beforeClose close-1 close-2 fatal"),
    @('chain-5', "$beforeClose close-1 chain-5 close-2 refused-changed"),
    @('register', "$beforeClose close-1 chain-5 register close-2 fatal")
)) {
  $StateFileCreation = [CreationFixture]::new()
  $StateFileCreation.Trace = [Collections.Generic.List[string]]::new()
  $StateFileCreation.Fault = $case[0]
  $StateFileCreation.KernelNative = [CreationCloseNative]
  $StateFileCreation.SecurityNative = [CreationCloseNative]
  [CreationCloseNative]::Trace = $StateFileCreation.Trace
  [CreationCloseNative]::Fault = $case[0]
  $StateCreation = @{ operation = $StateFileCreation }
  $StateFileCreation.SecurityBuffer = [Runtime.InteropServices.Marshal]::AllocHGlobal(16 + 128)
  try {
    try { New-StateFile @{ id = 7; parent = 9; name = 'member'; writeBytes = [byte[]]@(7) } }
    catch { $StateFileCreation.Trace.Add('fatal') }
  } finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($StateFileCreation.SecurityBuffer) }
  if (($StateFileCreation.Trace -join ' ') -cne $case[1]) { throw "Wrong creation sequence for $($case[0])." }
}
function Get-OpenRefusal($Status) {
  if ($Status -ne 0xc0000034L) { throw 'Wrong seal open status.' }
  return 'missing'
}
function New-SealedSecurity($Access) {
  if ($Access -ne 0x1200a9) { throw 'Wrong sealed access.' }
  [SealNative]::Trace.Add('new-dacl')
  return [Runtime.InteropServices.Marshal]::AllocHGlobal(1)
}
function New-StateTypedOperations {
  $factory.calls++
  [SealNative]::Trace.Add('initialize')
  return @{ operation = $StateFileCreation; seal = $seal }
}

$Marshal = [SealNative]
$FileAccess = 0x100081
$DirectoryAccess = 0x1000a9
$OpenOptions = 0x200020
$SealedAccess = 0x1200a9
$proof = '${sha256(Buffer.from([7]))}'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
  $sid = $identity.User.Value
  foreach ($policy in @('private', 'sealed')) {
    $rights = if ($policy -ceq 'private') { 'FA' } else { '0x1200a9' }
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new(
      "O:" + $sid + "G:" + $sid + "D:P(A;;$rights;;;$sid)")
    $bytes = [byte[]]::new($descriptor.BinaryLength)
    $descriptor.GetBinaryForm($bytes, 0)
    if ($policy -ceq 'private') { [SealNative]::PrivateDescriptor = $bytes }
    else { [SealNative]::SealedDescriptor = $bytes }
  }
  $acl = $descriptor.DiscretionaryAcl
  $aclBytes = [byte[]]::new($acl.BinaryLength)
  $acl.GetBinaryForm($aclBytes, 0)
  $hasher = [Security.Cryptography.SHA256CryptoServiceProvider]::new()
  try { $daclDigest = [BitConverter]::ToString($hasher.ComputeHash($aclBytes)).Replace('-', '').ToLowerInvariant() }
  finally { $hasher.Dispose() }
} finally { $identity.Dispose() }

$opened = 'seal-open chain path-1 observe-1'
$privateCheck = "$opened probe binding-3 close-3 security-1"
$checked = "$privateCheck duplicate-token access-check close-4"
$reading = "$checked streams-1 read-1"
$mutation = "$reading observe-1 new-dacl set-dacl"
$sealed = "$mutation digest-1 binding-1 probe binding-3 close-3 digest-1 streams-1 flush observe-1 digest-1 close-1"
$custody = "$sealed chain custody-open observe-2 path-2"
$success = "$custody binding-2 probe binding-3 close-3 digest-2 streams-2 read-2 observe-2 observe-2 register reply"
$StateRoot.entry.refs = 0
foreach ($case in @(
    @('', $success),
    @('open', 'seal-open refused-changed'),
    @('links', "$checked refused-links close-1"),
    @('links-close', "$checked refused-links close-1 fatal", 'Seal handle retirement failed.'),
    @('dacl-write', "$mutation refused-denied free-dacl close-1"),
    @('observe', "$opened close-1 fatal", 'Injected observation failure.'),
    @('short-read', "$reading refused-changed close-1"),
    @('invalid-count', "$reading close-1 fatal", 'Invalid read byte count.'),
    @('probe-close', $success),
    @('duplicate', "$privateCheck duplicate-token refused-denied close-1"),
    @('custody-drift', "$custody refused-changed close-2"),
    @('seal-first', "initialize $success")
)) {
  $fault = $case[0]
  $payloads = @{ name = 'payloads'; parent = $StateRoot.entry; statePolicy = 'private'; refs = 0 }
  $root = @{
    name = '.payload-' + ('a' * 64) + '-00000000-0000-4000-8000-000000000000'
    kind = 'directory'; handle = [IntPtr]9; scratch = $true; parent = $payloads; refs = 0
    stateBinding = @{ volume = 3 }
  }
  $entry = @{
    kind = 'file'; name = 'member'; path = 'C:\fixture\member'; parent = $root; handle = [IntPtr]7
    statePolicy = 'private'; continuity = $true
    stateBinding = @{ volume = 3; fileIdLow = 4; fileIdHigh = 0; creationTime = 2; kindBits = 0 }
  }
  $rootChain = [Collections.Generic.List[object]]::new()
  $rootChain.AddRange([object[]]@($StateRoot.entry, $payloads, $root))
  $memberChain = $rootChain.GetRange(0, $rootChain.Count)
  $memberChain.Add($entry)
  $Entries = [Collections.Generic.List[object]]::new()
  $Anchors = [Collections.Generic.Dictionary[long,object]]::new()
  $Anchors.Add(1, @{ kind = 'directory'; chain = $rootChain; writeAccess = 0 })
  $Anchors.Add(2, @{ kind = 'file'; chain = $memberChain; writeAccess = 0 })
  $Sequence = @{ anchor = [long]3 }

  $StateFileCreation = [CreationFixture]::new()
  $StateFileCreation.Trace = [Collections.Generic.List[string]]::new()
  $StateFileCreation.KernelNative = [CreationCloseNative]
  [CreationCloseNative]::Trace = $StateFileCreation.Trace
  [CreationCloseNative]::Fault = ''
  [SealNative]::Trace = $StateFileCreation.Trace
  [SealNative]::Fault = $fault
  $seal = [SealFixture]::new()
  $seal.KernelNative = [SealNative]
  $seal.SecurityNative = [SealNative]
  $seal.TrustedAncestors = [string[]]@()
  $seal.ReadChunk = 8
  $seal.OverlappedZeros = [byte[]]::new(32)
  $seal.DaclHash = @{ hash = $null }
  $seal.AceAllowed = [Security.AccessControl.AceQualifier]::AccessAllowed
  $seal.AceDenied = [Security.AccessControl.AceQualifier]::AccessDenied
  $seal.AceInheritOnly = [int][Security.AccessControl.AceFlags]::InheritOnly
  $seal.DaclProtected = [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected
  $seal.SealedAccess = $SealedAccess
  $factory = @{ calls = 0 }
  $StateCreation = @{ operation = $StateFileCreation; seal = $seal }
  if ($fault -ceq 'seal-first') { $StateCreation = @{ operation = $null; seal = $null } }
  $seal.IoBuffer = [Runtime.InteropServices.Marshal]::AllocHGlobal(8 + 32 + 4)
  $seal.SecurityBuffer = [Runtime.InteropServices.Marshal]::AllocHGlobal(16 + 128)
  try {
    try { Seal-StateEntry @{ id = 8; root = [long]1; anchor = [long]2; kind = 'file'; size = [long]1; digest = $proof } }
    catch {
      if ($case.Count -ne 3 -or $_.Exception.GetBaseException().Message -cne $case[2]) { throw }
      $StateFileCreation.Trace.Add('fatal')
    }
    $actual = $StateFileCreation.Trace -join ' '
    if ($actual -cne $case[1]) { throw "Wrong seal sequence for $($fault): $actual" }
    if (-not $actual.EndsWith(' reply') -and ($Entries.Count -ne 0 -or $Anchors.Count -ne 2)) {
      throw 'Refusal registered a custody anchor.'
    }
    if ($fault -ceq 'seal-first') {
      $StateFileCreation.Trace.Clear()
      New-StateFile @{ id = 7; parent = 9; name = 'member'; writeBytes = [byte[]]@(7) }
      if ($factory.calls -ne 1 -or -not [object]::ReferenceEquals($StateCreation.seal, $seal) -or
          -not [object]::ReferenceEquals($StateCreation.operation, $StateFileCreation) -or
          ($StateFileCreation.Trace -join ' ') -cne "$beforeClose close-1 chain-5 register reply") {
        throw 'Creation did not reuse the initialized operation.'
      }
    }
  } finally {
    if ($null -ne $seal.DaclHash.hash) { $seal.DaclHash.hash.Dispose() }
    [Runtime.InteropServices.Marshal]::FreeHGlobal($seal.SecurityBuffer)
    [Runtime.InteropServices.Marshal]::FreeHGlobal($seal.IoBuffer)
  }
}
$State.code = 0
`;
    assert.equal(await runFixtureScript(observeNativeHost, script), 0);
  },
);
