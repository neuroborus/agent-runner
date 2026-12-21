import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import {
  anchorError,
  READ_CHUNK,
} from "../../src/platform/windows/filesystem-host.js";
import { publishWindowsRuntimePayload } from "../../src/platform/windows/runtime-package/materialization.js";
import { prepareWindowsRuntimePayload } from "../../src/platform/windows/runtime-package/preparation.js";
import { STATE_FILESYSTEM_SCRIPT } from "../../src/platform/windows/state-filesystem-host.js";
import { STATE_SEAL_SCRIPT } from "../../src/platform/windows/state-seal-host.js";

const MANIFEST = "release-manifest.json";
const DACL = "a".repeat(64);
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

test("fresh publication refuses unconfirmed preparation flushes before creating a reference", async () => {
  const base = "C:\\fixture";
  const source = inputs();
  for (const [phase, path] of [
    ["file-flush", MANIFEST],
    ["directory-flush-open", ""],
    ["seal-flush", MANIFEST],
    ["directory-flush-open", "payloads"],
  ]) {
    const events = [];
    const { session, payloads, frames, payloadNames } = driver({
      onEvent(type, member) {
        if (type === phase && member === path) throw anchorError("timeout");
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
test("host seal guards confinement and contents before DACL mutation and observes custody after retirement", () => {
  ordered(STATE_SEAL_SCRIPT, [
    "-not $Anchors.ContainsKey($rootId)",
    "-not $Anchors.ContainsKey($anchorId)",
    "-not $root.scratch",
    "$root.parent.name -cne 'payloads'",
    "-not $anchor.chain.Contains($root)",
    "$anchor.writeAccess -ne 0",
    "$entry['continuity'] -ne $true",
    "Open-Native $entry.parent $entry.name",
    "$opened.status",
    "Test-StateChain $parentChain",
    "Test-FinalPath $handle",
    "Test-StateNameBinding $candidate",
    "Test-StateSecurity $candidate $true",
    "Send-Refusal $id 'links'",
    "Send-Refusal $id 'streams'",
    "Test-Identity $entry $before",
    "Test-StateContents $before $digest $size",
    "Invoke-Native SetSecurityInfo",
    "Test-StateSealedEntry $candidate",
    "Invoke-Native FlushFileBuffers",
    "$sealed = Get-Observation $handle",
    "Invoke-Native CloseHandle $opened.handle",
    "$custody = Open-Entry",
    "Test-SameObservation $sealed.raw $custody.raw",
    "Test-StateSealedEntry $custody",
    "Test-StateContents $observed $digest $size",
    "$entry[$field] = $custody[$field]",
    "Send-Line",
  ]);
  assert.match(
    STATE_SEAL_SCRIPT,
    /\(\$access -bor 0x40060000\) 1 \(\$OpenOptions -bor \$kind\)/u,
  );
});

test("host state file creation checks the live chain before each effect and replies only after checked cleanup", () => {
  const start = STATE_FILESYSTEM_SCRIPT.indexOf("function New-StateFile(");
  const end = STATE_FILESYSTEM_SCRIPT.indexOf("\nfunction ", start);
  assert.ok(start !== -1 && end > start);
  const body = STATE_FILESYSTEM_SCRIPT.slice(start, end);
  ordered(body, [
    "-not $parent.chain.Contains($StateRoot.entry)",
    "Test-StateChain $parent",
    "New-PrivateSecurity $false",
    "Open-Entry $base $name $path $false $false $acquired $true $security $false 2 $false",
    "$writerEntry.statePolicy = 'private'",
    "Test-StateEntry $writerEntry $true",
    "Test-StateChain $written",
    "Write-StateBytes $writerEntry.handle 0 $bytes",
    "Test-StateChain $written",
    "Invoke-Native FlushFileBuffers $writerEntry.handle",
    "Test-StateChain $written",
    "Get-Observation $writerEntry.handle",
    "Open-Entry $base $name $path $false $false $acquired $false $Zero $false 0 $false",
    "$continuity.statePolicy = 'private'",
    "Test-StateEntry $continuity $true",
    "Test-Identity $writerEntry $continuity",
    "$continuity.continuity = $true",
    "(Invoke-Native CloseHandle $writerEntry.handle)[0] -eq 0",
    "$writerEntry.handle = $Zero",
    "Test-StateChain $held",
    "Add-StateAnchor $parent.chain $continuity 0 $false",
    "} finally {",
    "(Invoke-Native CloseHandle $item.handle)[0] -eq 0",
    "$item.handle = $Zero",
    "Send-Refusal $id $refusal",
    "Send-Line",
  ]);
  const work = body.slice(0, body.indexOf("} finally {"));
  assert.ok(!work.includes("Send-Refusal") && !work.includes("Send-Line"));
  // PowerShell names are case-insensitive and Send-Line resolves the host's
  // protocol streams dynamically, so no local may shadow them.
  assert.doesNotMatch(body, /\$(?:reader|writer|encoding|state)\s*=/iu);
});
