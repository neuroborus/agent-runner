import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { inspect as format } from "node:util";

import { anchorError } from "../../src/platform/windows/filesystem-host.js";
import { selectPlatformHost } from "../../src/platform/host.js";
import {
  inspectStoredPayload,
  publishRuntimePayload,
} from "../../src/platform/runtime-package/index.js";
import { captureWindowsRuntimePackage } from "../../src/platform/windows/runtime-package/index.js";
import { publishWindowsRuntimePayload } from "../../src/platform/windows/runtime-package/materialization.js";
import {
  bindPublication,
  inspectWindowsStoredPayload,
  settlePublication,
} from "../../src/platform/windows/runtime-package/publication.js";

// Synthetic drive-rooted runtime root, exercised with Windows path semantics
// on every host through an injected in-memory private-state session.
const PARENT = "C:\\fixture";
const RUNTIME = `${PARENT}\\runtime`;
const PAYLOADS = `${RUNTIME}\\payloads`;
const MANIFEST = "release-manifest.json";
const UUID = "0f8fad5b-d9cb-469f-a165-70867728950e";
const OTHER_UUID = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
const NATIVE = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const FLUSHES = new Set(["state-flush-file", "state-flush"]);
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

let nextIno = 1n;
const fileNode = (bytes, dacl = "sealed") => ({
  kind: "file",
  bytes: Buffer.from(bytes),
  ino: nextIno++,
  links: 1n,
  mtime: 1n,
  ctime: 1n,
  dacl,
});
const directoryNode = (dacl = "sealed") => ({
  kind: "directory",
  children: new Map(),
  ino: nextIno++,
  mtime: 1n,
  ctime: 1n,
  dacl,
});
const touch = (node) => {
  node.mtime++;
  node.ctime++;
};

function node(root, path) {
  return path
    .split("/")
    .filter(Boolean)
    .reduce((parent, name) => parent.children.get(name), root);
}

// A runtime root holding a reference and the exact sealed sibling it names.
// `layout` adjusts the tree before any session opens.
function payloadFixture({ contents: change, manifestBytes, layout } = {}) {
  const contents = new Map([
    ["bin/x.js", "#!/usr/bin/env node\n"],
    ["lib/a/b.js", "export const b = 1;\n"],
    ["lib/c.js", "export {};\n"],
  ]);
  change?.(contents);
  manifestBytes ??= Buffer.from(
    JSON.stringify({
      files: [...contents].map(([path, text]) => ({
        path,
        size: Buffer.byteLength(text),
      })),
    }),
  );
  const id = sha256(manifestBytes);
  const name = `.payload-${id}-${UUID}`;
  const tree = directoryNode();
  for (const [path, text] of contents) {
    const names = path.split("/");
    let parent = tree;
    for (const component of names.slice(0, -1)) {
      if (!parent.children.has(component))
        parent.children.set(component, directoryNode());
      parent = parent.children.get(component);
    }
    parent.children.set(names.at(-1), fileNode(text));
  }
  tree.children.set(MANIFEST, fileNode(manifestBytes));
  const payloads = directoryNode("private");
  payloads.children.set(id, fileNode(name, "private"));
  payloads.children.set(name, tree);
  const runtime = directoryNode("private");
  runtime.children.set("payloads", payloads);
  const parent = directoryNode("ancestor");
  parent.children.set("runtime", runtime);
  const fixture = {
    parent,
    payloads,
    tree,
    id,
    name,
    contents,
    manifestBytes,
    path: `${PAYLOADS}\\${name}`,
    reference: () => payloads.children.get(id),
  };
  layout?.(fixture);
  return fixture;
}

const declare = (bytes) =>
  JSON.parse(bytes.toString("utf8")).files.map(({ path, size }) => [
    path,
    { size },
  ]);

const stats = (entry) =>
  Object.freeze({
    dev: 1n,
    ino: entry.ino,
    mode: entry.kind === "directory" ? 16n : 32n,
    nlink: entry.links ?? 1n,
    size: BigInt(entry.bytes?.length ?? 0),
    birthtimeNs: 0n,
    mtimeNs: entry.mtime,
    ctimeNs: entry.ctime,
    isDirectory: () => entry.kind === "directory",
    isFile: () => entry.kind === "file",
    isReparsePoint: () => entry.kind === "reparse",
  });
const sameStats = (left, right) =>
  ["ino", "nlink", "size", "mtimeNs", "ctimeNs"].every(
    (field) => left[field] === right[field],
  );

// In-memory private-state session. Every request is logged with its Windows
// path before `before(entry)` may change the tree or throw. Held entries
// refuse `changed` once their name is rebound or a sealed DACL differs from
// its open. Sealed rereads compare bytes and observations in request order and
// attribute the first changed file. Close and retirement settle
// independently.
function stateSession(
  fixture,
  { before, closeError, verified = true, signal } = {},
) {
  const log = { requests: [], events: [], rechecks: [] };
  const paths = new Map();
  const reads = new Map();
  const sealedFiles = new WeakSet();
  const refusedFiles = new WeakMap();
  const accepting = () => {
    if (signal?.aborted || log.events.includes("close"))
      throw anchorError("closed");
  };
  function request(type, path, access) {
    accepting();
    const entry = { type, path, ...(access && { access }) };
    log.requests.push(entry);
    before?.(entry, fixture);
  }
  function anchor(entry, path, parent, name, sealed) {
    const digest = sha256(entry.dacl);
    const openedStats = stats(entry);
    const check = () => {
      if (
        (parent !== null && parent.children.get(name) !== entry) ||
        (sealed && sha256(entry.dacl) !== digest)
      )
        throw anchorError("changed");
    };
    const common = {
      async stat() {
        request("state-stat", path);
        check();
        return stats(entry);
      },
      async verifyState() {
        request("state-check", path);
        check();
        if (sealed && !sameStats(openedStats, stats(entry)))
          throw anchorError("changed");
      },
      async close() {
        request("release", path);
        reads.delete(held);
      },
    };
    const held =
      entry.kind === "file"
        ? Object.freeze({
            ...common,
            async read({ maxBytes, links }) {
              request("read", path);
              check();
              if (links === "single" && entry.links !== 1n)
                throw anchorError("links");
              // The native host refuses before returning any bytes.
              if (entry.bytes.length > maxBytes) throw anchorError("limit");
              const recorded = { entry, digest: sha256(entry.bytes) };
              recorded.stats = stats(entry);
              reads.set(held, recorded);
              return { bytes: Buffer.from(entry.bytes), stats: recorded.stats };
            },
            async stateRead(offset, count) {
              request("state-read", path);
              check();
              return Buffer.from(entry.bytes.subarray(offset, offset + count));
            },
            async stateSync() {
              request("state-flush-file", path);
              check();
            },
          })
        : Object.freeze({
            ...common,
            async list() {
              request("list", path);
              check();
              return {
                stats: stats(entry),
                entries: [...entry.children].map(([childName, child]) => ({
                  name: childName,
                  shortName: null,
                  admissible: true,
                  kind: child.kind,
                  ino: child.ino,
                })),
              };
            },
            async syncState() {
              request("state-flush", path);
              check();
            },
            async syncParents() {
              request("state-flush-parents", path);
              check();
            },
            async stateChain(length) {
              check();
              assert.equal(length, 3);
              return ["drive", "fixture", "runtime"];
            },
            async openState(childName, kind, { access = "read", root } = {}) {
              const childPath = `${path}\\${childName}`;
              request(root ? "state-root" : "state-open", childPath, access);
              check();
              const child = entry.children.get(childName);
              if (child === undefined) throw anchorError("missing");
              if (child.kind !== kind) throw anchorError("kind");
              const isSealed = access === "sealed";
              // The native host fails the whole session.
              if (sealed && !isSealed)
                throw new Error("Invalid state open access.");
              if (child.dacl !== (isSealed ? "sealed" : "private"))
                throw anchorError("denied");
              const opened = anchor(
                child,
                childPath,
                entry,
                childName,
                isSealed,
              );
              if (!isSealed) return opened;
              if (kind === "file") sealedFiles.add(opened);
              return Object.freeze({
                anchor: opened,
                stat: stats(child),
                daclDigest: sha256(child.dacl),
              });
            },
          });
    paths.set(held, path);
    return held;
  }
  const session = {
    async openDirectory(path) {
      request("open", path);
      assert.equal(path, PARENT);
      return anchor(fixture.parent, PARENT, null, null, false);
    },
    anchorPath(held) {
      const path = paths.get(held);
      if (path === undefined) throw new TypeError("Unknown anchor.");
      return path;
    },
    verificationFile: (cause) => refusedFiles.get(cause),
    async recheckReads(files) {
      assert.ok(files.length >= 1 && files.length <= 128);
      assert.ok(files.every((file) => sealedFiles.has(file)));
      log.rechecks.push(files.map((file) => paths.get(file)));
      request("state-reread", null);
      for (const file of files) {
        const recorded = reads.get(file);
        if (
          recorded === undefined ||
          sha256(recorded.entry.bytes) !== recorded.digest ||
          !sameStats(stats(recorded.entry), recorded.stats)
        ) {
          const cause = anchorError("changed");
          refusedFiles.set(cause, file);
          throw cause;
        }
      }
    },
    async close() {
      log.events.push("close");
      if (closeError) throw closeError;
    },
    retired: {
      then(resolve) {
        log.events.push("retired");
        resolve({ verified });
      },
    },
  };
  return { session, log };
}

function inspect(fixture, options = {}) {
  const { session, log } = stateSession(fixture, options);
  return {
    log,
    result: inspectWindowsStoredPayload(options.rootPath ?? fixture.path, {
      declare: options.declare ?? declare,
      expect: options.expect ?? (async () => {}),
      signal: options.signal,
      openSession: options.openSession ?? (async () => session),
    }),
  };
}

async function bound(fixture, options = {}) {
  const { session, log } = stateSession(fixture, options);
  const parent = await session.openDirectory(PARENT);
  const runtime = await parent.openState("runtime", "directory", {
    root: true,
  });
  const payloads = await runtime.openState("payloads", "directory");
  const binding = await bindPublication(session, payloads, fixture.id, {
    declare: options.declare ?? declare,
  });
  return { binding, log };
}

// A sanitized refusal carries exactly these fields and no cause.
function refusalMatch(reason, path, retirementVerified = null) {
  return (error) => {
    assert.equal(error.message, "Windows runtime package verification failed.");
    assert.deepEqual(
      { ...error },
      { code: "ERR_WINDOWS_RUNTIME_PACKAGE", reason, path, retirementVerified },
    );
    assert.ok(!Object.hasOwn(error, "cause"));
    return true;
  };
}
const member = (fixture, path) =>
  `${fixture.path}\\${path.replaceAll("/", "\\")}`;
const expectedFiles = (fixture) =>
  new Map(
    [...fixture.contents].map(([path, text]) => [path, Buffer.from(text)]),
  );

test("stored payload inspection binds the exact sealed tree read-only", async () => {
  const fixture = payloadFixture({
    contents: (contents) => {
      for (let index = 0; index < 130; index++)
        contents.set(`docs/${index}.md`, `# ${index}\n`);
    },
  });
  const { log, result } = inspect(fixture);
  assert.deepEqual(await result, {
    payloadId: fixture.id,
    manifestBytes: fixture.manifestBytes,
    files: expectedFiles(fixture),
    retirementVerified: true,
  });
  // No write-capable open, mutation or flush, and no state above the root.
  for (const { type, access } of log.requests) {
    assert.ok(!FLUSHES.has(type), type);
    assert.ok(access === undefined || ["read", "sealed"].includes(access));
  }
  const files = log.requests
    .filter(
      ({ type, path }) => type === "read" && path.startsWith(fixture.path),
    )
    .map(({ path }) => path);
  assert.equal(files[0], member(fixture, MANIFEST));
  assert.equal(files.length, fixture.contents.size + 1);
  assert.deepEqual(log.rechecks, [files.slice(0, 128), files.slice(128)]);
  assert.deepEqual(log.events, ["close", "retired"]);
});

test("stored payload refusals before a session settle without one", async () => {
  const fixture = payloadFixture();
  const valid = fixture.path.slice(PAYLOADS.length + 1);
  for (const rootPath of [
    "/fixture/runtime/payloads/" + valid,
    `\\\\?\\${fixture.path}`,
    `${RUNTIME}\\Payloads\\${valid}`,
    `${PAYLOADS}\\${valid.toUpperCase()}`,
    `${PAYLOADS}\\.payload-${fixture.id}`,
    `${PAYLOADS}\\.payload-${fixture.id}-${UUID.replace("-4", "-1")}`,
    `C:\\payloads\\${valid}`,
  ]) {
    const openSession = () => assert.fail("A session opened");
    await assert.rejects(
      inspect(fixture, { rootPath, openSession }).result,
      refusalMatch("path", null),
    );
  }
});

test("stored payload refusals name their reason and trusted path", async (t) => {
  const scenarios = {
    "private tree member": [
      { layout: (f) => (node(f.tree, "lib/a").dacl = "private") },
      "denied",
      "lib/a",
    ],
    "sealed reference": [
      { layout: (f) => (f.reference().dacl = "sealed") },
      "denied",
      null,
    ],
    "sealed payloads": [
      { layout: (f) => (f.payloads.dacl = "sealed") },
      "denied",
      null,
    ],
    "legacy configuration at the root": [
      {
        layout: (f) =>
          f.tree.children.set(".agent-runner.json", fileNode("{}")),
      },
      "undeclared",
      "",
    ],
    "undeclared entry": [
      { layout: (f) => node(f.tree, "lib").children.set("x", fileNode("")) },
      "undeclared",
      "lib",
    ],
    "missing member": [
      { layout: (f) => node(f.tree, "lib/a").children.delete("b.js") },
      "missing",
      "lib/a/b.js",
    ],
    "oversized declared file": [
      { layout: (f) => (node(f.tree, "lib/c.js").bytes = Buffer.alloc(99)) },
      "content",
      "lib/c.js",
    ],
    "hard-linked member": [
      { layout: (f) => (node(f.tree, "bin/x.js").links = 2n) },
      "links",
      "bin/x.js",
    ],
    "manifest digest that differs from the location": [
      {
        layout: (f) => {
          const manifest = node(f.tree, MANIFEST);
          manifest.bytes = Buffer.concat([manifest.bytes, Buffer.from(" ")]);
        },
      },
      "identity",
      MANIFEST,
    ],
    "reference naming another same-ID sibling": [
      {
        layout: (f) => {
          const other = `.payload-${f.id}-${OTHER_UUID}`;
          f.reference().bytes = Buffer.from(other);
          f.payloads.children.set(other, f.tree);
        },
      },
      "identity",
      null,
    ],
    "oversized reference": [
      { layout: (f) => (f.reference().bytes = Buffer.alloc(257, 0x61)) },
      "identity",
      null,
    ],
    "retiring member": [
      {
        before: (entry, f) => {
          if (entry.type === "state-open" && entry.path === member(f, "lib"))
            throw anchorError("retiring");
        },
      },
      "changed",
      "lib",
    ],
    "unverified retirement": [{ verified: false }, "retirement", null, false],
    "primary refusal with a rejecting close": [
      {
        layout: (f) => node(f.tree, "lib/a").children.delete("b.js"),
        closeError: anchorError("retirement"),
        verified: false,
      },
      "missing",
      "lib/a/b.js",
      false,
    ],
    "rejecting close after a complete inspection": [
      { closeError: anchorError("host") },
      "host",
      null,
      true,
    ],
  };
  for (const [name, [scenario, reason, path, retired = true]] of Object.entries(
    scenarios,
  ))
    await t.test(name, async () => {
      const { log, result } = inspect(
        payloadFixture({ layout: scenario.layout }),
        scenario,
      );
      await assert.rejects(result, refusalMatch(reason, path, retired));
      assert.deepEqual(log.events, ["close", "retired"]);
    });
});

test("an oversized manifest is refused before its declaration", async () => {
  const manifestBytes = Buffer.alloc(2 * 1024 * 1024 + 1, 0x20);
  const fixture = payloadFixture({ manifestBytes });
  const { result } = inspect(fixture, {
    declare: () => assert.fail("The oversized manifest was declared"),
  });
  await assert.rejects(result, refusalMatch("manifest", MANIFEST, true));
});

test("malformed declarations attribute sealed refusals to the manifest", async () => {
  const fixture = payloadFixture();
  for (const path of [
    "",
    "/private/module.js",
    "C:/private/module.js",
    "../x.js",
  ]) {
    const invalid = () => [[path, { size: 0 }]];
    const { result } = inspect(fixture, { declare: invalid });
    await assert.rejects(result, refusalMatch("unsupported", MANIFEST, true));
    await assert.rejects(
      bound(fixture, { declare: invalid }),
      refusalMatch("unsupported", MANIFEST),
    );
  }
});

test("rechecks refuse reference, DACL, membership and byte drift", async (t) => {
  const scenarios = {
    // Same bytes, but the rewrite changed its observation.
    "reference rewritten and restored": [
      { during: (f) => touch(f.reference()) },
      null,
    ],
    "DACL changed and restored": [
      {
        during: (f) => {
          const entry = node(f.tree, "lib/a");
          entry.dacl = "private";
          entry.dacl = "sealed";
          entry.ctime++;
        },
      },
      "lib/a",
    ],
    "entry added after capture": [
      {
        during: (f) => {
          const lib = node(f.tree, "lib");
          lib.children.set("late.js", fileNode("\n"));
          touch(lib);
        },
      },
      "lib",
    ],
    // Every observation is constant; only the reread sees the bytes.
    "byte drift": [
      {
        during: (f) => {
          node(f.tree, "lib/c.js").bytes[0] ^= 1;
          node(f.tree, "bin/x.js").bytes[0] ^= 1;
        },
      },
      "bin/x.js",
    ],
  };
  for (const [name, [{ during }, path]] of Object.entries(scenarios))
    await t.test(name, async () => {
      const fixture = payloadFixture();
      const { log, result } = inspect(fixture, {
        expect: async () => during(fixture),
      });
      await assert.rejects(result, refusalMatch("changed", path, true));
      if (name === "byte drift") assert.equal(log.rechecks.length, 1);
      else assert.deepEqual(log.rechecks, []);
    });

  await t.test("reference rewritten during the terminal reread", async () => {
    const fixture = payloadFixture();
    const { log, result } = inspect(fixture, {
      before: (entry, f) => {
        if (entry.type === "state-reread") touch(f.reference());
      },
    });
    await assert.rejects(result, refusalMatch("changed", null, true));
    assert.equal(log.rechecks.length, 1);
    // The first reference check passed before the reread.
    const reopened = log.requests.filter(
      ({ type, path }) =>
        type === "state-open" && path === `${PAYLOADS}\\${fixture.id}`,
    );
    assert.equal(reopened.length, 3);
  });
});

test("private-state refusals map to their outward reasons without a cause", async (t) => {
  const writer = (entry, f) =>
    entry.access === "write" && entry.path === `${PAYLOADS}\\${f.id}`;
  for (const [label, reason, outward, when] of [
    ["sharing writer", "sharing", "sharing", writer],
    [
      "file flush",
      "flush",
      "flush",
      (entry) => entry.type === "state-flush-file",
    ],
    [
      "payloads flush",
      "flush",
      "flush",
      (entry) => entry.type === "state-flush",
    ],
    ["retiring writer", "retiring", "changed", writer],
  ])
    await t.test(label, async () => {
      const { binding } = await bound(payloadFixture(), {
        before: (entry, f) => {
          if (when(entry, f)) throw anchorError(reason);
        },
      });
      await assert.rejects(
        settlePublication(binding, async () => {}),
        refusalMatch(outward, null),
      );
    });

  await t.test("a nested native cause leaves no trace", async () => {
    const spawned = Object.assign(new Error(`spawn ${NATIVE} ENOENT`), {
      code: "ENOENT",
      path: NATIVE,
      spawnargs: [NATIVE, "-NoProfile"],
    });
    const fixture = payloadFixture();
    const { result } = inspect(fixture, {
      before: (entry) => {
        if (entry.path === member(fixture, "lib/a"))
          throw anchorError("host", anchorError("protocol", spawned));
      },
    });
    const error = await result.then(assert.fail, (cause) => cause);
    refusalMatch("host", null, true)(error);
    for (const text of [
      JSON.stringify(error),
      format(error, { showHidden: true, depth: Infinity }),
    ])
      assert.ok(!text.includes(NATIVE) && !text.includes("ENOENT"), text);

    // Opener failures are sanitized too, while installed capture keeps its
    // cause and an abort reason stays identical.
    const opener = async () => {
      throw anchorError("host", spawned);
    };
    await assert.rejects(
      inspect(fixture, { openSession: opener }).result,
      refusalMatch("host", null),
    );
    const installed = await captureWindowsRuntimePackage("C:\\fixture", {
      declare,
      openSession: opener,
    }).then(assert.fail, (cause) => cause);
    assert.equal(installed.cause.cause, spawned);

    const reason = Object.freeze(anchorError("retirement", spawned));
    const controller = new AbortController();
    controller.abort(reason);
    await assert.rejects(
      inspect(fixture, {
        signal: controller.signal,
        openSession: async () => {
          throw reason;
        },
      }).result,
      (cause) => cause === reason,
    );
  });
});

test("settlement flushes the reference by identity and returns the bound path", async () => {
  const fixture = payloadFixture();
  const { binding, log } = await bound(fixture);
  const from = log.requests.length;
  assert.equal(await settlePublication(binding, async () => {}), fixture.path);
  const reference = `${PAYLOADS}\\${fixture.id}`;
  const steps = log.requests
    .slice(from)
    .map(({ type, path, access }) =>
      [type, path, access].filter(Boolean).join(" "),
    );
  assert.deepEqual(steps.slice(0, 7), [
    `state-open ${reference} write`,
    `state-stat ${reference}`,
    `state-read ${reference}`,
    `state-flush-file ${reference}`,
    `state-stat ${reference}`,
    `release ${reference}`,
    `state-flush ${PAYLOADS}`,
  ]);

  // A replaced reference is refused before any file flush.
  const replaced = payloadFixture();
  const second = await bound(replaced);
  replaced.payloads.children.set(
    replaced.id,
    fileNode(replaced.name, "private"),
  );
  const mark = second.log.requests.length;
  await assert.rejects(
    settlePublication(second.binding, async () => {}),
    refusalMatch("changed", null, null),
  );
  assert.ok(
    !second.log.requests.slice(mark).some(({ type }) => FLUSHES.has(type)),
  );
});

test("settlement baselines refuse only a mismatched settlement", async () => {
  const fixture = payloadFixture();
  const { binding, log } = await bound(fixture);
  const baseline = new Map(
    [...binding.members].map(([path, { stats: recorded, daclDigest }]) => [
      path,
      { stats: recorded, daclDigest },
    ]),
  );
  // Self-consistent: the tree itself is unchanged.
  const drifted = new Map(baseline);
  drifted.set("lib/a/b.js", {
    ...baseline.get("lib/a/b.js"),
    stats: { ...baseline.get("lib/a/b.js").stats, ctimeNs: 9n },
  });
  const from = log.requests.length;
  await assert.rejects(
    settlePublication(binding, () => assert.fail("expect ran"), {
      baseline: drifted,
    }),
    refusalMatch("changed", "lib/a/b.js", null),
  );
  const fewer = new Map(baseline);
  fewer.delete("lib/c.js");
  await assert.rejects(
    settlePublication(binding, () => assert.fail("expect ran"), {
      baseline: fewer,
    }),
    refusalMatch("changed", null, null),
  );
  assert.equal(log.requests.length, from);
  assert.equal(
    await settlePublication(binding, async () => {}, { baseline }),
    fixture.path,
  );
  assert.equal(await settlePublication(binding, async () => {}), fixture.path);
});

test("callbacks receive detached copies and never reach the capture", async (t) => {
  function backingStorage() {
    const seen = new Set();
    return (bytes) => {
      assert.ok(Buffer.isBuffer(bytes));
      assert.equal(bytes.byteOffset, 0);
      assert.equal(bytes.buffer.byteLength, bytes.length);
      assert.ok(!seen.has(bytes.buffer), "Backing storage was shared");
      seen.add(bytes.buffer);
      return new Uint8Array(bytes.buffer);
    };
  }
  function vandalize(capture, storage) {
    assert.deepEqual(Object.keys(capture).sort(), [
      "files",
      "manifestBytes",
      "payloadId",
    ]);
    assert.ok(capture.files instanceof Map);
    for (const value of Object.values(capture))
      assert.notEqual(typeof value, "function");
    for (const bytes of capture.files.values()) storage(bytes).fill(2);
    storage(capture.manifestBytes).fill(1);
    capture.files.set("bin/x.js", Buffer.from("replaced"));
    capture.files.set("extra.js", Buffer.from("added"));
    capture.files.delete("lib/c.js");
  }
  const declareAndVandalize = (storage) => (bytes) => {
    const declared = declare(bytes);
    storage(bytes).fill(0);
    return declared;
  };

  await t.test("inspection", async () => {
    const fixture = payloadFixture();
    const storage = backingStorage();
    const { result } = inspect(fixture, {
      declare: declareAndVandalize(storage),
      expect: (capture) => vandalize(capture, storage),
    });
    const inspected = await result;
    storage(inspected.manifestBytes);
    for (const bytes of inspected.files.values()) storage(bytes);
    assert.deepEqual(inspected.manifestBytes, fixture.manifestBytes);
    assert.deepEqual(inspected.files, expectedFiles(fixture));
  });

  await t.test("settlement", async () => {
    const fixture = payloadFixture();
    const storage = backingStorage();
    const { binding } = await bound(fixture, {
      declare: declareAndVandalize(storage),
    });
    storage(binding.capture.manifestBytes);
    for (const bytes of binding.capture.files.values()) storage(bytes);
    assert.equal(
      await settlePublication(binding, (capture) =>
        vandalize(capture, storage),
      ),
      fixture.path,
    );
    await settlePublication(binding, (capture) => {
      storage(capture.manifestBytes);
      for (const bytes of capture.files.values()) storage(bytes);
      assert.deepEqual(capture, {
        payloadId: fixture.id,
        manifestBytes: fixture.manifestBytes,
        files: expectedFiles(fixture),
      });
    });
  });
});

test("settlement sends no flush request before its expectation settles", async () => {
  const fixture = payloadFixture();
  const { binding, log } = await bound(fixture);
  const gate = Promise.withResolvers();
  const entered = Promise.withResolvers();
  const settled = settlePublication(binding, async () => {
    entered.resolve();
    await gate.promise;
  });
  await entered.promise;
  await new Promise((resolve) => setImmediate(resolve));
  const from = log.requests.length;
  assert.ok(
    !log.requests.some(
      ({ type, access }) => FLUSHES.has(type) || access === "write",
    ),
  );
  gate.resolve();
  await settled;
  assert.ok(log.requests.slice(from).some(({ type }) => FLUSHES.has(type)));

  // The caller's own rejection passes through unchanged.
  const own = new Error("expectation");
  await assert.rejects(
    settlePublication(binding, async () => {
      throw own;
    }),
    (error) => error === own,
  );
});

test("inspection keeps the first failure and rethrows its own rejections", async () => {
  const own = new Error("expectation");
  const fixture = payloadFixture();
  const { log, result } = inspect(fixture, {
    expect: async () => {
      throw own;
    },
    closeError: anchorError("host"),
  });
  await assert.rejects(result, (error) => error === own);
  assert.deepEqual(log.events, ["close", "retired"]);

  const reason = Object.freeze(anchorError("changed"));
  const controller = new AbortController();
  const aborted = inspect(payloadFixture(), {
    signal: controller.signal,
    before: (entry) => {
      if (entry.type === "list") {
        controller.abort(reason);
        throw reason;
      }
    },
  });
  await assert.rejects(aborted.result, (error) => error === reason);
  assert.deepEqual(aborted.log.events, ["close", "retired"]);

  const rereadController = new AbortController();
  const reread = inspect(payloadFixture(), {
    signal: rereadController.signal,
    before: (entry) => {
      if (entry.type === "state-reread") {
        rereadController.abort(reason);
        throw reason;
      }
    },
  });
  await assert.rejects(reread.result, (error) => error === reason);
  assert.deepEqual(reread.log.events, ["close", "retired"]);
});

test("the stored payload facade is null off Windows", () => {
  assert.equal(
    inspectStoredPayload,
    selectPlatformHost() === "windows" ? inspectWindowsStoredPayload : null,
  );
  assert.equal(
    publishRuntimePayload,
    selectPlatformHost() === "windows" ? publishWindowsRuntimePayload : null,
  );
});

function publish(fixture, options = {}) {
  const { session, log } = stateSession(fixture, options);
  return {
    log,
    result: publishWindowsRuntimePayload(
      { base: PARENT, path: RUNTIME },
      {
        id: fixture.id,
        manifestBytes: fixture.manifestBytes,
        files: expectedFiles(fixture),
      },
      { openSession: async () => session },
    ),
  };
}

test("publication resettles existing directories and the exact reference after a lost sync", async () => {
  const fixture = payloadFixture();
  const reference = fixture.reference();
  const first = publish(fixture, {
    before: ({ type, path }) => {
      if (type === "state-flush" && path === PAYLOADS)
        throw anchorError("flush");
    },
  });
  await assert.rejects(first.result, {
    code: "ERR_STATE_SYNC_UNCONFIRMED",
    path: null,
    retirementVerified: true,
  });
  const retry = publish(fixture);
  assert.equal(await retry.result, fixture.path);
  assert.equal(fixture.reference(), reference);
  assert.deepEqual(
    retry.log.requests
      .filter(({ type }) => type.startsWith("state-flush"))
      .map(({ type, path }) => [type, path]),
    [
      ["state-flush-parents", RUNTIME],
      ["state-flush", RUNTIME],
      ["state-flush-file", `${PAYLOADS}\\${fixture.id}`],
      ["state-flush", PAYLOADS],
    ],
  );
  assert.deepEqual(retry.log.events, ["close", "retired"]);
});

test("publication classifies lost root setup sync replies and preserves binding refusals", async () => {
  const fixture = payloadFixture();
  for (const [failureAt, reason, code, expectedReason] of [
    ["sync parents", "timeout", "ERR_STATE_SYNC_UNCONFIRMED", "flush"],
    ["create root", "host", "ERR_STATE_SYNC_UNCONFIRMED", "flush"],
    ["sync parents", "changed", "ERR_WINDOWS_RUNTIME_PACKAGE", "changed"],
  ]) {
    const calls = [];
    async function openSession() {
      return {
        async openDirectory(base) {
          assert.equal(base, PARENT);
          return {
            async prepareState(name, options) {
              assert.equal(name, "prepared");
              assert.deepEqual(options, { create: false });
              return {
                async openState(name, kind, { root, create }) {
                  assert.equal(name, "runtime");
                  assert.equal(kind, "directory");
                  assert.equal(root, true);
                  if (create) {
                    assert.equal(failureAt, "create root");
                    calls.push("create root");
                    throw anchorError(reason);
                  }
                  calls.push("root absent");
                  throw anchorError("missing");
                },
                async syncParents() {
                  calls.push("sync parents");
                  if (failureAt === "sync parents") throw anchorError(reason);
                },
              };
            },
          };
        },
        async close() {
          calls.push("close");
        },
        get retired() {
          calls.push("retire");
          return Promise.resolve({ verified: true });
        },
      };
    }
    await assert.rejects(
      publishWindowsRuntimePayload(
        { base: PARENT, path: `${PARENT}\\prepared\\runtime` },
        {
          id: fixture.id,
          manifestBytes: fixture.manifestBytes,
          files: expectedFiles(fixture),
        },
        { openSession },
      ),
      { code, reason: expectedReason, path: null, retirementVerified: true },
    );
    assert.deepEqual(calls, [
      "root absent",
      "sync parents",
      ...(failureAt === "create root" ? ["create root"] : []),
      "close",
      "retire",
    ]);
  }
});

test("the observed winner must match the exact expected bytes before any sync", async () => {
  const fixture = payloadFixture();
  node(fixture.tree, "lib/c.js").bytes[0] ^= 1;
  const { log, result } = publish(fixture);
  await assert.rejects(result, refusalMatch("content", "lib/c.js", true));
  assert.ok(log.requests.every(({ type }) => !type.startsWith("state-flush")));
});

test("an absent reference after sharing never authorizes fresh preparation", async () => {
  const fixture = payloadFixture();
  const { log, result } = publish(fixture, {
    before: ({ type, path }) => {
      if (type !== "state-open" || path !== `${PAYLOADS}\\${fixture.id}`)
        return;
      fixture.payloads.children.delete(fixture.id);
      if (log.requests.filter((entry) => entry.path === path).length === 1)
        throw anchorError("sharing");
    },
  });
  await assert.rejects(result, refusalMatch("changed", null, true));
  assert.ok(log.requests.every(({ type }) => !type.startsWith("state-flush")));
});
