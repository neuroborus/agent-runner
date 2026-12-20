import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import {
  anchorError,
  RECHECK_BATCH,
} from "../../src/platform/windows/filesystem-host.js";
import { captureWindowsRuntimePackage } from "../../src/platform/windows/runtime-package/index.js";
import { inspectInstalledRuntimePackage } from "../../src/runtime/index.js";

// Synthetic drive-rooted package root, exercised with Windows path semantics
// on every host through an injected in-memory anchor session.
const ROOT = "C:\\fixture\\package";
const MANIFEST = "release-manifest.json";
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

function packageContents() {
  const contents = new Map(
    Object.entries({
      "package.json": JSON.stringify({
        name: "@sample/runtime",
        version: "1.0.0",
        type: "module",
        engines: { node: ">=24 <25" },
        exports: "./src/index.js",
        bin: { "agent-run": "./bin/agent-run.js" },
        dependencies: { "sample-dependency": "1.0.0" },
      }),
      "bin/agent-run.js": "#!/usr/bin/env node\n",
      "src/index.js": "export {};\n",
      "docs/OPERATOR_GUIDE.md": "# Guide\n",
      "node_modules/sample-dependency/package.json": JSON.stringify({
        name: "sample-dependency",
        version: "1.0.0",
      }),
      "node_modules/sample-dependency/index.js": "export {};\n",
    }),
  );
  for (const name of [
    "index",
    "bootstrap",
    "admission",
    "contract",
    "files",
    "payload",
  ])
    contents.set(`src/runtime/${name}.js`, `// ${name}\n`);
  return contents;
}

let nextIno = 1n;
const fileNode = (bytes) => ({
  kind: "file",
  bytes: Buffer.from(bytes),
  ino: nextIno++,
  links: 1n,
  version: 0n,
});
const directoryNode = () => ({
  kind: "directory",
  children: new Map(),
  ino: nextIno++,
  version: 0n,
});

function node(root, path) {
  return path
    .split("/")
    .filter(Boolean)
    .reduce((parent, name) => parent.children.get(name), root);
}

// Builds a package whose manifest declares `contents`; `edit` adjusts the
// manifest and `layout` the on-disk tree before any session opens.
function packageFixture({ contents: change, edit, layout } = {}) {
  const contents = packageContents();
  change?.(contents);
  const manifest = {
    schemaVersion: 1,
    name: "@sample/runtime",
    version: "1.0.0",
    lockSha256: "a".repeat(64),
    dependencies: [
      {
        path: "node_modules/sample-dependency",
        name: "sample-dependency",
        version: "1.0.0",
        integrity: null,
      },
    ],
    files: [...contents].map(([path, text]) => ({
      path,
      mode: path === "bin/agent-run.js" ? 0o755 : 0o644,
      size: Buffer.byteLength(text),
      sha256: sha256(text),
    })),
  };
  edit?.(manifest);
  const manifestBytes = Buffer.from(JSON.stringify(manifest));
  const root = directoryNode();
  for (const [path, text] of contents) {
    const names = path.split("/");
    let parent = root;
    for (const name of names.slice(0, -1)) {
      if (!parent.children.has(name))
        parent.children.set(name, directoryNode());
      parent = parent.children.get(name);
    }
    parent.children.set(names.at(-1), fileNode(text));
  }
  root.children.set(MANIFEST, fileNode(manifestBytes));
  layout?.(root);
  return { root, manifest, manifestBytes };
}

const stats = (entry) =>
  Object.freeze({
    dev: 1n,
    ino: entry.ino,
    mode: entry.kind === "directory" ? 16n : 32n,
    nlink: entry.links ?? 1n,
    size: BigInt(entry.bytes?.length ?? 0),
    birthtimeNs: 0n,
    mtimeNs: entry.version,
    ctimeNs: entry.version,
    isDirectory: () => entry.kind === "directory",
    isFile: () => entry.kind === "file",
    isReparsePoint: () => entry.kind === "reparse",
  });

// In-memory anchor-client session. `faults` maps a manifest-relative path to
// an anchor refusal, or a function that throws, for `open`, `read` or `list`,
// or `rebind` to report a different file ID from open and stat. Open attempts
// are logged before any kind check, and `onOpen` runs inside a successful
// open. Like the native host after an abort, every new request then refuses
// `closed`. Read rechecks run in request order and refuse at the first file
// whose stats differ from its read. Close and retirement settle
// independently, and `onClose` runs inside a successful close.
function memorySession(
  root,
  {
    faults = {},
    listingLimit = 100_000,
    verify,
    closeError,
    onClose,
    onOpen,
    verified = true,
    signal,
  } = {},
) {
  const log = { opened: [], reads: [], stats: [], rechecks: [], events: [] };
  const anchors = new Map();
  const refusedFiles = new WeakMap();
  const opened = new WeakMap();
  const reads = new WeakMap();
  const fields = (value) =>
    JSON.stringify(value, (_, field) =>
      typeof field === "bigint" ? String(field) : field,
    );
  const accepting = () => {
    if (signal?.aborted) throw anchorError("closed");
  };
  const fault = (path, operation) => {
    accepting();
    const value = faults[path]?.[operation];
    if (typeof value === "function") value();
    if (value) throw anchorError(value);
  };
  function anchor(entry, path) {
    const observe = () =>
      faults[path]?.rebind
        ? { ...stats(entry), ino: entry.ino + 1000n }
        : stats(entry);
    const stat = async () => {
      accepting();
      log.stats.push(path);
      return observe();
    };
    const held =
      entry.kind === "file"
        ? {
            stat,
            async read({ maxBytes, links }) {
              log.reads.push(path);
              fault(path, "read");
              if (links === "single" && entry.links !== 1n)
                throw anchorError("links");
              // The native host refuses before returning any bytes.
              if (entry.bytes.length > maxBytes) throw anchorError("limit");
              const recorded = stats(entry);
              reads.set(held, { path, entry, stats: recorded });
              return { bytes: Buffer.from(entry.bytes), stats: recorded };
            },
          }
        : {
            stat,
            async list() {
              fault(path, "list");
              const entries = [...entry.children].map(([name, child]) => ({
                name,
                shortName: null,
                admissible: true,
                kind: child.kind,
                ino: child.ino,
              }));
              if (entries.length > listingLimit) throw anchorError("limit");
              return { stats: stats(entry), entries };
            },
            openDirectory: (name) => child(entry, path, name, "directory"),
            openFile: (name) => child(entry, path, name, "file"),
          };
    anchors.set(path, held);
    opened.set(held, observe());
    return held;
  }
  async function child(parent, path, name, kind) {
    const childPath = path ? `${path}/${name}` : name;
    accepting();
    log.opened.push(childPath);
    const entry = parent.children.get(name);
    if (entry === undefined) throw anchorError("missing");
    if (entry.kind === "reparse") throw anchorError("reparse-point");
    if (entry.kind !== kind) throw anchorError("kind");
    fault(childPath, "open");
    const held = anchor(entry, childPath);
    onOpen?.(childPath);
    return held;
  }
  const session = {
    async openDirectory(path) {
      assert.equal(path, ROOT);
      fault("", "open");
      return anchor(root, "");
    },
    async verify() {
      accepting();
      await verify?.({ root, anchors, refusedFiles });
    },
    verificationFile: (cause) => refusedFiles.get(cause),
    openedStats: (anchor) => opened.get(anchor),
    async recheckReads(files) {
      accepting();
      const records = files.map((file) => reads.get(file));
      log.rechecks.push(records.map(({ path }) => path));
      for (const [index, record] of records.entries())
        if (fields(stats(record.entry)) !== fields(record.stats)) {
          const cause = anchorError("changed");
          refusedFiles.set(cause, files[index]);
          throw cause;
        }
    },
    async close() {
      log.events.push("close");
      if (closeError) throw closeError;
      onClose?.();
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
  const { session, log } = memorySession(fixture.root, options);
  const opener = options.openSession ?? (async () => session);
  return {
    log,
    result: inspectInstalledRuntimePackage(options.root ?? ROOT, {
      signal: options.signal,
      capturePackage: (path, capture) =>
        captureWindowsRuntimePackage(path, {
          ...capture,
          openSession: opener,
        }),
    }),
  };
}

const refusal = (reason, path, retirementVerified) => ({
  name: "RuntimePayloadError",
  code: "ERR_RUNTIME_PAYLOAD",
  message: "Installed runtime package verification failed.",
  reason,
  path,
  retirementVerified,
});

test("an exact Windows runtime package verifies through held anchors", async () => {
  // Enough held files for one full recheck batch and a trailing partial one.
  const fixture = packageFixture({
    contents: (contents) => {
      for (let index = 0; index < RECHECK_BATCH; index++)
        contents.set(`docs/notes/${index}.md`, `# ${index}\n`);
    },
    layout: (root) => root.children.set(".agent-runner.json", directoryNode()),
  });
  const { log, result } = inspect(fixture);
  const inspected = await result;
  assert.deepEqual(inspected, {
    payloadId: sha256(fixture.manifestBytes),
    manifest: fixture.manifest,
    metadata: JSON.parse(packageContents().get("package.json")),
    retirementVerified: true,
  });
  assert.equal(log.reads.filter((path) => path === MANIFEST).length, 1);
  assert.equal(log.reads.length, fixture.manifest.files.length + 1);
  // Files bind through their open observation and recheck in held order.
  assert.deepEqual(
    log.stats.filter((path) => log.reads.includes(path)),
    [],
  );
  assert.ok(log.reads.length > RECHECK_BATCH + 1);
  assert.deepEqual(log.rechecks, [
    log.reads.slice(0, RECHECK_BATCH),
    log.reads.slice(RECHECK_BATCH),
  ]);
  assert.ok(!log.opened.includes(".agent-runner.json"));
  assert.deepEqual(log.events, ["close", "retired"]);
});

test("Windows package refusals before a session settle without one", async () => {
  for (const root of [
    "/fixture/package",
    "\\\\?\\C:\\fixture\\package",
    "C:\\fixture\\.\\package",
  ]) {
    const openSession = () => assert.fail("A session opened");
    await assert.rejects(
      captureWindowsRuntimePackage(root, { declare: () => {}, openSession }),
      {
        code: "ERR_WINDOWS_RUNTIME_PACKAGE",
        reason: "path",
        path: null,
        retirementVerified: null,
      },
    );
    await assert.rejects(
      inspect(packageFixture(), { root, openSession }).result,
      refusal("path", null, null),
    );
  }

  const reason = Object.freeze(new Error("stopped"));
  for (const openSession of [
    async ({ signal }) => signal.throwIfAborted(),
    async ({ signal }) => {
      throw signal.reason;
    },
  ]) {
    const controller = new AbortController();
    controller.abort(reason);
    const { log, result } = inspect(packageFixture(), {
      signal: controller.signal,
      openSession,
    });
    await assert.rejects(result, (error) => error === reason);
    assert.deepEqual(log.events, []);
  }

  for (const [cause, expected] of [
    ["retirement", refusal("retirement", null, false)],
    ["host", refusal("host", null, null)],
  ])
    await assert.rejects(
      inspect(packageFixture(), {
        openSession: async () => {
          throw anchorError(cause);
        },
      }).result,
      expected,
    );
});

test("Windows package refusals name their reason and trusted path", async (t) => {
  const conflict = (path) => (manifest) =>
    manifest.files.push({ ...manifest.files[0], path });
  const replace = (path, entry) => (root) => {
    const names = path.split("/");
    node(root, names.slice(0, -1).join("/")).children.set(names.at(-1), entry);
  };
  const remove = (path) => (root) => {
    const names = path.split("/");
    node(root, names.slice(0, -1).join("/")).children.delete(names.at(-1));
  };
  const injectChanged = (path) => (session) => {
    const cause = anchorError("changed");
    if (path) session.refusedFiles.set(cause, session.anchors.get(path));
    throw cause;
  };
  const oversized = Buffer.alloc(2 * 1024 * 1024 + 1, 0x20);
  const scenarios = {
    "root open": [
      { options: { faults: { "": { open: "denied" } } } },
      "denied",
      "",
    ],
    "missing manifest": [{ layout: remove(MANIFEST) }, "missing", MANIFEST],
    "reparse manifest": [
      { layout: replace(MANIFEST, { kind: "reparse", ino: 900n }) },
      "reparse-point",
      MANIFEST,
    ],
    "directory manifest": [
      { layout: replace(MANIFEST, directoryNode()) },
      "kind",
      MANIFEST,
    ],
    "invalid manifest": [
      { layout: replace(MANIFEST, fileNode("{}")) },
      "manifest",
      MANIFEST,
    ],
    "oversized manifest": [
      { layout: replace(MANIFEST, fileNode(oversized)) },
      "manifest",
      MANIFEST,
    ],
    "case-fold collision": [
      { edit: conflict("SRC/index.js") },
      "unsupported",
      "SRC/index.js",
    ],
    "reserved root collision": [
      { edit: conflict("Release-Manifest.json") },
      "unsupported",
      "Release-Manifest.json",
    ],
    "file and directory conflict": [
      { edit: conflict("docs") },
      "unsupported",
      "docs",
    ],
    "invalid component": [
      { edit: conflict("src/aux.js") },
      "unsupported",
      "src/aux.js",
    ],
    "listing bound": [
      {
        contents: (contents) => contents.set("src/runtime/extra.js", "\n"),
        options: { listingLimit: 6 },
      },
      "unsupported",
      "src/runtime",
    ],
    "reparse directory": [
      { layout: replace("node_modules", { kind: "reparse", ino: 901n }) },
      "reparse-point",
      "node_modules",
    ],
    "kind mismatch": [
      { layout: replace("docs/OPERATOR_GUIDE.md", directoryNode()) },
      "kind",
      "docs/OPERATOR_GUIDE.md",
    ],
    "undeclared entry": [
      { layout: replace("src/extra.js", fileNode("\n")) },
      "undeclared",
      "src",
    ],
    "listed refusal before an unlisted sibling": [
      {
        layout: (root) => {
          root.children.delete("package.json");
          root.children.set("docs", { kind: "reparse", ino: 902n });
        },
      },
      "reparse-point",
      "docs",
    ],
    "unlisted child": [
      { layout: remove("docs/OPERATOR_GUIDE.md") },
      "missing",
      "docs/OPERATOR_GUIDE.md",
    ],
    "digest mismatch": [
      { layout: (root) => (node(root, "src/index.js").bytes[0] ^= 1) },
      "content",
      "src/index.js",
    ],
    "oversized declared file": [
      { layout: replace("src/index.js", fileNode("export {};\n\n")) },
      "content",
      "src/index.js",
    ],
    "file ID mismatch": [
      { options: { faults: { "src/index.js": { rebind: true } } } },
      "changed",
      "src/index.js",
    ],
    "hard link": [
      { layout: (root) => (node(root, "src/index.js").links = 2n) },
      "links",
      "src/index.js",
    ],
    "alternate stream": [
      { options: { faults: { "src/index.js": { read: "streams" } } } },
      "streams",
      "src/index.js",
    ],
    "verification drift": [
      { options: { verify: injectChanged("src/index.js") } },
      "changed",
      "src/index.js",
    ],
    "unattributed sweep": [
      { options: { verify: injectChanged(null) } },
      "changed",
      null,
    ],
    "sibling inserted during verification": [
      {
        options: {
          verify: ({ root }) => {
            const src = node(root, "src");
            src.children.set("late.js", fileNode("\n"));
            src.version++;
          },
        },
      },
      "changed",
      "src",
    ],
    "edit after verification": [
      {
        options: { verify: ({ root }) => node(root, "src/index.js").version++ },
      },
      "changed",
      "src/index.js",
    ],
    "two edits after verification": [
      {
        options: {
          verify: ({ root }) => {
            node(root, "docs/OPERATOR_GUIDE.md").version++;
            node(root, "src/index.js").version++;
          },
        },
      },
      "changed",
      "src/index.js",
    ],
    "malformed metadata": [
      { contents: (contents) => contents.set("package.json", "{") },
      "metadata",
      "package.json",
    ],
    "missing dependency": [
      {
        contents: (contents) =>
          contents.set(
            "node_modules/sample-dependency/package.json",
            JSON.stringify({
              name: "sample-dependency",
              version: "1.0.0",
              dependencies: { "absent-dependency": "1.0.0" },
            }),
          ),
      },
      "metadata",
      "node_modules/sample-dependency/package.json",
    ],
    "unreferenced dependency": [
      {
        contents: (contents) =>
          contents.set(
            "node_modules/orphan/package.json",
            JSON.stringify({ name: "orphan", version: "1.0.0" }),
          ),
        edit: (manifest) =>
          manifest.dependencies.push({
            path: "node_modules/orphan",
            name: "orphan",
            version: "1.0.0",
            integrity: null,
          }),
      },
      "metadata",
      "node_modules/orphan/package.json",
    ],
    "unverified retirement": [
      { options: { verified: false } },
      "retirement",
      null,
      false,
    ],
    "primary refusal with a rejecting close": [
      {
        layout: remove(MANIFEST),
        options: { closeError: anchorError("retirement"), verified: false },
      },
      "missing",
      MANIFEST,
      false,
    ],
    "rejecting close after a complete walk": [
      { options: { closeError: anchorError("host") } },
      "host",
      null,
      true,
    ],
  };
  const beforeManifestOpen = new Set([
    "reparse manifest",
    "directory manifest",
  ]);
  const beforeDeclaredOpen = new Set([
    "case-fold collision",
    "reserved root collision",
    "file and directory conflict",
    "invalid component",
  ]);
  for (const [name, [scenario, reason, path, retired = true]] of Object.entries(
    scenarios,
  ))
    await t.test(name, async () => {
      const { log, result } = inspect(
        packageFixture(scenario),
        scenario.options,
      );
      await assert.rejects(result, refusal(reason, path, retired));
      // A parser message can quote untrusted bytes.
      if (name === "malformed metadata")
        await result.catch((error) => assert.equal(error.cause, undefined));
      assert.deepEqual(log.events, ["close", "retired"]);
      if (beforeManifestOpen.has(name)) assert.deepEqual(log.opened, []);
      if (beforeDeclaredOpen.has(name))
        assert.deepEqual(log.opened, [MANIFEST]);
      if (name === "file ID mismatch")
        assert.ok(!log.reads.includes("src/index.js"));
    });
});

test("cancellation after handoff rethrows its exact reason after retirement", async (t) => {
  const reasons = {
    plain: new Error("stopped"),
    "anchor-coded": anchorError("changed"),
    "package-coded": Object.assign(new Error("stopped"), {
      code: "ERR_WINDOWS_RUNTIME_PACKAGE",
      reason: "changed",
    }),
    "not-a-number": NaN,
    // Any inspection of this reason, including `instanceof`, throws.
    trapping: new Proxy(
      {},
      {
        get: () => assert.fail("The abort reason was inspected"),
        getPrototypeOf: () => assert.fail("The abort reason was inspected"),
      },
    ),
  };
  for (const [kind, value] of Object.entries(reasons))
    for (const site of ["read", "verify"])
      await t.test(`${kind} reason during ${site}`, async () => {
        const reason = Object.freeze(value);
        const controller = new AbortController();
        const stop = () => {
          controller.abort(reason);
          throw controller.signal.reason;
        };
        const { log, result } = inspect(packageFixture(), {
          signal: controller.signal,
          ...(site === "read"
            ? { faults: { "src/index.js": { read: stop } } }
            : { verify: stop }),
        });
        // Wrapped so neither the harness nor promise resolution inspects it.
        const settled = await result.then(
          () => ({ fulfilled: true }),
          (error) => ({ error }),
        );
        assert.ok(Object.is(settled.error, reason));
        assert.deepEqual(log.events, ["close", "retired"]);
      });
});

test("cancellation during a rebound open rethrows its reason before binding", async () => {
  const reason = Object.freeze(new Error("stopped"));
  const controller = new AbortController();
  const { log, result } = inspect(packageFixture(), {
    signal: controller.signal,
    faults: { "src/index.js": { rebind: true } },
    onOpen: (path) => {
      if (path === "src/index.js") controller.abort(reason);
    },
  });
  await assert.rejects(result, (error) => error === reason);
  assert.ok(log.opened.includes("src/index.js"));
  assert.ok(!log.reads.includes("src/index.js"));
  assert.deepEqual(log.events, ["close", "retired"]);
});

test("cancellation observed by no pending request still rethrows its reason", async (t) => {
  for (const boundary of [
    "before the first request",
    "after the terminal recheck",
  ])
    await t.test(boundary, async () => {
      const reason = Object.freeze(new Error("stopped"));
      const controller = new AbortController();
      const abort = () => controller.abort(reason);
      const fixture = packageFixture();
      const { session, log } = memorySession(fixture.root, {
        signal: controller.signal,
        ...(boundary === "after the terminal recheck" && { onClose: abort }),
      });
      const result = inspectInstalledRuntimePackage(ROOT, {
        signal: controller.signal,
        capturePackage: (path, capture) =>
          captureWindowsRuntimePackage(path, {
            ...capture,
            openSession: async () => {
              if (boundary === "before the first request") abort();
              return session;
            },
          }),
      });
      await assert.rejects(result, (error) => error === reason);
      assert.deepEqual(log.events, ["close", "retired"]);
    });
});

test("an unclassifiable walk rejection still closes and retires the session", async () => {
  // Field reads pass through unattributed; `instanceof` throws.
  const opaque = new Proxy(
    {},
    {
      getPrototypeOf: () => {
        throw new Error("inspected");
      },
    },
  );
  const { log, result } = inspect(packageFixture(), {
    faults: {
      "src/index.js": {
        read: () => {
          throw opaque;
        },
      },
    },
  });
  const settled = await result.then(
    () => ({ fulfilled: true }),
    () => ({ rejected: true }),
  );
  assert.deepEqual(settled, { rejected: true });
  assert.deepEqual(log.events, ["close", "retired"]);
});
