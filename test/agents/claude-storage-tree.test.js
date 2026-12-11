import assert from "node:assert/strict";
import {
  chmodSync,
  constants,
  lstatSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
} from "node:fs";
import { open } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  mountDevice,
  readMountId,
  storageMounts,
  storageViewsOverlap,
} from "../../src/agents/claude/storage-mounts.js";
import {
  assertClaudeStorageDisjoint,
  checkClaudeStorageRemoval,
  removeClaudeStorageContents,
} from "../../src/agents/claude/storage-tree.js";
import { mountRow } from "../support/claude-storage-evidence.js";
import { claudeCustodyFixture } from "./claude-custody-fixture.js";

function row(id, root, point, device = "8:1") {
  return `${id} 1 ${device} ${root} ${point} rw - ext4 none rw\n`;
}

function nestedMount(mountId, path) {
  return mountRow(BigInt(mountId) + 1n, "/", path, "8:1");
}

function identity(path) {
  const { dev, ino } = lstatSync(path, { bigint: true });
  return { path, device: String(dev), inode: String(ino) };
}

function fixture(t) {
  const tree = claudeCustodyFixture(t);
  tree.directory("storage");
  const root = join(tree.path, "storage");
  // The actual descriptor ID and device identify one synthetic mount view.
  const topology = row(tree.mountId, "/", "/", mountDevice(tree.dev));
  return {
    ...tree,
    root,
    owned: identity(root),
    topology,
    options: { readTopology: () => topology },
  };
}

const cleanupError = { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" };
const preparationError = { code: "ERR_AGENT_ENVIRONMENT_PREPARATION" };
const linuxOnly = { skip: process.platform !== "linux" };

function refusesBeforeReading(owned, forbidden, options) {
  let directoryReads = 0;
  assert.throws(
    () =>
      removeClaudeStorageContents(owned, forbidden, {
        ...options,
        readDirectory() {
          directoryReads += 1;
          throw new Error("Unexpected fixture enumeration.");
        },
      }),
    cleanupError,
  );
  assert.equal(directoryReads, 0);
}

test("maps ancestor and descendant bind views using the descriptor mount", () => {
  const mounts = storageMounts(
    row(1, "/", "/") +
      row(2, "/tree", "/outer") +
      row(3, "/tree/private/child", "/inner") +
      row(4, "/elsewhere", "/inner") +
      row(5, "/tree", "/separate", "8:2") +
      row(6, "/tree/private/child", "/protected/nested"),
  );
  const views = (mountId, path, tail = [], device = "8:1") =>
    mounts.backingViews({ path, mountId, device, tail });
  const storage = views("1", "/tree/private");
  assert.ok(storageViewsOverlap(storage, views("2", "/outer")));
  assert.ok(storageViewsOverlap(storage, views("3", "/inner", ["missing"])));
  assert.ok(!storageViewsOverlap(storage, views("4", "/inner")));
  assert.ok(!storageViewsOverlap(storage, views("5", "/separate", [], "8:2")));
  assert.ok(!storageViewsOverlap(storage, views("1", "/tree/private-other")));
  assert.ok(storageViewsOverlap(storage, views("1", "/protected")));
  assert.throws(() => views("1", "/protected", ["nested", "missing"]));
});

test("decodes mount paths and rejects ambiguous or mismatched mount evidence", () => {
  const root = row(1, "/", "/");
  const bind = row(2, String.raw`/tree\040name`, String.raw`/view\134name`);
  const namespace = "3 1 0:4 net:[123] /namespace rw - nsfs nsfs rw\n";
  const mounts = storageMounts(root + bind + namespace);
  const descriptor = { path: "/view\\name", mountId: "2", device: "8:1" };
  assert.deepEqual(mounts.backingViews(descriptor), [
    { device: "8:1", root: "/tree name" },
  ]);
  for (const drift of [
    { device: "8:2" },
    { mountId: "4" },
    { path: "/view/other" },
  ])
    assert.throws(() => mounts.backingViews({ ...descriptor, ...drift }));
  assert.throws(() => storageMounts(root + root));
  assert.throws(() => storageMounts(row(2, String.raw`/view\015name`, "/")));
  assert.throws(() =>
    mounts.backingViews({ path: "/namespace", mountId: "3", device: "0:4" }),
  );
});

test(
  "checks missing tails through a resolved ancestor and refuses dangling links",
  linuxOnly,
  (t) => {
    const tree = fixture(t);
    const { path, root, owned, options } = tree;
    const alias = join(path, "alias");
    tree.symlink("alias", root);
    const marker = join(root, "marker");
    tree.file("storage/marker", "fixture");
    const protectedPaths = [join(alias, "future", "file")];
    assert.throws(
      () => assertClaudeStorageDisjoint(root, protectedPaths, options),
      preparationError,
    );
    refusesBeforeReading(owned, protectedPaths, options);
    assert.equal(readFileSync(marker, "utf8"), "fixture");
    assert.doesNotThrow(() =>
      assertClaudeStorageDisjoint(
        join(root, "future"),
        [join(path, "other")],
        options,
      ),
    );
    const dangling = join(path, "dangling");
    tree.symlink("dangling", join(path, "missing"));
    assert.throws(
      () =>
        assertClaudeStorageDisjoint(root, [join(dangling, "future")], options),
      preparationError,
    );
  },
);

test(
  "refuses a resolved pathname that decodes to a different existing entry",
  linuxOnly,
  (t) => {
    const tree = fixture(t);
    const rawName = Buffer.from([0xff]);
    const rawPath = Buffer.concat([Buffer.from(`${tree.path}/`), rawName]);
    const decodedName = rawName.toString("utf8");
    const decodedPath = join(tree.path, decodedName);
    tree.directory(rawName);
    tree.directory(decodedName);
    tree.symlink("alias", rawPath);
    const alias = join(tree.path, "alias");
    assert.notEqual(identity(rawPath).inode, identity(decodedPath).inode);
    assert.doesNotThrow(() =>
      assertClaudeStorageDisjoint(tree.root, [decodedPath], tree.options),
    );
    assert.throws(
      () => assertClaudeStorageDisjoint(tree.root, [alias], tree.options),
      preparationError,
    );
    refusesBeforeReading(tree.owned, [alias], tree.options);
  },
);

test(
  "rejects replaced allocation roots and nested mount evidence before removal",
  linuxOnly,
  (t) => {
    const tree = fixture(t);
    const { path, root, mountId, owned, topology, options } = tree;
    const marker = join(root, "file");
    tree.file("storage/file", "fixture");
    tree.directory("storage/directory");
    for (const entry of ["file", "directory"]) {
      const mounted = topology + nestedMount(mountId, join(root, entry));
      refusesBeforeReading(owned, [], { readTopology: () => mounted });
      assert.equal(readFileSync(marker, "utf8"), "fixture");
      assert.ok(lstatSync(join(root, "directory")).isDirectory());
    }
    tree.directory("replacement");
    tree.file("replacement/file", "replacement");
    const original = join(path, "original");
    const replacement = join(path, "replacement");
    renameSync(root, original);
    try {
      renameSync(replacement, root);
      try {
        refusesBeforeReading(owned, [], options);
        assert.equal(readFileSync(marker, "utf8"), "replacement");
        assert.equal(readFileSync(join(original, "file"), "utf8"), "fixture");
      } finally {
        renameSync(root, replacement);
      }
    } finally {
      renameSync(original, root);
    }
  },
);

test(
  "mount drift interrupts removal before touching the next entry",
  linuxOnly,
  (t) => {
    const tree = fixture(t);
    const { path, root, owned, mountId, topology } = tree;
    for (const name of ["first", "second"]) tree.file(`storage/${name}`, name);
    const changed = topology + nestedMount(mountId, join(path, "new-view"));
    assert.throws(
      () =>
        removeClaudeStorageContents(owned, [], {
          readTopology() {
            return readdirSync(root).length === 2 ? topology : changed;
          },
        }),
      cleanupError,
    );
    assert.equal(readdirSync(root).length, 1);
  },
);

test("removes a pinned tree without following its links", linuxOnly, (t) => {
  const tree = fixture(t);
  const { path, root, owned, options } = tree;
  const outside = join(path, "excluded");
  tree.file("excluded", "keep");
  tree.directory("storage/nested");
  tree.file("storage/nested/file", "remove");
  tree.symlink("storage/nested/link", outside);
  tree.symlink("storage/dangling", join(path, "missing"));
  const enumerated = [];
  removeClaudeStorageContents(owned, [outside], {
    ...options,
    readDirectory(...args) {
      const entries = readdirSync(...args);
      enumerated.push(...entries.map((name) => name.toString()));
      return entries;
    },
  });
  assert.ok(enumerated.includes("nested"));
  assert.deepEqual(readdirSync(root), []);
  assert.equal(readFileSync(outside, "utf8"), "keep");
});

const NO_MOUNT = "pos:\t0\nflags:\t010000000\n";

function mounted(id) {
  return `${NO_MOUNT}mnt_id:\t${id}\n`;
}

function namespaceRow(id, point, device) {
  return mountRow(id, "net:[123]", point, device, "nsfs");
}

// Every descriptor names synthetic mount 7 unless a case overrides its path.
async function removalFixture(t) {
  const tree = claudeCustodyFixture(t);
  for (const name of ["storage", "storage/child", "protected", "other"])
    tree.directory(name);
  const parent = join(tree.path, "storage");
  const handle = await open(parent, constants.O_RDONLY | constants.O_DIRECTORY);
  t.after(() => handle.close());
  const device = mountDevice(tree.dev);
  // A synthetic device that cannot equal the fixture's own.
  const [major, minor] = device.split(":");
  const otherDevice = `${major}:${Number(minor) + 1}`;
  const paths = {
    parent,
    child: join(parent, "child"),
    protected: join(tree.path, "protected"),
    other: join(tree.path, "other"),
  };
  const root = row(7, "/", "/", device);
  function check(
    forbidden,
    { topology = root, fdinfo = {}, binding = {}, owned = {} } = {},
  ) {
    let reads = 0;
    return checkClaudeStorageRemoval(
      { ...identity(paths.child), ...owned },
      forbidden,
      {
        parent: { handle, ...identity(parent), ...binding },
        readTopology:
          typeof topology === "function" ? topology : () => topology,
        readDescriptorInfo(fd) {
          const info = fdinfo[readlinkSync(`/proc/self/fd/${fd}`)];
          if (typeof info === "function") return info((reads += 1));
          return info ?? mounted(7);
        },
      },
    );
  }
  return { ...paths, tree, handle, device, otherDevice, root, check };
}

function unreadable() {
  throw new Error("Fixture evidence is unavailable.");
}

function refuses(operation) {
  assert.throws(operation, cleanupError);
}

test(
  "classifies removal evidence as proved or unavailable per binding",
  linuxOnly,
  async (t) => {
    const f = await removalFixture(t);
    const both = [
      [f.protected, f.other],
      [f.other, f.protected],
    ];
    assert.equal(f.check(both[0]), "proved");
    assert.equal(f.check(both[0], { topology: unreadable }), "unavailable");
    for (const forbidden of both) {
      for (const options of [
        {
          topology: f.root + row(8, "/", "/", f.otherDevice),
          fdinfo: { [f.other]: mounted(8) },
        },
        { fdinfo: { [f.other]: NO_MOUNT } },
      ])
        assert.equal(f.check(forbidden, options), "unavailable");
    }
    for (const parent of [unreadable, () => NO_MOUNT])
      assert.equal(
        f.check(both[0], { fdinfo: { [f.parent]: parent } }),
        "unavailable",
      );
    assert.ok(lstatSync(f.child).isDirectory());
  },
);

test(
  "proves a mounted exclusion only through its effective descriptor row",
  linuxOnly,
  async (t) => {
    const f = await removalFixture(t);
    const topology = f.root + mountRow(9, "/elsewhere", f.other, f.device);
    // The descriptor names the disjoint exact-path row.
    assert.equal(
      f.check([f.other], { topology, fdinfo: { [f.other]: mounted(9) } }),
      "proved",
    );
    // A disjoint exact-path row alone does not bind the descriptor, nor
    // does an ancestor row on the same device.
    for (const info of [NO_MOUNT, mounted(10), mounted(7)])
      assert.equal(
        f.check([f.other], { topology, fdinfo: { [f.other]: info } }),
        "unavailable",
      );
    // Any overlapping or opaque exact-path view refuses in either class.
    const covering = f.root + mountRow(9, f.parent, f.other, f.device);
    for (const info of [mounted(9), NO_MOUNT])
      refuses(() =>
        f.check([f.other], {
          topology: covering,
          fdinfo: { [f.other]: info },
        }),
      );
    refuses(() =>
      f.check([f.other], {
        topology: f.root + namespaceRow(9, f.other, f.otherDevice),
        fdinfo: { [f.other]: NO_MOUNT },
      }),
    );
    // An ancestor descriptor view that cannot prove the binding is still
    // compared: here it maps the exclusion inside the allocation.
    const ancestor = mountRow(13, f.child, f.tree.path, f.device);
    refuses(() =>
      f.check([f.other], {
        topology: topology + ancestor,
        fdinfo: { [f.other]: mounted(13) },
      }),
    );
  },
);

test(
  "refuses contradictions that need no mount table or descriptor row",
  linuxOnly,
  async (t) => {
    const f = await removalFixture(t);
    refuses(() => f.check([join(f.child, "nested")], { topology: unreadable }));
    refuses(() =>
      f.check([], { topology: unreadable, fdinfo: { [f.child]: mounted(8) } }),
    );
    for (const info of [
      `${mounted(7)}mnt_id:\t7\n`,
      `${NO_MOUNT}mnt_id:\t07\n`,
    ])
      refuses(() =>
        f.check([f.protected], { fdinfo: { [f.protected]: info } }),
      );
    const other = await open(f.other, constants.O_RDONLY);
    try {
      refuses(() =>
        checkClaudeStorageRemoval(identity(f.child), [], {
          parent: { handle: other, ...identity(f.parent) },
          readTopology: () => f.root,
          readDescriptorInfo: () => mounted(7),
        }),
      );
    } finally {
      await other.close();
    }
    refuses(() => f.check([], { binding: { inode: "1" } }));
    refuses(() => f.check([], { owned: { inode: "1" } }));
    // The parent's private mode is rechecked on the second pass.
    for (const after of [() => f.root, unreadable])
      try {
        refuses(() =>
          f.check([], {
            topology() {
              chmodSync(f.parent, 0o755);
              return after();
            },
          }),
        );
      } finally {
        chmodSync(f.parent, 0o700);
      }
    assert.ok(lstatSync(f.child).isDirectory());
  },
);

test(
  "refuses known mount contradictions beside unavailable bindings",
  linuxOnly,
  async (t) => {
    const f = await removalFixture(t);
    const unavailable = { [f.other]: NO_MOUNT };
    // The protected path is a bind view of the allocation.
    const bind = f.root + mountRow(11, f.child, f.protected, f.device);
    for (const forbidden of [
      [f.other, f.protected],
      [f.protected, f.other],
    ])
      refuses(() =>
        f.check(forbidden, {
          topology: bind,
          fdinfo: { ...unavailable, [f.protected]: mounted(11) },
        }),
      );
    for (const [forbidden, topology, fdinfo] of [
      [
        [f.other],
        mountRow(12, f.child, join(f.other, "nested"), f.device),
        unavailable,
      ],
      [
        [],
        mountRow(12, "/elsewhere", f.child, f.device),
        { [f.child]: NO_MOUNT },
      ],
      [
        [join(f.other, "missing", "file")],
        mountRow(12, "/elsewhere", join(f.other, "missing"), f.device),
        unavailable,
      ],
      [[], mountRow(12, "/elsewhere", join(f.child, "nested"), f.device), {}],
    ])
      refuses(() =>
        f.check(forbidden, { topology: f.root + topology, fdinfo }),
      );
    for (const topology of [
      f.root + f.root,
      `${f.root}malformed\n`,
      `7 1 ${f.device} net:[123] / rw - nsfs nsfs rw\n`,
      row(7, "/", "/elsewhere", f.device),
    ])
      refuses(() => f.check([f.protected], { topology }));
  },
);

test(
  "refuses removal evidence that changes on reread",
  linuxOnly,
  async (t) => {
    const f = await removalFixture(t);
    let tableReads = 0;
    refuses(() =>
      f.check([f.protected], {
        topology: () => ((tableReads += 1) === 1 ? f.root : unreadable()),
      }),
    );
    for (const [first, second] of [
      [mounted(7), NO_MOUNT],
      [NO_MOUNT, mounted(7)],
    ])
      refuses(() =>
        f.check([f.protected], {
          fdinfo: {
            [f.protected]: (read) => (read === 1 ? first : second),
          },
        }),
      );
  },
);

test(
  "existing mount evidence exports still refuse unavailable evidence",
  linuxOnly,
  (t) => {
    const tree = fixture(t);
    assert.throws(() => readMountId(-1));
    assert.throws(
      () =>
        assertClaudeStorageDisjoint(tree.root, [], {
          readTopology: unreadable,
        }),
      preparationError,
    );
    refusesBeforeReading(tree.owned, [], { readTopology: unreadable });
  },
);
