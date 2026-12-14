import assert from "node:assert/strict";
import {
  chmodSync,
  constants,
  lstatSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { open } from "node:fs/promises";
import { hostname } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  CLAUDE_STORAGE_IDENTITY,
  reconcileClaudeStorageAbsence,
} from "../../src/agents/claude/index.js";
import {
  mountDevice,
  readDescriptorInfo,
  readMountId,
  storageMounts,
  storageViewsOverlap,
} from "../../src/agents/claude/storage-mounts.js";
import {
  assertClaudeStorageDisjoint,
  checkClaudeStorageRemoval,
  removeClaudeStorageContents,
} from "../../src/agents/claude/storage-tree.js";
import { createWorkspaceService } from "../../src/workspace/index.js";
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

const allocationBoot = "11111111-1111-4111-8111-111111111111";
const recoveryBoot = "22222222-2222-4222-8222-222222222222";

function absenceFixture(t) {
  const tree = claudeCustodyFixture(t);
  for (const name of [
    "parent",
    "workspace",
    "metadata",
    "common",
    "other",
    "spare",
  ])
    tree.directory(name);
  tree.file("workspace/.git", "gitdir: ../metadata\n");
  tree.file("metadata/commondir", "../common\n");
  const temporaryParent = join(tree.path, "parent");
  const workspacePath = join(tree.path, "workspace");
  const rootName = `agent-runner-claude-${process.getuid()}`;
  const root = join(temporaryParent, rootName);
  const topology = mountRow(
    tree.mountId,
    "/",
    "/",
    mountDevice(tree.dev),
    "tmpfs",
  );
  const nested =
    topology + nestedMount(tree.mountId, join(workspacePath, "nested"));
  const workspace = createWorkspaceService();
  const query = {
    workspacePath,
    paths: [],
    stateRoot: join(tree.path, "state"),
  };
  async function controls(reacquisition) {
    const result = await workspace.inspectControls({ ...query, reacquisition });
    // The injected mount table models only fixture paths. Still exercise the
    // real route verifier, including every entry that discovery recorded.
    return {
      ...result,
      controlPaths: result.controlPaths.filter((path) =>
        path.startsWith(`${tree.path}/`),
      ),
    };
  }
  const observations = {
    samples: 0,
    replays: 0,
    reads: 0,
    verifies: [],
    commits: 0,
  };
  let liveTopology = topology;
  const options = {
    temporaryParent,
    readBootId: () => recoveryBoot,
    readTopology() {
      observations.reads++;
      return liveTopology;
    },
  };
  const request = {
    resource: {
      id: allocationBoot,
      commandIdentity: CLAUDE_STORAGE_IDENTITY,
      hostname: hostname(),
      phase: "allocated",
      root: { path: root, device: "1", inode: "2" },
      directory: { device: "1", inode: "3" },
      provenance: {
        bootId: allocationBoot,
        fileSystem: "tmpfs",
        attemptId: 3,
        turnStartRevision: 2,
      },
    },
    storageForbiddenPaths: [workspacePath],
    async sampleControls() {
      observations.samples++;
      const sample = await controls(null);
      observations.evidence = sample.evidence;
      return sample;
    },
    replayControls(reacquisition) {
      observations.replays++;
      assert.equal(reacquisition, observations.evidence);
      return controls(reacquisition);
    },
    verifyControlRoutes({ evidence }) {
      observations.verifies.push(observations.reads);
      assert.equal(evidence, observations.evidence);
      workspace.verifyControlRoutesSync({ evidence });
    },
    async commit(confirm) {
      observations.commits++;
      observations.confirmation = await confirm();
    },
  };

  function replace(name) {
    const path = join(tree.path, name);
    const previous = join(tree.path, "previous");
    const spare = join(tree.path, "spare");
    renameSync(path, previous);
    renameSync(spare, path);
    return () => {
      renameSync(path, spare);
      renameSync(previous, path);
    };
  }
  return {
    ...tree,
    nested,
    observations,
    options,
    replace,
    request,
    root,
    rootName,
    topology,
    workspacePath,
    addMount() {
      liveTopology = nested;
    },
    reconcile: () => reconcileClaudeStorageAbsence(request, options),
  };
}

test(
  "volatile storage absence confirms a stable route with two discoveries and two closing route checks",
  linuxOnly,
  async (t) => {
    const f = absenceFixture(t);
    const replay = f.request.replayControls;
    f.request.replayControls = async (evidence) => {
      const result = await replay(evidence);
      return {
        ...result,
        evidence: {
          ...result.evidence,
          entries: result.evidence.entries.toReversed(),
        },
      };
    };
    assert.equal(await f.reconcile(), "cleared");
    assert.deepEqual(
      { ...f.observations, evidence: undefined },
      {
        evidence: undefined,
        samples: 1,
        replays: 1,
        reads: 4,
        verifies: [3, 4],
        commits: 1,
        confirmation: "absent",
      },
    );
  },
);

test(
  "a present storage root bypasses topology and control discovery",
  linuxOnly,
  async (t) => {
    const f = absenceFixture(t);
    f.directory(`parent/${f.rootName}`);
    f.options.readTopology = () =>
      assert.fail("Presence must precede topology.");
    f.request.sampleControls = () =>
      assert.fail("Presence must precede controls.");
    assert.equal(await f.reconcile(), "present");
    assert.equal(f.observations.commits, 0);
  },
);

test(
  "volatile storage absence refuses missing proofs and drift at each closing boundary",
  linuxOnly,
  async (t) => {
    const cases = [
      [
        "same boot",
        0,
        (f) => {
          f.options.readBootId = () => allocationBoot;
        },
      ],
      [
        "unavailable boot",
        0,
        (f) => {
          f.options.readBootId = () => null;
        },
      ],
      [
        "no provenance",
        0,
        (f) => {
          delete f.request.resource.provenance;
        },
      ],
      [
        "non-tmpfs parent",
        0,
        (f) => {
          f.options.readTopology = () => f.topology.replace("tmpfs", "ext4");
        },
      ],
      [
        "unavailable parent row",
        0,
        (f) => {
          f.options.readTopology = () =>
            mountRow(
              BigInt(f.mountId) + 1n,
              "/",
              "/",
              mountDevice(f.dev),
              "tmpfs",
            );
        },
      ],
      [
        "unavailable exclusion binding",
        0,
        (f) => {
          f.options.readDescriptorInfo = (fd) =>
            readlinkSync(`/proc/self/fd/${fd}`) === f.workspacePath
              ? ""
              : readDescriptorInfo(fd);
        },
      ],
      [
        "unavailable missing-root binding",
        0,
        (f) => {
          let parentBindings = 0;
          f.options.readDescriptorInfo = (fd) =>
            readlinkSync(`/proc/self/fd/${fd}`) === f.options.temporaryParent &&
            ++parentBindings === 2
              ? ""
              : readDescriptorInfo(fd);
        },
      ],
      [
        "lexical overlap",
        0,
        (f) => {
          f.request.storageForbiddenPaths.push(f.root);
        },
      ],
      [
        "canonical overlap through a symlink",
        0,
        (f) => {
          f.symlink("parent-link", f.options.temporaryParent);
          f.request.storageForbiddenPaths.push(
            join(f.path, "parent-link", f.rootName),
          );
        },
      ],
      [
        "discovered control overlaps the root",
        0,
        (f) => {
          f.request.sampleControls = async () => ({
            controlPaths: [f.root],
            evidence: { entries: [] },
          });
        },
      ],
      [
        "final pair differs from sample",
        1,
        (f) => {
          f.options.readTopology = () =>
            ++f.observations.reads >= 2 ? f.nested : f.topology;
        },
      ],
      [
        "unequal topology pair",
        1,
        (f) => {
          f.options.readTopology = () =>
            ++f.observations.reads === 3 ? f.nested : f.topology;
        },
      ],
      [
        "nested mount arrives during replay",
        1,
        (f) => {
          afterReplay(f, f.addMount);
        },
      ],
      [
        "pointer rewritten during the final pair",
        1,
        (f) => {
          afterTopology(f, 3, () =>
            writeFileSync(join(f.workspacePath, ".git"), "gitdir: ../other\n"),
          );
        },
        [3],
      ],
      [
        "routing directory arrives during the final pair",
        1,
        (f) => {
          afterTopology(f, 3, () => {
            f.directory("metadata/new");
            f.directory("metadata/new/.git");
          });
        },
        [3],
      ],
      [
        "nested mount arrives during the first route recheck",
        1,
        (f) => {
          const verify = f.request.verifyControlRoutes;
          f.request.verifyControlRoutes = (request) => {
            verify(request);
            f.addMount();
          };
        },
        [3],
      ],
      [
        "pointer rewritten during the closing mount read",
        1,
        (f) => {
          afterTopology(f, 4, () =>
            writeFileSync(join(f.path, "metadata", "commondir"), "../other\n"),
          );
        },
        [3, 4],
      ],
      [
        "parent replaced during the closing mount read",
        1,
        (f) => {
          afterTopology(f, 4, () => (f.restore = f.replace("parent")));
        },
        [3, 4],
      ],
      [
        "added evidence key",
        1,
        (f) => {
          const replay = f.request.replayControls;
          f.request.replayControls = async (evidence) => {
            const sample = await replay(evidence);
            return {
              ...sample,
              evidence: {
                ...sample.evidence,
                entries: [
                  ...sample.evidence.entries,
                  ["probe:/extra", "missing"],
                ],
              },
            };
          };
        },
      ],
      [
        "exclusion binding replaced during replay",
        1,
        (f) => {
          f.request.storageForbiddenPaths.push(join(f.path, "other"));
          afterReplay(f, () => {
            f.restore = f.replace("other");
          });
        },
        [3],
      ],
      [
        "parent replaced during replay",
        1,
        (f) => {
          afterReplay(f, () => {
            f.restore = f.replace("parent");
          });
        },
        [3],
      ],
      [
        "storage arrives before final ENOENT",
        1,
        (f) => {
          const verify = f.request.verifyControlRoutes;
          f.request.verifyControlRoutes = (request) => {
            verify(request);
            if (f.observations.reads === 4) f.directory(`parent/${f.rootName}`);
          };
        },
        [3, 4],
      ],
    ];
    for (const [name, commits, change, verifies = []] of cases)
      await t.test(name, async (t) => {
        const f = absenceFixture(t);
        try {
          change(f);
          await assert.rejects(f.reconcile(), cleanupError);
          assert.equal(f.observations.commits, commits);
          assert.deepEqual(f.observations.verifies, verifies);
          assert.equal(f.observations.confirmation, undefined);
        } finally {
          f.restore?.();
        }
      });
  },
);

function afterReplay(f, change) {
  const replay = f.request.replayControls;
  f.request.replayControls = async (evidence) => {
    const result = await replay(evidence);
    change();
    return result;
  };
}

function afterTopology(f, count, change) {
  const read = f.options.readTopology;
  f.options.readTopology = () => {
    const topology = read();
    if (f.observations.reads === count) change();
    return topology;
  };
}
