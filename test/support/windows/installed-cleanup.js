import assert from "node:assert/strict";
import { win32 } from "node:path";

import { openWindowsFilesystem } from "../../../src/platform/windows/filesystem.js";
import { queryEntryBinding } from "../../../src/platform/windows/query-file-binding.js";
import { removeQueryScratch } from "../../../src/platform/windows/query-scratch.js";
import { runFixtureAclScript } from "./fixture-acls.js";

const MAX_ENTRIES = 100_000;
const REMOVE_BATCH = 128;

async function withFixtureInventory(path, signal, inspect) {
  const session = await openWindowsFilesystem({ signal });
  const entries = [];
  async function collect(anchor, path, kind, listedId) {
    signal.throwIfAborted();
    assert.ok(
      entries.length < MAX_ENTRIES,
      "Fixture inventory limit exceeded.",
    );
    const stat = await anchor.stat();
    assert.ok(
      listedId === undefined || listedId === stat.ino,
      "Fixture listing changed.",
    );
    assert.ok(
      kind === "directory" || stat.nlink === 1n,
      "Fixture file has an alias.",
    );
    entries.push({ path, kind, stat });
    if (kind !== "directory") return;
    const { entries: children } = await anchor.list();
    for (const { name, kind, ino, admissible } of children) {
      assert.ok(
        admissible && (kind === "directory" || kind === "file"),
        "Fixture contains an unsupported member.",
      );
      const child =
        kind === "directory"
          ? await anchor.openDirectory(name)
          : await anchor.openFile(name);
      const childPath = win32.join(path, name);
      try {
        await collect(
          child,
          childPath,
          kind === "directory" ? kind : "data",
          ino,
        );
      } finally {
        await child.close();
      }
    }
  }
  try {
    const root = await session.openDirectory(path);
    await collect(root, session.anchorPath(root), "directory");
    await session.verify();
    return await inspect(entries, session);
  } finally {
    await session.close();
    assert.equal((await session.retired).verified, true);
  }
}

export function captureInstalledFixture(root, signal) {
  return withFixtureInventory(root, signal, (entries) => entries);
}

async function bindRestoreParents(session, root, inventory, targets) {
  const inside = new Map([[root, inventory.get(root)]]);
  for (const target of targets) {
    for (let child = target.path; ;) {
      const parent = win32.dirname(child);
      if (inside.has(parent)) break;
      const binding = inventory.get(parent);
      assert.equal(
        binding?.kind,
        "directory",
        "Fixture restore parent is missing.",
      );
      inside.set(parent, binding);
      child = parent;
    }
  }
  const ancestors = [];
  for (let child = root; ;) {
    const parent = win32.dirname(child);
    if (parent === child) break;
    const anchor = await session.openDirectory(parent);
    try {
      ancestors.push(
        queryEntryBinding({
          path: session.anchorPath(anchor),
          kind: "directory",
          stat: await anchor.stat(),
        }),
      );
    } finally {
      await anchor.close();
    }
    child = parent;
  }
  return [
    ...ancestors.reverse(),
    ...[...inside.values()].sort((a, b) => a.path.length - b.path.length),
  ];
}

export async function removeInstalledFixture(path, expected, sealed) {
  assert.ok(
    expected?.length > 0 && sealed?.length > 0,
    "Fixture custody is missing.",
  );
  const budget = 180_000;
  const deadline = performance.now() + budget;
  const signal = AbortSignal.timeout(budget);
  const options = { ignoreReadOnly: true };
  await withFixtureInventory(path, signal, async (current, session) => {
    const bindings = current.map(queryEntryBinding);
    const byPath = new Map(
      bindings.map((entry) => [win32.toNamespacedPath(entry.path), entry]),
    );
    const recorded = new Map(
      expected
        .map(queryEntryBinding)
        .map((entry) => [win32.toNamespacedPath(entry.path), entry]),
    );
    assert.deepEqual(
      byPath,
      recorded,
      "Fixture membership or identity changed.",
    );
    const restore = sealed.map((target) => {
      const bound = byPath.get(target.path);
      assert.ok(bound, "Sealed fixture member is missing.");
      assert.deepEqual(target, {
        path: target.path,
        directory: bound.kind === "directory",
        volume: bound.volume,
        fileId: bound.fileId,
        creationTime: bound.creationTime,
      });
      return bound;
    });
    const parents = await bindRestoreParents(
      session,
      current[0].path,
      new Map(bindings.map((entry) => [entry.path, entry])),
      restore,
    );
    signal.throwIfAborted();
    const restoreTimeout = Math.min(
      120_000,
      Math.floor(deadline - performance.now()),
    );
    assert.ok(
      restoreTimeout > 0,
      "Fixture cleanup deadline expired before restoration.",
    );
    // The helper acquires its own parent chain before changing any ACL.
    // Inventory host cancellation cannot release those handles.
    assert.equal(
      await runFixtureAclScript(
        "restore-entry",
        restore,
        restoreTimeout,
        parents,
      ),
      0,
    );
    signal.throwIfAborted();
    // Keep the root held while removing descendants. Each batch removes in
    // reverse order through verified native handles. A late new child leaves
    // its directory nonempty and cannot be swept by cleanup.
    for (let end = expected.length; end > 1;) {
      const start = Math.max(1, end - REMOVE_BATCH);
      signal.throwIfAborted();
      await removeQueryScratch(expected.slice(start, end), options);
      end = start;
    }
  });
  signal.throwIfAborted();
  await removeQueryScratch(expected.slice(0, 1), options);
}
