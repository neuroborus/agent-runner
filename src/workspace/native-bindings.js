import { basename, dirname, join } from "node:path";

import { workspaceInspection } from "../platform/index.js";
import {
  assertSafe,
  assertStable,
  identity,
  observation,
  same,
  WorkspaceSafetyError,
} from "./paths.js";
import { markSnapshotRace, SNAPSHOT_RACE_CODE } from "./snapshot-race.js";

async function nativeObservation(path, guard, action, changes = ["changed"]) {
  try {
    return await action();
  } catch (cause) {
    if (
      cause?.code !== "ERR_WINDOWS_FILESYSTEM_ANCHOR" ||
      !changes.includes(cause.reason)
    )
      throw cause;
    throw markSnapshotRace(
      new WorkspaceSafetyError(
        "Native workspace bindings changed during inspection.",
        { code: SNAPSHOT_RACE_CODE },
      ),
      guard,
      [path],
    );
  }
}

function kind(stat) {
  return stat.isDirectory() ? "directory" : stat.isFile() ? "file" : "reparse";
}

export async function withNativeBindings(openSession, signal, action) {
  // Lexical admission can refuse without starting a native session.
  let session;
  let bindingChecks;
  const host = async () => (session ??= await openSession({ signal }));
  const held = new Map();
  const missing = new Map();
  const queries = new Map();
  const listings = new Map();
  const opaque = new Map();

  async function drive(path) {
    if (!held.has(path)) {
      const anchor = await (await host()).openDirectory(path);
      const stat = await nativeObservation(path, "directory-open", () =>
        anchor.stat(),
      );
      held.set(path, { path, anchor, stat });
    }
    return held.get(path);
  }

  async function child(
    parent,
    name,
    {
      entry,
      directoryOnly = false,
      fileOnly = false,
      guard = "directory-open",
    } = {},
  ) {
    const path = join(parent.path, name);
    const excluded = opaque.get(parent.path);
    if (excluded) {
      const match = await query(parent, name, guard);
      assertSafe(
        !excluded.some(
          (leaf) =>
            name === leaf.name ||
            (match !== null &&
              (leaf.name === match.name || leaf.ino === match.ino)),
        ),
        "Workspace declarations cannot access excluded trees through aliases.",
      );
      assertStable(
        entry === undefined ||
          (entry?.ino === match?.ino && entry?.name === match?.name),
        "A native workspace entry changed after selection.",
        guard,
        [path],
      );
      entry = match;
    } else if (entry !== undefined) {
      bindingChecks?.name(path, entry, guard);
    }
    assertSafe(
      entry === undefined || entry === null || entry.name === name,
      "Workspace paths cannot traverse alternate names.",
    );
    const previous = held.get(path);
    const stat =
      previous?.stat ??
      (await nativeObservation(path, guard, () =>
        parent.anchor.metadata(name),
      ));
    const replayed = bindingChecks?.stat(path, stat, guard);
    assertStable(
      (stat === null || !missing.has(path)) &&
        (entry === undefined ||
          (entry === null
            ? stat === null
            : stat &&
              stat.dev === parent.stat.dev &&
              stat.ino === entry.ino &&
              kind(stat) === entry.kind)),
      "A native workspace entry changed after selection.",
      guard,
      [path],
    );
    if (stat === null) {
      missing.set(path, { parent, name, guard });
      return null;
    }
    assertSafe(
      stat.dev === parent.stat.dev && !stat.isReparsePoint(),
      "Workspace paths cannot contain reparse points or cross volumes.",
    );
    assertSafe(
      !directoryOnly || stat.isDirectory(),
      "Workspace ancestors must be real directories.",
    );
    assertSafe(
      !fileOnly || stat.isFile(),
      "File-only inspection paths cannot be directories.",
    );
    if (previous) return previous;

    const changes = ["changed", "missing", "kind", "reparse-point"];
    if (entry !== undefined || replayed) changes.push("alias", "volume");
    const anchor = await nativeObservation(
      path,
      guard,
      () =>
        stat.isDirectory()
          ? parent.anchor.openDirectory(name)
          : parent.anchor.openFile(name),
      changes,
    );
    const selected = await nativeObservation(path, guard, () => anchor.stat());
    assertStable(
      same(identity(stat), identity(selected)) &&
        stat.nlink === selected.nlink &&
        (!stat.isFile() || same(observation(stat), observation(selected))),
      "A native workspace entry changed while being opened.",
      guard,
      [path],
    );
    const node = { path, anchor, stat: selected };
    held.set(path, node);
    return node;
  }

  // A confined caller checks its exact prefix before walking the suffix.
  async function bind(
    path,
    {
      missing: allowMissing = false,
      fileOnly = () => false,
      beforeChild,
      guard,
    } = {},
  ) {
    const { root, components } = workspaceInspection.paths.parts(path);
    const ancestors = [];
    let node = await drive(root);
    bindingChecks?.stat(root, node.stat, guard ?? "directory-open");
    assertSafe(
      !fileOnly(root),
      "File-only inspection paths cannot be directories.",
    );
    for (const [index, name] of components.entries()) {
      ancestors.push({ path: node.path, ...identity(node.stat) });
      const next = join(node.path, name);
      const entry = await beforeChild?.(node, name);
      node = await child(node, name, {
        entry,
        directoryOnly: index !== components.length - 1,
        fileOnly: fileOnly(next),
        guard,
      });
      if (node === null) {
        assertSafe(allowMissing, "A declared workspace path is missing.");
        break;
      }
    }
    return {
      node,
      binding: {
        path,
        exists: node !== null,
        kind: node ? kind(node.stat) : "missing",
        ancestors,
        identity: node ? identity(node.stat) : null,
      },
    };
  }

  async function query(parent, name, bindingGuard) {
    const path = join(parent.path, name);
    if (!queries.has(path)) {
      const { entry } = await nativeObservation(
        parent.path,
        "control-directory",
        () => parent.anchor.queryName(name),
      );
      bindingChecks?.probe(path, entry, parent.path);
      queries.set(path, { parent, name, entry });
    }
    const { entry } = queries.get(path);
    if (bindingGuard !== undefined)
      bindingChecks?.name(path, entry, bindingGuard);
    return entry;
  }

  function exclude(parent, name, entry) {
    const leaves = opaque.get(parent.path) ?? [];
    leaves.push({ name, ino: entry?.ino });
    opaque.set(parent.path, leaves);
  }

  async function compareControlName(name, control) {
    return (await host()).compareControlName(name, control);
  }

  async function list(node, project) {
    const { entries } = await nativeObservation(
      node.path,
      "control-directory",
      () => node.anchor.list(),
    );
    const value = project(entries);
    const previous = listings.get(node.path);
    assertStable(
      previous === undefined || same(previous.value, value),
      "Workspace directories changed during control discovery.",
      "control-directory",
      [node.path],
    );
    listings.set(node.path, { node, value, project });
    return { entries, value };
  }

  async function readText(node, maxBytes, guard) {
    assertSafe(
      node.stat.isFile() && node.stat.nlink === 1n,
      "Input must be a single-link regular file.",
    );
    assertSafe(
      node.stat.size <= BigInt(maxBytes),
      "Workspace file exceeds its read limit.",
    );
    const { bytes, stats } = await nativeObservation(
      node.path,
      guard,
      () =>
        node.anchor.read({ maxBytes: Number(node.stat.size), links: "single" }),
      ["changed", "limit", "links"],
    );
    assertStable(
      same(observation(node.stat), observation(stats)),
      "Workspace file changed during reading.",
      guard,
      [node.path],
    );
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      bytes,
    );
  }

  async function verify(checkpoint = async () => {}) {
    for (const [path, { parent, name, guard }] of missing) {
      await checkpoint("verify");
      const stat = await nativeObservation(path, guard, () =>
        parent.anchor.metadata(name),
      );
      assertStable(
        stat === null,
        "A missing workspace entry appeared.",
        guard,
        [path],
      );
    }
    for (const { node, value, project } of listings.values()) {
      await checkpoint("verify");
      const { entries } = await nativeObservation(
        node.path,
        "control-directory",
        () => node.anchor.list(),
      );
      assertStable(
        same(project(entries), value),
        "Workspace directories changed during control discovery.",
        "control-directory",
        [node.path],
      );
    }
    for (const { parent, name, entry: before } of queries.values()) {
      await checkpoint("verify");
      const { entry } = await nativeObservation(
        parent.path,
        "control-directory",
        () => parent.anchor.queryName(name),
      );
      assertStable(
        same(entry, before),
        "Workspace routing names changed during inspection.",
        "control-directory",
        [parent.path],
      );
    }
    for (const { path, anchor, stat } of held.values()) {
      await checkpoint("verify");
      const guard = stat.isDirectory() ? "directory-open" : "capture-binding";
      const current = await nativeObservation(path, guard, () => anchor.stat());
      assertStable(
        same(identity(current), identity(stat)) && current.nlink === stat.nlink,
        "Workspace held bindings changed during inspection.",
        guard,
        [path],
      );
    }
    await checkpoint("verify");
    await nativeObservation(undefined, undefined, () => session?.verify());
  }

  function setBindingChecks(checks) {
    bindingChecks = checks;
  }

  try {
    return await action({
      bind,
      setBindingChecks,
      child,
      compareControlName,
      exclude,
      query,
      list,
      readText,
      verify,
    });
  } finally {
    await session?.close();
  }
}

export async function observeFileIsolation(native, path) {
  const parentPath = dirname(path);
  const { node } = await native.bind(parentPath);
  assertSafe(
    node.stat.isDirectory(),
    "Workspace ancestors must be real directories.",
  );
  const name = basename(path);
  const selected = await native.query(node, name);
  assertSafe(
    selected === null || selected.name === name,
    "File isolation paths cannot use alternate names.",
  );
  const probe = () =>
    nativeObservation(path, "capture-file", () => node.anchor.metadata(name));
  const before = await probe();
  assertStable(
    selected === null
      ? before === null
      : before !== null &&
          before.ino === selected.ino &&
          before.dev === node.stat.dev &&
          kind(before) === selected.kind,
    "File isolation evidence changed during selection.",
    "capture-file",
    [path],
  );
  const after = await probe();
  assertStable(
    same(before && observation(before), after && observation(after)),
    "File isolation evidence changed during inspection.",
    "capture-file",
    [path],
  );
  await native.verify();
  return after !== null && (!after.isFile() || after.nlink !== 1n);
}
