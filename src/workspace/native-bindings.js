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

const NAME_QUERY_RULES = ["literal", "routing", "projected"];
const ASCII_NAME = /^[\x20-\x7e]+$/u;

function couldMatchControl(spelling, name) {
  if (spelling?.length !== name.length) return false;
  // An ASCII mismatch proves disjointness even if other positions contain
  // non-ASCII characters whose native case folding is unknown here.
  for (let index = 0; index < name.length; index++) {
    const character = spelling[index];
    if (
      character.charCodeAt(0) <= 0x7f &&
      character.toLowerCase() !== name[index]
    )
      return false;
  }
  return true;
}

function provesProjectedAbsence(inventory, name) {
  if (!ASCII_NAME.test(name)) return false;
  const folded = name.toLowerCase();
  for (const { name, shortName } of inventory.values())
    if (couldMatchControl(name, folded) || couldMatchControl(shortName, folded))
      return false;
  return true;
}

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

function fullObservation(stat) {
  return {
    ...observation(stat),
    kind: kind(stat),
    createdNs: String(stat.birthtimeNs),
  };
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
  const listedEntries = new WeakMap();
  const captureGuards = new Map();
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
      const proof = listedEntries.get(entry);
      if (
        proof?.parent === parent &&
        proof.exclusionCount === excluded.length
      ) {
        const current = await nativeObservation(parent.path, guard, () =>
          parent.anchor.stat(),
        );
        assertStable(
          same(proof.observation, fullObservation(current)),
          "Workspace directory changed after listing.",
          guard,
          [parent.path],
        );
        bindingChecks?.name(path, entry, guard);
      } else {
        const match = await query(parent, name, { bindingGuard: guard });
        await assertExclusions(parent, guard);
        assertStable(
          entry === undefined ||
            (entry?.ino === match?.ino && entry?.name === match?.name),
          "A native workspace entry changed after selection.",
          guard,
          [path],
        );
        entry = match;
      }
      assertSafe(
        !excluded.some(
          (leaf) =>
            leaf.terminal &&
            (name === leaf.name ||
              (entry !== null &&
                (leaf.name === entry.name || leaf.entry?.ino === entry.ino))),
        ),
        "Workspace declarations cannot access excluded trees through aliases.",
      );
    } else if (entry !== undefined) {
      bindingChecks?.name(path, entry, guard);
    } else if (bindingChecks?.selectName?.(path)) {
      entry = await query(parent, name, {
        routing: true,
        bindingGuard: guard,
      });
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
        ((!stat.isFile() && guard !== "capture-directory") ||
          same(fullObservation(stat), fullObservation(selected))),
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
      resolveNames = false,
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
      const entry = resolveNames
        ? await query(node, name, { routing: true })
        : await beforeChild?.(node, name);
      const selectedName = resolveNames ? (entry?.name ?? name) : name;
      const next = join(node.path, selectedName);
      node = await child(node, selectedName, {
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

  function assertProjectedName(parent, name, entry, inventory) {
    const listed = inventory.get(entry?.name ?? name);
    const exact = inventory.get(name);
    assertStable(
      entry === null
        ? provesProjectedAbsence(inventory, name)
        : listed?.ino === entry.ino &&
            listed.kind === entry.kind &&
            listed.shortName === entry.shortName &&
            (exact === undefined || exact === listed),
      "Workspace routing names changed after listing.",
      "control-directory",
      [parent.path],
    );
  }

  function assertSameName(parent, before, entry) {
    assertStable(
      same(before.entry, entry),
      "Workspace routing names changed during inspection.",
      "control-directory",
      [parent.path],
    );
  }

  async function query(
    parent,
    name,
    { bindingGuard, routing, inventory } = {},
  ) {
    const path = join(parent.path, name);
    const rule = inventory ? "projected" : routing ? "routing" : "literal";
    const key = `${rule}:${path}`;
    const previous = queries.get(key);
    let entry = previous?.entry;
    if (inventory || !previous) {
      ({ entry } = await observeName(parent, name, rule));
      if (inventory) assertProjectedName(parent, name, entry, inventory);
      for (const other of NAME_QUERY_RULES) {
        const earlier = queries.get(`${other}:${path}`);
        if (earlier) assertSameName(parent, earlier, entry);
      }
      bindingChecks?.probe?.(path, entry, parent.path);
      if (!previous) {
        const selected = { parent, name, entry, rule };
        queries.set(key, selected);
        if (inventory)
          listings
            .get(`control-directory:${parent.path}`)
            .probes.push(selected);
      }
    }
    if (bindingGuard !== undefined)
      bindingChecks?.name(path, entry, bindingGuard);
    return entry;
  }

  function observeName(parent, name, rule) {
    return rule === "routing"
      ? nativeObservation(parent.path, "control-directory", () =>
          parent.anchor.queryRoutingName(name),
        )
      : queryName(parent, name, "control-directory");
  }

  function queryName(parent, name, guard, listing) {
    return nativeObservation(parent.path, guard, () =>
      parent.anchor.queryName(name, listing),
    );
  }

  function exclude(parent, name, entry, terminal) {
    const leaves = opaque.get(parent.path) ?? [];
    leaves.push({ name, entry, terminal });
    opaque.set(parent.path, leaves);
  }

  async function assertExclusions(parent, guard, listing) {
    // A cached no-match cannot classify a later long-name listing.
    for (const { name, entry: before } of opaque.get(parent.path) ?? []) {
      const { entry } = await queryName(parent, name, guard, listing);
      assertStable(
        same(before, entry),
        "Workspace exclusion bindings changed before descent.",
        guard,
        [parent.path],
      );
    }
  }

  async function compareControlName(name, control) {
    return (await host()).compareControlName(name, control);
  }

  async function observeListing(node, guard) {
    const listing = await nativeObservation(node.path, guard, () =>
      node.anchor.list(),
    );
    const { entries, stats } = listing;
    const excluded = opaque.get(node.path);
    await assertExclusions(node, guard, listing);
    if (guard === "capture-directory")
      assertStable(
        same(fullObservation(stats), fullObservation(node.stat)),
        "Workspace directory metadata changed during snapshot.",
        guard,
        [node.path],
      );
    if (excluded) {
      const proof = {
        parent: node,
        exclusionCount: excluded.length,
        observation: fullObservation(stats),
      };
      for (const entry of entries) listedEntries.set(entry, proof);
    }
    return entries;
  }

  async function list(node, project, guard = "control-directory") {
    const entries = await observeListing(node, guard);
    const value = project(entries);
    const key = `${guard}:${node.path}`;
    const previous = listings.get(key);
    assertStable(
      previous === undefined || same(previous.value, value),
      "Workspace directories changed during listing.",
      guard,
      [node.path],
    );
    listings.set(key, {
      node,
      value,
      project,
      guard,
      probes: previous?.probes ?? [],
    });
    if (guard === "capture-directory") captureGuards.set(node.anchor, guard);
    return { entries, value };
  }

  function assertReadLimit(node, maxBytes) {
    assertSafe(
      node.stat.isFile() && node.stat.nlink === 1n,
      "Input must be a single-link regular file.",
    );
    assertSafe(
      node.stat.size <= BigInt(maxBytes),
      "Workspace file exceeds its read limit.",
    );
  }

  async function readDigest(
    node,
    checkpoint,
    maxBytes = Number.MAX_SAFE_INTEGER,
  ) {
    const guard = "capture-file";
    assertReadLimit(node, maxBytes);
    function check(stats) {
      assertStable(
        same(fullObservation(node.stat), fullObservation(stats)),
        "Workspace file changed during snapshot.",
        guard,
        [node.path],
      );
    }
    await checkpoint("capture");
    check(await nativeObservation(node.path, guard, () => node.anchor.stat()));
    const { digest, stats } = await nativeObservation(
      node.path,
      guard,
      () =>
        node.anchor.readDigest(
          { maxBytes: Number(node.stat.size), links: "single" },
          node.stat,
          () => checkpoint("capture"),
        ),
      ["changed", "limit", "links"],
    );
    check(stats);
    captureGuards.set(node.anchor, guard);
    return digest;
  }

  async function readText(node, maxBytes, guard) {
    assertReadLimit(node, maxBytes);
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

  async function verify(checkpoint = async () => {}, { capture = false } = {}) {
    // Recheck the namespace after the potentially long file rereads.
    if (capture) await verifySession(checkpoint);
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
    async function verifyName(query, inventory) {
      const { parent, name, rule } = query;
      await checkpoint("verify");
      const { entry } = await observeName(parent, name, rule);
      if (inventory) assertProjectedName(parent, name, entry, inventory);
      assertSameName(parent, query, entry);
    }

    for (const { node, value, project, guard, probes } of listings.values()) {
      await checkpoint("verify");
      const entries = await observeListing(node, guard);
      assertStable(
        same(project(entries), value),
        "Workspace directories changed during verification.",
        guard,
        [node.path],
      );
      if (probes.length > 0) {
        const inventory = new Map(entries.map((entry) => [entry.name, entry]));
        for (const probe of probes) await verifyName(probe, inventory);
      }
    }
    for (const query of queries.values())
      if (query.rule !== "projected") await verifyName(query);
    for (const { path, anchor, stat } of held.values()) {
      await checkpoint("verify");
      const captureGuard = captureGuards.get(anchor);
      const guard =
        captureGuard ??
        (stat.isDirectory() ? "directory-open" : "capture-binding");
      const current = await nativeObservation(path, guard, () => anchor.stat());
      assertStable(
        captureGuard
          ? same(fullObservation(current), fullObservation(stat))
          : same(identity(current), identity(stat)) &&
              current.nlink === stat.nlink,
        "Workspace held bindings changed during verification.",
        guard,
        [path],
      );
    }
    if (!capture) await verifySession(checkpoint);
  }

  async function verifySession(checkpoint) {
    try {
      await session?.verify(() => checkpoint("verify"));
    } catch (cause) {
      if (
        cause?.code !== "ERR_WINDOWS_FILESYSTEM_ANCHOR" ||
        cause.reason !== "changed"
      )
        throw cause;
      const error = new WorkspaceSafetyError(
        "Native workspace bindings changed during verification.",
        { code: SNAPSHOT_RACE_CODE },
      );
      const file = session.verificationFile(cause);
      if (file !== undefined)
        for (const node of held.values())
          if (node.anchor === file)
            throw markSnapshotRace(error, "capture-file", [node.path]);
      throw error;
    }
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
      readDigest,
      verify,
    });
  } finally {
    // Platform close settles only after verified retirement.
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
