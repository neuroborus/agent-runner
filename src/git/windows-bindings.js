import { workspaceInspection } from "../platform/index.js";
import { GitSafetyError } from "./command.js";

export function unsupportedWindowsRepository(message) {
  return new GitSafetyError(message, {
    code: "ERR_UNSUPPORTED_GIT_CONFIGURATION",
  });
}

export class WindowsGitQueryError extends GitSafetyError {
  constructor(cause) {
    super("Windows sealed Git query is unavailable.", {
      code: "ERR_GIT_UNAVAILABLE",
      cause,
    });
    if (cause?.queryCleanupUnproven) this.queryCleanupUnproven = true;
  }
}

function changed(cause) {
  return new GitSafetyError(
    "Windows Git bindings changed during observation.",
    {
      cause,
      code: "ERR_GIT_SNAPSHOT_RACE",
    },
  );
}

const { paths, identity, sameObservation } = workspaceInspection;

function kind(stat) {
  return stat.isDirectory() ? "directory" : stat.isFile() ? "file" : "reparse";
}

export async function withWindowsGitBindings(
  action,
  signal,
  openSession = workspaceInspection.openSession,
) {
  signal?.throwIfAborted();
  let session;
  let queryFailure;
  const held = new Map();
  const names = new Map();
  const listings = new Map();

  async function drive(path) {
    if (!held.has(path)) {
      const anchor = await session.openDirectory(path);
      const stat = await anchor.stat();
      held.set(path, {
        anchor,
        path,
        stat,
        kind: "directory",
        identity: identity(stat),
      });
    }
    return held.get(path);
  }

  async function child(parent, name, expected) {
    signal?.throwIfAborted();
    if (parent.kind !== "directory")
      throw unsupportedWindowsRepository(
        "A Git route traverses a non-directory.",
      );
    const path = paths.join(parent.path, name);
    if (!names.has(path)) {
      const { entry, stats } = await parent.anchor.queryRoutingName(name);
      if (!workspaceInspection.isSameDirectory(parent.stat, stats))
        throw changed();
      if (
        entry !== null &&
        (entry.name !== name || !entry.admissible || entry.kind === "reparse")
      )
        throw unsupportedWindowsRepository(
          "A Git route uses an alternate name or reparse point.",
        );
      names.set(path, { parent, name, entry });
    }
    const { entry } = names.get(path);
    if (entry === null) return null;
    if (expected !== undefined && entry.kind !== expected)
      throw unsupportedWindowsRepository(
        "A Git route has an unexpected file kind.",
      );
    if (!held.has(path)) {
      const anchor =
        entry.kind === "directory"
          ? await parent.anchor.openDirectory(name)
          : await parent.anchor.openFile(name);
      const stat = await anchor.stat();
      if (
        stat.dev !== parent.stat.dev ||
        stat.ino !== entry.ino ||
        kind(stat) !== entry.kind
      )
        throw changed();
      held.set(path, {
        anchor,
        path,
        stat,
        kind: entry.kind,
        identity: identity(stat),
      });
    }
    return held.get(path);
  }

  // Bind even components that a later ".." removes from the resulting path.
  async function route(value, base, expected, optional = false) {
    if (
      typeof value !== "string" ||
      /[\p{Cc}]/u.test(value) ||
      paths.hasRepeatedSeparator(value) ||
      paths.hasNonRootTrailingSeparator(value)
    )
      throw unsupportedWindowsRepository(
        "A Git route is not a literal drive path.",
      );
    const { root, components } = paths.rawPath(value);
    let node = root === null ? base : await drive(root);
    if (!node)
      throw unsupportedWindowsRepository(
        "A Git configuration route requires a drive-rooted path.",
      );
    for (const [index, name] of components.entries()) {
      if (node.kind !== "directory")
        throw unsupportedWindowsRepository(
          "A Git route traverses a non-directory.",
        );
      if (name === "..") {
        const parent = held.get(paths.parent(node.path));
        if (parent === node)
          throw unsupportedWindowsRepository(
            "A Git route escapes the drive root.",
          );
        node = parent;
      } else if (name !== ".") {
        node = await child(
          node,
          name,
          index === components.length - 1 ? expected : "directory",
        );
        if (
          node === null &&
          optional &&
          !components.slice(index + 1).includes("..")
        )
          return null;
        if (node === null)
          throw unsupportedWindowsRepository(
            "A required Git route is missing.",
          );
      }
    }
    if (node.kind !== expected)
      throw unsupportedWindowsRepository(
        "A Git route has an unexpected file kind.",
      );
    return node;
  }

  async function read(node, maxBytes, digest = false) {
    const { anchor, stat } = node;
    if (!stat.isFile() || stat.nlink !== 1n || stat.size > BigInt(maxBytes))
      throw unsupportedWindowsRepository(
        "A Git metadata file exceeds its read policy.",
      );
    const options = { maxBytes: Number(stat.size), links: "single" };
    const result = digest
      ? await anchor.readDigest(options, stat)
      : await anchor.read(options);
    if (!sameObservation(stat, result.stats)) throw changed();
    return digest ? result.digest : result.bytes;
  }

  async function list(node) {
    const { entries, stats } = await node.anchor.list();
    if (!sameObservation(node.stat, stats)) throw changed();
    listings.set(node, entries);
    return entries;
  }

  async function verify() {
    for (const [node, entries] of listings) {
      signal?.throwIfAborted();
      const current = await node.anchor.list();
      if (
        !sameObservation(node.stat, current.stats) ||
        current.entries.length !== entries.length ||
        current.entries.some((entry, index) =>
          ["name", "shortName", "kind", "ino"].some(
            (key) => entry[key] !== entries[index][key],
          ),
        )
      )
        throw changed();
    }
    // Exact misses need stable parents across replay and the byte rereads.
    const absenceParents = new Map();
    for (const { parent, entry } of names.values()) {
      signal?.throwIfAborted();
      if (entry === null && !absenceParents.has(parent))
        absenceParents.set(parent, await parent.anchor.stat());
    }
    for (const { parent, name, entry } of names.values()) {
      signal?.throwIfAborted();
      const before = absenceParents.get(parent);
      const { entry: current, stats } =
        await parent.anchor.queryRoutingName(name);
      if (
        !workspaceInspection.isSameDirectory(parent.stat, stats) ||
        (before !== undefined && !sameObservation(before, stats)) ||
        current?.name !== entry?.name ||
        current?.ino !== entry?.ino ||
        current?.kind !== entry?.kind ||
        current?.shortName !== entry?.shortName
      )
        throw changed();
    }
    await session.verify();
    for (const node of held.values()) {
      signal?.throwIfAborted();
      if (node.kind !== "directory") continue;
      const before = listings.has(node) ? node.stat : absenceParents.get(node);
      const stats = await node.anchor.stat();
      if (
        !workspaceInspection.isSameDirectory(node.stat, stats) ||
        (before !== undefined && !sameObservation(before, stats))
      )
        throw changed();
    }
    signal?.throwIfAborted();
  }

  try {
    session = await openSession({ signal });
    return await action({
      route,
      child,
      list,
      read,
      verify,
      // Every held file can contain live Git input, including a config
      // include outside the worktree. Traversal ancestors are not inputs.
      queryInputs: (roots) =>
        [...held.values()].filter(
          ({ kind, path }) =>
            kind === "file" ||
            roots.some((root) => paths.withinIgnoringCase(root.path, path)),
        ),
      paths,
      parent: (node) => held.get(paths.parent(node.path)),
    });
  } catch (cause) {
    if (cause instanceof WindowsGitQueryError || cause?.queryCleanupUnproven) {
      // Projection teardown can surface an anchor error. Preserve its query
      // custody marker even if the separate Git input session also fails.
      queryFailure =
        cause instanceof WindowsGitQueryError
          ? cause
          : new WindowsGitQueryError(cause);
      throw queryFailure;
    }
    signal?.throwIfAborted();
    if (cause?.code !== "ERR_WINDOWS_FILESYSTEM_ANCHOR") throw cause;
    if (cause.reason === "changed") throw changed(cause);
    throw new GitSafetyError(
      "Windows Git routing or bytes could not be verified.",
      {
        cause,
        code: "ERR_GIT_UNAVAILABLE",
      },
    );
  } finally {
    try {
      await session?.close();
    } catch (cause) {
      if (queryFailure === undefined) throw cause;
      queryFailure.queryCleanupUnproven = true;
      queryFailure.closeDiagnostic =
        "Windows Git input session closure failed.";
    }
    // A close failure can arrive after cancellation was requested. Keep the
    // query refusal until session closure decides whether it can be masked.
    if (queryFailure !== undefined && !queryFailure.queryCleanupUnproven)
      signal?.throwIfAborted();
  }
}
