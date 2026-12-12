import * as filesystem from "node:fs";
import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";

import {
  assertBindings,
  assertSafe,
  assertStable,
  identity,
  directoryEntries,
  inspectPath,
  location,
  metadata,
  observation,
  openDirectory,
  O_PATH,
  overlaps,
  readDirectory,
  same,
  within,
  WorkspaceSafetyError,
} from "./paths.js";
import { readControlFile } from "./snapshot.js";
import { assertInspectionDirectory, exclusions, isExcluded } from "./scope.js";
import { markSnapshotRace } from "./snapshot-race.js";

export const CONTROL_NAMES = [
  ".git",
  ".codex",
  ".claude",
  ".agents",
  ".claude.json",
];

// Routing directory identity is stable across unrelated sibling creation.
function resolutionMetadata(stat) {
  return stat.isDirectory() ? identity(stat) : observation(stat);
}

const RACE = "ERR_WORKSPACE_SNAPSHOT_RACE";
const LISTING_CHANGED =
  "Workspace directories changed during control discovery.";
const ROUTING_NAMES = [
  ...CONTROL_NAMES,
  "commondir",
  "HEAD",
  "objects",
  "refs",
];

class ControlBindingChanged extends WorkspaceSafetyError {
  constructor() {
    super(LISTING_CHANGED, { code: RACE });
  }
}

class ControlListingRace extends WorkspaceSafetyError {
  constructor(evidence) {
    super(LISTING_CHANGED, { code: RACE });
    Object.defineProperty(this, "evidence", { value: evidence });
  }
}

export function controlFailureKind(error) {
  if (error instanceof ControlListingRace) return "listing_race";
  return error instanceof ControlBindingChanged ? "binding_changed" : null;
}

function freeze(value) {
  if (value && typeof value === "object") {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

// Route evidence depends only on the basename and stat. Directory timestamps
// are excluded, so transient lock files cannot change it.
function probeEvidence(path, stat) {
  if (stat === null) return "missing";
  const kind = stat.isDirectory()
    ? "directory"
    : stat.isSymbolicLink()
      ? "symlink"
      : stat.isFile()
        ? "file"
        : "special";
  return stat.isSymbolicLink() ||
    (stat.isFile() && [".git", "commondir"].includes(basename(path)))
    ? { kind, ...observation(stat) }
    : { kind, ...identity(stat) };
}

const verified = (inspection) => ({
  identity: inspection.identity,
  ancestors: inspection.ancestors,
});

function listingEvidence(path, stat, names) {
  return {
    identity: identity(stat),
    realpath: path,
    directories: names
      .filter((entry) => entry.directory)
      .map((entry) => entry.name),
    routing: names.filter((entry) => ROUTING_NAMES.includes(entry.name)),
  };
}

function pointerValue(path, text) {
  const pattern =
    basename(path) === ".git"
      ? /^gitdir: ([^\r\n\0]+)\r?\n?$/u
      : /^([^\r\n\0]+)\r?\n?$/u;
  return pattern.exec(text)?.[1];
}

// The async discovery and synchronous recheck use the same bounded alias walk.
function* aliasRoute(path, declarations, select = () => {}) {
  const { stateRoot, outputPaths = [] } = declarations;
  const excludePaths = exclusions(declarations);
  let current = dirname(path);
  let pending = [basename(path)];
  let links = 0;
  let resolved = null;
  const texts = [];
  const observed = new Map();
  while (pending.length) {
    yield ["checkpoint"];
    const component = pending.shift();
    if (component === "" || component === ".") continue;
    current = component === ".." ? dirname(current) : join(current, component);
    assertSafe(
      !isExcluded(current, excludePaths),
      "Control dependencies cannot enter excluded trees.",
    );
    assertSafe(
      !within(stateRoot, current) &&
        outputPaths.every((output) => !within(output, current)),
      "Provider control aliases cannot traverse writable outputs or state storage.",
    );
    const stat = yield ["stat", current];
    // The first hop must be the stat that selected this alias.
    if (observed.size === 0) select(stat);
    if (stat?.isDirectory()) assertInspectionDirectory(current, declarations);
    assertSafe(
      stat && (stat.isDirectory() || stat.isFile() || stat.isSymbolicLink()),
      "Provider control aliases must resolve to ordinary content.",
    );
    assertStable(
      !observed.has(current) ||
        same(observed.get(current), resolutionMetadata(stat)),
      "Provider control aliases changed during resolution.",
      "control-alias",
      [current],
    );
    observed.set(current, resolutionMetadata(stat));
    resolved = stat;
    if (stat.isSymbolicLink()) {
      assertSafe(
        stat.nlink === 1n && ++links <= 40,
        "Provider control aliases are unsafe or cyclic.",
      );
      const target = new TextDecoder("utf-8", {
        fatal: true,
        ignoreBOM: true,
      }).decode(yield ["readlink", current]);
      texts.push(target);
      current = isAbsolute(target) ? sep : dirname(current);
      pending = [...target.split(sep), ...pending];
    } else
      assertSafe(
        pending.length === 0 || stat.isDirectory(),
        "Provider control alias ancestors must be directories.",
      );
  }
  for (const [dependency, before] of observed) {
    const after = yield ["stat", dependency];
    assertStable(
      after && same(before, resolutionMetadata(after)),
      "Provider control aliases changed during resolution.",
      "control-alias",
      [dependency],
    );
  }
  assertStable(
    (yield ["realpath", path]) === current,
    "Provider control aliases changed during resolution.",
    "control-alias",
    [path],
  );
  const binding = { identity: identity(resolved) };
  return { hops: [...observed], links: texts, target: current, binding };
}

function resolveAlias(path, declarations, reads) {
  const route = aliasRoute(path, declarations);
  let step = route.next();
  while (!step.done) {
    const [operation, path] = step.value;
    step = route.next(reads[operation](path));
  }
  return step.value;
}

export async function discoverControls(
  fs,
  declarations,
  { recursive = true, checkpoint = async () => {}, reacquisition } = {},
) {
  const { workspacePath, stateRoot } = declarations;
  // Opt-in reacquisition records route evidence (`null`) or binds a fresh
  // attempt to prior evidence. Without it discovery records nothing.
  const reacquire = reacquisition !== undefined;
  const entries = new Map(reacquisition?.entries ?? []);
  const recorded = new Set();
  function record(kind, path, value) {
    if (!reacquire) return;
    const key = `${kind}:${path}`;
    if (entries.has(key) && !same(entries.get(key), value))
      throw new ControlBindingChanged();
    entries.set(key, value);
    recorded.add(key);
  }
  async function probe(path) {
    const stat = await metadata(fs, path);
    record("probe", path, probeEvidence(path, stat));
    return stat;
  }
  // A later inspection or open must match the binding its selecting step verified.
  function bound(binding, inspection) {
    if (
      reacquire &&
      binding !== undefined &&
      (!same(binding.identity, inspection.identity) ||
        (binding.ancestors !== undefined &&
          !same(binding.ancestors, inspection.ancestors)))
    )
      throw new ControlBindingChanged();
    return inspection;
  }
  const evidence = (extra = {}) =>
    freeze({
      declarations: recursive
        ? declarations
        : { workspacePath, paths: declarations.infrastructurePaths, stateRoot },
      ...extra,
      entries: [...recorded].map((key) => [key, entries.get(key)]),
    });
  const aliasReads = {
    checkpoint: () => checkpoint("controls"),
    stat: (path) => metadata(fs, path),
    readlink: (path) => fs.readlink(path, { encoding: "buffer" }),
    realpath: (path) => fs.realpath(path),
  };
  const excludePaths = exclusions(declarations);
  assertSafe(
    !workspacePath.split(sep).some((part) => CONTROL_NAMES.includes(part)),
    "Workspace cannot be inside a control tree.",
  );
  const paths = new Set();
  const roots = [];
  // Every verified binding applies whenever its directory is opened, including
  // through a parent listing before the queued visit.
  const rootBindings = new Map();
  function queue(root) {
    roots.push(root);
    // Default traversal retains no bindings; only reacquisition checks them.
    if (reacquire && root.binding !== undefined)
      rootBindings.set(root.path, [
        ...(rootBindings.get(root.path) ?? []),
        root.binding,
      ]);
  }
  function protect(path, stateOnly) {
    assertSafe(
      excludePaths.every((excluded) => !overlaps(path, excluded)),
      "Exclusions overlap a protected control boundary.",
    );
    assertSafe(
      !overlaps(path, stateRoot),
      "State storage must be disjoint from discovered controls.",
    );
    if (
      !stateOnly ||
      overlaps(path, workspacePath) ||
      (!recursive &&
        declarations.infrastructurePaths.some((destination) =>
          within(path, destination),
        ))
    )
      paths.add(path);
  }
  // Exact destinations reserve every control component before parents exist.
  if (!recursive)
    for (const destination of declarations.infrastructurePaths)
      for (let path = destination; path !== dirname(path); path = dirname(path))
        if (CONTROL_NAMES.includes(basename(path))) protect(path, false);
  // Provider control aliases grant no reads, but every resolution hop must be
  // immutable to the workspace writer, even when later dot segments leave it.
  async function aliasTarget(path) {
    const route = aliasRoute(path, declarations, (stat) =>
      record("probe", path, probeEvidence(path, stat)),
    );
    let step = route.next();
    while (!step.done) {
      const [operation, path] = step.value;
      const value = await aliasReads[operation](path);
      step = route.next(value);
    }
    const result = step.value;
    record("alias", path, result);
    return result;
  }
  // Internal aliases protect both the link and its canonical target. The target
  // must be a real directory below the parent, outside Git metadata.
  async function internalAlias(parent, path) {
    const { target, binding } = await aliasTarget(path);
    assertSafe(
      target !== parent && within(parent, target),
      "Provider control aliases must target a directory inside their parent.",
    );
    assertSafe(
      !relative(parent, target).split(sep).includes(".git"),
      "Provider control aliases cannot target Git metadata.",
    );
    assertSafe(
      !within(target, workspacePath),
      "Control metadata cannot contain the workspace.",
    );
    const inspection = bound(binding, await inspectPath(fs, target));
    assertSafe(
      inspection.kind === "directory",
      "Provider control aliases must target a real directory.",
    );
    protect(target, false);
    queue({
      path: target,
      stateOnly: false,
      binding: verified(inspection),
    });
  }
  async function pointerDirectory(base, value) {
    let path = isAbsolute(value) ? sep : base;
    let binding;
    for (const component of value.split(sep).filter(Boolean)) {
      await checkpoint("controls");
      path = location(path, component);
      assertInspectionDirectory(path, declarations);
      assertSafe(
        !isExcluded(path, excludePaths),
        "Git metadata dependencies cannot enter excluded trees.",
      );
      const inspection = await inspectPath(fs, path);
      assertSafe(
        inspection.kind === "directory",
        "Git metadata pointer ancestors must be real directories.",
      );
      record("metadata", path, inspection);
      binding = verified(inspection);
    }
    return { path, binding };
  }
  async function directory(path, stateOnly, binding) {
    assertInspectionDirectory(path, declarations);
    protect(path, stateOnly);
    const inspection = bound(binding, await inspectPath(fs, path));
    assertSafe(
      inspection.kind === "directory",
      "Git metadata must name a real directory.",
    );
    assertSafe(
      !within(path, workspacePath),
      "Control metadata cannot contain the workspace.",
    );
    record("metadata", path, inspection);
    queue({ path, stateOnly, binding: verified(inspection) });
  }
  // A pointer read must observe the same file as its selecting probe.
  function readPointer(path) {
    return readControlFile(fs, path, (stat) =>
      record("probe", path, probeEvidence(path, stat)),
    );
  }
  async function gitMetadata(path, stateOnly, binding) {
    await directory(path, stateOnly, binding);
    const commonPath = join(path, "commondir");
    if (await probe(commonPath)) {
      const text = await readPointer(commonPath);
      const value = pointerValue(commonPath, text);
      assertSafe(
        value !== undefined,
        "Git common-directory pointer is malformed.",
      );
      const target = await pointerDirectory(path, value);
      record("pointer", commonPath, { text, ...target });
      await directory(target.path, stateOnly, target.binding);
    }
  }
  async function inspectControls(
    parent,
    { reserve = false, ancestor = false, stateOnly = false } = {},
  ) {
    await checkpoint("controls");
    assertInspectionDirectory(parent, declarations);
    // Bind a bare parent together with the markers that select it.
    const selection = reacquire
      ? verified(await inspectPath(fs, parent))
      : undefined;
    const [head, objects, refs] = await Promise.all(
      ["HEAD", "objects", "refs"].map((name) =>
        isExcluded(join(parent, name), excludePaths)
          ? null
          : probe(join(parent, name)),
      ),
    );
    // An opaque marker cannot disguise a bare control boundary when the other
    // markers match. Protect the boundary without inspecting the excluded leaf.
    if (
      (head?.isFile() ||
        head?.isSymbolicLink() ||
        isExcluded(join(parent, "HEAD"), excludePaths)) &&
      (objects?.isDirectory() ||
        objects?.isSymbolicLink() ||
        isExcluded(join(parent, "objects"), excludePaths)) &&
      (refs?.isDirectory() ||
        refs?.isSymbolicLink() ||
        isExcluded(join(parent, "refs"), excludePaths))
    ) {
      await gitMetadata(parent, stateOnly, selection);
    }
    const enclosingRepository =
      ancestor && (await probe(join(parent, ".git"))) !== null;
    for (const name of CONTROL_NAMES) {
      const path = join(parent, name);
      const stat = await probe(path);
      if (
        (stateOnly || (ancestor && !enclosingRepository)) &&
        name !== ".git"
      ) {
        if (stat === null) continue;
        const { target, binding } = await aliasTarget(path);
        assertSafe(
          !overlaps(path, stateRoot) && !overlaps(target, stateRoot),
          "State storage must be disjoint from ancestor provider controls.",
        );
        // Ancestor aliases grant no external snapshot reads. A controls-only
        // query also protects exact infrastructure destinations in their target.
        if (
          overlaps(target, workspacePath) ||
          (!recursive &&
            declarations.infrastructurePaths.some((path) =>
              within(target, path),
            ))
        ) {
          protect(target, false);
          const inspection = bound(binding, await inspectPath(fs, target));
          if (inspection.kind === "directory")
            queue({
              path: target,
              stateOnly: false,
              binding: verified(inspection),
            });
        }
        continue;
      }
      if (reserve || stat !== null) protect(path, stateOnly);
      if (stat === null) continue;
      if (stat.isSymbolicLink()) {
        assertSafe(name !== ".git", "Git controls must be ordinary paths.");
        await internalAlias(parent, path);
        continue;
      }
      await inspectPath(fs, path);
      if (name !== ".git") {
        if (!stateOnly && stat.isDirectory())
          queue({
            path,
            stateOnly,
            binding: { identity: identity(stat) },
          });
        continue;
      }
      let gitDirectory = { path, binding: { identity: identity(stat) } };
      if (stat.isFile()) {
        const text = await readPointer(path);
        const value = pointerValue(path, text);
        assertSafe(value !== undefined, "Git directory pointer is malformed.");
        gitDirectory = await pointerDirectory(parent, value);
        record("pointer", path, { text, ...gitDirectory });
      }
      await gitMetadata(gitDirectory.path, stateOnly, gitDirectory.binding);
    }
  }
  async function inspectScope(scope, stateOnly = false, traverse = true) {
    const binding = await inspectPath(fs, scope, {
      missing: true,
      allowLink: true,
    });
    record("scope", scope, binding);
    if (binding.kind === "directory")
      assertInspectionDirectory(scope, declarations);
    if (recursive && traverse && !stateOnly && binding.kind === "directory")
      queue({ path: scope, stateOnly });
    for (
      let path = binding.kind === "directory" ? scope : dirname(scope);
      ;
      path = dirname(path)
    ) {
      if ((await metadata(fs, path))?.isDirectory())
        await inspectControls(path, {
          reserve: path === workspacePath,
          ancestor: path !== scope,
          stateOnly,
        });
      if (path === dirname(path)) break;
    }
  }
  await inspectScope(
    workspacePath,
    false,
    declarations.inspectionPaths === undefined,
  );
  for (const scope of new Set([
    ...(declarations.inspectionPaths ?? []),
    ...declarations.inputPaths,
    ...declarations.sourcePaths,
    ...declarations.configurationPaths,
    ...declarations.artifactPaths,
    ...declarations.infrastructurePaths,
    ...(declarations.inspectionPaths === undefined
      ? []
      : declarations.outputPaths),
    ...(declarations.taskPath ? [declarations.taskPath] : []),
  ]))
    await inspectScope(scope);
  await inspectScope(stateRoot, true);
  // Controls-only queries skip ordinary scope traversal, but still follow all
  // discovered control dependencies. State-only traversal grants no read roots.
  // A later full traversal upgrades an earlier state-only visit.
  const visited = new Map();
  const opened = new Map();
  // A listing must agree with this attempt's routing probes for its parent.
  // Ordinary non-routing files, such as lock files, are not evidence.
  function recordListing(path, parent, names) {
    for (const name of ROUTING_NAMES) {
      const key = `probe:${join(path, name)}`;
      if (!recorded.has(key)) continue;
      const probed = entries.get(key);
      const entry = names.find((candidate) => candidate.name === name);
      if (
        (probed === "missing") !== (entry === undefined) ||
        (entry !== undefined &&
          entry.directory !== (probed.kind === "directory"))
      )
        throw new ControlBindingChanged();
    }
    const value = listingEvidence(path, parent.stat, names);
    record("listing", path, value);
    return [`listing:${path}`, value];
  }
  async function descend(path, stateOnly) {
    if (isExcluded(path, excludePaths)) return;
    if (visited.has(path) && (stateOnly || !visited.get(path))) {
      // Routes found after a visit must bind the directory it opened.
      if (opened.has(path))
        for (const binding of rootBindings.get(path) ?? [])
          bound(binding, opened.get(path));
      return;
    }
    visited.set(path, stateOnly);
    await inspectControls(path, { stateOnly });
    const parent = await openDirectory(fs, path);
    if (reacquire) opened.set(path, parent.binding);
    try {
      for (const binding of rootBindings.get(path) ?? [])
        bound(binding, parent.binding);
      const names = await readDirectory(fs, parent.anchor);
      const listing = reacquire ? recordListing(path, parent, names) : null;
      for (const entry of names) {
        await checkpoint("controls");
        if (entry.directory) await descend(join(path, entry.name), stateOnly);
      }
      if (reacquire && !recursive) {
        // Only timestamp churn of an unchanged route is retry-eligible.
        const before = observation(parent.stat);
        const after = observation(await parent.handle.stat({ bigint: true }));
        const resolved = await fs.realpath(parent.anchor);
        if (!same(before, after) || resolved !== path) {
          const times = { modifiedNs: "", changedNs: "" };
          assertStable(
            resolved === path &&
              same({ ...before, ...times }, { ...after, ...times }),
            LISTING_CHANGED,
            "control-directory",
            [path],
          );
          await assertBindings(fs, [parent.binding]);
          throw markSnapshotRace(
            new ControlListingRace(
              evidence({ race: listing, paths: [...paths].sort() }),
            ),
            "control-directory",
            [path],
          );
        }
      } else
        assertStable(
          same(
            observation(parent.stat),
            observation(await parent.handle.stat({ bigint: true })),
          ) && (await fs.realpath(parent.anchor)) === path,
          LISTING_CHANGED,
          "control-directory",
          [path],
        );
      await assertBindings(fs, [parent.binding]);
    } finally {
      await parent.handle.close();
    }
  }
  for (const { path, stateOnly } of roots) await descend(path, stateOnly);
  if (!reacquire) return [...paths].sort();
  if (
    recursive &&
    reacquisition &&
    recorded.size !== reacquisition.entries.length
  )
    throw new ControlBindingChanged();
  // A bound attempt must reproduce every prior route entry.
  for (const [key] of reacquisition?.entries ?? [])
    if (!recorded.has(key)) throw new ControlBindingChanged();
  return { controlPaths: [...paths].sort(), evidence: evidence() };
}

// Closing route checks use the recorded keys directly and never rediscover
// controls. In particular, a listing can refuse new routes without traversing
// any of the new entries.
export function verifyControlRoutesSync(evidence, fs = filesystem) {
  const { declarations, entries } = evidence;
  const routes = new Map(entries);
  const requireMatch = (condition) => {
    if (!condition) throw new ControlBindingChanged();
  };
  requireMatch(routes.size === entries.length);
  const readStat = (path) => {
    try {
      return fs.lstatSync(path, { bigint: true });
    } catch (cause) {
      if (cause.code !== "ENOENT") throw cause;
      return null;
    }
  };

  function checkBinding(path, binding) {
    requireMatch(binding.path === path);
    let ancestor;
    for (const { path, ...expected } of binding.ancestors) {
      const stat = readStat(path);
      requireMatch(
        stat?.isDirectory() &&
          same(identity(stat), expected) &&
          fs.realpathSync(path) === path,
      );
      ancestor = path;
    }
    if (!binding.exists) {
      const component = relative(ancestor, path).split(sep)[0];
      requireMatch(readStat(join(ancestor, component)) === null);
      return;
    }
    const stat = readStat(path);
    requireMatch(
      stat !== null &&
        same(identity(stat), binding.identity) &&
        (binding.kind === "symlink" || fs.realpathSync(path) === path),
    );
  }

  function pinned(path, flags, read) {
    const fd = fs.openSync(path, flags | fs.constants.O_NOFOLLOW);
    try {
      const before = fs.fstatSync(fd, { bigint: true });
      const anchor = `/proc/self/fd/${fd}`;
      requireMatch(fs.readlinkSync(anchor) === path);
      read(fd, anchor, before);
      const after = readStat(path);
      requireMatch(
        after !== null &&
          same(observation(before), observation(after)) &&
          fs.readlinkSync(anchor) === path &&
          fs.realpathSync(path) === path,
      );
    } finally {
      fs.closeSync(fd);
    }
  }

  function checkPointer(path, expected) {
    const probe = routes.get(`probe:${path}`);
    pinned(path, O_PATH, (_, anchor, stat) => {
      requireMatch(
        stat.isFile() &&
          stat.nlink === 1n &&
          stat.size <= 8192n &&
          same(probeEvidence(path, stat), probe),
      );
      const bytes = Buffer.alloc(Number(stat.size) + 1);
      let offset = 0;
      // Follow the procfs descriptor link to read the verified inode.
      const reader = fs.openSync(anchor, fs.constants.O_RDONLY);
      try {
        requireMatch(
          same(
            observation(stat),
            observation(fs.fstatSync(reader, { bigint: true })),
          ),
        );
        while (offset < bytes.length) {
          const length = fs.readSync(
            reader,
            bytes,
            offset,
            bytes.length - offset,
          );
          if (length === 0) break;
          offset += length;
        }
      } finally {
        fs.closeSync(reader);
      }
      const text = new TextDecoder("utf-8", {
        fatal: true,
        ignoreBOM: true,
      }).decode(bytes.subarray(0, offset));
      requireMatch(offset === Number(stat.size) && text === expected.text);
      const value = pointerValue(path, text);
      requireMatch(value !== undefined);
      let target = isAbsolute(value) ? sep : dirname(path);
      let binding;
      for (const component of value.split(sep).filter(Boolean)) {
        target = location(target, component);
        const inspection = routes.get(`metadata:${target}`);
        requireMatch(inspection?.kind === "directory");
        checkBinding(target, inspection);
        binding = verified(inspection);
      }
      requireMatch(same({ text, path: target, binding }, expected));
    });
  }

  for (const [key, expected] of routes) {
    const separator = key.indexOf(":");
    const path = key.slice(separator + 1);
    switch (key.slice(0, separator)) {
      case "probe":
        requireMatch(same(probeEvidence(path, readStat(path)), expected));
        break;
      case "metadata":
      case "scope":
        checkBinding(path, expected);
        break;
      case "listing": {
        const flags = fs.constants.O_RDONLY | fs.constants.O_DIRECTORY;
        pinned(path, flags, (_, anchor, stat) => {
          const names = directoryEntries(
            fs.readdirSync(anchor, {
              withFileTypes: true,
              encoding: "buffer",
            }),
          );
          requireMatch(same(listingEvidence(path, stat, names), expected));
        });
        break;
      }
      case "pointer":
        checkPointer(path, expected);
        break;
      case "alias": {
        const hops = new Map(expected.hops);
        const decoder = new TextDecoder("utf-8", {
          fatal: true,
          ignoreBOM: true,
        });
        let link = 0;
        const actual = resolveAlias(path, declarations, {
          checkpoint: () => {},
          stat(path) {
            requireMatch(hops.has(path));
            const stat = readStat(path);
            requireMatch(
              stat !== null && same(resolutionMetadata(stat), hops.get(path)),
            );
            return stat;
          },
          readlink(path) {
            const bytes = fs.readlinkSync(path, { encoding: "buffer" });
            requireMatch(decoder.decode(bytes) === expected.links[link++]);
            return bytes;
          },
          realpath: (path) => fs.realpathSync(path),
        });
        requireMatch(same(actual, expected));
        break;
      }
      default:
        throw new ControlBindingChanged();
    }
  }
}
