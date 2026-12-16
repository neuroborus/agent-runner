import { basename, dirname, join, relative, sep } from "node:path";

import { workspaceInspection } from "../platform/index.js";
import {
  CONTROL_NAMES,
  ControlBindingChanged,
  pointerValue,
} from "./controls.js";
import {
  assertSafe,
  assertStable,
  identity,
  observation,
  overlaps,
  same,
  within,
} from "./paths.js";
import { assertInspectionDirectory, exclusions, isExcluded } from "./scope.js";
import { markSnapshotRace } from "./snapshot-race.js";

const ROUTING_NAMES = new Set([
  ...CONTROL_NAMES,
  "head",
  "objects",
  "refs",
  "commondir",
]);

function project(entry) {
  if (entry === null) return null;
  return {
    name: entry.name,
    shortName: entry.shortName,
    kind: entry.kind,
    inode: String(entry.ino),
  };
}

function potentialMarker(entry, kind) {
  return entry?.kind === kind || entry?.kind === "reparse";
}

// A match can use the long name or the DOS alias. Missing controls have no
// FileId to compare, so only the adapter can prove name disjointness.
async function matchingControl(native, parent, name, candidate, control) {
  const match = parent && (await native.query(parent, control));
  if (match && candidate) return candidate.ino === match.ino;
  return native.compareControlName(name, control);
}

function assertRouteBinding(
  previous,
  key,
  value,
  path,
  guard = "control-directory",
) {
  if (!same(previous.get(key), value))
    throw markSnapshotRace(new ControlBindingChanged(), guard, [path]);
}

function replayBindingChecks(workspacePath, entries) {
  const previous = new Map(entries);
  assertSafe(
    previous.get(`scope:${workspacePath}`)?.kind === "directory",
    "Control reacquisition evidence is invalid.",
  );
  const expected = new Map();
  function record(path, kind, bindingIdentity) {
    assertSafe(
      kind === "missing"
        ? bindingIdentity === null
        : bindingIdentity &&
            [
              bindingIdentity.device,
              bindingIdentity.inode,
              bindingIdentity.mode,
            ].every((field) => typeof field === "string"),
      "Control reacquisition evidence is invalid.",
    );
    const value = { kind, identity: bindingIdentity };
    assertSafe(
      !expected.has(path) || same(expected.get(path), value),
      "Control reacquisition evidence is invalid.",
    );
    expected.set(path, value);
  }

  for (const [key, saved] of previous) {
    if (!key.startsWith("scope:")) continue;
    const declaredPath = key.slice("scope:".length);
    const { root, components } = workspaceInspection.paths.parts(declaredPath);
    assertSafe(
      saved?.path === declaredPath &&
        Array.isArray(saved.ancestors) &&
        (saved.exists === true
          ? ["directory", "file"].includes(saved.kind) &&
            saved.ancestors.length === components.length
          : saved.exists === false &&
            saved.kind === "missing" &&
            saved.ancestors.length > 0 &&
            saved.ancestors.length <= components.length),
      "Control reacquisition evidence is invalid.",
    );
    let path = root;
    for (const [index, ancestor] of saved.ancestors.entries()) {
      assertSafe(
        ancestor?.path === path,
        "Control reacquisition evidence is invalid.",
      );
      const { device, inode, mode } = ancestor;
      record(path, "directory", { device, inode, mode });
      path = join(path, components[index]);
    }
    // A missing binding establishes absence only at the first missing component.
    record(path, saved.kind, saved.identity);
  }

  function check(path, guard, matches) {
    const saved = expected.get(path);
    if (!saved) return false;
    if (!matches(saved))
      throw markSnapshotRace(new ControlBindingChanged(), guard, [path]);
    return true;
  }

  return {
    probe(path, entry, parentPath) {
      const key = `probe:${path}`;
      if (previous.has(key))
        assertRouteBinding(previous, key, project(entry), parentPath);
    },
    stat(path, stat, guard) {
      return check(path, guard, (saved) =>
        saved.kind === "missing"
          ? stat === null
          : stat !== null &&
            (saved.kind === "directory" ? stat.isDirectory() : stat.isFile()) &&
            same(identity(stat), saved.identity),
      );
    },
    name(path, entry, guard) {
      const exact = entry?.name === basename(path);
      // A match under an alternate spelling does not establish that a
      // previously missing exact name now exists.
      check(path, guard, (saved) =>
        saved.kind === "missing"
          ? !exact
          : exact &&
            entry.kind === saved.kind &&
            String(entry.ino) === saved.identity.inode,
      );
    },
  };
}

export async function bindNativeControlRoot(
  native,
  workspacePath,
  { reacquisition, fileOnly } = {},
) {
  if (reacquisition)
    native.setBindingChecks(
      replayBindingChecks(workspacePath, reacquisition.entries),
    );
  const { binding, node } = await native.bind(workspacePath, { fileOnly });
  assertSafe(
    node.stat.isDirectory(),
    "Workspace must be an existing ordinary directory.",
  );
  return binding;
}

export async function assertNativeControlDisjoint(
  native,
  root,
  paths,
  checkpoint,
  { fileOnly, opaque = false },
) {
  for (const path of paths) {
    const { node: pinned } = await native.bind(root);
    let parent = pinned;
    const names = workspaceInspection.paths
      .parts(path)
      .components.slice(
        workspaceInspection.paths.parts(root).components.length,
      );
    for (const [index, name] of names.entries()) {
      await checkpoint("controls");
      const match = parent
        ? await native.query(parent, name, "directory-open")
        : null;
      assertSafe(
        match === null || match.name === name,
        "Workspace exclusions and outputs cannot use alternate names.",
      );
      for (const control of CONTROL_NAMES)
        assertSafe(
          !(await matchingControl(native, parent, name, match, control)),
          "Exclusions and outputs cannot hide reserved control paths.",
        );
      const terminal = index === names.length - 1;
      if (opaque && parent && (terminal || match === null))
        native.exclude(parent, name, match, terminal);
      if (!terminal) {
        parent =
          match === null
            ? null
            : await native.child(parent, name, {
                entry: match,
                directoryOnly: true,
                fileOnly: fileOnly(join(parent.path, name)),
              });
      }
    }
  }
}

export async function discoverNativeControls(
  native,
  declarations,
  {
    recursive = true,
    checkpoint = async () => {},
    reacquisition,
    fileOnly = () => false,
  } = {},
) {
  const { workspacePath, stateRoot, infrastructurePaths } = declarations;
  const excluded = exclusions(declarations);
  const controlPaths = new Set();
  const gitMarkers = new Set();
  const queued = [];
  const previous = new Map(reacquisition?.entries ?? []);
  const recorded = new Map();
  function record(key, value, path, guard = "control-directory") {
    if (reacquisition) assertRouteBinding(previous, key, value, path, guard);
    if (reacquisition !== undefined) recorded.set(key, value);
  }

  function protect(path, stateOnly) {
    assertSafe(
      excluded.every((root) => !overlaps(root, path)),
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
        infrastructurePaths.some((destination) => within(path, destination)))
    )
      controlPaths.add(path);
  }

  async function probe(parent, name, inventory) {
    const entry = await native.query(parent, name);
    if (inventory) {
      const selected = inventory.get(entry?.name ?? name);
      assertStable(
        entry === null
          ? selected === undefined
          : selected?.ino === entry.ino && selected.kind === entry.kind,
        "Workspace routing names changed after listing.",
        "control-directory",
        [parent.path],
      );
    }
    record(`probe:${join(parent.path, name)}`, project(entry), parent.path);
    return entry;
  }

  function controlDirectory(node, stateOnly) {
    assertInspectionDirectory(node.path, declarations);
    assertSafe(
      !within(node.path, workspacePath),
      "Control metadata cannot contain the workspace.",
    );
    protect(node.path, stateOnly);
    queued.push({ node, stateOnly });
  }

  async function pointer(parent, name, entry) {
    const path = join(parent.path, entry.name);
    const file = await native.child(parent, entry.name, {
      entry,
      guard: "control-file",
    });
    record(
      `pointer-file:${path}`,
      { name, ...observation(file.stat) },
      path,
      "control-file",
    );
    const text = await native.readText(file, 8192, "control-file");
    record(`pointer:${path}`, { name, text }, path, "control-file");
    const value = pointerValue(name, text);
    assertSafe(value !== undefined, "Git metadata pointer is malformed.");
    const { root, components } = workspaceInspection.paths.rawPath(value);
    function checkHop(target) {
      assertSafe(
        !isExcluded(target, excluded),
        "Git metadata dependencies cannot enter excluded trees.",
      );
      assertSafe(
        !within(stateRoot, target) &&
          declarations.outputPaths.every((output) => !within(output, target)),
        "Git metadata dependencies cannot traverse outputs or state storage.",
      );
      assertInspectionDirectory(target, declarations);
    }
    let target = root ?? parent.path;
    checkHop(target);
    let node = root ? (await native.bind(root)).node : parent;
    for (const component of components) {
      await checkpoint("controls");
      if (component === ".") continue;
      if (component === "..") {
        target = dirname(target);
        checkHop(target);
        node = (await native.bind(target, { fileOnly })).node;
      } else {
        target = join(target, component);
        checkHop(target);
        const selected = await probe(node, component);
        assertSafe(
          selected?.name === component && selected.kind === "directory",
          "Git metadata pointer ancestors must be real directories without aliases.",
        );
        node = await native.child(node, component, {
          entry: selected,
          directoryOnly: true,
          fileOnly: fileOnly(target),
          guard: "control-directory",
        });
      }
    }
    return node;
  }

  async function gitMetadata(node, stateOnly, inventory) {
    controlDirectory(node, stateOnly);
    const entry = await probe(node, "commondir", inventory);
    if (entry !== null) {
      assertSafe(
        entry.kind === "file" &&
          !isExcluded(join(node.path, entry.name), excluded),
        "Git common-directory pointers must be ordinary files.",
      );
      controlDirectory(await pointer(node, "commondir", entry), stateOnly);
    }
  }

  async function controls(
    parent,
    { reserve = false, ancestor = false, stateOnly = false, inventory } = {},
  ) {
    await checkpoint("controls");
    assertInspectionDirectory(parent.path, declarations);
    record(`parent:${parent.path}`, identity(parent.stat), parent.path);
    async function marker(name, kind) {
      if (isExcluded(join(parent.path, name), excluded)) return true;
      const entry = await probe(parent, name, inventory);
      return (
        potentialMarker(entry, kind) ||
        (entry !== null && isExcluded(join(parent.path, entry.name), excluded))
      );
    }
    const head = await marker("HEAD", "file");
    const objects = await marker("objects", "directory");
    const refs = await marker("refs", "directory");
    if (head && objects && refs)
      await gitMetadata(parent, stateOnly, inventory);

    const git = await probe(parent, ".git", inventory);
    for (const name of CONTROL_NAMES) {
      const entry =
        name === ".git" ? git : await probe(parent, name, inventory);
      const path = join(parent.path, entry?.name ?? name);
      if (entry !== null) {
        assertSafe(
          entry.kind !== "reparse",
          "Workspace controls cannot be reparse points.",
        );
        assertSafe(
          !within(path, workspacePath),
          "Workspace cannot be inside a control tree.",
        );
      }
      if (name !== ".git" && (stateOnly || (ancestor && git === null))) {
        if (entry !== null)
          assertSafe(
            !overlaps(path, stateRoot),
            "State storage must be disjoint from ancestor provider controls.",
          );
        continue;
      }
      if (entry !== null || reserve) protect(path, stateOnly);
      if (entry === null) continue;
      if (name === ".git") {
        gitMarkers.add(path);
        const node =
          entry.kind === "file"
            ? await pointer(parent, name, entry)
            : await native.child(parent, entry.name, {
                entry,
                directoryOnly: true,
                fileOnly: fileOnly(path),
                guard: "control-directory",
              });
        await gitMetadata(node, stateOnly);
      } else {
        const node = await native.child(parent, entry.name, {
          entry,
          fileOnly: fileOnly(path),
          guard: "control-directory",
        });
        if (entry.kind === "directory") queued.push({ node, stateOnly });
      }
    }
  }

  async function reserveComponent(parent, name) {
    const entry = await probe(parent, name);
    for (const control of CONTROL_NAMES)
      if (await matchingControl(native, parent, name, entry, control))
        protect(join(parent.path, entry?.name ?? name), false);
    return entry;
  }

  async function scope(path, stateOnly = false, traverse = true) {
    const exactDestination = !recursive && !stateOnly && path !== workspacePath;
    const { binding, node } = await native.bind(path, {
      missing: true,
      fileOnly,
      beforeChild: exactDestination ? reserveComponent : undefined,
    });
    record(`scope:${path}`, binding, path);
    if (exactDestination && !binding.exists) {
      // Below an absent parent, ordinal comparison is the only name evidence.
      let parent = binding.ancestors.at(-1).path;
      for (const component of relative(parent, path).split(sep)) {
        parent = join(parent, component);
        for (const control of CONTROL_NAMES)
          if (await native.compareControlName(component, control))
            protect(parent, false);
      }
    }
    if (node?.stat.isDirectory() && recursive && traverse && !stateOnly)
      queued.push({ node, stateOnly });
    const ancestors = binding.ancestors.map(({ path }) => path);
    if (node?.stat.isDirectory()) ancestors.push(path);
    for (const parent of ancestors.reverse()) {
      const { node: pinned } = await native.bind(parent);
      await controls(pinned, {
        reserve: parent === workspacePath,
        ancestor: parent !== path,
        stateOnly,
      });
    }
  }

  await scope(workspacePath, false, declarations.inspectionPaths === undefined);
  for (const path of new Set([
    ...(declarations.inspectionPaths ?? []),
    ...declarations.inputPaths,
    ...declarations.sourcePaths,
    ...declarations.configurationPaths,
    ...declarations.artifactPaths,
    ...infrastructurePaths,
    ...(declarations.inspectionPaths === undefined
      ? []
      : declarations.outputPaths),
    ...(declarations.taskPath ? [declarations.taskPath] : []),
  ]))
    await scope(path);
  await scope(stateRoot, true);

  const visited = new Map();
  for (const { node, stateOnly } of queued) {
    if (visited.has(node.path) && (stateOnly || !visited.get(node.path)))
      continue;
    visited.set(node.path, stateOnly);
    assertInspectionDirectory(node.path, declarations);
    function routes(entries) {
      return entries
        .filter((entry) => {
          if (!entry.admissible) return entry.kind === "directory";
          const routingName =
            /^[\x20-\x7e]+$/u.test(entry.name) &&
            ROUTING_NAMES.has(entry.name.toLowerCase());
          return (
            (entry.kind === "directory" || routingName) &&
            !isExcluded(join(node.path, entry.name), excluded)
          );
        })
        .map((entry) => [entry.name, entry.kind, String(entry.ino)])
        .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
    }
    const { entries, value } = await native.list(node, routes);
    record(`listing:${node.path}`, value, node.path);
    const inventory = new Map(entries.map((entry) => [entry.name, entry]));
    await controls(node, { stateOnly, inventory });
    await probe(node, "commondir", inventory);
    for (const entry of entries) {
      await checkpoint("controls");
      if (entry.kind !== "directory") continue;
      assertSafe(
        entry.admissible,
        "Workspace directory names must be ordinary native components.",
      );
      const path = join(node.path, entry.name);
      if (isExcluded(path, excluded)) continue;
      const child = await native.child(node, entry.name, {
        entry,
        fileOnly: fileOnly(path),
        guard: "control-directory",
      });
      queued.push({ node: child, stateOnly });
    }
  }

  if (
    previous.size !== (reacquisition?.entries.length ?? 0) ||
    [...previous.keys()].some((key) => !recorded.has(key))
  )
    throw new ControlBindingChanged();
  return {
    controlPaths: [...controlPaths].sort(),
    gitMarkers: [...gitMarkers],
    evidence: {
      declarations: recursive
        ? declarations
        : { workspacePath, paths: infrastructurePaths, stateRoot },
      entries: [...recorded].sort(([left], [right]) =>
        left < right ? -1 : left > right ? 1 : 0,
      ),
    },
  };
}

export async function nativeExclusionPath(native, workspacePath) {
  const { binding, node } = await native.bind(workspacePath);
  assertSafe(
    node.stat.isDirectory(),
    "Workspace must be an ordinary directory.",
  );
  const ancestors = binding.ancestors.map(({ path }) => path);
  for (const path of [workspacePath, ...ancestors.reverse()]) {
    const { node: parent } = await native.bind(path);
    const marker = await native.query(parent, ".git");
    if (marker === null) continue;
    assertSafe(
      marker.kind !== "reparse",
      "Git controls must be ordinary paths.",
    );
    if (marker.kind === "file") return path;
    const directory = await native.child(parent, marker.name, {
      entry: marker,
      directoryOnly: true,
      guard: "control-directory",
    });
    const head = await native.query(directory, "HEAD");
    const common = await native.query(directory, "commondir");
    const objects = await native.query(directory, "objects");
    const refs = await native.query(directory, "refs");
    if (
      potentialMarker(head, "file") &&
      (common?.kind === "file" ||
        (potentialMarker(objects, "directory") &&
          potentialMarker(refs, "directory")))
    )
      return path;
  }
  return workspacePath;
}
