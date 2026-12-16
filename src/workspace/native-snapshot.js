import { basename, join } from "node:path";

import { assertSafe, identity, same } from "./paths.js";
import { assertInspectionDirectory, isExcluded } from "./scope.js";
import { snapshotEntry } from "./snapshot.js";

export function pinSnapshotBindings(native, inspection) {
  const expected = new Map();
  for (const binding of inspection.bindings) {
    for (const { path, ...identity } of binding.ancestors)
      expected.set(path, { kind: "directory", identity });
    if (
      binding.identity !== null &&
      binding.path !== inspection.stateRoot &&
      !inspection.outputPaths.includes(binding.path)
    )
      expected.set(binding.path, {
        kind: binding.kind,
        identity: binding.identity,
      });
  }

  function requireMatch(path, matches) {
    const saved = expected.get(path);
    if (!saved) return false;
    assertSafe(
      matches(saved),
      "A bound workspace path was replaced.",
      "ERR_WORKSPACE_DRIFT",
    );
    return true;
  }
  native.setBindingChecks({
    selectName: (path) => expected.has(path),
    stat(path, stat) {
      return requireMatch(
        path,
        ({ kind, identity: saved }) =>
          stat !== null &&
          (kind === "directory" ? stat.isDirectory() : stat.isFile()) &&
          same(saved, identity(stat)),
      );
    },
    name(path, entry) {
      requireMatch(
        path,
        ({ kind, identity }) =>
          entry?.name === basename(path) &&
          entry.kind === kind &&
          String(entry.ino) === identity.inode,
      );
    },
  });
  return async (checkpoint) => {
    for (const path of expected.keys()) {
      await checkpoint("controls");
      await native.bind(path, { guard: "capture-binding" });
    }
  };
}

export async function bindNativeInputs(native, roots, statePath, checkpoint) {
  // Query each literal component under its held parent. Canonicalizing a
  // match lets case and DOS aliases participate in the same FileId proof.
  await checkpoint("controls");
  const state = await native.bind(statePath, {
    missing: true,
    resolveNames: true,
  });
  const selected = [];
  function contains(binding, leaf) {
    return (
      leaf !== null &&
      [binding.identity, ...binding.ancestors].some(
        (entry) => entry?.device === leaf.device && entry.inode === leaf.inode,
      )
    );
  }
  for (const path of roots) {
    await checkpoint("controls");
    const input = await native.bind(path, { resolveNames: true });
    assertSafe(
      !contains(state.binding, input.binding.identity) &&
        !contains(input.binding, state.binding.identity),
      "Declared read trees must be disjoint from state storage.",
    );
    assertSafe(
      input.node.path === path,
      "Declared read trees cannot traverse alternate names.",
    );
    selected.push(input);
  }
  return selected;
}

// Workspace owns the selected trees and the record format. The adapter owns
// reading and verifying each held file in bounded requests.
export async function captureNative(
  native,
  selected,
  { excludePaths = [], checkpoint = async () => {}, ...selection } = {},
) {
  const entries = [];
  async function visit(path, node) {
    await checkpoint("capture");
    let digest = null;
    if (node?.stat.isDirectory()) {
      assertInspectionDirectory(path, selection);
      const { value: children } = await native.list(
        node,
        (listing) =>
          [...listing].sort((left, right) => compare(left.name, right.name)),
        "capture-directory",
      );
      for (const entry of children) {
        const childPath = join(path, entry.name);
        if (isExcluded(childPath, excludePaths)) continue;
        await checkpoint("capture");
        assertSafe(
          entry.admissible,
          "Workspace entry names must be ordinary native components.",
        );
        const child = await native.child(node, entry.name, {
          entry,
          fileOnly:
            selection.inspectionFilesOnly &&
            selection.inspectionPaths.includes(childPath),
          guard:
            entry.kind === "directory" ? "capture-directory" : "capture-file",
        });
        await visit(childPath, child);
      }
    } else if (node) digest = await native.readDigest(node, checkpoint);
    entries.push(snapshotEntry(path, node?.stat ?? null, digest));
  }

  for (const { binding, node } of selected) await visit(binding.path, node);
  await native.verify(checkpoint, { capture: true });
  return entries.sort((left, right) => compare(left.path, right.path));
}

function compare(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}
