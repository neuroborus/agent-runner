// Expected runtime package tree built from the declared files.
import { assertComponent } from "../filesystem.js";
import { refusal } from "./refusal.js";

export const MANIFEST = "release-manifest.json";
// The documented legacy global file stays at the outer installation.
export const LEGACY_CONFIG = ".agent-runner.json";
export const MANIFEST_LIMIT = 2 * 1024 * 1024;

const fold = (name) => name.toUpperCase();

// Inventory nodes keep only their own name; a directory's relative path is
// built only for a refusal, so deep declarations stay linear in memory.
const directoryNode = (parent, name) => ({
  kind: "directory",
  parent,
  name,
  children: new Map(),
  folded: new Set(),
});

export function pathOf(target) {
  if (typeof target === "string") return target;
  const names = [];
  for (let node = target; node.parent !== null; node = node.parent)
    names.push(node.name);
  return names.reverse().join("/");
}

// Builds the expected children of every declared directory before any
// declared child is opened. Names must be representable on NTFS: no invalid
// component, no case-folded collision, no reserved root name and no path
// that is both a file and a directory prefix.
export function inventory(declared) {
  const root = directoryNode(null, "");
  root.folded.add(fold(MANIFEST)).add(fold(LEGACY_CONFIG));
  root.children.set(MANIFEST, {
    kind: "file",
    parent: root,
    name: MANIFEST,
    path: MANIFEST,
  });
  for (const [path, { size }] of declared) {
    const names = path.split("/");
    try {
      for (const name of names) assertComponent(name);
    } catch (cause) {
      throw refusal("unsupported", path, cause);
    }
    let parent = root;
    for (const [index, name] of names.entries()) {
      const file = index === names.length - 1;
      const existing = parent.children.get(name);
      if (!file && existing?.kind === "directory") {
        parent = existing;
        continue;
      }
      if (existing !== undefined || parent.folded.has(fold(name)))
        throw refusal("unsupported", path);
      parent.folded.add(fold(name));
      const child = file
        ? { kind: "file", parent, name, path, size }
        : directoryNode(parent, name);
      parent.children.set(name, child);
      parent = child;
    }
  }
  return root;
}
