import { win32 } from "node:path";

import {
  assertComponent,
  openWindowsFilesystem,
  parseAnchorPath,
} from "./filesystem.js";
import { anchorError } from "./filesystem-host.js";

function rawPath(value) {
  if (typeof value !== "string" || value.trim() === "")
    throw anchorError("path");
  const drive = /^([A-Za-z]):[\\/]/u.exec(value);
  if (!drive && /^[\\/]|^[A-Za-z]:/u.test(value)) throw anchorError("path");
  const components = value
    .slice(drive?.[0].length ?? 0)
    .split(/[\\/]+/u)
    .filter(Boolean);
  for (const name of components)
    if (name !== "." && name !== "..") assertComponent(name);
  return { root: drive ? `${drive[1].toUpperCase()}:\\` : null, components };
}

function location(base, value) {
  const { root, components } = rawPath(value);
  const resolved = win32.resolve(root ?? base, ...components);
  return resolved[0].toUpperCase() + resolved.slice(1);
}

function parts(path) {
  const { drive, components } = parseAnchorPath(path);
  return { root: `${drive}:\\`, components };
}

function within(parent, path) {
  return (
    path === parent ||
    path.startsWith(parent.endsWith("\\") ? parent : `${parent}\\`)
  );
}

function isSameDirectory(before, after) {
  return (
    after.isDirectory() &&
    before.dev === after.dev &&
    before.ino === after.ino &&
    before.birthtimeNs === after.birthtimeNs &&
    before.nlink === after.nlink
  );
}

export const workspaceInspection = Object.freeze({
  openSession: openWindowsFilesystem,
  isSameDirectory,
  paths: Object.freeze({ rawPath, location, parts, within }),
});
