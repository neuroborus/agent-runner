import { dirname, isAbsolute, relative, sep } from "node:path";

import { workspaceInspection } from "../platform/index.js";

import {
  assertSafe,
  compactPaths,
  location,
  overlaps,
  within,
} from "./paths.js";

export function isExcluded(path, excludePaths = []) {
  return excludePaths.some((excluded) => within(excluded, path));
}

// A file selection never authorizes descent if a leaf is replaced by a directory.
export function assertInspectionDirectory(path, declarations) {
  assertSafe(
    !declarations.inspectionFilesOnly ||
      !declarations.inspectionPaths.includes(path),
    "File-only inspection paths cannot be directories.",
  );
}

// Scope restricts inspection only; protected reads and outputs retain their
// separate declarations. Excluded leaves and their descendants stay opaque.
export function inspectionScope(options, controlNames) {
  const { workspacePath } = options;
  const { inspectionFilesOnly } = options;
  assertSafe(
    inspectionFilesOnly === undefined ||
      (typeof inspectionFilesOnly === "boolean" &&
        options.inspectionPaths !== undefined),
    "File-only inspection requires explicit inspection paths and a boolean.",
  );
  const declared =
    options.inspectionPaths !== undefined || options.excludePaths !== undefined;
  if (!declared)
    return { declarations: {}, selectedPaths: [], excludePaths: [] };
  const selected =
    options.inspectionPaths === undefined
      ? [workspacePath]
      : options.inspectionPaths;
  const exclusions =
    options.excludePaths === undefined ? [] : options.excludePaths;
  assertSafe(
    Array.isArray(selected) && Array.isArray(exclusions),
    "Inspection scope declarations must be arrays.",
  );
  const hasDotDot = (value) =>
    workspaceInspection.paths
      ? workspaceInspection.paths.rawPath(value).components.includes("..")
      : value.split(sep).includes("..");
  const selectedPaths = [
    ...new Set(
      selected.map((value) => {
        const path = location(workspacePath, value);
        assertSafe(
          within(workspacePath, path) && !hasDotDot(value),
          "Inspection paths must remain confined to the workspace.",
        );
        return path;
      }),
    ),
  ].sort();
  const inspectionPaths = compactPaths(selectedPaths);
  const excludePaths = compactPaths(
    exclusions.map((value) => {
      const path = location(workspacePath, value);
      assertSafe(
        !isAbsolute(value) &&
          !hasDotDot(value) &&
          path !== workspacePath &&
          within(workspacePath, path),
        "Exclusions must be literal workspace-relative subtrees.",
      );
      assertSafe(
        !relative(workspacePath, path)
          .split(sep)
          .some((part) => controlNames.includes(part)),
        "Exclusions cannot hide reserved control paths.",
      );
      return path;
    }),
  );
  assertSafe(
    selectedPaths.every((path) => !isExcluded(path, excludePaths)),
    "An explicitly selected path cannot be excluded.",
  );
  const required = [
    ...options.inputPaths,
    ...options.sourcePaths,
    ...options.outputPaths,
    ...options.configurationPaths,
    ...options.artifactPaths,
    ...options.infrastructurePaths,
    ...(options.taskPath ? [options.taskPath] : []),
  ];
  assertSafe(
    excludePaths.every((excluded) =>
      required.every((path) => !overlaps(excluded, path)),
    ),
    "Exclusions overlap required declarations or authorized outputs.",
  );
  return {
    declarations: {
      inspectionPaths,
      ...(inspectionFilesOnly === undefined ? {} : { inspectionFilesOnly }),
      // Relative exclusions can be passed back without expanding scope.
      excludePaths: excludePaths.map((path) => relative(workspacePath, path)),
    },
    selectedPaths,
    excludePaths,
  };
}

export async function bindInspectionScope(
  { declarations, selectedPaths, excludePaths },
  bind,
  checkpoint,
) {
  const { inspectionFilesOnly } = declarations;
  const bindings = [];
  for (const path of selectedPaths) {
    await checkpoint("controls");
    const binding = await bind(path, {
      missing: true,
      allowLink: true,
    });
    if (binding.kind === "directory")
      assertInspectionDirectory(path, {
        inspectionPaths: selectedPaths,
        inspectionFilesOnly,
      });
    bindings.push(binding);
  }
  for (const path of new Set(excludePaths.map((path) => dirname(path)))) {
    await checkpoint("controls");
    const binding = await bind(path, { missing: true });
    assertSafe(
      binding.kind === "directory" || binding.kind === "missing",
      "Excluded subtree ancestors must be real directories.",
    );
    bindings.push(binding);
  }
  return bindings;
}

export function exclusions(declarations) {
  return (declarations.excludePaths ?? []).map((path) =>
    location(declarations.workspacePath, path),
  );
}
