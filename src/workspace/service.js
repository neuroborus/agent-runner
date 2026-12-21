import * as filesystem from "node:fs/promises";
import { basename, dirname, join, relative, sep } from "node:path";

import { workspaceInspection } from "../platform/index.js";
import {
  assertBindings,
  assertSafe,
  compactPaths,
  identity,
  inspectPath,
  location,
  metadata,
  openDirectory,
  overlaps,
  same,
  within,
  WorkspaceSafetyError,
} from "./paths.js";
import {
  CONTROL_NAMES,
  controlFailureKind,
  discoverControls,
  markControlReplayChange,
  verifyControlRoutesSync,
} from "./controls.js";
import { observeFileIsolation, withNativeBindings } from "./native-bindings.js";
import {
  assertNativeControlDisjoint,
  bindNativeControlRoot,
  discoverNativeControls,
  nativeExclusionPath,
} from "./native-controls.js";
import {
  bindNativeInputs,
  captureNative,
  pinSnapshotBindings,
} from "./native-snapshot.js";
import {
  bindInspectionScope,
  exclusions,
  inspectionScope,
  isExcluded,
} from "./scope.js";
import { traversalCheckpoints } from "./traversal.js";
import { capture, fingerprints, readTextFile } from "./snapshot.js";
import {
  markSnapshotRace,
  observeSnapshotRace,
  scopeSnapshotRace,
  SNAPSHOT_RACE_CODE,
} from "./snapshot-race.js";
import {
  assertBaselineUnchanged,
  assertSnapshotProof,
  isCompactBaseline,
  outputBaseline,
  snapshotBaseline,
  snapshotProof,
} from "./proof.js";
import { reportArtifact } from "./artifact.js";
import {
  inspectInfrastructure,
  inspectInfrastructureDirectory,
  publishInfrastructureDirectory,
  publishInfrastructureFile,
} from "./infrastructure.js";
import {
  inspectOutputDirectory,
  prepareOutputDirectory,
} from "./output-directory.js";

const DECLARATIONS = [
  "workspacePath",
  "inputPaths",
  "sourcePaths",
  "outputPaths",
  "configurationPaths",
  "artifactPaths",
  "taskPath",
  "infrastructurePaths",
  "stateRoot",
  "inspectionPaths",
  "inspectionFilesOnly",
  "excludePaths",
];

function freeze(value) {
  if (value && typeof value === "object") {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

const heldInspection = workspaceInspection.openSession !== undefined;

function assertLinuxFilesystemAvailable() {
  assertSafe(
    !heldInspection,
    "Workspace filesystem operations are unavailable on this platform.",
    "ERR_WORKSPACE_UNSUPPORTED_PLATFORM",
  );
}

// Race evidence leaves the service with declaration scopes, never paths.
async function scopedRace(declarations, operation) {
  try {
    return await operation();
  } catch (cause) {
    const trees = [
      ["workspace", [declarations.workspacePath]],
      ["inspection", declarations.inspectionPaths ?? []],
      ["input", declarations.inputPaths],
      ["source", declarations.sourcePaths],
      ["configuration", declarations.configurationPaths],
      ["artifact", declarations.artifactPaths],
      ["infrastructure", declarations.infrastructurePaths],
      ["output", declarations.outputPaths],
      ["task", declarations.taskPath ? [declarations.taskPath] : []],
      ["state", [declarations.stateRoot]],
    ];
    scopeSnapshotRace(cause, (path) =>
      trees
        .filter(([, roots]) =>
          roots?.some((root) => root && within(root, path)),
        )
        .map(([scope]) => scope),
    );
    throw cause;
  }
}

/** Filesystem inspection and confined output preparation; no provider authority. */
export function createWorkspaceService({
  fileSystem = filesystem,
  syncFileSystem,
  openInspectionSession = workspaceInspection.openSession,
} = {}) {
  const fs = fileSystem;
  async function linuxBoundary(action, signal) {
    assertLinuxFilesystemAvailable();
    return boundary(action, signal);
  }

  async function boundary(action, signal) {
    try {
      return await action();
    } catch (cause) {
      if (
        cause instanceof WorkspaceSafetyError ||
        (signal?.aborted && cause === signal.reason)
      )
        throw cause;
      throw new WorkspaceSafetyError(
        "Cannot safely inspect the declared workspace.",
        { cause, code: "ERR_WORKSPACE_INSPECTION" },
      );
    }
  }

  async function inspect(options, traversal = {}) {
    return boundary(async () => {
      const checkpoint = traversalCheckpoints(traversal);
      const inspection = heldInspection
        ? await withNativeBindings(
            openInspectionSession,
            traversal.signal,
            (native) => inspectDeclarations(options, checkpoint, native),
          )
        : await inspectDeclarations(options, checkpoint);
      traversal.signal?.throwIfAborted();
      return inspection;
    }, traversal.signal);
  }

  async function inspectDeclarations(options, checkpoint, native, matchSaved) {
    await checkpoint("controls");
    assertSafe(
      options && typeof options === "object",
      "Workspace declarations are required.",
    );
    assertSafe(
      Object.keys(options).every(
        (key) => key === "reacquisition" || DECLARATIONS.includes(key),
      ),
      "Unknown workspace declaration.",
    );
    const workspacePath = location(process.cwd(), options.workspacePath);
    let workspace;
    if (!native) {
      workspace = await inspectPath(fs, workspacePath);
      assertSafe(
        workspace.kind === "directory",
        "Workspace must be an existing ordinary directory.",
      );
    }
    function paths(name) {
      const values = options[name] === undefined ? [] : options[name];
      assertSafe(
        Array.isArray(values),
        "Workspace path declarations must be arrays.",
      );
      return compactPaths(
        values.map((value) => location(workspacePath, value)),
      );
    }
    const inputPaths = paths("inputPaths");
    const sourcePaths = paths("sourcePaths");
    const outputPaths = paths("outputPaths");
    const configurationPaths = paths("configurationPaths");
    const artifactPaths = paths("artifactPaths");
    const infrastructurePaths = paths("infrastructurePaths");
    const taskPath =
      options.taskPath === undefined
        ? null
        : location(workspacePath, options.taskPath);
    const stateRoot = location(workspacePath, options.stateRoot);
    const declarations = {
      workspacePath,
      inputPaths,
      sourcePaths,
      outputPaths,
      configurationPaths,
      artifactPaths,
      infrastructurePaths,
      taskPath,
      stateRoot,
    };
    return scopedRace(declarations, async () => {
      try {
        return await inspectDeclaredScope(
          options,
          declarations,
          workspace,
          checkpoint,
          native,
          matchSaved,
        );
      } catch (cause) {
        if (native && options.reacquisition) markControlReplayChange(cause);
        throw cause;
      }
    });
  }

  async function inspectDeclaredScope(
    options,
    declarations,
    workspace,
    checkpoint,
    native,
    matchSaved,
  ) {
    const {
      workspacePath,
      inputPaths,
      sourcePaths,
      outputPaths,
      configurationPaths,
      artifactPaths,
      infrastructurePaths,
      taskPath,
      stateRoot,
    } = declarations;
    for (const output of outputPaths)
      assertSafe(
        output !== workspacePath &&
          within(workspacePath, output) &&
          !relative(workspacePath, output)
            .split(sep)
            .some((part) => CONTROL_NAMES.includes(part)),
        "Outputs must remain confined outside control paths.",
      );
    const scope = inspectionScope(
      {
        ...declarations,
        inspectionPaths: options.inspectionPaths,
        inspectionFilesOnly: options.inspectionFilesOnly,
        excludePaths: options.excludePaths,
      },
      CONTROL_NAMES,
    );
    Object.assign(declarations, scope.declarations);
    const files = new Set(scope.selectedPaths);
    const fileOnly = (path) =>
      declarations.inspectionFilesOnly && files.has(path);
    const bind = native
      ? async (path, settings) =>
          (await native.bind(path, { fileOnly, ...settings })).binding
      : (path, settings) => inspectPath(fs, path, settings);
    assertSafe(
      [
        workspacePath,
        taskPath,
        ...inputPaths,
        ...sourcePaths,
        ...configurationPaths,
        ...artifactPaths,
        ...infrastructurePaths,
      ]
        .filter(Boolean)
        .every((path) => !overlaps(path, stateRoot)),
      "State storage must be disjoint from workspace, task, infrastructure and declared read trees.",
    );
    const { reacquisition } = options;
    assertSafe(
      reacquisition === undefined ||
        reacquisition === null ||
        Array.isArray(reacquisition?.entries),
      "Control reacquisition evidence is invalid.",
    );
    assertSafe(
      !reacquisition || same(reacquisition.declarations, declarations),
      "Control reacquisition declarations changed.",
    );
    if (native) {
      workspace = await bindNativeControlRoot(native, workspacePath, {
        reacquisition,
        fileOnly,
      });
      await assertNativeControlDisjoint(
        native,
        workspacePath,
        scope.excludePaths,
        checkpoint,
        { fileOnly, opaque: true },
      );
      await assertNativeControlDisjoint(
        native,
        workspacePath,
        outputPaths,
        checkpoint,
        { fileOnly },
      );
      await matchSaved?.(checkpoint);
    }
    const scopeBindings = await bindInspectionScope(scope, bind, checkpoint);
    const discovery = native
      ? await discoverNativeControls(native, declarations, {
          checkpoint,
          reacquisition,
          fileOnly,
        })
      : await discoverControls(fs, declarations, { checkpoint, reacquisition });
    const controls = discovery.controlPaths ?? discovery;
    // Inspection bindings feed provider projections, which never follow aliases.
    for (const path of native ? [] : controls)
      assertSafe(
        !(await metadata(fs, path))?.isSymbolicLink(),
        "Workspace inspection cannot bind provider control aliases.",
      );
    assertSafe(
      !controls.some((path) => within(path, workspacePath)),
      "Workspace cannot be inside a control tree.",
    );
    const protectedPaths = compactPaths([
      ...inputPaths,
      ...sourcePaths,
      ...configurationPaths,
      ...artifactPaths,
      ...infrastructurePaths,
      ...(taskPath ? [taskPath] : []),
      ...controls,
    ]);
    const nestedWorktrees = (native ? discovery.gitMarkers : controls)
      .filter(
        (path) =>
          (native || basename(path) === ".git") &&
          within(workspacePath, path) &&
          dirname(path) !== workspacePath,
      )
      .map((path) => dirname(path));
    for (const output of outputPaths) {
      assertSafe(
        !protectedPaths.some((path) => overlaps(path, output)),
        "Outputs overlap protected inputs, references, configuration, artifacts or controls.",
      );
      assertSafe(
        !nestedWorktrees.some((path) => within(path, output)),
        "Outputs cannot enter a nested Git worktree with a different exclusion key.",
      );
    }
    const bindings = [workspace, ...scopeBindings];
    for (const path of [
      ...inputPaths,
      ...sourcePaths,
      ...configurationPaths,
      ...(taskPath ? [taskPath] : []),
    ])
      bindings.push(await bind(path));
    for (const path of [
      ...artifactPaths,
      ...infrastructurePaths,
      ...controls,
      ...outputPaths,
      stateRoot,
    ])
      bindings.push(await bind(path, { missing: true }));
    if (native) {
      if (!matchSaved) await native.verify(checkpoint);
    } else {
      await checkpoint("verify");
      await assertBindings(fs, bindings);
    }
    return freeze({
      schemaVersion: 1,
      ...declarations,
      controlPaths: controls,
      ...(reacquisition === undefined
        ? {}
        : { controlEvidence: discovery.evidence }),
      protectedPaths,
      readPaths: compactPaths([
        ...(declarations.inspectionPaths ?? [workspacePath]),
        ...inputPaths,
        ...sourcePaths,
        ...configurationPaths,
      ]),
      bindings,
    });
  }

  function confinedPath(projectPath, path) {
    const root = location(process.cwd(), projectPath);
    const resolved = location(root, path);
    assertSafe(
      resolved !== root && within(root, resolved),
      "Path must remain inside the workspace.",
    );
    return { root, resolved };
  }

  async function nativeConfined(request, operation) {
    const { root, resolved } = confinedPath(request.projectPath, request.path);
    return scopedRace({ workspacePath: root }, () =>
      withNativeBindings(openInspectionSession, undefined, async (native) => {
        const { node } = await native.bind(root);
        assertSafe(
          node.stat.isDirectory(),
          "Workspace must be an ordinary directory.",
        );
        return operation(native, root, resolved);
      }),
    );
  }

  async function inspectLocalPath(request) {
    return boundary(async () => {
      if (heldInspection)
        return nativeConfined(request, async (native, root, resolved) => {
          const { binding } = await native.bind(resolved, { missing: true });
          await native.verify();
          return freeze({ ...binding, relativePath: relative(root, resolved) });
        });
      const { root, resolved } = confinedPath(
        request.projectPath,
        request.path,
      );
      const binding = await inspectPath(fs, resolved, { missing: true });
      return freeze({ ...binding, relativePath: relative(root, resolved) });
    });
  }

  // Diagnose the exact leaf without opening it or following a substituted link.
  async function hasFileIsolationDrift({ path, projectPath }) {
    return boundary(async () => {
      if (heldInspection)
        return nativeConfined(
          { path, projectPath },
          (native, _root, resolved) => observeFileIsolation(native, resolved),
        );
      assertSafe(
        location(process.cwd(), projectPath) === projectPath &&
          location(projectPath, path) === path &&
          path !== projectPath &&
          within(projectPath, path),
        "Path must remain inside the workspace.",
      );
      const parentPath = dirname(path);
      const parent = await openDirectory(fs, parentPath);
      try {
        const leaf = await metadata(fs, basename(path), parent.handle);
        await assertBindings(fs, [parent.binding]);
        assertSafe(
          (await workspaceInspection.resolveDirectory(fs, parent.handle)) ===
            parentPath,
          "File parent changed during inspection.",
          "ERR_WORKSPACE_SNAPSHOT_RACE",
        );
        return leaf !== null && (!leaf.isFile() || leaf.nlink !== 1n);
      } finally {
        await parent.handle.close();
      }
    });
  }

  // Exact infrastructure destinations need ancestor controls, including Git
  // pointer/shared metadata, without traversing unrelated project content.
  // An optional `reacquisition` records route evidence (`null`) or binds a
  // fresh attempt to prior evidence, returning `{ controlPaths, evidence }`.
  async function inspectControls({
    workspacePath,
    paths,
    stateRoot,
    reacquisition,
  }) {
    return boundary(async () => {
      workspacePath = location(process.cwd(), workspacePath);
      assertSafe(Array.isArray(paths), "Control paths must be an array.");
      assertSafe(
        reacquisition === undefined ||
          reacquisition === null ||
          Array.isArray(reacquisition?.entries),
        "Control reacquisition evidence is invalid.",
      );
      if (!heldInspection)
        assertSafe(
          (await inspectPath(fs, workspacePath)).kind === "directory",
          "Workspace must be an ordinary directory.",
        );
      const declarations = {
        workspacePath,
        stateRoot: location(process.cwd(), stateRoot),
        inputPaths: [],
        sourcePaths: [],
        configurationPaths: [],
        artifactPaths: [],
        infrastructurePaths: paths.map((path) => location(workspacePath, path)),
        outputPaths: [],
      };
      assertSafe(
        !reacquisition ||
          same(reacquisition.declarations, {
            workspacePath,
            paths: declarations.infrastructurePaths,
            stateRoot: declarations.stateRoot,
          }),
        "Control reacquisition declarations changed.",
      );
      if (heldInspection)
        return scopedRace(declarations, async () => {
          try {
            return await withNativeBindings(
              openInspectionSession,
              undefined,
              async (native) => {
                await bindNativeControlRoot(native, workspacePath, {
                  reacquisition,
                });
                const discovery = await discoverNativeControls(
                  native,
                  declarations,
                  { recursive: false, reacquisition },
                );
                await native.verify();
                return freeze(
                  reacquisition === undefined
                    ? discovery.controlPaths
                    : {
                        controlPaths: discovery.controlPaths,
                        evidence: discovery.evidence,
                      },
                );
              },
            );
          } catch (cause) {
            if (reacquisition) markControlReplayChange(cause);
            throw cause;
          }
        });
      return scopedRace(declarations, async () =>
        freeze(
          await discoverControls(fs, declarations, {
            recursive: false,
            ...(reacquisition === undefined ? {} : { reacquisition }),
          }),
        ),
      );
    });
  }

  async function readFile({
    path,
    projectPath,
    optional = false,
    maxBytes = Number.MAX_SAFE_INTEGER,
  }) {
    return boundary(async () => {
      assertSafe(
        Number.isSafeInteger(maxBytes) && maxBytes >= 0,
        "Input read limit must be a non-negative safe integer.",
      );
      if (heldInspection)
        return nativeConfined(
          { path, projectPath },
          async (native, _root, resolved) => {
            const { node } = await native.bind(resolved, { missing: optional });
            const text =
              node === null
                ? null
                : await native.readText(node, maxBytes, "capture-file");
            await native.verify();
            return text;
          },
        );
      const binding = await inspectLocalPath({ path, projectPath });
      if (!binding.exists && optional) return null;
      assertSafe(binding.kind === "file", "Input must be a regular file.");
      return readTextFile(fs, binding.path, maxBytes);
    });
  }

  // Match the canonical worktree exclusion key without invoking Git. Linked
  // worktrees have their own .git pointer and therefore their own key.
  async function exclusionPath({ workspacePath }) {
    return boundary(async () => {
      workspacePath = location(process.cwd(), workspacePath);
      if (heldInspection)
        return scopedRace({ workspacePath }, () =>
          withNativeBindings(
            openInspectionSession,
            undefined,
            async (native) => {
              const path = await nativeExclusionPath(native, workspacePath);
              await native.verify();
              return path;
            },
          ),
        );
      assertSafe(
        (await inspectPath(fs, workspacePath)).kind === "directory",
        "Workspace must be an ordinary directory.",
      );
      for (let path = workspacePath; ; path = dirname(path)) {
        const marker = await metadata(fs, join(path, ".git"));
        if (marker) {
          assertSafe(
            marker.isDirectory() || marker.isFile(),
            "Git controls must be ordinary paths.",
          );
          if (marker.isFile()) return path;
          const [head, objects, refs, common] = await Promise.all([
            metadata(fs, join(path, ".git", "HEAD")),
            metadata(fs, join(path, ".git", "objects")),
            metadata(fs, join(path, ".git", "refs")),
            metadata(fs, join(path, ".git", "commondir")),
          ]);
          // Discovery and snapshots enforce confinement for control aliases.
          if (
            (head?.isFile() || head?.isSymbolicLink()) &&
            (((objects?.isDirectory() || objects?.isSymbolicLink()) &&
              (refs?.isDirectory() || refs?.isSymbolicLink())) ||
              common?.isFile())
          )
            return path;
        }
        if (path === dirname(path)) return workspacePath;
      }
    });
  }

  async function assertInspectionBindings(inspection) {
    await assertBindings(fs, inspection.bindings);
    for (const binding of inspection.bindings) {
      if (
        binding.identity === null ||
        inspection.outputPaths.includes(binding.path) ||
        binding.path === inspection.stateRoot
      )
        continue;
      const current = await metadata(fs, binding.path);
      assertSafe(
        current && same(binding.identity, identity(current)),
        "A bound workspace path was replaced.",
        "ERR_WORKSPACE_DRIFT",
      );
    }
  }

  async function snapshot({ inspection, signal, onProgress }) {
    return boundary(async () => {
      const checkpoint = traversalCheckpoints({ signal, onProgress });
      await checkpoint("controls");
      assertSafe(
        inspection?.schemaVersion === 1,
        "A workspace inspection is required.",
      );
      const options = Object.fromEntries(
        DECLARATIONS.filter(
          (name) => inspection[name] !== null && inspection[name] !== undefined,
        ).map((name) => [name, inspection[name]]),
      );
      const linkResolutions = [];
      async function captureInspection(native) {
        if (!native) await assertInspectionBindings(inspection);
        const current = await inspectDeclarations(
          options,
          checkpoint,
          native,
          native && pinSnapshotBindings(native, inspection),
        );
        assertSafe(
          same(current.controlPaths, inspection.controlPaths),
          "Workspace control bindings changed.",
          "ERR_WORKSPACE_DRIFT",
        );
        const roots = compactPaths([
          ...(current.inspectionPaths ?? [current.workspacePath]),
          ...current.outputPaths,
          ...current.protectedPaths,
        ]);
        const excludePaths = exclusions(current);
        const entries = await scopedRace(current, async () => {
          if (native) {
            const selected = [];
            for (const path of roots) {
              if (isExcluded(path, excludePaths)) continue;
              await checkpoint("capture");
              selected.push(
                await native.bind(path, {
                  missing: true,
                  guard: "capture-binding",
                }),
              );
            }
            return captureNative(native, selected, {
              excludePaths,
              checkpoint,
              inspectionPaths: current.inspectionPaths,
              inspectionFilesOnly: current.inspectionFilesOnly,
            });
          }
          return capture(
            fs,
            roots,
            current.outputPaths,
            current.protectedPaths,
            async () => {
              await assertInspectionBindings(inspection);
              const controls = await discoverControls(fs, inspection, {
                checkpoint,
              });
              if (!same(controls, inspection.controlPaths))
                throw markSnapshotRace(
                  new WorkspaceSafetyError(
                    "Workspace controls changed during snapshot.",
                    { code: SNAPSHOT_RACE_CODE },
                  ),
                  "control-set",
                  new Set(controls).symmetricDifference(
                    new Set(inspection.controlPaths),
                  ),
                );
            },
            linkResolutions,
            {
              excludePaths,
              checkpoint,
              linkPaths: current.inspectionPaths,
              inspectionFilesOnly: current.inspectionFilesOnly,
            },
          );
        });
        return { current, entries };
      }
      const { current, entries } = heldInspection
        ? await withNativeBindings(
            openInspectionSession,
            signal,
            captureInspection,
          )
        : await captureInspection();
      const scope =
        current.inspectionPaths === undefined
          ? {}
          : {
              inspectionPaths: current.inspectionPaths,
              ...(current.inspectionFilesOnly === undefined
                ? {}
                : { inspectionFilesOnly: current.inspectionFilesOnly }),
              excludePaths: current.excludePaths,
            };
      signal?.throwIfAborted();
      return freeze({
        schemaVersion: 1,
        workspacePath: inspection.workspacePath,
        outputPaths: current.outputPaths,
        ...scope,
        entries,
        linkResolutions: linkResolutions.sort((left, right) =>
          left.path < right.path ? -1 : left.path > right.path ? 1 : 0,
        ),
        ...fingerprints(
          entries,
          current.inspectionPaths === undefined ? undefined : scope,
        ),
      });
    }, signal);
  }

  // Supplemental reads must not impose directory-workspace rules on unrelated
  // Git content, including ignored dependencies and their external links.
  async function snapshotInputs({ paths, stateRoot, signal, onProgress }) {
    return boundary(async () => {
      const checkpoint = traversalCheckpoints({ signal, onProgress });
      signal?.throwIfAborted();
      assertSafe(Array.isArray(paths), "Input paths must be an array.");
      const roots = compactPaths(
        paths.map((path) => location(process.cwd(), path)),
      );
      const statePath = location(process.cwd(), stateRoot);
      if (roots.length === 0) return freeze({ bindings: [], entries: [] });
      assertSafe(
        roots.every((path) => !overlaps(path, statePath)),
        "Declared read trees must be disjoint from state storage.",
      );
      if (heldInspection) {
        const captured = await scopedRace(
          { inputPaths: roots, stateRoot: statePath },
          () =>
            withNativeBindings(
              openInspectionSession,
              signal,
              async (native) => {
                const selected = await bindNativeInputs(
                  native,
                  roots,
                  statePath,
                  checkpoint,
                );
                const entries = await captureNative(native, selected, {
                  checkpoint,
                });
                return freeze({
                  bindings: selected.map(({ binding }) => binding),
                  entries,
                });
              },
            ),
        );
        signal?.throwIfAborted();
        return captured;
      }
      const bindings = await Promise.all(
        roots.map((path) => inspectPath(fs, path)),
      );
      const entries = await capture(
        fs,
        roots,
        [],
        roots,
        async () => {
          await assertBindings(fs, bindings);
          for (const binding of bindings)
            assertSafe(
              same(binding, await inspectPath(fs, binding.path)),
              "Declared input bindings changed during snapshot.",
              "ERR_WORKSPACE_SNAPSHOT_RACE",
            );
        },
        [],
        { checkpoint },
      );
      signal?.throwIfAborted();
      return freeze({ bindings, entries });
    }, signal);
  }

  function assertUnchanged({ before, after, allowOutputs = false }) {
    assertSafe(
      typeof allowOutputs === "boolean" &&
        before?.schemaVersion === 1 &&
        after?.schemaVersion === 1 &&
        before.workspacePath === after.workspacePath &&
        same(before.outputPaths, after.outputPaths) &&
        same(before.inspectionPaths, after.inspectionPaths) &&
        before.inspectionFilesOnly === after.inspectionFilesOnly &&
        same(before.excludePaths, after.excludePaths),
      "Workspace snapshots do not share the same scope.",
      "ERR_WORKSPACE_DRIFT",
    );
    if (isCompactBaseline(before))
      return assertBaselineUnchanged({ before, after, allowOutputs });
    const priorPaths = new Set(before.entries.map((entry) => entry.path));
    const filter = (snapshot) =>
      snapshot.entries.filter(
        (entry) =>
          !allowOutputs ||
          (!snapshot.outputPaths.some((path) => within(path, entry.path)) &&
            !(
              entry.kind === "directory" &&
              !priorPaths.has(entry.path) &&
              snapshot.outputPaths.some((path) => within(entry.path, path))
            )),
      );
    assertSafe(
      same(filter(before), filter(after)),
      "Workspace content or identity changed outside authorized outputs.",
      "ERR_WORKSPACE_DRIFT",
    );
  }

  return Object.freeze({
    inspect,
    inspectPath: inspectLocalPath,
    hasFileIsolationDrift,
    inspectControls,
    verifyControlRoutesSync: ({ evidence }) => {
      assertLinuxFilesystemAvailable();
      return verifyControlRoutesSync(evidence, syncFileSystem);
    },
    classifyControlFailure: controlFailureKind,
    readFile,
    exclusionPath,
    snapshot,
    snapshotInputs,
    snapshotBaseline: (value) => freeze(snapshotBaseline(value)),
    outputBaseline: (value) => freeze(outputBaseline(value)),
    snapshotProof: (request) => freeze(snapshotProof(request)),
    assertSnapshotProof,
    assertUnchanged,
    inspectInfrastructure: (request) =>
      linuxBoundary(() => inspectInfrastructure(fs, request)),
    inspectInfrastructureDirectory: (request) =>
      linuxBoundary(() => inspectInfrastructureDirectory(fs, request)),
    publishInfrastructureDirectory: (request) =>
      linuxBoundary(() => publishInfrastructureDirectory(fs, request)),
    publishInfrastructureFile: (request) =>
      linuxBoundary(() => publishInfrastructureFile(fs, request)),
    reportArtifact: ({ inspection, ...request }, options) =>
      linuxBoundary(async () => {
        await snapshot({ inspection });
        return reportArtifact(fs, inspection, request, options);
      }),
    inspectOutputDirectory: ({ inspection, path }) =>
      linuxBoundary(async () => {
        await observeSnapshotRace({ guard: "workspace-service" }, () =>
          snapshot({ inspection }),
        );
        return freeze(await inspectOutputDirectory(fs, inspection, path));
      }),
    prepareOutputDirectory: ({
      inspection,
      intent,
      signal,
      beforeCreate,
      publishDirectory,
    }) =>
      linuxBoundary(async () => {
        await observeSnapshotRace(
          {
            guard: "workspace-service",
            checkpoint: "output-before-preparation",
          },
          () => snapshot({ inspection }),
        );
        const result = await prepareOutputDirectory(fs, inspection, intent, {
          signal,
          beforeCreate,
          publishDirectory,
        });
        await observeSnapshotRace(
          {
            guard: "workspace-service",
            checkpoint: intent.before.exists
              ? "output-after-existing-root-verification"
              : "output-after-publication",
          },
          () => snapshot({ inspection }),
        );
        return freeze(result);
      }),
  });
}
