import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import * as syncFs from "node:fs";
import { constants } from "node:fs";
import * as fs from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import {
  createWorkspaceService,
  describeSnapshotRaceDetail,
  SNAPSHOT_RACE_CODE,
  WorkspaceSafetyError,
} from "../../src/workspace/index.js";

async function fixture(t) {
  const root = await fs.mkdtemp(join(tmpdir(), "agent-runner-workspace-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const workspacePath = join(root, "project");
  await fs.mkdir(workspacePath);
  return { root, workspacePath, stateRoot: join(root, "state") };
}

const executeFile = promisify(execFile);
const unsafe = (code) => (error) =>
  error instanceof WorkspaceSafetyError &&
  (code === undefined || error.code === code);

// Include descriptor-anchored reads in the non-visitation assertion.
function withoutReadsOf(paths) {
  return Object.fromEntries(
    Object.entries(fs).map(([name, method]) => [
      name,
      ["lstat", "open", "readdir", "readlink", "realpath"].includes(name)
        ? async (candidate, ...args) => {
            const match = /^(\/proc\/self\/fd\/\d+)(.*)$/u.exec(candidate);
            const path = match
              ? `${await fs.realpath(match[1])}${match[2]}`
              : candidate;
            assert.ok(
              !paths.some(
                (excluded) =>
                  path === excluded || path.startsWith(`${excluded}/`),
              ),
              `Unexpected ${name} of an opaque tree`,
            );
            return method(candidate, ...args);
          }
        : method,
    ]),
  );
}

test("scoped snapshots prune excluded and unselected trees before discovery or reads", async (t) => {
  const f = await fixture(t);
  const source = join(f.workspacePath, "src");
  const cache = join(source, "cache");
  const unselected = join(f.workspacePath, "unselected");
  await fs.mkdir(cache, { recursive: true });
  await fs.mkdir(unselected);
  // Neither an unsafe nested control nor an escaping link may be visited.
  await fs.symlink(f.root, join(cache, ".git"));
  await fs.symlink(f.root, join(unselected, "outside"));
  await fs.writeFile(join(source, "input.txt"), "source\n");
  await fs.mkdir(join(source, ".agents"));
  await fs.writeFile(join(source, ".agents", "guide.md"), "protected\n");
  const service = createWorkspaceService({
    fileSystem: withoutReadsOf([cache, unselected]),
  });
  const declarations = {
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
    inspectionPaths: ["src", "./src/input.txt"],
    excludePaths: ["src/cache", "src/cache/nested"],
  };
  const inspection = await service.inspect(declarations);
  declarations.inspectionPaths.push("unselected");
  declarations.excludePaths.length = 0;
  assert.deepEqual(inspection.inspectionPaths, [source]);
  assert.deepEqual(inspection.excludePaths, ["src/cache"]);
  assert.deepEqual(inspection.readPaths, [source]);
  assert.ok(Object.isFrozen(inspection.inspectionPaths));
  assert.ok(inspection.controlPaths.includes(join(source, ".agents")));
  const before = await service.snapshot({ inspection });
  assert.ok(
    !before.entries.some(
      ({ path }) => path.startsWith(cache) || path.startsWith(unselected),
    ),
  );
  await fs.writeFile(join(cache, "new.txt"), "opaque\n");
  await fs.writeFile(join(unselected, "new.txt"), "unselected\n");
  const reconstructed = JSON.parse(JSON.stringify(inspection));
  service.assertUnchanged({
    before,
    after: await service.snapshot({ inspection: reconstructed }),
  });
  await fs.writeFile(join(source, "input.txt"), "changed\n");
  const changed = await service.snapshot({ inspection });
  assert.throws(
    () => service.assertUnchanged({ before, after: changed }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
  await fs.writeFile(join(source, ".agents", "guide.md"), "changed control\n");
  assert.notEqual(
    changed.contentFingerprint,
    (await service.snapshot({ inspection })).contentFingerprint,
  );
});

test("scope admission rejects escapes, hidden protected declarations and aliased routing ancestors", async (t) => {
  const f = await fixture(t);
  await fs.mkdir(join(f.workspacePath, "data"));
  await fs.mkdir(join(f.workspacePath, "cache"));
  await fs.symlink("cache", join(f.workspacePath, "alias"));
  const service = createWorkspaceService();
  const base = { workspacePath: f.workspacePath, stateRoot: f.stateRoot };
  for (const scope of [
    { inspectionFilesOnly: true },
    { inspectionPaths: [], inspectionFilesOnly: "true" },
    { inspectionPaths: null },
    { excludePaths: null },
    { inspectionPaths: ["../outside"] },
    { inspectionPaths: ["alias/../data"] },
    { inspectionPaths: ["alias/child"] },
    { inspectionPaths: [".", "alias/child"] },
    { excludePaths: ["."] },
    { excludePaths: ["../outside"] },
    { excludePaths: [join(f.workspacePath, "cache")] },
    { excludePaths: ["alias/child"] },
    { excludePaths: ["data/.agents"] },
    { inspectionPaths: ["data"], excludePaths: ["data"] },
    { inspectionPaths: ["data/input.md"], excludePaths: ["data"] },
    { inspectionPaths: [".", "data/input.md"], excludePaths: ["data"] },
    { sourcePaths: ["data"], excludePaths: ["data/cache"] },
    ...[
      "inputPaths",
      "sourcePaths",
      "configurationPaths",
      "artifactPaths",
      "infrastructurePaths",
      "outputPaths",
    ].map((name) => ({ [name]: ["data/required.md"], excludePaths: ["data"] })),
    { taskPath: "data", excludePaths: ["data/cache"] },
  ])
    await assert.rejects(service.inspect({ ...base, ...scope }), unsafe());
  // A Git pointer makes its metadata protected even outside the selected tree.
  await fs.writeFile(join(f.workspacePath, ".git"), "gitdir: cache\n");
  let excludedMetadataRead = false;
  const pointed = createWorkspaceService({
    fileSystem: {
      ...fs,
      async lstat(path, ...args) {
        if (
          path === join(f.workspacePath, "cache") ||
          path.startsWith(`${join(f.workspacePath, "cache")}/`)
        )
          excludedMetadataRead = true;
        return fs.lstat(path, ...args);
      },
    },
  });
  await assert.rejects(
    pointed.inspect({
      ...base,
      inspectionPaths: ["data"],
      excludePaths: ["cache"],
    }),
    unsafe(),
  );
  assert.equal(excludedMetadataRead, false);
  await fs.rm(join(f.workspacePath, ".git"));
  await fs.mkdir(join(f.workspacePath, "cache/objects"));
  await fs.mkdir(join(f.workspacePath, "cache/refs"));
  await fs.writeFile(
    join(f.workspacePath, "cache/HEAD"),
    "ref: refs/heads/main\n",
  );
  await assert.rejects(
    service.inspect({
      ...base,
      inspectionPaths: ["cache"],
      excludePaths: ["cache/objects"],
    }),
    unsafe(),
  );
  // Writable roots are inspected for controls even outside the source scope.
  await fs.mkdir(join(f.workspacePath, "data/.git"));
  await assert.rejects(
    service.inspect({ ...base, inspectionPaths: [], outputPaths: ["data"] }),
    unsafe(),
  );
  // Excluding a subtree never grants state storage inside the workspace.
  await assert.rejects(
    service.inspect({
      ...base,
      excludePaths: ["cache"],
      stateRoot: join(f.workspacePath, "cache/state"),
    }),
    unsafe(),
  );
});

test("scoped links require selected targets and reject excluded intermediate hops", async (t) => {
  const f = await fixture(t);
  await fs.mkdir(join(f.workspacePath, "data"));
  await fs.mkdir(join(f.workspacePath, "cache"));
  await fs.writeFile(join(f.workspacePath, "data/input.md"), "input\n");
  const link = join(f.workspacePath, "input-link.md");
  await fs.symlink("data/input.md", link);
  const service = createWorkspaceService();
  const base = { workspacePath: f.workspacePath, stateRoot: f.stateRoot };
  const inspection = await service.inspect({
    ...base,
    inspectionPaths: ["input-link.md", "data/input.md"],
    excludePaths: ["cache"],
  });
  const snapshot = await service.snapshot({ inspection });
  assert.equal(
    snapshot.entries.find(({ path }) => path === link).kind,
    "symlink",
  );
  const unbound = await service.inspect({
    ...base,
    inspectionPaths: ["input-link.md"],
  });
  await assert.rejects(service.snapshot({ inspection: unbound }), unsafe());
  await fs.rm(link);
  await fs.symlink("cache/../data/input.md", link);
  const intermediate = await service.inspect({
    ...base,
    excludePaths: ["cache"],
  });
  await assert.rejects(
    service.snapshot({ inspection: intermediate }),
    unsafe(),
  );
  await fs.rm(link);
  await fs.symlink("data", link);
  const excludedTarget = await service.inspect({
    ...base,
    excludePaths: ["data/input.md"],
  });
  await assert.rejects(
    service.snapshot({ inspection: excludedTarget }),
    unsafe(),
  );
});

test("scope bindings reject routing substitution and bind even empty selection declarations", async (t) => {
  const f = await fixture(t);
  await fs.mkdir(join(f.workspacePath, "data"));
  await fs.mkdir(join(f.workspacePath, "data/cache"));
  const service = createWorkspaceService();
  const base = {
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
    inspectionPaths: [],
  };
  const inspection = await service.inspect({
    ...base,
    excludePaths: ["data/cache"],
  });
  const before = await service.snapshot({ inspection });
  const different = await service.inspect({
    ...base,
    excludePaths: ["another"],
  });
  const after = await service.snapshot({ inspection: different });
  assert.deepEqual(before.entries, after.entries);
  assert.notEqual(before.contentFingerprint, after.contentFingerprint);
  assert.throws(
    () => service.assertUnchanged({ before, after }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
  await fs.rename(
    join(f.workspacePath, "data"),
    join(f.workspacePath, "old-data"),
  );
  await fs.mkdir(join(f.workspacePath, "data"));
  await assert.rejects(
    service.snapshot({ inspection }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
});

test("traversal cancellation closes discovery and hashing handles with bounded anonymous progress", async (t) => {
  const f = await fixture(t);
  await fs.mkdir(join(f.workspacePath, "src"));
  const large = join(f.workspacePath, "src/input.txt");
  await fs.writeFile(large, Buffer.alloc(130 * 65536, 65));
  let controller = new AbortController();
  const stopped = new Error("controlled cancellation");
  const handles = new Set();
  let cancelRead = false;
  let reads = 0;
  let cancelDiscovery = false;
  const service = createWorkspaceService({
    fileSystem: {
      ...fs,
      async readdir(path, options) {
        const result = await fs.readdir(path, options);
        if (
          cancelDiscovery &&
          (await fs.realpath(path)) === join(f.workspacePath, "src")
        )
          controller.abort(stopped);
        return result;
      },
      async open(path, flags) {
        const handle = await fs.open(path, flags);
        handles.add(handle);
        const close = handle.close.bind(handle);
        handle.close = async () => {
          try {
            await close();
          } finally {
            handles.delete(handle);
          }
        };
        const read = handle.read.bind(handle);
        handle.read = async (...args) => {
          const result = await read(...args);
          if (cancelRead && path.endsWith("/input.txt")) {
            reads += 1;
            controller.abort(stopped);
          }
          return result;
        };
        return handle;
      },
    },
  });
  const declarations = {
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
    inspectionPaths: ["src"],
  };
  cancelDiscovery = true;
  await assert.rejects(
    service.inspect(declarations, { signal: controller.signal }),
    (error) => error === stopped,
  );
  assert.equal(handles.size, 0);
  cancelDiscovery = false;
  const inspection = await service.inspect(declarations);
  controller = new AbortController();
  cancelRead = true;
  await assert.rejects(
    service.snapshot({ inspection, signal: controller.signal }),
    (error) => error === stopped,
  );
  assert.equal(reads, 1);
  assert.equal(handles.size, 0);
  cancelRead = false;
  const progress = [];
  await service.snapshot({
    inspection,
    onProgress: (entry) => {
      progress.push(entry);
    },
  });
  assert.ok(progress.some(({ phase }) => phase === "capture"));
  assert.ok(
    progress.some(
      (entry, index) =>
        index > 0 &&
        entry.phase === "capture" &&
        progress[index - 1].phase === "capture",
    ),
  );
  assert.ok(
    progress.every(
      (entry, index) =>
        Object.isFrozen(entry) &&
        Object.keys(entry).join(",") === "phase,completed" &&
        (index === 0 || progress[index - 1].completed < entry.completed),
    ),
  );
  assert.ok(
    progress.every(
      (entry, index) =>
        index === 0 ||
        entry.phase !== progress[index - 1].phase ||
        entry.completed % 128 === 0,
    ),
  );
});

test("confined input reads reject leaf substitution before consuming content", async (t) => {
  const f = await fixture(t);
  const path = join(f.workspacePath, "task.md");
  await fs.writeFile(path, "declared input\n");
  const outside = join(f.root, "outside.md");
  await fs.writeFile(outside, "undeclared input\n");
  let opened = false;
  const service = createWorkspaceService({
    fileSystem: {
      ...fs,
      async open(candidate, flags) {
        if (candidate.endsWith("/task.md")) {
          opened = true;
          assert.ok(flags & constants.O_NOFOLLOW);
          assert.ok(flags & constants.O_NONBLOCK);
          await fs.rm(path);
          await fs.symlink(outside, path);
        }
        return fs.open(candidate, flags);
      },
    },
  });
  await assert.rejects(
    service.readFile({ path, projectPath: f.workspacePath }),
    unsafe("ERR_WORKSPACE_INSPECTION"),
  );
  assert.equal(opened, true);
});

test("ordinary directory snapshots bind external reads, preserve unrelated files and grant only declared outputs", async (t) => {
  const f = await fixture(t);
  await fs.mkdir(join(f.root, "reference"));
  await fs.writeFile(join(f.root, "reference", "source.txt"), "source\n");
  await fs.writeFile(join(f.workspacePath, "input.md"), "criteria\n");
  await fs.symlink("input.md", join(f.workspacePath, "input-link.md"));
  await fs.writeFile(join(f.workspacePath, "unrelated.txt"), "keep\n");
  const service = createWorkspaceService();
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
    inputPaths: ["input.md", "./input.md"],
    sourcePaths: [
      "../reference/source.txt",
      "../reference",
      "../reference/./source.txt",
    ],
    outputPaths: ["result/report.md"],
  });
  assert.deepEqual(inspection.inputPaths, [join(f.workspacePath, "input.md")]);
  assert.deepEqual(inspection.sourcePaths, [join(f.root, "reference")]);
  assert.deepEqual(inspection.outputPaths, [
    join(f.workspacePath, "result/report.md"),
  ]);
  assert.ok(Object.isFrozen(inspection.bindings));
  const before = await service.snapshot({ inspection });
  assert.equal(
    before.entries.find(
      (entry) => entry.path === join(f.workspacePath, "input-link.md"),
    ).kind,
    "symlink",
  );
  const repeated = await service.snapshot({ inspection });
  assert.equal(before.contentFingerprint, repeated.contentFingerprint);
  assert.equal(before.identityFingerprint, repeated.identityFingerprint);
  await fs.mkdir(join(f.workspacePath, "result"));
  await fs.writeFile(join(f.workspacePath, "result/report.md"), "accepted\n");
  const after = await service.snapshot({ inspection });
  service.assertUnchanged({ before, after, allowOutputs: true });
  assert.throws(
    () => service.assertUnchanged({ before, after }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
  await fs.writeFile(join(f.workspacePath, "result/sibling.md"), "unrelated\n");
  const sibling = await service.snapshot({ inspection });
  assert.throws(
    () =>
      service.assertUnchanged({ before, after: sibling, allowOutputs: true }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
  await fs.rm(join(f.workspacePath, "result/sibling.md"));
  await fs.writeFile(join(f.workspacePath, "unrelated.txt"), "unexpected\n");
  const unrelated = await service.snapshot({ inspection });
  assert.throws(
    () =>
      service.assertUnchanged({ before, after: unrelated, allowOutputs: true }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
  await fs.writeFile(
    join(f.root, "reference", "source.txt"),
    "changed source\n",
  );
  const sourceChanged = await service.snapshot({ inspection });
  assert.throws(
    () =>
      service.assertUnchanged({
        before: unrelated,
        after: sourceChanged,
        allowOutputs: true,
      }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
});

test("read-only guards detect content and equal-byte identity drift", async (t) => {
  const f = await fixture(t);
  const path = join(f.workspacePath, "source.txt");
  await fs.writeFile(path, "first\n");
  const service = createWorkspaceService();
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
  });
  const before = await service.snapshot({ inspection });
  await fs.writeFile(path, "second\n");
  const changed = await service.snapshot({ inspection });
  assert.notEqual(before.contentFingerprint, changed.contentFingerprint);
  assert.throws(
    () => service.assertUnchanged({ before, after: changed }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
  await fs.writeFile(join(f.workspacePath, "replacement"), "second\n");
  await fs.rename(join(f.workspacePath, "replacement"), path);
  const replaced = await service.snapshot({ inspection });
  assert.equal(changed.contentFingerprint, replaced.contentFingerprint);
  assert.notEqual(changed.identityFingerprint, replaced.identityFingerprint);
  assert.throws(
    () => service.assertUnchanged({ before: changed, after: replaced }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
});

test("compact baselines omit per-entry evidence yet detect source and control drift", async (t) => {
  const f = await fixture(t);
  const path = join(f.workspacePath, "source.txt");
  await fs.writeFile(path, "first\n");
  await executeFile("git", ["init", "--quiet", f.workspacePath]);
  const service = createWorkspaceService();
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
  });
  const capture = async () => {
    const snapshot = await service.snapshot({ inspection });
    return { snapshot, baseline: service.snapshotBaseline(snapshot) };
  };
  const drifted = (before, after) =>
    assert.throws(
      () => service.assertUnchanged({ before, after }),
      unsafe("ERR_WORKSPACE_DRIFT"),
    );
  const { snapshot: full, baseline } = await capture();
  assert.ok(
    full.entries.some(({ path: entry }) =>
      entry.startsWith(`${f.workspacePath}/.git/`),
    ),
  );
  assert.equal(baseline.entryCount, full.entries.length);
  assert.equal(baseline.contentFingerprint, full.contentFingerprint);
  assert.equal(baseline.identityFingerprint, full.identityFingerprint);
  for (const field of ["entries", "linkResolutions"])
    assert.equal(Object.hasOwn(baseline, field), false);
  service.assertUnchanged({
    before: baseline,
    after: (await capture()).snapshot,
  });

  await fs.writeFile(path, "second\n");
  const content = await capture();
  drifted(baseline, content.snapshot);
  drifted(full, content.snapshot);
  await fs.writeFile(join(f.workspacePath, "replacement"), "second\n");
  await fs.rename(join(f.workspacePath, "replacement"), path);
  const replaced = await capture();
  assert.equal(
    replaced.baseline.contentFingerprint,
    content.baseline.contentFingerprint,
  );
  drifted(content.baseline, replaced.snapshot);
  await fs.writeFile(join(f.workspacePath, ".git", "description"), "changed\n");
  drifted(replaced.baseline, (await capture()).snapshot);

  const current = await capture();
  service.assertUnchanged({
    before: current.baseline,
    after: current.snapshot,
  });
  for (const [before, allowOutputs] of [
    [{ ...current.baseline, entriesHash: "invalid" }, false],
    [{ ...current.baseline, entryCount: -1 }, false],
    [{ ...current.baseline, linkResolutions: [] }, false],
    [current.baseline, true],
  ])
    assert.throws(
      () =>
        service.assertUnchanged({
          before,
          after: current.snapshot,
          allowOutputs,
        }),
      (error) => unsafe()(error) && error.code !== "ERR_WORKSPACE_DRIFT",
    );
});

test("output baselines partition complete capture and derive only covered missing roots", async (t) => {
  const f = await fixture(t);
  const source = join(f.workspacePath, "source.txt");
  const control = join(f.workspacePath, ".agents", "guide.md");
  const reports = join(f.workspacePath, "reports");
  await fs.writeFile(source, "first\n");
  await fs.mkdir(join(f.workspacePath, ".agents"));
  await fs.writeFile(control, "protected\n");
  await fs.mkdir(join(f.workspacePath, "vendor"));
  const service = createWorkspaceService();
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
    outputPaths: ["reports"],
  });
  const capture = async () => {
    const snapshot = await service.snapshot({ inspection });
    return { snapshot, baseline: service.outputBaseline(snapshot) };
  };
  const partition = ({ remainderCount, remainderHash }) => ({
    remainderCount,
    remainderHash,
  });

  const absent = await capture();
  const entries = structuredClone(absent.snapshot.entries);
  assert.equal(
    entries.some(({ path }) => path === reports),
    false,
  );
  assert.deepEqual(absent.snapshot.entries, entries);
  const { remainderCount, remainderHash, outputs, ...compact } =
    absent.baseline;
  assert.deepEqual(compact, service.snapshotBaseline(absent.snapshot));
  assert.equal(remainderCount, entries.length);
  assert.equal(remainderHash, compact.entriesHash);
  assert.deepEqual(outputs, [
    {
      path: reports,
      entry: {
        path: reports,
        kind: "missing",
        mode: null,
        size: 0,
        hash: null,
      },
      descendantCount: 0,
      descendantsHash: outputs[0].descendantsHash,
    },
  ]);

  await fs.mkdir(reports);
  const created = await capture();
  for (const outputPaths of [
    [`${f.workspacePath}/./reports`, reports],
    Array(1),
  ]) {
    assert.throws(
      () => service.outputBaseline({ ...created.snapshot, outputPaths }),
      unsafe("ERR_WORKSPACE_PATH"),
    );
  }
  assert.equal(created.baseline.outputs[0].entry.kind, "directory");
  assert.equal(created.baseline.outputs[0].descendantCount, 0);
  assert.equal(
    created.baseline.outputs[0].descendantsHash,
    outputs[0].descendantsHash,
  );
  assert.deepEqual(partition(created.baseline), partition(absent.baseline));
  await fs.writeFile(join(reports, "summary.md"), "result\n");
  const written = await capture();
  assert.equal(written.baseline.outputs[0].descendantCount, 1);
  assert.notEqual(written.baseline.entriesHash, created.baseline.entriesHash);
  assert.deepEqual(partition(written.baseline), partition(absent.baseline));

  await fs.writeFile(source, "second\n");
  const edited = await capture();
  assert.notEqual(
    edited.baseline.remainderHash,
    written.baseline.remainderHash,
  );
  assert.deepEqual(edited.baseline.outputs, written.baseline.outputs);
  await fs.writeFile(control, "changed\n");
  const controlled = await capture();
  assert.notEqual(
    controlled.baseline.remainderHash,
    edited.baseline.remainderHash,
  );

  service.assertUnchanged({
    before: controlled.baseline,
    after: controlled.snapshot,
  });
  await fs.writeFile(join(reports, "summary.md"), "changed\n");
  const output = await capture();
  assert.throws(
    () =>
      service.assertUnchanged({
        before: controlled.baseline,
        after: output.snapshot,
      }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
  const [record] = output.baseline.outputs;
  const { outputs: _outputs, ...withoutOutputs } = output.baseline;
  for (const [before, allowOutputs] of [
    [output.baseline, true],
    [{ ...output.baseline, remainderHash: "invalid" }, false],
    [{ ...output.baseline, remainderCount: -1 }, false],
    [withoutOutputs, false],
    [{ ...output.baseline, outputs: [] }, false],
    [{ ...output.baseline, outputs: [{ ...record, path: source }] }, false],
    [
      { ...output.baseline, outputs: [{ ...record, descendantCount: 1.5 }] },
      false,
    ],
    [
      { ...output.baseline, outputs: [{ ...record, descendantsHash: "" }] },
      false,
    ],
  ])
    assert.throws(
      () =>
        service.assertUnchanged({
          before,
          after: output.snapshot,
          allowOutputs,
        }),
      (error) => unsafe()(error) && error.code !== "ERR_WORKSPACE_DRIFT",
    );

  const nested = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
    outputPaths: ["generated/reports"],
  });
  service.outputBaseline(await service.snapshot({ inspection: nested }));
  await fs.writeFile(join(f.workspacePath, "generated"), "blocker\n");
  await assert.rejects(service.snapshot({ inspection: nested }), unsafe());
  // The projection itself treats a captured file ancestor as a blocker.
  const blocked = {
    ...(await capture()).snapshot,
    outputPaths: [join(f.workspacePath, "generated", "reports")],
  };
  assert.throws(() => service.outputBaseline(blocked), unsafe());
  const uncovered = {
    ...blocked,
    outputPaths: [join(f.workspacePath, "absent")],
  };
  service.outputBaseline(uncovered);
  assert.throws(
    () =>
      service.outputBaseline({
        ...uncovered,
        entries: uncovered.entries.filter(
          ({ path }) => path !== f.workspacePath,
        ),
      }),
    unsafe(),
  );

  for (const scope of [
    { inspectionPaths: ["source.txt"] },
    { excludePaths: ["vendor"] },
  ]) {
    const scoped = await service.inspect({
      workspacePath: f.workspacePath,
      stateRoot: f.stateRoot,
      ...scope,
    });
    const snapshot = await service.snapshot({ inspection: scoped });
    assert.ok(snapshot.inspectionPaths !== undefined);
    assert.throws(() => service.outputBaseline(snapshot), unsafe());
  }
});

test("snapshot filenames preserve leading Unicode byte-order marks", async (t) => {
  const f = await fixture(t);
  const path = join(f.workspacePath, "\ufeffsource.txt");
  await fs.writeFile(path, "protected\n");
  await fs.writeFile(join(f.workspacePath, "source.txt"), "unrelated\n");
  const service = createWorkspaceService();
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
  });
  const before = await service.snapshot({ inspection });
  assert.ok(before.entries.some((entry) => entry.path === path));
  await fs.writeFile(path, "changed\n");
  const after = await service.snapshot({ inspection });
  assert.notEqual(before.contentFingerprint, after.contentFingerprint);
  assert.throws(
    () => service.assertUnchanged({ before, after }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
});

test("output admission rejects protected overlap in both directions and never promotes reads", async (t) => {
  const f = await fixture(t);
  await fs.mkdir(join(f.workspacePath, "data"));
  await fs.writeFile(join(f.workspacePath, "data", "input.md"), "input\n");
  const service = createWorkspaceService();
  const base = { workspacePath: f.workspacePath, stateRoot: f.stateRoot };
  for (const declarations of [
    { inputPaths: ["data/input.md"], outputPaths: ["data"] },
    { sourcePaths: ["data"], outputPaths: ["data/new.md"] },
    { configurationPaths: ["data/input.md"], outputPaths: ["data/input.md"] },
    { artifactPaths: ["artifacts"], outputPaths: ["artifacts/report.md"] },
    { infrastructurePaths: ["infra"], outputPaths: ["infra"] },
    { taskPath: "data", outputPaths: ["data/new.md"] },
    { outputPaths: ["../escaped.md"] },
    { outputPaths: ["."] },
    { outputPaths: ["new/.git/config"] },
    { sourcePaths: [".", "data"], outputPaths: ["new.md"] },
    { sourcePaths: ["https://example.invalid/source"] },
    { unexpected: true },
    { sourcePaths: null },
  ])
    await assert.rejects(
      service.inspect({ ...base, ...declarations }),
      unsafe(),
    );
});

test("state storage is disjoint from workspace, task and infrastructure even at missing destinations", async (t) => {
  const f = await fixture(t);
  const service = createWorkspaceService();
  for (const declarations of [
    { stateRoot: join(f.workspacePath, "state") },
    { stateRoot: f.root },
    { stateRoot: f.stateRoot, taskPath: "../state/tasks" },
    { stateRoot: f.stateRoot, infrastructurePaths: ["../state/infra"] },
  ])
    await assert.rejects(
      service.inspect({ workspacePath: f.workspacePath, ...declarations }),
      unsafe(),
    );
  await fs.symlink(f.root, join(f.workspacePath, "alias"));
  await assert.rejects(
    service.inspect({
      workspacePath: f.workspacePath,
      stateRoot: join(f.workspacePath, "alias/state"),
    }),
    unsafe(),
  );
});

test("filesystem discovery protects ancestor Git pointers, shared metadata and nested provider controls without Git", async (t) => {
  const f = await fixture(t);
  const gitDirectory = join(f.root, "metadata", "worktrees", "child");
  const common = join(f.root, "shared metadata ");
  await fs.mkdir(gitDirectory, { recursive: true });
  await fs.mkdir(common);
  await fs.writeFile(
    join(f.root, ".git"),
    "gitdir: metadata/worktrees/child\n",
  );
  await fs.writeFile(
    join(gitDirectory, "commondir"),
    "../../../shared metadata \r\n",
  );
  await fs.writeFile(join(common, "config"), "configuration\n");
  await fs.mkdir(join(f.workspacePath, "nested", ".codex"), {
    recursive: true,
  });
  await fs.mkdir(join(f.workspacePath, ".claude"));
  const service = createWorkspaceService();
  const options = {
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
    outputPaths: ["result.md"],
  };
  const inspection = await service.inspect(options);
  await assert.rejects(
    service.inspect({ ...options, stateRoot: join(common, "state") }),
    unsafe(),
  );
  for (const path of [
    join(f.root, ".git"),
    gitDirectory,
    common,
    join(f.workspacePath, "nested/.codex"),
    join(f.workspacePath, ".claude"),
  ])
    assert.ok(inspection.controlPaths.includes(path), path);
  const before = await service.snapshot({ inspection });
  await fs.writeFile(join(common, "config"), "changed\n");
  const after = await service.snapshot({ inspection });
  assert.throws(
    () => service.assertUnchanged({ before, after, allowOutputs: true }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
  await assert.rejects(
    service.inspect({ ...options, outputPaths: ["nested"] }),
    unsafe(),
  );
  await fs.writeFile(join(f.root, ".git"), "not a git pointer\n");
  await assert.rejects(service.inspect(options), unsafe());
  await fs.rm(join(f.root, ".git"));
  await fs.mkdir(join(f.root, ".git"));
  await fs.writeFile(join(f.root, ".git", "HEAD"), "ref: refs/heads/main\n");
  const ordinaryRepository = await service.inspect(options);
  const ordinarySnapshot = await service.snapshot({
    inspection: ordinaryRepository,
  });
  assert.ok(
    ordinarySnapshot.entries.some(
      (entry) => entry.path === join(f.root, ".git", "HEAD"),
    ),
  );
});

test("workspace roots cannot be inside provider controls outside Git repositories", async (t) => {
  const f = await fixture(t);
  const workspacePath = join(f.root, ".codex", "project");
  await fs.mkdir(workspacePath, { recursive: true });
  await assert.rejects(
    createWorkspaceService().inspect({
      workspacePath,
      stateRoot: f.stateRoot,
    }),
    unsafe(),
  );
});

test("Git pointers nested in protected controls bind external and shared metadata", async (t) => {
  for (const placement of ["workspace", "enclosing", "metadata"]) {
    const f = await fixture(t);
    if (placement === "enclosing") await fs.mkdir(join(f.root, ".git"));
    const control =
      placement === "enclosing"
        ? join(f.root, ".agents")
        : join(f.workspacePath, placement === "metadata" ? ".git" : ".agents");
    if (placement === "metadata") {
      await fs.mkdir(join(control, "objects"), { recursive: true });
      await fs.mkdir(join(control, "refs"));
      await fs.writeFile(join(control, "HEAD"), "ref: refs/heads/main\n");
    }
    const packagePath =
      placement === "enclosing" ? control : join(control, "skills", "package");
    const gitDirectory = join(f.root, "metadata", "worktrees", "package");
    const common = join(f.root, "shared");
    const dependency = join(f.root, "dependency");
    await fs.mkdir(packagePath, { recursive: true });
    await fs.mkdir(join(gitDirectory, "nested"), { recursive: true });
    await fs.mkdir(common);
    await fs.mkdir(dependency);
    await fs.writeFile(join(packagePath, ".git"), `gitdir: ${gitDirectory}\n`);
    await fs.writeFile(join(gitDirectory, "commondir"), `${common}\n`);
    await fs.writeFile(join(gitDirectory, "HEAD"), "ref: refs/heads/main\n");
    await fs.writeFile(
      join(gitDirectory, "nested", ".git"),
      `gitdir: ${dependency}\n`,
    );
    await fs.writeFile(join(dependency, "HEAD"), "ref: refs/heads/main\n");
    await fs.writeFile(join(common, "config"), "configuration\n");
    const service = createWorkspaceService();
    const options = {
      workspacePath: f.workspacePath,
      stateRoot: f.stateRoot,
      outputPaths: ["report.md"],
    };
    const inspection = await service.inspect(options);
    assert.ok(inspection.controlPaths.includes(gitDirectory));
    assert.ok(inspection.controlPaths.includes(common));
    assert.ok(inspection.controlPaths.includes(dependency));
    await assert.rejects(
      service.inspect({ ...options, stateRoot: join(common, "state") }),
      unsafe(),
    );
    let before = await service.snapshot({ inspection });
    for (const path of [
      join(gitDirectory, "HEAD"),
      join(common, "config"),
      join(dependency, "HEAD"),
    ]) {
      await fs.writeFile(path, "changed\n");
      const after = await service.snapshot({ inspection });
      assert.notEqual(before.contentFingerprint, after.contentFingerprint);
      assert.notEqual(before.identityFingerprint, after.identityFingerprint);
      assert.throws(
        () => service.assertUnchanged({ before, after, allowOutputs: true }),
        unsafe("ERR_WORKSPACE_DRIFT"),
      );
      before = after;
    }
  }
});

test("state ancestors exclude unrelated control trees without adding snapshot scope", async (t) => {
  const f = await fixture(t);
  const unrelated = join(f.root, "unrelated");
  await fs.mkdir(unrelated);
  const service = createWorkspaceService();
  for (const name of [".git", ".agents"]) {
    const control = join(unrelated, name);
    await fs.mkdir(control);
    await assert.rejects(
      service.inspect({
        workspacePath: f.workspacePath,
        stateRoot: join(control, "runner-state"),
      }),
      unsafe(),
    );
  }
  const providerStorage = join(unrelated, "provider-storage");
  await fs.mkdir(providerStorage);
  await fs.symlink(providerStorage, join(unrelated, ".codex"));
  await assert.rejects(
    service.inspect({
      workspacePath: f.workspacePath,
      stateRoot: providerStorage,
    }),
    unsafe(),
  );
  const bare = join(unrelated, "metadata");
  await fs.mkdir(join(bare, "objects"), { recursive: true });
  await fs.mkdir(join(bare, "refs"));
  await fs.writeFile(join(bare, "HEAD"), "ref: refs/heads/main\n");
  await assert.rejects(
    service.inspect({
      workspacePath: f.workspacePath,
      stateRoot: join(bare, "runner-state"),
    }),
    unsafe(),
  );
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: join(unrelated, "state"),
  });
  assert.deepEqual(inspection.readPaths, [f.workspacePath]);
  assert.ok(
    !inspection.controlPaths.some((path) => path.startsWith(unrelated)),
  );
  const before = await service.snapshot({ inspection });
  assert.ok(!before.entries.some((entry) => entry.path.startsWith(unrelated)));
  await fs.writeFile(join(unrelated, ".git", "HEAD"), "changed\n");
  const after = await service.snapshot({ inspection });
  service.assertUnchanged({ before, after });
  await fs.rm(join(unrelated, ".git"), { recursive: true });
  await fs.mkdir(join(unrelated, "worktree-metadata"));
  await fs.writeFile(join(unrelated, ".git"), "gitdir: worktree-metadata\n");
  await fs.writeFile(
    join(unrelated, "worktree-metadata", "commondir"),
    "../state\n",
  );
  await fs.mkdir(inspection.stateRoot);
  await assert.rejects(
    service.inspect({
      workspacePath: f.workspacePath,
      stateRoot: inspection.stateRoot,
    }),
    unsafe(),
  );
});

test("state-ancestor Git pointers protect workspace metadata without capturing unrelated storage", async (t) => {
  const f = await fixture(t);
  const unrelated = join(f.root, "unrelated");
  const metadata = join(f.workspacePath, "metadata");
  const shared = join(f.workspacePath, "shared");
  const external = join(unrelated, "metadata");
  await fs.mkdir(unrelated);
  for (const path of [metadata, shared, external]) await fs.mkdir(path);
  await fs.writeFile(join(metadata, "commondir"), `${external}\n`);
  await fs.writeFile(join(external, "HEAD"), "ref: refs/heads/main\n");
  const service = createWorkspaceService();
  const options = {
    workspacePath: f.workspacePath,
    stateRoot: join(unrelated, "state"),
  };
  for (const gitDirectory of [metadata, external]) {
    await fs.writeFile(join(unrelated, ".git"), `gitdir: ${gitDirectory}\n`);
    if (gitDirectory === external)
      await fs.writeFile(join(external, "commondir"), `${shared}\n`);
    const protectedPath = gitDirectory === metadata ? metadata : shared;
    const head = join(protectedPath, "HEAD");
    await fs.writeFile(head, "ref: refs/heads/main\n");
    for (const output of [protectedPath, head])
      await assert.rejects(
        service.inspect({ ...options, outputPaths: [output] }),
        unsafe(),
      );
    const inspection = await service.inspect({
      ...options,
      outputPaths: ["report.md"],
    });
    assert.ok(inspection.controlPaths.includes(protectedPath));
    const before = await service.snapshot({ inspection });
    assert.ok(
      !before.entries.some((entry) => entry.path.startsWith(unrelated)),
    );
    await fs.writeFile(head, "ref: refs/heads/changed\n");
    const after = await service.snapshot({ inspection });
    assert.throws(
      () => service.assertUnchanged({ before, after, allowOutputs: true }),
      unsafe("ERR_WORKSPACE_DRIFT"),
    );
  }
});

test("state-only metadata traversal follows nested Git pointers without adding snapshot scope", async (t) => {
  const f = await fixture(t);
  const unrelated = join(f.root, "unrelated");
  const metadata = join(f.root, "metadata");
  const shared = join(f.root, "shared");
  const stateRoot = join(unrelated, "state");
  for (const path of [stateRoot, metadata, shared])
    await fs.mkdir(path, { recursive: true });
  await fs.writeFile(join(unrelated, ".git"), `gitdir: ${metadata}\n`);
  await fs.writeFile(join(metadata, "commondir"), `${shared}\n`);
  await fs.writeFile(join(shared, "HEAD"), "ref: refs/heads/main\n");
  const service = createWorkspaceService();
  const options = { workspacePath: f.workspacePath, stateRoot };
  for (const parent of [metadata, shared]) {
    const nested = join(parent, "nested");
    await fs.mkdir(nested);
    const pointer = join(nested, ".git");
    await fs.writeFile(pointer, `gitdir: ${stateRoot}\n`);
    await assert.rejects(service.inspect(options), unsafe());
    // A safe cycle still needs bounded traversal, without exporting its reads.
    await fs.writeFile(pointer, `gitdir: ${metadata}\n`);
  }
  const inspection = await service.inspect(options);
  assert.deepEqual(inspection.readPaths, [f.workspacePath]);
  for (const path of [unrelated, metadata, shared])
    assert.ok(!inspection.controlPaths.includes(path));
  const before = await service.snapshot({ inspection });
  for (const path of [unrelated, metadata, shared])
    assert.ok(!before.entries.some((entry) => entry.path.startsWith(path)));
  await fs.writeFile(join(shared, "HEAD"), "ref: refs/heads/changed\n");
  const after = await service.snapshot({ inspection });
  service.assertUnchanged({ before, after });
});

test("repository-contained snapshots bind cross-control skill links without permitting unbound hops", async (t) => {
  const f = await fixture(t);
  await fs.mkdir(join(f.root, ".git"));
  const skills = join(f.root, ".agents", "skills");
  await fs.mkdir(skills, { recursive: true });
  await fs.writeFile(join(skills, "guide.md"), "instructions\n");
  await fs.mkdir(join(f.root, ".claude"));
  const link = join(f.root, ".claude", "skills");
  await fs.symlink("../.agents/skills", link);
  const service = createWorkspaceService();
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
    outputPaths: ["report.md"],
  });
  const before = await service.snapshot({ inspection });
  assert.equal(
    before.entries.find((entry) => entry.path === link).kind,
    "symlink",
  );
  await fs.writeFile(join(skills, "guide.md"), "changed instructions\n");
  const after = await service.snapshot({ inspection });
  assert.throws(
    () => service.assertUnchanged({ before, after, allowOutputs: true }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
  await fs.mkdir(join(f.root, "unbound"));
  await fs.rm(link);
  await fs.symlink("../unbound/../.agents/skills", link);
  await assert.rejects(service.snapshot({ inspection }), unsafe());
});

test("bare Git metadata is protected at workspace roots, ancestors and nested outputs", async (t) => {
  const f = await fixture(t);
  const bare = join(f.workspacePath, "cache.git");
  await fs.mkdir(join(bare, "objects"), { recursive: true });
  await fs.mkdir(join(bare, "refs"));
  await fs.writeFile(join(bare, "HEAD"), "ref: refs/heads/main\n");
  await fs.writeFile(join(bare, "config"), "[core]\n\tbare = true\n");
  const service = createWorkspaceService();
  const options = { workspacePath: f.workspacePath, stateRoot: f.stateRoot };
  for (const output of ["cache.git/HEAD", "cache.git/refs", "cache.git"])
    await assert.rejects(
      service.inspect({ ...options, outputPaths: [output] }),
      unsafe(),
    );
  await assert.rejects(
    service.inspect({ ...options, workspacePath: bare }),
    unsafe(),
  );
  const child = join(bare, "project");
  await fs.mkdir(child);
  await assert.rejects(
    service.inspect({ ...options, workspacePath: child }),
    unsafe(),
  );
  const inspection = await service.inspect({
    ...options,
    outputPaths: ["result.md"],
  });
  assert.ok(inspection.controlPaths.includes(bare));
  const before = await service.snapshot({ inspection });
  await fs.writeFile(join(bare, "HEAD"), "ref: refs/heads/changed\n");
  const after = await service.snapshot({ inspection });
  assert.throws(
    () => service.assertUnchanged({ before, after, allowOutputs: true }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
});

test("non-Git ancestor provider controls exclude state without granting snapshot reads", async (t) => {
  const f = await fixture(t);
  const control = join(f.root, ".codex");
  await fs.mkdir(control);
  await fs.writeFile(join(control, "settings.json"), "{}\n");
  const service = createWorkspaceService();
  await assert.rejects(
    service.inspect({
      workspacePath: f.workspacePath,
      stateRoot: join(control, "runner-state"),
    }),
    unsafe(),
  );
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
  });
  assert.ok(!inspection.controlPaths.includes(control));
  const before = await service.snapshot({ inspection });
  assert.ok(!before.entries.some((entry) => entry.path.startsWith(control)));
  await fs.writeFile(join(control, "settings.json"), '{"changed":true}\n');
  const after = await service.snapshot({ inspection });
  service.assertUnchanged({ before, after });
});

test("ancestor provider aliases exclude canonical state overlap without granting snapshot reads", async (t) => {
  const f = await fixture(t);
  const storage = join(f.root, "storage");
  const provider = join(storage, "provider");
  const control = join(f.root, ".codex");
  await fs.mkdir(provider, { recursive: true });
  await fs.writeFile(join(provider, "settings.json"), "{}\n");
  await fs.symlink(provider, control);
  const service = createWorkspaceService();
  for (const stateRoot of [storage, provider, join(provider, "state")])
    await assert.rejects(
      service.inspect({ workspacePath: f.workspacePath, stateRoot }),
      unsafe(),
    );
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
  });
  assert.ok(!inspection.controlPaths.includes(control));
  assert.ok(!inspection.controlPaths.includes(provider));
  const before = await service.snapshot({ inspection });
  assert.ok(!before.entries.some((entry) => entry.path.startsWith(provider)));
  await fs.writeFile(join(provider, "settings.json"), '{"changed":true}\n');
  const after = await service.snapshot({ inspection });
  service.assertUnchanged({ before, after });
});

test("ancestor provider alias resolution tolerates unrelated sibling creation but rejects directory replacement", async (t) => {
  for (const replace of [false, true]) {
    await t.test(replace ? "replacement" : "sibling creation", async (t) => {
      const f = await fixture(t);
      const provider = join(f.root, "provider-storage");
      await fs.mkdir(provider);
      await fs.symlink(provider, join(f.root, ".codex"));
      let mutate = true;
      const service = createWorkspaceService({
        fileSystem: {
          ...fs,
          async lstat(path, options) {
            const stat = await fs.lstat(path, options);
            if (mutate && path === provider) {
              mutate = false;
              if (replace) {
                await fs.rename(provider, `${provider}-previous`);
                await fs.mkdir(provider);
              } else await fs.mkdir(join(f.root, "unrelated"));
            }
            return stat;
          },
        },
      });
      const inspected = service.inspect({
        workspacePath: f.workspacePath,
        stateRoot: f.stateRoot,
      });
      if (replace)
        await assert.rejects(inspected, unsafe("ERR_WORKSPACE_SNAPSHOT_RACE"));
      else {
        const inspection = await inspected;
        assert.deepEqual(inspection.readPaths, [f.workspacePath]);
        assert.ok(!inspection.controlPaths.includes(provider));
      }
      assert.equal(mutate, false);
    });
  }
});

test("ancestor provider aliases protect canonical workspace targets from output authority", async (t) => {
  const f = await fixture(t);
  const storage = join(f.workspacePath, "storage");
  const control = join(f.root, ".codex");
  await fs.mkdir(storage);
  await fs.writeFile(join(storage, "config.toml"), "setting = true\n");
  await fs.symlink(storage, control);
  const service = createWorkspaceService();
  const options = { workspacePath: f.workspacePath, stateRoot: f.stateRoot };
  for (const output of ["storage/config.toml", "storage"])
    await assert.rejects(
      service.inspect({ ...options, outputPaths: [output] }),
      unsafe(),
    );
  const inspection = await service.inspect({
    ...options,
    outputPaths: ["report.md"],
  });
  assert.ok(inspection.controlPaths.includes(storage));
  assert.ok(!inspection.controlPaths.includes(control));
  const before = await service.snapshot({ inspection });
  await fs.writeFile(join(storage, "config.toml"), "setting = false\n");
  const after = await service.snapshot({ inspection });
  assert.throws(
    () => service.assertUnchanged({ before, after, allowOutputs: true }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
  await fs.rm(control);
  await fs.symlink(f.workspacePath, control);
  await assert.rejects(service.inspect(options), unsafe());
});

test("ancestor provider aliases cannot traverse writable output intermediaries", async (t) => {
  const f = await fixture(t);
  const area = join(f.root, "area");
  await fs.mkdir(area);
  const workspacePath = join(area, "project");
  await fs.rename(f.workspacePath, workspacePath);
  const output = join(workspacePath, "out");
  await fs.mkdir(join(output, "branch", "deep"), { recursive: true });
  const storage = join(area, "storage");
  const alternate = join(f.root, "storage");
  await fs.mkdir(storage);
  await fs.mkdir(alternate);
  await fs.writeFile(join(storage, "config.toml"), "setting = true\n");
  const bridge = join(output, "bridge");
  await fs.symlink("branch/deep", bridge);
  const control = join(f.root, ".codex");
  await fs.symlink("area/project/out/bridge/../../../../storage", control);
  assert.equal(await fs.realpath(control), storage);
  const service = createWorkspaceService();
  const options = { workspacePath, stateRoot: f.stateRoot };
  await assert.rejects(
    service.inspect({ ...options, outputPaths: ["out"] }),
    unsafe(),
  );
  await fs.rm(bridge);
  await fs.symlink("branch", bridge);
  assert.equal(await fs.realpath(control), alternate);
  await assert.rejects(
    service.inspect({ ...options, outputPaths: ["out"] }),
    unsafe(),
  );
  const inspection = await service.inspect({
    ...options,
    outputPaths: ["report.md"],
  });
  for (const path of [control, storage, alternate])
    assert.ok(!inspection.controlPaths.includes(path));
  const snapshot = await service.snapshot({ inspection });
  for (const path of [control, storage, alternate])
    assert.ok(!snapshot.entries.some((entry) => entry.path.startsWith(path)));
});

test("controls-only queries reserve absent nested control destinations", async (t) => {
  const f = await fixture(t);
  const service = createWorkspaceService();
  const controls = [".git", ".codex", ".claude", ".agents", ".claude.json"];
  const paths = controls.map((name) => join("artifacts", name, "notes.md"));
  const protectedPaths = await service.inspectControls({
    workspacePath: f.workspacePath,
    paths,
    stateRoot: f.stateRoot,
  });
  for (const name of controls)
    assert.ok(
      protectedPaths.includes(join(f.workspacePath, "artifacts", name)),
    );
  assert.equal(
    await fs
      .stat(join(f.workspacePath, "artifacts"))
      .catch((error) => error.code),
    "ENOENT",
  );
});

test("internal provider-control directory aliases protect canonical targets and reject unsupported aliases", async (t) => {
  const query = (f, fileSystem) =>
    createWorkspaceService({ fileSystem }).inspectControls({
      workspacePath: f.workspacePath,
      paths: ["notes.md"],
      stateRoot: f.stateRoot,
    });
  for (const target of [".agents", "shared/provider"]) {
    await t.test(`accepts ${target}`, async (t) => {
      const f = await fixture(t);
      const canonical = join(f.workspacePath, target);
      const link = join(f.workspacePath, ".claude");
      await fs.mkdir(canonical, { recursive: true });
      await fs.symlink(target, link);
      const controls = await query(f);
      assert.ok(controls.includes(link));
      assert.ok(controls.includes(canonical));
      await assert.rejects(
        createWorkspaceService().inspect({
          workspacePath: f.workspacePath,
          stateRoot: f.stateRoot,
        }),
        {
          name: "WorkspaceSafetyError",
          message: "Workspace inspection cannot bind provider control aliases.",
        },
      );
    });
  }
  const parentTarget =
    "Provider control aliases must target a directory inside their parent.";
  const ordinaryContent =
    "Provider control aliases must resolve to ordinary content.";
  for (const [name, prepare, message] of [
    [
      "escaping",
      async (f) => {
        await fs.mkdir(join(f.root, "outside"));
        await fs.symlink("../outside", join(f.workspacePath, ".claude"));
      },
      parentTarget,
    ],
    [
      "dangling",
      (f) => fs.symlink("missing", join(f.workspacePath, ".claude")),
      ordinaryContent,
    ],
    [
      "cyclic",
      async (f) => {
        await fs.symlink(".codex", join(f.workspacePath, ".claude"));
        await fs.symlink(".claude", join(f.workspacePath, ".codex"));
      },
      "Provider control aliases are unsafe or cyclic.",
    ],
    [
      "regular file",
      async (f) => {
        await fs.writeFile(join(f.workspacePath, "settings.json"), "{}\n");
        await fs.symlink(
          "settings.json",
          join(f.workspacePath, ".claude.json"),
        );
      },
      "Provider control aliases must target a real directory.",
    ],
    [
      "fifo",
      async (f) => {
        await executeFile("mkfifo", [join(f.workspacePath, "pipe")]);
        await fs.symlink("pipe", join(f.workspacePath, ".claude"));
      },
      ordinaryContent,
    ],
    [
      "parent",
      (f) => fs.symlink(".", join(f.workspacePath, ".claude")),
      parentTarget,
    ],
    [
      "Git metadata",
      async (f) => {
        await fs.mkdir(join(f.workspacePath, ".git", "info"), {
          recursive: true,
        });
        await fs.symlink(".git/info", join(f.workspacePath, ".claude"));
      },
      "Provider control aliases cannot target Git metadata.",
    ],
    [
      "Git link",
      async (f) => {
        await fs.mkdir(join(f.workspacePath, "metadata"));
        await fs.symlink("metadata", join(f.workspacePath, ".git"));
      },
      "Git controls must be ordinary paths.",
    ],
    [
      "state overlap",
      async (f) => {
        await fs.mkdir(join(f.workspacePath, "shared"));
        await fs.symlink("shared", join(f.workspacePath, ".claude"));
        f.stateRoot = join(f.workspacePath, "shared", "state");
      },
      "State storage must be disjoint from discovered controls.",
    ],
  ])
    await t.test(`rejects ${name}`, async (t) => {
      const f = await fixture(t);
      await prepare(f);
      await assert.rejects(query(f), {
        name: "WorkspaceSafetyError",
        message,
      });
    });
  await t.test("rejects target replacement during resolution", async (t) => {
    const f = await fixture(t);
    const target = join(f.workspacePath, ".agents");
    await fs.mkdir(target);
    await fs.symlink(".agents", join(f.workspacePath, ".claude"));
    let replaced = false;
    await assert.rejects(
      query(f, {
        ...fs,
        async lstat(path, options) {
          const stat = await fs.lstat(path, options);
          if (!replaced && path === target) {
            replaced = true;
            await fs.rename(target, `${target}-previous`);
            await fs.mkdir(target);
          }
          return stat;
        },
      }),
      unsafe("ERR_WORKSPACE_SNAPSHOT_RACE"),
    );
    assert.equal(replaced, true);
  });
});

test("external reads bind enclosing and nested Git pointers, shared metadata and provider controls", async (t) => {
  const f = await fixture(t);
  const reference = join(f.root, "reference");
  const gitDirectory = join(f.workspacePath, "metadata");
  const common = join(f.root, "shared");
  const nested = join(reference, "nested");
  await fs.mkdir(join(reference, "content"), { recursive: true });
  await fs.mkdir(join(reference, ".codex"));
  await fs.mkdir(nested);
  await fs.mkdir(gitDirectory);
  await fs.mkdir(common);
  await fs.writeFile(join(reference, "content", "input.md"), "reference\n");
  await fs.writeFile(join(reference, ".git"), `gitdir: ${gitDirectory}\n`);
  await fs.writeFile(join(gitDirectory, "commondir"), `${common}\n`);
  await fs.writeFile(join(gitDirectory, "HEAD"), "ref: refs/heads/main\n");
  await fs.writeFile(join(common, "config"), "configuration\n");
  const service = createWorkspaceService();
  const options = {
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
    sourcePaths: [join(reference, "content", "input.md")],
  };
  for (const declarations of [
    { sourcePaths: options.sourcePaths },
    { inputPaths: options.sourcePaths },
  ]) {
    const base = { ...options, sourcePaths: [], ...declarations };
    await assert.rejects(
      service.inspect({ ...base, outputPaths: ["metadata/HEAD"] }),
      unsafe(),
    );
    await assert.rejects(
      service.inspect({ ...base, stateRoot: join(common, "state") }),
      unsafe(),
    );
  }
  const inspection = await service.inspect(options);
  for (const path of [
    join(reference, ".git"),
    join(reference, ".codex"),
    gitDirectory,
    common,
  ])
    assert.ok(inspection.controlPaths.includes(path), path);
  const before = await service.snapshot({ inspection });
  await fs.writeFile(join(common, "config"), "changed configuration\n");
  const after = await service.snapshot({ inspection });
  assert.throws(
    () => service.assertUnchanged({ before, after, allowOutputs: true }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
  await fs.writeFile(join(nested, ".git"), `gitdir: ${gitDirectory}\n`);
  await fs.rm(join(reference, ".git"));
  await assert.rejects(service.snapshot({ inspection }), unsafe());
  const nestedInspection = await service.inspect({
    ...options,
    sourcePaths: [reference],
  });
  assert.ok(nestedInspection.controlPaths.includes(join(nested, ".git")));
  assert.ok(nestedInspection.controlPaths.includes(gitDirectory));
});

test("symlink resolution cannot leave its declared tree through an external intermediate link", async (t) => {
  const f = await fixture(t);
  await fs.writeFile(join(f.workspacePath, "first.txt"), "first\n");
  await fs.writeFile(join(f.workspacePath, "second.txt"), "second\n");
  const intermediate = join(f.root, "intermediate");
  await fs.symlink(join(f.workspacePath, "first.txt"), intermediate);
  await fs.symlink(intermediate, join(f.workspacePath, "link"));
  const service = createWorkspaceService();
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
  });
  await assert.rejects(service.snapshot({ inspection }), unsafe());
  await fs.rm(intermediate);
  await fs.symlink(join(f.workspacePath, "second.txt"), intermediate);
  await assert.rejects(service.snapshot({ inspection }), unsafe());
  await fs.rm(join(f.workspacePath, "link"));
  await fs.symlink("first.txt", join(f.workspacePath, "local-link"));
  await fs.symlink("local-link", join(f.workspacePath, "link"));
  const before = await service.snapshot({ inspection });
  await fs.rm(join(f.workspacePath, "local-link"));
  await fs.symlink("second.txt", join(f.workspacePath, "local-link"));
  const after = await service.snapshot({ inspection });
  assert.notEqual(before.contentFingerprint, after.contentFingerprint);
  assert.throws(
    () => service.assertUnchanged({ before, after }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
});

test("read-only links cannot traverse mutable output intermediaries", async (t) => {
  const f = await fixture(t);
  const output = join(f.workspacePath, "data", "out");
  await fs.mkdir(join(output, "branch", "deep"), { recursive: true });
  await fs.writeFile(join(f.workspacePath, "source.txt"), "outer source\n");
  await fs.writeFile(
    join(f.workspacePath, "data", "source.txt"),
    "inner source\n",
  );
  const bridge = join(output, "bridge");
  await fs.symlink("branch/deep", bridge);
  const service = createWorkspaceService();
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
    outputPaths: ["data/out"],
  });
  const before = await service.snapshot({ inspection });
  const link = join(f.workspacePath, "read-link");
  await fs.symlink("data/out/bridge/../../../source.txt", link);
  assert.equal(
    await fs.realpath(link),
    join(f.workspacePath, "data", "source.txt"),
  );
  await assert.rejects(service.snapshot({ inspection }), unsafe());
  await fs.rm(bridge);
  await fs.symlink("branch", bridge);
  assert.equal(await fs.realpath(link), join(f.workspacePath, "source.txt"));
  await assert.rejects(service.snapshot({ inspection }), unsafe());
  await fs.rm(link);
  const after = await service.snapshot({ inspection });
  service.assertUnchanged({ before, after, allowOutputs: true });
});

test("Git metadata pointers reject aliases hidden by dot-segment normalization", async (t) => {
  const f = await fixture(t);
  const reference = join(f.root, "reference");
  const gitDirectory = join(f.root, "git-metadata");
  await fs.mkdir(join(reference, "metadata"), { recursive: true });
  await fs.mkdir(join(gitDirectory, "metadata"), { recursive: true });
  await fs.mkdir(join(f.workspacePath, "anchor"));
  await fs.mkdir(join(f.workspacePath, "metadata"));
  await fs.writeFile(join(reference, "input.md"), "reference\n");
  await fs.symlink(
    join(f.workspacePath, "anchor"),
    join(reference, "redirect"),
  );
  await fs.symlink(
    join(f.workspacePath, "anchor"),
    join(gitDirectory, "redirect"),
  );
  const options = {
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
    sourcePaths: [join(reference, "input.md")],
    outputPaths: ["metadata/HEAD"],
  };
  const service = createWorkspaceService();
  await fs.writeFile(join(reference, ".git"), "gitdir: redirect/../metadata\n");
  await assert.rejects(service.inspect(options), unsafe());
  await fs.writeFile(join(reference, ".git"), `gitdir: ${gitDirectory}\n`);
  await fs.writeFile(join(gitDirectory, "commondir"), "redirect/../metadata\n");
  await assert.rejects(service.inspect(options), unsafe());
});

test("directory aliases cannot expose output descendants through Git metadata", async (t) => {
  const f = await fixture(t);
  await fs.mkdir(join(f.workspacePath, ".git"));
  await fs.mkdir(join(f.workspacePath, "store"));
  await fs.symlink("../store", join(f.workspacePath, ".git", "objects"));
  const service = createWorkspaceService();
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
    outputPaths: ["store/new-object"],
  });
  await assert.rejects(service.snapshot({ inspection }), unsafe());
});

test("aliases, hard links, missing reads and ancestor substitution fail closed", async (t) => {
  const f = await fixture(t);
  const service = createWorkspaceService();
  const options = { workspacePath: f.workspacePath, stateRoot: f.stateRoot };
  await fs.writeFile(join(f.root, "outside.txt"), "outside\n");
  await fs.symlink(f.root, join(f.workspacePath, "alias"));
  await assert.rejects(
    service.inspect({ ...options, sourcePaths: ["alias/outside.txt"] }),
    unsafe(),
  );
  await assert.rejects(
    service.inspect({ ...options, outputPaths: ["alias/new.md"] }),
    unsafe(),
  );
  await assert.rejects(
    service.inspect({ ...options, inputPaths: ["missing.md"] }),
    unsafe(),
  );
  const inspection = await service.inspect(options);
  await assert.rejects(service.snapshot({ inspection }), unsafe());
  await fs.rm(join(f.workspacePath, "alias"));
  await fs.writeFile(join(f.workspacePath, "source.txt"), "protected\n");
  await fs.mkdir(join(f.workspacePath, "results"));
  await fs.symlink("../source.txt", join(f.workspacePath, "results/link"));
  const writable = await service.inspect({
    ...options,
    outputPaths: ["results"],
  });
  await assert.rejects(service.snapshot({ inspection: writable }), unsafe());
  await fs.rm(join(f.workspacePath, "results/link"));
  await fs.writeFile(join(f.workspacePath, "results/value"), "output\n");
  await fs.symlink("results/value", join(f.workspacePath, "read-link"));
  await assert.rejects(service.snapshot({ inspection: writable }), unsafe());
  await fs.rm(join(f.workspacePath, "read-link"));
  await fs.rm(join(f.workspacePath, "results"), { recursive: true });
  await fs.link(
    join(f.root, "outside.txt"),
    join(f.workspacePath, "linked.txt"),
  );
  await assert.rejects(service.snapshot({ inspection }), unsafe());
  await fs.rm(join(f.workspacePath, "linked.txt"));
  await fs.rename(f.workspacePath, `${f.workspacePath}-moved`);
  await fs.mkdir(f.workspacePath);
  await assert.rejects(
    service.snapshot({ inspection }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
});

test("a transient edit in an existing output invalidates live capture despite an equal compact recapture", async (t) => {
  const f = await fixture(t);
  const output = join(f.workspacePath, "results");
  await fs.mkdir(output);
  await fs.writeFile(join(output, "result.txt"), "existing\n");
  let edit = false;
  const service = createWorkspaceService({
    fileSystem: {
      ...fs,
      async open(path, flags) {
        if (
          edit &&
          path.startsWith("/proc/self/fd/") &&
          path.endsWith("/result.txt")
        ) {
          edit = false;
          const transient = join(output, "transient");
          await fs.writeFile(transient, "");
          await fs.rm(transient);
          // Ensure the directory timestamp differs even on coarse filesystems.
          await fs.utimes(output, 1, 1);
        }
        return fs.open(path, flags);
      },
    },
  });
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    outputPaths: [output],
    stateRoot: f.stateRoot,
  });
  const before = service.snapshotBaseline(
    await service.snapshot({ inspection }),
  );
  edit = true;
  await assert.rejects(
    service.snapshot({ inspection }),
    unsafe("ERR_WORKSPACE_SNAPSHOT_RACE"),
  );
  assert.equal(edit, false);
  const after = await service.snapshot({ inspection });
  assert.deepEqual(service.snapshotBaseline(after), before);
  service.assertUnchanged({ before, after });
  await fs.writeFile(join(output, "lasting.txt"), "changed\n");
  const changed = await service.snapshot({ inspection });
  assert.throws(
    () => service.assertUnchanged({ before, after: changed }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
});

test("snapshot races and special files are rejected without opening unsafe content", async (t) => {
  const f = await fixture(t);
  const path = join(f.workspacePath, "source.txt");
  await fs.writeFile(path, "original\n");
  let active = false;
  const service = createWorkspaceService({
    fileSystem: {
      ...fs,
      async open(candidate, flags) {
        const handle = await fs.open(candidate, flags);
        if (active && candidate.endsWith("/source.txt")) {
          active = false;
          await fs.writeFile(path, "mutated\n");
        }
        return handle;
      },
    },
  });
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
  });
  active = true;
  await assert.rejects(
    service.snapshot({ inspection }),
    unsafe("ERR_WORKSPACE_SNAPSHOT_RACE"),
  );
  let opened = false;
  const special = createWorkspaceService({
    fileSystem: {
      ...fs,
      async lstat(candidate, options) {
        const stat = await fs.lstat(candidate, options);
        if (candidate.endsWith("/source.txt"))
          return {
            ...stat,
            isFile: () => false,
            isDirectory: () => false,
            isSymbolicLink: () => false,
          };
        return stat;
      },
      async open(candidate, flags) {
        if (candidate.endsWith("/source.txt")) opened = true;
        return fs.open(candidate, flags);
      },
    },
  });
  await assert.rejects(special.snapshot({ inspection }), unsafe());
  assert.equal(opened, false);
  const invalidName = Buffer.concat([
    Buffer.from(`${f.workspacePath}/`),
    Buffer.from([0xff]),
  ]);
  await fs.writeFile(invalidName, "unrepresentable\n");
  await fs.writeFile(join(f.workspacePath, "\ufffd"), "distinct file\n");
  await assert.rejects(service.snapshot({ inspection }), unsafe());
});

test("a redirected ancestor cannot redirect snapshot file reads", async (t) => {
  const f = await fixture(t);
  const source = join(f.workspacePath, "source.txt");
  const outside = join(f.root, "outside");
  await fs.writeFile(source, "original\n");
  await fs.mkdir(outside);
  await fs.writeFile(join(outside, "source.txt"), "unrelated\n");
  let redirect = false;
  let readPath;
  const service = createWorkspaceService({
    fileSystem: {
      ...fs,
      async open(path, flags) {
        if (redirect && path.endsWith("/source.txt")) {
          redirect = false;
          await fs.rename(f.workspacePath, `${f.workspacePath}-moved`);
          await fs.symlink(outside, f.workspacePath);
          readPath = await fs.realpath(path);
        }
        return fs.open(path, flags);
      },
    },
  });
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
  });
  redirect = true;
  await assert.rejects(
    service.snapshot({ inspection }),
    unsafe("ERR_WORKSPACE_SNAPSHOT_RACE"),
  );
  assert.equal(readPath, join(`${f.workspacePath}-moved`, "source.txt"));
  assert.equal(
    await fs.readFile(join(outside, "source.txt"), "utf8"),
    "unrelated\n",
  );
});

test("missing protected paths reject ancestor aliases introduced during capture", async (t) => {
  const f = await fixture(t);
  const artifacts = join(f.root, "artifacts");
  const outside = join(f.root, "outside");
  await fs.mkdir(artifacts);
  await fs.mkdir(outside);
  let redirect = false;
  const service = createWorkspaceService({
    fileSystem: {
      ...fs,
      async open(path, flags) {
        if (
          redirect &&
          path.startsWith("/proc/self/fd/") &&
          (await fs.realpath(path)) === f.workspacePath
        ) {
          redirect = false;
          await fs.symlink(outside, join(artifacts, "future"));
        }
        return fs.open(path, flags);
      },
    },
  });
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
    artifactPaths: [join(artifacts, "future", "report.md")],
  });
  redirect = true;
  await assert.rejects(service.snapshot({ inspection }), unsafe());
  assert.equal(redirect, false);
});

test("snapshot capture preserves the original declared input identity", async (t) => {
  const f = await fixture(t);
  const reference = join(f.root, "reference");
  await fs.mkdir(reference);
  const input = join(reference, "criteria.md");
  const replacement = join(reference, "replacement.md");
  await fs.writeFile(input, "criteria\n");
  await fs.writeFile(replacement, "criteria\n");
  let replace = false;
  const service = createWorkspaceService({
    fileSystem: {
      ...fs,
      async open(path, flags) {
        if (
          replace &&
          path.startsWith("/proc/self/fd/") &&
          (await fs.realpath(path)) === f.workspacePath
        ) {
          replace = false;
          await fs.rename(replacement, input);
        }
        return fs.open(path, flags);
      },
    },
  });
  const inspection = await service.inspect({
    workspacePath: f.workspacePath,
    stateRoot: f.stateRoot,
    inputPaths: [input],
  });
  replace = true;
  await assert.rejects(
    service.snapshot({ inspection }),
    unsafe("ERR_WORKSPACE_DRIFT"),
  );
  assert.equal(replace, false);
});

const LISTING_CHANGED =
  "Workspace directories changed during control discovery.";

// Replace a directory's identity while keeping its children and their identity.
async function rebind(path) {
  await fs.rename(path, `${path}.old`);
  await fs.mkdir(path);
  for (const name of await fs.readdir(`${path}.old`))
    await fs.rename(join(`${path}.old`, name), join(path, name));
  await fs.rmdir(`${path}.old`);
}

async function identityOf(path) {
  const stat = await fs.lstat(path, { bigint: true });
  return {
    device: String(stat.dev),
    inode: String(stat.ino),
    mode: String(stat.mode),
  };
}

// Hooks see resolved descriptor anchors. `stat` replaces fields of a listing
// guard's second descriptor stat; `realpath` may replace a resolved value.
function routeService(hooks) {
  const counts = new Map();
  const resolve = async (path) => {
    const match = /^(\/proc\/self\/fd\/\d+)(.*)$/u.exec(path);
    return match ? `${await fs.realpath(match[1])}${match[2]}` : path;
  };
  return createWorkspaceService({
    fileSystem: {
      ...fs,
      async lstat(path, options) {
        const resolved = await resolve(path);
        counts.set(resolved, (counts.get(resolved) ?? 0) + 1);
        await hooks.lstat?.(resolved, counts.get(resolved), path);
        return fs.lstat(path, options);
      },
      async readdir(path, options) {
        const resolved = await resolve(path);
        await hooks.beforeList?.(resolved);
        const entries = await fs.readdir(path, options);
        await hooks.afterList?.(resolved);
        return entries;
      },
      async realpath(path, options) {
        const value = await fs.realpath(path, options);
        return (await hooks.realpath?.(path, value)) ?? value;
      },
      async open(path, flags) {
        const handle = await fs.open(path, flags);
        const { close, stat } = handle;
        let calls = 0;
        handle.stat = async (options) => {
          const value = await stat.call(handle, options);
          const change =
            ++calls === 2 ? await hooks.stat?.(path, value) : undefined;
          return change === undefined
            ? value
            : Object.assign(
                Object.create(Object.getPrototypeOf(value)),
                value,
                change,
              );
        };
        handle.close = async () => {
          await close.call(handle);
          await hooks.close?.(path);
        };
        return handle;
      },
    },
  });
}

const churn = (value) => ({
  mtimeNs: value.mtimeNs + 1n,
  ctimeNs: value.ctimeNs + 1n,
});
const raceOn =
  (selected, change = churn) =>
  (f) => ({
    stat: (path, value) => (path === selected(f) ? change(value) : undefined),
  });
const raceGit = raceOn((f) => f.git);
const raceMetadata = raceOn((f) => f.metadata);
// Probe-to-use substitutions fail inside the first attempt.
const after = (selected, mutate) => (f) => {
  let done = false;
  return {
    async lstat(path, count, raw) {
      if (!done && selected(f, path, count, raw)) {
        done = true;
        await mutate(f);
      }
    },
  };
};

const ROUTE_CASES = [
  {
    name: "a clean linked worktree retries a metadata listing race",
    layout: "linked",
    hooks: raceMetadata,
    expect: "retry",
  },
  {
    name: "a transient lock retries with controls equal to an undisturbed query",
    layout: "rooted",
    hooks: (f) => ({
      ...raceGit(f),
      async beforeList(path) {
        if (path === f.git) await fs.writeFile(join(f.git, "index.lock"), "");
      },
      afterList: (path) =>
        path === f.git && fs.rm(join(f.git, "index.lock"), { force: true }),
    }),
    expect: "retry",
  },
  {
    name: "size changes are terminal",
    layout: "rooted",
    hooks: raceOn(
      (f) => f.git,
      (value) => ({ ...churn(value), size: value.size + 1n }),
    ),
    expect: "terminal",
  },
  {
    name: "link-count changes are terminal",
    layout: "rooted",
    hooks: raceOn(
      (f) => f.git,
      (value) => ({ ...churn(value), nlink: value.nlink + 1n }),
    ),
    expect: "terminal",
  },
  {
    name: "a realpath mismatch in the first guard is terminal",
    layout: "rooted",
    hooks: (f) => {
      let guard = false;
      return {
        stat(path) {
          guard ||= path === f.git;
        },
        realpath: (path, value) =>
          guard && value === f.git ? `${value}.moved` : undefined,
      };
    },
    expect: "terminal",
  },
  {
    name: "a substituted linked pointer before its read",
    layout: "linked-with-alternate",
    hooks: after(
      (f, path, count, raw) => path === join(f.linked, ".git") && raw !== path,
      async (f) => {
        const pointer = join(f.linked, ".git");
        const target = join(f.git, "worktrees", "other");
        await fs.writeFile(`${pointer}.new`, `gitdir: ${target}\n`);
        await fs.rename(`${pointer}.new`, pointer);
      },
    ),
    expect: "binding_changed",
  },
  {
    name: "a substituted commondir before its read",
    layout: "linked",
    setup: (f) => executeFile("git", ["init", "-q", join(f.root, "spare")]),
    hooks: after(
      (f, path, count, raw) =>
        path === join(f.metadata, "commondir") && raw !== path,
      async (f) => {
        const pointer = join(f.metadata, "commondir");
        await fs.writeFile(
          `${pointer}.new`,
          `${join(f.root, "spare", ".git")}\n`,
        );
        await fs.rename(`${pointer}.new`, pointer);
      },
    ),
    expect: "binding_changed",
  },
  {
    name: "a replaced gitdir target before directory inspection",
    layout: "linked",
    hooks: after(
      (f, path, count) => path === f.metadata && count === 2,
      (f) => rebind(f.metadata),
    ),
    expect: "binding_changed",
  },
  {
    name: "a replaced shared directory before its open",
    layout: "linked",
    hooks: (f) => {
      let done = false;
      return {
        async close(path) {
          if (done || path !== f.metadata) return;
          done = true;
          await rebind(f.git);
        },
      };
    },
    expect: "binding_changed",
  },
  {
    name: "a replaced bare parent after its markers matched",
    layout: "rooted",
    hooks: (f) => {
      let markers = false;
      return after(
        (f, path) =>
          (markers ||= path === join(f.git, "refs")) && path === f.git,
        (f) => rebind(f.git),
      )(f);
    },
    expect: "binding_changed",
  },
  {
    name: "a replaced provider listing root before its open",
    layout: "rooted",
    setup: (f) => fs.mkdir(join(f.workspacePath, ".claude")),
    hooks: after(
      (f, path) => path === join(f.workspacePath, ".claude", "HEAD"),
      (f) => rebind(join(f.workspacePath, ".claude")),
    ),
    expect: "binding_changed",
  },
  {
    name: "a replaced nested control reached through its parent listing",
    layout: "rooted",
    setup: (f) =>
      fs.mkdir(join(f.workspacePath, ".claude", ".codex"), { recursive: true }),
    // The next sibling probe follows selection and precedes the open.
    hooks: after(
      (f, path) => path === join(f.workspacePath, ".claude", ".agents"),
      (f) => rebind(join(f.workspacePath, ".claude", ".codex")),
    ),
    expect: "binding_changed",
  },
  {
    name: "a pointer to a replaced directory found after its visit",
    // `.git` and its worktree metadata are visited before `.claude/wt/.git`.
    layout: "nested",
    hooks: after(
      (f, path) => path === join(f.workspacePath, ".claude", "wt", ".git"),
      (f) => rebind(join(f.git, "worktrees", "wt")),
    ),
    expect: "binding_changed",
  },
  {
    name: "a replaced internal alias target before inspection",
    layout: "rooted",
    alias: true,
    hooks: (f) => {
      let done = false;
      return {
        async realpath(path) {
          if (done || path !== join(f.workspacePath, ".codex")) return;
          done = true;
          await rebind(join(f.workspacePath, "shared", "provider"));
        },
      };
    },
    expect: "binding_changed",
  },
  {
    name: "a replaced alias before its first resolution hop",
    layout: "rooted",
    alias: true,
    hooks: after(
      (f, path, count) =>
        path === join(f.workspacePath, ".codex") && count === 2,
      async (f) => {
        await fs.rm(join(f.workspacePath, ".codex"));
        await fs.symlink("shared/provider", join(f.workspacePath, ".codex"));
      },
    ),
    expect: "binding_changed",
  },
  {
    name: "replaced refs between attempts",
    layout: "rooted",
    hooks: raceGit,
    between: (f) => rebind(join(f.git, "refs")),
    expect: "retry",
  },
  {
    name: "a swapped routing ancestor between attempts",
    layout: "linked",
    hooks: raceMetadata,
    between: (f) => rebind(join(f.git, "worktrees")),
    expect: "retry",
  },
  {
    name: "a replaced transcript parent between attempts",
    layout: "rooted",
    transcript: true,
    hooks: raceGit,
    between: (f) => rebind(dirname(f.transcript)),
    expect: "retry",
  },
  {
    name: "a new commondir between attempts",
    layout: "rooted",
    hooks: raceGit,
    between: (f) => fs.writeFile(join(f.git, "commondir"), ".\n"),
    expect: "retry",
  },
  {
    name: "a commondir seen only by the listing",
    layout: "rooted",
    hooks: (f) => ({
      async beforeList(path) {
        if (path === f.git) await fs.writeFile(join(f.git, "commondir"), ".\n");
      },
      afterList: (path) =>
        path === f.git && fs.rm(join(f.git, "commondir"), { force: true }),
    }),
    expect: "binding_changed",
  },
  {
    name: "an ignored sibling write",
    layout: "rooted",
    hooks: (f) => ({
      async beforeList(path) {
        if (path === f.git)
          await fs.writeFile(join(f.workspacePath, "ignored.log"), "");
      },
    }),
    expect: "pass",
  },
];

test("controls-only reacquisition retries only timestamp-only listing races of a bound route", async (t) => {
  for (const scenario of ROUTE_CASES)
    await t.test(scenario.name, async (t) => {
      const f = await fixture(t);
      const git = (...args) =>
        executeFile("git", ["-C", f.workspacePath, ...args]);
      await git("init", "-q");
      const { layout } = scenario;
      const isLinked =
        layout === "linked" || layout === "linked-with-alternate";
      const linked = join(f.root, "linked");
      if (layout !== "rooted") {
        await git(
          ...["-c", "user.name=Test", "-c", "user.email=test@example.com"],
          ...["commit", "-q", "--allow-empty", "-m", "initial"],
        );
        if (isLinked) await git("worktree", "add", "-q", linked);
        if (layout === "linked-with-alternate")
          await git("worktree", "add", "-q", join(f.root, "other"));
        if (layout === "nested")
          await git(
            "worktree",
            "add",
            "-q",
            join(f.workspacePath, ".claude", "wt"),
          );
      }
      const workspacePath = isLinked ? linked : f.workspacePath;
      Object.assign(f, {
        git: join(f.workspacePath, ".git"),
        linked,
        metadata: join(f.workspacePath, ".git", "worktrees", "linked"),
        // Linked transcripts probe the linked `.git` file in both roles.
        transcript: join(workspacePath, "artifacts", "run", "notes.md"),
      });
      if (scenario.alias) {
        await fs.mkdir(join(f.workspacePath, "shared", "provider"), {
          recursive: true,
        });
        await fs.symlink("shared/provider", join(f.workspacePath, ".codex"));
      }
      if (scenario.transcript) {
        await fs.mkdir(dirname(f.transcript), { recursive: true });
        await fs.writeFile(f.transcript, "");
      }
      await scenario.setup?.(f);
      const query = {
        workspacePath,
        paths: [f.transcript],
        stateRoot: f.stateRoot,
      };
      const plain = createWorkspaceService();
      const undisturbed = await plain.inspectControls(query);
      const service = routeService(scenario.hooks(f));
      const first = await service
        .inspectControls({ ...query, reacquisition: null })
        .catch((error) => error);
      if (scenario.expect === "pass") {
        assert.deepEqual(first.controlPaths, undisturbed);
        return;
      }
      assert.ok(first instanceof WorkspaceSafetyError);
      assert.equal(first.message, LISTING_CHANGED);
      assert.equal(first.code, "ERR_WORKSPACE_SNAPSHOT_RACE");
      const kind = plain.classifyControlFailure(first);
      if (scenario.expect !== "retry") {
        assert.equal(
          kind,
          scenario.expect === "terminal" ? null : "binding_changed",
        );
        return;
      }
      assert.equal(kind, "listing_race");
      assert.equal(Object.keys(first).includes("evidence"), false);
      await scenario.between?.(f);
      const retry = plain.inspectControls({
        ...query,
        reacquisition: first.evidence,
      });
      if (scenario.between) {
        const error = await retry.catch((error) => error);
        assert.equal(plain.classifyControlFailure(error), "binding_changed");
        return;
      }
      const { controlPaths, evidence } = await retry;
      assert.deepEqual(controlPaths, undisturbed);
      if (!isLinked) return;
      // Pointer targets bind their resolved directories, never the pointer file.
      const entries = new Map(evidence.entries);
      const pointer = entries.get(`pointer:${join(f.linked, ".git")}`);
      assert.deepEqual(pointer.binding.identity, await identityOf(f.metadata));
      assert.notDeepEqual(
        pointer.binding.identity,
        await identityOf(join(f.linked, ".git")),
      );
      assert.deepEqual(
        entries.get(`pointer:${join(f.metadata, "commondir")}`).binding
          .identity,
        await identityOf(f.git),
      );
    });
});

test("default control queries and full inspection keep the short-circuit listing guard", async (t) => {
  const f = await fixture(t);
  await executeFile("git", ["init", "-q", f.workspacePath]);
  const git = join(f.workspacePath, ".git");
  let mismatched = false;
  const service = routeService({
    stat(path, value) {
      if (path !== git) return undefined;
      mismatched = true;
      return churn(value);
    },
    realpath(path, value) {
      if (mismatched && value === git)
        throw new Error("The guard must not resolve after a mismatch.");
    },
  });
  const query = {
    workspacePath: f.workspacePath,
    paths: ["notes.md"],
    stateRoot: f.stateRoot,
  };
  for (const attempt of [
    () => service.inspectControls(query),
    () =>
      service.inspect({
        workspacePath: f.workspacePath,
        stateRoot: f.stateRoot,
      }),
  ]) {
    mismatched = false;
    const error = await attempt().catch((error) => error);
    assert.equal(mismatched, true);
    assert.ok(error instanceof WorkspaceSafetyError);
    assert.equal(error.message, LISTING_CHANGED);
    assert.equal(error.code, "ERR_WORKSPACE_SNAPSHOT_RACE");
    assert.equal(service.classifyControlFailure(error), null);
  }
});

function raceEvidence(root, expected) {
  return (cause) => {
    assert.equal(cause.code, SNAPSHOT_RACE_CODE);
    assert.ok(!cause.message.includes(root));
    assert.deepEqual(describeSnapshotRaceDetail(cause), {
      snapshotRace: null,
      ...expected,
    });
    return true;
  };
}

test("external sibling creation during the configuration ancestor probe leaves inspection valid", async (t) => {
  const { root, workspacePath, stateRoot } = await fixture(t);
  const configRoot = join(root, "settings");
  const config = join(configRoot, "project.json");
  const sibling = join(configRoot, "sibling");
  await fs.mkdir(configRoot);
  await fs.writeFile(config, "{}\n");
  let fired = false;
  const service = createWorkspaceService({
    fileSystem: {
      ...fs,
      async lstat(path, options) {
        if (!fired && path === join(configRoot, "HEAD")) {
          fired = true;
          await fs.mkdir(sibling);
        }
        return fs.lstat(path, options);
      },
    },
  });
  const result = await service.inspect({
    workspacePath,
    stateRoot,
    configurationPaths: [config],
  });
  assert.equal(fired, true);
  assert.ok((await fs.stat(sibling)).isDirectory());
  await service.snapshot({ inspection: result });
});

test("task listing and capture races report the exact guard and declaration", async (t) => {
  const { root, workspacePath, stateRoot } = await fixture(t);
  const taskPath = join(root, "task");
  const source = join(workspacePath, "source.txt");
  await fs.mkdir(taskPath);
  await fs.writeFile(join(taskPath, "task.md"), "Inspect source\n");
  await fs.writeFile(source, "Unchanged\n");
  let armed;
  let fired;
  async function transientEdit() {
    fired = armed;
    armed = undefined;
    const path = join(taskPath, "transient");
    await fs.writeFile(path, "");
    await fs.rm(path);
    await fs.utimes(taskPath, 1, 1);
  }
  const service = createWorkspaceService({
    fileSystem: {
      ...fs,
      async readdir(path, options) {
        if (armed === "controls" && (await fs.realpath(path)) === taskPath)
          await transientEdit();
        return fs.readdir(path, options);
      },
      async open(path, flags) {
        if (armed === "capture" && path.endsWith("/task.md"))
          await transientEdit();
        return fs.open(path, flags);
      },
    },
  });
  const inspect = () => service.inspect({ workspacePath, stateRoot, taskPath });
  const inspection = await inspect();
  const baseline = service.snapshotBaseline(
    await service.snapshot({ inspection }),
  );
  armed = "controls";
  await assert.rejects(
    inspect(),
    raceEvidence(root, {
      workspaceGuard: "control-directory",
      scopes: ["task"],
    }),
  );
  assert.equal(fired, "controls");
  await fs.utimes(taskPath, 2, 2);
  armed = "capture";
  await assert.rejects(
    service.snapshot({ inspection }),
    raceEvidence(root, {
      workspaceGuard: "capture-directory",
      scopes: ["task"],
    }),
  );
  assert.equal(fired, "capture");
  service.assertUnchanged({
    before: baseline,
    after: await service.snapshot({ inspection }),
  });
  assert.equal(await fs.readFile(source, "utf8"), "Unchanged\n");
});

test("control file and parent guards scope the path each read actually checked", async (t) => {
  const { root, workspacePath, stateRoot } = await fixture(t);
  const control = join(workspacePath, ".git");
  await fs.mkdir(join(root, "metadata"));
  await fs.writeFile(control, "gitdir: ../metadata\n");
  let guard;
  let anchor;
  let fired;
  const service = createWorkspaceService({
    fileSystem: {
      ...fs,
      async open(path, flags) {
        const handle = await fs.open(path, flags);
        if (!path.endsWith("/.git")) return handle;
        anchor = dirname(path);
        if (guard === "control-file") {
          fired = guard;
          await fs.appendFile(control, "\n");
        }
        return handle;
      },
      async realpath(path) {
        if (guard === "control-file-parent" && path === anchor) {
          fired = guard;
          return root;
        }
        return fs.realpath(path);
      },
    },
  });
  const inspect = () =>
    service.inspect({
      workspacePath,
      stateRoot,
      configurationPaths: [control],
    });
  guard = "control-file";
  await assert.rejects(
    inspect(),
    raceEvidence(root, {
      workspaceGuard: guard,
      scopes: ["configuration", "workspace"],
    }),
  );
  assert.equal(fired, guard);
  await fs.writeFile(control, "gitdir: ../metadata\n");
  anchor = undefined;
  guard = "control-file-parent";
  await assert.rejects(
    inspect(),
    raceEvidence(root, {
      workspaceGuard: guard,
      scopes: ["workspace"],
    }),
  );
  assert.equal(fired, guard);
});

test("capture scopes a root-parent race to the parent and control-set changes to changed controls", async (t) => {
  const { root, workspacePath, stateRoot } = await fixture(t);
  const source = join(workspacePath, "source.txt");
  const configRoot = join(root, "settings");
  const config = join(configRoot, "project.json");
  await fs.mkdir(configRoot);
  await fs.writeFile(config, "{}\n");
  await fs.writeFile(source, "Unchanged\n");
  let guard;
  let anchor;
  let fired;
  const service = createWorkspaceService({
    fileSystem: {
      ...fs,
      async open(path, flags) {
        if (guard === "capture-root-parent" && path.endsWith("/project.json"))
          anchor = dirname(path);
        if (guard === "control-set" && path.endsWith("/source.txt")) {
          fired = guard;
          await fs.mkdir(join(configRoot, ".git"));
        }
        return fs.open(path, flags);
      },
      async realpath(path) {
        if (guard === "capture-root-parent" && path === anchor) {
          fired = guard;
          return root;
        }
        return fs.realpath(path);
      },
    },
  });
  const inspection = await service.inspect({
    workspacePath,
    stateRoot,
    inspectionPaths: [source],
    configurationPaths: [config],
  });
  guard = "capture-root-parent";
  await assert.rejects(
    service.snapshot({ inspection }),
    raceEvidence(root, {
      workspaceGuard: guard,
      scopes: ["external"],
    }),
  );
  assert.equal(fired, guard);
  guard = "control-set";
  await assert.rejects(
    service.snapshot({ inspection }),
    raceEvidence(root, {
      workspaceGuard: guard,
      scopes: ["external"],
    }),
  );
  assert.equal(fired, guard);
  assert.deepEqual(
    describeSnapshotRaceDetail(
      new WorkspaceSafetyError("Synthetic race", {
        code: SNAPSHOT_RACE_CODE,
      }),
    ),
    { snapshotRace: null },
  );
  assert.equal(describeSnapshotRaceDetail(new Error("Other failure")), null);
});

test("full control reacquisition binds exclusions, selected paths and external declarations", async (t) => {
  const { root, workspacePath, stateRoot } = await fixture(t);
  const external = join(root, "external");
  await fs.mkdir(external);
  await fs.mkdir(join(root, "git-a"));
  await fs.mkdir(join(root, "git-b"));
  await fs.mkdir(join(workspacePath, "selected"));
  const pointer = join(external, ".git");
  await fs.writeFile(pointer, "gitdir: ../git-a\n");
  const declarations = {
    workspacePath,
    stateRoot,
    artifactPaths: [external],
    inspectionPaths: ["selected"],
    excludePaths: ["excluded"],
  };
  const workspace = createWorkspaceService();
  const first = await workspace.inspect({
    ...declarations,
    reacquisition: null,
  });
  assert.ok(first.controlPaths.includes(join(root, "git-a")));
  assert.ok(
    first.controlEvidence.entries.some(([key]) => key === `pointer:${pointer}`),
  );
  const replay = (changed) =>
    workspace.inspect({
      ...declarations,
      ...changed,
      reacquisition: first.controlEvidence,
    });
  const { controlEvidence: replayed, ...inspection } = await replay();
  const { controlEvidence: recorded, ...initial } = first;
  assert.deepEqual(inspection, initial);
  assert.deepEqual(replayed.declarations, recorded.declarations);
  assert.deepEqual(new Map(replayed.entries), new Map(recorded.entries));
  workspace.verifyControlRoutesSync({ evidence: first.controlEvidence });
  assert.equal(
    Object.hasOwn(await workspace.inspect(declarations), "controlEvidence"),
    false,
  );
  for (const changed of [
    { inspectionPaths: ["."] },
    { excludePaths: ["other"] },
  ])
    await assert.rejects(
      replay(changed),
      /reacquisition declarations changed/iu,
    );
  await fs.writeFile(pointer, "gitdir: ../git-b\n");
  await assert.rejects(replay(), unsafe(SNAPSHOT_RACE_CODE));
});

test("bounded synchronous route verification detects drift without traversing new listings", async (t) => {
  for (const drift of ["pointer text", "alias hop", "routing subdirectory"]) {
    await t.test(drift, async (t) => {
      const { root, workspacePath, stateRoot } = await fixture(t);
      const pointer = join(workspacePath, ".git");
      const metadata = join(root, "metadata-a");
      await fs.mkdir(join(metadata, "target", "inner"), { recursive: true });
      await fs.symlink("target", join(metadata, "hop"));
      await fs.symlink("hop/../hop/inner", join(metadata, ".codex"));
      await fs.writeFile(pointer, "gitdir: ../metadata-a\n");
      const pointerStat = await fs.lstat(pointer, { bigint: true });
      // Isolate the byte comparison from the selecting probe's stat guard.
      const workspace = createWorkspaceService({
        syncFileSystem:
          drift === "pointer text"
            ? {
                ...syncFs,
                lstatSync: (path, options) =>
                  path === pointer
                    ? pointerStat
                    : syncFs.lstatSync(path, options),
                fstatSync: (fd, options) =>
                  syncFs.readlinkSync(`/proc/self/fd/${fd}`) === pointer
                    ? pointerStat
                    : syncFs.fstatSync(fd, options),
              }
            : undefined,
      });
      const query = { workspacePath, stateRoot, paths: [] };
      const { controlPaths, evidence } = await workspace.inspectControls({
        ...query,
        reacquisition: null,
      });
      const alias = new Map(evidence.entries).get(
        `alias:${join(metadata, ".codex")}`,
      );
      assert.deepEqual(alias.links, ["hop/../hop/inner", "target", "target"]);
      assert.deepEqual(await workspace.inspectControls(query), controlPaths);
      const verify = () => workspace.verifyControlRoutesSync({ evidence });
      verify();
      verify();
      if (drift === "pointer text") {
        await fs.writeFile(pointer, "gitdir: ../metadata-b\n");
      } else if (drift === "alias hop") {
        const hop = join(metadata, "hop");
        await fs.unlink(hop);
        await fs.symlink("./target", hop);
      } else {
        await fs.mkdir(join(metadata, "new", ".git"), { recursive: true });
      }
      assert.throws(verify, unsafe(SNAPSHOT_RACE_CODE));
    });
  }
});

test("control sampling and replay refuse pointer substitutions before opening them for I/O", async (t) => {
  for (const replay of [false, true]) {
    await t.test(
      replay ? "full inspection replay" : "controls-only sample",
      async (t) => {
        const { root, workspacePath, stateRoot } = await fixture(t);
        const git = join(workspacePath, ".git");
        const metadata = join(root, "metadata");
        const common = join(metadata, "commondir");
        const pointer = replay ? common : git;
        const pipe = join(root, "pipe");
        await fs.mkdir(metadata);
        await fs.writeFile(git, "gitdir: ../metadata\n");
        if (replay) await fs.writeFile(common, ".\n");
        await executeFile("mkfifo", [pipe]);
        const query = { workspacePath, stateRoot };
        const sample = replay
          ? await createWorkspaceService().inspect({
              ...query,
              reacquisition: null,
            })
          : null;
        let substituted = false;
        let ioOpens = 0;
        const workspace = createWorkspaceService({
          fileSystem: {
            ...fs,
            async lstat(path, options) {
              const stat = await fs.lstat(path, options);
              if (
                !substituted &&
                path.startsWith("/proc/self/fd/") &&
                path.endsWith(replay ? "/commondir" : "/.git")
              ) {
                assert.ok(stat.isFile());
                assert.equal(await fs.realpath(path), pointer);
                await fs.rename(pipe, pointer);
                substituted = true;
              }
              return stat;
            },
            async open(path, flags) {
              if (
                substituted &&
                (flags & 0x200000) === 0 && // Linux O_PATH
                (await fs.realpath(path)) === pointer
              )
                ioOpens++;
              return fs.open(path, flags);
            },
          },
        });
        await assert.rejects(
          replay
            ? workspace.inspect({
                ...query,
                reacquisition: sample.controlEvidence,
              })
            : workspace.inspectControls({
                ...query,
                paths: [],
                reacquisition: null,
              }),
          {
            code: SNAPSHOT_RACE_CODE,
            message: "Workspace file changed before reading.",
          },
        );
        assert.ok(substituted);
        assert.equal(ioOpens, 0);
      },
    );
  }
});

test("synchronous pointer verification refuses a FIFO substituted after the probe before opening it for I/O", async (t) => {
  const { root, workspacePath, stateRoot } = await fixture(t);
  const pointer = join(workspacePath, ".git");
  const pipe = join(root, "pipe");
  await fs.mkdir(join(root, "metadata"));
  await fs.writeFile(pointer, "gitdir: ../metadata\n");
  await executeFile("mkfifo", [pipe]);
  const { evidence } = await createWorkspaceService().inspectControls({
    workspacePath,
    stateRoot,
    paths: [],
    reacquisition: null,
  });
  let probed = false;
  let substituted = false;
  let ioOpens = 0;
  const workspace = createWorkspaceService({
    syncFileSystem: {
      ...syncFs,
      lstatSync(path, options) {
        const stat = syncFs.lstatSync(path, options);
        if (path === pointer && stat.isFile()) probed = true;
        return stat;
      },
      openSync(path, flags) {
        if (path === pointer) {
          assert.ok(probed);
          syncFs.renameSync(pipe, pointer);
          substituted = true;
        }
        if (
          (path === pointer ||
            (path.startsWith("/proc/self/fd/") &&
              syncFs.readlinkSync(path) === pointer)) &&
          (flags & 0x200000) === 0 // Linux O_PATH
        )
          ioOpens++;
        return syncFs.openSync(path, flags);
      },
    },
  });
  assert.throws(
    () => workspace.verifyControlRoutesSync({ evidence }),
    unsafe(SNAPSHOT_RACE_CODE),
  );
  assert.ok(substituted);
  assert.equal(ioOpens, 0);
});
