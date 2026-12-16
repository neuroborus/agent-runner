import assert from "node:assert/strict";
import { spawn as spawnChild } from "node:child_process";
import { createHash } from "node:crypto";
import {
  linkSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  rmdirSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { win32 } from "node:path";
import test from "node:test";

import { READ_CHUNK } from "../../src/platform/windows/filesystem-host.js";
import { workspaceInspection } from "../../src/platform/index.js";
import {
  createWorkspaceService,
  describeSnapshotRaceDetail,
  WorkspaceSafetyError,
} from "../../src/workspace/index.js";
import {
  assignDosName,
  enableCaseSensitivity,
  observeNativeHost,
} from "../support/windows/index.js";

const native = { skip: process.platform !== "win32" || process.arch !== "x64" };
const race = { code: "ERR_WORKSPACE_SNAPSHOT_RACE" };

test(
  "Windows Workspace refuses remaining filesystem operations before I/O",
  native,
  async () => {
    const noFilesystem = new Proxy(
      {},
      {
        get() {
          assert.fail("Workspace accessed the filesystem adapter");
        },
      },
    );
    const workspace = createWorkspaceService({
      fileSystem: noFilesystem,
      syncFileSystem: noFilesystem,
      openInspectionSession: () =>
        assert.fail("Workspace started a native session"),
    });
    const unavailable = {
      name: WorkspaceSafetyError.name,
      code: "ERR_WORKSPACE_UNSUPPORTED_PLATFORM",
    };
    const request = {
      workspacePath: "C:\\work",
      projectPath: "C:\\work",
      stateRoot: "C:\\state",
      path: "C:\\work\\input.txt",
      paths: [],
      evidence: { entries: [] },
    };
    for (const method of [
      "inspectInfrastructure",
      "inspectInfrastructureDirectory",
      "publishInfrastructureDirectory",
      "publishInfrastructureFile",
      "reportArtifact",
      "inspectOutputDirectory",
      "prepareOutputDirectory",
    ])
      await assert.rejects(
        () => workspace[method](request),
        unavailable,
        method,
      );
    assert.throws(
      () => workspace.verifyControlRoutesSync(request),
      unavailable,
    );
    assert.equal(
      workspace.snapshotBaseline({
        schemaVersion: 1,
        workspacePath: request.workspacePath,
        outputPaths: [],
        entries: [],
        linkResolutions: [],
      }).entryCount,
      0,
    );
  },
);

test(
  "Windows Workspace validates raw declarations before native probing",
  native,
  async () => {
    const service = createWorkspaceService({
      openInspectionSession: () =>
        assert.fail("An invalid path reached the native host"),
    });
    const projectPath = "C:\\work";
    const request = { workspacePath: projectPath, stateRoot: "C:\\state" };
    const unsafe = { code: "ERR_WORKSPACE_PATH" };
    await assert.rejects(
      service.readFile({ projectPath, path: "C:file.txt" }),
      unsafe,
    );
    await assert.rejects(
      service.inspectPath({ projectPath, path: "\\file.txt" }),
      unsafe,
    );
    await assert.rejects(
      service.hasFileIsolationDrift({
        projectPath,
        path: "\\\\host\\share\\file.txt",
      }),
      unsafe,
    );
    await assert.rejects(
      service.exclusionPath({ workspacePath: "\\\\?\\C:\\work" }),
      unsafe,
    );
    await assert.rejects(
      service.inspectControls({ ...request, paths: ["leaf:stream/../safe"] }),
      unsafe,
    );
    await assert.rejects(
      service.inspect({ ...request, inspectionPaths: ["one\\two/../file"] }),
      unsafe,
    );
    await assert.rejects(
      service.inspect({ ...request, excludePaths: ["one/two\\../file"] }),
      unsafe,
    );
    await assert.rejects(
      service.inspect({ ...request, excludePaths: ["C:/work/leaf"] }),
      unsafe,
    );
    await assert.rejects(
      service.inspect({ ...request, inputPaths: ["leaf:stream/../safe"] }),
      unsafe,
    );
    await assert.rejects(service.snapshot({}), unsafe);
    await assert.rejects(
      service.snapshotInputs({
        paths: ["C:\\work"],
        stateRoot: "C:\\work\\state",
      }),
      unsafe,
    );
    assert.deepEqual(
      await service.snapshotInputs({ paths: [], stateRoot: request.stateRoot }),
      {
        bindings: [],
        entries: [],
      },
    );
  },
);

async function withFixture(t, action) {
  const root = mkdtempSync(
    win32.join(realpathSync.native(tmpdir()), "agent-runner-inspection-"),
  );
  const path = (...names) => win32.join(root, ...names);
  const owners = [];
  const sessions = [];
  const observe = (child) => {
    const owner = observeNativeHost(child);
    owners.push(owner);
    return owner;
  };
  const start = async ({ beforeRequest, ...options } = {}) => {
    const session = await workspaceInspection.openSession({
      ...options,
      spawn: (...args) => {
        const { child } = observe(spawnChild(...args));
        if (beforeRequest) {
          const write = child.stdin.write.bind(child.stdin);
          let bootstrap = true;
          child.stdin.write = (chunk, ...args) => {
            if (bootstrap) bootstrap = false;
            else beforeRequest(JSON.parse(chunk).type);
            return write(chunk, ...args);
          };
        }
        return child;
      },
    });
    sessions.push(session);
    return session;
  };
  function workspace(hooks = {}) {
    function instrument(anchor, path) {
      if (!anchor.list) return anchor;
      async function query(method, name, listing) {
        const candidate = win32.join(path, name);
        hooks.query?.(candidate, method);
        const result = await anchor[method](name, listing);
        hooks.afterQuery?.(candidate, result.entry, method);
        return result;
      }
      return {
        ...anchor,
        async openDirectory(name) {
          const child = win32.join(path, name);
          hooks.open?.(child);
          return instrument(await anchor.openDirectory(name), child);
        },
        async openFile(name) {
          const child = win32.join(path, name);
          hooks.open?.(child);
          return anchor.openFile(name, hooks.fileOptions?.(child));
        },
        async metadata(name) {
          const child = win32.join(path, name);
          hooks.probe?.(child);
          const stat = await anchor.metadata(name);
          hooks.afterMetadata?.(child, stat);
          return stat;
        },
        queryName(name, listing) {
          return query("queryName", name, listing);
        },
        queryRoutingName(name) {
          return query("queryRoutingName", name);
        },
        async list() {
          const listing = await anchor.list();
          hooks.afterList?.(path);
          return listing;
        },
      };
    }
    return createWorkspaceService({
      openInspectionSession: async (options) => {
        const session = await start({
          ...options,
          beforeRequest: hooks.beforeRequest,
        });
        await hooks.start?.(session);
        return {
          ...session,
          async openDirectory(path) {
            return instrument(await session.openDirectory(path), path);
          },
        };
      },
    });
  }
  try {
    await action({
      path,
      start,
      workspace,
      assignShortName: (file, shortName) =>
        assignDosName(observe, file, shortName),
      makeCaseSensitive: (directory) =>
        enableCaseSensitivity(observe, directory),
    });
  } finally {
    const retirements = await Promise.allSettled(
      sessions.map(async (session) => {
        await session.close().catch(() => {});
        assert.deepEqual(await session.retired, { verified: true });
      }),
    );
    const closures = await Promise.allSettled(
      owners.map((owner) => owner.ensureClosed()),
    );
    const failures = [...retirements, ...closures]
      .filter(({ status }) => status === "rejected")
      .map(({ reason }) => reason);
    if (failures.length > 0) {
      t.diagnostic(`Retained fixture with unverified retirement: ${root}`);
      throw new AggregateError(failures, "Windows fixture did not retire.");
    }
    rmSync(win32.toNamespacedPath(root), { recursive: true, force: true });
  }
}

test(
  "Windows Workspace confines reads to an exact case-sensitive root",
  native,
  (t) =>
    withFixture(t, async ({ path, start, workspace, makeCaseSensitive }) => {
      const parent = path("case-sensitive");
      mkdirSync(parent);
      await makeCaseSensitive(parent);
      const projectPath = path("case-sensitive", "Project");
      const sibling = path("case-sensitive", "project");
      mkdirSync(projectPath);
      mkdirSync(sibling);
      const leaf = "input.txt";
      writeFileSync(win32.join(projectPath, leaf), "inside");
      writeFileSync(win32.join(sibling, leaf), "outside");
      const session = await start();
      try {
        const first = await (await session.openDirectory(projectPath)).stat();
        const second = await (await session.openDirectory(sibling)).stat();
        assert.equal(first.dev, second.dev);
        assert.notEqual(first.ino, second.ino);
      } finally {
        await session.close();
      }

      const outside = win32.join(sibling, leaf);
      const assertConfined = (candidate) => assert.notEqual(candidate, outside);
      const service = workspace({
        probe: assertConfined,
        open: assertConfined,
      });
      assert.equal(
        await service.readFile({ projectPath, path: leaf }),
        "inside",
      );
      await assert.rejects(service.readFile({ projectPath, path: outside }), {
        code: "ERR_WORKSPACE_PATH",
      });
      await assert.rejects(
        service.inspect({
          workspacePath: projectPath,
          stateRoot: path("state"),
          inspectionPaths: [outside],
        }),
        { code: "ERR_WORKSPACE_PATH" },
      );
      const scoped = await service.inspect({
        workspacePath: projectPath,
        stateRoot: path("state"),
        sourcePaths: [projectPath, sibling],
        inspectionPaths: [],
      });
      assert.deepEqual(scoped.sourcePaths, [projectPath, sibling].sort());
    }),
);

test(
  "Windows Workspace bounds regular reads and refuses aliases and hard links",
  native,
  (t) =>
    withFixture(t, async ({ path, workspace }) => {
      const projectPath = path("work");
      mkdirSync(projectPath);
      mkdirSync(path("target"));
      writeFileSync(path("target", "input.txt"), "outside");
      symlinkSync(path("target"), path("work", "junction"), "junction");
      const file = path("work", "Input.txt");
      writeFileSync(file, "inside");
      const service = workspace();
      assert.equal(
        await service.readFile({ projectPath, path: "Input.txt", maxBytes: 6 }),
        "inside",
      );
      assert.equal(
        (await service.inspectPath({ projectPath, path: "Input.txt" })).kind,
        "file",
      );
      assert.equal(
        await service.readFile({
          projectPath,
          path: "missing",
          optional: true,
        }),
        null,
      );
      await assert.rejects(
        service.readFile({ projectPath, path: "Input.txt", maxBytes: 5 }),
      );
      await assert.rejects(
        service.readFile({ projectPath, path: "input.txt", optional: true }),
      );
      await assert.rejects(
        service.readFile({ projectPath, path: "junction/input.txt" }),
      );
      await assert.rejects(
        service.readFile({ projectPath, path: "Input.txt:stream" }),
      );
      const streamed = path("work", "streamed.txt");
      writeFileSync(streamed, "default");
      writeFileSync(`${streamed}:stream`, "alternate");
      await assert.rejects(
        service.readFile({ projectPath, path: streamed }),
        (error) => error.cause?.reason === "streams",
      );
      linkSync(file, path("work", "copy.txt"));
      await assert.rejects(
        service.readFile({ projectPath, path: "Input.txt" }),
      );
      const metadataOnly = workspace({
        open: (candidate) => assert.notEqual(candidate, file),
      });
      assert.equal(
        await metadataOnly.hasFileIsolationDrift({ projectPath, path: file }),
        true,
      );
    }),
);

test(
  "Windows Workspace rejects alternate-name exclusions and reserves missing control paths",
  native,
  (t) =>
    withFixture(t, async ({ path, workspace, assignShortName }) => {
      const workspacePath = path("work");
      const stateRoot = path("state");
      mkdirSync(workspacePath);
      const leaf = path("work", "Long Name.txt");
      writeFileSync(leaf, "opaque");
      await assignShortName(leaf, "OPAQUE~7.TXT");
      const assertOpaque = (candidate) => {
        assert.notEqual(candidate, leaf);
        assert.notEqual(candidate, path("work", "OPAQUE~7.TXT"));
      };
      const service = workspace({ open: assertOpaque, probe: assertOpaque });
      await assert.rejects(
        service.inspect({
          workspacePath,
          stateRoot,
          excludePaths: ["OPAQUE~7.TXT"],
        }),
        /alternate names/u,
      );
      await assert.rejects(
        service.inspect({
          workspacePath,
          stateRoot,
          excludePaths: ["missing/.GiT/leaf"],
        }),
        /reserved control paths/u,
      );
      const reserved = await service.inspectControls({
        workspacePath,
        stateRoot,
        paths: ["missing/.AgEnTs/nested/.CoDeX/file"],
      });
      assert.ok(reserved.includes(path("work", "missing", ".AgEnTs")));
      assert.ok(
        reserved.includes(
          path("work", "missing", ".AgEnTs", "nested", ".CoDeX"),
        ),
      );

      const selected = path("work", "selected.txt");
      writeFileSync(selected, "original");
      const request = {
        workspacePath,
        stateRoot,
        inspectionPaths: ["selected.txt"],
        excludePaths: ["Long Name.txt"],
      };
      const { controlEvidence } = await service.inspect({
        ...request,
        reacquisition: null,
      });
      rmSync(selected);
      linkSync(leaf, selected);

      const guardLeaf = (candidate) => {
        assertOpaque(candidate);
        assert.notEqual(candidate, selected);
      };
      const replayService = workspace({ open: guardLeaf, probe: guardLeaf });
      await assert.rejects(
        replayService.inspect({ ...request, reacquisition: controlEvidence }),
        (error) => {
          assert.equal(error.code, race.code);
          assert.equal(
            replayService.classifyControlFailure(error),
            "binding_changed",
          );
          assert.deepEqual(describeSnapshotRaceDetail(error), {
            snapshotRace: null,
            workspaceGuard: "directory-open",
            scopes: ["inspection", "workspace"],
          });
          return true;
        },
      );
      await assert.rejects(replayService.inspect(request), (error) => {
        assert.equal(error.code, "ERR_WORKSPACE_PATH");
        assert.match(error.message, /excluded trees through aliases/u);
        assert.equal(replayService.classifyControlFailure(error), null);
        return true;
      });

      const output = path("work", "output.txt");
      const marker = path("work", ".git");
      writeFileSync(output, "output");
      const outputRequest = {
        workspacePath,
        stateRoot,
        inspectionPaths: [],
        outputPaths: ["output.txt"],
      };
      const initial = await service.inspect({
        ...outputRequest,
        reacquisition: null,
      });
      linkSync(output, marker);

      function noOutputOrMarkerAccess(candidate) {
        assert.notEqual(candidate, output);
        assert.notEqual(candidate, marker);
      }
      const outputService = workspace({
        open: noOutputOrMarkerAccess,
        probe: noOutputOrMarkerAccess,
      });
      await assert.rejects(
        outputService.inspect({
          ...outputRequest,
          reacquisition: initial.controlEvidence,
        }),
        (error) => {
          assert.equal(error.code, race.code);
          assert.equal(
            outputService.classifyControlFailure(error),
            "binding_changed",
          );
          assert.deepEqual(describeSnapshotRaceDetail(error), {
            snapshotRace: null,
            workspaceGuard: "control-directory",
            scopes: ["workspace"],
          });
          return true;
        },
      );
      await assert.rejects(outputService.inspect(outputRequest), (error) => {
        assert.equal(error.code, "ERR_WORKSPACE_PATH");
        assert.match(error.message, /hide reserved control paths/u);
        assert.equal(outputService.classifyControlFailure(error), null);
        return true;
      });
    }),
);

test(
  "Windows Workspace refuses a file-only replacement before directory descent",
  native,
  (t) =>
    withFixture(t, async ({ path, workspace }) => {
      const workspacePath = path("work");
      const file = path("work", "selected");
      mkdirSync(workspacePath);
      writeFileSync(file, "original");
      const request = {
        workspacePath,
        stateRoot: path("state"),
        inspectionPaths: ["selected"],
        inspectionFilesOnly: true,
      };
      let replaced = false;
      function noDescendant(candidate) {
        assert.ok(!candidate.startsWith(`${file}\\`));
      }
      const service = workspace({
        afterMetadata(candidate, stat) {
          if (candidate !== file || replaced) return;
          assert.ok(stat.isFile());
          rmSync(file);
          mkdirSync(file);
          mkdirSync(win32.join(file, ".git"));
          replaced = true;
        },
        probe: noDescendant,
        query: noDescendant,
        open: noDescendant,
        afterList(candidate) {
          assert.notEqual(candidate, file);
        },
      });
      await assert.rejects(service.inspect(request), (error) => {
        assert.equal(error.code, race.code);
        assert.deepEqual(describeSnapshotRaceDetail(error), {
          snapshotRace: null,
          workspaceGuard: "directory-open",
          scopes: ["inspection", "workspace"],
        });
        return true;
      });
      assert.ok(replaced);

      const admission = workspace({
        probe: noDescendant,
        query: noDescendant,
        open(candidate) {
          noDescendant(candidate);
          assert.notEqual(candidate, file);
        },
      });
      for (const field of ["excludePaths", "outputPaths"]) {
        await assert.rejects(
          admission.inspect({ ...request, [field]: ["selected/opaque"] }),
          {
            code: "ERR_WORKSPACE_PATH",
            message: "File-only inspection paths cannot be directories.",
          },
        );
      }
    }),
);

test(
  "Windows Workspace relists held directories to detect new control routes",
  native,
  (t) =>
    withFixture(t, async ({ path, workspace, assignShortName }) => {
      const workspacePath = path("work");
      mkdirSync(workspacePath);
      const request = { workspacePath, stateRoot: path("state") };
      const ancestorControl = path(".agents");
      const projectedControl = path("work", ".claude.json");
      writeFileSync(ancestorControl, "");
      writeFileSync(projectedControl, "{}");
      writeFileSync(path("work", "café"), "");
      let projections = 0;
      let ancestorHits = 0;
      let checkingAncestor = false;
      const stable = workspace({
        afterList(candidate) {
          if (candidate === workspacePath)
            writeFileSync(path("work", `ordinary-${++projections}.txt`), "");
        },
        query(candidate, method) {
          if (candidate !== ancestorControl) return;
          assert.equal(method, "queryRoutingName");
          checkingAncestor = true;
        },
        beforeRequest(type) {
          if (checkingAncestor) assert.equal(type, "query-routing-name");
        },
        afterQuery(candidate, entry) {
          if (candidate !== ancestorControl) return;
          assert.equal(entry.name, ".agents");
          ancestorHits++;
          checkingAncestor = false;
        },
      });
      const { controlPaths } = await stable.inspect(request);
      assert.ok(controlPaths.includes(projectedControl));
      assert.equal(projections, 2);
      assert.equal(ancestorHits, 2);

      let inserted = false;
      const service = workspace({
        afterList(candidate) {
          if (candidate !== workspacePath || inserted) return;
          mkdirSync(path("work", "new", ".git"), { recursive: true });
          inserted = true;
        },
      });
      await assert.rejects(service.inspect(request), (error) => {
        assert.equal(error.code, race.code);
        assert.deepEqual(describeSnapshotRaceDetail(error), {
          snapshotRace: null,
          workspaceGuard: "control-directory",
          scopes: ["workspace"],
        });
        return true;
      });
      assert.ok(inserted);
      rmSync(path("work", "new"), { recursive: true });

      const lateControl = path("work", ".agents");
      let projectedHit = false;
      const late = workspace({
        afterQuery(candidate, entry, method) {
          if (candidate !== lateControl) return;
          if (method === "queryRoutingName") {
            assert.equal(entry, null);
            writeFileSync(lateControl, "");
          } else {
            assert.equal(entry.name, ".agents");
            projectedHit = true;
          }
        },
        probe: (candidate) => assert.notEqual(candidate, lateControl),
        open: (candidate) => assert.notEqual(candidate, lateControl),
      });
      await assert.rejects(late.inspect(request), race);
      assert.ok(projectedHit);
      rmSync(lateControl);

      const pointer = path("work", ".git");
      let routingHit = false;
      const latePointer = workspace({
        afterQuery(candidate, entry, method) {
          if (candidate !== pointer) return;
          if (method === "queryName") {
            assert.equal(entry, null);
            writeFileSync(pointer, "gitdir: metadata\n");
          } else {
            assert.equal(entry.name, ".git");
            routingHit = true;
          }
        },
        probe: (candidate) => assert.notEqual(candidate, pointer),
        open: (candidate) => assert.notEqual(candidate, pointer),
      });
      await assert.rejects(
        latePointer.inspect({ ...request, outputPaths: ["output.txt"] }),
        race,
      );
      assert.ok(routingHit);
      rmSync(pointer);

      const nested = path("work", "nested");
      mkdirSync(nested);
      for (const [file, control, shortName] of [
        [".GiT", ".git", null],
        ["Long Name.txt", "HEAD", "HEAD"],
      ]) {
        const listed = win32.join(nested, file);
        const marker = win32.join(nested, control);
        writeFileSync(listed, "");
        if (shortName) await assignShortName(listed, shortName);
        let missed = false;
        const removed = workspace({
          afterList(candidate) {
            if (candidate === nested) rmSync(listed);
          },
          afterQuery(candidate, entry, method) {
            if (candidate !== marker) return;
            assert.equal(method, "queryName");
            assert.equal(entry, null);
            missed = true;
          },
        });
        await assert.rejects(removed.inspect(request), race);
        assert.ok(
          missed,
          `Projected lookup must miss ${control} after removal.`,
        );
      }
    }),
);

test(
  "Windows Workspace protects bare controls while leaving an excluded marker unopened",
  native,
  (t) =>
    withFixture(t, async ({ path, workspace }) => {
      const workspacePath = path("work");
      const bare = path("work", "bare");
      mkdirSync(path("work", "bare", "objects"), { recursive: true });
      mkdirSync(path("work", "bare", "refs"));
      const head = path("work", "bare", "HEAD");
      writeFileSync(head, "ref: refs/heads/main\n");
      const unopened = (candidate) => assert.notEqual(candidate, head);
      const service = workspace({ probe: unopened, open: unopened });
      const stateRoot = path("state");
      const controls = await service.inspectControls({
        workspacePath,
        stateRoot,
        paths: [bare],
      });
      assert.ok(controls.includes(bare));
      await assert.rejects(
        service.inspect({
          workspacePath,
          stateRoot,
          excludePaths: ["bare/HEAD"],
        }),
        /overlap a protected control boundary/u,
      );

      rmdirSync(path("work", "bare", "refs"));
      const inspection = await service.inspect({
        workspacePath,
        stateRoot,
        excludePaths: ["bare/HEAD"],
      });
      mkdirSync(path("work", "bare", "refs"));
      await assert.rejects(
        service.snapshot({ inspection }),
        /overlap a protected control boundary/u,
      );
    }),
);

test(
  "Windows Workspace captures scoped snapshots through held handles",
  native,
  (t) =>
    withFixture(t, async ({ path, workspace }) => {
      const workspacePath = path("work");
      const selected = path("work", "selected");
      const large = path("work", "selected", "large");
      const excluded = path("work", "selected", "excluded");
      const output = path("work", "output");
      const protectedFile = path("work", "a-protected");
      mkdirSync(selected, { recursive: true });
      mkdirSync(excluded);
      writeFileSync(large, Buffer.alloc(READ_CHUNK + 1, 7));
      writeFileSync(protectedFile, "protected");
      writeFileSync(path("work", "unselected"), "outside");
      const noExcludedAccess = (candidate) =>
        assert.ok(
          candidate !== excluded && !candidate.startsWith(`${excluded}\\`),
        );
      const request = {
        workspacePath,
        stateRoot: path("state"),
        inspectionPaths: ["selected"],
        inputPaths: [protectedFile],
        outputPaths: [output],
        excludePaths: ["selected/excluded"],
      };

      let reads = 0;
      let continuations = 0;
      let rereads = 0;
      const workspaceBindings = [];
      const service = workspace({
        probe: noExcludedAccess,
        open: noExcludedAccess,
        query(candidate, method) {
          if (candidate === workspacePath) workspaceBindings.push(method);
        },
        beforeRequest(type) {
          if (type === "read") reads++;
          if (type === "read-next") continuations++;
          if (type === "verify-next") rereads++;
        },
      });
      const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
      const inspection = await service.inspect(request);
      assert.equal(
        inspection.bindings.find(({ path }) => path === output).exists,
        false,
      );
      writeFileSync(output, "output");
      const snapshot = await service.snapshot({ inspection });
      assert.deepEqual(workspaceBindings, [
        "queryRoutingName",
        "queryRoutingName",
      ]);
      assert.deepEqual(
        snapshot.entries
          .filter(({ kind }) => kind !== "missing")
          .map(({ path }) => path),
        [protectedFile, output, selected, large],
      );
      const byPath = (snapshot, path) =>
        snapshot.entries.find((entry) => entry.path === path);
      assert.equal(
        byPath(snapshot, large).hash,
        sha(Buffer.alloc(READ_CHUNK + 1, 7)),
      );
      assert.equal(byPath(snapshot, output).hash, sha("output"));
      assert.deepEqual(
        snapshot.entries.map(({ path }) => path),
        snapshot.entries.map(({ path }) => path).sort(),
      );
      assert.equal(reads, 3);
      assert.equal(continuations, 1);
      const finalContinuation = rereads;

      function fingerprints({ contentFingerprint, identityFingerprint }) {
        return [contentFingerprint, identityFingerprint];
      }
      const unchanged = await service.snapshot({ inspection });
      assert.deepEqual(fingerprints(unchanged), fingerprints(snapshot));
      const narrower = await service.inspect({
        ...request,
        excludePaths: [...request.excludePaths, "selected/absent"],
      });
      const narrowed = await service.snapshot({ inspection: narrower });
      assert.deepEqual(narrowed.entries, snapshot.entries);
      for (const [index, digest] of fingerprints(narrowed).entries())
        assert.notEqual(digest, fingerprints(snapshot)[index]);

      const rebound = await service.inspect(request);
      const originalOutput = rebound.bindings.find(
        ({ path }) => path === output,
      );
      assert.deepEqual(
        originalOutput.identity,
        byPath(snapshot, output).identity,
      );
      renameSync(output, path("old-output"));
      writeFileSync(output, "output");
      const replacement = await service.snapshot({ inspection: rebound });
      assert.equal(byPath(replacement, output).hash, sha("output"));
      assert.notDeepEqual(
        byPath(replacement, output).identity,
        originalOutput.identity,
      );
      assert.equal(replacement.contentFingerprint, snapshot.contentFingerprint);
      assert.notEqual(
        replacement.identityFingerprint,
        snapshot.identityFingerprint,
      );

      const faulted = workspace({
        fileOptions: (candidate) =>
          candidate === large ? { testFault: "verify-bytes" } : undefined,
      });
      function guard(expected) {
        return (error) => {
          assert.equal(error.code, race.code);
          assert.deepEqual(describeSnapshotRaceDetail(error), {
            snapshotRace: null,
            ...expected,
          });
          return true;
        };
      }
      await assert.rejects(
        faulted.snapshot({ inspection: rebound }),
        guard({
          workspaceGuard: "capture-file",
          scopes: ["inspection", "workspace"],
        }),
      );

      const sweepFile = path("sweep-witness");
      writeFileSync(sweepFile, "held but unread");
      let steps = 0;
      let renamed = false;
      const sweep = workspace({
        start: (session) =>
          session.openFile(sweepFile, { testFault: "share-delete" }),
        beforeRequest(type) {
          if (type !== "verify-next" || ++steps !== finalContinuation) return;
          renameSync(sweepFile, path("sweep-renamed"));
          renamed = true;
        },
      });
      await assert.rejects(sweep.snapshot({ inspection: rebound }), guard({}));
      assert.ok(renamed);
      assert.equal(steps, finalContinuation);

      reads = 0;
      let rewritten = false;
      await assert.rejects(
        service.snapshot({
          inspection: rebound,
          onProgress({ phase }) {
            if (phase !== "capture" || rewritten) return;
            writeFileSync(protectedFile, "rewritten");
            utimesSync(protectedFile, 1_000_000_000, 1_000_000_000);
            rewritten = true;
          },
        }),
        guard({
          workspaceGuard: "capture-file",
          scopes: ["input", "workspace"],
        }),
      );
      assert.ok(rewritten);
      assert.equal(reads, 0);

      let initialReads = 0;
      let nextReads = 0;
      const rewriteAtNativeRead = workspace({
        beforeRequest(type) {
          if (type === "read-next") nextReads++;
          // The two small roots have finished when the large file starts.
          if (type !== "read" || ++initialReads !== 3) return;
          writeFileSync(large, Buffer.alloc(READ_CHUNK + 1, 8));
          utimesSync(large, 1_000_000_001, 1_000_000_001);
        },
      });
      await assert.rejects(
        rewriteAtNativeRead.snapshot({ inspection: rebound }),
        guard({
          workspaceGuard: "capture-file",
          scopes: ["inspection", "workspace"],
        }),
      );
      assert.equal(initialReads, 3);
      assert.equal(
        nextReads,
        0,
        "The native guard must refuse before returning the first full chunk.",
      );

      let rewrittenDuringRead = false;
      const rewriteDuringRead = workspace({
        beforeRequest(type) {
          if (type !== "read-next" || rewrittenDuringRead) return;
          writeFileSync(large, Buffer.alloc(READ_CHUNK + 1, 9));
          utimesSync(large, 1_000_000_002, 1_000_000_002);
          rewrittenDuringRead = true;
        },
      });
      await assert.rejects(
        rewriteDuringRead.snapshot({ inspection: rebound }),
        guard({
          workspaceGuard: "capture-file",
          scopes: ["inspection", "workspace"],
        }),
      );
      assert.ok(rewrittenDuringRead);

      utimesSync(selected, 1_000_000_000, 1_000_000_000);
      let restored = false;
      await assert.rejects(
        service.snapshot({
          inspection: rebound,
          onProgress({ phase }) {
            if (phase !== "verify" || restored) return;
            const transient = path("work", "selected", "transient");
            writeFileSync(transient, "");
            rmSync(transient);
            restored = true;
          },
        }),
        guard({
          workspaceGuard: "capture-directory",
          scopes: ["inspection", "workspace"],
        }),
      );
      assert.ok(restored);

      const latePath = path("work", "selected", "LaTe");
      const lateRequest = {
        ...request,
        excludePaths: [...request.excludePaths, "selected/late"],
      };
      const beforeLateAlias = await service.inspect(lateRequest);
      let appeared = false;
      function noLateAccess(candidate) {
        assert.ok(
          candidate !== latePath && !candidate.startsWith(`${latePath}\\`),
        );
      }
      const lateAlias = workspace({
        open: noLateAccess,
        probe: noLateAccess,
        afterQuery(candidate, entry) {
          if (candidate !== path("work", "selected", "late") || appeared)
            return;
          assert.equal(entry, null);
          mkdirSync(latePath);
          appeared = true;
        },
      });
      await assert.rejects(
        lateAlias.snapshot({ inspection: beforeLateAlias }),
        race,
      );
      assert.ok(appeared);
      rmdirSync(latePath);

      const siblings = Array.from({ length: 8 }, (_, index) =>
        path("work", "selected", `empty-${index}`),
      );
      for (const sibling of siblings) writeFileSync(sibling, "");
      const enumerated = workspace({
        query(candidate) {
          assert.ok(
            !siblings.includes(candidate),
            "Listed siblings must reuse the parent listing.",
          );
        },
        probe: noExcludedAccess,
        open: noExcludedAccess,
      });
      const expanded = await enumerated.snapshot({ inspection: rebound });
      assert.deepEqual(
        expanded.entries
          .filter(({ path }) => siblings.includes(path))
          .map(({ path, size }) => [path, size]),
        siblings.map((path) => [path, 0]),
      );

      renameSync(protectedFile, path("old-protected"));
      writeFileSync(protectedFile, "protected");
      await assert.rejects(service.snapshot({ inspection: rebound }), {
        code: "ERR_WORKSPACE_DRIFT",
      });
    }),
);

test(
  "Windows Workspace captures only declared inputs and refuses aliased state overlap",
  native,
  (t) =>
    withFixture(t, async ({ path, workspace, assignShortName }) => {
      const input = path("Long Input");
      const state = path("Long State");
      mkdirSync(input);
      mkdirSync(state);
      const file = path("Long Input", "declared.txt");
      writeFileSync(file, "declared");
      writeFileSync(path("Long State", "secret.txt"), "state");
      const unsafe = path(".git");
      symlinkSync(state, unsafe, "junction");
      await assignShortName(input, "INPUT~7");
      await assignShortName(state, "STATE~7");
      function outsideControl(candidate) {
        assert.notEqual(candidate, unsafe);
      }
      let reads = 0;
      let lists = 0;
      const aliasQueries = [];
      const stateAlias = path("STATE~7");
      let beforeRead;
      const service = workspace({
        open: outsideControl,
        probe: outsideControl,
        query(candidate, method) {
          outsideControl(candidate);
          if (candidate === stateAlias) aliasQueries.push(method);
        },
        beforeRequest(type) {
          if (type === "list") lists++;
          if (type === "read") {
            reads++;
            beforeRead?.();
          }
        },
      });
      const snapshot = await service.snapshotInputs({
        paths: [input],
        stateRoot: path("STATE~7", "missing", "deeper"),
      });
      assert.deepEqual(aliasQueries, ["queryRoutingName", "queryRoutingName"]);
      assert.equal(lists, 2, "Only the declared input tree needs enumeration.");
      assert.deepEqual(
        snapshot.bindings.map(({ path }) => path),
        [input],
      );
      assert.deepEqual(
        snapshot.entries.map(({ path }) => path),
        [input, file],
      );
      assert.equal(
        snapshot.entries[1].hash,
        createHash("sha256").update("declared").digest("hex"),
      );
      assert.equal(reads, 1);

      for (const [root, stateRoot] of [
        [input, path("Long Input", "missing")],
        [input, path("INPUT~7", "missing", "deeper")],
        [input, path("long input", "missing")],
        [file, input],
        [file, path("INPUT~7")],
      ])
        await assert.rejects(
          service.snapshotInputs({ paths: [root], stateRoot }),
          {
            code: "ERR_WORKSPACE_PATH",
            message: "Declared read trees must be disjoint from state storage.",
          },
        );
      assert.equal(reads, 1);

      beforeRead = () => mkdirSync(path("Long State", "missing"));
      await assert.rejects(
        service.snapshotInputs({
          paths: [input],
          stateRoot: path("STATE~7", "missing", "deeper"),
        }),
        race,
      );
    }),
);

test(
  "Windows Workspace replays drive-rooted Git routes through held directories",
  native,
  (t) =>
    withFixture(t, async ({ path, workspace }) => {
      const enclosing = path("enclosing");
      const workspacePath = path("enclosing", "work");
      const metadata = path("metadata");
      const shared = path("shared");
      mkdirSync(workspacePath, { recursive: true });
      mkdirSync(metadata);
      mkdirSync(shared);
      mkdirSync(path("hop"));
      const pointer = path("enclosing", ".GiT");
      writeFileSync(
        pointer,
        `gitdir: ${path("hop").replaceAll("\\", "/")}/../metadata\n`,
      );
      writeFileSync(path("metadata", "CoMmOnDiR"), "../shared\n");
      const stateRoot = path("state");
      const externalSource = path("external");
      const selection = path("enclosing", "work", "selected");
      mkdirSync(stateRoot);
      mkdirSync(externalSource);
      mkdirSync(selection);
      let siblingCreated = false;
      const service = workspace({
        afterList(candidate) {
          if (candidate !== metadata || siblingCreated) return;
          writeFileSync(path("enclosing", "unrelated.txt"), "unrelated");
          siblingCreated = true;
        },
      });
      assert.equal(await service.exclusionPath({ workspacePath }), enclosing);
      const request = { workspacePath, stateRoot, paths: [] };
      const initial = await service.inspectControls({
        ...request,
        reacquisition: null,
      });
      assert.ok(siblingCreated);
      for (const protectedPath of [pointer, metadata, shared])
        assert.ok(initial.controlPaths.includes(protectedPath));
      const replay = { ...request, reacquisition: initial.evidence };
      assert.deepEqual(await service.inspectControls(replay), initial);
      const inspectionRequest = {
        workspacePath,
        stateRoot,
        inspectionPaths: [selection],
        sourcePaths: [externalSource],
      };
      const inspection = await service.inspect({
        ...inspectionRequest,
        reacquisition: null,
      });
      function bindingChanged(error) {
        assert.equal(error.code, race.code);
        assert.equal(service.classifyControlFailure(error), "binding_changed");
        assert.equal(
          describeSnapshotRaceDetail(error)?.workspaceGuard,
          "directory-open",
        );
        return true;
      }
      function ordinaryRefusal(error) {
        assert.equal(error.code, "ERR_WORKSPACE_PATH");
        assert.equal(service.classifyControlFailure(error), null);
        return true;
      }
      for (const replaced of [
        workspacePath,
        enclosing,
        stateRoot,
        externalSource,
        selection,
      ]) {
        const parked = path("parked");
        renameSync(replaced, parked);
        let junctionCreated = false;
        try {
          symlinkSync(parked, replaced, "junction");
          junctionCreated = true;
          if (replaced !== externalSource && replaced !== selection) {
            await assert.rejects(
              service.inspectControls(replay),
              bindingChanged,
            );
            await assert.rejects(
              service.inspectControls(request),
              ordinaryRefusal,
            );
          }
          await assert.rejects(
            service.inspect({
              ...inspectionRequest,
              reacquisition: inspection.controlEvidence,
            }),
            bindingChanged,
          );
          await assert.rejects(
            service.inspect(inspectionRequest),
            ordinaryRefusal,
          );
        } finally {
          if (junctionCreated) rmdirSync(replaced);
          renameSync(parked, replaced);
        }
      }
      const nested = path("enclosing", "work", "nested");
      mkdirSync(nested);
      writeFileSync(win32.join(nested, ".GiT"), "gitdir: ../../../metadata\n");
      await assert.rejects(
        service.inspect({
          workspacePath,
          stateRoot,
          inspectionPaths: [],
          outputPaths: ["nested/out"],
        }),
        /nested Git worktree/u,
      );

      // Replacing a target must invalidate replay even with unchanged pointer text.
      rmdirSync(shared);
      mkdirSync(shared);
      await assert.rejects(service.inspectControls(replay), (error) => {
        assert.equal(service.classifyControlFailure(error), "binding_changed");
        return true;
      });
      const junction = path("junction");
      symlinkSync(metadata, junction, "junction");
      try {
        writeFileSync(
          pointer,
          `gitdir: ${junction.replaceAll("\\", "/")}/../metadata\n`,
        );
        await assert.rejects(
          service.inspectControls(request),
          /ordinary|real directories/u,
        );
      } finally {
        rmdirSync(junction);
      }
    }),
);
