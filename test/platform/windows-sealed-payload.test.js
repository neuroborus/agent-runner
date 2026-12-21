import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { link, lstat, open } from "node:fs/promises";
import { win32 } from "node:path";
import test from "node:test";

import { READ_CHUNK } from "../../src/platform/windows/filesystem-host.js";
import { publishWindowsRuntimePayload } from "../../src/platform/windows/runtime-package/materialization.js";
import { sameObservation } from "../../src/platform/windows/runtime-package/observation.js";
import { prepareWindowsRuntimePayload } from "../../src/platform/windows/runtime-package/preparation.js";
import {
  bindPublication,
  inspectWindowsStoredPayload,
  settlePublication,
} from "../../src/platform/windows/runtime-package/publication.js";
import { privateStateRootFixture } from "../state/windows-private-state-fixture.js";
import { withPrivateStateHosts } from "../state/windows-state-host-fixture.js";
import {
  fixtureTarget,
  fixtureTreeTargets,
  runFixtureAclScript,
} from "../support/windows/fixture-acls.js";

const windowsX64 = process.platform === "win32" && process.arch === "x64";
const options = { skip: !windowsX64, timeout: 120_000 };
const MANIFEST = "release-manifest.json";
const read = (file, bytes) =>
  file.read({ maxBytes: bytes.length, links: "single" });

async function openRuntime(session, path, create = false) {
  const parent = await session.openDirectory(win32.dirname(path));
  const root = await parent.openState(win32.basename(path), "directory", {
    root: true,
  });
  const payloads = await root.openState("payloads", "directory", { create });
  return { root, payloads };
}

async function sealedFixture(t, native, { seed = true, beforeRestore } = {}) {
  const targets = [];
  const retirements = [];
  let startupRetirementUnproved = false;
  let helperRetired = true;
  async function openHeldSession(hold) {
    try {
      const session = await native.openFilesystem(hold);
      retirements.push(session.retired);
      return session;
    } catch (cause) {
      startupRetirementUnproved ||= cause?.reason === "retirement";
      throw cause;
    }
  }
  const openSession = () => openHeldSession();
  async function withSession(run) {
    const session = await openSession();
    async function close() {
      try {
        await session.close();
      } finally {
        assert.equal((await session.retired).verified, true);
      }
    }
    let result;
    try {
      result = await run(session);
    } catch (failure) {
      // beforeRemove independently requires retirement before any recovery.
      await close().catch(() => {});
      throw failure;
    }
    await close();
    return result;
  }
  async function setAcl(mode, selected) {
    if (selected.length === 0) return;
    helperRetired = false;
    const code = await runFixtureAclScript(mode, selected);
    helperRetired = true;
    assert.equal(code, 0, `Could not ${mode} identity-bound fixture DACLs.`);
  }
  function recordTarget(session, anchor, stat) {
    const target = fixtureTarget(session, anchor, stat);
    targets.push(target);
    return target;
  }
  const { root } = await privateStateRootFixture(t, native, {
    async beforeRemove() {
      assert.ok(helperRetired, "Fixture ACL helper retirement was unproved.");
      assert.ok(!startupRetirementUnproved);
      for (const retirement of retirements)
        assert.equal((await retirement).verified, true);
      await beforeRestore?.();
      await setAcl(
        "restore",
        targets.toSorted(
          (a, b) => b.path.split("\\").length - a.path.split("\\").length,
        ),
      );
    },
  });
  const files = new Map([
    ["bin/x.js", Buffer.from("export {};\n")],
    ["lib/a/b.js", Buffer.alloc(200 * 1024, 0x61)],
  ]);
  const manifestBytes = Buffer.from(
    JSON.stringify(
      [...files].map(([path, bytes]) => [path, { size: bytes.length }]),
    ),
  );
  const declare = (bytes) => JSON.parse(bytes.toString("utf8"));
  const id = createHash("sha256").update(manifestBytes).digest("hex");
  const name = `.payload-${id}-${randomUUID()}`;
  const treePath = win32.join(root, "payloads", name);
  if (seed) {
    await withSession(async (session) => {
      const { payloads } = await openRuntime(session, root, true);
      async function create(parent, name, kind, bytes) {
        const anchor = await parent.openState(name, kind, {
          create: true,
          ...(kind === "file" && { access: "write" }),
        });
        recordTarget(session, anchor, await anchor.stat());
        if (bytes)
          for (let offset = 0; offset < bytes.length; offset += READ_CHUNK)
            await anchor.stateWrite(
              offset,
              bytes.subarray(offset, offset + READ_CHUNK),
            );
        return anchor;
      }
      const reference = await payloads.openState(id, "file", {
        access: "write",
        create: true,
      });
      await reference.stateWrite(0, Buffer.from(name));
      await reference.close();
      const tree = await create(payloads, name, "directory");
      await create(tree, MANIFEST, "file", manifestBytes);
      const bin = await create(tree, "bin", "directory");
      await create(bin, "x.js", "file", files.get("bin/x.js"));
      const lib = await create(tree, "lib", "directory");
      const a = await create(lib, "a", "directory");
      await create(a, "b.js", "file", files.get("lib/a/b.js"));
    });
    await setAcl("seal", targets.toReversed());
  }

  const expect = (capture) => {
    assert.equal(capture.payloadId, id);
    assert.deepEqual(capture.manifestBytes, manifestBytes);
    assert.deepEqual(capture.files, files);
  };
  async function publish({
    hold,
    beforePublish,
    witness,
    sourceFiles = files,
  } = {}) {
    return publishWindowsRuntimePayload(
      { base: win32.dirname(root), path: root },
      { id, files: sourceFiles, manifestBytes },
      {
        async openSession() {
          const session = await openHeldSession(hold);
          return {
            ...session,
            sealState: (...args) => fixture.sealState(session, ...args),
            async publishStatePayload(
              parent,
              tree,
              name,
              destination,
              temporary,
            ) {
              await beforePublish?.();
              return session.publishStatePayload(
                parent,
                tree,
                name,
                destination,
                witness ? witness(temporary) : temporary,
              );
            },
          };
        },
      },
    );
  }
  const fixture = {
    root,
    id,
    name,
    treePath,
    expect,
    files,
    manifestBytes,
    declare,
    openSession,
    publish,
    recordTarget,
    setAcl,
    driftManifest() {
      const last = targets.findLast(
        ({ path }) => win32.basename(path) === MANIFEST,
      );
      assert.ok(last);
      return setAcl("drift", [last]);
    },
    async sealState(session, root, anchor, proof) {
      recordTarget(session, anchor, await anchor.stat());
      return session.sealState(root, anchor, proof);
    },
    withSession,
    open: (session, create) => openRuntime(session, root, create),
    bind: (session, payloads) =>
      bindPublication(session, payloads, id, { name, declare }),
    inspect: () =>
      inspectWindowsStoredPayload(treePath, {
        declare,
        expect,
        openSession,
      }),
    drift: () => setAcl("drift", targets.slice(-1)),
  };
  return fixture;
}

test(
  "Windows sealed payload bindings hold a nested sealed tree under its reference",
  options,
  (t) =>
    withPrivateStateHosts(async (native) => {
      const fixture = await sealedFixture(t, native);
      await fixture.withSession(async (session) => {
        const { payloads } = await fixture.open(session);
        const binding = await fixture.bind(session, payloads);
        assert.equal(
          await settlePublication(binding, fixture.expect),
          fixture.treePath,
        );
      });

      const observe = () =>
        fixture.withSession(async (session) => {
          const { root, payloads } = await fixture.open(session);
          const reference = await payloads.openState(fixture.id, "file");
          const binding = await fixture.bind(session, payloads);
          const observations = new Map([
            ["runtime", await root.stat()],
            ["payloads", await payloads.stat()],
            ["reference", await reference.stat()],
          ]);
          for (const [path, { stats }] of binding.members)
            observations.set(path, stats);
          return observations;
        });
      const before = await observe();
      const from = native.requestCount();
      const inspected = await fixture.inspect();
      const frames = native.requests(from);
      assert.equal(inspected.retirementVerified, true);
      fixture.expect(inspected);
      const readOnly = new Set([
        "open",
        "state-root",
        "state-open",
        "list",
        "list-next",
        "read",
        "read-next",
        "state-check",
        "state-stat",
        "state-reread",
        "state-reread-next",
        "release",
        "close",
      ]);
      for (const frame of frames) {
        assert.ok(readOnly.has(frame.type), frame.type);
        assert.ok(!frame.create, frame.type);
        assert.ok(
          [undefined, "read", "sealed"].includes(frame.access),
          frame.type,
        );
      }
      assert.ok(frames.some(({ type }) => type === "state-reread-next"));
      const after = await observe();
      assert.deepEqual([...before.keys()], [...after.keys()]);
      for (const [path, observation] of before)
        assert.ok(sameObservation(observation, after.get(path)), path);
    }),
);

test(
  "Windows sealed payload rechecks refuse restored DACL and byte drift",
  options,
  (t) =>
    withPrivateStateHosts(async (native) => {
      const fixture = await sealedFixture(t, native);
      await fixture.withSession(async (session) => {
        const { payloads } = await fixture.open(session);
        const sealed = { access: "sealed" };
        const { anchor: tree } = await payloads.openState(
          fixture.name,
          "directory",
          sealed,
        );
        const { anchor: bin } = await tree.openState(
          "bin",
          "directory",
          sealed,
        );
        const { anchor: faulted, stat } = await bin.openState("x.js", "file", {
          ...sealed,
          testFault: "verify-bytes",
        });
        const { anchor: lib } = await tree.openState(
          "lib",
          "directory",
          sealed,
        );
        const { anchor: a } = await lib.openState("a", "directory", sealed);
        const { anchor: large } = await a.openState("b.js", "file", sealed);
        const { anchor: manifest } = await tree.openState(
          MANIFEST,
          "file",
          sealed,
        );
        await read(faulted, fixture.files.get("bin/x.js"));
        await read(large, fixture.files.get("lib/a/b.js"));
        await read(manifest, fixture.manifestBytes);
        // Request order differs from handle order, and the faulted file stays
        // held outside the batch. Neither its bytes nor its observation is swept.
        await session.recheckReads([manifest, large]);
        const attributed = (file) => (error) =>
          error.reason === "changed" &&
          session.verificationFile(error) === file;
        const reread = session.recheckReads([large, manifest]);
        await Promise.all([
          assert.rejects(reread, attributed(manifest)),
          manifest.close(),
        ]);
        await faulted.verifyState();
        assert.ok(sameObservation(stat, await faulted.stat()));
        await assert.rejects(
          session.recheckReads([faulted]),
          attributed(faulted),
        );
        await session.recheckReads([large]);
      });

      await fixture.withSession(async (session) => {
        const { payloads } = await fixture.open(session);
        const before = await fixture.bind(session, payloads);
        await fixture.drift();
        const after = await fixture.bind(session, payloads);
        const path = "lib/a/b.js";
        assert.equal(
          before.members.get(path).daclDigest,
          after.members.get(path).daclDigest,
        );
        assert.notEqual(
          before.members.get(path).stats.ctimeNs,
          after.members.get(path).stats.ctimeNs,
        );
        await assert.rejects(before.recheck(), {
          code: "ERR_WINDOWS_RUNTIME_PACKAGE",
          reason: "changed",
          path,
        });
      });
    }),
);

test(
  "Windows payload preparations seal through the real access and sharing sequence",
  options,
  (t) =>
    withPrivateStateHosts(async (native) => {
      let linked;
      let aliasCreated = false;
      let aliasRecovery;
      const fixture = await sealedFixture(t, native, {
        seed: false,
        beforeRestore: recoverAlias,
      });
      const { id, files, manifestBytes } = fixture;
      const aliasPath = win32.toNamespacedPath(
        win32.join(fixture.root, "manifest-alias"),
      );
      function recoverAlias() {
        if (!aliasCreated) return;
        // The success path and teardown share the same disposition attempt.
        return (aliasRecovery ??= (async () => {
          await fixture.setAcl("remove-alias", [
            { ...linked, path: aliasPath },
          ]);
          await assert.rejects(lstat(aliasPath), { code: "ENOENT" });
          assert.equal((await lstat(linked.path)).nlink, 1);
        })());
      }

      await fixture.withSession(async (session) => {
        const { payloads } = await fixture.open(session, true);
        const parent = fixture.recordTarget(
          session,
          payloads,
          await payloads.stat(),
        );
        const probe = "security-probe";
        await fixture.setAcl("seal", [parent]);
        await assert.rejects(
          payloads.createStateFile(probe, Buffer.from("x")),
          { reason: "changed" },
        );
        await assert.rejects(lstat(win32.join(parent.path, probe)), {
          code: "ENOENT",
        });
        await fixture.setAcl("restore", [parent]);
        const start = native.requestCount();
        let refusedTargets;
        await assert.rejects(
          prepareWindowsRuntimePayload(session, payloads, {
            id,
            files,
            manifestBytes,
            async beforeSeal(name) {
              refusedTargets = await fixtureTreeTargets(
                session,
                payloads,
                name,
              );
              const manifestPath = win32.toNamespacedPath(
                win32.join(session.anchorPath(payloads), name, MANIFEST),
              );
              linked = refusedTargets.find(({ path }) => path === manifestPath);
              assert.ok(linked);
              await fixture.setAcl("private", refusedTargets);
              await link(linked.path, aliasPath);
              aliasCreated = true;
              assert.equal((await lstat(linked.path)).nlink, 2);
            },
          }),
          {
            code: "ERR_WINDOWS_RUNTIME_PACKAGE",
            reason: "links",
            path: MANIFEST,
          },
        );
        const seals = native
          .requests(start)
          .filter(({ type }) => type === "state-seal");
        assert.deepEqual(
          seals.map(({ path, outcome }) => [win32.basename(path), outcome]),
          [[MANIFEST, "links"]],
        );
        await fixture.setAcl("private", refusedTargets);
      });

      await recoverAlias();
      await fixture.setAcl("private", [linked]);

      await fixture.withSession(async (session) => {
        const { payloads } = await fixture.open(session);
        const { name, tree, records } = await prepareWindowsRuntimePayload(
          { sealState: (...args) => fixture.sealState(session, ...args) },
          payloads,
          { id, files, manifestBytes },
        );
        const deepest = tree.members["lib/a/b.js"];
        await deepest.verifyState();
        await assert.rejects(
          async () => {
            const writer = await open(session.anchorPath(deepest), "r+");
            await writer.close();
          },
          { code: /^(EACCES|EPERM|EBUSY)$/u },
        );

        const reference = await payloads.openState(id, "file", {
          access: "write",
          create: true,
        });
        try {
          await reference.stateWrite(0, Buffer.from(name));
        } finally {
          await reference.close();
        }
        const binding = await bindPublication(session, payloads, id, {
          name,
          declare: fixture.declare,
        });
        assert.equal(
          await settlePublication(binding, fixture.expect, {
            baseline: records,
          }),
          win32.join(fixture.root, "payloads", name),
        );
      });
    }),
);

const publishFunction = "function Publish-StatePayload($Request) {";
const renameHold = {
  boundary: publishFunction,
  line: "      $source.path = Join-Component $base.path $destination",
  guard: "$true",
};
const writerHold = {
  boundary: "function Invoke-StateFile($Request) {",
  line: "  if ($operation -ceq 'state-flush-file') {",
  guard: "$entry.name -cmatch '^[a-f0-9]{64}\\z'",
};

async function heldPublication(fixture, boundary, operation) {
  const reached = Promise.withResolvers();
  const publication = fixture.publish({ hold: { ...boundary, reached } });
  let release;
  try {
    release = await Promise.race([
      reached.promise,
      publication.then(() =>
        assert.fail("Publication reached no native hold."),
      ),
    ]);
    return await operation(publication, () => {
      release();
      release = undefined;
    });
  } finally {
    release?.();
    await Promise.allSettled([publication]);
  }
}

test(
  "Windows publishes the sealed tree and resettles an unconfirmed root flush",
  options,
  (t) =>
    withPrivateStateHosts(async (native) => {
      const fixture = await sealedFixture(t, native, { seed: false });
      await fixture.withSession((session) => fixture.open(session, true));
      const start = native.requestCount();
      native.refuseFlushAfter(({ type }) => type === "state-publish-payload");
      await assert.rejects(fixture.publish(), {
        code: "ERR_STATE_SYNC_UNCONFIRMED",
        path: null,
        retirementVerified: true,
      });
      const first = native.requests(start);
      const rename = first.find(({ type }) => type === "state-publish-payload");
      assert.equal(rename.outcome, "verified");
      const reference = win32.join(fixture.root, "payloads", fixture.id);
      const opened = (path) =>
        first.find(
          (entry) => entry.type === "state-open" && entry.path === path,
        );
      const temporary = opened(win32.join(rename.parent, rename.name));
      assert.ok(temporary.identity);
      assert.equal(opened(reference)?.outcome, "missing");
      const bound = first.find(
        (entry) => entry.path === reference && entry.identity !== undefined,
      );
      assert.equal(bound?.identity, temporary.identity);
      const mark = native.requestCount();
      const path = await fixture.publish();
      assert.equal(win32.dirname(path), win32.dirname(reference));
      const retry = native.requests(mark);
      assert.ok(retry.every(({ create }) => !create));
      assert.deepEqual(
        retry
          .filter(({ type }) => type.startsWith("state-flush"))
          .map(({ type, path, outcome }) => [type, path, outcome]),
        [
          ["state-flush-parents", fixture.root, "verified"],
          ["state-flush", fixture.root, "verified"],
          ["state-flush-file", reference, "verified"],
          ["state-flush", win32.dirname(reference), "verified"],
        ],
      );
      await inspectWindowsStoredPayload(path, fixture);
      assert.ok(native.retired());
    }),
);

test(
  "Windows publication refuses a mismatched temporary and restored seal drift around rename",
  options,
  async (t) => {
    const refusal = {
      code: "ERR_WINDOWS_RUNTIME_PACKAGE",
      reason: "changed",
      retirementVerified: true,
    };
    await t.test("temporary witness", (t) =>
      withPrivateStateHosts(async (native) => {
        const fixture = await sealedFixture(t, native, { seed: false });
        await assert.rejects(
          fixture.publish({
            witness: (stats) => ({ ...stats, ino: stats.ino ^ 1n }),
          }),
          refusal,
        );
        await assert.rejects(
          lstat(win32.join(fixture.root, "payloads", fixture.id)),
          { code: "ENOENT" },
        );
      }),
    );
    const beforeRename = {
      ...renameHold,
      line: "    $expected = [Text.Encoding]::ASCII.GetBytes($root.name)",
    };
    for (const [label, boundary] of [
      ["before rename", beforeRename],
      ["after rename", renameHold],
    ])
      await t.test(label, (t) =>
        withPrivateStateHosts(async (native) => {
          const fixture = await sealedFixture(t, native, { seed: false });
          await heldPublication(
            fixture,
            boundary,
            async (publication, release) => {
              await fixture.driftManifest();
              release();
              await assert.rejects(publication, refusal);
            },
          );
          const reference = win32.join(fixture.root, "payloads", fixture.id);
          if (boundary === beforeRename) {
            await assert.rejects(lstat(reference), { code: "ENOENT" });
          } else {
            assert.ok((await lstat(reference)).isFile());
            assert.ok(
              native
                .requests(0)
                .every(
                  ({ type, path }) =>
                    type !== "state-flush-file" || path !== reference,
                ),
            );
          }
        }),
      );
  },
);

test(
  "Windows concurrent payload publishers settle the same winner through both sharing windows",
  options,
  async (t) => {
    for (const [access, boundary] of [
      ["read", renameHold],
      ["write", writerHold],
    ])
      await t.test(`sharing at the ${access} open`, (t) =>
        withPrivateStateHosts(async (native) => {
          const fixture = await sealedFixture(t, native, { seed: false });
          const parent = win32.join(fixture.root, "payloads");
          const reference = win32.join(parent, fixture.id);
          const ready = Promise.withResolvers();
          const proceed = Promise.withResolvers();
          const losing = fixture.publish({
            async beforePublish() {
              ready.resolve();
              await proceed.promise;
            },
          });
          try {
            await Promise.race([
              ready.promise,
              losing.then(() => assert.fail("The contender did not prepare.")),
            ]);
            // Start the losing rename while the winner's native handle is
            // still live. The first sharing reply controls its release.
            await heldPublication(
              fixture,
              boundary,
              async (winner, release) => {
                const start = native.requestCount();
                await assert.rejects(fixture.publish(), {
                  code: "ERR_WINDOWS_RUNTIME_PACKAGE",
                  reason: "sharing",
                  retirementVerified: true,
                });
                const exhausted = native.requests(start);
                assert.ok(exhausted.every(({ create }) => !create));
                assert.equal(
                  exhausted.filter(
                    (entry) =>
                      entry.type === "state-open" &&
                      entry.path === reference &&
                      entry.access === access &&
                      entry.outcome === "sharing",
                  ).length,
                  20,
                );
                const sharing = native.nextReply(
                  (entry) =>
                    entry.type === "state-open" &&
                    entry.path === reference &&
                    entry.access === access &&
                    entry.outcome === "sharing",
                );
                proceed.resolve();
                await Promise.race([
                  sharing,
                  losing.then(() =>
                    assert.fail("The contender saw no sharing."),
                  ),
                ]);
                release();
                const [selected, adopted] = await Promise.all([winner, losing]);
                assert.equal(adopted, selected);
                await inspectWindowsStoredPayload(selected, fixture);
                const mutations = native
                  .requests(0)
                  .filter(({ type }) => type === "state-publish-payload");
                assert.deepEqual(
                  mutations.map(({ outcome }) => outcome),
                  ["verified", "exists"],
                );
                for (const { name } of mutations)
                  await assert.rejects(lstat(win32.join(parent, name)), {
                    code: "ENOENT",
                  });
              },
            );
          } finally {
            proceed.resolve();
            await Promise.allSettled([losing]);
          }
          assert.ok(native.retired());
        }),
      );
    await t.test("wrong winner", (t) =>
      withPrivateStateHosts(async (native) => {
        const fixture = await sealedFixture(t, native, { seed: false });
        const wrongFiles = new Map(fixture.files);
        const path = "bin/x.js";
        const wrongBytes = Buffer.from(wrongFiles.get(path));
        wrongBytes[0] ^= 1;
        wrongFiles.set(path, wrongBytes);
        let winner;
        let loserStart;
        await assert.rejects(
          fixture.publish({
            async beforePublish() {
              winner = await fixture.publish({ sourceFiles: wrongFiles });
              loserStart = native.requestCount();
            },
          }),
          { code: "ERR_WINDOWS_RUNTIME_PACKAGE", reason: "content", path },
        );
        const losing = native.requests(loserStart);
        const rename = losing.find(
          ({ type }) => type === "state-publish-payload",
        );
        assert.equal(rename.outcome, "exists");
        assert.ok(losing.every(({ type }) => !type.startsWith("state-flush")));
        await assert.rejects(lstat(win32.join(rename.parent, rename.name)), {
          code: "ENOENT",
        });
        const capture = await inspectWindowsStoredPayload(winner, {
          ...fixture,
          expect: ({ files }) => assert.deepEqual(files, wrongFiles),
        });
        assert.deepEqual(capture.files, wrongFiles);
      }),
    );
  },
);
