import assert from "node:assert/strict";
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { hostname, tmpdir } from "node:os";
import { basename, join } from "node:path";
import test from "node:test";

import {
  CLAUDE_STORAGE_IDENTITY,
  recoverClaudeStorage,
} from "../../src/agents/claude/index.js";
import { allocateClaudeStorage } from "../../src/agents/claude/storage.js";
import { mountDevice } from "../../src/agents/claude/storage-mounts.js";
import {
  mountRow,
  provingTopology,
  UNAVAILABLE_STORAGE_EVIDENCE,
} from "../support/claude-storage-evidence.js";

async function fixture(t) {
  const directory = await realpath(
    await mkdtemp(join(tmpdir(), "agent-runner-claude-storage-")),
  );
  t.after(() => rm(directory, { recursive: true, force: true }));
  const temporaryParent = join(directory, "temporary");
  const cwd = join(directory, "workspace");
  await mkdir(temporaryParent);
  await mkdir(cwd);
  return {
    cwd,
    temporaryParent,
    root: join(temporaryParent, `agent-runner-claude-${process.getuid()}`),
    evidence: UNAVAILABLE_STORAGE_EVIDENCE,
  };
}

async function identity(path) {
  const { dev, ino } = await lstat(path, { bigint: true });
  return { device: String(dev), inode: String(ino) };
}

test("records Claude allocation provenance only with read-only tmpfs and boot evidence", async (t) => {
  const bootId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  for (const [name, options] of [
    ["read-only tmpfs", {}],
    ["writable access", { access: "workspace-write" }],
    ["non-tmpfs row", { fileSystem: "ext4" }],
    ["unavailable row", { mountId: "43" }],
    ["device mismatch", { device: "0:0" }],
    [
      "unreadable table",
      { readTopology: UNAVAILABLE_STORAGE_EVIDENCE.readTopology },
    ],
    ["changing table", { changes: true }],
    [
      "unreadable boot ID",
      {
        readBootId: () => {
          throw new Error("No boot ID.");
        },
      },
    ],
    ["mount at the root", { nested: true }],
  ]) {
    await t.test(name, async (t) => {
      const { cwd, temporaryParent, root, evidence } = await fixture(t);
      const { dev } = await lstat(temporaryParent, { bigint: true });
      const device = mountDevice(dev);
      const topology = mountRow(
        "42",
        "/",
        "/",
        options.device ?? device,
        options.fileSystem ?? "tmpfs",
      );
      const nested = mountRow("44", "/", root, device, "tmpfs");
      let topologyReads = 0;
      const records = [];
      await allocateClaudeStorage(
        {
          cwd,
          access: options.access ?? "read-only",
          onResource: (record) => records.push(record),
        },
        {
          temporaryParent,
          readBootId: options.readBootId ?? (() => bootId),
          readDescriptorInfo: () => `mnt_id: ${options.mountId ?? "42"}`,
          readTopology:
            options.readTopology ??
            (() => {
              topologyReads += 1;
              return options.nested || (options.changes && topologyReads === 2)
                ? topology + nested
                : topology;
            }),
        },
      );
      const expected =
        name === "read-only tmpfs"
          ? { bootId, fileSystem: "tmpfs" }
          : undefined;
      assert.deepEqual(
        records.map(({ phase, provenance }) => [phase, provenance]),
        [
          ["allocating", expected],
          ["allocated", expected],
        ],
      );
      if (expected !== undefined) assert.equal(topologyReads, 2);
      if (options.access === "workspace-write") assert.equal(topologyReads, 0);
      await recoverClaudeStorage(
        { resource: records[1], storageForbiddenPaths: [cwd] },
        evidence,
      );
    });
  }
});

test("syncs the canonical parent before journaling for competing allocations", async (t) => {
  const { cwd, temporaryParent, root, evidence } = await fixture(t);
  const alias = `${temporaryParent}-alias`;
  await symlink(temporaryParent, alias);
  const events = [];
  const resources = [];
  const expectedParent = await identity(temporaryParent);
  const syncParent = async (handle, owner) => {
    const { dev, ino } = await handle.stat({ bigint: true });
    assert.deepEqual(
      { device: String(dev), inode: String(ino) },
      expectedParent,
    );
    await handle.sync();
    events.push([owner, "synced"]);
  };
  const request = (owner) => ({
    cwd,
    onResource(resource) {
      events.push([owner, resource?.phase ?? "removed"]);
      if (resource?.phase === "allocating") resources.push(resource);
    },
  });
  let concurrent;
  const first = await allocateClaudeStorage(request("first"), {
    ...evidence,
    temporaryParent: alias,
    async syncParent(parent) {
      assert.deepEqual(await readdir(root), []);
      concurrent = await allocateClaudeStorage(request("concurrent"), {
        ...evidence,
        temporaryParent,
        syncParent: (handle) => syncParent(handle, "concurrent"),
      });
      await syncParent(parent, "first");
    },
  });
  await Promise.all([first.verify(), concurrent.verify()]);
  assert.deepEqual(events, [
    ["concurrent", "synced"],
    ["concurrent", "allocating"],
    ["concurrent", "allocated"],
    ["first", "synced"],
    ["first", "allocating"],
    ["first", "allocated"],
  ]);
  const expectedRoot = { path: root, ...(await identity(root)) };
  assert.deepEqual(
    resources.map((resource) => resource.root),
    [expectedRoot, expectedRoot],
  );
  assert.notEqual(first.directory, concurrent.directory);
  await first.remove();
  await concurrent.verify();
  await concurrent.remove();
  assert.deepEqual(await readdir(root), []);
});

test("rejects unsafe root collisions before syncing or journaling", async (t) => {
  for (const kind of ["file", "symlink", "wrong mode"]) {
    await t.test(kind, async (t) => {
      const { cwd, temporaryParent, root } = await fixture(t);
      if (kind === "file") await writeFile(root, "Keep.\n");
      if (kind === "symlink") {
        const target = `${root}-target`;
        await mkdir(target, { mode: 0o700 });
        await symlink(target, root);
      }
      if (kind === "wrong mode") {
        await mkdir(root);
        await chmod(root, 0o755);
      }
      const before = await identity(root);
      const effects = [];
      await assert.rejects(
        allocateClaudeStorage(
          { cwd, onResource: (resource) => effects.push(resource) },
          { temporaryParent, syncParent: () => effects.push("sync") },
        ),
        { code: "ERR_AGENT_ENVIRONMENT_PREPARATION" },
      );
      assert.deepEqual(effects, []);
      assert.deepEqual(await identity(root), before);
    });
  }
});

test("pre-intent sync failure and substitutions preserve the shared root without journaling", async (t) => {
  for (const change of [
    "sync failure",
    "parent replacement",
    "root replacement",
  ]) {
    await t.test(change, async (t) => {
      const { cwd, temporaryParent, root } = await fixture(t);
      const records = [];
      const replaced = change === "parent replacement" ? temporaryParent : root;
      const held = `${replaced}-held`;
      let pinnedRoot;
      await assert.rejects(
        allocateClaudeStorage(
          { cwd, onResource: (resource) => records.push(resource) },
          {
            temporaryParent,
            async syncParent(parent) {
              pinnedRoot = await identity(root);
              if (change === "sync failure") {
                throw Object.assign(new Error("Fixture sync failed."), {
                  code: "EIO",
                });
              }
              await parent.sync();
              await rename(replaced, held);
              await mkdir(root, { mode: 0o700, recursive: true });
            },
          },
        ),
        { code: "ERR_AGENT_ENVIRONMENT_PREPARATION" },
      );
      assert.deepEqual(records, []);
      assert.deepEqual(await readdir(root), []);
      if (change === "sync failure") {
        assert.deepEqual(await identity(root), pinnedRoot);
      } else {
        const original =
          change === "root replacement" ? held : join(held, basename(root));
        assert.notDeepEqual(await identity(root), pinnedRoot);
        assert.deepEqual(await identity(original), pinnedRoot);
        assert.deepEqual(await readdir(original), []);
      }
    });
  }
});

test("recovers a legacy recorded root and clears custody only for the exact child", async (t) => {
  const { cwd, root, evidence } = await fixture(t);
  const id = "11111111-1111-4111-8111-111111111111";
  const child = join(root, id);
  await mkdir(root, { mode: 0o700 });
  await mkdir(child, { mode: 0o700 });
  await writeFile(join(root, "neighbor"), "Keep.\n");
  const intent = {
    commandIdentity: CLAUDE_STORAGE_IDENTITY,
    hostname: hostname(),
    id,
    phase: "allocating",
    root: { path: root, ...(await identity(root)) },
    directory: null,
  };
  const records = [];
  const recover = (resource) =>
    recoverClaudeStorage(
      {
        resource,
        storageForbiddenPaths: [cwd],
        onResource: (value) => records.push(value),
      },
      evidence,
    );
  await assert.rejects(recover(intent), {
    code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
  });
  assert.deepEqual(records, []);
  const allocated = {
    ...intent,
    phase: "allocated",
    directory: await identity(child),
  };
  await recover(allocated);
  assert.deepEqual(await readdir(root), ["neighbor"]);
  await recover(allocated);
  assert.deepEqual(records, [null, null]);
});

async function allocated(root, id = "22222222-2222-4222-8222-222222222222") {
  await mkdir(root, { mode: 0o700, recursive: true });
  const child = join(root, id);
  await mkdir(child, { mode: 0o700 });
  await writeFile(join(child, "cache"), "Retained.\n");
  return {
    child,
    resource: {
      commandIdentity: CLAUDE_STORAGE_IDENTITY,
      hostname: hostname(),
      id,
      phase: "allocated",
      root: { path: root, ...(await identity(root)) },
      directory: await identity(child),
    },
  };
}

// Appends one synthetic row beside the proving root row.
function withRow(proving, root, point) {
  const [mountId, , device] = proving.split(" ");
  return proving + mountRow(BigInt(mountId) + 1n, root, point, device);
}

test("recovery refuses contradictory mount evidence before removing bytes", async (t) => {
  const { cwd, root } = await fixture(t);
  const { child, resource } = await allocated(root);
  const proving = provingTopology(root);
  const records = [];
  const recover = (readTopology) =>
    recoverClaudeStorage(
      {
        resource,
        storageForbiddenPaths: [cwd],
        onResource: (value) => records.push(value),
      },
      { readTopology },
    );
  let reads = 0;
  for (const readTopology of [
    () => withRow(proving, "/elsewhere", join(child, "nested")),
    // The workspace holds a bind view of the allocation.
    () => withRow(proving, child, join(cwd, "view")),
    () => {
      if ((reads += 1) > 1) throw new Error("Fixture table lost.");
      return proving;
    },
  ]) {
    await assert.rejects(recover(readTopology), {
      code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
    });
    assert.deepEqual(records, []);
    assert.equal(await readFile(join(child, "cache"), "utf8"), "Retained.\n");
  }
  await recover(() => proving);
  assert.deepEqual(records, [null]);
  assert.deepEqual(await readdir(root), []);
});

test("recovery keeps identity refusals under both evidence classes", async (t) => {
  const { cwd, root, evidence } = await fixture(t);
  const { child, resource } = await allocated(root);
  const proving = { readTopology: () => provingTopology(root) };
  const records = [];
  const recover = (value, options) =>
    recoverClaudeStorage(
      {
        resource: value,
        storageForbiddenPaths: [cwd],
        onResource: (record) => records.push(record),
      },
      options,
    );
  const rejects = (value, options) =>
    assert.rejects(recover(value, options), {
      code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
    });
  await rename(child, `${child}-held`);
  await mkdir(child, { mode: 0o700 });
  await rejects(resource, evidence);
  await rm(child, { recursive: true });
  await rename(`${child}-held`, child);
  await rejects({ ...resource, phase: "allocating", directory: null }, proving);
  await rename(root, `${root}-held`);
  for (const options of [evidence, proving]) await rejects(resource, options);
  await mkdir(root, { mode: 0o700 });
  for (const options of [evidence, proving]) await rejects(resource, options);
  await rm(root, { recursive: true });
  await rename(`${root}-held`, root);
  assert.deepEqual(records, []);
  await recover(resource, evidence);
  assert.deepEqual(records, [null]);
  await assert.rejects(lstat(child), { code: "ENOENT" });
});

test("allocation removal forwards its mount evidence readers", async (t) => {
  const { cwd, temporaryParent } = await fixture(t);
  let resource;
  const onResource = (value) => {
    resource = value;
  };
  const storage = await allocateClaudeStorage(
    { cwd, onResource },
    { temporaryParent, readTopology: () => "malformed\n" },
  );
  await assert.rejects(storage.remove(), {
    code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
  });
  assert.equal(resource.phase, "allocated");
  assert.ok((await lstat(storage.directory)).isDirectory());
  await recoverClaudeStorage(
    { resource, storageForbiddenPaths: [cwd], onResource },
    UNAVAILABLE_STORAGE_EVIDENCE,
  );
  assert.equal(resource, null);
});
