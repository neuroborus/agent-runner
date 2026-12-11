import assert from "node:assert/strict";
import {
  closeSync,
  constants,
  fstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  realpathSync,
  rmdirSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";

import { readMountId } from "../../src/agents/claude/storage-mounts.js";

// Pin symlinks themselves as well as regular files and directories.
const PIN_FLAGS = 0x200000 | constants.O_NOFOLLOW;

function entryPath({ parent, name }) {
  if (parent === undefined) return name;
  const anchor = `/proc/self/fd/${parent.fd}`;
  return Buffer.isBuffer(name)
    ? Buffer.concat([Buffer.from(`${anchor}/`), name])
    : join(anchor, name);
}

function identity(fd) {
  const { dev, ino, mode } = fstatSync(fd, { bigint: true });
  return { dev, ino, mode, mountId: readMountId(fd) };
}

function verify(entry) {
  if (entry.parent !== undefined && !verify(entry.parent)) return false;
  let fd;
  try {
    fd = openSync(entryPath(entry), PIN_FLAGS);
  } catch (cause) {
    if (cause.code === "ENOENT") return false;
    throw cause;
  }
  try {
    assert.deepEqual(identity(fd), entry.owned, "Fixture entry was replaced.");
    return true;
  } finally {
    closeSync(fd);
  }
}

export function claudeCustodyFixture(t) {
  const path = realpathSync(mkdtempSync(join(tmpdir(), "storage-tree-")));
  const entries = [];
  function record(binding, remove) {
    const fd = openSync(entryPath(binding), PIN_FLAGS);
    try {
      const owned = identity(fd);
      if (binding.parent !== undefined)
        assert.equal(owned.mountId, binding.parent.owned.mountId);
      const entry = { ...binding, fd, owned, remove };
      entries.push(entry);
      return entry;
    } catch (cause) {
      closeSync(fd);
      throw cause;
    }
  }

  const root = record({ name: path }, rmdirSync);
  const directories = new Map([[".", root]]);
  t.after(() => {
    const errors = [];
    for (const entry of entries.reverse()) {
      try {
        if (verify(entry)) entry.remove(entryPath(entry));
      } catch (cause) {
        errors.push(cause);
      } finally {
        closeSync(entry.fd);
      }
    }
    if (errors.length > 0)
      throw new AggregateError(errors, "Fixture cleanup failed.");
  });

  function create(name, write, remove) {
    const binding = Buffer.isBuffer(name)
      ? { parent: root, name }
      : { parent: directories.get(dirname(name)), name: basename(name) };
    assert.ok(binding.parent && verify(binding.parent));
    write(entryPath(binding));
    return record(binding, remove);
  }

  return {
    path,
    mountId: root.owned.mountId,
    dev: root.owned.dev,
    directory(name) {
      const entry = create(
        name,
        (file) => mkdirSync(file, { mode: 0o700 }),
        rmdirSync,
      );
      directories.set(name, entry);
    },
    file(name, contents) {
      create(
        name,
        (file) => writeFileSync(file, contents, { flag: "wx" }),
        unlinkSync,
      );
    },
    symlink(name, target) {
      create(name, (file) => symlinkSync(target, file), unlinkSync);
    },
  };
}
