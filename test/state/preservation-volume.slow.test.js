import assert from "node:assert/strict";
import filesystem, { readFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import test from "node:test";

import { RECORD_NAME, harness, recordFiles } from "./preservation-support.js";

test("bounds restoration record volume by logarithmic checkpoint dependencies", async (t) => {
  const h = await harness(t);
  const { f, runDirectory } = h;
  const names = Array.from(
    { length: 16 },
    (_, index) => `f-${String(index).padStart(2, "0")}.txt`,
  );
  for (const [index, name] of names.entries())
    await f.write(name, `baseline ${String(index).padStart(2, "0")}\n`);
  await f.command("add", ".");
  await f.command("commit", "-qm", "volume fixture");
  for (const [index, name] of names.entries())
    await f.write(name, `modified ${String(index).padStart(2, "0")}\n`);
  await h.capture();
  const work = new Map();
  const usage = (path) => {
    const fileId = /\.preservation-record-([0-9a-f-]{36})\.json/u.exec(
      String(path),
    )?.[1];
    if (fileId === undefined) return null;
    if (!work.has(fileId))
      work.set(fileId, { written: 0, read: 0, metadata: 0 });
    return work.get(fileId);
  };
  const nativeOpen = filesystem.open;
  const nativeLstat = filesystem.lstat;
  t.mock.method(filesystem, "lstat", (path, ...args) => {
    const counted = usage(path);
    if (counted) counted.metadata += 1;
    return nativeLstat(path, ...args);
  });
  t.mock.method(filesystem, "open", async (path, ...args) => {
    const counted = usage(path);
    if (counted) counted.metadata += 1;
    const handle = await nativeOpen(path, ...args);
    if (!counted) return handle;
    const read = handle.read.bind(handle);
    const write = handle.writeFile.bind(handle);
    handle.read = async (...values) => {
      const result = await read(...values);
      counted.read += result.bytesRead;
      return result;
    };
    handle.writeFile = (data, ...rest) => {
      counted.written += Buffer.byteLength(data);
      return write(data, ...rest);
    };
    return handle;
  });
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });
  // Unmeasured: same-byte rewrites and substitutions change stable metadata.
  const retained = async () => {
    const files = await recordFiles(runDirectory);
    for (const [name, bytes] of files) {
      const stat = await nativeLstat(join(runDirectory, name), {
        bigint: true,
      });
      const fields = ["dev", "ino", "mode", "nlink", "size", "mtimeNs"];
      files.set(name, {
        bytes,
        stat: [...fields, "ctimeNs"].map((key) => stat[key]),
      });
    }
    return files;
  };
  for (const count of [2, 4, 8, 16]) {
    const paths = names.slice(0, count);
    const levels = Math.ceil(Math.log2(count));
    const earlier = await retained();
    const request = await h.request(paths, "before");
    const publicationsBefore = h.published.length;
    work.clear();
    await h.restore(request);
    const measured = structuredClone(work);
    const current = await retained();
    for (const [name, state] of earlier)
      assert.deepEqual(current.get(name), state);
    const records = { restore: [], "restore-checkpoint": [] };
    Object.assign(records, { "restore-batch": [], "restore-complete": [] });
    let total = 0;
    let metadata = 0;
    for (const [name, { bytes }] of current) {
      if (earlier.has(name)) continue;
      const counted = measured.get(RECORD_NAME.exec(name)[1]);
      assert.equal(counted.written, bytes.length);
      assert.equal(counted.read, bytes.length);
      total += bytes.length;
      metadata += counted.metadata;
      const record = JSON.parse(bytes);
      records[record.kind].push({ record, size: bytes.length, bytes });
    }
    const known = new Set(
      [...current.keys()].map((name) => RECORD_NAME.exec(name)[1]),
    );
    assert.ok([...measured.keys()].every((fileId) => known.has(fileId)));
    assert.equal(h.published.length - publicationsBefore, 3 * count + 2);
    const [intent, ...others] = Object.values(records).flat();
    assert.equal(records.restore.length, 1);
    assert.equal(intent.record.operation.sourceEntries.length, 16);
    assert.ok(
      others.every(({ record }) => !Object.hasOwn(record, "operation")),
    );
    assert.equal(records["restore-checkpoint"].length, 3 * count);
    for (const { size } of records["restore-checkpoint"])
      assert.ok(size <= 512 + 160 * (levels + 1));
    assert.equal(records["restore-batch"].length, count - 1);
    let entries = 0;
    for (const { record, size } of records["restore-batch"]) {
      assert.equal(Object.keys(record.entries).length, 2 ** record.level);
      assert.ok(size <= 256 + 256 * 2 ** record.level);
      entries += 2 ** record.level;
    }
    assert.ok(entries <= count * (levels + 1));
    const [completion] = records["restore-complete"];
    assert.equal(records["restore-complete"].length, 1);
    assert.ok(completion.size <= 4096);
    assert.doesNotMatch(String(completion.bytes), /writes|sourceEntries/u);
    assert.ok(
      total - intent.size <=
        3 * count * (512 + 160 * (levels + 1)) +
          256 * (count - 1) +
          256 * count * (levels + 1) +
          4096,
    );
    assert.ok(metadata <= 32 * count * (levels + 3) + 64);
    assert.equal(
      await readFile(join(f.projectPath, paths.at(-1)), "utf8"),
      `baseline ${String(count - 1).padStart(2, "0")}\n`,
    );
    // Unmeasured setup: Git preparation accepts the captured after bytes.
    if (count < names.length)
      for (const [index, name] of paths.entries())
        await f.write(name, `modified ${String(index).padStart(2, "0")}\n`);
  }
});
