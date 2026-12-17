import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import { collectQueryPackages } from "../../src/platform/windows/query-packages.js";

const path = String.raw`\Device\HarddiskVolume1\Packages`;
const owned = {
  path: "C:\\Packages\\ours",
  volume: "0000000000000001",
  fileId: "00000000000000000000000000000002",
};
const phase = () => 10_000;

function fixture() {
  const stat = (ino, kind) => ({
    dev: 1n,
    ino,
    isDirectory: () => kind === "directory",
    isFile: () => kind === "file",
  });
  const dir = (ino, pages) => ({ ino, pages });
  const entry = (name, ino, kind = "file") => ({
    name,
    ino,
    kind,
    admissible: true,
  });
  const lone = "entry-\ud800";
  const sibling = dir(3n, [[entry("é", 4n)], [entry(lone, 5n)]]);
  const root = dir(1n, [
    [entry("ours", 2n, "directory"), entry("sibling", 3n, "directory")],
  ]);
  const opened = [];
  root.guardPackageAncestry = async () => ({
    path,
    stats: stat(1n, "directory"),
  });
  root.listPackages = async (parents, checkpoint, consume, complete) => {
    for (const [index, parent] of parents.entries()) {
      for (const page of parent.pages) {
        checkpoint();
        for (const entry of page) consume(index, entry);
      }
      complete(index, stat(parent.ino, "directory"));
    }
  };
  root.bindPackages = async (members) =>
    members.map(({ name }) => {
      opened.push(name);
      assert.equal(name, "sibling");
      return sibling;
    });
  sibling.bindPackages = async (members) =>
    members.map(({ name }) => {
      opened.push(name);
      return {};
    });
  return { root, sibling, opened, lone };
}

test("package listing budgets include later pages before opening their entries", async () => {
  for (const limits of [{ entries: 2 }, { bytes: 36 }]) {
    const { root, opened } = fixture();
    await assert.rejects(collectQueryPackages(root, owned, phase, limits), {
      stage: "query-package-limit",
    });
    assert.deepEqual(opened, ["sibling"]);
  }
});

test("package rechecks charge new pages and require the bound literal entries", async () => {
  const { root, sibling, lone } = fixture();
  const packages = await collectQueryPackages(root, owned, phase, {
    entries: 3,
  });
  await packages.verify(phase);
  sibling.pages.push([{ ...sibling.pages[0][0], name: "extra" }]);
  await assert.rejects(packages.verify(phase), {
    stage: "query-package-limit",
  });
  sibling.pages.pop();
  sibling.pages[1][0].name = lone.toUpperCase();
  await assert.rejects(packages.verify(phase), {
    stage: "query-package-binding",
  });
});

test("package JSON names preserve exact UTF-16 spelling and digest order", async () => {
  const { root, lone } = fixture();
  const { request } = await collectQueryPackages(root, owned, phase);
  const parsed = JSON.parse(JSON.stringify(request));
  assert.deepEqual(parsed.names, [
    "sibling",
    "sibling\\é",
    "sibling\\entry-\0d800",
  ]);
  const hash = createHash("sha256");
  for (const name of [path, "sibling", "sibling\\é", "sibling\\" + lone]) {
    const bytes = Buffer.from(name, "utf16le");
    hash.update(Buffer.of(bytes.length, 0, 0, 0)).update(bytes);
  }
  assert.equal(parsed.digest, hash.digest("hex"));
});
