import assert from "node:assert/strict";
import test from "node:test";

import { compactPaths } from "../../src/workspace/paths.js";

test("compacts empty input and lets the root cover every path", () => {
  assert.deepEqual(compactPaths([]), []);
  assert.deepEqual(compactPaths(["/"]), ["/"]);
  assert.deepEqual(compactPaths(["/z/leaf", "/", "/a"]), ["/"]);
});

test("deduplicates equal paths and keeps distinct leaves in sorted order", () => {
  assert.deepEqual(compactPaths(["/a", "/a"]), ["/a"]);
  assert.deepEqual(
    compactPaths(["/tree/z", "/tree/a", "/tree/z", "/tree/m", "/tree/a"]),
    ["/tree/a", "/tree/m", "/tree/z"],
  );
});

test("keeps selected ancestors and drops their nested selections", () => {
  assert.deepEqual(
    compactPaths([
      "/tree/branch/leaf/deep",
      "/tree/other/leaf",
      "/tree/branch",
      "/tree/branch/leaf",
    ]),
    ["/tree/branch", "/tree/other/leaf"],
  );
});

test("uses literal slash components for ancestry", () => {
  assert.deepEqual(compactPaths(["/ab", "/a\\b", "/a-b", "/a"]), [
    "/a",
    "/a-b",
    "/a\\b",
    "/ab",
  ]);
});

test("finds a selected ancestor across an intervening sorted sibling", () => {
  assert.deepEqual(compactPaths(["/a/c", "/a b", "/a"]), ["/a", "/a b"]);
});
