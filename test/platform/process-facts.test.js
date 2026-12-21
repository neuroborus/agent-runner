import assert from "node:assert/strict";
import test from "node:test";

import { selectPlatformHost } from "../../src/platform/host.js";
import * as linux from "../../src/platform/linux/process-facts/index.js";
import * as facade from "../../src/platform/process-facts/index.js";
import * as windows from "../../src/platform/windows/process-facts/index.js";

test("Linux boot comparison never proves a format-1 or malformed ID", () => {
  const first = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
  const second = "ffffffff-bbbb-4ccc-8ddd-eeeeeeeeeeee";
  assert.equal(linux.compareBootEvidence(first, first), "same");
  assert.equal(linux.compareBootEvidence(first, second), "previous");
  for (const other of [
    "00000001-66bc-0000-0000-000000000001",
    "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE",
    "aaaaaaaa-bbbb-4ccc-8ddd",
    null,
  ]) {
    assert.equal(linux.compareBootEvidence(first, other), "unknown");
    assert.equal(linux.compareBootEvidence(other, first), "unknown");
  }
});

test("the facade selects the host comparator and exports the owner wire predicate", () => {
  const host = selectPlatformHost() === "windows" ? windows : linux;
  assert.equal(facade.compareBootEvidence, host.compareBootEvidence);
  assert.equal(
    facade.isWindowsProcessIdentity,
    windows.isWindowsProcessIdentity,
  );
});
