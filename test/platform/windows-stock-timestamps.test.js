import assert from "node:assert/strict";
import test from "node:test";

import { verifyStockTimestamps } from "../../src/platform/windows/query-stock-timestamps.js";

const retirement = {
  resume: "resumed",
  activeProcesses: 0,
  totalProcesses: 1,
  truncated: false,
  capped: false,
  unverified: 0,
  members: [{ id: 0, exitedBeforeStop: true, exitCode: 0 }],
};

const binding = {
  volume: "1".repeat(16),
  fileId: "2".repeat(32),
  parentId: "3".repeat(32),
  creationTime: "100",
  links: "1",
};

const name = "image.dll";
const bindings = new Map([[name, binding]]);
const pair = (access, change) => ({
  lastAccessTime: String(access),
  changeTime: String(change),
});
const before = pair(200, 201);
const advanced = pair(203, 204);

function observed(after, changes = {}) {
  return {
    ...binding,
    name,
    writerClosed: true,
    createdSeen: true,
    frozenChangeTime: before.changeTime,
    before,
    terminal: { prehash: after, postEof: after, final: after },
    ...changes,
  };
}

test("sealed stock verification admits only an unchanged or strictly advancing pair", () => {
  for (const [sample, admission] of [
    [before, "unchanged"],
    [advanced, "advanced"],
  ]) {
    const observation = observed(sample);
    const original = structuredClone(observation);
    const result = verifyStockTimestamps(bindings, [observation], retirement);
    assert.equal(result.get(name).admission, admission);
    assert.deepEqual(observation, original);
  }

  for (const sample of [
    pair(203, 201),
    pair(200, 204),
    pair(200, 199),
    pair(199, 200),
  ]) {
    assert.throws(
      () => verifyStockTimestamps(bindings, [observed(sample)], retirement),
      {
        reason: "changed",
      },
    );
  }
});

test("sealed stock verification refuses later drift and missing custody or retirement", () => {
  const valid = observed(advanced);
  const secondName = "second.dll";
  const second = { ...valid, name: secondName, fileId: "4".repeat(32) };
  const both = new Map([...bindings, [secondName, second]]);
  assert.equal(
    verifyStockTimestamps(both, [valid, second], retirement).size,
    2,
  );
  for (const invalid of [
    undefined,
    { ...second, writerClosed: false },
    { ...second, createdSeen: false },
    { ...second, parentId: "5".repeat(32) },
    { ...second, frozenChangeTime: "200" },
    valid,
    ...["postEof", "final"].map((stage) => ({
      ...second,
      terminal: { ...second.terminal, [stage]: pair(205, 206) },
    })),
  ]) {
    assert.throws(
      () =>
        verifyStockTimestamps(
          both,
          [valid, invalid].filter(Boolean),
          retirement,
        ),
      { reason: "changed" },
    );
  }
  for (const invalid of [
    undefined,
    { ...retirement, resume: "not-attempted" },
    { ...retirement, activeProcesses: 1 },
    { ...retirement, unverified: 1 },
  ]) {
    assert.throws(() => verifyStockTimestamps(both, [valid, second], invalid), {
      reason: "changed",
    });
  }
});
