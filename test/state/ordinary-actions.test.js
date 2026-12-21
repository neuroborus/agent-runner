import assert from "node:assert/strict";
import { basename, join } from "node:path";
import { test } from "node:test";

import { actionKeyHash } from "../../src/state/actions.js";
import {
  bindPrivateStorage,
  privateStorageFor,
} from "../../src/state/private-storage.js";
import {
  at,
  managedFixture,
  pinOf,
  refusal,
  RESERVATION,
} from "./managed-action-fixture.js";

const REQUEST = {
  key: "ordinary-key",
  tool: "run_start",
  arguments: { pipeline: "audit", mode: "independent" },
  context: { owner: null },
};
const KEY_HASH = actionKeyHash(REQUEST.key, REQUEST.tool);
const NEXT_CONTEXT = { owner: "child" };
const RESULT = { status: "accepted" };

async function fixture(t) {
  const live = new Set([101, 202]);
  const f = await managedFixture(t, {
    actionsPath: "ordinary-actions",
    tools: "ordinary",
    hostName: "fixture",
    processId: 101,
    processIdentity: async (pid) => ({
      bootId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      startTicks: String(pid),
    }),
    processIsAlive: async (pid) => live.has(pid),
    clock: () => new Date("2026-01-01T00:00:00.000Z"),
  });
  const directory = f.directoryOf({ keyHash: KEY_HASH });
  const { fs } = f;
  const snapshot = (name) => {
    const path = join(directory, name);
    return [fs.text(path), fs.identity(path)];
  };
  return {
    ...f,
    directory,
    snapshot,
    custody: () =>
      fs
        .names(directory)
        .filter((name) => name === ".lease" || name.startsWith(".mutation-")),
    retireOwner: () => live.delete(101),
    replacement: () => f.createStore({ processId: 202 }),
  };
}

const never = () => assert.fail("Unexpected held-intent callback.");
const sameFailure = (expected) => (error) => error === expected;

const operationScopes = (log) =>
  log
    .filter(({ op }) => ["open-driver", "close-driver"].includes(op))
    .map(({ op, create }) => (op === "open-driver" ? create : "closed"));

function assertReadOnly(log) {
  const reads = new Set(["open-driver", "close-driver", "inspect"]);
  assert.ok(log.length > 0);
  assert.ok(log.every((entry) => reads.has(entry.op) && !entry.create));
}

async function assertUnusable(f, action) {
  const from = f.fs.log.length;
  await assert.rejects(action.updateContext(NEXT_CONTEXT), {
    code: "ERR_INVALID_MCP_ACTION",
  });
  await assert.rejects(action.complete(RESULT), {
    code: "ERR_INVALID_MCP_ACTION",
  });
  await assert.rejects(f.store.holdIntent(action, REQUEST, never), {
    code: "ERR_INVALID_MCP_ACTION",
  });
  assert.equal(f.fs.log.length, from);
}

const writes = [
  ["intent update", (action) => action.updateContext(NEXT_CONTEXT), "intent"],
  [
    "completion",
    (action) => action.complete(RESULT, { context: NEXT_CONTEXT }),
    "completed",
  ],
];

test("ordinary actions rebind acquisition, writes, pinning and release inside an outer scope", async (t) => {
  const f = await fixture(t);
  const posix = bindPrivateStorage(f.stateRoot, {}, null);
  assert.equal(posix.rebind(never), never);

  f.fs.directories.delete(f.stateRoot);
  const first = await f.store.begin(REQUEST);
  assert.deepEqual(operationScopes(f.fs.log), [false, true, "closed"]);
  await first.release();

  await f.run(async (store) => {
    const outer = await privateStorageFor(f.stateRoot);
    const from = f.fs.log.length;
    const action = await store.begin({
      ...REQUEST,
      arguments: { mode: "independent", pipeline: "audit" },
    });
    try {
      assert.equal(action.created, false);
      assert.equal(action.legacyIdentity, false);
      assert.equal(action.record.schemaVersion, 3);
      await assert.rejects(action.updateContext([]), {
        code: "ERR_INVALID_MCP_ACTION",
      });
      await action.updateContext(NEXT_CONTEXT);
      await store.holdIntent(action, REQUEST, (record, facts) => {
        assert.deepEqual(record.context, NEXT_CONTEXT);
        assert.deepEqual(facts, { reopened: true, context: REQUEST.context });
        assert.ok(Object.isFrozen(facts.context));
        assert.ok(Object.isFrozen(record.context));
      });
      const receipt = await action.complete(RESULT, {
        context: { owner: "ready" },
      });
      assert.deepEqual(receipt.result, RESULT);
      assert.deepEqual(receipt.context, { owner: "ready" });
    } finally {
      await action.release();
    }
    assert.deepEqual(operationScopes(f.fs.log.slice(from)), [
      false,
      "closed",
      true,
      "closed", // Preflight and acquisition
      false,
      "closed",
      false,
      "closed", // Refused and accepted update
      false,
      "closed",
      false,
      "closed",
      false,
      "closed", // Hold, complete, release
    ]);
    assert.equal(await privateStorageFor(f.stateRoot), outer);
    await outer.inspectDirectory(f.directory);
  });

  let pinned = false;
  let leaseStats = 0;
  const guarded = [];
  for (const entry of f.fs.log) {
    if (at("witness", ".lease")(entry)) {
      pinned = true;
      leaseStats = 0;
    }
    if (pinned && at("stat", ".lease")(entry)) leaseStats += 1;
    if (pinOf("close", ".lease")(entry)) pinned = false;
    if (at("rename", RESERVATION)(entry)) assert.ok(pinned && leaseStats >= 2);
    if (at("replace", "action.json")(entry)) guarded.push(entry.guarded);
  }
  assert.deepEqual(guarded, [false, true, true]);
  assert.deepEqual(f.custody(), []);
  await f.untouched();
});

test("ordinary action preflight observes a legacy entry without setup or mutation", async (t) => {
  const f = await fixture(t);
  const legacy = join(f.stateRoot, "actions", KEY_HASH);
  const store = f.createStore({ prepareRoot: never });
  for (const directory of [f.stateRoot, join(f.stateRoot, "actions"), legacy])
    f.fs.directories.add(directory);
  const target = join(legacy, "action.json");
  f.fs.write(target, "legacy bytes");
  const identity = f.fs.identity(target);
  await assert.rejects(store.begin(REQUEST), {
    code: "ERR_INVALID_MCP_ACTION",
  });
  assertReadOnly(f.fs.log);
  assert.deepEqual(operationScopes(f.fs.log), [false, "closed"]);
  assert.equal(f.fs.text(target), "legacy bytes");
  assert.equal(f.fs.identity(target), identity);
  assert.equal(f.fs.directories.has(f.directory), false);

  f.fs.directories.delete(legacy);
  f.fs.write(legacy, "legacy file");
  const from = f.fs.log.length;
  await assert.rejects(store.begin(REQUEST), {
    code: "ERR_INVALID_MCP_ACTION",
  });
  assertReadOnly(f.fs.log.slice(from));
  assert.equal(f.fs.text(legacy), "legacy file");
  await f.untouched();
});

test("ordinary action live refusal leaves a predecessor recoverable by the same process", async (t) => {
  const f = await fixture(t);
  const action = await f.store.begin(REQUEST);
  const predecessor = f.snapshot("action.json");
  const failed = refusal("Successor refused");
  try {
    await assert.rejects(f.replacement().begin(REQUEST), {
      code: "ERR_MCP_ACTION_IN_PROGRESS",
    });
    f.fs.fault(at("replace", "action.json"), failed);
    await assert.rejects(
      action.updateContext(NEXT_CONTEXT),
      sameFailure(failed),
    );
    assert.deepEqual(f.custody(), [".lease"]);
    assert.ok(f.snapshot(RESERVATION)[0]);
    assert.deepEqual(f.snapshot("action.json"), predecessor);
    await assertUnusable(f, action);
  } finally {
    await action.release();
  }

  const replay = await f.store.begin(REQUEST);
  try {
    assert.equal(replay.created, false);
    assert.deepEqual(replay.record.context, REQUEST.context);
    assert.deepEqual(f.snapshot("action.json"), predecessor);
    assert.deepEqual(f.snapshot(RESERVATION), [undefined, undefined]);
    assert.deepEqual(f.custody(), [".lease"]);
  } finally {
    await replay.release();
  }
  await f.untouched();
});

test("ordinary action host loss preserves live custody and allows exact successor recovery after exit", async (t) => {
  for (const [label, write, status] of writes)
    await t.test(label, async (t) => {
      const f = await fixture(t);
      const action = await f.store.begin(REQUEST);
      const failed = refusal(
        "Host lost after replacement",
        "ERR_STUB_HOST_LOST",
      );
      await f.run(async () => {
        const outer = await privateStorageFor(f.stateRoot);
        f.fs.fault(at("replace", "action.json"), failed, {
          when: "after",
          lose: true,
        });
        await assert.rejects(write(action), sameFailure(failed));
        await assertUnusable(f, action);
        const liveCustody = f.custody();
        assert.equal(liveCustody.length, 3);
        assert.ok(liveCustody.includes(".lease"));
        assert.ok(liveCustody.some((name) => name.endsWith(".ticket")));
        const names = [...liveCustody, RESERVATION, "action.json"];
        const held = names.map(f.snapshot);
        assert.ok(f.snapshot(RESERVATION)[0]);
        if (status === "intent")
          await assert.rejects(action.release(), {
            code: "ERR_RUN_MUTATION_BUSY",
          });
        assert.deepEqual(f.custody(), liveCustody);
        assert.deepEqual(names.map(f.snapshot), held);
        assert.equal(await privateStorageFor(f.stateRoot), outer);
        await outer.inspectDirectory(f.directory);
      });

      const successor = f.snapshot("action.json");
      const reservation = f.snapshot(RESERVATION);
      f.retireOwner();
      const replacement = f.replacement();
      if (status === "completed") {
        for (const mismatched of [
          { ...REQUEST, arguments: { changed: true } },
          { ...REQUEST, tool: "run_resume" },
        ])
          await assert.rejects(replacement.begin(mismatched), {
            code: "ERR_MCP_IDEMPOTENCY_CONFLICT",
          });
        assert.deepEqual(f.snapshot("action.json"), successor);
        assert.deepEqual(f.snapshot(RESERVATION), reservation);
        assert.deepEqual(f.custody(), []);
      }
      const from = f.fs.log.length;
      const replay = await replacement.begin(REQUEST);
      try {
        assert.equal(replay.created, false);
        assert.equal(replay.record.status, status);
        assert.deepEqual(replay.record.context, NEXT_CONTEXT);
        assert.deepEqual(
          replay.record.result,
          status === "completed" ? RESULT : null,
        );
        assert.deepEqual(f.snapshot("action.json"), successor);
        assert.deepEqual(f.snapshot(RESERVATION), [undefined, undefined]);
        assert.deepEqual(f.custody(), [".lease"]);
        const log = f.fs.log.slice(from);
        const sync = log.findIndex(pinOf("sync", "action.json"));
        const retirement = log.findIndex(at("remove", RESERVATION));
        assert.ok(sync >= 0 && retirement > sync);
        assert.deepEqual(log[retirement].witnesses, [
          join(f.directory, "action.json"),
        ]);
        assert.ok(!log.some(at("replace", "action.json")));
      } finally {
        await replay.release();
      }
      assert.deepEqual(f.custody(), []);
      await f.untouched();
    });
});

test("ordinary action close errors after durable writes invalidate the handle and preserve replay", async (t) => {
  for (const [label, write, status] of writes)
    await t.test(label, async (t) => {
      const f = await fixture(t);
      const action = await f.store.begin(REQUEST);
      const failed = new Error("Write scope close failed");
      try {
        f.fs.fault(at("close-driver", basename(f.stateRoot)), failed);
        await assert.rejects(write(action), sameFailure(failed));
        await assertUnusable(f, action);
        assert.deepEqual(f.snapshot(RESERVATION), [undefined, undefined]);
      } finally {
        await action.release();
      }
      const successor = f.snapshot("action.json");
      const from = f.fs.log.length;
      const replay = await f.store.begin(REQUEST);
      try {
        assert.equal(replay.created, false);
        assert.equal(replay.record.status, status);
        assert.deepEqual(replay.record.context, NEXT_CONTEXT);
        assert.deepEqual(
          replay.record.result,
          status === "completed" ? RESULT : null,
        );
        assert.deepEqual(f.snapshot("action.json"), successor);
        assert.ok(!f.fs.log.slice(from).some(at("rename", RESERVATION)));
      } finally {
        await replay.release();
      }
    });
});

test("ordinary action begin releases a verified lease after acquisition cleanup fails", async (t) => {
  const f = await fixture(t);
  const failed = refusal("Acquisition ticket directory flush refused");
  let namesAtFailure;
  f.fs.fault(
    (entry, log) => {
      const previous = log.at(-2);
      return (
        entry.op === "flush" &&
        previous?.op === "remove" &&
        basename(previous.path).endsWith(".ticket") &&
        log.some(at("remove", ".lease-publication"))
      );
    },
    failed,
    { then: () => (namesAtFailure = f.fs.names(f.directory)) },
  );
  await assert.rejects(f.store.begin(REQUEST), sameFailure(failed));
  assert.deepEqual(namesAtFailure, [".lease"]);
  const namesAfterFailure = f.fs.names(f.directory);
  const scopes = operationScopes(f.fs.log);

  const retry = await f.store.begin(REQUEST);
  try {
    assert.equal(retry.created, true);
    assert.deepEqual(namesAfterFailure, []);
    assert.deepEqual(scopes, [
      false,
      "closed",
      true,
      "closed",
      false,
      "closed",
    ]);
  } finally {
    await retry.release();
  }
});

test("ordinary action begin close failure releases its lease and wins over release close failure", async (t) => {
  const f = await fixture(t);
  const beginClose = new Error("Begin scope close failed");
  const releaseClose = new Error("Release scope close failed");
  const closeDriver = at("close-driver", basename(f.stateRoot));
  let releaseCloseFailed = false;
  f.fs.fault(
    (entry) => closeDriver(entry) && f.custody().includes(".lease"),
    beginClose,
  );
  f.fs.fault(
    (entry, log) => closeDriver(entry) && log.some(at("remove", ".lease")),
    releaseClose,
    { then: () => (releaseCloseFailed = true) },
  );
  await assert.rejects(f.store.begin(REQUEST), sameFailure(beginClose));
  assert.ok(releaseCloseFailed);
  assert.deepEqual(f.custody(), []);
  assert.deepEqual(f.snapshot(RESERVATION), [undefined, undefined]);
  assert.deepEqual(operationScopes(f.fs.log), [
    false,
    "closed",
    true,
    "closed",
    false,
    "closed",
  ]);
  const replay = await f.store.begin(REQUEST);
  try {
    assert.equal(replay.created, false);
  } finally {
    await replay.release();
  }
});

test("ordinary action release failure closes the handle before cleanup and permits release retry", async (t) => {
  const f = await fixture(t);
  const action = await f.store.begin(REQUEST);
  const failed = refusal("Lease removal refused");
  f.fs.fault(at("remove", ".lease"), failed);
  await assert.rejects(action.release(), sameFailure(failed));
  assert.deepEqual(f.custody(), [".lease"]);
  await assertUnusable(f, action);
  await action.release();
  assert.deepEqual(f.custody(), []);
});

test("ordinary action release retries an unconfirmed directory flush without touching a successor lease", async (t) => {
  const f = await fixture(t);
  const action = await f.store.begin(REQUEST);
  const failed = refusal("Lease directory flush refused");
  f.fs.fault(
    (entry, log) => entry.op === "flush" && at("remove", ".lease")(log.at(-2)),
    failed,
  );
  await assert.rejects(action.release(), sameFailure(failed));
  assert.deepEqual(f.custody(), []);
  await assertUnusable(f, action);

  const successor = await f.replacement().begin(REQUEST);
  try {
    const lease = f.snapshot(".lease");
    const from = f.fs.log.length;
    await action.release();
    assert.deepEqual(
      f.fs.log.slice(from).map(({ op, path }) => [op, path]),
      [
        ["open-driver", f.stateRoot],
        ["binding", f.directory],
        ["flush", f.directory],
        ["close-driver", f.stateRoot],
      ],
    );
    assert.deepEqual(f.snapshot(".lease"), lease);
    await assertUnusable(f, action);
  } finally {
    await successor.release();
  }
});

test("ordinary action reservation retirement failure remains unconfirmed and exact begin reconciles it", async (t) => {
  const f = await fixture(t);
  const action = await f.store.begin(REQUEST);
  const failed = refusal("Reservation removal refused");
  try {
    f.fs.fault(at("remove", RESERVATION), failed);
    await assert.rejects(action.complete(RESULT), (error) => {
      assert.equal(error.code, "ERR_STATE_SYNC_UNCONFIRMED");
      assert.equal(error.cause, failed);
      return true;
    });
    await assertUnusable(f, action);
  } finally {
    await action.release();
  }
  const replay = await f.store.begin(REQUEST);
  try {
    assert.equal(replay.created, false);
    assert.deepEqual(replay.record.result, RESULT);
    assert.deepEqual(f.snapshot(RESERVATION), [undefined, undefined]);
  } finally {
    await replay.release();
  }
});

test("ordinary holdIntent checks exact identity and syncs its writable pin before the callback", async (t) => {
  const f = await fixture(t);
  const action = await f.store.begin(REQUEST);
  const hold = (...args) => f.store.holdIntent(action, ...args);
  try {
    for (const other of [
      { ...REQUEST, arguments: { changed: true } },
      { ...REQUEST, tool: "run_resume" },
    ])
      await assert.rejects(hold(other, never), {
        code: "ERR_MCP_IDEMPOTENCY_CONFLICT",
      });
    await assert.rejects(hold({ ...REQUEST, key: "other-key" }, never), {
      code: "ERR_INVALID_MCP_ACTION",
    });
    await assert.rejects(f.replacement().holdIntent(action, REQUEST, never), {
      code: "ERR_INVALID_MCP_ACTION",
    });
    for (const match of [pinOf("sync", "action.json"), at("flush", KEY_HASH)]) {
      const failed = refusal("Intent durability refused");
      f.fs.fault(match, failed);
      await assert.rejects(hold(REQUEST, never), sameFailure(failed));
    }

    const record = join(f.directory, "action.json");
    const temporary = join(f.directory, "peer.tmp");
    const peer = f.fs.session();
    f.fs.write(temporary, "replacement");
    const predecessor = await peer.fileIdentity(record);
    const successor = await peer.fileIdentity(temporary);
    const from = f.fs.log.length;
    const result = await hold(REQUEST, async (current, facts) => {
      assert.deepEqual(current, action.record);
      assert.deepEqual(facts, { reopened: false, context: REQUEST.context });
      const log = f.fs.log.slice(from);
      const sync = log.findIndex(pinOf("sync", "action.json"));
      assert.ok(sync >= 0 && log.findIndex(at("flush", KEY_HASH)) > sync);
      await assert.rejects(
        peer.changeName(temporary, record, successor, {
          previous: predecessor,
        }),
        { code: "EBUSY" },
      );
      return "held";
    });
    assert.equal(result, "held");
    await peer.changeName(temporary, record, successor, {
      previous: predecessor,
    });
    await peer.close();
  } finally {
    await action.release();
  }
});
