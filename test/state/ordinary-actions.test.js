import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { readFile, readdir, stat } from "node:fs/promises";
import { basename, join } from "node:path";
import { test } from "node:test";

import {
  actionKeyHash,
  canonicalJson,
  createActionStore,
} from "../../src/state/actions.js";
import {
  createRunStore,
  keepsFirstFailure,
  releaseAction,
} from "../../src/state/index.js";
import {
  bindPrivateStorage,
  privateStorageFor,
} from "../../src/state/private-storage.js";
import {
  actionRecord,
  assertObservationalStorageTrace,
  at,
  managedFixture,
  named,
  pinOf,
  refusal,
  RESERVATION,
  withControlledWaits,
} from "./managed-action-fixture.js";
import {
  privateStateFixture,
  privateStateRootFixture,
  startPrivateStateChild,
  windowsPrivateStateTest,
} from "./windows-private-state-fixture.js";

const REQUEST = {
  key: "ordinary-key",
  tool: "run_start",
  arguments: { pipeline: "audit", mode: "independent" },
  context: { owner: null },
};
const KEY_HASH = actionKeyHash(REQUEST.key, REQUEST.tool);
const BINDING = {
  keyHash: KEY_HASH,
  tool: REQUEST.tool,
  argumentsHash: createHash("sha256")
    .update(canonicalJson(REQUEST.arguments))
    .digest("hex"),
};
const NEXT_CONTEXT = { owner: "child" };
const RESULT = { status: "accepted" };
const BOOT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

async function fixture(t) {
  const live = new Set([101, 202]);
  const f = await managedFixture(t, {
    actionsPath: "ordinary-actions",
    tools: "ordinary",
    hostName: "fixture",
    processId: 101,
    processIdentity: async (pid) => ({
      bootId: BOOT_ID,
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

// A valid live claim and ticket as another acquisition of PID 101 publishes
// them, without lost-claim evidence.
function seedClaim(f, ticket) {
  const token = randomUUID();
  const path = join(f.directory, `.mutation-${token}`);
  const record = {
    schemaVersion: 1,
    token,
    pid: 101,
    hostname: "fixture",
    processIdentity: { bootId: BOOT_ID, startTicks: "101" },
    ticket: null,
  };
  f.fs.write(path, `${JSON.stringify(record)}\n`);
  f.fs.write(`${path}.ticket`, `${JSON.stringify({ ...record, ticket })}\n`);
  return path;
}

const scans = (directory, log) =>
  log.filter((entry) => entry.op === "readdir" && entry.path === directory)
    .length;

// Park the `count`th action-directory scan after `from`.
const pauseScan = (f, from, count) =>
  f.fs.pause(
    (entry, log) =>
      entry.op === "readdir" &&
      entry.path === f.directory &&
      scans(f.directory, log.slice(from)) === count,
  );

// The barrier must be reached before the operation settles.
async function assertParked(paused, operation) {
  const parked = await Promise.race([
    paused.reached.then(() => true),
    operation.then(
      () => false,
      () => false,
    ),
  ]);
  assert.ok(parked, "The operation settled before its paused scan.");
}

// A busy release publishes and removes only its own new claim and ticket.
function assertOwnPair(log, retained) {
  const published = log.filter(({ op }) => op === "rename").map(named);
  const [claim] = published;
  assert.ok(claim.startsWith(".mutation-") && !retained.includes(claim));
  assert.deepEqual(published, [claim, `${claim}.ticket`]);
  assert.deepEqual(log.filter(({ op }) => op === "remove").map(named), [
    claim,
    `${claim}.ticket`,
  ]);
  assert.ok(
    log
      .filter(({ create }) => create)
      .every((entry) => named(entry).startsWith(`.${claim}`)),
  );
  assert.ok(!log.some(({ op }) => op === "replace"));
}

const never = () => assert.fail("Unexpected callback.");
const sameFailure = (expected) => (error) => error === expected;

const operationScopes = (log) =>
  log
    .filter(({ op }) => ["open-driver", "close-driver"].includes(op))
    .map(({ op, create }) => (op === "open-driver" ? create : "closed"));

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
  assertObservationalStorageTrace(f.fs.log);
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
  assertObservationalStorageTrace(f.fs.log.slice(from));
  await assert.rejects(store.read(REQUEST, { settlePending: true }), {
    code: "ERR_INVALID_MCP_ACTION",
  });
  assertObservationalStorageTrace(f.fs.log.slice(from));
  assert.equal(f.fs.text(legacy), "legacy file");
  await f.untouched();
});

const settlePending = { settlePending: true };
const retireUnpublished = { ...settlePending, retireUnpublished: true };
const completed = actionRecord(BINDING, {
  context: NEXT_CONTEXT,
  status: "completed",
  result: RESULT,
});

function reserve(f, options = {}, binding = BINDING) {
  return f.reserve(BINDING, binding, actionRecord(BINDING), {
    ...options,
    allowOrdinaryTools: true,
  });
}

test("ordinary reads observe absence, pending reservations and conflicts without changing custody or records", async (t) => {
  const f = await fixture(t);
  f.fs.directories.delete(f.stateRoot);
  const store = f.createStore({ prepareRoot: never });
  assert.equal(await store.read(REQUEST), null);
  assert.equal(f.fs.directories.has(f.stateRoot), false);
  f.fs.directories.add(f.stateRoot);
  assert.equal(await store.read(REQUEST, settlePending), null);
  assert.equal(f.fs.directories.has(f.directory), false);
  assertObservationalStorageTrace(f.fs.log);

  const reservation = await reserve(f, { successor: completed });
  const before = reservation.state();
  const from = f.fs.log.length;
  await assert.rejects(store.read(REQUEST), {
    code: "ERR_MCP_ACTION_IN_PROGRESS",
  });
  for (const mismatch of [
    { ...REQUEST, tool: "run_resume" },
    { ...REQUEST, arguments: { changed: true } },
  ]) {
    for (const options of [undefined, settlePending])
      await assert.rejects(store.read(mismatch, options), {
        code: "ERR_MCP_IDEMPOTENCY_CONFLICT",
      });
  }
  for (let attempt = 0; attempt < 5; attempt += 1)
    f.fs.fault(
      at("open", RESERVATION),
      refusal("Name busy", "ERR_STATE_NAME_BUSY"),
    );
  await assert.rejects(store.read(REQUEST, settlePending), {
    code: "ERR_MCP_ACTION_IN_PROGRESS",
  });
  assertObservationalStorageTrace(f.fs.log.slice(from));
  assert.deepEqual(reservation.state(), before);

  const path = join(f.directory, RESERVATION);
  const foreign = JSON.parse(f.fs.text(path));
  foreign.binding.keyHash = "a".repeat(64);
  f.fs.write(path, JSON.stringify(foreign));
  const foreignBefore = reservation.state();
  const foreignFrom = f.fs.log.length;
  await assert.rejects(store.read(REQUEST, settlePending), {
    code: "ERR_MCP_IDEMPOTENCY_CONFLICT",
  });
  assertObservationalStorageTrace(f.fs.log.slice(foreignFrom));
  assert.deepEqual(reservation.state(), foreignBefore);
});

test("ordinary observation refuses malformed reservations and foreign directory bindings", async (t) => {
  const f = await fixture(t);
  const reservation = await reserve(f, { successor: completed });
  const path = join(f.directory, RESERVATION);
  const valid = JSON.parse(f.fs.text(path));
  for (const text of [
    "{",
    JSON.stringify({
      ...valid,
      directory: { ...valid.directory, root: "foreign" },
    }),
  ]) {
    f.fs.write(path, text);
    const before = reservation.state();
    const from = f.fs.log.length;
    await assert.rejects(f.store.read(REQUEST, settlePending), {
      code: "ERR_UNSAFE_STATE_FILE",
    });
    const runtime = f.createStore({ tools: "runtime" });
    assert.deepEqual(
      await f.run(() => runtime.read({ ...REQUEST, tool: "runtime_activate" })),
      { pending: true },
    );
    assertObservationalStorageTrace(f.fs.log.slice(from));
    assert.deepEqual(reservation.state(), before);
  }
});

test("ordinary settlement syncs the exact completed successor and reads replay without custody", async (t) => {
  const f = await fixture(t);
  await reserve(f, { successor: completed });
  const successor = f.snapshot("action.json");
  const resolveArguments = (context) => {
    assert.ok(Object.isFrozen(context));
    assert.deepEqual(context, NEXT_CONTEXT);
    return { mode: "independent", pipeline: "audit" };
  };
  const identity = { ...REQUEST, arguments: resolveArguments };
  const from = f.fs.log.length;
  assert.deepEqual(await f.store.read(identity, settlePending), completed);
  const log = f.fs.log.slice(from);
  const sync = log.findIndex(pinOf("sync", "action.json"));
  const retired = log.findIndex(at("remove", RESERVATION));
  assert.ok(sync >= 0 && retired > sync);
  assert.deepEqual(log[retired].witnesses, [join(f.directory, "action.json")]);
  assert.ok(!log.some(at("replace", "action.json")));
  assert.ok(!log.some(({ op }) => op === "mkdir"));
  assert.deepEqual(f.custody(), []);
  assert.deepEqual(f.snapshot("action.json"), successor);
  const replayFrom = f.fs.log.length;
  assert.deepEqual(await f.store.read(identity, settlePending), completed);
  await assert.rejects(
    f.store.read({
      ...identity,
      arguments: async () => {
        throw new Error("Asynchronous resolver refused");
      },
    }),
    { code: "ERR_INVALID_MCP_ACTION" },
  );
  assertObservationalStorageTrace(f.fs.log.slice(replayFrom));
});

test("ordinary settlement rejects a binding-to-record mismatch even with a context resolver", async (t) => {
  const f = await fixture(t);
  const foreign = { ...completed, argumentsHash: "b".repeat(64) };
  const reservation = await reserve(f, { successor: foreign });
  const before = reservation.state();
  for (const argumentsValue of [REQUEST.arguments, never]) {
    const from = f.fs.log.length;
    await assert.rejects(
      f.store.read({ ...REQUEST, arguments: argumentsValue }, settlePending),
      { code: "ERR_MCP_IDEMPOTENCY_CONFLICT" },
    );
    const log = f.fs.log.slice(from);
    assert.ok(log.some(pinOf("close", ".lease")));
    assert.ok(!log.some(at("remove", RESERVATION)));
    assert.deepEqual(reservation.state(), before);
  }
});

test("ordinary settlement validates the remaining capture after a competing settlement", async (t) => {
  const f = await fixture(t);
  await reserve(f, { successor: completed });
  let scopes = 0;
  const store = f.createStore({
    rebind:
      (operation) =>
      async (...args) => {
        if (++scopes === 2)
          assert.deepEqual(
            await f.replacement().read(REQUEST, settlePending),
            completed,
          );
        return f.run(() => operation(...args));
      },
  });
  await assert.rejects(
    store.read(
      {
        ...REQUEST,
        arguments: (context) => {
          assert.deepEqual(context, NEXT_CONTEXT);
          return { changed: true };
        },
      },
      settlePending,
    ),
    { code: "ERR_MCP_IDEMPOTENCY_CONFLICT" },
  );
  assert.equal(f.fs.log.filter(at("remove", RESERVATION)).length, 1);
  assert.deepEqual(await f.store.read(REQUEST), completed);
});

test("ordinary settlement replays a predecessor and refuses when a recorded predecessor is missing", async (t) => {
  const f = await fixture(t);
  const predecessor = actionRecord(BINDING);
  await reserve(f, { predecessor });
  const target = f.snapshot("action.json");
  const before = f.snapshot(RESERVATION);
  await assert.rejects(
    f.store.read(
      { ...REQUEST, arguments: () => ({ changed: true }) },
      settlePending,
    ),
    { code: "ERR_MCP_IDEMPOTENCY_CONFLICT" },
  );
  assert.deepEqual(f.snapshot(RESERVATION), before);
  assert.deepEqual(await f.store.read(REQUEST, settlePending), predecessor);
  assert.deepEqual(f.snapshot("action.json"), target);
  assert.deepEqual(f.snapshot(RESERVATION), [undefined, undefined]);

  await reserve(f, { predecessor });
  f.fs.files.delete(join(f.directory, "action.json"));
  const reservation = f.snapshot(RESERVATION);
  const releaseFailure = refusal("Lease release failed");
  let releaseAttempted = false;
  const from = f.fs.log.length;
  f.fs.fault(
    (entry, log) =>
      entry.op === "close-driver" &&
      log.slice(from).some(at("remove", ".lease")),
    releaseFailure,
    { then: () => (releaseAttempted = true) },
  );
  await assert.rejects(f.store.read(REQUEST, retireUnpublished), {
    code: "ERR_UNSAFE_STATE_FILE",
    message:
      "Reserved publication target is neither its successor nor its predecessor.",
  });
  assert.ok(releaseAttempted);
  assert.deepEqual(f.custody(), []);
  assert.deepEqual(f.snapshot(RESERVATION), reservation);
});

test("ordinary settlement retains a first unpublished intent until exact retirement", async (t) => {
  const f = await fixture(t);
  const reservation = await reserve(f);
  const before = reservation.state();
  const { temporary } = JSON.parse(f.snapshot(RESERVATION)[0]);
  const successor = f.snapshot(temporary);
  const from = f.fs.log.length;
  await assert.rejects(
    f.store.read({ ...REQUEST, arguments: never }, retireUnpublished),
    { code: "ERR_INVALID_MCP_ACTION" },
  );
  assertObservationalStorageTrace(f.fs.log.slice(from));
  assert.equal(await f.store.read(REQUEST, settlePending), null);
  assert.deepEqual(reservation.state(), before);
  assert.equal(await f.store.read(REQUEST, retireUnpublished), null);
  assert.deepEqual(f.snapshot(temporary), successor);
  assert.deepEqual(f.snapshot(RESERVATION), [undefined, undefined]);
  const after = f.fs.log.length;
  assert.equal(await f.store.read(REQUEST), null);
  assertObservationalStorageTrace(f.fs.log.slice(after));
  const fresh = await f.store.begin(REQUEST);
  try {
    assert.equal(fresh.created, true);
    assert.notEqual(f.snapshot("action.json")[1], successor[1]);
  } finally {
    await fresh.release();
  }
});

test("action cleanup preserves the first failure only for store-owned managed handles", async (t) => {
  const f = await fixture(t);
  const action = await f.store.begin(REQUEST);
  const failed = refusal("Lease cleanup failed");
  const primary = new Error("Action failed");
  assert.equal(keepsFirstFailure(action), true);
  try {
    f.fs.fault(at("remove", ".lease"), failed);
    await releaseAction(action, primary);
    await assertUnusable(f, action);
    f.fs.fault(at("remove", ".lease"), failed);
    await assert.rejects(releaseAction(action), sameFailure(failed));
  } finally {
    await action.release();
  }

  const shared = { release: () => Promise.reject(failed) };
  assert.equal(keepsFirstFailure(shared), false);
  await assert.rejects(releaseAction(shared, primary), sameFailure(failed));

  const sharedStore = createActionStore({ stateRoot: f.stateRoot });
  const sharedAction = await sharedStore.begin(REQUEST);
  try {
    assert.equal(keepsFirstFailure(sharedAction), false);
    assert.deepEqual(
      await sharedStore.read(
        { ...REQUEST, arguments: () => REQUEST.arguments },
        retireUnpublished,
      ),
      sharedAction.record,
    );
  } finally {
    await releaseAction(sharedAction);
  }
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
        const from = f.fs.log.length;
        await assert.rejects(action.release(), {
          code: "ERR_RUN_MUTATION_BUSY",
        });
        const release = f.fs.log.slice(from);
        assert.equal(scans(f.directory, release), 2);
        assertOwnPair(release, liveCustody);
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

test("ordinary release waits behind a live same-process claim without lost-claim evidence", async (t) => {
  const f = await fixture(t);
  const action = await f.store.begin(REQUEST);
  const claim = seedClaim(f, 1);
  const paused = pauseScan(f, f.fs.log.length, 3);
  let releasing;
  try {
    releasing = action.release();
    await assertParked(paused, releasing);
    f.fs.files.delete(claim);
    f.fs.files.delete(`${claim}.ticket`);
    paused.resume();
    await releasing;
    assert.deepEqual(f.custody(), []);
  } finally {
    paused.resume();
    await Promise.allSettled([releasing]);
    if (releasing === undefined) await action.release();
  }
  await f.untouched();
});

test("ordinary release refuses only behind its own lost claim while acquisition waits", async (t) => {
  const f = await fixture(t);
  const action = await f.store.begin(REQUEST);
  const failed = refusal("Host lost after replacement", "ERR_STUB_HOST_LOST");
  f.fs.fault(at("replace", "action.json"), failed, {
    when: "after",
    lose: true,
  });
  await assert.rejects(action.complete(RESULT), sameFailure(failed));
  const lostCustody = f.custody();
  assert.equal(lostCustody.length, 3);
  const names = [...lostCustody, RESERVATION, "action.json"];
  const held = names.map(f.snapshot);

  const paused = pauseScan(f, f.fs.log.length, 2);
  let peer;
  let releasing;
  let replay;
  let replayReleased = false;
  try {
    peer = f.store.begin(REQUEST);
    await assertParked(paused, peer);

    const from = f.fs.log.length;
    releasing = action.release();
    await assert.rejects(releasing, { code: "ERR_RUN_MUTATION_BUSY" });
    assert.equal(scans(f.directory, f.fs.log.slice(from)), 2);
    assert.deepEqual(names.map(f.snapshot), held);

    const waited = f.fs.log.length;
    await assert.rejects(
      withControlledWaits(t, () => {
        paused.resume();
        return peer;
      }),
      { code: "ERR_RUN_MUTATION_BUSY" },
    );
    assert.ok(scans(f.directory, f.fs.log.slice(waited)) > 2);
    assert.deepEqual(f.custody(), lostCustody);
    assert.deepEqual(names.map(f.snapshot), held);

    f.retireOwner();
    replay = await f.replacement().begin(REQUEST);
    assert.equal(replay.created, false);
    assert.deepEqual(replay.record.result, RESULT);
    replayReleased = true;
    await replay.release();
    assert.deepEqual(f.custody(), []);
  } finally {
    paused.resume();
    await Promise.allSettled([peer, releasing]);
    if (replay !== undefined && !replayReleased) await replay.release();
  }
  await f.untouched();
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

async function assertReceiptHostLoss(child) {
  const report = await child.next();
  assert.deepEqual(await child.exit, [0, null]);
  assert.equal(report.stops, 1);
  assert.equal(report.retired, true);
  assert.equal(report.failure, "ERR_UNSAFE_STATE_FILE");
  assert.ok(report.causes.some(({ reason }) => reason === "host"));
  return report;
}

async function nativeActionState(directory) {
  const names = (await readdir(directory)).sort();
  const files = await Promise.all(
    names.map(async (name) => {
      const path = join(directory, name);
      const { dev, ino, birthtimeNs } = await stat(path, { bigint: true });
      return [
        name,
        { bytes: await readFile(path), identity: [dev, ino, birthtimeNs] },
      ];
    }),
  );
  return Object.fromEntries(files);
}

function assertInterruptedCustody(files, pid) {
  const claim = Object.keys(files).find((name) =>
    /^\.mutation-[a-f0-9-]{36}$/u.test(name),
  );
  assert.ok(claim, "Expected the interrupted owner's mutation claim.");
  const ticket = `${claim}.ticket`;
  assert.deepEqual(Object.keys(files), [
    ".lease",
    claim,
    ticket,
    RESERVATION,
    "action.json",
  ]);
  for (const name of [".lease", claim, ticket])
    assert.equal(JSON.parse(files[name].bytes).pid, pid);
  return { claim, ticket };
}

function assertReclaimedCustody(native, directory, { claim, ticket }) {
  const frames = native.pairedFrames(
    [claim, ticket, ".lease", "action.json", RESERVATION],
    directory,
    { witnesses: true },
  );
  const verified = (type, name) => ({
    type,
    name,
    outcome: "verified",
    flush: { outcome: "verified" },
  });
  const successorSync = verified("state-flush-file", "action.json");
  const indexOf = (type, name) =>
    frames.findIndex((frame) => frame.type === type && frame.name === name);
  const reclaim = indexOf("state-remove", ".lease");
  const sync = indexOf("state-flush-file", "action.json");
  assert.ok(reclaim >= 0 && sync > reclaim);
  for (const name of [claim, ticket]) {
    const deadRemoval = indexOf("state-remove", name);
    assert.ok(deadRemoval >= 0 && deadRemoval < reclaim);
    assert.deepEqual(frames[deadRemoval], verified("state-remove", name));
  }
  // The replacement's parent flush pairs with the intervening file flush.
  assert.deepEqual(
    frames
      .filter(({ name }) => name === ".lease")
      .map(({ witnesses: _witnesses, ...frame }) => frame),
    [
      verified("state-remove", ".lease"),
      { ...verified("state-replace", ".lease"), flush: null },
      { ...verified("state-flush-file", ".lease"), reopened: true },
      verified("state-remove", ".lease"),
    ],
  );
  assert.deepEqual(frames.slice(sync, sync + 2), [
    successorSync,
    {
      ...verified("state-remove", RESERVATION),
      witnesses: [successorSync],
    },
  ]);
  assert.ok(
    !frames.some(
      ({ type, name }) => name === "action.json" && type !== "state-flush-file",
    ),
  );
}

windowsPrivateStateTest(
  "Windows private state settles an interrupted ordinary action receipt",
  async (t, native) => {
    const children = [];
    const { stateRoot } = await privateStateRootFixture(t, native, {
      children,
    });
    const store = createRunStore({ stateRoot });
    const beforeInitialRead = native.effects().length;
    assert.equal(await store.readAction(REQUEST), null);
    await assert.rejects(stat(stateRoot), { code: "ENOENT" });
    assert.equal(native.effects().length, beforeInitialRead);

    const child = startPrivateStateChild(
      children,
      "stop-ordinary-receipt",
      stateRoot,
      "",
      JSON.stringify({ request: REQUEST, result: RESULT }),
    );
    const { releaseFailure } = await assertReceiptHostLoss(child);
    assert.equal(releaseFailure, "ERR_RUN_MUTATION_BUSY");
    const directory = join(stateRoot, "ordinary-actions", KEY_HASH);
    const retained = await nativeActionState(directory);
    const custody = assertInterruptedCustody(retained, child.child.pid);
    const receipt = JSON.parse(retained["action.json"].bytes);
    assert.equal(receipt.status, "completed");
    assert.deepEqual(receipt.result, RESULT);

    const beforePendingReads = native.effects().length;
    for (const mismatch of [
      { ...REQUEST, arguments: { changed: true } },
      { ...REQUEST, tool: "run_resume" },
    ]) {
      for (const options of [undefined, settlePending])
        await assert.rejects(store.readAction(mismatch, options), {
          code: "ERR_MCP_IDEMPOTENCY_CONFLICT",
        });
    }
    await assert.rejects(store.readAction(REQUEST), {
      code: "ERR_MCP_ACTION_IN_PROGRESS",
    });
    assert.equal(native.effects().length, beforePendingReads);
    assert.deepEqual(await nativeActionState(directory), retained);

    // The parent's first acquisition settles the exact visible successor.
    assert.deepEqual(await store.readAction(REQUEST, settlePending), receipt);
    assertReclaimedCustody(native, directory, custody);
    assert.deepEqual(await nativeActionState(directory), {
      "action.json": retained["action.json"],
    });
    const effects = native.effects().length;
    assert.deepEqual(await store.readAction(REQUEST), receipt);
    assert.equal(native.effects().length, effects);
  },
);

windowsPrivateStateTest(
  "Windows private state settles an interrupted ordinary stop receipt",
  async (t, native) => {
    const { created, stateRoot, store, start } = await privateStateFixture(
      t,
      native,
      { pipelineState: { workflowState: "CLARIFY" } },
    );
    const { runId, revision } = created.state;
    const input = {
      runId,
      kind: "pause_requested",
      expectedRevision: revision,
      idempotencyKey: "ordinary-stop",
    };
    await created.lease.release();
    const child = start("stop-ordinary-stop", JSON.stringify(input));
    const { journalHost, stoppedHost } = await assertReceiptHostLoss(child);
    assert.ok(Number.isInteger(journalHost) && Number.isInteger(stoppedHost));
    assert.notEqual(journalHost, stoppedHost);
    const keyHash = actionKeyHash(input.idempotencyKey, "run_pause");
    const directory = join(stateRoot, "ordinary-actions", keyHash);
    const retained = await nativeActionState(directory);
    const custody = assertInterruptedCustody(retained, child.child.pid);
    const action = JSON.parse(retained["action.json"].bytes);
    assert.equal(action.status, "completed");
    const { run, events } = await store.loadRunHistory(runId);
    assert.equal(run.revision, revision + 1);
    const accepted = events.at(-1);
    assert.equal(accepted.revision, run.revision);
    assert.equal(accepted.activity.kind, "pause-requested");
    assert.equal(accepted.state.stopRequest.requestId, keyHash);
    assert.equal(accepted.state.stopRequest.acceptedRevision, run.revision);
    assert.deepEqual(action.result, {
      runId,
      requestId: keyHash,
      kind: input.kind,
      expectedRevision: revision,
      revision: run.revision,
      timing: "immediate",
      effectiveTiming: "immediate",
      targetBoundary: null,
    });

    // Only the retry contributes frames under this action directory.
    assert.deepEqual(await store.requestOperatorStop(input), action.result);
    assertReclaimedCustody(native, directory, custody);
    assert.deepEqual(await nativeActionState(directory), {
      "action.json": retained["action.json"],
    });
    const after = await store.loadRunHistory(runId);
    assert.deepEqual(after.run, run);
    assert.deepEqual(after.events, events);
  },
);
