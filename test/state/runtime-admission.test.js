import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import {
  readFile,
  readdir,
  rename,
  stat,
  symlink,
  mkdir,
  lstat,
  unlink,
  writeFile,
} from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import test from "node:test";

import { createActionStore } from "../../src/state/actions.js";
import { createRunStore } from "../../src/state/index.js";
import { bindPrivateStorage } from "../../src/state/private-storage.js";
import {
  observeReserved,
  publishReserved,
  reconcileReserved,
} from "../../src/state/reserved-publication.js";
import { runtimeFixtureDirectory } from "../support/index.js";
import { createStubFilesystem } from "./private-storage-stub.js";
import {
  privateStateFixture,
  runtimeActionRequest,
  windowsPrivateStateTest,
  withRuntimeStorage,
} from "./windows-private-state-fixture.js";

const BOOT = "11111111-1111-4111-8111-111111111111";
const runtime = (id) => ({
  payloadId: id.repeat(64),
  rootPath: `/payloads/${id}`,
  executablePath: `/payloads/${id}/bin/agent-run.js`,
  nodePath: "/node/bin/node",
  nodeVersion: "v24.1.0",
  nodeIdentity: { dev: "1", ino: "2", size: "3", mtimeNs: "4", ctimeNs: "5" },
});

async function fixture(t) {
  const root = await runtimeFixtureDirectory(t);
  const stateRoot = join(root, "state");
  const live = new Set([101, 202]);
  const unavailable = new Set();
  const replaced = new Set();
  const namespaces = new Map();
  const observed = [];
  const store = (processId, extra = {}) =>
    createRunStore({
      stateRoot,
      processId,
      hostName: "fixture-host",
      processIsAlive: async (pid) => {
        observed.push(pid);
        return live.has(pid);
      },
      processIdentity: async (pid) =>
        unavailable.has(pid)
          ? null
          : {
              bootId: BOOT,
              startTicks: String(pid + (replaced.has(pid) ? 1 : 0)),
            },
      runtimeProcessNamespace: async (pid) => namespaces.get(pid) ?? "pid:[42]",
      ...extra,
    });
  return {
    stateRoot,
    store,
    live,
    unavailable,
    replaced,
    namespaces,
    observed,
    read: async () =>
      JSON.parse(
        await readFile(
          join(stateRoot, "runtime-admission/runtime.json"),
          "utf8",
        ),
      ),
  };
}

test("admission and activation serialize; live users defer selection until retirement", async (t) => {
  const f = await fixture(t);
  const reached = Promise.withResolvers();
  const proceed = Promise.withResolvers();
  const a = f.store(101, {
    onRuntimeBoundary: async ({ operation }) => {
      if (operation === "admit") {
        reached.resolve();
        await proceed.promise;
      }
    },
  });
  const b = f.store(202);
  const id = randomUUID();
  const admission = a.admitRuntime({ id, runtime: runtime("a"), kind: "mcp" });
  await reached.promise;
  const activation = b.activateRuntime({ runtime: runtime("b") });
  proceed.resolve();
  const outcomes = await Promise.allSettled([admission, activation]);
  for (const result of outcomes)
    assert.equal(result.status, "fulfilled", result.reason?.stack);
  assert.equal(outcomes[0].value.status, "admitted");
  assert.equal(outcomes[1].value.status, "deferred");
  let state = await f.read();
  assert.deepEqual(state.active, runtime("a"));
  assert.deepEqual(state.pending, runtime("b"));
  assert.equal(state.users.length, 1);
  await a.releaseRuntime(id);
  assert.equal(
    (await b.activateRuntime({ runtime: runtime("b") })).status,
    "active",
  );
  state = await f.read();
  assert.deepEqual(state.active, runtime("b"));
  assert.equal(state.pending, null);
  assert.deepEqual(state.users, []);
});

test("owned users recover after exit or PID replacement without inspecting unrelated processes", async (t) => {
  for (const mode of ["dead", "replaced"])
    await t.test(mode, async (t) => {
      const f = await fixture(t);
      await f.store(101).admitRuntime({ runtime: runtime("a"), kind: "cli" });
      if (mode === "dead") f.live.delete(101);
      else f.replaced.add(101);
      f.live.add(999);
      assert.equal(
        (await f.store(202).activateRuntime({ runtime: runtime("b") })).status,
        "active",
      );
      assert.deepEqual((await f.read()).users, []);
      assert.ok(!f.observed.includes(999));
    });
});

test("unverifiable owned identity or namespace blocks activation and preserves usable selection", async (t) => {
  for (const mode of ["identity", "namespace", "self"])
    await t.test(mode, async (t) => {
      const f = await fixture(t);
      await f.store(101).admitRuntime({ runtime: runtime("a"), kind: "mcp" });
      const before = await f.read();
      if (mode === "identity") f.unavailable.add(101);
      if (mode === "namespace") f.namespaces.set(202, "pid:[43]");
      if (mode === "self") f.unavailable.add(202);
      await assert.rejects(
        f.store(202).activateRuntime({ runtime: runtime("b") }),
        { code: "ERR_RUNTIME_OWNER_UNVERIFIABLE" },
      );
      assert.deepEqual(await f.read(), before);
    });
});

test("write-ahead runtime effects reconcile once and completed admissions cannot be replayed", async (t) => {
  const f = await fixture(t);
  let interrupted = true;
  let writes = 0;
  const a = f.store(101, {
    onRuntimeBoundary: async ({ operation }) => {
      if (operation === "admit") {
        writes += 1;
        if (interrupted) {
          interrupted = false;
          throw new Error("interrupted publication");
        }
      }
    },
  });
  const input = { id: randomUUID(), runtime: runtime("a"), kind: "run" };
  await assert.rejects(a.admitRuntime(input), /interrupted publication/u);
  assert.equal((await a.admitRuntime(input)).status, "admitted");
  assert.equal(writes, 1);
  assert.equal((await f.read()).users.length, 1);
  await a.releaseRuntime(input.id);
  await assert.rejects(a.admitRuntime(input), /no longer held/u);
});

test("owner-loss recovery confirms a consumed activation without replaying its write", async (t) => {
  const f = await fixture(t);
  let writes = 0;
  const original = f.store(101, {
    onRuntimeBoundary: async () => {
      writes += 1;
      throw new Error("interrupted activation");
    },
  });
  const request = { id: randomUUID(), runtime: runtime("a") };
  await assert.rejects(
    original.activateRuntime(request),
    /interrupted activation/u,
  );
  const before = await f.read();
  f.live.delete(101);
  assert.equal((await f.store(202).activateRuntime(request)).status, "active");
  assert.deepEqual(await f.read(), before);
  assert.equal(writes, 1);
});

test("runtime coordination refuses a foreign namespace before probing a colliding PID", async (t) => {
  const f = await fixture(t);
  const reached = Promise.withResolvers();
  const proceed = Promise.withResolvers();
  const a = f.store(101, {
    onLeasePublicationBoundary: async ({ filePath, phase }) => {
      if (
        phase === "published" &&
        filePath.startsWith(join(f.stateRoot, "runtime-admission"))
      ) {
        reached.resolve();
        await proceed.promise;
      }
    },
  });
  let probes = 0;
  const b = f.store(101, {
    processIdentity: async () => ({ bootId: BOOT, startTicks: "999" }),
    processIsAlive: async () => {
      probes += 1;
      return true;
    },
    runtimeProcessNamespace: async () => "pid:[43]",
  });
  const first = a.admitRuntime({ runtime: runtime("a"), kind: "cli" });
  await reached.promise;
  let finished;
  try {
    await assert.rejects(b.activateRuntime({ runtime: runtime("b") }), {
      code: "ERR_RUNTIME_OWNER_UNVERIFIABLE",
    });
    assert.equal(probes, 0);
  } finally {
    proceed.resolve();
    [finished] = await Promise.allSettled([first]);
  }
  assert.equal(finished.status, "fulfilled", finished.reason?.stack);
});

test("an interrupted activation cannot overwrite a later selection", async (t) => {
  const f = await fixture(t);
  let once = true;
  const a = f.store(101, {
    onRuntimeBoundary: async () => {
      if (once) {
        once = false;
        throw new Error("interrupted");
      }
    },
  });
  const input = { id: randomUUID(), runtime: runtime("a") };
  await assert.rejects(a.activateRuntime(input), /interrupted/u);
  await f.store(202).activateRuntime({ runtime: runtime("b") });
  await assert.rejects(a.activateRuntime(input), {
    code: "ERR_RUNTIME_RECONCILIATION_REQUIRED",
  });
  assert.deepEqual((await f.read()).active, runtime("b"));
});

test("runtime admission refuses substituted state directories", async (t) => {
  const f = await fixture(t);
  await mkdir(f.stateRoot);
  const outside = join(f.stateRoot, "unrelated");
  await mkdir(outside);
  await symlink(outside, join(f.stateRoot, "runtime-admission"));
  await assert.rejects(
    f.store(101).admitRuntime({ runtime: runtime("a"), kind: "cli" }),
    { code: "ERR_UNSAFE_STATE_ROOT" },
  );
});

test("missing or malformed runtime authority cannot initialize or clear selection", async (t) => {
  const f = await fixture(t);
  const store = f.store(101);
  await assert.rejects(store.activateRuntime({}), {
    code: "ERR_RUNTIME_ADMISSION",
  });
  await assert.rejects(store.admitRuntime({ kind: "cli" }), {
    code: "ERR_RUNTIME_ADMISSION",
  });
  await assert.rejects(
    store.activateRuntime({ runtime: runtime("a"), unrelated: true }),
    { code: "ERR_RUNTIME_ADMISSION" },
  );
  await assert.rejects(lstat(f.stateRoot), { code: "ENOENT" });
  const directory = join(f.stateRoot, "runtime-admission");
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const path = join(directory, "runtime.json");
  await writeFile(path, "null", { mode: 0o600 });
  await assert.rejects(store.readRuntime(), { code: "ERR_RUNTIME_ADMISSION" });
  await assert.rejects(store.activateRuntime({ runtime: runtime("a") }), {
    code: "ERR_RUNTIME_ADMISSION",
  });
  assert.equal(await readFile(path, "utf8"), "null");
});

test("pending selection wins the next admission boundary; racing old starts cannot extend it", async (t) => {
  const f = await fixture(t);
  const a = f.store(101),
    b = f.store(202);
  const id = randomUUID();
  await a.admitRuntime({ id, runtime: runtime("a"), kind: "mcp" });
  assert.equal(
    (await b.activateRuntime({ runtime: runtime("b") })).status,
    "deferred",
  );
  await a.releaseRuntime(id);
  const outcomes = await Promise.allSettled([
    a.admitRuntime({ runtime: runtime("a"), kind: "cli" }),
    b.admitRuntime({ runtime: runtime("b"), kind: "mcp" }),
  ]);
  assert.ok(outcomes.every((outcome) => outcome.status === "fulfilled"));
  assert.deepEqual(
    outcomes.map((outcome) => outcome.value.status),
    ["deferred", "admitted"],
  );
  assert.deepEqual((await f.read()).active, runtime("b"));
});

test("a later admission reconciles an interrupted pending activation before selecting its payload", async (t) => {
  const f = await fixture(t);
  const a = f.store(101);
  await a.admitRuntime({ runtime: runtime("a"), kind: "mcp" });
  const id = randomUUID();
  const b = f.store(202, {
    onRuntimeBoundary: async ({ operation }) => {
      if (operation === "activate")
        throw new Error("controlled pending publication interruption");
    },
  });
  await assert.rejects(
    b.activateRuntime({ id, runtime: runtime("b") }),
    /publication interruption/u,
  );
  f.live.delete(101);
  f.live.delete(202);
  f.live.add(303);
  const later = f.store(303);
  assert.equal(
    (await later.admitRuntime({ runtime: runtime("b"), kind: "mcp" })).status,
    "admitted",
  );
  const receipt = await later.readAction({
    key: `runtime-activate:${id}`,
    tool: "runtime_activate",
    arguments: { id, runtime: runtime("b"), kind: null },
  });
  assert.equal(receipt.status, "completed");
  assert.equal(
    receipt.result.status,
    "deferred",
    "The consumed original outcome is historical, never replayed",
  );
  assert.deepEqual((await f.read()).active, runtime("b"));
  assert.equal((await f.read()).pending, null);
});

test("activation recovery survives later admissions without replaying selection", async (t) => {
  for (const outcome of ["active", "deferred"]) {
    await t.test(outcome, async (t) => {
      const f = await fixture(t);
      const a = f.store(101);
      if (outcome === "deferred")
        await a.admitRuntime({ runtime: runtime("a"), kind: "mcp" });
      else await a.activateRuntime({ runtime: runtime("a") });
      const id = randomUUID();
      const b = f.store(202, {
        onRuntimeBoundary: async ({ operation }) => {
          if (operation === "activate")
            throw new Error("controlled activation interruption");
        },
      });
      await assert.rejects(
        b.activateRuntime({ id, runtime: runtime("b") }),
        /activation interruption/u,
      );
      f.live.delete(202);
      f.live.add(303);
      const later = f.store(303);
      await later.admitRuntime({
        runtime: runtime(outcome === "active" ? "b" : "a"),
        kind: "cli",
      });
      const before = await f.read();
      assert.equal(
        (await later.activateRuntime({ id, runtime: runtime("b") })).status,
        outcome,
      );
      assert.deepEqual(await f.read(), before);
    });
  }
});

test("legacy pending projections gain no automatic admission authority", async (t) => {
  const f = await fixture(t);
  const a = f.store(101),
    b = f.store(202);
  const id = randomUUID();
  await a.admitRuntime({ id, runtime: runtime("a"), kind: "mcp" });
  await b.activateRuntime({ runtime: runtime("b") });
  await a.releaseRuntime(id);
  const legacy = await f.read();
  legacy.schemaVersion = 1;
  delete legacy.activeOperation;
  delete legacy.pendingOperation;
  await writeFile(
    join(f.stateRoot, "runtime-admission/runtime.json"),
    JSON.stringify(legacy),
  );
  assert.equal(
    (await b.admitRuntime({ runtime: runtime("b"), kind: "cli" })).status,
    "deferred",
  );
  assert.deepEqual((await f.read()).active, runtime("a"));
  assert.equal(
    (await b.activateRuntime({ runtime: runtime("b") })).status,
    "active",
  );
});

test("a later explicit activation supersedes an older deferred selection", async (t) => {
  const f = await fixture(t);
  const a = f.store(101),
    b = f.store(202);
  await a.admitRuntime({ runtime: runtime("a"), kind: "mcp" });
  assert.equal(
    (await b.activateRuntime({ runtime: runtime("b") })).status,
    "deferred",
  );
  assert.equal(
    (await b.activateRuntime({ runtime: runtime("a") })).status,
    "active",
  );
  const state = await f.read();
  assert.deepEqual(state.active, runtime("a"));
  assert.equal(state.pending, null);
  assert.equal(state.pendingOperation, null);
});

const BINDING = Object.freeze({
  keyHash: "a".repeat(64),
  tool: "runtime_activate",
  argumentsHash: "b".repeat(64),
});
const RESERVATION = ".record-publication";
const sha256 = (value) => createHash("sha256").update(value).digest("hex");

const refusal = (message, code = "ERR_UNSAFE_STATE_FILE") =>
  Object.assign(new Error(message), { code });
const named = (entry) => basename(entry.destination ?? entry.path);
const at = (op, name) => (entry) => entry.op === op && named(entry) === name;
const pinOf = (op, name) => (entry) => at(op, name)(entry) && entry.witness;
const temporaryOf = (op, name) => (entry) =>
  entry.op === op && basename(entry.path).startsWith(`.${name}.publish.`);
const after =
  (op, name, next = "flush") =>
  (entry, log) =>
    entry.op === next && at(op, name)(log.at(-2));
const rejectsWith = (failure) => (error) =>
  error === failure && error.cause === failure.cause;

// Every path sits below a directory absent from the ordinary filesystem, so
// any read, stat or effect outside the stub driver would fail.
async function reservedFixture(t, { name = "records" } = {}) {
  const fixtureRoot = await runtimeFixtureDirectory(t);
  const directory = join(fixtureRoot, "absent", name);
  const fs = createStubFilesystem(directory);
  const storage = fs.session();
  const target = join(directory, "record.json");
  const reservation = join(directory, RESERVATION);
  const scope = { directory, target: "record.json", maxBytes: 4096 };
  const f = {
    fs,
    storage,
    directory,
    target,
    reservation,
    publish: (options) =>
      publishReserved({
        storage: fs.session(),
        ...scope,
        binding: BINDING,
        predecessor: null,
        text: "successor\n",
        ...options,
      }),
    reconcile: (options) =>
      reconcileReserved({
        storage: fs.session(),
        ...scope,
        expectBinding: () => {},
        expectRecord: () => {},
        ...options,
      }),
    observe: () => observeReserved({ storage: fs.session(), ...scope }),
    async predecessor(text = "predecessor\n") {
      fs.write(target, text);
      return { text, metadata: await storage.fileIdentity(target) };
    },
    // Retain a reservation before its successor stage.
    async retained({ predecessor = null } = {}) {
      fs.fault(at("replace", "record.json"), refusal("successor refused"));
      await assert.rejects(f.publish({ predecessor }), {
        message: "successor refused",
      });
      return f.snapshot();
    },
    // Retain a reservation whose successor is visible.
    async published({ predecessor = null } = {}) {
      await assert.rejects(
        f.publish({
          predecessor,
          dependent: () => {
            throw new Error("dependent failed");
          },
        }),
        { message: "dependent failed" },
      );
      return f.snapshot();
    },
    snapshot: () => ({
      reservation: [fs.text(reservation), fs.identity(reservation)],
      target: [fs.text(target), fs.identity(target)],
      temporaries: f.temporaries(),
    }),
    temporaries: () =>
      fs.names(directory).filter((name) => name.endsWith(".tmp")),
    mark: (op) => fs.log.push({ op, path: target }),
    effects: (from = 0) =>
      fs.log
        .slice(from)
        .filter(
          (entry) =>
            [
              "rename",
              "replace",
              "remove",
              "flush",
              "dependent",
              "expectRecord",
            ].includes(entry.op) ||
            (entry.op === "witness" && entry.writable) ||
            (["sync", "close"].includes(entry.op) && entry.witness),
        )
        .map((entry) => `${entry.op}:${named(entry)}`),
    witnessOpens: (name, from = 0) =>
      fs.log.slice(from).filter(at("witness", name)).length,
    async untouched() {
      assert.deepEqual(await readdir(fixtureRoot), []);
    },
  };
  return f;
}

const PROJECTION_BINDING = Object.freeze({
  ...BINDING,
  id: BOOT,
  fromRevision: 0,
  intentDigest: "c".repeat(64),
});

test("reserved publication refuses invalid input before any preparation", async (t) => {
  const f = await reservedFixture(t);
  await f.predecessor("kept\n");
  f.fs.log.length = 0;
  await assert.rejects(f.publish({ text: "x".repeat(4097) }), {
    code: "ERR_STATE_FILE_TOO_LARGE",
  });
  for (const binding of [
    { ...BINDING, tool: "run_start" },
    { ...BINDING, argumentsHash: "B".repeat(64) },
    { ...BINDING, keyHash: "a".repeat(63) },
    { ...PROJECTION_BINDING, fromRevision: -1 },
    { ...PROJECTION_BINDING, fromRevision: 1.5 },
    { ...PROJECTION_BINDING, fromRevision: Number.MAX_SAFE_INTEGER + 1 },
    { ...PROJECTION_BINDING, fromRevision: "1" },
    { ...PROJECTION_BINDING, id: "not-a-uuid" },
    { ...BINDING, id: BOOT },
    { ...BINDING, extra: "c".repeat(64) },
    // One key that joins the names of two fields.
    { "argumentsHash,keyHash": "a".repeat(64), tool: "runtime_activate" },
  ])
    await assert.rejects(f.publish({ binding }), {
      code: "ERR_UNSAFE_STATE_FILE",
    });
  // A target outside the record directory, or the directory itself.
  for (const target of ["", ".", "..", RESERVATION, "../record.json"]) {
    await assert.rejects(f.publish({ target }), {
      code: "ERR_UNSAFE_STATE_FILE",
    });
    await assert.rejects(f.reconcile({ target }), {
      code: "ERR_UNSAFE_STATE_FILE",
    });
  }
  assert.deepEqual(f.fs.log, []);
  assert.deepEqual(f.fs.names(f.directory), ["record.json"]);
  assert.equal(f.fs.text(f.target), "kept\n");
  await f.untouched();
});

test("reserved publication records the binding it validated", async (t) => {
  const f = await reservedFixture(t);
  const caller = { ...BINDING };
  const publishing = f.publish({
    binding: caller,
    dependent: () => {
      throw new Error("interrupted");
    },
  });
  // The caller changes its object while preparation is pending.
  caller.tool = "run_start";
  await assert.rejects(publishing, { message: "interrupted" });
  assert.deepEqual(JSON.parse(f.fs.text(f.reservation)).binding, BINDING);
  const bindings = [];
  const settled = await f.reconcile({
    expectBinding: (binding) => bindings.push(binding),
  });
  assert.equal(settled.status, "published");
  assert.deepEqual(bindings, [BINDING]);
  await f.untouched();
});

test("reserved publication refuses an oversized reservation after discarding its successor", async (t) => {
  // The stub's directory binding carries its path, so a long name makes the
  // exact reservation exceed its bound.
  const f = await reservedFixture(t, { name: "r".repeat(8_200) });
  await assert.rejects(f.publish(), { code: "ERR_STATE_FILE_TOO_LARGE" });
  assert.ok(f.fs.log.some(temporaryOf("remove", "record.json")));
  assert.ok(!f.fs.log.some(temporaryOf("open", RESERVATION)));
  assert.deepEqual(f.fs.names(f.directory), []);
  await f.untouched();
});

test("reserved publication pins, syncs and retires on the single supplied driver", async (t) => {
  for (const replacement of [false, true])
    await t.test(replacement ? "replacement" : "initial", async (t) => {
      const f = await reservedFixture(t);
      const predecessor = replacement ? await f.predecessor() : null;
      let dependency;
      let reserved;
      const published = await f.publish({
        predecessor,
        binding: PROJECTION_BINDING,
        dependent: async (value) => {
          dependency = value;
          reserved = JSON.parse(f.fs.text(f.reservation));
          f.mark("dependent");
        },
      });
      assert.deepEqual(f.effects(), [
        `rename:${RESERVATION}`,
        "flush:records",
        `witness:${RESERVATION}`,
        `sync:${RESERVATION}`,
        "flush:records",
        "replace:record.json",
        "flush:records",
        "witness:record.json",
        "sync:record.json",
        "flush:records",
        "dependent:record.json",
        `close:${RESERVATION}`,
        `remove:${RESERVATION}`,
        "flush:records",
        "close:record.json",
      ]);
      const successor = f.fs.log.find(at("replace", "record.json"));
      assert.deepEqual(successor.witnesses, [f.reservation]);
      assert.equal(successor.guarded, replacement);
      // The result is the published successor's text, identity and
      // size-and-digest proof; the dependent and the reservation bind that
      // proof to the identity.
      assert.equal(published.text, "successor\n");
      assert.equal(
        f.storage.identityKey(published.metadata),
        f.fs.identity(f.target),
      );
      assert.deepEqual(published.proof, {
        size: 10,
        digest: sha256("successor\n"),
      });
      const bound = { binding: f.fs.identity(f.target), ...published.proof };
      assert.deepEqual(dependency.proof, bound);
      assert.deepEqual(dependency.metadata, published.metadata);
      assert.equal(dependency.retire.phase, "retired");
      assert.deepEqual(reserved, {
        schemaVersion: 1,
        directory: { root: "stub-root", directory: f.directory },
        target: "record.json",
        binding: PROJECTION_BINDING,
        temporary: reserved.temporary,
        successor: bound,
        predecessor:
          predecessor === null
            ? null
            : {
                binding: f.storage.identityKey(predecessor.metadata),
                size: 12,
                digest: sha256("predecessor\n"),
              },
      });
      assert.match(reserved.temporary, /^\.record\.json\.publish\./u);
      // Held reads, metadata and name bindings all reached the stub.
      for (const name of [RESERVATION, "record.json"])
        assert.ok(
          f.fs.log.some(at("witness", name)) &&
            f.fs.log.filter(at("stat", name)).length >= 2,
        );
      assert.deepEqual(f.temporaries(), []);
      const observed = await f.observe();
      assert.equal(observed.status, "settled");
      assert.equal(observed.capture.text, "successor\n");
      assert.equal(
        f.storage.identityKey(observed.capture.metadata),
        bound.binding,
      );
      const settled = await f.reconcile();
      assert.equal(settled.status, "none");
      assert.equal(settled.capture.text, "successor\n");
      await f.untouched();
    });
});

test("reserved recovery syncs its successor pin before its dependent and retires once", async (t) => {
  const f = await reservedFixture(t);
  await f.published({ predecessor: await f.predecessor() });
  assert.equal((await f.observe()).status, "pending");
  const from = f.fs.log.length;
  let proof;
  const recovered = await f.reconcile({
    expectBinding: (binding) => assert.deepEqual(binding, BINDING),
    expectRecord: (text, role) => {
      assert.deepEqual([text, role], ["successor\n", "successor"]);
      f.mark("expectRecord");
    },
    dependent: async (value) => {
      proof = value.proof;
      f.mark("dependent");
      await value.retire();
      assert.equal(value.retire.phase, "retired");
    },
  });
  assert.equal(recovered.status, "published");
  assert.deepEqual(recovered.proof, proof);
  assert.equal(recovered.capture.text, "successor\n");
  assert.deepEqual(f.effects(from), [
    `witness:${RESERVATION}`,
    "expectRecord:record.json",
    "witness:record.json",
    "sync:record.json",
    "flush:records",
    "dependent:record.json",
    `close:${RESERVATION}`,
    `remove:${RESERVATION}`,
    "flush:records",
    "close:record.json",
  ]);
  assert.equal((await f.observe()).status, "settled");
  await f.untouched();
});

test("reserved publication discards established preparations only after proof of no effect", async (t) => {
  // An unidentified reservation temporary is never discarded.
  const unidentified = await reservedFixture(t);
  unidentified.fs.fault(
    temporaryOf("stat", RESERVATION),
    refusal("stat failed"),
  );
  await assert.rejects(unidentified.publish(), { message: "stat failed" });
  assert.equal(unidentified.temporaries().length, 1);
  assert.ok(unidentified.temporaries()[0].startsWith(`.${RESERVATION}.`));
  assert.ok(unidentified.fs.log.some(temporaryOf("remove", "record.json")));

  // Rejected discards never mask the failure or each other.
  const discards = await reservedFixture(t);
  const written = refusal("write failed");
  discards.fs.fault(temporaryOf("write", RESERVATION), written);
  discards.fs.fault(
    temporaryOf("remove", RESERVATION),
    refusal("discard refused"),
  );
  discards.fs.fault(
    temporaryOf("remove", "record.json"),
    refusal("discard refused"),
  );
  await assert.rejects(discards.publish(), rejectsWith(written));
  assert.ok(discards.fs.log.some(temporaryOf("remove", RESERVATION)));
  assert.ok(discards.fs.log.some(temporaryOf("remove", "record.json")));

  // A refused rename that never took effect proves no effect.
  const refused = await reservedFixture(t);
  const rename = refusal("rename refused");
  refused.fs.fault(at("rename", RESERVATION), rename);
  await assert.rejects(refused.publish(), rejectsWith(rename));
  assert.deepEqual(refused.fs.names(refused.directory), []);
  for (const f of [unidentified, discards, refused]) await f.untouched();
});

test("a visible reservation rolls back on one pin and keeps its successor temporary", async (t) => {
  for (const [name, match, when, absent] of [
    ["changed rename", at("rename", RESERVATION), "after", false],
    ["published verification", at("verify", RESERVATION), "before", true],
    ["pin sync", pinOf("sync", RESERVATION), "before", true],
    ["parent flush", after("sync", RESERVATION), "before", false],
  ])
    await t.test(name, async (t) => {
      const f = await reservedFixture(t);
      const predecessor = absent ? null : await f.predecessor();
      const original = refusal(name);
      f.fs.fault(match, original, { when });
      await assert.rejects(
        f.publish({
          predecessor,
          dependent: () =>
            assert.fail("Unpublished rollback has no dependent."),
        }),
        rejectsWith(original),
      );
      assert.equal(f.fs.files.has(f.reservation), false);
      assert.equal(f.fs.text(f.target), absent ? undefined : "predecessor\n");
      assert.equal(f.temporaries().length, 1);
      assert.ok(f.temporaries()[0].startsWith(".record.json.publish."));
      assert.equal(f.witnessOpens(RESERVATION), 1);
      // The durable predecessor alone witnesses the removal.
      const effects = f.effects();
      const removal = effects.indexOf(`remove:${RESERVATION}`);
      assert.deepEqual(
        effects.slice(removal - (absent ? 1 : 4), removal + 3),
        absent
          ? [`close:${RESERVATION}`, `remove:${RESERVATION}`, "flush:records"]
          : [
              "witness:record.json",
              "sync:record.json",
              "flush:records",
              `close:${RESERVATION}`,
              `remove:${RESERVATION}`,
              "flush:records",
              "close:record.json",
            ],
      );
      assert.deepEqual(
        f.fs.log.find(at("remove", RESERVATION)).witnesses,
        absent ? undefined : [f.target],
      );
      await f.untouched();
    });
});

test("a reservation publication rollback keeps its own phase outcome", async (t) => {
  const failing = async (t) => {
    const f = await reservedFixture(t);
    const predecessor = await f.predecessor();
    const original = refusal("pin sync");
    return { f, predecessor, original };
  };

  await t.test("unexpected target refuses", async (t) => {
    const { f, predecessor, original } = await failing(t);
    f.fs.fault(pinOf("sync", RESERVATION), original, {
      then: () => f.fs.write(f.target, "other\n"),
    });
    await assert.rejects(
      f.publish({ predecessor }),
      (error) => error !== original && error.code === "ERR_UNSAFE_STATE_FILE",
    );
    assert.ok(!f.fs.log.some(at("remove", RESERVATION)));
    assert.ok(f.fs.files.has(f.reservation));
    assert.equal(f.fs.text(f.target), "other\n");
    await f.untouched();
  });

  await t.test("unreadable target refuses", async (t) => {
    const { f, predecessor, original } = await failing(t);
    // Above the record bound, so its stable read refuses before any proof.
    f.fs.fault(pinOf("sync", RESERVATION), original, {
      then: () => f.fs.write(f.target, "x".repeat(4097)),
    });
    await assert.rejects(
      f.publish({ predecessor }),
      (error) => error !== original && error.code === "ERR_UNSAFE_STATE_FILE",
    );
    assert.ok(!f.fs.log.some(at("remove", RESERVATION)));
    assert.ok(f.fs.files.has(f.reservation));
    // Reconciliation of the retained reservation refuses the same way.
    await assert.rejects(f.reconcile(), { code: "ERR_UNSAFE_STATE_FILE" });
    assert.ok(f.fs.files.has(f.reservation));
    await f.untouched();
  });

  await t.test("pending rollback keeps the publication failure", async (t) => {
    const { f, predecessor, original } = await failing(t);
    f.fs.fault(pinOf("sync", RESERVATION), original);
    f.fs.fault(pinOf("sync", "record.json"), refusal("predecessor sync"));
    await assert.rejects(f.publish({ predecessor }), rejectsWith(original));
    assert.ok(!f.fs.log.some(at("remove", RESERVATION)));
    assert.ok(f.fs.files.has(f.reservation));
    await f.untouched();
  });

  await t.test("cleanup after a verified rollback", async (t) => {
    const { f, predecessor, original } = await failing(t);
    const closed = refusal("predecessor close");
    f.fs.fault(pinOf("sync", RESERVATION), original);
    f.fs.fault(pinOf("close", "record.json"), closed);
    await assert.rejects(f.publish({ predecessor }), rejectsWith(closed));
    assert.equal(f.fs.log.filter(at("remove", RESERVATION)).length, 1);
    assert.equal(f.fs.files.has(f.reservation), false);
    assert.equal(f.fs.text(f.target), "predecessor\n");
    const settled = await f.reconcile();
    assert.equal(settled.status, "none");
    await f.untouched();
  });
});

test("an uncertain reservation keeps every preparation for reconciliation", async (t) => {
  const moved = await reservedFixture(t);
  const verification = refusal("verification failed");
  moved.fs.fault(at("verify", RESERVATION), verification, {
    then: () =>
      moved.fs.move(
        moved.reservation,
        moved.fs.log.findLast(at("rename", RESERVATION)).path,
      ),
  });
  await assert.rejects(
    moved.publish(),
    (error) =>
      error.code === "ERR_STATE_SYNC_UNCONFIRMED" &&
      error.cause === verification,
  );
  assert.equal(moved.temporaries().length, 2);
  assert.ok(!moved.fs.log.some((entry) => entry.op === "remove"));

  const lost = await reservedFixture(t);
  const loss = refusal("lost after rename");
  lost.fs.fault(at("rename", RESERVATION), loss, { when: "after", lose: true });
  await assert.rejects(
    lost.publish(),
    (error) =>
      error.code === "ERR_STATE_SYNC_UNCONFIRMED" && error.cause === loss,
  );
  assert.ok(!lost.fs.log.some((entry) => entry.op === "remove"));
  assert.ok(lost.fs.files.has(lost.reservation));
  const settled = await lost.reconcile({
    dependent: () => assert.fail("Unpublished rollback has no dependent."),
  });
  assert.deepEqual(settled, { status: "unpublished", capture: null });
  assert.equal(lost.fs.files.has(lost.reservation), false);
  assert.equal(lost.temporaries().length, 1);
  assert.ok(lost.temporaries()[0].startsWith(".record.json.publish."));
  await moved.untouched();
  await lost.untouched();
});

test("a successor-stage failure retains its reservation for reconciliation", async (t) => {
  for (const [name, match, status] of [
    ["refused successor", at("replace", "record.json"), "unpublished"],
    ["successor verification", at("verify", "record.json"), "published"],
    [
      "successor pin reopen",
      (entry) => at("witness", "record.json")(entry) && entry.writable,
      "published",
    ],
    ["successor pin sync", pinOf("sync", "record.json"), "published"],
    ["successor parent flush", after("sync", "record.json"), "published"],
  ])
    await t.test(name, async (t) => {
      const f = await reservedFixture(t);
      await f.predecessor();
      const predecessor = {
        text: "predecessor\n",
        metadata: await f.storage.fileIdentity(f.target),
      };
      const original = new Error(name, { cause: new Error("native") });
      let reserved;
      f.fs.fault(match, original, { then: () => (reserved = f.snapshot()) });
      const from = f.fs.log.length;
      await assert.rejects(
        f.publish({
          predecessor,
          dependent: () => assert.fail("No dependent before durability."),
        }),
        rejectsWith(original),
      );
      // Nothing is discarded, rolled back or removed.
      assert.ok(f.fs.log.slice(from).every((entry) => entry.op !== "remove"));
      assert.deepEqual(f.snapshot().reservation, reserved.reservation);
      assert.equal(
        f.fs.text(f.target),
        status === "published" ? "successor\n" : "predecessor\n",
      );
      assert.equal(f.temporaries().length, status === "published" ? 0 : 1);

      let dependents = 0;
      const settled = await f.reconcile({
        expectBinding: (binding) => assert.deepEqual(binding, BINDING),
        dependent: () => (dependents += 1),
      });
      assert.equal(settled.status, status);
      assert.equal(dependents, status === "published" ? 1 : 0);
      assert.equal(settled.capture.text, f.fs.text(f.target));
      assert.equal(f.fs.files.has(f.reservation), false);
      await f.untouched();
    });
});

test("reconciliation rolls back on its held pin after a durable predecessor", async (t) => {
  for (const absent of [false, true])
    await t.test(absent ? "absent" : "predecessor", async (t) => {
      const f = await reservedFixture(t);
      const predecessor = absent ? null : await f.predecessor();
      await f.retained({ predecessor });
      const from = f.fs.log.length;
      const roles = [];
      const settled = await f.reconcile({
        expectRecord: (text, role) => {
          roles.push(role);
          f.mark("expectRecord");
        },
        dependent: () => assert.fail("Unpublished rollback has no dependent."),
      });
      assert.deepEqual(settled, {
        status: "unpublished",
        capture: absent
          ? null
          : { text: "predecessor\n", metadata: settled.capture.metadata },
      });
      assert.deepEqual(roles, absent ? [] : ["predecessor"]);
      assert.deepEqual(
        f.effects(from),
        absent
          ? [
              `witness:${RESERVATION}`,
              `close:${RESERVATION}`,
              `remove:${RESERVATION}`,
              "flush:records",
            ]
          : [
              `witness:${RESERVATION}`,
              "expectRecord:record.json",
              "witness:record.json",
              "sync:record.json",
              "flush:records",
              `close:${RESERVATION}`,
              `remove:${RESERVATION}`,
              "flush:records",
              "close:record.json",
            ],
      );
      assert.equal(f.fs.files.has(f.reservation), false);
      assert.equal(f.temporaries().length, 1);
      await f.untouched();
    });

  // A predecessor that cannot be made durable never witnesses a removal.
  for (const [name, match] of [
    ["predecessor sync", pinOf("sync", "record.json")],
    ["predecessor flush", after("sync", "record.json")],
  ])
    await t.test(name, async (t) => {
      const f = await reservedFixture(t);
      const retained = await f.retained({ predecessor: await f.predecessor() });
      const original = new Error(name, { cause: new Error("native") });
      f.fs.fault(match, original);
      // A rejected predecessor pin close keeps the original failure.
      f.fs.fault(pinOf("close", "record.json"), refusal("close refused"));
      const from = f.fs.log.length;
      await assert.rejects(f.reconcile(), rejectsWith(original));
      assert.ok(!f.fs.log.slice(from).some(at("remove", RESERVATION)));
      assert.deepEqual(f.snapshot(), retained);
      await f.untouched();
    });
});

test("reserved reconciliation refuses a foreign binding or record before any effect", async (t) => {
  const callers = {
    argumentsHash: { ...BINDING, argumentsHash: "d".repeat(64) },
    tool: { ...BINDING, tool: "runtime_release" },
    keyHash: { ...BINDING, keyHash: "e".repeat(64) },
  };
  const foreign = (caller) => (binding) => {
    if (JSON.stringify(binding) !== JSON.stringify(caller))
      throw refusal("foreign caller", "ERR_MCP_IDEMPOTENCY_CONFLICT");
  };
  const refusesWithoutEffect = async (f, retained, options, expected) => {
    const calls = [];
    const from = f.fs.log.length;
    await assert.rejects(
      f.reconcile({
        expectRecord: () => calls.push("expectRecord"),
        dependent: () => calls.push("dependent"),
        ...options,
      }),
      expected,
    );
    const log = f.fs.log.slice(from);
    assert.ok(log.some(pinOf("close", RESERVATION)));
    assert.ok(
      !log.some(
        (entry) =>
          ["sync", "flush", "rename", "replace", "remove"].includes(entry.op) ||
          (entry.op === "witness" && named(entry) === "record.json"),
      ),
    );
    assert.deepEqual(calls, []);
    assert.deepEqual(f.snapshot(), retained);
    return log;
  };

  for (const [branch, retain] of [
    ["expected absence", (f) => f.retained()],
    ["successor", (f) => f.published()],
  ])
    await t.test(branch, async (t) => {
      const f = await reservedFixture(t);
      const retained = await retain(f);
      for (const caller of Object.values(callers)) {
        const log = await refusesWithoutEffect(
          f,
          retained,
          { expectBinding: foreign(caller) },
          { code: "ERR_MCP_IDEMPOTENCY_CONFLICT" },
        );
        assert.ok(!log.some((entry) => named(entry) === "record.json"));
      }
      // A persisted binding outside the closed schema, or another schema
      // version, refuses before the binding check.
      const node = f.fs.files.get(f.reservation);
      const original = node.bytes;
      const persisted = JSON.parse(original);
      for (const edit of [
        { schemaVersion: 2 },
        { binding: { ...BINDING, tool: "run_start" } },
        { binding: { ...BINDING, argumentsHash: "z".repeat(64) } },
        {
          binding: {
            "argumentsHash,keyHash": "a".repeat(64),
            tool: "runtime_activate",
          },
        },
      ]) {
        node.bytes = Buffer.from(
          `${JSON.stringify({ ...persisted, ...edit })}\n`,
        );
        const edited = f.snapshot();
        await refusesWithoutEffect(
          f,
          edited,
          { expectBinding: () => assert.fail("Invalid binding was checked.") },
          { code: "ERR_UNSAFE_STATE_FILE" },
        );
      }
      node.bytes = original;
      // Both checks are mandatory.
      for (const hook of ["expectBinding", "expectRecord"]) {
        const from = f.fs.log.length;
        await assert.rejects(f.reconcile({ [hook]: undefined }), TypeError);
        assert.deepEqual(f.fs.log.slice(from), []);
      }
      await f.untouched();
    });

  for (const [role, retain] of [
    ["successor", (f) => f.published()],
    [
      "predecessor",
      async (f) => f.retained({ predecessor: await f.predecessor() }),
    ],
  ])
    await t.test(`foreign ${role} record`, async (t) => {
      const f = await reservedFixture(t);
      const retained = await retain(f);
      const roles = [];
      for (let attempt = 0; attempt < 2; attempt += 1)
        await refusesWithoutEffect(
          f,
          retained,
          {
            expectRecord: (text, matched) => {
              roles.push(matched);
              throw refusal("foreign record", "ERR_MCP_IDEMPOTENCY_CONFLICT");
            },
          },
          { message: "foreign record" },
        );
      assert.deepEqual(roles, [role, role]);
      await f.untouched();
    });
});

test("reserved reconciliation settles normally for the matching caller after a refusal", async (t) => {
  for (const [status, retain] of [
    ["published", (f) => f.published()],
    [
      "unpublished",
      async (f) => f.retained({ predecessor: await f.predecessor() }),
    ],
  ])
    await t.test(status, async (t) => {
      const f = await reservedFixture(t);
      const retained = await retain(f);
      const caller = (identity) => ({
        expectBinding: (binding) => {
          if (JSON.stringify(binding) !== JSON.stringify(identity))
            throw refusal("foreign caller", "ERR_MCP_IDEMPOTENCY_CONFLICT");
        },
      });
      await assert.rejects(
        f.reconcile(caller({ ...BINDING, argumentsHash: "d".repeat(64) })),
        { code: "ERR_MCP_IDEMPOTENCY_CONFLICT" },
      );
      assert.deepEqual(f.snapshot(), retained);
      let dependents = 0;
      const settled = await f.reconcile({
        ...caller(BINDING),
        dependent: () => (dependents += 1),
      });
      assert.equal(settled.status, status);
      assert.equal(dependents, status === "published" ? 1 : 0);
      assert.equal(f.fs.files.has(f.reservation), false);
      await f.untouched();
    });
});

test("an entered retirement is unconfirmed and never republished", async (t) => {
  for (const [name, match, options] of [
    ["changed removal", at("remove", RESERVATION), { when: "after" }],
    ["lost removal", at("remove", RESERVATION), { when: "after", lose: true }],
    ["removal flush", after("remove", RESERVATION), {}],
  ])
    await t.test(name, async (t) => {
      const f = await reservedFixture(t);
      let retire;
      const original = refusal(name);
      f.fs.fault(match, original, options);
      await assert.rejects(
        f.publish({ dependent: (value) => (retire = value.retire) }),
        (error) =>
          error.code === "ERR_STATE_SYNC_UNCONFIRMED" &&
          error.cause === original,
      );
      assert.equal(retire.phase, "entered");
      assert.equal(f.fs.files.has(f.reservation), false);
      assert.equal(f.fs.log.filter(at("rename", RESERVATION)).length, 1);
      const from = f.fs.log.length;
      const settled = await f.reconcile();
      assert.equal(settled.status, "none");
      assert.equal(settled.capture.text, "successor\n");
      assert.deepEqual(f.effects(from), []);
      await f.untouched();
    });
});

test("a dependent's failed retirement is never attempted again", async (t) => {
  for (const [name, phase, match] of [
    ["reservation pin close", "pending", pinOf("close", RESERVATION)],
    ["refused removal", "entered", at("remove", RESERVATION)],
    ["removal flush", "entered", after("remove", RESERVATION)],
  ])
    await t.test(name, async (t) => {
      const f = await reservedFixture(t);
      const original = refusal(name);
      f.fs.fault(match, original);
      let retire;
      let caught;
      await assert.rejects(
        f.publish({
          dependent: async (value) => {
            retire = value.retire;
            caught = await value.retire().catch((error) => error);
            // A second call returns the first outcome without a request.
            assert.equal(await value.retire().catch((error) => error), caught);
          },
        }),
        (error) =>
          error === caught &&
          (phase === "pending"
            ? error === original
            : error.code === "ERR_STATE_SYNC_UNCONFIRMED" &&
              error.cause === original),
      );
      assert.equal(retire.phase, phase);
      assert.equal(
        f.fs.log.filter(at("remove", RESERVATION)).length,
        phase === "pending" ? 0 : 1,
      );
      assert.equal(f.fs.log.filter(at("rename", RESERVATION)).length, 1);
      assert.equal(
        f.fs.files.has(f.reservation),
        phase === "pending" || name === "refused removal",
      );
      await f.untouched();
    });
});

test("a verified retirement keeps later cleanup failures as their own errors", async (t) => {
  for (const name of ["successor pin close", "caller cleanup"])
    await t.test(name, async (t) => {
      const f = await reservedFixture(t);
      const original = refusal(name);
      if (name === "successor pin close")
        f.fs.fault(pinOf("close", "record.json"), original);
      let retire;
      await assert.rejects(
        f.publish({
          dependent: async (value) => {
            retire = value.retire;
            await value.retire();
            if (name === "caller cleanup") throw original;
          },
        }),
        rejectsWith(original),
      );
      assert.equal(retire.phase, "retired");
      assert.equal(f.fs.log.filter(at("remove", RESERVATION)).length, 1);
      assert.equal(f.fs.log.filter(at("rename", RESERVATION)).length, 1);
      assert.equal(f.fs.files.has(f.reservation), false);
      const settled = await f.reconcile();
      assert.equal(settled.status, "none");
      assert.equal(settled.capture.text, "successor\n");
      await f.untouched();
    });
});

test("rejected reserved pin closes keep the original failure", async (t) => {
  for (const name of [RESERVATION, "record.json"])
    await t.test(name, async (t) => {
      const f = await reservedFixture(t);
      const original = new Error("dependent failed", {
        cause: new Error("native"),
      });
      f.fs.fault(pinOf("close", name), refusal("close refused"));
      await assert.rejects(
        f.publish({
          dependent: () => {
            throw original;
          },
        }),
        rejectsWith(original),
      );
      assert.ok(f.fs.log.some(pinOf("close", name)));
      await f.untouched();
    });
});

const canonicalHash = (value) =>
  sha256(
    JSON.stringify(
      Object.fromEntries(
        Object.keys(value)
          .sort()
          .map((key) => [key, value[key]]),
      ),
    ),
  );

function runtimeRequest(id = randomUUID(), tool = "runtime_activate") {
  const operation = tool.slice("runtime_".length);
  const request = {
    key: `runtime-${operation}:${id}`,
    tool,
    arguments: { id, runtime: null, kind: null },
    context: { owner: "fixture" },
  };
  return {
    request,
    identity: {
      keyHash: sha256(request.key),
      tool,
      argumentsHash: canonicalHash(request.arguments),
    },
  };
}

// The managed store on the stub driver, bound through the production scope
// wrap, with no path on the ordinary filesystem.
async function managedFixture(t) {
  const root = await runtimeFixtureDirectory(t);
  const stateRoot = join(root, "absent", "state");
  const fs = createStubFilesystem(stateRoot);
  const scope = bindPrivateStorage(stateRoot, stateRoot, async () =>
    fs.session(),
  );
  const store = createActionStore({
    stateRoot,
    managed: true,
    actionsPath: join("runtime-admission", "actions"),
  });
  const actionsRoot = join(stateRoot, "runtime-admission", "actions");
  return {
    fs,
    store,
    run: (operation) => scope.wrap(() => operation(store))(),
    directoryOf: ({ keyHash }) => join(actionsRoot, keyHash),
    // Leave a raw reservation in an action directory, as an interrupted
    // writer would.
    async reserve(identity, binding, record, { successor, predecessor }) {
      let path = stateRoot;
      for (const name of ["runtime-admission", "actions", identity.keyHash])
        fs.directories.add((path = join(path, name)));
      const target = join(path, "action.json");
      const text = (value) => `${JSON.stringify(value)}\n`;
      let capture = null;
      if (predecessor !== undefined) {
        fs.write(target, text(predecessor));
        capture = {
          text: text(predecessor),
          metadata: await fs.session().fileIdentity(target),
        };
      }
      if (successor === undefined)
        fs.fault(at("replace", "action.json"), refusal("successor refused"));
      await assert.rejects(
        publishReserved({
          storage: fs.session(),
          directory: path,
          target: "action.json",
          binding,
          text: text(successor ?? record),
          predecessor: capture,
          maxBytes: 4096,
          dependent: () => {
            throw new Error("interrupted");
          },
        }),
      );
      const names = () =>
        Object.fromEntries(
          fs.names(path).map((name) => [name, fs.identity(join(path, name))]),
        );
      const texts = () =>
        fs.names(path).map((name) => fs.text(join(path, name)));
      return { directory: path, state: () => [names(), texts()] };
    },
    async untouched() {
      assert.deepEqual(await readdir(root), []);
    },
  };
}

const actionRecord = (identity, overrides = {}) => ({
  schemaVersion: 3,
  ...identity,
  status: "intent",
  context: { owner: "fixture" },
  result: null,
  createdAt: "2026-01-01T00:00:00.000Z",
  updatedAt: "2026-01-01T00:00:00.000Z",
  ...overrides,
});

test("runtime actions refuse outside their managed private store", async (t) => {
  const root = await runtimeFixtureDirectory(t);
  const stateRoot = join(root, "state");
  const managed = createActionStore({
    stateRoot,
    managed: true,
    actionsPath: join("runtime-admission", "actions"),
  });
  const { request, identity } = runtimeRequest();
  await assert.rejects(
    managed.withAction(request, () => assert.fail("No private scope.")),
    { code: "ERR_INVALID_MCP_ACTION" },
  );
  await assert.rejects(
    managed.withExistingAction(identity, () => assert.fail("No scope.")),
    { code: "ERR_INVALID_MCP_ACTION" },
  );
  await assert.rejects(managed.read(request), {
    code: "ERR_INVALID_MCP_ACTION",
  });
  await assert.rejects(
    managed.withAction({ ...request, tool: "run_start", key: "run" }, () => {}),
    { code: "ERR_INVALID_MCP_ACTION" },
  );
  // The shared store refuses runtime tools on a private host before a lease.
  const shared = createActionStore({ stateRoot, privateHost: true });
  await assert.rejects(shared.begin(request), {
    code: "ERR_INVALID_MCP_ACTION",
  });
  await assert.rejects(shared.read(request), {
    code: "ERR_INVALID_MCP_ACTION",
  });
  assert.deepEqual(await readdir(root), []);
});

test("managed runtime actions publish every record under their held lock", async (t) => {
  const f = await managedFixture(t);
  const { request } = runtimeRequest();
  const receipt = await f.run((store) =>
    store.withAction(request, async (action) => {
      assert.equal(action.created, true);
      await action.updateContext({ owner: "fixture", fromRevision: 0 });
      await assert.rejects(
        action.updateContext({ padding: "x".repeat(256 * 1_024) }),
        { message: "MCP action record is too large." },
      );
      await action.complete(
        { status: "active" },
        { context: { owner: "fixture", projection: "proof" } },
      );
      return action.record;
    }),
  );
  assert.deepEqual(
    [receipt.status, receipt.context, receipt.result],
    [
      "completed",
      { owner: "fixture", projection: "proof" },
      { status: "active" },
    ],
  );
  // Each reservation rename happens while the lease pin is held, and each
  // write after the initial intent replaces the current capture.
  let leased = false;
  const writes = [];
  for (const entry of f.fs.log) {
    if (at("witness", ".lease")(entry)) leased = true;
    if (pinOf("close", ".lease")(entry)) leased = false;
    if (at("rename", RESERVATION)(entry)) assert.ok(leased);
    if (at("replace", "action.json")(entry)) writes.push(entry.guarded);
  }
  assert.deepEqual(writes, [false, true, true]);
  const read = await f.run((store) => store.read(request));
  assert.deepEqual(read, receipt);
  await f.untouched();
});

test("a retained managed action handle refuses after a failed release", async (t) => {
  const f = await managedFixture(t);
  let retained;
  const released = refusal("release refused");
  f.fs.fault(at("remove", ".lease"), released);
  await assert.rejects(
    f.run((store) =>
      store.withAction(runtimeRequest().request, async (action) => {
        await action.complete({ status: "active" });
        await action.holdReceipt(() => {});
        retained = action;
      }),
    ),
    rejectsWith(released),
  );
  assert.equal(retained.record.status, "completed");
  for (const call of [
    () => retained.updateContext({}),
    () => retained.complete({}),
    () => retained.holdReceipt(() => {}),
  ])
    await assert.rejects(call(), { message: /no longer held/u });

  // The operation's failure wins over the failed release and over a rejected
  // receipt pin close.
  const failed = new Error("operation failed", { cause: new Error("native") });
  f.fs.fault(at("remove", ".lease"), refusal("release refused"));
  await assert.rejects(
    f.run((store) =>
      store.withAction(runtimeRequest().request, async (action) => {
        await action.complete({ status: "active" });
        f.fs.fault(pinOf("close", "action.json"), refusal("close refused"));
        await action.holdReceipt(() => {
          throw failed;
        });
      }),
    ),
    rejectsWith(failed),
  );
  await f.untouched();
});

test("managed runtime actions refuse foreign bindings and records before any effect", async (t) => {
  const f = await managedFixture(t);
  const { request, identity } = runtimeRequest();
  const other = { ...identity, argumentsHash: "d".repeat(64) };
  const withAction =
    (caller = request) =>
    (store) =>
      store.withAction(caller, () => assert.fail("Refused caller."));
  const existing = (caller) => (store) =>
    store.withExistingAction(caller, () => assert.fail("Refused caller."));
  const refuses = async (reserved, calls) => {
    const before = reserved.state();
    for (let attempt = 0; attempt < 2; attempt += 1)
      for (const [call, code] of calls) {
        const from = f.fs.log.length;
        await assert.rejects(f.run(call), { code });
        assert.ok(
          !f.fs.log
            .slice(from)
            .some(
              (entry) =>
                (at("remove", RESERVATION)(entry) ||
                  at("replace", "action.json")(entry) ||
                  at("witness", "action.json")(entry)) &&
                dirname(entry.destination ?? entry.path) === reserved.directory,
            ),
        );
        assert.deepEqual(reserved.state(), before);
      }
  };

  await t.test("foreign binding against an expected absence", async () => {
    const reserved = await f.reserve(identity, other, actionRecord(other), {});
    await refuses(reserved, [
      [withAction(), "ERR_MCP_IDEMPOTENCY_CONFLICT"],
      [
        existing({ ...identity, tool: "runtime_admit", argumentsHash: null }),
        "ERR_MCP_IDEMPOTENCY_CONFLICT",
      ],
    ]);
  });

  await t.test("binding for another key", async () => {
    const { request, identity } = runtimeRequest();
    const foreign = { ...identity, keyHash: "e".repeat(64) };
    const reserved = await f.reserve(
      identity,
      foreign,
      actionRecord(foreign),
      {},
    );
    await refuses(reserved, [[withAction(request), "ERR_UNSAFE_STATE_FILE"]]);
  });

  // The binding matches one caller and the record another, so no caller can
  // ever settle the pair.
  for (const [name, role, edit, code] of [
    [
      "another hash",
      "successor",
      (id) => ({ ...id, argumentsHash: "d".repeat(64) }),
    ],
    ["another tool", "successor", (id) => ({ ...id, tool: "runtime_admit" })],
    [
      "another hash",
      "predecessor",
      (id) => ({ ...id, argumentsHash: "d".repeat(64) }),
    ],
    [
      "another key",
      "successor",
      (id) => ({ ...id, keyHash: "e".repeat(64) }),
      "ERR_UNSAFE_STATE_FILE",
    ],
  ])
    await t.test(`${role} record with ${name}`, async () => {
      const { request, identity } = runtimeRequest();
      const recorded = edit(identity);
      const record = actionRecord(recorded);
      const reserved = await f.reserve(
        identity,
        identity,
        record,
        role === "successor" ? { successor: record } : { predecessor: record },
      );
      const expected = code ?? "ERR_MCP_IDEMPOTENCY_CONFLICT";
      await refuses(reserved, [
        // The caller the binding names, its existing-only adoption, and the
        // caller the record names.
        [withAction(request), expected],
        [existing({ ...identity, argumentsHash: null }), expected],
        ...(name === "another key"
          ? []
          : [[existing(recorded), "ERR_MCP_IDEMPOTENCY_CONFLICT"]]),
      ]);
    });

  await t.test("mismatched caller of a settled record", async () => {
    const { request, identity } = runtimeRequest();
    const other = { ...identity, argumentsHash: "d".repeat(64) };
    const otherRequest = {
      ...request,
      arguments: { ...request.arguments, kind: "mcp" },
    };
    await f.run((store) => store.withAction(request, () => {}));
    const record = join(f.directoryOf(identity), "action.json");
    await refuses(
      {
        directory: f.directoryOf(identity),
        state: () => [f.fs.text(record), f.fs.identity(record)],
      },
      [
        [withAction(otherRequest), "ERR_MCP_IDEMPOTENCY_CONFLICT"],
        [existing(other), "ERR_MCP_IDEMPOTENCY_CONFLICT"],
        [
          existing({ ...identity, tool: "runtime_admit", argumentsHash: null }),
          "ERR_MCP_IDEMPOTENCY_CONFLICT",
        ],
        [(store) => store.read(otherRequest), "ERR_MCP_IDEMPOTENCY_CONFLICT"],
      ],
    );
  });
  await f.untouched();
});

test("a managed handle holds the validated snapshot of its published record", async (t) => {
  const f = await managedFixture(t);
  const { request, identity } = runtimeRequest();
  const path = join(f.directoryOf(identity), "action.json");
  await f.run((store) =>
    store.withAction(request, async (action) => {
      const context = { owner: "fixture", fromRevision: 0 };
      const updated = await action.updateContext(context);
      context.fromRevision = 9;
      assert.deepEqual(updated.context, { owner: "fixture", fromRevision: 0 });
      const result = { status: "active" };
      const completed = await action.complete(result);
      result.status = "deferred";
      assert.equal(completed.result.status, "active");
      await action.holdReceipt(() => {
        assert.deepEqual(action.record, JSON.parse(f.fs.text(path)));
        assert.equal(action.record.result.status, "active");
      });
    }),
  );
  await f.untouched();
});

test("existing-only recovery never adopts an invalid stored hash", async (t) => {
  const f = await managedFixture(t);
  const { request, identity } = runtimeRequest();
  await f.run((store) => store.withAction(request, () => {}));
  const path = join(f.directoryOf(identity), "action.json");
  const record = JSON.parse(f.fs.text(path));
  // A one-element array coerces to the same digest in a pattern test.
  f.fs.files.get(path).bytes = Buffer.from(
    `${JSON.stringify({ ...record, argumentsHash: [record.argumentsHash] })}\n`,
  );
  const before = f.fs.text(path);
  for (const call of [
    (store) =>
      store.withExistingAction({ ...identity, argumentsHash: null }, () =>
        assert.fail("Invalid hash adopted."),
      ),
    (store) => store.read(request),
  ])
    await assert.rejects(f.run(call), { code: "ERR_INVALID_MCP_ACTION" });
  assert.equal(f.fs.text(path), before);
  await f.untouched();
});

windowsPrivateStateTest(
  "Windows private state settles an interrupted runtime action receipt",
  async (t, native) => {
    const { root, stateRoot, start } = await privateStateFixture(t, native);
    const actionsRoot = join(stateRoot, "runtime-admission", "actions");
    const locate = (id) => {
      const request = runtimeActionRequest(id);
      const keyHash = createHash("sha256").update(request.key).digest("hex");
      const directory = join(actionsRoot, keyHash);
      return {
        request,
        keyHash,
        directory,
        record: join(directory, "action.json"),
        reservation: join(directory, RESERVATION),
      };
    };
    const runtime = (operation) => withRuntimeStorage(stateRoot, operation);
    const interrupt = async (mode, id) => {
      const child = start(mode, id);
      const report = await child.next();
      await child.exit;
      assert.equal(report.stops, 1);
      assert.equal(report.retired, true);
      return report;
    };
    const fileState = async (path) => {
      const metadata = await stat(path, { bigint: true });
      return {
        bytes: await readFile(path),
        identity: [metadata.ino, metadata.birthtimeNs].map(String),
      };
    };
    const verifiedPair = (type, name) => ({
      type,
      name,
      outcome: "verified",
      flush: { outcome: "verified" },
    });

    // An interrupted receipt leaves its successor and its reservation.
    const a = locate(randomUUID());
    const paired = () =>
      native.pairedFrames(["action.json", RESERVATION], a.directory);
    const report = await interrupt(
      "stop-runtime-receipt",
      a.request.arguments.id,
    );
    assert.notEqual(report.failure, null);
    const receipt = await fileState(a.record);
    const reservation = await fileState(a.reservation);
    assert.ok(receipt.bytes.length > 8_192);
    assert.equal(JSON.parse(receipt.bytes).status, "completed");
    assert.deepEqual(await runtime((actions) => actions.read(a.request)), {
      pending: true,
    });
    const intact = async () => {
      assert.deepEqual(await fileState(a.record), receipt);
      assert.deepEqual(await fileState(a.reservation), reservation);
    };

    // A mismatched caller refuses before any effect.
    const mismatched = {
      ...a.request,
      arguments: { ...a.request.arguments, kind: "mcp" },
    };
    await assert.rejects(
      runtime((actions) =>
        actions.withAction(mismatched, () => assert.fail("Refused caller.")),
      ),
      { code: "ERR_MCP_IDEMPOTENCY_CONFLICT" },
    );
    assert.deepEqual(paired(), []);
    await intact();

    // An equal-byte substitution is neither successor nor predecessor.
    const original = join(a.directory, "action.json.original");
    await rename(a.record, original);
    await writeFile(a.record, receipt.bytes);
    await assert.rejects(
      runtime((actions) =>
        actions.withAction(a.request, () => assert.fail("Substituted.")),
      ),
      { code: "ERR_UNSAFE_STATE_FILE" },
    );
    assert.deepEqual(await readFile(a.record), receipt.bytes);
    assert.deepEqual(await fileState(a.reservation), reservation);
    await unlink(a.record);
    await rename(original, a.record);
    await intact();

    // Cold recovery syncs the reopened successor before retirement.
    const source = join(root, "substitute.json");
    await writeFile(source, "{}\n");
    const recovered = await runtime((actions) =>
      actions.withAction(a.request, async (action) => {
        assert.deepEqual(paired(), [
          verifiedPair("state-flush-file", "action.json"),
          verifiedPair("state-remove", RESERVATION),
        ]);
        await action.holdReceipt(async () => {
          await assert.rejects(unlink(a.record));
          await assert.rejects(rename(source, a.record));
        });
        assert.deepEqual(paired().slice(2), [
          verifiedPair("state-flush-file", "action.json"),
        ]);
        return action.record;
      }),
    );
    await unlink(source);
    assert.deepEqual(recovered, JSON.parse(receipt.bytes));
    assert.deepEqual(await fileState(a.record), receipt);
    await assert.rejects(stat(a.reservation), { code: "ENOENT" });

    // Existing-only recovery adopts the retired record's own hash.
    const existing = { keyHash: a.keyHash, tool: "runtime_activate" };
    let before = paired().length;
    const adopted = await runtime((actions) =>
      actions.withExistingAction(
        { ...existing, argumentsHash: null },
        async (action) => {
          await action.holdReceipt(() => {});
          return action.record;
        },
      ),
    );
    assert.deepEqual(adopted, recovered);
    assert.deepEqual(paired().slice(before), [
      verifiedPair("state-flush-file", "action.json"),
    ]);
    await assert.rejects(stat(a.reservation), { code: "ENOENT" });
    assert.deepEqual(await fileState(a.record), receipt);

    // A settled record still binds its caller exactly.
    before = paired().length;
    for (const call of [
      (actions) => actions.withAction(mismatched, () => assert.fail()),
      (actions) =>
        actions.withExistingAction(
          { ...existing, argumentsHash: "0".repeat(64) },
          () => assert.fail(),
        ),
      (actions) =>
        actions.withExistingAction(
          { ...existing, tool: "runtime_admit", argumentsHash: null },
          () => assert.fail(),
        ),
      (actions) => actions.read(mismatched),
    ])
      await assert.rejects(runtime(call), {
        code: "ERR_MCP_IDEMPOTENCY_CONFLICT",
      });
    assert.equal(paired().length, before);
    assert.deepEqual(await fileState(a.record), receipt);

    // An unconfirmed retirement keeps its first failure and is never
    // republished.
    const b = locate(randomUUID());
    const unconfirmed = await interrupt(
      "unconfirmed-runtime-intent",
      b.request.arguments.id,
    );
    assert.equal(unconfirmed.failure, "ERR_STATE_SYNC_UNCONFIRMED");
    assert.ok(unconfirmed.causes.some((cause) => cause.reason === "host"));
    assert.ok(
      (await readdir(b.directory)).some((name) =>
        name.startsWith(".mutation-"),
      ),
    );
    // Cold recovery reads the published intent without republishing it.
    await assert.rejects(stat(b.reservation), { code: "ENOENT" });
    const visible = await fileState(b.record);
    const intentPaired = () =>
      native.pairedFrames(["action.json", RESERVATION], b.directory);
    before = intentPaired().length;
    const intent = await runtime((actions) =>
      actions.withAction(b.request, (action) => action.record),
    );
    assert.equal(intent.status, "intent");
    assert.deepEqual(intent, JSON.parse(visible.bytes));
    assert.deepEqual(await fileState(b.record), visible);
    assert.equal(intentPaired().length, before);
    await assert.rejects(stat(b.reservation), { code: "ENOENT" });

    // A host lost after an acknowledged reservation rename keeps the
    // reservation and its recorded successor temporary.
    const c = locate(randomUUID());
    const lost = await interrupt(
      "lost-runtime-reservation",
      c.request.arguments.id,
    );
    assert.equal(lost.failure, "ERR_STATE_SYNC_UNCONFIRMED");
    assert.ok(lost.causes.some((cause) => cause.reason === "host"));
    assert.ok(!lost.causes.some((cause) => cause.reason === "closed"));
    const temporaries = (names) =>
      names.filter((name) => name.startsWith(".action.json.publish."));
    const stranded = temporaries(await readdir(c.directory));
    assert.equal(stranded.length, 1);
    const reserved = await fileState(c.reservation);
    // The exact temporary the reservation records is kept as an inert name.
    const recorded = join(c.directory, JSON.parse(reserved.bytes).temporary);
    assert.deepEqual(stranded, [basename(recorded)]);
    const temporary = await fileState(recorded);
    await assert.rejects(stat(c.record), { code: "ENOENT" });
    // A mismatched caller never rolls back the expected absence.
    const lostPaired = () =>
      native.pairedFrames(["action.json", RESERVATION], c.directory);
    before = lostPaired().length;
    for (const call of [
      (actions) =>
        actions.withAction(
          {
            ...c.request,
            arguments: { ...c.request.arguments, kind: "mcp" },
          },
          () => assert.fail("Refused caller."),
        ),
      (actions) =>
        actions.withExistingAction(
          { keyHash: c.keyHash, tool: "runtime_admit", argumentsHash: null },
          () => assert.fail("Refused caller."),
        ),
    ])
      await assert.rejects(runtime(call), {
        code: "ERR_MCP_IDEMPOTENCY_CONFLICT",
      });
    assert.equal(lostPaired().length, before);
    assert.deepEqual(await fileState(c.reservation), reserved);
    assert.deepEqual(await fileState(recorded), temporary);
    assert.deepEqual(temporaries(await readdir(c.directory)), stranded);
    await assert.rejects(stat(c.record), { code: "ENOENT" });
    const created = await runtime((actions) =>
      actions.withAction(c.request, (action) => ({
        created: action.created,
        status: action.record.status,
      })),
    );
    assert.deepEqual(created, { created: true, status: "intent" });
    await assert.rejects(stat(c.reservation), { code: "ENOENT" });
    assert.deepEqual(temporaries(await readdir(c.directory)), stranded);
    assert.deepEqual(await fileState(recorded), temporary);
  },
);
