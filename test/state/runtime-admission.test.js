import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import {
  open,
  readFile,
  readdir,
  realpath,
  rename,
  stat,
  symlink,
  mkdir,
  lstat,
  unlink,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { basename, dirname, join, resolve, sep, win32 } from "node:path";
import test from "node:test";
import { isDeepStrictEqual } from "node:util";

import {
  actionKeyHash,
  createActionStore,
  invalidActionRecord,
  runtimeActionIdentity,
} from "../../src/state/actions.js";
import { preparePrivatePublication } from "../../src/state/files.js";
import { createRunStore } from "../../src/state/index.js";
import { createMutationBoundary } from "../../src/state/mutation.js";
import {
  bindPrivateStorage,
  privateStorageFor,
  withStorageCleanup,
} from "../../src/state/private-storage.js";
import {
  MAX_RESERVATION_BYTES,
  RECORD_PUBLICATION_NAME as RESERVATION,
} from "../../src/state/record-publication-contract.js";
import {
  createRuntimeAdmissionStore,
  createRuntimeProjectionProtocol,
  openManagedProjection,
  validateReceipt,
} from "../../src/state/runtime-admission.js";
import {
  inspectRuntimeOwner,
  normalizeRuntimeSelection,
  runtimeOwnerIdentity,
  selectRuntime,
} from "../../src/state/runtime-selection/index.js";
import { deepFreeze } from "../../src/state/validation.js";
import {
  observeReserved,
  publishReserved,
  reconcileReserved,
} from "../../src/state/reserved-publication.js";
import { readProcessIdentity } from "../../src/platform/index.js";
import { compareBootEvidence as compareLinuxBoot } from "../../src/platform/linux/process-facts/index.js";
import { compareBootEvidence as compareWindowsBoot } from "../../src/platform/windows/process-facts/index.js";
import { observeWindowsRuntimeProjection } from "../../src/platform/windows/state-storage.js";
import { prepareRuntime } from "../../src/runtime/index.js";
import { readRuntimeSelection } from "../../src/runtime/selection.js";
import { runtimeFixtureDirectory } from "../support/index.js";
import {
  USER_FREE_PROJECTION,
  WINDOWS_USER_PROJECTION,
} from "../support/runtime-owner-projections.js";
import { createStubFilesystem } from "./private-storage-stub.js";
import {
  fixtureRuntime,
  privateStateFixture,
  privateStateRootFixture,
  runtimeActionRequest,
  runtimeKeyHash,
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

const WINDOWS_BOOT = "00000001-66bc-0000-0000-000000000007";
const LINUX_OWNER = Object.freeze({
  pid: 101,
  hostname: "fixture-host",
  processIdentity: { bootId: BOOT, startTicks: "101" },
  namespace: "pid:[42]",
});
const WINDOWS_OWNER = Object.freeze({
  pid: 101,
  hostname: "fixture-host",
  processIdentity: { bootId: WINDOWS_BOOT, startTicks: "101" },
  namespace: null,
});
const observerOf = (owner) => ({
  ...owner,
  pid: 202,
  processIdentity: { ...owner.processIdentity, startTicks: "202" },
});
const ownerFailure = (message, code) =>
  Object.assign(new Error(message), { code });

// Injected owner observations: `alive` answers successive liveness probes and
// `fresh` is the identity read for the recorded PID.
function ownerObservations({
  alive = [true],
  fresh,
  compare = compareWindowsBoot,
}) {
  const probes = [];
  const answers = [...alive];
  return {
    probes,
    options: {
      hostName: "fixture-host",
      processIsAlive: async (pid) => {
        probes.push(pid);
        return answers.shift();
      },
      processIdentity: async () => fresh,
      compareBootEvidence: compare,
      fail: ownerFailure,
    },
  };
}

async function classify(record, observer, observations = {}) {
  const { probes, options } = ownerObservations({
    fresh: record.processIdentity,
    ...observations,
  });
  const status = await inspectRuntimeOwner(record, observer, options);
  return { status, probes };
}

test("Linux owner classification keeps its outcomes and refuses a foreign namespace unprobed", async () => {
  const compare = compareLinuxBoot;
  const observer = observerOf(LINUX_OWNER);
  for (const [name, record, observations, status, probed] of [
    ["live", LINUX_OWNER, {}, "live", true],
    [
      "replaced",
      LINUX_OWNER,
      { fresh: { bootId: BOOT, startTicks: "999" } },
      "replaced",
      true,
    ],
    ["exited", LINUX_OWNER, { alive: [false] }, "dead", true],
    [
      "unavailable identity",
      LINUX_OWNER,
      { alive: [true, true], fresh: null },
      "unverifiable",
      true,
    ],
    [
      "previous boot",
      {
        ...LINUX_OWNER,
        processIdentity: {
          bootId: "22222222-2222-4222-8222-222222222222",
          startTicks: "101",
        },
      },
      {},
      "dead",
      false,
    ],
    [
      "other host",
      { ...LINUX_OWNER, hostname: "other-host" },
      {},
      "unverifiable",
      false,
    ],
    [
      "other namespace",
      { ...LINUX_OWNER, namespace: "pid:[43]" },
      {},
      "foreign",
      false,
    ],
    [
      "other namespace and host",
      { ...LINUX_OWNER, hostname: "other-host", namespace: "pid:[43]" },
      {},
      "foreign",
      false,
    ],
  ]) {
    const result = await classify(record, observer, {
      compare,
      ...observations,
    });
    assert.equal(result.status, status, name);
    assert.equal(result.probes.length > 0, probed, name);
  }
});

test("Windows owner classification proves same-boot identity and retires a previous boot", async () => {
  const observer = observerOf(WINDOWS_OWNER);
  for (const [name, record, observations, status, probed] of [
    ["live", WINDOWS_OWNER, {}, "live", true],
    [
      "replaced",
      WINDOWS_OWNER,
      { fresh: { bootId: WINDOWS_BOOT, startTicks: "999" } },
      "replaced",
      true,
    ],
    ["exited", WINDOWS_OWNER, { alive: [false] }, "dead", true],
    [
      "previous boot",
      {
        ...WINDOWS_OWNER,
        processIdentity: {
          bootId: "00000001-66bc-0000-0000-000000000006",
          startTicks: "101",
        },
      },
      {},
      "dead",
      false,
    ],
    [
      "unlisted build",
      {
        ...WINDOWS_OWNER,
        processIdentity: {
          bootId: "00000001-65f4-0000-0000-000000000006",
          startTicks: "101",
        },
      },
      {},
      "unverifiable",
      false,
    ],
  ]) {
    const result = await classify(record, observer, observations);
    assert.equal(result.status, status, name);
    assert.equal(result.probes.length > 0, probed, name);
  }
});

test("an incompatible fresh Windows identity retires its user only on proved exit", async (t) => {
  const pending = {
    ...WINDOWS_USER_PROJECTION.active,
    payloadId: "b".repeat(64),
  };
  const selection = normalizeRuntimeSelection(
    {
      ...structuredClone(WINDOWS_USER_PROJECTION),
      pending,
      pendingOperation: "33333333-3333-4333-8333-333333333333",
    },
    ownerFailure,
  );
  const [{ owner }] = selection.users;
  const observer = observerOf(owner);
  for (const [name, fresh] of [
    ["zero start ticks", { ...owner.processIdentity, startTicks: "0" }],
    [
      "another boot sequence",
      {
        ...owner.processIdentity,
        bootId: "00000001-66bc-0000-0000-000000000008",
      },
    ],
    [
      "unlisted build",
      {
        ...owner.processIdentity,
        bootId: "00000001-65f4-0000-0000-000000000007",
      },
    ],
    ["Linux boot ID", { ...owner.processIdentity, bootId: BOOT }],
    [
      "accessor start ticks",
      Object.defineProperty(
        { bootId: owner.processIdentity.bootId },
        "startTicks",
        { enumerable: true, get: () => "999" },
      ),
    ],
  ])
    await t.test(name, async () => {
      for (const [alive, status] of [
        [[true, true], "unverifiable"],
        [[true, false], "dead"],
      ]) {
        assert.equal(
          (await classify(owner, observer, { alive, fresh })).status,
          status,
        );
        const { options } = ownerObservations({ alive, fresh });
        const selected = selectRuntime(selection, {
          ...options,
          observe: async () => observer,
        });
        if (status === "dead") assert.deepEqual(await selected, pending);
        else
          await assert.rejects(selected, {
            code: "ERR_RUNTIME_OWNER_UNVERIFIABLE",
          });
      }
    });
});

test("owner forms and namespaced format-1 evidence are never retired by boot evidence", async () => {
  // A comparator that would prove a previous boot if it were consulted.
  const previous = () => "previous";
  for (const [record, observer] of [
    [WINDOWS_OWNER, observerOf(LINUX_OWNER)],
    [LINUX_OWNER, observerOf(WINDOWS_OWNER)],
  ]) {
    const result = await classify(record, observer, { compare: previous });
    assert.deepEqual(result, { status: "foreign", probes: [] });
  }
  const namespaced = {
    ...LINUX_OWNER,
    processIdentity: { bootId: WINDOWS_BOOT, startTicks: "101" },
  };
  assert.deepEqual(
    await classify(namespaced, observerOf(LINUX_OWNER), {
      compare: compareLinuxBoot,
    }),
    { status: "unverifiable", probes: [] },
  );
  assert.deepEqual(await classify(namespaced, observerOf(WINDOWS_OWNER)), {
    status: "foreign",
    probes: [],
  });
});

test("runtime owners accept the Windows form only with a possible Windows identity", () => {
  assert.deepEqual(
    runtimeOwnerIdentity(WINDOWS_OWNER, ownerFailure),
    WINDOWS_OWNER,
  );
  for (const processIdentity of [
    { bootId: WINDOWS_BOOT, startTicks: "0" },
    { bootId: "00000001-0000-0000-0000-000000000007", startTicks: "101" },
    { bootId: BOOT, startTicks: "101" },
    null,
  ]) {
    const owner = { ...WINDOWS_OWNER, processIdentity };
    assert.throws(() => runtimeOwnerIdentity(owner, ownerFailure), {
      code: "ERR_RUNTIME_OWNER_UNVERIFIABLE",
    });
    const projection = structuredClone(WINDOWS_USER_PROJECTION);
    projection.users[0].owner = owner;
    assert.throws(() => normalizeRuntimeSelection(projection, ownerFailure), {
      code: "ERR_RUNTIME_OWNER_UNVERIFIABLE",
    });
  }
  // Records that would lose their shape through cloning or serialization.
  const { namespace, ...visible } = WINDOWS_OWNER;
  const hiddenNamespace = Object.defineProperty(
    { ...visible, extra: true },
    "namespace",
    { value: namespace },
  );
  const datedIdentity = Object.assign(
    new Date(0),
    WINDOWS_OWNER.processIdentity,
  );
  // An accessor could answer validation and serialization differently.
  let reads = 0;
  const accessorNamespace = Object.defineProperty({ ...visible }, "namespace", {
    enumerable: true,
    get: () => (reads++ === 0 ? null : undefined),
  });
  for (const owner of [
    hiddenNamespace,
    { ...WINDOWS_OWNER, processIdentity: datedIdentity },
    accessorNamespace,
  ])
    assert.throws(() => runtimeOwnerIdentity(owner, ownerFailure), {
      code: "ERR_RUNTIME_OWNER_UNVERIFIABLE",
    });
  // A malformed Linux identity keeps its published diagnostic.
  const projection = structuredClone(WINDOWS_USER_PROJECTION);
  projection.users[0].owner = {
    ...LINUX_OWNER,
    processIdentity: { bootId: BOOT },
  };
  assert.throws(() => normalizeRuntimeSelection(projection, ownerFailure), {
    code: "ERR_INVALID_PROCESS_IDENTITY",
  });
});

test("current readers accept Windows-owner and user-free projections", async () => {
  for (const projection of [WINDOWS_USER_PROJECTION, USER_FREE_PROJECTION])
    assert.deepEqual(
      normalizeRuntimeSelection(structuredClone(projection), ownerFailure),
      projection,
    );
  const free = normalizeRuntimeSelection(
    structuredClone(USER_FREE_PROJECTION),
    ownerFailure,
  );
  assert.deepEqual(
    await selectRuntime(free, {
      observe: async () => null,
      fail: ownerFailure,
    }),
    USER_FREE_PROJECTION.active,
  );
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
async function managedFixture(t, options = {}) {
  const root = await runtimeFixtureDirectory(t);
  const stateRoot = join(root, "absent", "state");
  const fs = createStubFilesystem(stateRoot);
  const scope = bindPrivateStorage(
    stateRoot,
    { path: stateRoot, base: dirname(stateRoot) },
    async () => fs.session(),
  );
  const store = createActionStore({
    stateRoot,
    managed: true,
    actionsPath: join("runtime-admission", "actions"),
    ...options,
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

// The managed projection protocol on Linux: an in-memory projection and a
// stub managed action store, with no private-storage driver.
const OWNER = Object.freeze({
  pid: 101,
  hostname: "fixture-host",
  processIdentity: { bootId: BOOT, startTicks: "101" },
  namespace: "pid:[42]",
});

function memoryProjection(log) {
  let serial = 0;
  const proof = (capture) => ({
    binding: `0:${capture.metadata}:0`,
    size: Buffer.byteLength(capture.text),
    digest: sha256(capture.text),
  });
  const state = { current: null, reservation: null, faults: {} };
  // Single use; its phase classifies a failure as the helper's does.
  function retirement() {
    const retire = async () => {
      if (retire.called) throw new Error("Retired twice.");
      retire.called = true;
      log.push("retire");
      const fault = state.faults.retire;
      if (fault?.phase === "pending") throw fault.error;
      retire.phase = "entered";
      if (fault?.phase === "entered")
        throw Object.assign(new Error("unconfirmed"), {
          code: "ERR_STATE_SYNC_UNCONFIRMED",
          cause: fault.error,
        });
      state.reservation = null;
      retire.phase = "retired";
    };
    retire.phase = "pending";
    retire.called = false;
    return retire;
  }
  async function settle(capture, dependent) {
    const retire = retirement();
    await dependent({
      metadata: capture.metadata,
      proof: state.reservation.proof,
      retire,
    });
    if (!retire.called) await retire();
  }
  const projection = Object.freeze({
    async reconcile({ expectBinding, expectRecord, dependent }) {
      log.push("reconcile");
      const reserved = state.reservation;
      if (reserved === null) return { status: "none", capture: state.current };
      await expectBinding(reserved.binding);
      if (state.current === reserved.successor) {
        await expectRecord(state.current.text, "successor");
        await settle(state.current, dependent);
        return {
          status: "published",
          capture: state.current,
          proof: reserved.proof,
        };
      }
      if (state.current !== reserved.predecessor)
        throw refusal("Neither successor nor predecessor.");
      if (state.current !== null)
        await expectRecord(state.current.text, "predecessor");
      state.reservation = null;
      log.push("rollback");
      return { status: "unpublished", capture: state.current };
    },
    async hold(capture, operation) {
      log.push("hold");
      assert.equal(capture, state.current);
      return operation();
    },
    async publish(text, predecessor, binding, dependent) {
      log.push("publish");
      assert.equal(predecessor, state.current);
      const successor = { text, metadata: (serial += 1) };
      state.reservation = {
        binding: structuredClone(binding),
        successor,
        predecessor,
        proof: proof(successor),
      };
      state.current = successor;
      if (state.faults.publish === "interrupt") {
        delete state.faults.publish;
        throw new Error("interrupted publication");
      }
      await settle(successor, dependent);
      return { text, metadata: successor.metadata };
    },
    async observe() {
      return state.reservation === null
        ? { status: "settled", capture: state.current }
        : { status: "pending" };
    },
    proof,
  });
  return { projection, state };
}

function memoryActions(log) {
  const records = new Map();
  const pending = new Set();
  const faults = {};
  const conflict = () => refusal("conflict", "ERR_MCP_IDEMPOTENCY_CONFLICT");
  const cleanup = (operation, fault) =>
    withStorageCleanup({}, operation, async () => {
      if (fault !== undefined) throw fault;
    });
  async function hold(identity, record, operation, label) {
    const handle = Object.freeze({
      get record() {
        return deepFreeze(structuredClone(record));
      },
      get created() {
        return false;
      },
      async updateContext(context) {
        assert.equal(record.status, "intent");
        record = { ...record, context: structuredClone(context) };
        records.set(identity.keyHash, record);
      },
      async complete(result, options = {}) {
        assert.equal(record.status, "intent");
        log.push(`complete:${label}`);
        const context = structuredClone(options.context ?? record.context);
        if (faults.completionProof !== undefined)
          context.projection = faults.completionProof;
        record = {
          ...record,
          status: "completed",
          result: structuredClone(result),
          context,
        };
        records.set(identity.keyHash, record);
      },
      async holdReceipt(callback) {
        assert.equal(record.status, "completed");
        log.push(`holdReceipt:${label}`);
        if (faults.sync !== undefined) throw faults.sync;
        return cleanup(async () => {
          try {
            return await callback();
          } finally {
            log.push(`/holdReceipt:${label}`);
          }
        }, faults.close);
      },
    });
    return cleanup(() => operation(handle), faults.release);
  }
  const keyOf = (request) => runtimeActionIdentity(request);
  return {
    records,
    pending,
    faults,
    labelOf: (keyHash) => records.get(keyHash)?.context.result?.id,
    actions: Object.freeze({
      async read(request) {
        const identity = keyOf(request);
        if (pending.has(identity.keyHash)) return { pending: true };
        const record = records.get(identity.keyHash);
        if (record === undefined) return null;
        if (record.argumentsHash !== identity.argumentsHash) throw conflict();
        return deepFreeze(structuredClone(record));
      },
      async withAction(request, operation) {
        const identity = keyOf(request);
        log.push(`withAction:${request.arguments.id}`);
        pending.delete(identity.keyHash);
        let record = records.get(identity.keyHash);
        if (record === undefined) {
          record = {
            ...actionRecord(identity),
            context: structuredClone(request.context),
          };
          records.set(identity.keyHash, record);
        }
        return hold(identity, record, operation, request.arguments.id);
      },
      async withExistingAction(identity, operation) {
        const record = records.get(identity.keyHash);
        const label = record?.context.result?.id ?? identity.keyHash;
        log.push(`withExistingAction:${label}`);
        pending.delete(identity.keyHash);
        try {
          if (faults.open !== undefined) throw faults.open;
          if (record === undefined) return null;
          if (
            record.tool !== identity.tool ||
            (identity.argumentsHash !== null &&
              record.argumentsHash !== identity.argumentsHash)
          )
            throw conflict();
          return await hold(identity, record, operation, label);
        } finally {
          log.push(`/withExistingAction:${label}`);
        }
      },
    }),
  };
}

function protocolFixture() {
  const log = [];
  const memory = memoryProjection(log);
  const store = memoryActions(log);
  const protocol = createRuntimeProjectionProtocol({
    actions: store.actions,
    mutate: (_directory, operation) => operation(),
    openProjection: async () => memory.projection,
  });
  // A coherent activation, unless the case supplies its own decision.
  const decideActive = (id, selected) => (state) => {
    state.active = selected;
    state.activeOperation = id;
    if (state.pendingOperation === id) {
      state.pending = null;
      state.pendingOperation = null;
    }
    state.users = [];
    return { status: "active", id, runtime: selected, restartRequired: false };
  };
  function apply(id = randomUUID(), hooks = {}, selected = runtime("a")) {
    const calls = { prior: [] };
    return {
      calls,
      result: protocol.apply(
        "/absent/runtime-admission",
        {
          operation: hooks.operation ?? "activate",
          id,
          owner: OWNER,
          arguments: { id, runtime: selected, kind: null },
        },
        {
          prior: async (record) => calls.prior.push(record),
          before: async () => {},
          validate: async () => {},
          origin: async () => {},
          completed: (record) => record.result,
          decide: decideActive(id, selected),
          onBoundary: async () => {},
          ...hooks,
        },
      ),
    };
  }
  const keyOf = (id, operation = "activate") =>
    runtimeActionIdentity({
      key: `runtime-${operation}:${id}`,
      tool: `runtime_${operation}`,
      arguments: { id, runtime: runtime("a"), kind: null },
    }).keyHash;
  // Interrupt a fresh publication after its successor became visible.
  async function interrupted(id = randomUUID(), hooks = {}, selected) {
    memory.state.faults.publish = "interrupt";
    await assert.rejects(apply(id, hooks, selected).result, {
      message: "interrupted publication",
    });
    return id;
  }
  return { log, memory, store, apply, keyOf, interrupted };
}

test("managed receipts are owner-free while production checkpoints still verify their owner", async (t) => {
  const id = randomUUID();
  const planned = {
    owner: { ...OWNER, namespace: null },
    fromRevision: 0,
    result: { status: "released", id },
  };
  const receipt = {
    status: "completed",
    context: {
      ...planned,
      projection: { binding: "0:1:0", size: 1, digest: "c".repeat(64) },
    },
    result: planned.result,
  };
  validateReceipt(receipt, "release", id, { managed: true });
  assert.throws(() => validateReceipt(receipt, "release", id), {
    code: "ERR_RUNTIME_ADMISSION",
  });
  // The same owner fails the production transaction boundary.
  const f = await fixture(t);
  await f
    .store(101)
    .activateRuntime({ id: randomUUID(), runtime: runtime("a") });
  const actions = createActionStore({ stateRoot: f.stateRoot });
  const intent = await actions.begin({
    key: `runtime-release:${id}`,
    tool: "runtime_release",
    arguments: { id, runtime: null, kind: null },
    context: planned,
  });
  await intent.release();
  await assert.rejects(f.store(101).releaseRuntime(id), {
    code: "ERR_RUNTIME_OWNER_UNVERIFIABLE",
  });
});

test("the managed protocol settles a pending action before its prior check", async (t) => {
  await t.test("recovered record", async () => {
    const f = protocolFixture();
    const id = randomUUID();
    const keyHash = f.keyOf(id);
    f.store.records.set(keyHash, {
      ...actionRecord({
        keyHash,
        tool: "runtime_activate",
        argumentsHash: runtimeActionIdentity({
          key: `runtime-activate:${id}`,
          tool: "runtime_activate",
          arguments: { id, runtime: runtime("a"), kind: null },
        }).argumentsHash,
      }),
      context: { owner: OWNER },
    });
    f.store.pending.add(keyHash);
    const { calls, result } = f.apply(id, {
      prior: async (record) => {
        f.log.push("prior");
        calls.prior.push(record);
      },
    });
    assert.equal((await result).status, "active");
    assert.equal(calls.prior.length, 1);
    assert.deepEqual(calls.prior[0].context, { owner: OWNER });
    const prior = f.log.indexOf("prior");
    assert.ok(f.log.indexOf(`withExistingAction:${keyHash}`) < prior);
    assert.ok(prior < f.log.indexOf(`withAction:${id}`));
  });
  await t.test("reconciled absence", async () => {
    const f = protocolFixture();
    const id = randomUUID();
    f.store.pending.add(f.keyOf(id));
    const { calls, result } = f.apply(id);
    await result;
    assert.deepEqual(calls.prior, []);
    assert.ok(f.log.includes(`withExistingAction:${f.keyOf(id)}`));
  });
});

test("the managed protocol refuses an unusable successor before reserving it", async (t) => {
  const long = (name) => {
    const rootPath = `/${name.repeat(4_000)}`;
    return {
      ...runtime(name),
      rootPath,
      executablePath: `${rootPath}/bin/agent-run.js`,
    };
  };
  const users = (count, selected) =>
    Array.from({ length: count }, (_, index) => ({
      id: randomUUID(),
      runtime: selected,
      kind: "run",
      owner: { ...OWNER, pid: 1_000 + index },
    }));
  for (const [name, decide] of [
    [
      "oversized",
      (id) => (state) => {
        state.active = long("a");
        state.users = users(40, long("a"));
        return {
          status: "active",
          id,
          runtime: long("a"),
          restartRequired: false,
        };
      },
    ],
    [
      "over capacity",
      (id) => (state) => {
        state.active = runtime("a");
        state.users = users(257, runtime("a"));
        return {
          status: "active",
          id,
          runtime: runtime("a"),
          restartRequired: false,
        };
      },
    ],
    [
      "disagreeing",
      (id) => (state) => {
        state.active = runtime("b");
        state.activeOperation = id;
        return {
          status: "active",
          id,
          runtime: runtime("a"),
          restartRequired: false,
        };
      },
    ],
  ])
    await t.test(name, async () => {
      const f = protocolFixture();
      const id = randomUUID();
      await assert.rejects(
        f.apply(id, { decide: decide(id) }).result,
        name === "disagreeing"
          ? { code: "ERR_RUNTIME_RECONCILIATION_REQUIRED" }
          : { message: /capacity is exhausted/u },
      );
      assert.ok(!f.log.includes("publish"));
      assert.equal(f.memory.state.reservation, null);
      assert.equal(f.memory.state.current, null);
    });
});

test("the managed protocol retires a fresh projection only under its held receipt", async () => {
  const f = protocolFixture();
  const first = randomUUID();
  await f.apply(first).result;
  const second = randomUUID();
  assert.equal((await f.apply(second).result).status, "active");
  const tail = f.log.slice(f.log.lastIndexOf("publish"));
  assert.deepEqual(tail, [
    "publish",
    `complete:${second}`,
    `holdReceipt:${second}`,
    "retire",
    `/holdReceipt:${second}`,
  ]);
  // The second publication was held on the verified first capture.
  assert.ok(f.log.indexOf("hold") > f.log.indexOf(`withAction:${second}`));
  const receipt = f.store.records.get(f.keyOf(second));
  assert.deepEqual(
    receipt.context.projection,
    f.memory.projection.proof(f.memory.state.current),
  );
  assert.equal(f.memory.state.reservation, null);
});

test("a fresh receipt that fails its own validation keeps its projection reservation", async () => {
  const f = protocolFixture();
  const id = randomUUID();
  const selected = runtime("a");
  // The successor agrees with the plan, but the result has the wrong shape.
  const decide = (state) => {
    state.active = selected;
    state.activeOperation = id;
    return {
      status: "active",
      id,
      runtime: selected,
      restartRequired: false,
      extra: true,
    };
  };
  await assert.rejects(f.apply(id, { decide }).result, (error) => {
    assert.equal(error.code, "ERR_RUNTIME_RECONCILIATION_REQUIRED");
    assert.equal(error.cause.code, "ERR_RUNTIME_ADMISSION");
    return true;
  });
  assert.ok(!f.log.some((entry) => /holdReceipt|retire/u.test(entry)));
  assert.notEqual(f.memory.state.reservation, null);
});

test("the managed protocol rolls back an unpublished projection and publishes afresh", async () => {
  const f = protocolFixture();
  const id = await f.interrupted();
  // The successor never became current: the reservation is rolled back.
  f.memory.state.current = f.memory.state.reservation.predecessor;
  const keyHash = f.keyOf(id);
  assert.equal(f.store.records.get(keyHash).status, "intent");
  f.log.length = 0;
  assert.equal((await f.apply(id).result).status, "active");
  const rollback = f.log.indexOf("rollback");
  assert.ok(rollback !== -1);
  assert.ok(
    !f.log
      .slice(0, f.log.indexOf("publish"))
      .some((entry) => /holdReceipt|retire/u.test(entry)),
  );
  assert.equal(f.store.records.get(keyHash).status, "completed");
  assert.equal(JSON.parse(f.memory.state.current.text).revision, 1);
});

test("the managed protocol recovers an interrupted projection from its origin receipt", async (t) => {
  await t.test("planned intent completes under its receipt pin", async () => {
    const f = protocolFixture();
    const a = await f.interrupted();
    f.log.length = 0;
    const b = randomUUID();
    assert.equal((await f.apply(b).result).status, "active");
    const recovery = f.log.slice(0, f.log.indexOf(`/withExistingAction:${a}`));
    assert.deepEqual(recovery, [
      "reconcile",
      `withExistingAction:${a}`,
      `complete:${a}`,
      `holdReceipt:${a}`,
      "retire",
      `/holdReceipt:${a}`,
    ]);
    const receipt = f.store.records.get(f.keyOf(a));
    assert.equal(receipt.status, "completed");
    assert.equal(JSON.parse(f.memory.state.current.text).revision, 2);
  });
  await t.test("a disagreeing successor blocks before completion", async () => {
    const f = protocolFixture();
    const a = await f.interrupted();
    const reserved = f.memory.state.reservation;
    const edited = { ...JSON.parse(reserved.successor.text) };
    edited.active = runtime("b");
    reserved.successor.text = `${JSON.stringify(edited)}\n`;
    reserved.proof = f.memory.projection.proof(reserved.successor);
    f.log.length = 0;
    await assert.rejects(f.apply().result, (error) => {
      assert.equal(error.code, "ERR_RUNTIME_RECONCILIATION_REQUIRED");
      assert.equal(error.cause.code, "ERR_RUNTIME_RECONCILIATION_REQUIRED");
      return true;
    });
    assert.ok(
      !f.log.some((entry) => /complete|retire|holdReceipt/u.test(entry)),
    );
    assert.equal(f.memory.state.reservation, reserved);
    assert.equal(f.store.records.get(f.keyOf(a)).status, "intent");
  });
  await t.test("a mismatched completed proof prevents retirement", async () => {
    const f = protocolFixture();
    const id = await f.interrupted();
    const reserved = f.memory.state.reservation;
    f.store.faults.completionProof = {
      ...reserved.proof,
      size: reserved.proof.size + 1,
    };
    f.log.length = 0;
    await assert.rejects(f.apply().result, {
      code: "ERR_RUNTIME_RECONCILIATION_REQUIRED",
    });
    assert.ok(f.log.includes(`complete:${id}`));
    assert.ok(!f.log.some((entry) => /holdReceipt|retire/u.test(entry)));
    assert.equal(f.memory.state.reservation, reserved);
  });
});

test("managed projection retirement failures are classified by their phase", async (t) => {
  const unconfirmed = refusal(
    "lost receipt flush",
    "ERR_STATE_SYNC_UNCONFIRMED",
  );
  await t.test("pending", async () => {
    const f = protocolFixture();
    const a = await f.interrupted();
    const reserved = f.memory.state.reservation;
    f.store.faults.sync = unconfirmed;
    await assert.rejects(f.apply().result, (error) => {
      assert.equal(error.code, "ERR_RUNTIME_RECONCILIATION_REQUIRED");
      assert.equal(error.cause, unconfirmed);
      return true;
    });
    assert.equal(f.memory.state.reservation, reserved);
    // The same recovery repeats idempotently from the completed receipt.
    delete f.store.faults.sync;
    f.log.length = 0;
    await f.apply().result;
    assert.ok(!f.log.includes(`complete:${a}`));
    assert.ok(f.log.includes(`holdReceipt:${a}`));
  });
  await t.test("entered", async () => {
    const f = protocolFixture();
    await f.interrupted();
    const lost = new Error("lost removal");
    f.memory.state.faults.retire = { phase: "entered", error: lost };
    await assert.rejects(f.apply().result, (error) => {
      assert.equal(error.code, "ERR_STATE_SYNC_UNCONFIRMED");
      assert.equal(error.cause, lost);
      return true;
    });
  });
  for (const fault of ["close", "release"])
    await t.test(`retired, then a rejected ${fault}`, async () => {
      const f = protocolFixture();
      const a = await f.interrupted();
      const cleanup = new Error(`rejected ${fault}`);
      f.store.faults[fault] = cleanup;
      await assert.rejects(f.apply().result, (error) => error === cleanup);
      assert.equal(f.memory.state.reservation, null);
      delete f.store.faults[fault];
      // A retry proves the settled receipt and returns it.
      assert.deepEqual(
        await f.apply(a).result,
        f.store.records.get(f.keyOf(a)).result,
      );
    });
});

test("the durable-completion check proves the whole receipt against its projection", async (t) => {
  const edits = {
    "a result that differs from its plan": (receipt) => {
      receipt.result = { ...receipt.result, restartRequired: true };
    },
    "a result with the wrong shape": (receipt) => {
      receipt.result = { id: receipt.result.id, status: "released" };
      receipt.context.result = receipt.result;
    },
    "another valid runtime": (receipt) => {
      receipt.result = { ...receipt.result, runtime: runtime("b") };
      receipt.context.result = receipt.result;
    },
    "an activation switched to deferred": (receipt) => {
      receipt.result = {
        ...receipt.result,
        status: "deferred",
        restartRequired: true,
      };
      receipt.context.result = receipt.result;
    },
  };
  for (const [name, edit] of Object.entries(edits))
    await t.test(name, async () => {
      const f = protocolFixture();
      const a = randomUUID();
      await f.apply(a).result;
      const keyHash = f.keyOf(a);
      const receipt = structuredClone(f.store.records.get(keyHash));
      edit(receipt);
      f.store.records.set(keyHash, receipt);
      f.log.length = 0;
      await assert.rejects(f.apply().result, {
        code: "ERR_RUNTIME_RECONCILIATION_REQUIRED",
      });
      assert.ok(!f.log.some((entry) => entry.startsWith("withAction:")));
    });
  await t.test("a storage failure keeps its own refusal", async () => {
    const f = protocolFixture();
    await f.apply().result;
    const lost = refusal("lost host", "ERR_STATE_SYNC_UNCONFIRMED");
    f.store.faults.open = lost;
    await assert.rejects(f.apply().result, (error) => error === lost);
  });
  await t.test("an admitted receipt whose user is absent", async () => {
    const f = protocolFixture();
    const a = randomUUID();
    const admit = (state) => {
      state.active = runtime("a");
      return {
        status: "admitted",
        id: a,
        runtime: runtime("a"),
        restartRequired: false,
      };
    };
    // A coherent decision would hold the user; its absence must refuse.
    await assert.rejects(
      f.apply(a, { operation: "admit", decide: admit }).result,
      { code: "ERR_RUNTIME_RECONCILIATION_REQUIRED" },
    );
    assert.ok(!f.log.includes("publish"));
    const admitted = (state) => {
      state.active = runtime("a");
      state.users.push({
        id: a,
        runtime: runtime("a"),
        kind: "run",
        owner: OWNER,
      });
      return admit(state);
    };
    await f.apply(a, { operation: "admit", decide: admitted }).result;
    const projection = JSON.parse(f.memory.state.current.text);
    projection.users = [];
    f.memory.state.current = {
      ...f.memory.state.current,
      text: `${JSON.stringify(projection)}\n`,
    };
    const keyHash = f.keyOf(a, "admit");
    const receipt = structuredClone(f.store.records.get(keyHash));
    receipt.context.projection = f.memory.projection.proof(
      f.memory.state.current,
    );
    f.store.records.set(keyHash, receipt);
    await assert.rejects(f.apply().result, {
      code: "ERR_RUNTIME_RECONCILIATION_REQUIRED",
    });
  });
  await t.test("a release whose user is still held", async () => {
    const f = protocolFixture();
    const user = randomUUID();
    await f.apply(user, {
      operation: "admit",
      decide: (state) => {
        state.active = runtime("a");
        state.users.push({
          id: user,
          runtime: runtime("a"),
          kind: "run",
          owner: OWNER,
        });
        return {
          status: "admitted",
          id: user,
          runtime: runtime("a"),
          restartRequired: false,
        };
      },
    }).result;
    // A release that leaves its user in place cannot be published fresh.
    const keep = () => ({ status: "released", id: user });
    await assert.rejects(
      f.apply(user, { operation: "release", decide: keep }).result,
      { code: "ERR_RUNTIME_RECONCILIATION_REQUIRED" },
    );
    await f.apply(user, {
      operation: "release",
      decide: (state) => {
        state.users = [];
        return keep();
      },
    }).result;
    // The unchanged receipt cannot vouch for a projection that holds it.
    const projection = JSON.parse(f.memory.state.current.text);
    projection.users = [
      { id: user, runtime: runtime("a"), kind: "run", owner: OWNER },
    ];
    f.memory.state.current = {
      ...f.memory.state.current,
      text: `${JSON.stringify(projection)}\n`,
    };
    const keyHash = f.keyOf(user, "release");
    const receipt = structuredClone(f.store.records.get(keyHash));
    receipt.context.projection = f.memory.projection.proof(
      f.memory.state.current,
    );
    f.store.records.set(keyHash, receipt);
    await assert.rejects(f.apply().result, {
      code: "ERR_RUNTIME_RECONCILIATION_REQUIRED",
    });
  });
});

test("the durable-completion check reports invalid managed receipts as unproven", async (t) => {
  let clock = () => new Date();
  const f = await managedFixture(t, { clock: () => clock() });
  const memory = memoryProjection([]);
  const protocol = createRuntimeProjectionProtocol({
    actions: f.store,
    mutate: (_directory, operation) => operation(),
    openProjection: async () => memory.projection,
  });
  // A captured projection whose last operation is `id`'s activation.
  const project = (id) => {
    memory.state.current = {
      text: `${JSON.stringify({
        schemaVersion: 2,
        revision: 1,
        lastOperation: `activate:${id}`,
        active: runtime("a"),
        activeOperation: id,
        pending: null,
        pendingOperation: null,
        users: [],
      })}\n`,
      metadata: 1,
    };
  };
  const settledAt = (identity, record) => {
    const path = f.directoryOf(identity);
    f.fs.directories.add(dirname(dirname(path)));
    f.fs.directories.add(dirname(path));
    f.fs.directories.add(path);
    f.fs.write(
      join(path, "action.json"),
      typeof record === "string" ? record : `${JSON.stringify(record)}\n`,
    );
  };
  const applyAfter = (id) =>
    f.run(() =>
      protocol.apply(
        "/absent/runtime-admission",
        {
          operation: "activate",
          id: randomUUID(),
          owner: OWNER,
          arguments: { id, runtime: runtime("a"), kind: null },
        },
        {},
      ),
    );
  const other = (identity) => ({ ...identity, keyHash: "e".repeat(64) });
  for (const [name, leave] of [
    ["a malformed settled record", (identity) => settledAt(identity, "{\n")],
    [
      "a settled record of another runtime tool",
      (identity) =>
        settledAt(
          identity,
          actionRecord({ ...identity, tool: "runtime_admit" }),
        ),
    ],
    [
      "a settled record of a foreign tool",
      (identity) =>
        settledAt(identity, actionRecord({ ...identity, tool: "run_pause" })),
    ],
    [
      "a reserved record for another key",
      (identity) =>
        f.reserve(identity, identity, actionRecord(other(identity)), {
          successor: actionRecord(other(identity)),
        }),
    ],
    [
      "a reservation for another key",
      (identity) =>
        f.reserve(identity, other(identity), actionRecord(other(identity)), {}),
    ],
  ])
    await t.test(name, async () => {
      const id = randomUUID();
      await leave(runtimeRequest(id).identity);
      project(id);
      await assert.rejects(applyAfter(id), (error) => {
        assert.equal(error.code, "ERR_RUNTIME_RECONCILIATION_REQUIRED");
        assert.ok(invalidActionRecord(error.cause));
        return true;
      });
    });
  // A lease that cannot be taken never reaches the receipt's own checks.
  await t.test("a lease clock failure keeps its own refusal", async () => {
    const id = randomUUID();
    const { identity } = runtimeRequest(id);
    settledAt(identity, actionRecord(identity));
    project(id);
    clock = () => new Date(Number.NaN);
    await assert.rejects(applyAfter(id), (error) => {
      assert.equal(error.code, "ERR_INVALID_MCP_ACTION");
      assert.match(error.message, /clock/u);
      assert.ok(!invalidActionRecord(error));
      return true;
    });
  });
});

test("a managed pending activation intent requires reconciliation", async (t) => {
  const f = protocolFixture();
  const latest = randomUUID();
  const pendingId = randomUUID();
  // The pending activation is no longer the projection's last operation.
  await f.apply(latest, {
    decide: (state) => {
      state.active = runtime("a");
      state.activeOperation = latest;
      state.pending = runtime("b");
      state.pendingOperation = pendingId;
      return {
        status: "active",
        id: latest,
        runtime: runtime("a"),
        restartRequired: false,
      };
    },
  }).result;
  // An unplanned intent, as left before its context update.
  const identity = runtimeActionIdentity({
    key: `runtime-activate:${pendingId}`,
    tool: "runtime_activate",
    arguments: { id: pendingId, runtime: runtime("b"), kind: null },
  });
  f.store.records.set(identity.keyHash, {
    ...actionRecord(identity),
    context: { owner: OWNER },
  });
  const directory = await runtimeFixtureDirectory(t);
  const store = createRuntimeAdmissionStore({
    rootPath: directory,
    ensureRoot: async () => ({ rootPath: directory }),
    ensureDirectory: async (path) => {
      await mkdir(path, { recursive: true });
      return path;
    },
    actions: f.store.actions,
    openProjection: async () => f.memory.projection,
    hostName: OWNER.hostname,
    processId: OWNER.pid,
    processIdentity: async () => OWNER.processIdentity,
    processIsAlive: async () => true,
    processNamespace: async () => OWNER.namespace,
  });
  await assert.rejects(store.admit({ runtime: runtime("b"), kind: "run" }), {
    code: "ERR_RUNTIME_RECONCILIATION_REQUIRED",
  });
  assert.equal(f.store.records.get(identity.keyHash).status, "intent");
});

// The production runtime admission store on the private-storage stub, with
// the managed action store and projection and injected owner facts. A null
// `namespace` gives Windows owners with the real Windows comparator.
// Its synthetic root exists only on the stub, so the fixture runs on every host.
function ownerStoreFixture({ namespace = null } = {}) {
  const stateRoot = resolve(sep, "absent", "state");
  const admission = join(stateRoot, "runtime-admission");
  const fs = createStubFilesystem(stateRoot);
  const hooks = { ticket: null };
  // A one-shot hook runs right after a runtime mutation ticket is published.
  const location = { path: stateRoot, base: dirname(stateRoot) };
  const scope = bindPrivateStorage(stateRoot, location, async () => {
    const session = fs.session();
    return {
      ...session,
      async changeName(path, destination, ...rest) {
        const result = await session.changeName(path, destination, ...rest);
        const hook = hooks.ticket;
        if (
          hook !== null &&
          /^\.runtime-mutation-.+\.ticket$/u.test(basename(destination ?? ""))
        ) {
          hooks.ticket = null;
          hook(destination);
        }
        return result;
      },
    };
  });
  const actions = createActionStore({
    stateRoot,
    managed: true,
    actionsPath: join("runtime-admission", "actions"),
  });
  const windows = namespace === null;
  let boot = windows ? WINDOWS_BOOT : BOOT;
  const live = new Set([101, 202]);
  const answers = new Map();
  const unavailable = new Set();
  const fresh = new Map();
  const probes = [];
  const reads = [];
  const owner = (pid) => ({
    pid,
    hostname: "fixture-host",
    processIdentity: { bootId: boot, startTicks: String(pid) },
    namespace,
  });
  function store(processId, extra = {}) {
    const runtimeStore = createRuntimeAdmissionStore({
      rootPath: stateRoot,
      ensureRoot: async () => ({ rootPath: stateRoot }),
      async ensureDirectory(path) {
        const storage = await privateStorageFor(path);
        await storage.mkdir(path, { allowExisting: true });
        await storage.inspectDirectory(path);
        return path;
      },
      actions,
      openProjection: openManagedProjection,
      hostName: "fixture-host",
      processId,
      async processIsAlive(pid) {
        probes.push(pid);
        return answers.get(pid)?.shift() ?? live.has(pid);
      },
      async processIdentity(pid) {
        reads.push(pid);
        if (unavailable.has(pid)) return null;
        return fresh.get(pid) ?? owner(pid).processIdentity;
      },
      processNamespace: async () => namespace,
      compareBootEvidence: windows ? compareWindowsBoot : compareLinuxBoot,
      ...extra,
    });
    const bound = (name) =>
      scope.wrap((...args) => runtimeStore[name](...args));
    return {
      admit: bound("admit"),
      activate: bound("activate"),
      release: bound("release"),
    };
  }
  const claimName = /^\.runtime-mutation-/u;
  // A peer claim as another contender publishes it, with its ticket.
  function seedClaim(claimOwner, ticket = null) {
    const token = randomUUID();
    const path = join(admission, `.runtime-mutation-${token}`);
    const record = { schemaVersion: 1, token, ...claimOwner, ticket: null };
    fs.directories.add(admission);
    fs.write(path, `${JSON.stringify(record)}\n`);
    if (ticket !== null)
      fs.write(`${path}.ticket`, `${JSON.stringify({ ...record, ticket })}\n`);
    return path;
  }
  const actionsRoot = join(admission, "actions");
  const receiptPath = (operation, id) =>
    join(actionsRoot, sha256(`runtime-${operation}:${id}`), "action.json");
  return {
    fs,
    hooks,
    live,
    answers,
    unavailable,
    fresh,
    probes,
    reads,
    owner,
    store,
    seedClaim,
    admission,
    withScope: (operation) => scope.wrap(operation)(),
    projectionPath: join(admission, "runtime.json"),
    reservationPath: join(admission, RESERVATION),
    receiptPath,
    projection: () => JSON.parse(fs.text(join(admission, "runtime.json"))),
    receipt: (operation, id) => JSON.parse(fs.text(receiptPath(operation, id))),
    actionCount: () =>
      [...fs.directories].filter((path) => dirname(path) === actionsRoot)
        .length,
    claims: () => fs.names(admission).filter((name) => claimName.test(name)),
    // Every record other than a runtime mutation claim, by path.
    records: () =>
      Object.fromEntries(
        [...fs.files.keys()]
          .filter((path) => !claimName.test(basename(path)))
          .map((path) => [path, fs.text(path)]),
      ),
    // The next Windows boot sequence.
    reboot() {
      boot = "00000001-66bc-0000-0000-000000000008";
    },
  };
}

// Drives the bakery's 10 ms waits with a controlled clock. The mutation
// boundary imports its delay from `node:timers/promises`, so the mocked
// builtin is synced into its ESM binding and restored afterwards.
async function withControlledWaits(t, operation) {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  syncBuiltinESMExports();
  try {
    let settled = false;
    const result = operation().finally(() => {
      settled = true;
    });
    result.catch(() => {});
    while (!settled) {
      await new Promise((resolve) => setImmediate(resolve));
      t.mock.timers.tick(10);
    }
    return await result;
  } finally {
    t.mock.timers.reset();
    syncBuiltinESMExports();
  }
}

test("managed private storage admits, replays and releases a Windows owner", async (t) => {
  const f = ownerStoreFixture();
  const a = f.store(101);
  const input = { id: randomUUID(), runtime: fixtureRuntime("a"), kind: "cli" };
  const admitted = await a.admit(input);
  assert.equal(admitted.status, "admitted");
  const state = f.projection();
  assert.equal(state.revision, 1);
  assert.deepEqual(
    state.users.map((user) => user.owner),
    [f.owner(101)],
  );
  // A same-ID replay returns its receipt without a new revision.
  const text = f.fs.text(f.projectionPath);
  assert.deepEqual(await a.admit(input), admitted);
  assert.equal(f.fs.text(f.projectionPath), text);
  assert.deepEqual(await a.release(input.id), {
    status: "released",
    id: input.id,
  });
  assert.equal(f.projection().revision, 2);
  assert.deepEqual(f.projection().users, []);
  assert.deepEqual(f.claims(), []);
});

test("a live Windows user defers activation until its exit or a previous boot", async (t) => {
  for (const retirement of ["exit", "previous boot"])
    await t.test(retirement, async (t) => {
      const f = ownerStoreFixture();
      await f.store(101).admit({ runtime: fixtureRuntime("a"), kind: "mcp" });
      const b = f.store(202);
      assert.equal(
        (await b.activate({ runtime: fixtureRuntime("b") })).status,
        "deferred",
      );
      assert.deepEqual(f.projection().pending, fixtureRuntime("b"));
      if (retirement === "exit") f.live.delete(101);
      else f.reboot();
      f.probes.length = 0;
      assert.equal(
        (await b.admit({ runtime: fixtureRuntime("b"), kind: "cli" })).status,
        "admitted",
      );
      const state = f.projection();
      assert.deepEqual(state.active, fixtureRuntime("b"));
      assert.equal(state.pending, null);
      assert.deepEqual(
        state.users.map((user) => user.owner),
        [f.owner(202)],
      );
      // A previous boot retires the owner without a PID probe.
      assert.equal(f.probes.includes(101), retirement === "exit");
    });
});

test("Windows runtime claims are removed only on proved exit or replacement", async (t) => {
  await t.test("a dead claimant", async (t) => {
    const f = ownerStoreFixture();
    f.seedClaim(f.owner(303));
    await f.store(202).activate({ runtime: fixtureRuntime("a") });
    assert.deepEqual(f.claims(), []);
  });
  for (const [name, identity] of [
    ["zero start ticks", { bootId: WINDOWS_BOOT, startTicks: "0" }],
    [
      "another boot sequence",
      { bootId: "00000001-66bc-0000-0000-000000000008", startTicks: "303" },
    ],
  ])
    await t.test(`an incompatible fresh identity: ${name}`, async (t) => {
      const f = ownerStoreFixture();
      f.live.add(303);
      f.fresh.set(303, identity);
      const peer = f.seedClaim(f.owner(303), 1);
      const claims = f.claims();
      // While the recheck stays alive, the claim is retained and blocks.
      await assert.rejects(
        withControlledWaits(t, () =>
          f.store(202).activate({ runtime: fixtureRuntime("a") }),
        ),
        { code: "ERR_RUN_MUTATION_BUSY" },
      );
      assert.deepEqual(f.claims(), claims);
      // An exit proved by the recheck removes it by verified cleanup.
      f.answers.set(303, [true, false]);
      await f.store(202).activate({ runtime: fixtureRuntime("a") });
      assert.deepEqual(f.claims(), []);
      assert.equal(f.fs.text(peer), undefined);
    });
});

test("a runtime claim records only a captured owner observation", async () => {
  const f = ownerStoreFixture();
  f.fs.directories.add(f.admission);
  for (const [namespace, identity] of [
    [null, { bootId: WINDOWS_BOOT }],
    [
      null,
      Object.defineProperty(
        { bootId: WINDOWS_BOOT, extra: true },
        "startTicks",
        { value: "101" },
      ),
    ],
    ["pid:[1]", { bootId: BOOT }],
  ]) {
    const mutate = createMutationBoundary({
      hostName: "fixture-host",
      processId: 101,
      processIsAlive: async () => true,
      processIdentity: async () => identity,
      processNamespace: async () => namespace,
      compareBootEvidence:
        namespace === null ? compareWindowsBoot : compareLinuxBoot,
      prefix: ".runtime-mutation-",
    });
    await assert.rejects(
      f.withScope(() =>
        mutate(f.admission, () => assert.fail("Entered the boundary.")),
      ),
      { code: "ERR_RUNTIME_OWNER_UNVERIFIABLE" },
    );
  }
  assert.deepEqual(f.claims(), []);
});

test("a foreign runtime claim refuses in the first scan before any ticket", async (t) => {
  for (const [namespace, foreign] of [
    [null, { ...LINUX_OWNER, pid: 404 }],
    [
      "pid:[1]",
      {
        ...LINUX_OWNER,
        pid: 404,
        hostname: "other-host",
        namespace: "pid:[2]",
      },
    ],
  ])
    await t.test(namespace === null ? "Windows" : "Linux", async (t) => {
      const f = ownerStoreFixture({ namespace });
      await f.store(101).admit({ runtime: fixtureRuntime("a"), kind: "cli" });
      const records = f.records();
      f.seedClaim(f.owner(303));
      const peer = f.seedClaim(foreign);
      const claim = f.fs.text(peer);
      const log = f.fs.log.length;
      await assert.rejects(
        f.store(202).activate({ runtime: fixtureRuntime("b") }),
        { code: "ERR_RUNTIME_OWNER_UNVERIFIABLE" },
      );
      assert.ok(!f.probes.includes(404));
      assert.ok(!f.reads.includes(404));
      assert.ok(
        !f.fs.log
          .slice(log)
          .some((entry) => entry.destination?.endsWith(".ticket")),
      );
      // The stale claim and the contender's own claim are removed.
      assert.deepEqual(f.claims(), [basename(peer)]);
      assert.equal(f.fs.text(peer), claim);
      assert.deepEqual(f.records(), records);
    });
});

test("unverifiable runtime peers block only by their bakery order", async (t) => {
  await t.test("a lower ticket", async (t) => {
    const f = ownerStoreFixture();
    f.live.add(303);
    f.unavailable.add(303);
    f.seedClaim(f.owner(303), 1);
    const claims = f.claims();
    await assert.rejects(
      withControlledWaits(t, () =>
        f.store(202).activate({ runtime: fixtureRuntime("a") }),
      ),
      { code: "ERR_RUN_MUTATION_BUSY" },
    );
    assert.deepEqual(f.claims(), claims);
    assert.equal(f.fs.text(f.projectionPath), undefined);
  });
  await t.test("a higher ticket", async (t) => {
    const f = ownerStoreFixture();
    f.live.add(303);
    f.unavailable.add(303);
    let peer;
    f.hooks.ticket = (path) => {
      peer = f.seedClaim(f.owner(303), JSON.parse(f.fs.text(path)).ticket + 1);
    };
    assert.equal(
      (await f.store(202).activate({ runtime: fixtureRuntime("a") })).status,
      "active",
    );
    assert.ok(f.probes.includes(303));
    assert.deepEqual(f.claims(), [basename(peer), `${basename(peer)}.ticket`]);
  });
});

test("a Windows owner refusal keeps origin recovery and planned intents", async (t) => {
  for (const retry of ["another operation", "the same operation"])
    await t.test(`a published projection, retried by ${retry}`, async (t) => {
      const f = ownerStoreFixture();
      await f.store(101).admit({ runtime: fixtureRuntime("a"), kind: "mcp" });
      const id = randomUUID();
      const interrupted = f.store(202, {
        onBoundary: async () => {
          throw new Error("interrupted publication");
        },
      });
      await assert.rejects(
        interrupted.activate({ id, runtime: fixtureRuntime("b") }),
        { code: "ERR_RUNTIME_RECONCILIATION_REQUIRED" },
      );
      const published = f.fs.text(f.projectionPath);
      assert.equal(f.projection().revision, 2);
      assert.equal(f.receipt("activate", id).status, "intent");
      assert.notEqual(f.fs.text(f.reservationPath), undefined);
      f.unavailable.add(101);
      const actions = f.actionCount();
      await assert.rejects(
        f.store(202).activate({
          id: retry === "the same operation" ? id : randomUUID(),
          runtime: fixtureRuntime("b"),
        }),
        { code: "ERR_RUNTIME_OWNER_UNVERIFIABLE" },
      );
      const receipt = f.receipt("activate", id);
      assert.equal(receipt.status, "completed");
      assert.notEqual(receipt.context.projection, undefined);
      assert.equal(f.fs.text(f.reservationPath), undefined);
      assert.equal(f.fs.text(f.projectionPath), published);
      assert.equal(f.actionCount(), actions);
    });
  await t.test("an unconsumed planned intent", async (t) => {
    const f = ownerStoreFixture();
    await f.store(101).admit({ runtime: fixtureRuntime("a"), kind: "mcp" });
    const id = randomUUID();
    f.fs.fault(at("replace", "runtime.json"), refusal("interrupted"));
    await assert.rejects(
      f.store(202).activate({ id, runtime: fixtureRuntime("b") }),
    );
    const projection = f.fs.text(f.projectionPath);
    const intent = f.fs.text(f.receiptPath("activate", id));
    assert.equal(JSON.parse(intent).context.fromRevision, 1);
    f.unavailable.add(101);
    await assert.rejects(
      f.store(202).activate({ id, runtime: fixtureRuntime("b") }),
      { code: "ERR_RUNTIME_OWNER_UNVERIFIABLE" },
    );
    assert.equal(f.fs.text(f.receiptPath("activate", id)), intent);
    assert.equal(f.fs.text(f.projectionPath), projection);
  });
});

test("Windows prior-actor classification decides a cross-owner retry", async (t) => {
  const f = ownerStoreFixture();
  await f.store(202).activate({ runtime: fixtureRuntime("a") });
  const id = randomUUID();
  const request = { id, runtime: fixtureRuntime("b") };
  // Owner A's planned intent is interrupted before projection publication.
  f.fs.fault(at("replace", "runtime.json"), refusal("interrupted"));
  await assert.rejects(f.store(101).activate(request));
  const intent = f.fs.text(f.receiptPath("activate", id));
  assert.equal(JSON.parse(intent).status, "intent");
  assert.equal(JSON.parse(intent).context.fromRevision, 1);
  const projection = f.fs.text(f.projectionPath);
  const actions = f.actionCount();
  // A is alive with an unavailable identity, so it is unverifiable.
  f.unavailable.add(101);
  await assert.rejects(f.store(202).activate(request), {
    code: "ERR_RUNTIME_OWNER_UNVERIFIABLE",
  });
  assert.equal(f.fs.text(f.receiptPath("activate", id)), intent);
  assert.equal(f.fs.text(f.projectionPath), projection);
  assert.equal(f.actionCount(), actions);
  // A's proved exit lets B recover the same activation.
  f.live.delete(101);
  assert.equal((await f.store(202).activate(request)).status, "active");
  assert.equal(f.projection().revision, 2);
  assert.deepEqual(f.projection().active, fixtureRuntime("b"));
  assert.equal(f.receipt("activate", id).status, "completed");
});

test("a proved Windows owner exit never transfers an admission", async (t) => {
  for (const phase of ["origin", "completed receipt"])
    await t.test(phase, async () => {
      const f = ownerStoreFixture();
      const input = {
        id: randomUUID(),
        runtime: fixtureRuntime("a"),
        kind: "cli",
      };
      if (phase === "origin") {
        const interrupted = f.store(101, {
          onBoundary: async () => {
            throw new Error("interrupted publication");
          },
        });
        await assert.rejects(interrupted.admit(input), {
          code: "ERR_RUNTIME_RECONCILIATION_REQUIRED",
        });
      } else {
        await f.store(101).admit(input);
      }
      f.live.delete(101);
      const records = f.records();
      await assert.rejects(f.store(202).admit(input), (error) => {
        if (phase === "origin") {
          assert.equal(error.code, "ERR_RUNTIME_RECONCILIATION_REQUIRED");
          assert.equal(error.cause.code, "ERR_RUNTIME_OWNER_UNVERIFIABLE");
        } else {
          assert.equal(error.code, "ERR_RUNTIME_OWNER_UNVERIFIABLE");
        }
        return true;
      });
      assert.deepEqual(f.records(), records);
      assert.deepEqual(f.claims(), []);
    });
});

test("releasing another live owner's admission refuses alike for both owner forms", async (t) => {
  const outcomes = [];
  for (const namespace of [null, "pid:[1]"]) {
    const f = ownerStoreFixture({ namespace });
    const id = randomUUID();
    await f.store(101).admit({ id, runtime: fixtureRuntime("a"), kind: "cli" });
    const projection = f.fs.text(f.projectionPath);
    await assert.rejects(f.store(202).release(id), {
      code: "ERR_RUNTIME_OWNER_UNVERIFIABLE",
      message: "Runtime admission belongs to another process.",
    });
    assert.equal(f.fs.text(f.projectionPath), projection);
    const { status, context, result } = f.receipt("release", id);
    assert.deepEqual(context.owner, f.owner(202));
    outcomes.push({ status, context: Object.keys(context), result });
  }
  assert.deepEqual(outcomes[0], outcomes[1]);
});

test(
  "Windows owner facts refuse POSIX runtime transactions before any claim",
  // Windows binds every RunStore to managed private storage.
  { skip: process.platform !== "linux" },
  async (t) => {
    const root = await runtimeFixtureDirectory(t);
    const facts = {
      hostName: WINDOWS_OWNER.hostname,
      processIsAlive: async () => true,
      processIdentity: async () => WINDOWS_OWNER.processIdentity,
    };
    const stateRoot = join(root, "state");
    const store = createRunStore({
      stateRoot,
      processId: WINDOWS_OWNER.pid,
      ...facts,
      runtimeProcessNamespace: async () => null,
      runtimeCompareBootEvidence: compareWindowsBoot,
    });
    await assert.rejects(
      store.admitRuntime({ runtime: runtime("a"), kind: "cli" }),
      { code: "ERR_RUNTIME_OWNER_UNVERIFIABLE" },
    );
    await assert.rejects(lstat(stateRoot), { code: "ENOENT" });
    const mutate = createMutationBoundary({
      processId: WINDOWS_OWNER.pid,
      ...facts,
      processNamespace: async () => null,
      compareBootEvidence: compareWindowsBoot,
    });
    await assert.rejects(
      mutate(root, () => assert.fail("Entered the POSIX boundary.")),
      { code: "ERR_RUNTIME_OWNER_UNVERIFIABLE" },
    );
    assert.deepEqual(await readdir(root), []);
  },
);

const fileState = async (path) => {
  const metadata = await stat(path, { bigint: true });
  return {
    bytes: await readFile(path),
    identity: [metadata.ino, metadata.birthtimeNs].map(String),
  };
};

async function runtimeReceiptFixture(t, native) {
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
  const paired = (directory) =>
    native.pairedFrames(["action.json", RESERVATION], directory);
  return { root, stateRoot, locate, runtime, interrupt, paired };
}

windowsPrivateStateTest(
  "Windows private state settles an interrupted runtime action receipt",
  async (t, native) => {
    const { root, locate, runtime, interrupt, paired } =
      await runtimeReceiptFixture(t, native);
    const verifiedPair = (type, name) => ({
      type,
      name,
      outcome: "verified",
      flush: { outcome: "verified" },
    });

    // An interrupted receipt leaves its successor and its reservation.
    const a = locate(randomUUID());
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
    assert.deepEqual(paired(a.directory), []);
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
        assert.deepEqual(paired(a.directory), [
          verifiedPair("state-flush-file", "action.json"),
          verifiedPair("state-remove", RESERVATION),
        ]);
        await action.holdReceipt(async () => {
          await assert.rejects(unlink(a.record));
          await assert.rejects(rename(source, a.record));
        });
        assert.deepEqual(paired(a.directory).slice(2), [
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
    const beforeAdoption = paired(a.directory).length;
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
    assert.deepEqual(paired(a.directory).slice(beforeAdoption), [
      verifiedPair("state-flush-file", "action.json"),
    ]);
    await assert.rejects(stat(a.reservation), { code: "ENOENT" });
    assert.deepEqual(await fileState(a.record), receipt);

    // A settled record still binds its caller exactly.
    const beforeConflicts = paired(a.directory).length;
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
    assert.equal(paired(a.directory).length, beforeConflicts);
    assert.deepEqual(await fileState(a.record), receipt);
  },
);

windowsPrivateStateTest(
  "Windows private state settles unconfirmed runtime action reservations",
  async (t, native) => {
    const { locate, runtime, interrupt, paired } = await runtimeReceiptFixture(
      t,
      native,
    );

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
    const beforeIntent = paired(b.directory).length;
    const intent = await runtime((actions) =>
      actions.withAction(b.request, (action) => action.record),
    );
    assert.equal(intent.status, "intent");
    assert.deepEqual(intent, JSON.parse(visible.bytes));
    assert.deepEqual(await fileState(b.record), visible);
    assert.equal(paired(b.directory).length, beforeIntent);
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
    const beforeRefusals = paired(c.directory).length;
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
    assert.equal(paired(c.directory).length, beforeRefusals);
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

// Each projection case owns a fresh root and its own revision history.
async function projectionFixture(t, native) {
  const { stateRoot, start } = await privateStateFixture(t, native);
  const admission = join(stateRoot, "runtime-admission");
  const projectionPath = join(admission, "runtime.json");
  const reservationPath = join(admission, RESERVATION);
  const action = (id = randomUUID()) => {
    const directory = join(admission, "actions", runtimeKeyHash(id));
    return {
      id,
      directory,
      record: join(directory, "action.json"),
      reservation: join(directory, RESERVATION),
    };
  };
  const runtime = (operation) => withRuntimeStorage(stateRoot, operation);
  const apply = (id, options) =>
    runtime((_actions, protocol) => protocol.apply(id.id ?? id, options));
  const readRuntime = () => runtime((_actions, protocol) => protocol.read());
  const interrupt = async (mode, id) => {
    const child = start(mode, id);
    const report = await child.next();
    await child.exit;
    assert.notEqual(report.failure, null);
    assert.equal(report.stops, 1);
    assert.equal(report.retired, true);
    return report;
  };
  const revision = async () =>
    JSON.parse(await readFile(projectionPath)).revision;
  const receiptOf = async (target) => JSON.parse(await readFile(target.record));
  // Tracked frames of the projection and the labelled action directories.
  const frames = (actions, options) =>
    native.pairedFrames(
      ["runtime.json", "action.json", RESERVATION],
      Object.fromEntries([
        ["projection", admission],
        ...Object.entries(actions).map(([label, { directory }]) => [
          label,
          directory,
        ]),
      ]),
      options,
    );
  const verified = (type, name, at, flush = { outcome: "verified" }) => ({
    type,
    name,
    at,
    outcome: "verified",
    flush,
  });
  // A sync of the successor its own host reopened after the replacement.
  const reopened = (name, at) => ({
    ...verified("state-flush-file", name, at),
    reopened: true,
  });
  // A verified removal whose exact witness pin was synced and flushed.
  const witnessed = (at, witness) => ({
    ...verified("state-remove", RESERVATION, at),
    witnesses: [witness],
  });
  // Each expected entry matches, in order, a later entry with its fields.
  const subsequence = (actual, expected) => {
    let index = 0;
    for (const entry of actual)
      if (
        index < expected.length &&
        Object.entries(expected[index]).every(([key, value]) =>
          isDeepStrictEqual(entry[key], value),
        )
      )
        index += 1;
    assert.equal(index, expected.length, JSON.stringify(actual));
  };
  const causes = (error) => {
    const chain = [];
    for (let cause = error.cause; cause; cause = cause.cause) chain.push(cause);
    return chain;
  };
  const blocked = { code: "ERR_RUNTIME_RECONCILIATION_REQUIRED" };
  // Replace a file by an equal-byte substitute, run, then restore it.
  const substituted = async (path, operation) => {
    const original = `${path}.original`;
    await rename(path, original);
    await writeFile(path, await readFile(original));
    try {
      await operation();
    } finally {
      await unlink(path);
      await rename(original, path);
    }
  };
  // Replace a file by an account-private equal-byte substitute with its own
  // identity, run outside private storage, then restore the original by
  // identity. Effect failures come first; restoration is always attempted.
  const republished = async (path, operation) => {
    const original = `${path}.original`;
    const failures = [];
    const attempt = async (step) => {
      try {
        await step();
      } catch (cause) {
        failures.push(cause);
      }
    };
    const absent = (cause) => {
      if (cause?.code !== "ENOENT") throw cause;
    };
    let held;
    let heldIdentity;
    let proof;
    let substituteIdentity;
    let temporary;
    await attempt(async () => {
      held = await fileState(path);
      proof = { size: held.bytes.length, digest: sha256(held.bytes) };
      await runtime(async () => {
        const storage = await privateStorageFor(path);
        heldIdentity = await storage.fileIdentity(path);
        await storage.changeName(path, original, heldIdentity, {
          sourceProof: proof,
        });
        const prepared = await preparePrivatePublication(
          path,
          held.bytes,
          storage,
          { atomicIdentity: true },
        );
        substituteIdentity = prepared.identity;
        temporary = join(dirname(path), prepared.temporary);
        await prepared.publish();
      });
      const substitute = await fileState(path);
      assert.deepEqual(substitute.bytes, held.bytes);
      assert.notDeepEqual(substitute.identity, held.identity);
      await operation(substitute);
    });
    await attempt(() =>
      runtime(async () => {
        const storage = await privateStorageFor(path);
        // Only the recorded substitute is removed; another occupant refuses.
        if (substituteIdentity !== undefined)
          for (const name of [temporary, path])
            await attempt(() =>
              storage
                .changeName(name, undefined, substituteIdentity)
                .catch(absent),
            );
        if (heldIdentity === undefined) return;
        await attempt(async () => {
          const key = storage.identityKey(heldIdentity);
          const holds = async (name) => {
            try {
              return (
                storage.identityKey(await storage.fileIdentity(name)) === key
              );
            } catch (cause) {
              absent(cause);
              return false;
            }
          };
          if (await holds(original))
            await storage.changeName(original, path, heldIdentity, {
              sourceProof: proof,
              atomicIdentity: true,
            });
          else if (!(await holds(path)))
            throw new Error(`The original ${basename(path)} was not found.`);
        });
      }),
    );
    if (held !== undefined)
      await attempt(async () => assert.deepEqual(await fileState(path), held));
    if (failures.length === 1) throw failures[0];
    if (failures.length > 1)
      throw new AggregateError(
        failures,
        `Republishing ${basename(path)} failed.`,
      );
  };
  // Rewrite a receipt in place on its existing file, run, then restore its
  // bytes the same way.
  const rewrite = async (path, bytes) => {
    const handle = await open(path, "r+");
    try {
      await handle.truncate(0);
      await handle.write(bytes, 0, bytes.length, 0);
    } finally {
      await handle.close();
    }
  };
  const edited = async (target, edit, operation) => {
    const bytes = await readFile(target.record);
    const receipt = JSON.parse(bytes);
    edit(receipt);
    await rewrite(target.record, Buffer.from(`${JSON.stringify(receipt)}\n`));
    try {
      await operation();
    } finally {
      await rewrite(target.record, bytes);
    }
  };
  return {
    admission,
    stateRoot,
    projectionPath,
    reservationPath,
    action,
    runtime,
    apply,
    readRuntime,
    interrupt,
    fileState,
    revision,
    receiptOf,
    frames,
    verified,
    reopened,
    witnessed,
    subsequence,
    causes,
    blocked,
    substituted,
    republished,
    edited,
  };
}

windowsPrivateStateTest(
  "Windows startup projection observes replacement and reservations",
  async (t, native) => {
    const { stateRoot } = await privateStateRootFixture(t, native);
    const directory = join(stateRoot, "runtime-admission");
    const target = join(directory, "runtime.json");
    const reservation = join(directory, RESERVATION);
    const location = { path: stateRoot, base: dirname(stateRoot) };
    const observe = (onObservation, previous) =>
      native.withHosts(
        () =>
          observeWindowsRuntimeProjection(
            location,
            { name: RESERVATION, maxBytes: MAX_RESERVATION_BYTES },
            previous,
          ),
        onObservation,
      );
    const publish = (id, beforeRetirement) =>
      withRuntimeStorage(stateRoot, async (_actions, admission) => {
        const storage = await privateStorageFor(stateRoot, { create: true });
        if (beforeRetirement !== undefined) {
          // Pause the real reservation removal before it enters the host.
          // At this point the writer still owns the verified successor pin.
          const changeName = storage.changeName;
          storage.changeName = async (...args) => {
            const [path, destination, , options] = args;
            if (path === reservation && destination === undefined) {
              assert.equal(options.witnesses.length, 1);
              await beforeRetirement();
            }
            return changeName(...args);
          };
        }
        return admission.apply(id);
      });

    await publish(randomUUID());
    const id = randomUUID();
    const replaced = await observe((phase) =>
      phase === "captured" ? publish(id) : undefined,
    );
    assert.equal(replaced.status, "replaced");
    const selected = await observe(undefined, replaced.binding);
    assert.equal(selected.status, "observed");
    assert.equal(JSON.parse(selected.bytes).activeOperation, id);

    async function pending(missFirst) {
      const start = native.requestCount();
      const reached = Promise.withResolvers();
      const resume = Promise.withResolvers();
      let writer;
      function pauseWriter() {
        writer ??= publish(randomUUID(), () => {
          reached.resolve();
          return resume.promise;
        });
        return Promise.race([
          reached.promise,
          writer.then(() =>
            assert.fail("Writer passed reservation retirement."),
          ),
        ]);
      }
      try {
        if (!missFirst) await pauseWriter();
        const outcome = await observe((phase) =>
          missFirst && phase === "before-target" ? pauseWriter() : undefined,
        );
        assert.deepEqual(outcome, { status: "pending" });
        const trace = native.requests(start);
        const isProbe = ({ type, path }) =>
          type === "state-observe" && path === reservation;
        const probes = trace.filter(isProbe);
        assert.deepEqual(
          probes.map(({ outcome }) => outcome),
          missFirst ? ["missing", "verified"] : ["verified"],
        );
        const observer = trace.filter(({ host }) => host === probes[0].host);
        assert.ok(
          !native.effects().some(({ host }) => host === probes[0].host),
        );
        const pin = trace.findLast(
          ({ type, path, access, outcome }) =>
            type === "state-open" &&
            path === target &&
            access === "verify" &&
            outcome === "verified",
        );
        assert.ok(pin?.identity);
        assert.notEqual(pin.host, probes[0].host);
        assert.ok(
          !trace.some(
            ({ type, host, anchor }) =>
              host === pin.host &&
              (type === "close" ||
                (type === "release" && anchor === pin.anchor)),
          ),
        );
        const targetTrace = observer.filter(
          ({ path }) => path?.toLowerCase() === target.toLowerCase(),
        );
        if (missFirst) {
          const [open] = targetTrace;
          assert.equal(open?.type, "state-observe");
          assert.equal(open.outcome, "verified");
          assert.equal(open.identity, pin.identity);
          assert.equal(open.size, pin.size);
          assert.ok(probes[0].id < open.id && open.id < probes[1].id);
          const reads = targetTrace.filter(
            ({ type }) => type === "state-observe-read",
          );
          const size = Number(open.size);
          // A verified reply must already have arrived when the probe is sent.
          const secondProbe = start + trace.indexOf(probes[1]) + 1;
          const eof = reads.pop();
          let offset = 0;
          for (const read of reads) {
            assert.equal(read.anchor, open.anchor);
            assert.equal(read.outcome, "verified");
            assert.equal(read.offset, offset);
            assert.ok(read.bytesRead > 0 && read.bytesRead <= read.count);
            assert.ok(read.repliedAfterRequest < secondProbe);
            offset += read.bytesRead;
          }
          assert.ok(size > 0);
          assert.equal(offset, size);
          assert.equal(eof?.anchor, open.anchor);
          assert.equal(eof.outcome, "verified");
          assert.equal(eof.offset, size);
          assert.equal(eof.count, 1);
          assert.equal(eof.bytesRead, 0);
          assert.ok(eof.repliedAfterRequest < secondProbe);
        } else {
          assert.deepEqual(targetTrace, []);
        }
      } finally {
        resume.resolve();
        await writer;
      }
    }

    await pending(false);
    await pending(true);

    // Rebind the name while leaving the first file linked under another name.
    // A readable successor alone cannot certify this as a retired predecessor.
    const start = native.requestCount();
    await assert.rejects(
      observe((phase) =>
        phase === "captured"
          ? withRuntimeStorage(stateRoot, async () => {
              const storage = await privateStorageFor(target);
              const prior = await storage.fileIdentity(target);
              const bytes = await readFile(target);
              await storage.changeName(
                target,
                join(directory, "prior"),
                prior,
                { sourceProof: { size: bytes.length, digest: sha256(bytes) } },
              );
              const next = await preparePrivatePublication(
                target,
                "other\n",
                storage,
              );
              await next.publish();
            })
          : undefined,
      ),
      (error) =>
        error.code === "ERR_UNSAFE_STATE_FILE" &&
        error.cause?.reason === "changed",
    );
    const retired = native
      .requests(start)
      .find(
        ({ type, outcome }) =>
          type === "state-observe-retired" && outcome === "verified",
      );
    assert.equal(retired?.links, "1");
    assert.equal(retired.deletePending, false);
    assert.ok(native.retired());
  },
);

windowsPrivateStateTest(
  "Windows private state settles an interrupted runtime projection",
  async (t, native) => {
    const {
      stateRoot,
      projectionPath,
      reservationPath,
      action,
      apply,
      readRuntime,
      interrupt,
      fileState,
      revision,
      receiptOf,
      frames,
      verified,
      reopened,
      witnessed,
      subsequence,
      blocked,
      substituted,
    } = await projectionFixture(t, native);

    // A's first publication stops at its parent flush.
    const a = action();
    await interrupt("stop-runtime-projection", a.id);
    assert.equal(await revision(), 1);
    const projection = await fileState(projectionPath);
    const reservation = await fileState(reservationPath);
    const intent = await fileState(a.record);
    assert.equal(JSON.parse(intent.bytes).status, "intent");
    const intact = async () => {
      assert.deepEqual(await fileState(projectionPath), projection);
      assert.deepEqual(await fileState(reservationPath), reservation);
      assert.deepEqual(await fileState(a.record), intent);
    };

    // Observation is effect-free and refuses the pending publication.
    let before = frames({ a }).length;
    const effects = native.effects().length;
    await assert.rejects(readRuntime(), blocked);
    await assert.rejects(readRuntimeSelection(stateRoot), blocked);
    assert.equal(frames({ a }).length, before);
    assert.deepEqual(native.effects().slice(effects), []);
    assert.ok(native.retired());
    await intact();

    // An equal-byte substitution blocks another action before any effect.
    const b = action();
    const applyNext = () => apply(b, { name: "b" });
    await substituted(projectionPath, () =>
      assert.rejects(applyNext(), { code: "ERR_UNSAFE_STATE_FILE" }),
    );
    await intact();
    await assert.rejects(stat(b.directory), { code: "ENOENT" });

    // B first completes A's receipt and retires the projection reservation
    // while that receipt is pinned, then publishes from revision 1.
    before = frames({ a, b }).length;
    assert.equal((await applyNext()).status, "active");
    const recovery = frames({ a, b }, { witnesses: true }).slice(before);
    subsequence(recovery, [
      verified("state-flush-file", "runtime.json", "projection"),
      { type: "state-replace", name: "action.json", at: "a" },
      witnessed("a", reopened("action.json", "a")),
      reopened("action.json", "a"),
      witnessed(
        "projection",
        verified("state-flush-file", "runtime.json", "projection"),
      ),
      { type: "state-replace", name: "runtime.json", at: "projection" },
    ]);
    const settled = await receiptOf(a);
    assert.equal(settled.status, "completed");
    assert.equal(settled.context.projection.size, projection.bytes.length);
    const active = await receiptOf(b);
    assert.equal(active.context.fromRevision, 1);
    assert.equal(await revision(), 2);
    await assert.rejects(stat(reservationPath), { code: "ENOENT" });
    const reconciled = await fileState(projectionPath);
    const afterRecovery = native.effects().length;
    assert.deepEqual(
      await readRuntimeSelection(stateRoot),
      fixtureRuntime("b"),
    );
    assert.deepEqual(native.effects().slice(afterRecovery), []);
    assert.deepEqual(await fileState(projectionPath), reconciled);
    assert.ok(native.retired());

    // A's retry returns its receipt without a new revision.
    assert.deepEqual(await apply(a), settled.result);
    assert.equal(await revision(), 2);
  },
);

windowsPrivateStateTest(
  "Windows private state admits and releases a real runtime owner",
  async (t, native) => {
    let captureRetired = true;
    const { root, stateRoot } = await privateStateRootFixture(t, native, {
      beforeRemove() {
        assert.ok(captureRetired, "Installed capture retirement is unproved.");
      },
    });
    const admission = join(stateRoot, "runtime-admission");
    const request = { runtime: fixtureRuntime(), kind: "cli" };
    const effects = native.effects().length;
    await assert.rejects(
      createRunStore({
        stateRoot,
        processIdentity: async () => null,
      }).admitRuntime(request),
      { code: "ERR_RUNTIME_OWNER_UNVERIFIABLE" },
    );
    assert.deepEqual(native.effects().slice(effects), []);
    await assert.rejects(stat(admission), { code: "ENOENT" });

    const projection = async () =>
      JSON.parse(await readFile(join(admission, "runtime.json")));
    const store = createRunStore({ stateRoot });
    const admitted = await store.admitRuntime(request);
    const receiptOf = async (operation) => {
      const keyHash = actionKeyHash(
        `runtime-${operation}:${admitted.id}`,
        `runtime_${operation}`,
      );
      return JSON.parse(
        await readFile(join(admission, "actions", keyHash, "action.json")),
      );
    };

    let released;
    try {
      assert.equal(admitted.status, "admitted");
      const { revision, users } = await projection();
      assert.equal(revision, 1);
      assert.equal(users.length, 1);
      const [user] = users;
      assert.equal(user.id, admitted.id);
      assert.equal(user.owner.pid, process.pid);
      assert.equal(user.owner.namespace, null);
      const identity = await readProcessIdentity(process.pid);
      assert.ok(identity);
      assert.deepEqual(user.owner.processIdentity, identity);
      const receipt = await receiptOf("admit");
      assert.equal(receipt.status, "completed");
      assert.equal(receipt.context.fromRevision, 0);
      assert.deepEqual(receipt.result, admitted);
    } finally {
      if (admitted.status === "admitted")
        released = await store.releaseRuntime(admitted.id);
    }

    assert.deepEqual(released, {
      status: "released",
      id: admitted.id,
    });
    const { revision, users } = await projection();
    assert.equal(revision, 2);
    assert.deepEqual(users, []);
    const receipt = await receiptOf("release");
    assert.equal(receipt.status, "completed");
    assert.equal(receipt.context.fromRevision, 1);
    assert.deepEqual(receipt.result, released);

    // Installed startup rejects a malformed manifest before reading the
    // projection, even when selection would independently refuse its root.
    const payload = join(root, "payload");
    await mkdir(payload);
    await writeFile(join(payload, "release-manifest.json"), "{}\n");
    const payloadRoot = await realpath(payload);
    const sentinel = "relative-state-root";
    const requests = native.requestCount();
    for (const selected of [stateRoot, sentinel]) {
      captureRetired = false;
      await assert.rejects(
        prepareRuntime({
          rootPath: payloadRoot,
          environment: {},
          selectActive: true,
          stateRoot: selected,
        }),
        (error) => {
          captureRetired = error.retirementVerified === true;
          assert.equal(error.code, "ERR_RUNTIME_PAYLOAD");
          assert.equal(error.reason, "manifest");
          assert.equal(error.path, "release-manifest.json");
          return captureRetired;
        },
      );
    }
    await assert.rejects(readRuntimeSelection(sentinel), {
      message: "Runtime locations must be canonical absolute paths.",
    });
    assert.equal(native.requestCount(), requests);
  },
);

windowsPrivateStateTest(
  "Windows private state settles an interrupted runtime projection intent",
  async (t, native) => {
    const {
      reservationPath,
      action,
      apply,
      readRuntime,
      interrupt,
      revision,
      receiptOf,
      frames,
      verified,
    } = await projectionFixture(t, native);
    await apply(action());
    assert.equal(await revision(), 1);

    // G's interrupted planned intent settles before G publishes from it.
    const g = action();
    await interrupt("stop-runtime-intent", g.id);
    assert.equal(JSON.parse(await readFile(g.record)).context.fromRevision, 1);
    await stat(g.reservation);
    await assert.rejects(stat(reservationPath), { code: "ENOENT" });
    assert.equal((await readRuntime()).revision, 1);
    const before = frames({ g }).length;
    await apply(g);
    const own = frames({ g })
      .slice(before)
      .filter(({ at }) => at === "g");
    assert.deepEqual(own.slice(0, 2), [
      verified("state-flush-file", "action.json", "g"),
      verified("state-remove", RESERVATION, "g"),
    ]);
    assert.equal((await receiptOf(g)).context.fromRevision, 1);
    assert.equal(await revision(), 2);
  },
);

windowsPrivateStateTest(
  "Windows private state retires a runtime projection reservation after its receipt",
  async (t, native) => {
    const {
      admission,
      projectionPath,
      reservationPath,
      action,
      apply,
      interrupt,
      fileState,
      revision,
      frames,
      verified,
      causes,
      blocked,
      edited,
    } = await projectionFixture(t, native);
    await apply(action());
    assert.equal(await revision(), 1);

    // E's receipt is completed and its own reservation retired, but the
    // projection reservation remains.
    const e = action();
    await interrupt("stop-runtime-origin", e.id);
    const receipt = await fileState(e.record);
    assert.equal(JSON.parse(receipt.bytes).status, "completed");
    await assert.rejects(stat(e.reservation), { code: "ENOENT" });
    const pending = {
      projection: await fileState(projectionPath),
      reservation: await fileState(reservationPath),
    };
    const unchanged = async () => {
      assert.deepEqual(await fileState(projectionPath), pending.projection);
      assert.deepEqual(await fileState(reservationPath), pending.reservation);
      assert.deepEqual(await fileState(e.record), receipt);
    };
    let before = frames({ e }).filter(({ at }) => at === "e").length;
    await edited(
      e,
      (value) => {
        const digest = value.context.projection.digest;
        value.context.projection.digest = `${digest[0] === "0" ? "1" : "0"}${digest.slice(1)}`;
      },
      async () => {
        await assert.rejects(apply(e), blocked);
        assert.deepEqual(await fileState(projectionPath), pending.projection);
        assert.deepEqual(await fileState(reservationPath), pending.reservation);
      },
    );
    assert.equal(frames({ e }).filter(({ at }) => at === "e").length, before);
    await assert.rejects(stat(e.reservation), { code: "ENOENT" });
    await unchanged();

    // A host lost at the receipt's directory flush keeps its first failure.
    // Dead claims are never replaced, so only the child's new ones count.
    const claims = async (path, prefix) =>
      (await readdir(path)).filter((name) => name.startsWith(prefix));
    const held = {
      projection: await claims(admission, ".runtime-mutation-"),
      action: await claims(e.directory, ".mutation-"),
    };
    const lost = await interrupt("lost-runtime-receipt", e.id);
    assert.equal(lost.failure, "ERR_RUNTIME_RECONCILIATION_REQUIRED");
    assert.ok(lost.causes.some((cause) => cause.reason === "host"));
    for (const [path, prefix, before] of [
      [admission, ".runtime-mutation-", held.projection],
      [e.directory, ".mutation-", held.action],
    ])
      assert.ok(
        (await claims(path, prefix)).some((name) => !before.includes(name)),
      );
    await unchanged();

    // A refused flush after the reservation removal is unconfirmed and
    // never republished.
    native.refuseFlushAfter(
      (entry) =>
        entry.type === "state-remove" &&
        entry.name === RESERVATION &&
        win32.normalize(entry.parent ?? "").toLowerCase() ===
          win32.normalize(admission).toLowerCase(),
    );
    before = frames({ e }).length;
    await assert.rejects(apply(e), (error) => {
      assert.equal(error.code, "ERR_STATE_SYNC_UNCONFIRMED");
      assert.ok(causes(error).some((cause) => cause.reason === "flush"));
      return true;
    });
    assert.deepEqual(frames({ e }).slice(before), [
      verified("state-flush-file", "runtime.json", "projection"),
      verified("state-flush-file", "action.json", "e"),
      verified("state-remove", RESERVATION, "projection", {
        outcome: "flush",
        injected: true,
      }),
    ]);
    await assert.rejects(stat(reservationPath), { code: "ENOENT" });
    assert.deepEqual(await fileState(projectionPath), pending.projection);
    assert.deepEqual(await fileState(e.record), receipt);

    // The retry proves E's exact receipt and returns it.
    before = frames({ e }).filter(({ at }) => at === "e").length;
    assert.deepEqual(await apply(e), JSON.parse(receipt.bytes).result);
    assert.equal(frames({ e }).filter(({ at }) => at === "e").length, before);
    assert.equal(await revision(), 2);
    await assert.rejects(stat(reservationPath), { code: "ENOENT" });
  },
);

windowsPrivateStateTest(
  "Windows private state refuses unproved runtime projections",
  async (t, native) => {
    const {
      projectionPath,
      action,
      apply,
      fileState,
      revision,
      frames,
      blocked,
      republished,
      edited,
    } = await projectionFixture(t, native);

    // After a fully retired publication, the surviving proof refuses an
    // account-private substituted projection and edited receipts.
    const f = action();
    await apply(f);
    assert.equal(await revision(), 1);
    const g = action();
    await republished(projectionPath, async (substitute) => {
      const before = frames({ f, g }).length;
      await assert.rejects(apply(g), blocked);
      assert.deepEqual(await fileState(projectionPath), substitute);
      assert.equal(frames({ f, g }).length, before);
      await assert.rejects(stat(g.directory), { code: "ENOENT" });
    });
    assert.equal(await revision(), 1);
    await edited(
      f,
      (value) => {
        value.result.runtime = fixtureRuntime("b");
      },
      () => assert.rejects(apply(action()), blocked),
    );
    await edited(
      f,
      (value) => {
        value.result.runtime = fixtureRuntime("b");
        value.context.result.runtime = fixtureRuntime("b");
      },
      () => assert.rejects(apply(action()), blocked),
    );
  },
);

windowsPrivateStateTest(
  "Windows private state refuses a runtime projection without its reservation",
  async (t, native) => {
    const {
      projectionPath,
      reservationPath,
      action,
      apply,
      interrupt,
      fileState,
      revision,
      frames,
      blocked,
    } = await projectionFixture(t, native);
    await apply(action());
    assert.equal(await revision(), 1);

    // Without its reservation, C's published projection has no completed
    // receipt: C and every other action are refused after the mutation
    // boundary publishes its claim and ticket, while the action and
    // projection state and the tracked frames stay unchanged.
    const c = action();
    await interrupt("stop-runtime-projection", c.id);
    await unlink(reservationPath);
    const planned = await fileState(c.record);
    const published = await fileState(projectionPath);
    assert.equal(await revision(), 2);
    const d = action();
    const before = frames({ c, d }).length;
    await assert.rejects(apply(c), blocked);
    await assert.rejects(apply(d), blocked);
    assert.deepEqual(await fileState(c.record), planned);
    const recorded = JSON.parse(planned.bytes);
    assert.equal(recorded.status, "intent");
    assert.equal(recorded.context.fromRevision, 1);
    await assert.rejects(stat(c.reservation), { code: "ENOENT" });
    assert.deepEqual(await fileState(projectionPath), published);
    await assert.rejects(stat(d.directory), { code: "ENOENT" });
    assert.equal(frames({ c, d }).length, before);
  },
);
