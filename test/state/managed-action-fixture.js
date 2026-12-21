import assert from "node:assert/strict";
import { readdir } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { basename, dirname, join, relative, sep } from "node:path";

import { createActionStore } from "../../src/state/actions.js";
import {
  bindPrivateStorage,
  privateStorageFor,
} from "../../src/state/private-storage.js";
import { publishReserved } from "../../src/state/reserved-publication.js";
import { runtimeFixtureDirectory } from "../support/runtime.js";
import { createStubFilesystem } from "./private-storage-stub.js";

export const RESERVATION = ".record-publication";

export const refusal = (message, code = "ERR_UNSAFE_STATE_FILE") =>
  Object.assign(new Error(message), { code });
export const named = (entry) => basename(entry.destination ?? entry.path);
export const at = (op, name) => (entry) =>
  entry.op === op && named(entry) === name;
export const pinOf = (op, name) => (entry) =>
  at(op, name)(entry) && entry.witness;

// Drives the bakery's 10 ms waits with a controlled clock. The mutation
// boundary imports its delay from `node:timers/promises`, so the mocked
// builtin is synced into its ESM binding and restored afterwards.
export async function withControlledWaits(t, operation) {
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

export function assertObservationalStorageTrace(log) {
  const reads = new Set([
    "open-driver",
    "close-driver",
    "inspect",
    "binding",
    "open",
    "stat",
    "read",
    "close",
  ]);
  assert.ok(log.length > 0);
  assert.ok(log.every((entry) => reads.has(entry.op) && !entry.create));
}

// The managed store on the stub driver, bound through the production scope
// scopes, with no path on the ordinary filesystem.
export async function managedFixture(
  t,
  { actionsPath = join("runtime-admission", "actions"), ...options } = {},
) {
  const root = await runtimeFixtureDirectory(t);
  const stateRoot = join(root, "absent", "state");
  const fs = createStubFilesystem(stateRoot);
  const scope = bindPrivateStorage(
    stateRoot,
    { path: stateRoot, base: dirname(stateRoot) },
    async (create) => {
      fs.log.push({ op: "open-driver", path: stateRoot, create });
      if (create) fs.directories.add(stateRoot);
      if (!fs.directories.has(stateRoot))
        throw refusal("State root is absent", "ENOENT");
      return fs.session();
    },
  );
  const createStore = (overrides = {}) =>
    createActionStore({
      stateRoot,
      managed: true,
      actionsPath,
      rebind: scope.rebind,
      prepareRoot: () => privateStorageFor(stateRoot, { create: true }),
      ...options,
      ...overrides,
    });
  const store = createStore();
  const actionsRoot = join(stateRoot, actionsPath);
  return {
    fs,
    stateRoot,
    store,
    createStore,
    run: (operation) => scope.wrap(() => operation(store))(),
    directoryOf: ({ keyHash }) => join(actionsRoot, keyHash),
    // Leave a raw reservation in an action directory, as an interrupted
    // writer would.
    async reserve(
      identity,
      binding,
      record,
      { successor, predecessor, allowOrdinaryTools },
    ) {
      const directory = join(actionsRoot, identity.keyHash);
      let path = stateRoot;
      for (const name of relative(stateRoot, directory).split(sep))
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
          allowOrdinaryTools,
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

export const actionRecord = (identity, overrides = {}) => ({
  schemaVersion: 3,
  ...identity,
  status: "intent",
  context: { owner: "fixture" },
  result: null,
  createdAt: "2026-01-01T00:00:00.000Z",
  updatedAt: "2026-01-01T00:00:00.000Z",
  ...overrides,
});
