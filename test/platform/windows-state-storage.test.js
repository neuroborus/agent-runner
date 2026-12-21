import assert from "node:assert/strict";
import test from "node:test";

import { STATE_CHAIN_SLICE } from "../../src/platform/windows/state-filesystem-host.js";
import {
  createPrivateStateStorage,
  withWindowsStateHostSpawn,
} from "../../src/platform/windows/state-storage.js";
import {
  createFakeFilesystemHost,
  line,
  READY,
  startOnEmulatedWindows,
} from "./windows-filesystem-host.js";

const FRAME_LIMIT = 256 * 1024;
const VOLUME = "00000000000000ab";
const EPOCH = 116_444_736_000_000_000n;
const EFFECTS = new Set(["state-parent", "state-root", "state-flush-parents"]);

const observation = (id) => {
  const time = String(EPOCH + BigInt(id));
  return {
    kind: "directory",
    volume: VOLUME,
    fileId: id.toString(16).padStart(32, "0"),
    links: "1",
    size: "0",
    creationTime: time,
    lastWriteTime: time,
    changeTime: time,
    attributes: 16,
  };
};
const chainIdentity = (id) =>
  `${VOLUME}:${id.toString(16).padStart(32, "0")}:${EPOCH + BigInt(id)}`;

// A fake private-state host over named directory identities. `chainReply`
// may replace each identity slice frame, and `refuse` may name a refusal
// for an open.
function stateHost(names, { chainReply, refuse } = {}) {
  const anchors = new Map();
  let nextAnchor = 1;
  let nextId = 1000;
  const fake = createFakeFilesystemHost((request, host) => {
    if (request === null) return host.reply(line(READY));
    const reply = (frame) => host.reply(line({ id: request.id, ...frame }));
    const anchor = (chain) => {
      const id = nextAnchor++;
      anchors.set(id, chain);
      reply({
        type: "anchor",
        anchor: id,
        observation: observation(names.get(chain.at(-1))),
      });
    };
    const refusal = refuse?.(request);
    if (refusal !== undefined)
      return reply({ type: "refused", reason: refusal });
    switch (request.type) {
      case "open": {
        const chain = [`${request.drive}:\\`];
        for (const name of request.components)
          chain.push(`${chain.at(-1).replace(/\\$/u, "")}\\${name}`);
        if (!chain.every((path) => names.has(path)))
          return reply({ type: "refused", reason: "missing" });
        return anchor(chain);
      }
      case "state-parent":
      case "state-root": {
        const chain = anchors.get(request.parent);
        const path = `${chain.at(-1).replace(/\\$/u, "")}\\${request.name}`;
        if (request.create === "yes") {
          if (names.has(path))
            return reply({ type: "refused", reason: "exists" });
          names.set(path, nextId++);
        } else if (!names.has(path))
          return reply({ type: "refused", reason: "missing" });
        return anchor([...chain, path]);
      }
      case "state-chain": {
        const chain = anchors.get(request.anchor);
        const frame = {
          type: "state-chain",
          start: request.start,
          total: chain.length,
          identities: chain
            .slice(request.start, request.start + STATE_CHAIN_SLICE)
            .map((path) => chainIdentity(names.get(path))),
        };
        return reply(chainReply?.(frame) ?? frame);
      }
      case "state-stat":
        return reply({
          type: "stat",
          observation: observation(
            names.get(anchors.get(request.anchor).at(-1)),
          ),
        });
      case "state-flush-parents":
        return reply({ type: "state-verified" });
      case "release":
        return reply({ type: "released" });
      case "close":
        reply({ type: "closed" });
        return host.exit(0);
      default:
        assert.fail(`Unexpected request ${request.type}.`);
    }
  });
  return fake;
}

function openOn(t, fake, storage, create) {
  return withWindowsStateHostSpawn(fake.spawn, () =>
    startOnEmulatedWindows(t, () => storage(create)),
  );
}

const effects = (requests) =>
  requests.filter(
    ({ type, create }) =>
      EFFECTS.has(type) && (type === "state-flush-parents" || create === "yes"),
  );

// Every chain member below the drive root, as directory paths.
function deepNames(depth) {
  const names = new Map([["C:\\", 1]]);
  let path = "C:";
  for (let index = 0; index < depth; index++) {
    path += "\\d";
    names.set(path, index + 2);
  }
  return { names, path };
}

test("Windows private state binds a deep chain across identity slices", async (t) => {
  // An explicit root binds beneath its immediate parent.
  const { names, path } = deepNames(4_000);
  const vector = JSON.stringify(
    [...names.values()].map((id) => chainIdentity(id)),
  );
  assert.ok(Buffer.byteLength(vector) > FRAME_LIMIT);
  const location = { path, base: path.slice(0, path.lastIndexOf("\\")) };
  const storage = createPrivateStateStorage(location);

  const first = stateHost(names);
  const driver = await openOn(t, first, storage, false);
  // The persisted decimal device, inode and birth-time nanosecond values.
  const rootKey = `171:4001:400100`;
  assert.deepEqual(await driver.binding(path), {
    root: rootKey,
    directory: rootKey,
  });
  assert.equal(
    driver.identityKey({ dev: 171n, ino: 4001n, birthtimeNs: 400100n }),
    rootKey,
  );
  await driver.close();
  assert.deepEqual(
    first.requests
      .filter(({ type }) => type === "state-chain")
      .map(({ start }) => start),
    [0, STATE_CHAIN_SLICE],
  );
  assert.deepEqual(effects(first.requests), []);

  // Only the final slice differs: the root was replaced at its path.
  names.set(path, 9_999);
  const replaced = stateHost(names);
  await assert.rejects(openOn(t, replaced, storage, true), {
    code: "ERR_UNSAFE_STATE_ROOT",
  });
  assert.deepEqual(
    replaced.requests
      .filter(({ type }) => type === "state-chain")
      .map(({ start }) => start),
    [0, STATE_CHAIN_SLICE],
  );
  assert.deepEqual(effects(replaced.requests), []);
});

test("Windows private state bounds the identity vector by the path depth", async (t) => {
  const { names, path } = deepNames(STATE_CHAIN_SLICE + 10);
  // A full first slice claims a chain far deeper than the path.
  const fake = stateHost(names, {
    chainReply: (frame) => ({ ...frame, total: 1_000_000 }),
  });
  await assert.rejects(
    openOn(t, fake, createPrivateStateStorage({ path, base: "C:\\d" }), true),
    { code: "ERR_UNSAFE_STATE_ROOT" },
  );
  assert.equal(
    fake.requests.filter(({ type }) => type === "state-chain").length,
    1,
  );
  assert.deepEqual(effects(fake.requests), []);
});

test("Windows private state refuses a delete-pending bound name", async (t) => {
  const { names, path } = deepNames(3);
  const storage = createPrivateStateStorage({ path, base: "C:\\d" });
  await (await openOn(t, stateHost(names), storage, false)).close();
  // The bound root, then an ancestor at the base, is pending deletion.
  for (const pending of [
    ({ type, name }) => type === "state-root" && name === "d",
    ({ type }) => type === "open",
  ]) {
    const fake = stateHost(names, {
      refuse: (request) => (pending(request) ? "retiring" : undefined),
    });
    await assert.rejects(openOn(t, fake, storage, true), {
      code: "ERR_UNSAFE_STATE_ROOT",
    });
    assert.ok(fake.requests.some(pending));
    assert.deepEqual(effects(fake.requests), []);
  }
});

test("Windows private state refuses malformed identity slices", async (t) => {
  const { names, path } = deepNames(2);
  const location = { path, base: "C:\\" };
  const deep = deepNames(STATE_CHAIN_SLICE + 10);
  const deepLocation = { path: deep.path, base: "C:\\d" };
  for (const [chainReply, fixture = { names, location }] of [
    (frame) => ({ ...frame, start: frame.start + 1 }),
    (frame) => ({ ...frame, identities: frame.identities.slice(1) }),
    // A short slice before the last, even with a contiguous continuation.
    (frame) =>
      frame.start === 0
        ? { ...frame, identities: frame.identities.slice(0, 1) }
        : frame,
    (frame) => ({ ...frame, identities: [] }),
    (frame) => ({ ...frame, identities: [...frame.identities, "x"] }),
    (frame) => ({ ...frame, identities: frame.identities.join(",") }),
    (frame) => ({ ...frame, total: frame.total - 1 }),
    (frame) => ({ ...frame, total: String(frame.total) }),
    (frame) => ({
      ...frame,
      identities: frame.identities.map((identity) => identity.toUpperCase()),
    }),
    (frame) => ({
      ...frame,
      identities: [`${VOLUME}:${"0".repeat(32)}:99999999999999999999`],
      total: 1,
    }),
    (frame) => ({ ...frame, observation: null }),
    [
      (frame) =>
        frame.start === 0 ? frame : { ...frame, total: frame.total + 1 },
      { names: deep.names, location: deepLocation },
    ],
  ].map((entry) => (Array.isArray(entry) ? entry : [entry]))) {
    const fake = stateHost(new Map(fixture.names), { chainReply });
    await assert.rejects(
      openOn(t, fake, createPrivateStateStorage(fixture.location), true),
      { code: "ERR_UNSAFE_STATE_ROOT" },
    );
    assert.equal(fake.killed, true);
    assert.deepEqual(effects(fake.requests), []);
  }
});

test("Windows private state prepares parents only below the base", async (t) => {
  await assert.rejects(
    async () => createPrivateStateStorage("C:\\b\\state"),
    TypeError,
  );
  for (const location of [
    // A raw trailing separator, an equal base and a sibling base refuse.
    { path: "C:\\b\\state\\", base: "C:\\b" },
    { path: "C:\\b", base: "C:\\b" },
    { path: "C:\\b\\state", base: "C:\\c" },
    { path: "D:\\b\\state", base: "C:\\b" },
  ]) {
    await assert.rejects(createPrivateStateStorage(location)(true), {
      code: "ERR_UNSAFE_STATE_ROOT",
    });
  }

  // The volume root may be the base; read-only opens never create. An
  // existing parent may survive an unconfirmed flush.
  const names = new Map([
    ["C:\\", 1],
    ["C:\\home", 2],
  ]);
  const storage = createPrivateStateStorage({
    path: "C:\\home\\.local\\state\\agent-runner",
    base: "C:\\",
  });
  const absent = stateHost(names);
  await assert.rejects(openOn(t, absent, storage, false), { code: "ENOENT" });
  assert.deepEqual(effects(absent.requests), []);

  const created = stateHost(names);
  await (await openOn(t, created, storage, true)).close();
  assert.deepEqual(
    effects(created.requests).map(({ type, name }) => [type, name]),
    [
      ["state-flush-parents", undefined],
      ["state-parent", ".local"],
      ["state-parent", "state"],
      ["state-root", "agent-runner"],
    ],
  );
});
