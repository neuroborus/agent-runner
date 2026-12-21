import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdir, realpath } from "node:fs/promises";
import { hostname, tmpdir } from "node:os";
import { basename, dirname, join, resolve, sep, win32 } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

import {
  processIsAlive,
  readProcessIdentity,
} from "../../src/platform/index.js";
import { actionKeyHash, createActionStore } from "../../src/state/actions.js";
import { createRunStore } from "../../src/state/index.js";
import { configurationRefusalIntentPath } from "../../src/state/journal.js";
import { createMutationBoundary } from "../../src/state/mutation.js";
import {
  bindPrivateStorage,
  privateStorageFor,
} from "../../src/state/private-storage.js";
import {
  createRuntimeAdmissionStore,
  createRuntimeProjectionProtocol,
  openManagedProjection,
} from "../../src/state/runtime-admission.js";

import { removeBoundWindowsFixture } from "../support/windows/query-fixture.js";
import { withPrivateStateHosts } from "./windows-state-host-fixture.js";

export function windowsPrivateStateTest(name, run) {
  test(
    name,
    {
      skip: process.platform !== "win32" || process.arch !== "x64",
      timeout: 240_000,
    },
    (t) => withPrivateStateHosts((native) => run(t, native)),
  );
}

// The owner-free owner every fixture process records. The protocol still
// applies its receipt and projection-established checks.
const FIXTURE_OWNER = Object.freeze({
  pid: 1,
  hostname: "fixture-host",
  processIdentity: null,
  namespace: null,
});

export function fixtureRuntime(name = "a") {
  const rootPath = resolve(sep, "payloads", name);
  return {
    payloadId: name.repeat(64),
    rootPath,
    executablePath: join(rootPath, "bin/agent-run.js"),
    nodePath: resolve(sep, "node", "node.exe"),
    nodeVersion: "v24.1.0",
    nodeIdentity: { dev: "1", ino: "2", size: "3", mtimeNs: "4", ctimeNs: "5" },
  };
}

// Bind the pre-provisioned root through the production scope and hold the
// managed runtime action store and the runtime projection protocol with this
// process's real owner facts. No PID namespace is supplied.
export function withRuntimeStorage(stateRoot, operation) {
  const root = resolve(stateRoot);
  const owner = { hostName: hostname(), processId: process.pid };
  const actions = createActionStore({
    stateRoot: root,
    managed: true,
    actionsPath: join("runtime-admission", "actions"),
    ...owner,
    processIsAlive,
    processIdentity: readProcessIdentity,
  });
  const directory = join(root, "runtime-admission");
  const protocol = createRuntimeProjectionProtocol({
    actions,
    openProjection: openManagedProjection,
    mutate: createMutationBoundary({
      ...owner,
      processIsAlive,
      processIdentity: readProcessIdentity,
      prefix: ".runtime-mutation-",
    }),
  });
  const store = createRuntimeAdmissionStore({
    rootPath: root,
    actions,
    openProjection: openManagedProjection,
  });
  const matching = async (record) => {
    if (!isDeepStrictEqual(record.context.owner, FIXTURE_OWNER))
      throw new Error("Fixture runtime action belongs to another owner.");
  };
  const admission = Object.freeze({
    read: () => store.read(),
    // Activates `name`, optionally arming a stop at a protocol boundary.
    async apply(id, { name = "a", onDecide, onBoundary } = {}) {
      const storage = await privateStorageFor(directory);
      await storage.mkdir(directory, { allowExisting: true });
      await storage.inspectDirectory(directory);
      const selected = fixtureRuntime(name);
      return protocol.apply(
        directory,
        {
          operation: "activate",
          id,
          owner: FIXTURE_OWNER,
          arguments: { id, runtime: selected, kind: null },
        },
        {
          prior: matching,
          validate: matching,
          origin: matching,
          before: async () => {},
          completed: (record) => record.result,
          decide(state) {
            onDecide?.();
            state.active = selected;
            state.activeOperation = id;
            if (state.pendingOperation === id) {
              state.pending = null;
              state.pendingOperation = null;
            }
            return {
              status: "active",
              id,
              runtime: selected,
              restartRequired: false,
            };
          },
          onBoundary: async () => onBoundary?.(),
        },
      );
    },
  });
  return bindPrivateStorage(root, {
    path: stateRoot,
    base: dirname(stateRoot),
  }).wrap(() => operation(actions, admission))();
}

// A runtime activation intent padded above 8 KiB, so its receipt is too.
export function runtimeActionRequest(id, tool = "runtime_activate") {
  return {
    key: `runtime-${tool.slice("runtime_".length)}:${id}`,
    tool,
    arguments: { id, runtime: null, kind: null },
    context: { owner: "fixture", padding: "x".repeat(9_000) },
  };
}

// The managed key of a fixture runtime activation.
export function runtimeKeyHash(id) {
  return createHash("sha256").update(`runtime-activate:${id}`).digest("hex");
}

const NAME_CHANGES = new Set(["state-rename", "state-replace"]);
const RUNTIME_STOPS = {
  "stop-runtime-receipt": (entry) =>
    entry.type === "state-replace" && entry.destination === "action.json",
  "unconfirmed-runtime-intent": (entry) =>
    entry.type === "state-remove" && entry.name === ".record-publication",
  "lost-runtime-reservation": (entry) =>
    entry.type === "state-rename" &&
    entry.destination === ".record-publication",
};
// Projection modes arm their stop at a protocol boundary of the child's own
// activation, or for the named action's held receipt.
const PROJECTION_STOPS = {
  "stop-runtime-projection": () => ({
    before: (entry) =>
      NAME_CHANGES.has(entry.type) && entry.destination === "runtime.json",
  }),
  "stop-runtime-intent": () => ({
    onDecide: (entry) =>
      NAME_CHANGES.has(entry.type) && entry.destination === "action.json",
  }),
  "stop-runtime-origin": () => ({
    onBoundary: (entry) =>
      entry.type === "state-remove" && entry.name === ".record-publication",
  }),
  "lost-runtime-receipt": (id) => ({
    before: (entry) =>
      entry.type === "state-flush-file" &&
      win32.basename(entry.path ?? "") === "action.json" &&
      win32.basename(win32.dirname(entry.path)) === runtimeKeyHash(id),
  }),
};

async function report(native, send, error, details) {
  const causes = [];
  for (let cause = error?.cause; cause; cause = cause.cause)
    causes.push({ code: cause.code, reason: cause.reason });
  // The stopped host's exit is observed asynchronously.
  for (let wait = 0; wait < 100 && !native.retired(); wait += 1)
    await new Promise((resolve) => setTimeout(resolve, 50));
  await send({
    failure: error?.code ?? error?.message ?? null,
    causes,
    stops: native.stops(),
    retired: native.retired(),
    ...details,
  });
}

async function ordinaryChild(native, mode, stateRoot, input, send) {
  const store = createRunStore({ stateRoot });
  const receipt = mode === "stop-ordinary-receipt";
  const keyHash = receipt
    ? actionKeyHash(input.request.key, input.request.tool)
    : actionKeyHash(input.idempotencyKey, "run_pause");
  const directory = win32
    .normalize(join(stateRoot, "ordinary-actions", keyHash))
    .toLowerCase();
  // Both the initial intent and its receipt use witnessed replacements.
  let skipIntent = !receipt;
  const arm = () =>
    native.stopHostAfter((entry) => {
      if (
        entry.type !== "state-replace" ||
        entry.destination !== "action.json" ||
        win32.normalize(entry.parent ?? "").toLowerCase() !== directory
      )
        return false;
      if (!skipIntent) return true;
      skipIntent = false;
      return false;
    });
  if (!receipt) {
    arm();
    const failure = await store.requestOperatorStop(input).then(
      () => null,
      (error) => error,
    );
    const requests = native.requests();
    const journal = requests.find(
      ({ type, path, outcome }) =>
        type === "state-write" &&
        win32.basename(path ?? "") === "events.jsonl" &&
        outcome === "verified",
    );
    const stopped = requests.find(({ outcome }) => outcome === "stopped");
    return report(native, send, failure, {
      journalHost: journal?.host,
      stoppedHost: stopped?.host,
    });
  }

  const action = await store.beginAction(input.request);
  arm();
  const failure = await action.complete(input.result).then(
    () => null,
    (error) => error,
  );
  const releaseFailure = await action.release().then(
    () => null,
    (error) => error.code ?? error.message,
  );
  await report(native, send, failure, { releaseFailure });
}

async function runtimeChild(native, mode, stateRoot, id, send) {
  if (Object.hasOwn(PROJECTION_STOPS, mode)) {
    const { before, onDecide, onBoundary } = PROJECTION_STOPS[mode](id);
    const arm = (matches) => matches && (() => native.stopHostAfter(matches));
    arm(before)?.();
    try {
      await withRuntimeStorage(stateRoot, (_actions, admission) =>
        admission.apply(id, {
          onDecide: arm(onDecide),
          onBoundary: arm(onBoundary),
        }),
      );
      await send({ failure: null });
    } catch (error) {
      await report(native, send, error);
    }
    return;
  }
  // The receipt stop is armed only after the initial intent is published.
  const receipt = mode === "stop-runtime-receipt";
  if (!receipt) native.stopHostAfter(RUNTIME_STOPS[mode]);
  try {
    await withRuntimeStorage(stateRoot, (actions) =>
      actions.withAction(runtimeActionRequest(id), async (action) => {
        if (!receipt) return;
        native.stopHostAfter(RUNTIME_STOPS[mode]);
        await action.complete({ status: "active", id });
      }),
    );
    await send({ failure: null });
  } catch (error) {
    await report(native, send, error);
  }
}

export async function privateStateRootFixture(
  t,
  native,
  { children = [], releaseLease, beforeRemove } = {},
) {
  const parentPath = await realpath(tmpdir());
  const name = `runner-private-state-${randomUUID()}`;
  const root = join(parentPath, name);
  async function bindRoot(create = false) {
    const filesystem = await native.openFilesystem();
    try {
      const parent = await filesystem.openDirectory(parentPath);
      const anchor = await parent.openState(name, "directory", {
        root: true,
        create,
      });
      return await anchor.stat();
    } finally {
      await filesystem.close();
    }
  }

  const stat = await bindRoot(true);
  const stateRoot = join(root, "state");
  t.after(async () => {
    // Preserve the fixture if process retirement cannot be verified.
    let retired = true;
    for (const { child, exit, closed, retirement } of children) {
      if (child.exitCode === null && child.signalCode === null) {
        retired = false;
        child.kill();
      }
      const [code, signal] = await exit;
      await closed;
      retired &&= code === 0 && signal === null && retirement.verified;
    }
    const verifyRetirement = () =>
      assert.ok(
        retired && native.retired(),
        "Private state fixture retained without verified retirement.",
      );
    verifyRetirement();
    try {
      const current = await bindRoot();
      for (const key of ["dev", "ino", "birthtimeNs"])
        assert.equal(
          current[key],
          stat[key],
          "Private state fixture root binding changed.",
        );
      if (releaseLease !== undefined) await native.withHosts(releaseLease);
      verifyRetirement();
      await beforeRemove?.();
      await removeBoundWindowsFixture({ path: root, kind: "directory", stat });
    } catch (cause) {
      throw new Error(
        "Private state fixture cleanup ownership or retirement was unproved.",
        { cause },
      );
    }
  });
  return { root, stateRoot };
}

export function startPrivateStateChild(
  children,
  mode,
  stateRoot,
  runId,
  ...args
) {
  const child = fork(
    fileURLToPath(new URL(import.meta.url)),
    [mode, stateRoot, runId, ...args],
    { stdio: ["ignore", "ignore", "inherit", "ipc"], execArgv: [] },
  );
  const exit = once(child, "exit");
  const retirement = { verified: false };
  const closed = once(child, "close");
  children.push({ child, exit, closed, retirement });
  const messages = [];
  let message = Promise.withResolvers();
  child.on("message", (value) => {
    if (Object.hasOwn(value, "nativeRetirement")) {
      retirement.verified = value.nativeRetirement === true;
      return;
    }
    messages.push(value);
    message.resolve();
  });
  function next() {
    if (messages.length) {
      const value = messages.shift();
      if (!messages.length) message = Promise.withResolvers();
      return value;
    }
    return Promise.race([
      message.promise.then(next),
      exit.then(([code, signal]) => {
        assert.fail(
          `Child exited before reporting its case: ${code ?? signal}`,
        );
      }),
    ]);
  }
  return { child, exit, next };
}

export async function privateStateFixture(
  t,
  native,
  { pipelineState, ...options } = {},
) {
  const children = [];
  let created;
  const { root, stateRoot } = await privateStateRootFixture(t, native, {
    children,
    releaseLease: () => created?.lease.release(),
  });
  const projectPath = join(root, "project");
  const taskPath = join(projectPath, "task");
  await mkdir(taskPath, { recursive: true });
  const input = {
    pipelineId: "plan-authoring",
    pipelineStateVersion: 1,
    ...(pipelineState === undefined ? {} : { pipelineState }),
    projectPath,
    taskPath,
    roles: {
      planner: { backend: "codex", model: null },
      reviewer: { backend: "claude", model: null },
    },
  };
  const store = createRunStore({ stateRoot, ...options });
  created = await store.createRun(input);

  const start = (mode, ...args) =>
    startPrivateStateChild(
      children,
      mode,
      stateRoot,
      created.state.runId,
      ...args,
    );

  return { created, input, root, stateRoot, store, start };
}

async function childMain(native, mode, stateRoot, runId, turnJson) {
  const send = (value) =>
    new Promise((resolve, reject) => {
      process.send(value, (error) => (error ? reject(error) : resolve()));
    });
  const ordinary =
    mode === "stop-ordinary-receipt" || mode === "stop-ordinary-stop";
  if (
    ordinary ||
    Object.hasOwn(RUNTIME_STOPS, mode) ||
    Object.hasOwn(PROJECTION_STOPS, mode)
  ) {
    try {
      if (ordinary)
        return await ordinaryChild(
          native,
          mode,
          stateRoot,
          JSON.parse(turnJson),
          send,
        );
      return await runtimeChild(native, mode, stateRoot, turnJson, send);
    } finally {
      try {
        await send({ nativeRetirement: native.retired() });
      } finally {
        process.disconnect();
      }
    }
  }
  const store = createRunStore({
    stateRoot,
    async onLeasePublicationBoundary({ phase, filePath }) {
      if (
        mode === "abandon-publication" &&
        phase === "published" &&
        basename(filePath) === ".lease"
      )
        throw new Error("Interrupted after lease publication.");
      if (phase !== "reserved") return;
      if (mode === "hold") {
        const resume = once(process, "message");
        await send({ phase });
        await resume;
      }
    },
  });
  const victim =
    mode === "interrupt-registration"
      ? "state.json"
      : mode === "interrupt-configuration"
        ? basename(configurationRefusalIntentPath("."))
        : mode === "fail-lease"
          ? ".lease"
          : null;
  if (victim !== null) native.interruptReplacement(victim);
  try {
    if (mode === "observe") {
      const resume = once(process, "message");
      await send({
        observation: await store.inspectRunLeaseOwner(runId, { observe: true }),
      });
      await resume;
    }
    const lease = await store.acquireRunLease(runId);
    if (mode === "interrupt-registration") {
      await store.recordExecutionProcess(lease, process.pid);
      await send({ registered: true });
    } else if (mode === "interrupt-configuration") {
      const activeTurn = JSON.parse(turnJson);
      await store.prepareConfigurationRefusal(lease, activeTurn);
      await send({ prepared: true });
    } else {
      const release = mode === "hold" ? once(process, "message") : null;
      await send({ acquired: true });
      await release;
      if (mode !== "abandon") await lease.release();
    }
  } catch (error) {
    await send(
      victim !== null
        ? {
            failure: error.code ?? error.message,
            interruptions: native.replacementInterruptions(),
          }
        : { failure: error.code ?? error.message },
    );
  } finally {
    try {
      await send({ nativeRetirement: native.retired() });
    } finally {
      process.disconnect();
    }
  }
}

if (process.send && process.argv[1] === fileURLToPath(import.meta.url)) {
  await withPrivateStateHosts((native) =>
    childMain(native, ...process.argv.slice(2)),
  );
}
