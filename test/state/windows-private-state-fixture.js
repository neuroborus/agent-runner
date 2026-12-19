import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdir, realpath } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { createRunStore } from "../../src/state/index.js";
import { configurationRefusalIntentPath } from "../../src/state/journal.js";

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

export async function privateStateFixture(t, native, options) {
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
  const projectPath = join(root, "project");
  const taskPath = join(projectPath, "task");
  const children = [];
  let created;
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
      await native.withHosts(() => created?.lease.release());
      verifyRetirement();
      await removeBoundWindowsFixture({ path: root, kind: "directory", stat });
    } catch (cause) {
      throw new Error(
        "Private state fixture cleanup ownership or retirement was unproved.",
        { cause },
      );
    }
  });
  await mkdir(taskPath, { recursive: true });
  const input = {
    pipelineId: "plan-authoring",
    pipelineStateVersion: 1,
    projectPath,
    taskPath,
    roles: {
      planner: { backend: "codex", model: null },
      reviewer: { backend: "claude", model: null },
    },
  };
  const store = createRunStore({ stateRoot, ...options });
  created = await store.createRun(input);

  function start(mode, ...args) {
    const child = fork(
      fileURLToPath(new URL(import.meta.url)),
      [mode, stateRoot, created.state.runId, ...args],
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

  return { created, input, root, stateRoot, store, start };
}

async function childMain(native, mode, stateRoot, runId, turnJson) {
  const send = (value) =>
    new Promise((resolve, reject) => {
      process.send(value, (error) => (error ? reject(error) : resolve()));
    });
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
