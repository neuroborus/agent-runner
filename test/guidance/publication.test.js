import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { lstat, mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import test from "node:test";

import {
  assertObservationalStorageTrace,
  at,
  managedFixture,
  refusal,
  RESERVATION,
} from "../support/index.js";
import { externalFixture } from "./support/external.js";
import { fixture } from "./support/index.js";

const hash = (content) => createHash("sha256").update(content).digest("hex");

test("atomic complete replacement requires absence for a null hash and distinguishes empty and unchanged content", async (t) => {
  const f = await fixture(t, { gitWorkspace: false });
  const commonPath = new URL("../../docs/OPERATOR_GUIDE.md", import.meta.url);
  const commonBefore = await readFile(commonPath);
  const created = await f.service.update(f.request(""));
  assert.equal(created.updated, true);
  assert.equal(created.localHash, hash(""));
  assert.equal(await readFile(f.localPath, "utf8"), "");
  await assert.rejects(f.service.update(f.request("Replacement.")), {
    code: "ERR_GUIDANCE_STALE",
  });
  assert.equal(await readFile(f.localPath, "utf8"), "");
  const first = await f.service.update(
    f.request("# First\n\nWhole document.\n", {
      expectedHash: created.localHash,
    }),
  );
  assert.equal(first.updated, true);
  assert.equal(first.localHash, hash("# First\n\nWhole document.\n"));
  const second = await f.service.update(
    f.request("# Second\n\nRewritten.\n", { expectedHash: first.localHash }),
  );
  assert.equal(second.updated, true);
  assert.equal(await readFile(f.localPath, "utf8"), "# Second\n\nRewritten.\n");
  assert.equal((await lstat(f.localPath)).mode & 0o777, 0o600);
  const before = await lstat(f.localPath);
  const unchanged = await f.service.update(
    f.request("# Second\n\nRewritten.\n", { expectedHash: second.localHash }),
  );
  assert.equal(unchanged.updated, false);
  assert.equal((await lstat(f.localPath)).ino, before.ino);
  const empty = await f.service.update(
    f.request("", { expectedHash: second.localHash }),
  );
  assert.equal(empty.localHash, hash(""));
  assert.equal(await readFile(f.localPath, "utf8"), "");
  assert.deepEqual(await readdir(dirname(f.localPath)), ["rules.md"]);
  assert.deepEqual(await readFile(commonPath), commonBefore);
  assert.deepEqual(await readdir(join(f.stateRoot, "runs")), []);
});

test("completed receipt replay preserves later edits, skips configuration reload, and rejects key reuse", async (t) => {
  const f = await fixture(t, { gitWorkspace: false });
  const firstRequest = f.request("Original local lesson.");
  const receipt = await f.service.update(firstRequest);
  await f.service.update(
    f.request("Later local lesson.", { expectedHash: receipt.localHash }),
  );
  const replay = f.createService({
    loadConfiguration: async () => {
      throw new Error("Configuration must not reload.");
    },
  });
  assert.deepEqual(await replay.update(firstRequest), receipt);
  assert.equal(await readFile(f.localPath, "utf8"), "Later local lesson.");
  await assert.rejects(
    f.service.update({ ...firstRequest, localContent: "Different." }),
    { code: "ERR_MCP_IDEMPOTENCY_CONFLICT" },
  );
  const actionFiles = await readdir(join(f.stateRoot, "actions"));
  for (const name of actionFiles) {
    const source = await readFile(
      join(f.stateRoot, "actions", name, "action.json"),
      "utf8",
    );
    assert.doesNotMatch(source, /Original local lesson|Later local lesson/u);
    const record = JSON.parse(source);
    assert.equal(record.status, "completed");
    assert.deepEqual(Object.keys(record.result).sort(), [
      "localHash",
      "localPath",
      "projectPath",
      "updated",
    ]);
    assert.ok(!Object.hasOwn(record.context, "localContent"));
  }
});

test("guidance settles a pending receipt before acquiring a new action", async (t) => {
  const f = await fixture(t, { gitWorkspace: false });
  const actions = await managedFixture(t, {
    actionsPath: "ordinary-actions",
    tools: "ordinary",
  });
  const runStore = {
    ...f.store,
    beginAction: actions.store.begin,
    readAction: actions.store.read,
  };
  const input = f.request("Reviewed guidance.");
  const interrupted = refusal("Receipt acknowledgement interrupted");
  actions.fs.fault(
    (entry) =>
      at("replace", "action.json")(entry) &&
      JSON.parse(actions.fs.text(entry.destination)).status === "completed",
    interrupted,
    { when: "after" },
  );
  await assert.rejects(f.createService({ runStore }).update(input), {
    cause: interrupted,
  });
  const before = await lstat(f.localPath);
  const replay = f.createService({
    runStore: {
      ...runStore,
      beginAction: () =>
        assert.fail("Receipt replay must not begin an action."),
    },
    loadConfiguration: () =>
      assert.fail("Receipt replay must not load configuration."),
  });
  const receipt = await replay.update(input);
  assert.deepEqual(receipt, {
    projectPath: f.projectPath,
    localPath: f.localPath,
    localHash: hash(input.localContent),
    updated: true,
  });
  assert.equal((await lstat(f.localPath)).ino, before.ino);
  assert.equal(await readFile(f.localPath, "utf8"), input.localContent);
});

test("guidance retries an unpublished first intent with an explicit selector", async (t) => {
  const f = await externalFixture(t, { gitWorkspace: false });
  const actions = await managedFixture(t, {
    actionsPath: "ordinary-actions",
    tools: "ordinary",
  });
  const input = f.updateInput("Reviewed external guidance.");
  let publications = 0;
  const service = f.createService({
    runStore: {
      ...f.store,
      beginAction: actions.store.begin,
      readAction: actions.store.read,
    },
    onPublicationBoundary(phase) {
      if (phase === "renamed") publications += 1;
    },
  });
  const interrupted = refusal("First intent publication interrupted");
  actions.fs.fault(at("replace", "action.json"), interrupted);
  await assert.rejects(service.update(input), { cause: interrupted });
  await assert.rejects(lstat(f.externalPath), { code: "ENOENT" });
  await assert.rejects(
    service.update({ ...input, localContent: "Different guidance." }),
    { code: "ERR_MCP_IDEMPOTENCY_CONFLICT" },
  );

  const receipt = await service.update(input);
  assert.deepEqual(receipt, {
    projectPath: f.projectPath,
    localPath: f.externalPath,
    localHash: hash(input.localContent),
    updated: true,
  });
  assert.deepEqual(await service.update(input), receipt);
  assert.equal(await readFile(f.externalPath, "utf8"), input.localContent);
  assert.equal(publications, 1);
});

test("guidance legacy selectors leave pending modern receipts intact", async (t) => {
  const f = await externalFixture(t);
  const actions = await managedFixture(t, {
    actionsPath: "ordinary-actions",
    tools: "ordinary",
  });
  const runStore = {
    ...f.store,
    beginAction: actions.store.begin,
    readAction: actions.store.read,
  };
  const input = f.updateInput("Reviewed external guidance.");
  const subdirectory = join(f.projectPath, "source");
  await mkdir(subdirectory);
  const interrupted = refusal("Receipt acknowledgement interrupted");
  actions.fs.fault(
    (entry) =>
      at("replace", "action.json")(entry) &&
      JSON.parse(actions.fs.text(entry.destination)).status === "completed",
    interrupted,
    { when: "after" },
  );
  await assert.rejects(f.createService({ runStore }).update(input), {
    cause: interrupted,
  });
  const { destination } = actions.fs.log.findLast(at("replace", "action.json"));
  const reservation = join(dirname(destination), RESERVATION);
  const reserved = actions.fs.identity(reservation);
  assert.ok(reserved);
  const receipt = JSON.parse(actions.fs.text(destination)).result;
  let busyLegacyObservation = false;
  const replay = f.createService({
    runStore: {
      ...runStore,
      readAction(identity, options) {
        if (
          busyLegacyObservation &&
          identity.arguments.projectConfigurationPath ===
            input.projectConfigurationPath
        ) {
          busyLegacyObservation = false;
          for (let attempt = 0; attempt < 5; attempt += 1)
            actions.fs.fault(
              at("open", RESERVATION),
              refusal("Name busy", "ERR_STATE_NAME_BUSY"),
            );
        }
        return actions.store.read(identity, options);
      },
      beginAction: () =>
        assert.fail("Receipt replay must not begin an action."),
    },
    loadConfiguration: () =>
      assert.fail("Receipt replay must not reload configuration."),
  });
  const legacySelector = {
    ...input,
    projectPath: subdirectory,
    projectConfigurationPath: "../infrastructure/agent-runner.json",
  };
  const mismatch = { ...legacySelector, localContent: "Different guidance." };
  const from = actions.fs.log.length;
  busyLegacyObservation = true;
  await assert.rejects(replay.update(mismatch), {
    code: "ERR_MCP_ACTION_IN_PROGRESS",
  });
  await assert.rejects(replay.update(mismatch), {
    code: "ERR_MCP_IDEMPOTENCY_CONFLICT",
  });
  await assert.rejects(replay.update(legacySelector), {
    code: "ERR_MCP_ACTION_IN_PROGRESS",
  });
  assertObservationalStorageTrace(actions.fs.log.slice(from));
  assert.equal(actions.fs.identity(reservation), reserved);
  assert.deepEqual(await replay.update(input), receipt);
  assert.equal(actions.fs.identity(reservation), undefined);
  const settledFrom = actions.fs.log.length;
  await assert.rejects(replay.update(legacySelector), {
    code: "ERR_MCP_IDEMPOTENCY_CONFLICT",
  });
  assertObservationalStorageTrace(actions.fs.log.slice(settledFrom));
});

test("updates respect execution ownership and keep their exact intent retryable", async (t) => {
  const f = await fixture(t);
  const lease = await f.store.acquireWorktreeLease(f.projectPath, randomUUID());
  const input = f.request("After execution.");
  try {
    await assert.rejects(f.service.update(input), {
      code: "ERR_WORKTREE_LEASED",
    });
    await assert.rejects(lstat(f.localPath), { code: "ENOENT" });
    assert.equal(
      (await f.service.read({ projectPath: f.projectPath })).localHash,
      null,
    );
  } finally {
    await lease.release();
  }
  assert.equal((await f.service.update(input)).updated, true);
});

test("configuration changes and manual edits at publication reject both writes and unchanged no-ops", async (t) => {
  for (const drift of ["configuration", "content"]) {
    for (const unchanged of [false, true]) {
      const f = await fixture(t, {
        gitWorkspace: false,
        initialContent: "Before.",
      });
      const input = f.request(unchanged ? "Before." : "After.", {
        expectedHash: hash("Before."),
      });
      const service = f.createService({
        async onPublicationBoundary(phase) {
          if (phase !== "before-publish") return;
          if (drift === "configuration")
            f.setConfiguration({ artifactRoot: "CUSTOM_ARTIFACTS" });
          else await writeFile(f.localPath, "Manual edit.");
        },
      });
      await assert.rejects(service.update(input), {
        code:
          drift === "configuration"
            ? "ERR_GUIDANCE_CONFIGURATION_CHANGED"
            : "ERR_GUIDANCE_STALE",
      });
      assert.equal(
        await readFile(f.localPath, "utf8"),
        drift === "configuration" ? "Before." : "Manual edit.",
      );
      await assert.rejects(lstat(join(f.projectPath, "CUSTOM_ARTIFACTS")), {
        code: "ENOENT",
      });
    }
  }
});
