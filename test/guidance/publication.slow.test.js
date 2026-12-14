import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  lstat,
  mkdir,
  readFile,
  readdir,
  rename,
  writeFile,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import test from "node:test";

import { createRunStore } from "../../src/index.js";
import { executeFile, fixture, ROOT_MODULE } from "./support/index.js";

const hash = (content) => createHash("sha256").update(content).digest("hex");

test("two processes cannot publish against the same inspected content", async (t) => {
  const f = await fixture(t, { initialContent: "Before." });
  const childRequest = f.request("Competing process.", {
    expectedHash: hash("Before."),
  });
  const childPath = join(f.root, "publisher.mjs");
  const resultPath = join(f.root, "publisher-result.json");
  await writeFile(
    childPath,
    `import {writeFile} from "node:fs/promises";
import {createGuidanceService,createRunStore,parseRunnerConfiguration} from ${JSON.stringify(ROOT_MODULE)};
const [stateRoot, input, resultPath] = JSON.parse(process.argv[2]);
const service = createGuidanceService({runStore:createRunStore({stateRoot}),loadConfiguration:async()=>parseRunnerConfiguration('{"schemaVersion":1}')});
let result;
try { await service.update(input); result = {published:true}; }
catch (error) { result = {code:error.code}; }
await writeFile(resultPath, JSON.stringify({pid:process.pid,result}));`,
  );
  const service = f.createService({
    async onPublicationBoundary(phase) {
      if (phase !== "prepared") return;
      const environment = { ...process.env };
      // This is an independent publisher, not another Node test-worker process.
      delete environment.NODE_TEST_CONTEXT;
      await executeFile(
        process.execPath,
        [childPath, JSON.stringify([f.stateRoot, childRequest, resultPath])],
        { env: environment },
      );
      // A fixture receipt proves the child ran even when an outer test process
      // consumes nested Node standard output.
      const childResult = JSON.parse(await readFile(resultPath, "utf8"));
      assert.notEqual(childResult.pid, process.pid);
      assert.deepEqual(childResult.result, { code: "ERR_WORKTREE_LEASED" });
    },
  });
  await service.update(
    f.request("Owning process.", { expectedHash: hash("Before.") }),
  );
  await assert.rejects(f.service.update(childRequest), {
    code: "ERR_GUIDANCE_STALE",
  });
  assert.equal(await readFile(f.localPath, "utf8"), "Owning process.");
});

test("every durable publication phase reconciles an interrupted update without a second replacement", async (t) => {
  for (const stopAt of [
    "reserved",
    "writing",
    "prepared",
    "renamed",
    "published",
    "receipted",
  ]) {
    await t.test(stopAt, async (t) => {
      const f = await fixture(t, { initialContent: "Before." });
      const input = f.request("After.", { expectedHash: hash("Before.") });
      const interrupted = f.createService({
        async onPublicationBoundary(phase) {
          if (phase === stopAt)
            throw new Error("Simulated process interruption.");
        },
      });
      await assert.rejects(interrupted.update(input), {
        code: "ERR_GUIDANCE_STORAGE",
      });
      const inodeBeforeRetry = (await lstat(f.localPath)).ino;
      const receipt = await f.createService().update(input);
      assert.equal(receipt.localHash, hash("After."));
      assert.equal(await readFile(f.localPath, "utf8"), "After.");
      if (["renamed", "published", "receipted"].includes(stopAt))
        assert.equal((await lstat(f.localPath)).ino, inodeBeforeRetry);
      assert.deepEqual(await readdir(dirname(f.localPath)), ["rules.md"]);
    });
  }
});

test("legacy integrated publication intents and receipts retain their original destination", async (t) => {
  const f = await fixture(t);
  await mkdir(join(f.projectPath, "LOCAL_ARTIFACTS"));
  await writeFile(
    join(f.projectPath, "LOCAL_ARTIFACTS", "custom.json"),
    '{"schemaVersion":1}',
  );
  const subdirectory = join(f.projectPath, "directory");
  await mkdir(subdirectory);
  const input = f.request("Legacy lesson.", {
    projectConfigurationPath: "LOCAL_ARTIFACTS/custom.json",
  });
  await assert.rejects(
    f
      .createService({
        async onPublicationBoundary(phase) {
          if (phase === "prepared") throw new Error("Interrupted.");
        },
      })
      .update(input),
  );
  const path = join(
    f.stateRoot,
    "actions",
    hash(input.idempotencyKey),
    "action.json",
  );
  const record = JSON.parse(await readFile(path, "utf8"));
  delete record.context.binding;
  await writeFile(path, JSON.stringify(record));
  const retry = { ...input, projectPath: subdirectory };
  const receipt = await f.createService().update(retry);
  assert.equal(receipt.localPath, f.localPath);
  assert.equal(await readFile(f.localPath, "utf8"), "Legacy lesson.");
  f.setConfiguration({ artifactRoot: "CUSTOM_ARTIFACTS" });
  assert.deepEqual(await f.createService().update(retry), receipt);
  await assert.rejects(lstat(join(f.projectPath, "CUSTOM_ARTIFACTS")), {
    code: "ENOENT",
  });
});

test("legacy worktree-relative selectors complete and replay published receipts from Git subdirectories", async (t) => {
  const f = await fixture(t, { initialContent: "Later lesson." });
  const subdirectory = join(f.projectPath, "source");
  await mkdir(subdirectory);
  const input = f.request("Original lesson.", {
    projectPath: subdirectory,
    projectConfigurationPath: "../infrastructure/agent-runner.json",
    expectedHash: hash("Original lesson."),
  });
  const identity = {
    key: input.idempotencyKey,
    tool: "guidance_update",
    arguments: {
      projectPath: f.projectPath,
      projectConfigurationPath: join(
        f.root,
        "infrastructure",
        "agent-runner.json",
      ),
      localContentHash: hash(input.localContent),
      expectedHash: input.expectedHash,
    },
  };
  const receipt = {
    projectPath: f.projectPath,
    localPath: f.localPath,
    localHash: hash(input.localContent),
    updated: false,
  };
  const context = {
    projectPath: f.projectPath,
    localPath: f.localPath,
    configurationHash: hash("Original configuration."),
    phase: "published",
    before: null,
    temporaryName: null,
    temporaryIdentity: null,
    receipt,
  };
  const action = await f.store.beginAction({ ...identity, context });
  await action.release();
  const rejectReload = {
    loadConfiguration() {
      assert.fail(
        "Published legacy actions must retain their receipt without configuration reload.",
      );
    },
  };
  assert.deepEqual(await f.createService(rejectReload).update(input), receipt);
  // Recovery persists the same binding-free completed record as a legacy receipt.
  const record = await f.store.readAction(identity);
  assert.equal(record.status, "completed");
  assert.deepEqual(record.context, context);
  assert.deepEqual(record.result, receipt);
  assert.equal(await readFile(f.localPath, "utf8"), "Later lesson.");
  const reopened = f.createService({
    ...rejectReload,
    runStore: createRunStore({ stateRoot: f.stateRoot }),
  });
  assert.deepEqual(await reopened.update(input), receipt);
  assert.equal(await readFile(f.localPath, "utf8"), "Later lesson.");
});

test("prepared intents reject a later edit and never adopt another writer's identical content", async (t) => {
  const f = await fixture(t, { initialContent: "Before." });
  const input = f.request("Reserved content.", {
    expectedHash: hash("Before."),
  });
  const interrupted = f.createService({
    async onPublicationBoundary(phase) {
      if (phase === "prepared") throw new Error("Interrupted.");
    },
  });
  await assert.rejects(interrupted.update(input));
  await f.service.update(
    f.request(input.localContent, { expectedHash: hash("Before.") }),
  );
  const inode = (await lstat(f.localPath)).ino;
  await assert.rejects(f.service.update(input), {
    code: "ERR_GUIDANCE_STALE",
  });
  assert.equal(await readFile(f.localPath, "utf8"), input.localContent);
  assert.equal((await lstat(f.localPath)).ino, inode);
});

test("a post-rename interruption cannot claim a later same-content replacement", async (t) => {
  const f = await fixture(t, { initialContent: "Before." });
  const input = f.request("Reserved content.", {
    expectedHash: hash("Before."),
  });
  await assert.rejects(
    f
      .createService({
        async onPublicationBoundary(phase) {
          if (phase === "renamed") throw new Error("Interrupted.");
        },
      })
      .update(input),
  );
  const other = join(dirname(f.localPath), "other.tmp");
  await writeFile(other, input.localContent, { mode: 0o600 });
  await rename(other, f.localPath);
  const inode = (await lstat(f.localPath)).ino;
  await assert.rejects(f.service.update(input), {
    code: "ERR_GUIDANCE_RECOVERY",
  });
  assert.equal((await lstat(f.localPath)).ino, inode);
});

test("published intent recovery returns its receipt after a later edit and configuration drift", async (t) => {
  const f = await fixture(t);
  const input = f.request("Published.");
  await assert.rejects(
    f
      .createService({
        async onPublicationBoundary(phase) {
          if (phase === "published") throw new Error("Interrupted.");
        },
      })
      .update(input),
  );
  await f.service.update(
    f.request("Later.", { expectedHash: hash("Published.") }),
  );
  f.setConfiguration({ artifactRoot: "CUSTOM_ARTIFACTS" });
  const receipt = await f.service.update(input);
  assert.equal(receipt.localPath, f.localPath);
  assert.equal(receipt.localHash, hash("Published."));
  assert.equal(await readFile(f.localPath, "utf8"), "Later.");
  await assert.rejects(lstat(join(f.projectPath, "CUSTOM_ARTIFACTS")), {
    code: "ENOENT",
  });
});

test("an interrupted reservation cannot be redirected through new configuration", async (t) => {
  const f = await fixture(t);
  const input = f.request("Pinned.");
  await assert.rejects(
    f
      .createService({
        async onPublicationBoundary(phase) {
          if (phase === "prepared") throw new Error("Interrupted.");
        },
      })
      .update(input),
  );
  f.setConfiguration({ artifactRoot: "CUSTOM_ARTIFACTS" });
  await assert.rejects(f.service.update(input), {
    code: "ERR_GUIDANCE_CONFIGURATION_CHANGED",
  });
  await assert.rejects(lstat(join(f.projectPath, "CUSTOM_ARTIFACTS")), {
    code: "ENOENT",
  });
  await assert.rejects(lstat(f.localPath), { code: "ENOENT" });
});

test("recovery rejects metadata that changes the caller's expected-hash precondition", async (t) => {
  const f = await fixture(t, { initialContent: "Before." });
  const input = f.request("Reserved.", { expectedHash: hash("Before.") });
  await assert.rejects(
    f
      .createService({
        async onPublicationBoundary(phase) {
          if (phase === "prepared") throw new Error("Interrupted.");
        },
      })
      .update(input),
  );
  await f.service.update(
    f.request("Later.", { expectedHash: hash("Before.") }),
  );
  const recordPath = join(
    f.stateRoot,
    "actions",
    hash(input.idempotencyKey),
    "action.json",
  );
  const action = JSON.parse(await readFile(recordPath, "utf8"));
  const stat = await lstat(f.localPath, { bigint: true });
  action.context.before = {
    hash: hash("Later."),
    identity: Object.fromEntries(
      Object.keys(action.context.before.identity).map((key) => [
        key,
        stat[key].toString(),
      ]),
    ),
  };
  await writeFile(recordPath, JSON.stringify(action));
  await assert.rejects(f.service.update(input), {
    code: "ERR_GUIDANCE_RECOVERY",
  });
  assert.equal(await readFile(f.localPath, "utf8"), "Later.");
});
