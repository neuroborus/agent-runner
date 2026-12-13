import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { lstat, readFile, readdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import test from "node:test";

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
