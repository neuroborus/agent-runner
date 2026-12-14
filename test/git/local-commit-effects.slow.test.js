import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { utimes, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import test from "node:test";

import {
  createFixture,
  isGitError,
  prepareAndConsume,
  reviewedSnapshot,
  runGit,
} from "./local-commit-fixture.js";

const executeFile = promisify(execFile);

test("rejects incomplete, mismatched and semantic index effects without a commit", async (t) => {
  for (const effect of [
    "incomplete",
    "blob",
    "mode",
    "ignored",
    "assume-unchanged",
    "skip-worktree",
    "intent-to-add",
    "resolve-undo",
  ]) {
    await t.test(effect, async (t) => {
      const fixture = await createFixture(t);
      const expectedSnapshot = await reviewedSnapshot(fixture);
      const { authorization, service } = await prepareAndConsume(
        fixture,
        expectedSnapshot,
      );
      await runGit(
        fixture.repositoryPath,
        fixture.env,
        "add",
        ...(effect === "incomplete" ? ["tracked.txt"] : ["-A"]),
      );
      if (effect === "blob") {
        await writeFile(
          join(fixture.repositoryPath, "tracked.txt"),
          "different\n",
        );
        await runGit(fixture.repositoryPath, fixture.env, "add", "tracked.txt");
        await writeFile(
          join(fixture.repositoryPath, "tracked.txt"),
          "reviewed\n",
        );
      } else if (effect === "mode") {
        await runGit(
          fixture.repositoryPath,
          fixture.env,
          "update-index",
          "--chmod=+x",
          "tracked.txt",
        );
      } else if (effect === "ignored") {
        await writeFile(join(fixture.repositoryPath, "ignored.txt"), "extra\n");
        await runGit(
          fixture.repositoryPath,
          fixture.env,
          "add",
          "-f",
          "ignored.txt",
        );
      } else if (["assume-unchanged", "skip-worktree"].includes(effect)) {
        await runGit(
          fixture.repositoryPath,
          fixture.env,
          "update-index",
          `--${effect}`,
          "tracked.txt",
        );
      } else if (effect === "intent-to-add") {
        await runGit(
          fixture.repositoryPath,
          fixture.env,
          "reset",
          "-q",
          "HEAD",
          "--",
          "untracked.txt",
        );
        await runGit(
          fixture.repositoryPath,
          fixture.env,
          "add",
          "-N",
          "untracked.txt",
        );
      } else if (effect === "resolve-undo") {
        const blob = (
          await runGit(
            fixture.repositoryPath,
            fixture.env,
            "rev-parse",
            "HEAD:tracked.txt",
          )
        ).stdout.trim();
        const updating = executeFile(
          "git",
          ["-C", fixture.repositoryPath, "update-index", "--index-info"],
          {
            env: fixture.env,
          },
        );
        updating.child.stdin.end(
          `0 ${blob}\ttracked.txt\n` +
            [1, 2, 3]
              .map((stage) => `100644 ${blob} ${stage}\ttracked.txt\n`)
              .join(""),
        );
        await updating;
        // Resolve a controlled conflict; Git retains its semantic undo record.
        await runGit(fixture.repositoryPath, fixture.env, "add", "tracked.txt");
      }
      await assert.rejects(
        service.verifyCommit(authorization),
        (error) =>
          isGitError("ERR_COMMIT_CONTRACT_VIOLATED")(error) &&
          error.changes.includes("index"),
      );
    });
  }
});

test("rejects content and control drift after staging without a commit", async (t) => {
  for (const effect of [
    "content",
    "branch",
    "refs",
    "remote-configuration",
    "identity",
  ]) {
    await t.test(effect, async (t) => {
      const fixture = await createFixture(t);
      const expectedSnapshot = await reviewedSnapshot(fixture);
      const { authorization, service } = await prepareAndConsume(
        fixture,
        expectedSnapshot,
      );
      await runGit(fixture.repositoryPath, fixture.env, "add", "-A");
      if (effect === "content") {
        await writeFile(join(fixture.repositoryPath, "tracked.txt"), "drift\n");
      } else if (effect === "branch") {
        await runGit(
          fixture.repositoryPath,
          fixture.env,
          "symbolic-ref",
          "HEAD",
          "refs/heads/other",
        );
        await runGit(
          fixture.repositoryPath,
          fixture.env,
          "update-ref",
          "refs/heads/other",
          expectedSnapshot.head,
        );
      } else if (effect === "refs") {
        await runGit(
          fixture.repositoryPath,
          fixture.env,
          "update-ref",
          "refs/heads/other",
          expectedSnapshot.head,
        );
      } else if (effect === "remote-configuration") {
        await runGit(
          fixture.repositoryPath,
          fixture.env,
          "remote",
          "add",
          "origin",
          "https://example.test/repository.git",
        );
      } else {
        await runGit(
          fixture.repositoryPath,
          fixture.env,
          "config",
          "user.name",
          "Changed User",
        );
      }
      await assert.rejects(
        service.verifyCommit(authorization),
        (error) =>
          isGitError("ERR_COMMIT_CONTRACT_VIOLATED")(error) &&
          error.changes.includes(effect),
      );
    });
  }
});

test("retains converted full staging in original and reconstructed commit verifiers", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, env } = fixture;
  await writeFile(
    join(repositoryPath, ".gitattributes"),
    "converted.txt text eol=crlf\n",
  );
  await writeFile(join(repositoryPath, "converted.txt"), "before\r\n");
  await runGit(repositoryPath, env, "add", "-A");
  await runGit(repositoryPath, env, "commit", "-qm", "configure text fixture");
  await writeFile(join(repositoryPath, "converted.txt"), "after\r\n");
  const baseline = await fixture
    .createService()
    .snapshot({ projectPath: repositoryPath });
  const { authorization, service } = await prepareAndConsume(fixture, baseline);
  await runGit(repositoryPath, env, "add", "-A");
  const staged = await service.snapshot({ projectPath: repositoryPath });
  assert.equal(
    (await runGit(repositoryPath, env, "show", ":converted.txt")).stdout,
    "after\n",
  );
  for (const verifier of [service, fixture.createService()]) {
    await assert.rejects(verifier.verifyCommit(authorization), (error) => {
      assert.equal(error.code, "ERR_COMMIT_NOT_CREATED");
      assert.deepEqual(error.changes, ["index"]);
      return true;
    });
  }
  assert.deepEqual(
    await service.snapshot({ projectPath: repositoryPath }),
    staged,
  );
  await assert.rejects(
    service.consumeCommit(authorization, {
      consumePendingCommit: async () => assert.fail("must not replay"),
    }),
    { code: "ERR_COMMIT_AUTHORIZATION_CONSUMED" },
  );
});

test("rejects same-size wrong blobs with clean cached stat during consumed verification", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, env } = fixture;
  await writeFile(
    join(repositoryPath, ".gitattributes"),
    "tracked.txt text eol=crlf\n",
  );
  await runGit(repositoryPath, env, "add", "-A");
  await runGit(repositoryPath, env, "commit", "-qm", "configure text fixture");
  await runGit(repositoryPath, env, "config", "core.trustctime", "false");
  await writeFile(join(repositoryPath, "tracked.txt"), "correct\r\n");
  await utimes(join(repositoryPath, "tracked.txt"), 946684800, 946684800);
  const baseline = await fixture
    .createService()
    .snapshot({ projectPath: repositoryPath });
  const { service, authorization } = await prepareAndConsume(fixture, baseline);
  await writeFile(join(repositoryPath, "tracked.txt"), "mistake\r\n");
  await utimes(join(repositoryPath, "tracked.txt"), 946684800, 946684800);
  await runGit(repositoryPath, env, "add", "-A");
  await writeFile(join(repositoryPath, "tracked.txt"), "correct\r\n");
  await utimes(join(repositoryPath, "tracked.txt"), 946684800, 946684800);
  assert.equal(
    (await runGit(repositoryPath, env, "diff", "--name-only")).stdout,
    "",
  );
  for (const verifier of [service, fixture.createService()])
    await assert.rejects(verifier.verifyCommit(authorization), {
      code: "ERR_COMMIT_CONTRACT_VIOLATED",
    });
});
