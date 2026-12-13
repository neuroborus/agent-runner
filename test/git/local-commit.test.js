import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { chmod, rename, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import test from "node:test";

import { isolateGitEnvironment } from "../../src/git/index.js";
import {
  commitAll,
  createFixture,
  isGitError,
  prepareAndConsume,
  reviewedSnapshot,
  runGit,
  SUBJECT,
} from "./local-commit-fixture.js";

const executeFile = promisify(execFile);

test("persists, consumes, and verifies one exact local commit", async (t) => {
  const fixture = await createFixture(t);
  const service = fixture.createService();
  const expectedSnapshot = await reviewedSnapshot(fixture);
  const events = [];
  let persisted;
  const authorization = await service.prepareCommit({
    expectedSnapshot,
    subject: SUBJECT,
    persistPendingCommit: async (value) => {
      events.push("persist");
      persisted = JSON.parse(JSON.stringify(value));
    },
  });
  assert.equal(
    (
      await runGit(fixture.repositoryPath, fixture.env, "rev-parse", "HEAD")
    ).stdout.trim(),
    expectedSnapshot.head,
  );
  assert.ok(Object.isFrozen(authorization));
  assert.doesNotMatch(
    JSON.stringify(authorization),
    /Fixture User|fixture@example\.com/u,
  );

  const resumedService = fixture.createService();
  const request = await resumedService.consumeCommit(persisted, {
    consumePendingCommit: async () => events.push("consume"),
  });
  assert.deepEqual(events, ["persist", "consume"]);
  assert.deepEqual(request, {
    authorizationId: authorization.id,
    cwd: fixture.repositoryPath,
    access: "local-commit",
    commit: {
      expectedHead: expectedSnapshot.head,
      message: SUBJECT,
    },
  });
  assert.ok(Object.isFrozen(request.commit));

  await commitAll(fixture);
  const result = await resumedService.verifyCommit(persisted);
  assert.equal(result.subject, SUBJECT);
  assert.match(result.head, /^[a-f0-9]{40,64}$/u);
  assert.notEqual(result.head, expectedSnapshot.head);
  assert.ok(Object.isFrozen(result));
  await assert.rejects(
    resumedService.consumeCommit(persisted, {
      consumePendingCommit: async () => {},
    }),
    isGitError("ERR_COMMIT_AUTHORIZATION_CONSUMED"),
  );
});

test("verifies an authorized commit in detached HEAD state", async (t) => {
  const fixture = await createFixture(t);
  await runGit(
    fixture.repositoryPath,
    fixture.env,
    "checkout",
    "--detach",
    "-q",
  );
  const expectedSnapshot = await reviewedSnapshot(fixture);
  assert.equal(expectedSnapshot.branch, null);
  const { authorization, service } = await prepareAndConsume(
    fixture,
    expectedSnapshot,
  );

  await commitAll(fixture);
  await assert.doesNotReject(service.verifyCommit(authorization));
});

test("rejects repository relocation after the authorized commit", async (t) => {
  const fixture = await createFixture(t);
  const expectedSnapshot = await reviewedSnapshot(fixture);
  const { authorization, service } = await prepareAndConsume(
    fixture,
    expectedSnapshot,
  );
  await commitAll(fixture);
  const relocatedPath = `${fixture.repositoryPath}-relocated`;
  await rename(fixture.repositoryPath, relocatedPath);
  await symlink(relocatedPath, fixture.repositoryPath, "dir");

  await assert.rejects(
    service.verifyCommit(authorization),
    (error) =>
      isGitError("ERR_COMMIT_CONTRACT_VIOLATED")(error) &&
      error.changes.includes("project-path"),
  );
});

test("validates the gate before issuing and consuming authorization", async (t) => {
  const fixture = await createFixture(t);
  const service = fixture.createService();
  const expectedSnapshot = await reviewedSnapshot(fixture);
  let persisted = false;

  await assert.rejects(
    service.prepareCommit({
      expectedSnapshot,
      subject: `${SUBJECT}\n\nbody`,
      persistPendingCommit: async () => {
        persisted = true;
      },
    }),
    isGitError("ERR_INVALID_COMMIT_AUTHORIZATION"),
  );
  await assert.rejects(
    service.prepareCommit({
      expectedSnapshot: {
        ...expectedSnapshot,
        remoteConfigurationFingerprint: "0".repeat(64),
      },
      subject: SUBJECT,
      persistPendingCommit: async () => {
        persisted = true;
      },
    }),
    (error) =>
      isGitError("ERR_COMMIT_GATE_CHANGED")(error) &&
      error.changes.includes("remote-configuration"),
  );
  assert.equal(persisted, false);

  const authorization = await service.prepareCommit({
    expectedSnapshot,
    subject: SUBJECT,
    persistPendingCommit: async () => {},
  });
  await assert.rejects(
    service.verifyCommit(authorization),
    isGitError("ERR_COMMIT_AUTHORIZATION_NOT_CONSUMED"),
  );
  await writeFile(
    join(fixture.repositoryPath, "tracked.txt"),
    "changed again\n",
  );
  let consumed = false;
  await assert.rejects(
    service.consumeCommit(authorization, {
      consumePendingCommit: async () => {
        consumed = true;
      },
    }),
    (error) =>
      isGitError("ERR_COMMIT_GATE_CHANGED")(error) &&
      error.changes.includes("content"),
  );
  assert.equal(consumed, false);

  await writeFile(join(fixture.repositoryPath, "tracked.txt"), "reviewed\n");
  await assert.rejects(
    service.consumeCommit(authorization, {
      arguments: ["commit", "--no-verify"],
      consumePendingCommit: async () => {},
    }),
    isGitError("ERR_INVALID_COMMIT_AUTHORIZATION"),
  );
  await service.consumeCommit(authorization, {
    consumePendingCommit: async () => {},
  });
  await assert.rejects(service.verifyCommit(authorization), (error) => {
    assert.ok(isGitError("ERR_COMMIT_NOT_CREATED")(error));
    assert.deepEqual(error.changes, []);
    return true;
  });
});

test("does not consume authorization when durable consumption fails", async (t) => {
  const fixture = await createFixture(t);
  const expectedSnapshot = await reviewedSnapshot(fixture);
  const service = fixture.createService();
  const authorization = await service.prepareCommit({
    expectedSnapshot,
    subject: SUBJECT,
    persistPendingCommit: async () => {},
  });
  const persistenceError = new Error("state unavailable");
  await assert.rejects(
    service.consumeCommit(authorization, {
      consumePendingCommit: async () => {
        throw persistenceError;
      },
    }),
    (error) => error === persistenceError,
  );
  await assert.doesNotReject(
    service.consumeCommit(authorization, {
      consumePendingCommit: async () => {},
    }),
  );
});

test("retains exact full staging after hygiene or hook refusal without a commit", async (t) => {
  for (const failure of ["hygiene", "hook"]) {
    await t.test(failure, async (t) => {
      const fixture = await createFixture(t);
      const expectedSnapshot = await reviewedSnapshot(
        fixture,
        failure === "hygiene" ? "reviewed  \n" : "reviewed\n",
      );
      if (failure === "hook") {
        await writeFile(
          join(fixture.repositoryPath, ".git", "hooks", "pre-commit"),
          "#!/bin/sh\nexit 1\n",
          { mode: 0o755 },
        );
      }
      const { authorization, service } = await prepareAndConsume(
        fixture,
        expectedSnapshot,
      );
      await runGit(fixture.repositoryPath, fixture.env, "add", "-A");
      await assert.rejects(
        runGit(
          fixture.repositoryPath,
          fixture.env,
          ...(failure === "hygiene"
            ? ["diff", "--cached", "--check"]
            : ["commit", "-qm", SUBJECT]),
        ),
      );
      const staged = await service.snapshot({
        projectPath: fixture.repositoryPath,
      });
      assert.equal(staged.head, expectedSnapshot.head);
      assert.notEqual(
        staged.indexFingerprint,
        expectedSnapshot.indexFingerprint,
      );
      for (const verifier of [service, fixture.createService()]) {
        await assert.rejects(verifier.verifyCommit(authorization), (error) => {
          assert.ok(isGitError("ERR_COMMIT_NOT_CREATED")(error));
          assert.deepEqual(error.changes, ["index"]);
          return true;
        });
      }
      assert.deepEqual(
        await service.snapshot({ projectPath: fixture.repositoryPath }),
        staged,
      );
      await assert.rejects(
        service.consumeCommit(authorization, {
          consumePendingCommit: async () => assert.fail("must not replay"),
        }),
        isGitError("ERR_COMMIT_AUTHORIZATION_CONSUMED"),
      );
    });
  }
});

test("recognizes full staging of deletions, executable files and leaf links", async (t) => {
  const fixture = await createFixture(t);
  await rm(join(fixture.repositoryPath, "tracked.txt"));
  await writeFile(join(fixture.repositoryPath, "script.sh"), "exit 0\n", {
    mode: 0o755,
  });
  await symlink("script.sh", join(fixture.repositoryPath, "link"));
  const expectedSnapshot = await fixture
    .createService()
    .snapshot({ projectPath: fixture.repositoryPath });
  const { authorization, service } = await prepareAndConsume(
    fixture,
    expectedSnapshot,
  );
  await runGit(fixture.repositoryPath, fixture.env, "add", "-A");
  await assert.rejects(
    service.verifyCommit(authorization),
    (error) =>
      isGitError("ERR_COMMIT_NOT_CREATED")(error) &&
      error.changes.includes("index"),
  );
});

test("recognizes full staging with split-index bookkeeping", async (t) => {
  const fixture = await createFixture(t);
  await runGit(
    fixture.repositoryPath,
    fixture.env,
    "config",
    "splitIndex.maxPercentChange",
    "100",
  );
  await runGit(
    fixture.repositoryPath,
    fixture.env,
    "update-index",
    "--split-index",
  );
  const expectedSnapshot = await reviewedSnapshot(fixture);
  const { authorization, service } = await prepareAndConsume(
    fixture,
    expectedSnapshot,
  );
  await runGit(fixture.repositoryPath, fixture.env, "add", "-A");
  await assert.rejects(service.verifyCommit(authorization), (error) => {
    assert.ok(isGitError("ERR_COMMIT_NOT_CREATED")(error));
    assert.deepEqual(error.changes, ["index"]);
    return true;
  });
});

test("rejects an owner-execute mismatch in staging when HEAD is unchanged", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, env } = fixture;
  const path = join(repositoryPath, "tracked.txt");
  await writeFile(path, "reviewed\n");
  await chmod(path, 0o755);
  const snapshot = await fixture.createService().snapshot({
    projectPath: repositoryPath,
  });
  const { authorization, service } = await prepareAndConsume(fixture, snapshot);
  await chmod(path, 0o655);
  await runGit(repositoryPath, env, "add", "tracked.txt");
  await assert.rejects(
    service.verifyCommit(authorization),
    (error) =>
      isGitError("ERR_COMMIT_CONTRACT_VIOLATED")(error) &&
      error.changes.includes("index"),
  );
});

test("rejects commit bodies and co-author trailers case-insensitively", async (t) => {
  const fixture = await createFixture(t);
  const expectedSnapshot = await reviewedSnapshot(fixture);
  const { authorization, service } = await prepareAndConsume(
    fixture,
    expectedSnapshot,
  );
  await commitAll(
    fixture,
    SUBJECT,
    "-m",
    "Unexpected body.",
    "-m",
    "Co-AuThOrEd-By: Agent <agent@example.test>",
  );

  await assert.rejects(
    service.verifyCommit(authorization),
    (error) =>
      isGitError("ERR_COMMIT_CONTRACT_VIOLATED")(error) &&
      error.changes.includes("message") &&
      error.changes.includes("co-author"),
  );
});

test("rejects remote, identity, commit-identity, and unrelated ref changes", async (t) => {
  const fixture = await createFixture(t);
  const expectedSnapshot = await reviewedSnapshot(fixture);
  const { authorization, service } = await prepareAndConsume(
    fixture,
    expectedSnapshot,
  );
  await runGit(
    fixture.repositoryPath,
    fixture.env,
    "remote",
    "add",
    "origin",
    "https://example.test/repository.git",
  );
  await runGit(
    fixture.repositoryPath,
    fixture.env,
    "config",
    "user.name",
    "Changed User",
  );
  await runGit(
    fixture.repositoryPath,
    fixture.env,
    "config",
    "user.email",
    "changed@example.test",
  );
  await commitAll(fixture);
  await runGit(fixture.repositoryPath, fixture.env, "tag", "unexpected-tag");

  await assert.rejects(
    service.verifyCommit(authorization),
    (error) =>
      isGitError("ERR_COMMIT_CONTRACT_VIOLATED")(error) &&
      ["refs", "remote-configuration", "identity", "commit-identity"].every(
        (change) => error.changes.includes(change),
      ),
  );
});

test("rejects commit identity overrides without a configuration change", async (t) => {
  const fixture = await createFixture(t);
  const expectedSnapshot = await reviewedSnapshot(fixture);
  const { authorization, service } = await prepareAndConsume(
    fixture,
    expectedSnapshot,
  );
  await runGit(fixture.repositoryPath, fixture.env, "add", "-A");
  await runGit(
    fixture.repositoryPath,
    fixture.env,
    "-c",
    "user.name=Changed User",
    "-c",
    "user.email=changed@example.test",
    "commit",
    "-qm",
    SUBJECT,
  );

  await assert.rejects(
    service.verifyCommit(authorization),
    (error) =>
      isGitError("ERR_COMMIT_CONTRACT_VIOLATED")(error) &&
      error.changes.includes("commit-identity") &&
      !error.changes.includes("identity"),
  );
});

test("binds commit identity to the isolated executor environment", async (t) => {
  for (const isolated of [true, false]) {
    const fixture = await createFixture(t);
    const ambientEnv = {
      ...fixture.env,
      EMAIL: "ambient@example.test",
      GIT_AUTHOR_EMAIL: "ambient-author@example.test",
      GIT_AUTHOR_NAME: "Ambient Author",
      GIT_COMMITTER_EMAIL: "ambient-committer@example.test",
      GIT_COMMITTER_NAME: "Ambient Committer",
      GIT_CONFIG_COUNT: "1",
      GIT_CONFIG_KEY_0: "user.name",
      GIT_CONFIG_VALUE_0: "Counted User",
    };
    const service = fixture.createService(ambientEnv);
    await writeFile(join(fixture.repositoryPath, "tracked.txt"), "reviewed\n");
    const expectedSnapshot = await service.snapshot({
      projectPath: fixture.repositoryPath,
    });
    const authorization = await service.prepareCommit({
      expectedSnapshot,
      subject: SUBJECT,
      persistPendingCommit: async () => {},
    });
    await service.consumeCommit(authorization, {
      consumePendingCommit: async () => {},
    });
    const commitEnv = isolated ? isolateGitEnvironment(ambientEnv) : ambientEnv;
    await executeFile(
      fixture.gitBinary,
      [
        "-C",
        fixture.repositoryPath,
        "-c",
        "commit.gpgSign=false",
        "commit",
        "-qam",
        SUBJECT,
      ],
      { env: commitEnv },
    );

    if (isolated) {
      await service.verifyCommit(authorization);
      const { stdout } = await runGit(
        fixture.repositoryPath,
        fixture.env,
        "show",
        "--no-patch",
        "--format=%an <%ae>%n%cn <%ce>",
        "HEAD",
      );
      assert.equal(
        stdout,
        "Fixture User <fixture@example.com>\nFixture User <fixture@example.com>\n",
      );
    } else {
      await assert.rejects(
        service.verifyCommit(authorization),
        (error) =>
          isGitError("ERR_COMMIT_CONTRACT_VIOLATED")(error) &&
          error.changes.includes("commit-identity") &&
          !error.changes.includes("identity"),
      );
    }
  }
});

test("rejects amended history with the wrong direct parent", async (t) => {
  const fixture = await createFixture(t);
  const expectedSnapshot = await reviewedSnapshot(fixture);
  const { authorization, service } = await prepareAndConsume(
    fixture,
    expectedSnapshot,
  );
  await runGit(fixture.repositoryPath, fixture.env, "add", "-A");
  await runGit(
    fixture.repositoryPath,
    fixture.env,
    "commit",
    "--amend",
    "-qm",
    SUBJECT,
  );

  await assert.rejects(
    service.verifyCommit(authorization),
    (error) =>
      isGitError("ERR_COMMIT_CONTRACT_VIOLATED")(error) &&
      error.changes.includes("parent"),
  );
});

test("rejects merge commits even when their tree and message match", async (t) => {
  const fixture = await createFixture(t);
  const expectedSnapshot = await reviewedSnapshot(fixture);
  const { authorization, service } = await prepareAndConsume(
    fixture,
    expectedSnapshot,
  );
  await runGit(fixture.repositoryPath, fixture.env, "add", "-A");
  const tree = (
    await runGit(fixture.repositoryPath, fixture.env, "write-tree")
  ).stdout.trim();
  const side = (
    await runGit(
      fixture.repositoryPath,
      fixture.env,
      "commit-tree",
      tree,
      "-p",
      expectedSnapshot.head,
      "-m",
      "chore(test): create side parent",
    )
  ).stdout.trim();
  const merge = (
    await runGit(
      fixture.repositoryPath,
      fixture.env,
      "commit-tree",
      tree,
      "-p",
      expectedSnapshot.head,
      "-p",
      side,
      "-m",
      SUBJECT,
    )
  ).stdout.trim();
  await runGit(
    fixture.repositoryPath,
    fixture.env,
    "update-ref",
    "refs/heads/main",
    merge,
    expectedSnapshot.head,
  );

  await assert.rejects(
    service.verifyCommit(authorization),
    (error) =>
      isGitError("ERR_COMMIT_CONTRACT_VIOLATED")(error) &&
      error.changes.includes("merge") &&
      error.changes.includes("parent"),
  );
});

test("rejects content that differs from the reviewed fingerprint", async (t) => {
  const fixture = await createFixture(t);
  const expectedSnapshot = await reviewedSnapshot(fixture);
  const { authorization, service } = await prepareAndConsume(
    fixture,
    expectedSnapshot,
  );
  await writeFile(join(fixture.repositoryPath, "tracked.txt"), "different\n");
  await commitAll(fixture);

  await assert.rejects(
    service.verifyCommit(authorization),
    (error) =>
      isGitError("ERR_COMMIT_CONTRACT_VIOLATED")(error) &&
      error.changes.includes("content"),
  );
});

test("rejects branch switches and post-commit index changes", async (t) => {
  const fixture = await createFixture(t);
  const expectedSnapshot = await reviewedSnapshot(fixture);
  const { authorization, service } = await prepareAndConsume(
    fixture,
    expectedSnapshot,
  );
  await runGit(fixture.repositoryPath, fixture.env, "switch", "-qc", "other");
  await commitAll(fixture);
  await writeFile(join(fixture.repositoryPath, "leftover.txt"), "leftover\n");
  await runGit(fixture.repositoryPath, fixture.env, "add", "leftover.txt");

  await assert.rejects(
    service.verifyCommit(authorization),
    (error) =>
      isGitError("ERR_COMMIT_CONTRACT_VIOLATED")(error) &&
      ["branch", "refs", "worktree-or-index"].every((change) =>
        error.changes.includes(change),
      ),
  );
});
