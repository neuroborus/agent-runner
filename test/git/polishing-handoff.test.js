import assert from "node:assert/strict";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { GitSafetyError } from "../../src/git/index.js";
import {
  configureHook,
  createFixture,
  handoffOptions,
  hygieneOptions,
  indexBytes,
  prepareChanges,
  recordedService,
  runGit,
} from "./polishing-handoff-fixture.js";

test("stages the complete finalized polishing handoff without committing", async (t) => {
  const fixture = await createFixture(t);
  const baseline = await prepareChanges(fixture);
  const hook = await configureHook(fixture);

  await runGit(fixture.repositoryPath, fixture.env, "add", "tracked.txt");
  assert.equal(await readFile(hook.receiptPath, "utf8"), "invoked\n");
  await runGit(fixture.repositoryPath, fixture.env, "reset", "-q");
  await rm(hook.receiptPath);
  assert.deepEqual(
    await fixture.service.snapshot({ projectPath: fixture.repositoryPath }),
    baseline,
  );

  const staged = await fixture.service.stagePolishingHandoff(
    handoffOptions(baseline),
  );

  assert.equal(staged.head, baseline.head);
  assert.equal(staged.branch, baseline.branch);
  assert.equal(staged.refsFingerprint, baseline.refsFingerprint);
  assert.equal(
    staged.remoteConfigurationFingerprint,
    baseline.remoteConfigurationFingerprint,
  );
  assert.equal(staged.identityFingerprint, baseline.identityFingerprint);
  assert.equal(staged.contentFingerprint, baseline.contentFingerprint);
  assert.notEqual(staged.indexFingerprint, baseline.indexFingerprint);
  assert.deepEqual(
    (
      await runGit(
        fixture.repositoryPath,
        fixture.env,
        "diff",
        "--cached",
        "--name-status",
      )
    ).stdout
      .trim()
      .split("\n"),
    ["A\tadded.txt", "D\tdeleted.txt", "M\ttracked.txt"],
  );
  assert.equal(
    (await runGit(fixture.repositoryPath, fixture.env, "diff", "--name-only"))
      .stdout,
    "",
  );
  assert.equal(
    (
      await runGit(
        fixture.repositoryPath,
        fixture.env,
        "ls-files",
        "--others",
        "--exclude-standard",
      )
    ).stdout,
    "",
  );
  assert.equal(
    (
      await runGit(
        fixture.repositoryPath,
        fixture.env,
        "rev-list",
        "--count",
        "HEAD",
      )
    ).stdout.trim(),
    "1",
  );
  await hook.assertUnchanged();
});

test("inspects an untouched polishing handoff without staging it", async (t) => {
  const fixture = await createFixture(t);
  const baseline = await prepareChanges(fixture);
  const hook = await configureHook(fixture);
  const recorded = await recordedService(fixture);

  const inspected = await recorded.service.inspectPolishingHandoff(
    handoffOptions(baseline),
  );

  assert.equal(inspected.status, "untouched");
  assert.deepEqual(inspected.snapshot, baseline);
  assert.equal(
    (
      await runGit(
        fixture.repositoryPath,
        fixture.env,
        "diff",
        "--cached",
        "--name-only",
      )
    ).stdout,
    "",
  );
  await recorded.assertNoStaging();
  await hook.assertUnchanged();
});

test("refuses an empty saved handoff before native staging", async (t) => {
  const fixture = await createFixture(t);
  const hook = await configureHook(fixture);
  const baseline = await fixture.service.snapshot({
    projectPath: fixture.repositoryPath,
  });

  const original = await indexBytes(fixture);
  const recorded = await recordedService(fixture);
  await assert.rejects(
    recorded.service.stagePolishingHandoff(handoffOptions(baseline)),
    (error) =>
      error instanceof GitSafetyError &&
      error.code === "ERR_POLISHING_HANDOFF_EFFECT_UNCERTAIN",
  );

  assert.deepEqual(
    await fixture.service.snapshot({ projectPath: fixture.repositoryPath }),
    baseline,
  );
  await recorded.assertNoStaging();
  assert.deepEqual(await indexBytes(fixture), original);
  await hook.assertUnchanged();
});

test("fails closed on an incomplete index change after HANDOFF persistence", async (t) => {
  const fixture = await createFixture(t);
  const baseline = await prepareChanges(fixture);
  await runGit(fixture.repositoryPath, fixture.env, "add", "tracked.txt");

  await assert.rejects(
    fixture.service.stagePolishingHandoff(handoffOptions(baseline)),
    (error) =>
      error instanceof GitSafetyError &&
      error.code === "ERR_POLISHING_HANDOFF_CONTAMINATED" &&
      error.changes.includes("index"),
  );
  assert.equal(
    (
      await runGit(
        fixture.repositoryPath,
        fixture.env,
        "ls-files",
        "--others",
        "--exclude-standard",
      )
    ).stdout.trim(),
    "added.txt",
  );
});

test("reports new-file whitespace without staging, hashing or hooks", async (t) => {
  const fixture = await createFixture(t);
  await prepareChanges(fixture);
  await writeFile(join(fixture.repositoryPath, "new.txt"), "trailing  \n");
  // A bare "-" operand would read stdin rather than this root file.
  await writeFile(join(fixture.repositoryPath, "-"), "trailing  \n");
  const hook = await configureHook(fixture);
  const baseline = await fixture.service.snapshot({
    projectPath: fixture.repositoryPath,
  });
  const recorded = await recordedService(fixture);

  assert.deepEqual(
    await recorded.service.inspectContentHygiene(hygieneOptions(baseline)),
    {
      status: "whitespace",
      tracked: false,
      paths: ["-", "new.txt"],
      omitted: 0,
    },
  );
  assert.deepEqual(
    await fixture.service.snapshot({ projectPath: fixture.repositoryPath }),
    baseline,
  );
  await recorded.assertNoIndexWrites();
  await hook.assertUnchanged();
});

test("excludes only exact allowed paths from tracked hygiene", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath, service } = fixture;
  await mkdir(join(repositoryPath, "dir"));
  await writeFile(join(repositoryPath, "dir", "file.txt"), "base\n");
  await runGit(repositoryPath, env, "add", "-A");
  await runGit(repositoryPath, env, "commit", "-qm", "add nested fixture");
  await writeFile(join(repositoryPath, "dir", "file.txt"), "spaced  \n");
  const inspect = async (allowedPaths) =>
    service.inspectContentHygiene(
      hygieneOptions(
        await service.snapshot({ allowedPaths, projectPath: repositoryPath }),
      ),
    );

  assert.deepEqual(await inspect(["dir"]), {
    status: "whitespace",
    tracked: true,
    paths: [],
    omitted: 0,
  });
  assert.deepEqual(await inspect(["dir/file.txt"]), { status: "clean" });
});

test("keeps excluded descendants of a replaced tracked file out of hygiene", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath, service } = fixture;
  await writeFile(join(repositoryPath, "dir"), "base\n");
  await runGit(repositoryPath, env, "add", "-A");
  await runGit(repositoryPath, env, "commit", "-qm", "add replaced fixture");
  await rm(join(repositoryPath, "dir"));
  await mkdir(join(repositoryPath, "dir"));
  await writeFile(join(repositoryPath, "dir", "allowed.txt"), "allowed  \n");
  await writeFile(join(repositoryPath, "dir", "control.txt"), "control\n");
  await runGit(repositoryPath, env, "add", "-A");
  const inspect = async () =>
    service.inspectContentHygiene(
      hygieneOptions(
        await service.snapshot({
          allowedPaths: ["dir/allowed.txt"],
          projectPath: repositoryPath,
        }),
      ),
    );

  assert.deepEqual(await inspect(), { status: "clean" });
  await writeFile(join(repositoryPath, "dir", "control.txt"), "control  \n");
  assert.deepEqual(await inspect(), {
    status: "whitespace",
    tracked: true,
    paths: [],
    omitted: 0,
  });
});

test("rejects untouched handoff whitespace before any index effect", async (t) => {
  for (const path of ["tracked.txt", "new.txt"]) {
    await t.test(path, async (t) => {
      const fixture = await createFixture(t);
      await writeFile(join(fixture.repositoryPath, path), "trailing   \n");
      const baseline = await fixture.service.snapshot({
        projectPath: fixture.repositoryPath,
      });
      const recorded = await recordedService(fixture);

      if (path === "tracked.txt")
        assert.equal(
          (
            await recorded.service.inspectContentHygiene(
              hygieneOptions(baseline),
            )
          ).tracked,
          true,
        );
      await assert.rejects(
        recorded.service.stagePolishingHandoff(handoffOptions(baseline)),
        { code: "ERR_POLISHING_HANDOFF_UNSTAGED_WHITESPACE" },
      );
      assert.deepEqual(
        await fixture.service.snapshot({
          projectPath: fixture.repositoryPath,
        }),
        baseline,
      );
      await recorded.assertNoIndexWrites();
    });
  }
});
