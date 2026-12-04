import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import filesystem, {
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  stat,
  symlink,
  truncate,
  utimes,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import test from "node:test";

import { createGitService, GitSafetyError } from "../../src/git/index.js";

const executeFile = promisify(execFile);

async function runGit(repositoryPath, env, ...argumentsList) {
  return executeFile("git", ["-C", repositoryPath, ...argumentsList], {
    env,
    encoding: "utf8",
  });
}

async function createFixture(t, { unborn = false } = {}) {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-handoff-"));
  t.after(() => rm(workspace, { force: true, recursive: true }));
  const repositoryPath = join(workspace, "repository");
  const configHome = join(workspace, "config");
  await mkdir(repositoryPath);
  await mkdir(configHome);
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: join(configHome, "global.gitconfig"),
    GIT_CONFIG_NOSYSTEM: "1",
    LC_ALL: "C",
    XDG_CONFIG_HOME: configHome,
  };
  for (const name of Object.keys(env)) {
    if (name === "EMAIL" || name.startsWith("GIT_")) {
      delete env[name];
    }
  }
  env.GIT_CONFIG_GLOBAL = join(configHome, "global.gitconfig");
  env.GIT_CONFIG_NOSYSTEM = "1";
  await runGit(repositoryPath, env, "init", "-q", "-b", "main");
  await runGit(repositoryPath, env, "config", "user.name", "Handoff Test");
  await runGit(
    repositoryPath,
    env,
    "config",
    "user.email",
    "handoff@example.test",
  );
  await runGit(repositoryPath, env, "config", "core.hooksPath", ".hooks");
  await writeFile(join(repositoryPath, ".gitignore"), "ignored.txt\n.hooks/\n");
  await writeFile(join(repositoryPath, "deleted.txt"), "delete me\n");
  await writeFile(join(repositoryPath, "tracked.txt"), "base\n");
  if (!unborn) {
    await runGit(repositoryPath, env, "add", "-A");
    await runGit(repositoryPath, env, "commit", "-qm", "initialize fixture");
  }
  return {
    env,
    repositoryPath,
    service: createGitService({ env }),
    workspace,
  };
}

async function configureHook(fixture) {
  const { env, repositoryPath, service, workspace } = fixture;
  const before = await service.snapshot({ projectPath: repositoryPath });
  const configuration = await readFile(join(repositoryPath, ".git", "config"));
  const receiptPath = join(workspace, "hook-receipt");
  env.HANDOFF_HOOK_RECEIPT = receiptPath;
  await mkdir(join(repositoryPath, ".hooks"));
  await writeFile(
    join(repositoryPath, ".hooks", "post-index-change"),
    '#!/bin/sh\nprintf "%s\\n" invoked >> "$HANDOFF_HOOK_RECEIPT"\n',
    { mode: 0o755 },
  );
  // Recreate the service with the fixture-local receipt binding.
  fixture.service = createGitService({ env });
  assert.deepEqual(
    await fixture.service.snapshot({ projectPath: repositoryPath }),
    before,
  );
  return {
    receiptPath,
    async assertUnchanged() {
      assert.deepEqual(
        await readFile(join(repositoryPath, ".git", "config")),
        configuration,
      );
      await assert.rejects(readFile(receiptPath), { code: "ENOENT" });
    },
  };
}

function shellQuote(value) {
  return "'" + value.replaceAll("'", "'\\''") + "'";
}

function nodeHook(source) {
  return `${shellQuote(process.execPath)} -e ${shellQuote(source)} -- "$@" || exit $?`;
}

async function observeGitCalls(fixture, { before = "", after = "" } = {}) {
  const { workspace, env } = fixture;
  const directory = await mkdtemp(join(workspace, "git-recorder-"));
  const executable = join(directory, "record-git");
  await writeFile(
    executable,
    `#!/bin/sh
has_arg() {
  expected=$1
  shift
  for argument do
    if [ "$argument" = "$expected" ]; then return 0; fi
  done
  return 1
}

run_git() {
  if [ -z "$git_status" ]; then
    git "$@"
    git_status=$?
  fi
}

# Keep arguments together and preserve earlier records when a PID is reused.
record=${shellQuote(join(directory, "call-"))}"$$"
set -C
if ! { true > "$record"; } 2>/dev/null; then
  record=$(mktemp "$record.XXXXXX") || exit 1
fi
set +C
printf '%s\\000' "$@" > "$record" || exit 1
git_status=
${before}
${after}
if [ -n "$git_status" ]; then exit "$git_status"; fi
exec git "$@"
`,
    { mode: 0o755 },
  );

  async function invocations() {
    const records = (await readdir(directory)).filter((name) =>
      name.startsWith("call-"),
    );
    return Promise.all(
      records.map(async (name) =>
        (await readFile(join(directory, name), "utf8"))
          .split("\0")
          .slice(0, -1),
      ),
    );
  }

  return {
    service: createGitService({ env, gitBinary: executable }),
    invocations,
    async addCalls() {
      return (await invocations()).filter(
        (args) => args.includes("add") && args.includes("-A"),
      ).length;
    },
  };
}

async function recordedService(fixture, drift) {
  // An optional drift command runs before each new-file hygiene check.
  const { service, invocations } = await observeGitCalls(fixture, {
    before:
      drift === undefined
        ? ""
        : `if has_arg --no-index "$@"; then ${drift}; fi`,
  });
  const calls = async () => (await invocations()).flat();
  return {
    service,
    async assertNoIndexWrites() {
      const recorded = await calls();
      for (const command of ["add", "update-index", "reset", "hash-object"])
        assert.ok(!recorded.includes(command), command);
    },
    async assertNoHashing() {
      assert.ok(!(await calls()).includes("hash-object"));
    },
    async assertNoStaging() {
      const recorded = await calls();
      assert.ok(recorded.includes("diff"));
      assert.ok(!recorded.includes("add"));
    },
  };
}

async function prepareChanges(fixture) {
  await rm(join(fixture.repositoryPath, "deleted.txt"));
  await writeFile(join(fixture.repositoryPath, "tracked.txt"), "updated\n");
  await writeFile(join(fixture.repositoryPath, "added.txt"), "added\n");
  await writeFile(join(fixture.repositoryPath, "ignored.txt"), "ignored\n");
  return fixture.service.snapshot({ projectPath: fixture.repositoryPath });
}

function handoffOptions(snapshot) {
  return {
    expectedSnapshot: snapshot,
    finalizedFingerprint: snapshot.contentFingerprint,
    reviewedFingerprint: snapshot.contentFingerprint,
  };
}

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

test("accepts an already-complete handoff after runner interruption", async (t) => {
  const fixture = await createFixture(t);
  const baseline = await prepareChanges(fixture);
  const hook = await configureHook(fixture);
  await runGit(fixture.repositoryPath, fixture.env, "add", "-A");
  assert.equal(await readFile(hook.receiptPath, "utf8"), "invoked\n");
  await rm(hook.receiptPath);
  const complete = await fixture.service.snapshot({
    projectPath: fixture.repositoryPath,
  });
  const recorded = await recordedService(fixture);

  const inspected = await recorded.service.inspectPolishingHandoff(
    handoffOptions(baseline),
  );
  assert.equal(inspected.status, "complete");
  const recovered = await recorded.service.stagePolishingHandoff(
    handoffOptions(baseline),
  );

  assert.equal(recovered.contentFingerprint, baseline.contentFingerprint);
  assert.notEqual(recovered.indexFingerprint, baseline.indexFingerprint);
  assert.deepEqual(recovered, complete);
  assert.equal(
    (
      await runGit(fixture.repositoryPath, fixture.env, "rev-parse", "HEAD")
    ).stdout.trim(),
    baseline.head,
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

function hygieneOptions(snapshot) {
  return {
    expectedSnapshot: snapshot,
    contentFingerprint: snapshot.contentFingerprint,
  };
}

async function stagedState(fixture) {
  return (
    await runGit(
      fixture.repositoryPath,
      fixture.env,
      "ls-files",
      "--stage",
      "-z",
    )
  ).stdout;
}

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

test("applies attributes and check-in conversion to new-file operands", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath } = fixture;
  await writeFile(
    join(repositoryPath, ".gitattributes"),
    "generated/** -whitespace\nconverted.txt text eol=crlf\n",
  );
  await mkdir(join(repositoryPath, "generated"));
  await mkdir(join(repositoryPath, "other"));
  await writeFile(join(repositoryPath, "generated", "out.txt"), "spaced  \n");
  await writeFile(join(repositoryPath, "other", "out.txt"), "spaced  \n");
  await writeFile(join(repositoryPath, "converted.txt"), "line\r\n");
  await writeFile(join(repositoryPath, "raw.txt"), "line\r\n");
  const baseline = await fixture.service.snapshot({
    projectPath: repositoryPath,
  });

  assert.deepEqual(
    await fixture.service.inspectContentHygiene(hygieneOptions(baseline)),
    {
      status: "whitespace",
      tracked: false,
      paths: ["other/out.txt", "raw.txt"],
      omitted: 0,
    },
  );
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

test("inspects unborn indexed and untracked content without HEAD or objects", async (t) => {
  const fixture = await createFixture(t, { unborn: true });
  const { env, repositoryPath } = fixture;
  const objects = async () =>
    (
      await readdir(join(repositoryPath, ".git", "objects"), {
        recursive: true,
      })
    ).sort();
  const clean = await fixture.service.snapshot({ projectPath: repositoryPath });
  assert.equal(clean.head, null);
  assert.deepEqual(
    await fixture.service.inspectContentHygiene(hygieneOptions(clean)),
    { status: "clean" },
  );

  await writeFile(join(repositoryPath, "indexed.txt"), "indexed  \n");
  await runGit(repositoryPath, env, "add", "indexed.txt");
  await writeFile(join(repositoryPath, "initial.txt"), "initial  \n");
  const baseline = await fixture.service.snapshot({
    projectPath: repositoryPath,
  });
  const before = await objects();
  const recorded = await recordedService(fixture);

  assert.deepEqual(
    await recorded.service.inspectContentHygiene(hygieneOptions(baseline)),
    {
      status: "whitespace",
      tracked: false,
      paths: ["indexed.txt", "initial.txt"],
      omitted: 0,
    },
  );
  assert.deepEqual(await objects(), before);
  assert.deepEqual(
    await fixture.service.snapshot({ projectPath: repositoryPath }),
    baseline,
  );
  await recorded.assertNoIndexWrites();

  // An indexed path whose parent became a regular file has no content.
  await mkdir(join(repositoryPath, "dir"));
  await writeFile(join(repositoryPath, "dir", "file.txt"), "nested  \n");
  await runGit(repositoryPath, env, "add", "dir/file.txt");
  await rm(join(repositoryPath, "dir"), { recursive: true });
  await writeFile(join(repositoryPath, "dir"), "replaced  \n");
  const replaced = await fixture.service.snapshot({
    projectPath: repositoryPath,
  });
  const beforeReplaced = await objects();
  const replacedRecord = await recordedService(fixture);

  assert.deepEqual(
    await replacedRecord.service.inspectContentHygiene(
      hygieneOptions(replaced),
    ),
    {
      status: "whitespace",
      tracked: false,
      paths: ["dir", "indexed.txt", "initial.txt"],
      omitted: 0,
    },
  );
  assert.deepEqual(await objects(), beforeReplaced);
  await replacedRecord.assertNoIndexWrites();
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

test("rejects staged whitespace errors after the runner effect", async (t) => {
  const fixture = await createFixture(t);
  await writeFile(join(fixture.repositoryPath, "tracked.txt"), "trailing   \n");
  const baseline = await fixture.service.snapshot({
    projectPath: fixture.repositoryPath,
  });
  // Fixture-owned staging stands in for an interrupted Runner effect.
  await runGit(fixture.repositoryPath, fixture.env, "add", "-A");
  const staged = await stagedState(fixture);
  const recorded = await recordedService(fixture);

  for (let attempt = 0; attempt < 2; attempt++) {
    await assert.rejects(
      recorded.service.inspectPolishingHandoff(handoffOptions(baseline)),
      { code: "ERR_POLISHING_HANDOFF_WHITESPACE" },
    );
    await assert.rejects(
      recorded.service.stagePolishingHandoff(handoffOptions(baseline)),
      { code: "ERR_POLISHING_HANDOFF_WHITESPACE" },
    );
  }
  await recorded.assertNoIndexWrites();
  assert.equal(await stagedState(fixture), staged);
  assert.match(
    (
      await runGit(
        fixture.repositoryPath,
        fixture.env,
        "diff",
        "--cached",
        "--name-only",
      )
    ).stdout,
    /^tracked\.txt$/mu,
  );
});

test("keeps drift during hygiene inspection distinct from whitespace", async (t) => {
  for (const [name, drift, change] of [
    [
      "content",
      (path) => `printf drift >> ${shellQuote(join(path, "new.txt"))}`,
      "content",
    ],
    [
      "control",
      (path) => `git -C ${shellQuote(path)} update-ref refs/heads/drift HEAD`,
      "refs",
    ],
  ]) {
    await t.test(name, async (t) => {
      const fixture = await createFixture(t);
      await writeFile(join(fixture.repositoryPath, "new.txt"), "trailing  \n");
      const baseline = await fixture.service.snapshot({
        projectPath: fixture.repositoryPath,
      });
      const staged = await stagedState(fixture);
      const recorded = await recordedService(
        fixture,
        drift(fixture.repositoryPath),
      );
      const contaminated = (error) =>
        error instanceof GitSafetyError &&
        error.code === "ERR_POLISHING_HANDOFF_CONTAMINATED" &&
        error.changes.includes(change);

      await assert.rejects(
        recorded.service.inspectContentHygiene(hygieneOptions(baseline)),
        contaminated,
      );
      if (name === "control") {
        await runGit(
          fixture.repositoryPath,
          fixture.env,
          "update-ref",
          "-d",
          "refs/heads/drift",
        );
        await assert.rejects(
          recorded.service.stagePolishingHandoff(handoffOptions(baseline)),
          contaminated,
        );
        await recorded.assertNoIndexWrites();
        assert.equal(await stagedState(fixture), staged);
      }
    });
  }
});

test("does not accept index-hidden content that git add cannot stage", async (t) => {
  const fixture = await createFixture(t);
  await runGit(
    fixture.repositoryPath,
    fixture.env,
    "update-index",
    "--skip-worktree",
    "tracked.txt",
  );
  await writeFile(
    join(fixture.repositoryPath, "tracked.txt"),
    "hidden update\n",
  );
  await writeFile(join(fixture.repositoryPath, "added.txt"), "added\n");
  const baseline = await fixture.service.snapshot({
    projectPath: fixture.repositoryPath,
  });

  await assertHiddenHandoffRefused(fixture, baseline);
});

async function assertHiddenHandoffRefused(fixture, baseline) {
  const original = await indexBytes(fixture);
  const recorded = await recordedService(fixture);
  await assert.rejects(
    recorded.service.stagePolishingHandoff(handoffOptions(baseline)),
    { code: "ERR_POLISHING_HANDOFF_EFFECT_UNCERTAIN" },
  );
  await recorded.assertNoStaging();
  assert.deepEqual(await indexBytes(fixture), original);
}

for (const flag of ["--assume-unchanged", "--skip-worktree"]) {
  test(`refuses ${flag} owner-execute drift even with a stageable sibling`, async (t) => {
    const fixture = await createFixture(t);
    const { repositoryPath, env, service } = fixture;
    const tracked = join(repositoryPath, "tracked.txt");
    await chmod(tracked, 0o755);
    await runGit(repositoryPath, env, "add", "tracked.txt");
    await runGit(
      repositoryPath,
      env,
      "commit",
      "-qm",
      "record executable file",
    );
    await runGit(repositoryPath, env, "update-index", flag, "tracked.txt");
    await writeFile(join(repositoryPath, "added.txt"), "added\n");
    const before = await capturedPreflight(fixture);
    await chmod(tracked, 0o655);
    const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);

    assert.deepEqual(
      await service.snapshot({ projectPath: repositoryPath }),
      before.snapshot,
    );
    assert.deepEqual(snapshot, before.snapshot);
    assert.notEqual(
      observedSelections.get(snapshot).gitModeFingerprint,
      observedSelections.get(before.snapshot).gitModeFingerprint,
    );
    assert.equal(
      (await observeAcceptance(service, snapshot, indexByteBaseline)).status,
      "unavailable",
    );
    await assertHiddenHandoffRefused(fixture, snapshot);
  });
}

async function convertedChanges(fixture) {
  const { repositoryPath, env } = fixture;
  await writeFile(
    join(repositoryPath, ".gitattributes"),
    "converted.txt text eol=crlf\n",
  );
  await writeFile(join(repositoryPath, "converted.txt"), "before\r\n");
  await runGit(repositoryPath, env, "add", "-A");
  await runGit(repositoryPath, env, "commit", "-qm", "configure text fixture");
  await writeFile(join(repositoryPath, "converted.txt"), "after\r\n");
  return fixture.service.snapshot({ projectPath: repositoryPath });
}

test("accepts explicit converted handoff and repeated inspection without staging replay", async (t) => {
  const fixture = await createFixture(t);
  const baseline = await convertedChanges(fixture);
  const staged = await fixture.service.stagePolishingHandoff(
    handoffOptions(baseline),
  );
  assert.equal(staged.contentFingerprint, baseline.contentFingerprint);
  for (const field of [
    "head",
    "refsFingerprint",
    "identityFingerprint",
    "remoteConfigurationFingerprint",
  ])
    assert.equal(staged[field], baseline[field]);
  assert.equal(
    (
      await runGit(
        fixture.repositoryPath,
        fixture.env,
        "show",
        ":converted.txt",
      )
    ).stdout,
    "after\n",
  );
  assert.equal(
    await readFile(join(fixture.repositoryPath, "converted.txt"), "utf8"),
    "after\r\n",
  );
  assert.equal(
    (await runGit(fixture.repositoryPath, fixture.env, "diff", "--name-only"))
      .stdout,
    "",
  );
  const recorded = await recordedService(fixture);
  for (let attempt = 0; attempt < 2; attempt++) {
    assert.equal(
      (await recorded.service.inspectPolishingHandoff(handoffOptions(baseline)))
        .status,
      "complete",
    );
    assert.deepEqual(
      await recorded.service.stagePolishingHandoff(handoffOptions(baseline)),
      staged,
    );
  }
  await recorded.assertNoStaging();
});

test("rejects exact hidden handoff entries even beside converted content", async (t) => {
  for (const mixed of [false, true]) {
    await t.test(
      mixed ? "mixed skip-worktree" : "exact assume-unchanged",
      async (t) => {
        const fixture = await createFixture(t);
        if (mixed) await convertedChanges(fixture);
        await writeFile(
          join(fixture.repositoryPath, "tracked.txt"),
          "updated\n",
        );
        const baseline = await fixture.service.snapshot({
          projectPath: fixture.repositoryPath,
        });
        await runGit(fixture.repositoryPath, fixture.env, "add", "-A");
        await runGit(
          fixture.repositoryPath,
          fixture.env,
          "update-index",
          mixed ? "--skip-worktree" : "--assume-unchanged",
          "tracked.txt",
        );
        await assert.rejects(
          fixture.service.inspectPolishingHandoff(handoffOptions(baseline)),
          { code: "ERR_POLISHING_HANDOFF_CONTAMINATED" },
        );
      },
    );
  }
});

test("allows unchanged hidden paths outside the handoff change union", async (t) => {
  const fixture = await createFixture(t);
  await runGit(
    fixture.repositoryPath,
    fixture.env,
    "update-index",
    "--skip-worktree",
    "tracked.txt",
  );
  await writeFile(join(fixture.repositoryPath, "added.txt"), "added\n");
  const baseline = await fixture.service.snapshot({
    projectPath: fixture.repositoryPath,
  });
  const staged = await fixture.service.stagePolishingHandoff(
    handoffOptions(baseline),
  );
  assert.equal(staged.contentFingerprint, baseline.contentFingerprint);
});

async function stableTime(fixture, name = "converted.txt") {
  await runGit(
    fixture.repositoryPath,
    fixture.env,
    "config",
    "core.trustctime",
    "false",
  );
  await utimes(join(fixture.repositoryPath, name), 946684800, 946684800);
}

test("rejects same-size wrong converted blobs despite matching cached stat", async (t) => {
  const fixture = await createFixture(t);
  await convertedChanges(fixture);
  await stableTime(fixture);
  const baseline = await fixture.service.snapshot({
    projectPath: fixture.repositoryPath,
  });
  await writeFile(join(fixture.repositoryPath, "converted.txt"), "other\r\n");
  await stableTime(fixture);
  await runGit(fixture.repositoryPath, fixture.env, "add", "-A");
  await writeFile(join(fixture.repositoryPath, "converted.txt"), "after\r\n");
  await stableTime(fixture);
  assert.equal(
    (await runGit(fixture.repositoryPath, fixture.env, "diff", "--name-only"))
      .stdout,
    "",
  );
  await assert.rejects(
    fixture.service.inspectPolishingHandoff(handoffOptions(baseline)),
    { code: "ERR_POLISHING_HANDOFF_CONTAMINATED" },
  );
});

test("rejects unsupported attributes and injected conversion lookalikes", async (t) => {
  for (const attributes of [
    "text filter=fixture",
    "text filter=unspecified",
    "text filter=unset",
    "text=set",
    "text=auto",
    "text filter=fixture injected",
    "text filter=fixture drift",
  ]) {
    await t.test(attributes, async (t) => {
      const fixture = await createFixture(t);
      const { repositoryPath, env, workspace } = fixture;
      const marker = join(workspace, "filter-marker");
      env.FILTER_MARKER = marker;
      fixture.service = createGitService({ env });
      const filter = /filter=(\w+)/u.exec(attributes)?.[1];
      if (filter) {
        await runGit(
          repositoryPath,
          env,
          "config",
          `filter.${filter}.required`,
          "true",
        );
        await runGit(
          repositoryPath,
          env,
          "config",
          `filter.${filter}.clean`,
          'printf invoked >> "$FILTER_MARKER"; tr a-z A-Z',
        );
      }
      await runGit(repositoryPath, env, "config", "core.autocrlf", "false");
      await writeFile(
        join(repositoryPath, ".gitattributes"),
        `converted.txt ${attributes.endsWith("drift") ? "text" : attributes.replace(/ injected$/u, "")}\n`,
      );
      await writeFile(join(repositoryPath, "converted.txt"), "before\r\n");
      await runGit(repositoryPath, env, "add", "-A");
      await runGit(
        repositoryPath,
        env,
        "commit",
        "-qm",
        "configure attributes fixture",
      );
      await writeFile(join(repositoryPath, "converted.txt"), "after\r\n");
      await stableTime(fixture);
      const baseline = await fixture.service.snapshot({
        projectPath: repositoryPath,
      });
      const injected =
        attributes.endsWith("injected") || attributes === "text=set";
      // Fixture-owned staging deliberately bypasses the unsupported attribute,
      // retaining matching stat metadata while injecting the built-in LF blob.
      if (attributes === "text=set") {
        const info = join(repositoryPath, ".git", "info", "attributes");
        await writeFile(info, "converted.txt text\n");
        await runGit(repositoryPath, env, "add", "-A");
        await rm(info);
      } else {
        await runGit(
          repositoryPath,
          env,
          ...(injected ? ["-c", "filter.fixture.clean=cat"] : []),
          "add",
          "-A",
        );
      }
      if (attributes.endsWith("drift"))
        await writeFile(
          join(repositoryPath, ".git", "info", "attributes"),
          "converted.txt filter=fixture text\n",
        );
      // Finish fixture observation before measuring helper effects.
      await fixture.service.snapshot({ projectPath: repositoryPath });
      await rm(marker, { force: true });
      await assert.rejects(
        fixture.service.inspectPolishingHandoff(handoffOptions(baseline)),
        { code: "ERR_POLISHING_HANDOFF_CONTAMINATED" },
      );
      await assert.rejects(readFile(marker), { code: "ENOENT" });
      if (injected)
        assert.equal(
          (await runGit(repositoryPath, env, "show", ":converted.txt")).stdout,
          "after\n",
        );
    });
  }
});

test("isolates hashing beneath an enclosing repository and rejects unsafe scratch parents", async (t) => {
  for (const boundary of ["enclosing", "colon", "target", "common"]) {
    await t.test(boundary, async (t) => {
      const fixture = await createFixture(t);
      let { repositoryPath } = fixture;
      if (boundary === "common") {
        const linked = join(fixture.workspace, "linked");
        await runGit(
          repositoryPath,
          fixture.env,
          "worktree",
          "add",
          "-qb",
          "linked",
          linked,
        );
        fixture.repositoryPath = repositoryPath = linked;
      }
      const baseline = await convertedChanges(fixture);
      await runGit(repositoryPath, fixture.env, "add", "-A");
      const staged = await fixture.service.snapshot({
        projectPath: repositoryPath,
      });
      const parent =
        boundary === "target"
          ? join(repositoryPath, "scratch")
          : boundary === "common"
            ? join(fixture.workspace, "repository", ".git", "scratch")
            : join(
                fixture.workspace,
                boundary === "colon" ? "scratch:boundary" : "enclosing",
              );
      await mkdir(parent);
      const marker = join(fixture.workspace, "enclosing-marker");
      if (boundary === "enclosing") {
        await runGit(parent, fixture.env, "init", "-q");
        await writeFile(
          join(parent, ".gitattributes"),
          "* text filter=fixture\n",
        );
        await runGit(
          parent,
          fixture.env,
          "config",
          "filter.fixture.required",
          "true",
        );
        await runGit(
          parent,
          fixture.env,
          "config",
          "filter.fixture.clean",
          `touch '${marker}'; tr a-z A-Z`,
        );
      }
      const before = await readdir(parent);
      const previous = process.env.TMPDIR;
      process.env.TMPDIR = parent;
      try {
        const recorded = await recordedService(fixture);
        if (boundary === "enclosing") {
          assert.equal(
            (
              await recorded.service.inspectPolishingHandoff(
                handoffOptions(baseline),
              )
            ).status,
            "complete",
          );
          await assert.rejects(readFile(marker), { code: "ENOENT" });
        } else {
          await assert.rejects(
            recorded.service.inspectPolishingHandoff(handoffOptions(baseline)),
            { code: "ERR_GIT_UNAVAILABLE" },
          );
          await recorded.assertNoHashing();
        }
        await recorded.assertNoStaging();
      } finally {
        if (previous === undefined) delete process.env.TMPDIR;
        else process.env.TMPDIR = previous;
      }
      assert.deepEqual(await readdir(parent), before);
      if (boundary === "target") await rm(parent, { recursive: true });
      assert.deepEqual(
        await fixture.service.snapshot({ projectPath: repositoryPath }),
        staged,
      );
    });
  }
});

const observedSelections = new WeakMap();

async function acceptedSnapshot(service, projectPath) {
  let selection;
  const snapshot = await service.snapshot({ projectPath }, (entries) => {
    selection = entries;
  });
  observedSelections.set(snapshot, selection);
  return snapshot;
}

async function observeAcceptance(
  service,
  snapshot,
  indexBaseline,
  discover = async () => ({ verify: async () => null }),
) {
  return service.observePolishingAcceptance({
    observation: await service.beginPolishingAcceptance({
      expected: snapshot,
      scopePaths: [],
    }),
    selection: observedSelections.get(snapshot),
    indexBaseline,
    discover,
  });
}

async function indexBytes(fixture) {
  try {
    return await readFile(join(fixture.repositoryPath, ".git", "index"));
  } catch (cause) {
    if (cause.code === "ENOENT") return null;
    throw cause;
  }
}

async function capturedPreflight(fixture) {
  let selection;
  const preflight = await fixture.service.preflight(
    {
      projectPath: fixture.repositoryPath,
      captureIndexBytes: true,
    },
    (entries) => {
      selection = entries;
    },
  );
  observedSelections.set(preflight.snapshot, selection);
  return preflight;
}

for (const scenario of [
  "untracked removal",
  "restored staged edit",
  "restored staged deletion",
  "unborn absent index",
]) {
  test(`literal empty proof preserves the original index after ${scenario}`, async (t) => {
    const unborn = scenario === "unborn absent index";
    const fixture = await createFixture(t, { unborn });
    const { env, repositoryPath } = fixture;
    const tracked = join(repositoryPath, "tracked.txt");
    const extra = join(repositoryPath, "extra.txt");
    if (scenario === "restored staged edit") {
      await writeFile(tracked, "staged change\n");
      await runGit(repositoryPath, env, "add", "tracked.txt");
    } else if (scenario === "restored staged deletion") {
      await runGit(repositoryPath, env, "rm", "tracked.txt");
    } else {
      await writeFile(extra, "transient source\n");
    }
    const original = await indexBytes(fixture);
    const preflight = await capturedPreflight(fixture);
    assert.deepEqual(await indexBytes(fixture), original);
    assert.equal(preflight.indexByteBaseline.kind, unborn ? "absent" : "file");
    if (scenario.startsWith("restored")) await writeFile(tracked, "base\n");
    else await rm(extra);
    if (unborn) {
      for (const name of [".gitignore", "tracked.txt", "deleted.txt"])
        await rm(join(repositoryPath, name));
    }
    const accepted = await acceptedSnapshot(fixture.service, repositoryPath);
    const recorded = await recordedService(fixture);
    const proof = await observeAcceptance(
      recorded.service,
      accepted,
      preflight.indexByteBaseline,
    );

    assert.equal(proof.status, "empty");
    assert.equal(
      proof.hasPreexistingStagedEntries,
      scenario.startsWith("restored"),
    );
    assert.equal(await proof.verify(), null);
    assert.deepEqual(await indexBytes(fixture), original);
    await recorded.assertNoIndexWrites();
  });
}

for (const whitespace of [false, true]) {
  test(`literal CRLF equality with normalized pre-existing staging ${whitespace ? "with" : "without"} whitespace errors`, async (t) => {
    const fixture = await createFixture(t);
    const { env, repositoryPath } = fixture;
    await writeFile(
      join(repositoryPath, "tracked.txt"),
      whitespace ? "value  \r\n" : "value\r\n",
    );
    await runGit(repositoryPath, env, "add", "tracked.txt");
    await runGit(repositoryPath, env, "commit", "-qm", "record literal CRLF");
    await writeFile(
      join(repositoryPath, ".git", "info", "attributes"),
      "tracked.txt text eol=lf\n",
    );
    await runGit(repositoryPath, env, "add", "--renormalize", "tracked.txt");
    const before = await indexBytes(fixture);
    const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
    const recorded = await recordedService(fixture);

    const proof = await observeAcceptance(
      recorded.service,
      snapshot,
      indexByteBaseline,
    );
    assert.equal(proof.status, "empty");
    assert.equal(proof.hasPreexistingStagedEntries, true);
    await recorded.assertNoIndexWrites();
    await assert.rejects(
      recorded.service.inspectPolishingHandoff(handoffOptions(snapshot)),
      {
        code: "ERR_POLISHING_HANDOFF_EFFECT_UNCERTAIN",
      },
    );
    assert.deepEqual(await indexBytes(fixture), before);
    await recorded.assertNoStaging();
  });
}

test("complete pre-existing staging with a positive witness settles without another add", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath } = fixture;
  await writeFile(join(repositoryPath, "tracked.txt"), "stageable work\n");
  await runGit(repositoryPath, env, "add", "tracked.txt");
  const { snapshot } = await capturedPreflight(fixture);
  const before = await indexBytes(fixture);
  const recorded = await recordedService(fixture);

  assert.equal(
    (await recorded.service.inspectPolishingHandoff(handoffOptions(snapshot)))
      .status,
    "complete",
  );
  assert.deepEqual(
    await recorded.service.stagePolishingHandoff(handoffOptions(snapshot)),
    snapshot,
  );
  assert.deepEqual(await indexBytes(fixture), before);
  await recorded.assertNoIndexWrites();
});

test("stat-cache-only index rewrite invalidates original-byte proof", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath } = fixture;
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  const bytes = await indexBytes(fixture);
  await utimes(join(repositoryPath, "tracked.txt"), 946684800, 946684800);
  await runGit(repositoryPath, env, "update-index", "--refresh");
  const accepted = await acceptedSnapshot(fixture.service, repositoryPath);
  assert.equal(accepted.indexFingerprint, snapshot.indexFingerprint);
  assert.notDeepEqual(await indexBytes(fixture), bytes);
  assert.equal(
    (await observeAcceptance(fixture.service, accepted, indexByteBaseline))
      .status,
    "unavailable",
  );
});

test("final discovery and the retained leaf guard reject in-place drift", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, service } = fixture;
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  const tracked = join(repositoryPath, "tracked.txt");

  const bound = await observeAcceptance(service, snapshot, indexByteBaseline);
  assert.equal(bound.status, "empty");
  await writeFile(tracked, "late\n");
  assert.deepEqual(await bound.verify(), { reason: "repository" });

  await writeFile(tracked, "base\n");
  const drift = await observeAcceptance(
    service,
    snapshot,
    indexByteBaseline,
    async () => {
      await writeFile(tracked, "changed during discovery\n");
      return { verify: async () => null };
    },
  );
  assert.deepEqual(drift.drift, { reason: "repository" });
});

test("literal absence never treats a dangling symbolic branch as unborn", async (t) => {
  const fixture = await createFixture(t, { unborn: true });
  const { repositoryPath, env, service } = fixture;
  for (const name of [".gitignore", "tracked.txt", "deleted.txt"])
    await rm(join(repositoryPath, name));
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  await runGit(
    repositoryPath,
    env,
    "symbolic-ref",
    "refs/heads/main",
    "refs/heads/ghost",
  );
  const proof = await observeAcceptance(service, snapshot, indexByteBaseline);
  assert.equal(proof.status, "unavailable");
  assert.equal(await indexBytes(fixture), null);
});

test("missing literal HEAD blobs cannot supply empty or positive evidence", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, env, service } = fixture;
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  const id = (
    await runGit(repositoryPath, env, "rev-parse", "HEAD:tracked.txt")
  ).stdout.trim();
  await rm(
    join(repositoryPath, ".git", "objects", id.slice(0, 2), id.slice(2)),
  );
  const proof = await observeAcceptance(service, snapshot, indexByteBaseline);
  assert.equal(proof.status, "unavailable");
});

test("effective attributes changed after the last worktree read refuse native add", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath, workspace } = fixture;
  await runGit(repositoryPath, env, "config", "core.whitespace", "cr-at-eol");
  await writeFile(join(repositoryPath, "tracked.txt"), "base\r\n");
  const baseline = await fixture.service.snapshot({
    projectPath: repositoryPath,
  });
  const original = await indexBytes(fixture);
  const marker = join(workspace, "tracked-hygiene-read");
  const attributes = join(repositoryPath, ".git", "info", "attributes");
  await writeFile(attributes, "# No conversion\n");
  const recorded = await observeGitCalls(fixture, {
    after: `if has_arg --check "$@" && ! has_arg --cached "$@"; then
  run_git "$@"
  printf '%s' checked > ${shellQuote(marker)} || exit 1
fi
if has_arg --cached "$@" && has_arg --raw "$@" && [ -e ${shellQuote(marker)} ]; then
  run_git "$@"
  printf '%s\\n' 'tracked.txt text eol=lf' > ${shellQuote(attributes)} || exit 1
fi`,
  });

  await assert.rejects(
    recorded.service.stagePolishingHandoff(handoffOptions(baseline)),
    {
      code: "ERR_POLISHING_HANDOFF_EFFECT_UNCERTAIN",
    },
  );
  assert.equal(await recorded.addCalls(), 0);
  assert.deepEqual(await indexBytes(fixture), original);
  assert.equal(await readFile(attributes, "utf8"), "tracked.txt text eol=lf\n");
});

test("effective attributes changed during frozen-scope verification refuse native add", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath } = fixture;
  const attributes = join(repositoryPath, ".git", "info", "attributes");
  await runGit(repositoryPath, env, "config", "core.whitespace", "cr-at-eol");
  await writeFile(join(repositoryPath, "tracked.txt"), "base\r\n");
  await writeFile(attributes, "# No conversion\n");
  const baseline = await fixture.service.snapshot({
    projectPath: repositoryPath,
  });
  const original = await indexBytes(fixture);
  const recorded = await recordedService(fixture);
  const result = await recorded.service
    .stagePolishingHandoff(handoffOptions(baseline), undefined, {
      async discover() {
        return {
          async verify() {
            await writeFile(attributes, "tracked.txt text eol=lf\n");
            return null;
          },
        };
      },
    })
    .then(
      () => null,
      (cause) => cause,
    );

  await recorded.assertNoStaging();
  assert.equal(result?.code, "ERR_POLISHING_HANDOFF_EFFECT_UNCERTAIN");
  assert.deepEqual(await indexBytes(fixture), original);
  assert.equal(await readFile(attributes, "utf8"), "tracked.txt text eol=lf\n");
});

test("a sibling's ignored attributes remain bound through the pre-add boundary", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath } = fixture;
  const sibling = join(repositoryPath, "sibling");
  const attributes = join(sibling, ".gitattributes");
  await mkdir(sibling);
  await writeFile(attributes, "# no conversion\n");
  await runGit(repositoryPath, env, "config", "core.whitespace", "cr-at-eol");
  await writeFile(
    join(repositoryPath, ".git", "info", "exclude"),
    "sibling/.gitattributes\n",
  );
  await writeFile(join(repositoryPath, "tracked.txt"), "witness\n");
  await writeFile(join(sibling, "added.txt"), "sibling\r\n");
  const baseline = await fixture.service.snapshot({
    projectPath: repositoryPath,
  });
  const original = await indexBytes(fixture);
  const recorded = await recordedService(fixture);

  await assert.rejects(
    recorded.service.stagePolishingHandoff(
      handoffOptions(baseline),
      undefined,
      {
        async beforeAdd() {
          await writeFile(attributes, "added.txt text eol=lf\n");
        },
      },
    ),
    { code: "ERR_POLISHING_HANDOFF_EFFECT_UNCERTAIN" },
  );
  await recorded.assertNoStaging();
  assert.deepEqual(await indexBytes(fixture), original);
});

test("a stop observed during final handoff revalidation prevents native add", async (t) => {
  const fixture = await createFixture(t);
  const baseline = await prepareChanges(fixture);
  const original = await indexBytes(fixture);
  const recorded = await recordedService(fixture);
  const controller = new AbortController();
  const stop = new Error("Operator stop requested.");
  let stopChecked = false;

  await assert.rejects(
    recorded.service.stagePolishingHandoff(
      handoffOptions(baseline),
      undefined,
      {
        stopSignal: controller.signal,
        beforeAdd() {
          stopChecked = true;
        },
        async discover() {
          return {
            async verify() {
              if (stopChecked) controller.abort(stop);
              return null;
            },
          };
        },
      },
    ),
    (cause) => cause === stop,
  );
  await recorded.assertNoStaging();
  assert.deepEqual(await indexBytes(fixture), original);
});

test("stages and recovers a tracked directory replaced by a leaf symlink", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath, service, workspace } = fixture;
  const directory = join(repositoryPath, "directory");
  const target = join(workspace, "target");
  await mkdir(directory);
  await mkdir(target);
  await writeFile(join(directory, "tracked.txt"), "original\n");
  await writeFile(join(directory, ".gitignore"), "ignored.txt\n");
  await writeFile(join(target, "tracked.txt"), "outside\n");
  await runGit(repositoryPath, env, "add", "directory");
  await runGit(repositoryPath, env, "commit", "-qm", "record directory");
  await rm(directory, { recursive: true });
  await symlink(target, directory);
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  const proof = await observeAcceptance(service, snapshot, indexByteBaseline);
  assert.equal(proof.status, "positive");

  const options = handoffOptions(snapshot);
  const staged = await service.stagePolishingHandoff(options, proof.witness);
  const original = await indexBytes(fixture);
  const recorded = await recordedService(fixture);
  assert.deepEqual(await recorded.service.inspectPolishingHandoff(options), {
    status: "complete",
    snapshot: staged,
  });
  await recorded.assertNoStaging();
  assert.deepEqual(await indexBytes(fixture), original);
  assert.match(
    (await runGit(repositoryPath, env, "ls-files", "--stage", "directory"))
      .stdout,
    /^120000 [a-f0-9]+ 0\tdirectory\n$/u,
  );
});

test("literal acceptance reads individually supported HEAD blobs whose total exceeds the command limit", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath, service } = fixture;
  const paths = ["first.bin", "second.bin"];
  for (const path of paths) {
    const file = join(repositoryPath, path);
    await writeFile(file, path);
    await truncate(file, 33 * 1024 * 1024);
  }
  await runGit(repositoryPath, env, "add", "--", ...paths);
  await runGit(repositoryPath, env, "commit", "-qm", "record large blobs");
  for (const path of paths)
    await writeFile(join(repositoryPath, path), "accepted edit\n");
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);

  const proof = await observeAcceptance(service, snapshot, indexByteBaseline);
  assert.equal(proof.status, "positive");
});

test("literal HEAD root tree loss after the last worktree read refuses native add", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath, workspace } = fixture;
  await writeFile(join(repositoryPath, "tracked.txt"), "edited\n");
  const baseline = await fixture.service.snapshot({
    projectPath: repositoryPath,
  });
  const original = await indexBytes(fixture);
  const tree = (
    await runGit(repositoryPath, env, "rev-parse", "HEAD^{tree}")
  ).stdout.trim();
  const object = join(
    repositoryPath,
    ".git",
    "objects",
    tree.slice(0, 2),
    tree.slice(2),
  );
  const marker = join(workspace, "tracked-hygiene-read");
  const recorded = await observeGitCalls(fixture, {
    after: `if has_arg --check "$@" && ! has_arg --cached "$@"; then
  run_git "$@"
  printf '%s' checked > ${shellQuote(marker)} || exit 1
fi
if has_arg --cached "$@" && has_arg --raw "$@" && [ -e ${shellQuote(marker)} ]; then
  run_git "$@"
  rm -f -- ${shellQuote(object)} || exit 1
fi`,
  });

  await assert.rejects(
    recorded.service.stagePolishingHandoff(handoffOptions(baseline)),
    { code: "ERR_POLISHING_HANDOFF_EFFECT_UNCERTAIN" },
  );
  assert.equal(await recorded.addCalls(), 0);
  assert.deepEqual(await indexBytes(fixture), original);
  await assert.rejects(stat(object), { code: "ENOENT" });
});

test("first raw read drift refuses a positive witness after the bytes settle", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, service } = fixture;
  const tracked = join(repositoryPath, "tracked.txt");
  await writeFile(tracked, "accepted edit\n");
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  const nativeOpen = filesystem.open;
  let changed = false;
  const mock = t.mock.method(filesystem, "open", async (path, ...args) => {
    const handle = await nativeOpen(path, ...args);
    if (path === tracked && !changed) {
      await writeFile(tracked, "different bytes observed\n");
      changed = true;
    }
    return handle;
  });
  syncBuiltinESMExports();
  let observation;
  try {
    observation = await service.beginPolishingAcceptance({
      expected: snapshot,
      scopePaths: [],
    });
  } finally {
    mock.mock.restore();
    syncBuiltinESMExports();
  }
  assert.equal(changed, true);
  await writeFile(tracked, "accepted edit\n");
  const inspected = await acceptedSnapshot(service, repositoryPath);
  assert.equal(inspected.contentFingerprint, snapshot.contentFingerprint);

  const proof = await service.observePolishingAcceptance({
    observation,
    selection: observedSelections.get(inspected),
    indexBaseline: indexByteBaseline,
    discover: () => assert.fail("Observed drift must stop before discovery."),
  });
  assert.deepEqual(proof.drift, { reason: "repository" });
});

test("in-place effective exclude drift after final untracked listing refuses empty completion", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, workspace } = fixture;
  const marker = join(workspace, "final-discovery");
  const excludes = join(repositoryPath, ".git", "info", "exclude");
  await writeFile(excludes, "protected.txt\n");
  await writeFile(join(repositoryPath, "protected.txt"), "ignored source\n");
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  const original = await indexBytes(fixture);
  const recorded = await observeGitCalls(fixture, {
    after: `if has_arg --others "$@" && [ -e ${shellQuote(marker)} ]; then
  run_git "$@"
  printf '%s\\n' '# exposed in place' > ${shellQuote(excludes)} || exit 1
fi`,
  });

  const proof = await observeAcceptance(
    recorded.service,
    snapshot,
    indexByteBaseline,
    async () => {
      await writeFile(marker, "discover");
      return { verify: async () => null };
    },
  );
  assert.deepEqual(proof.drift, { reason: "repository" });
  assert.equal(await recorded.addCalls(), 0);
  assert.deepEqual(await indexBytes(fixture), original);
});

test("split-index empty proof makes no added backing refresh while a positive addition can stage", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath, workspace } = fixture;
  await runGit(repositoryPath, env, "update-index", "--split-index");
  const gitDir = join(repositoryPath, ".git");
  const backing = join(
    gitDir,
    (await readdir(gitDir)).find((name) => name.startsWith("sharedindex.")),
  );
  const mainBytes = await indexBytes(fixture);
  const backingBytes = await readFile(backing);
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  assert.equal(indexByteBaseline, null);
  const observedTime = join(workspace, "inspected-backing-time");
  const recorded = await observeGitCalls(fixture, {
    after: `if has_arg ls-files "$@" && has_arg -v "$@"; then
  run_git "$@"
  ${nodeHook(`const fs = require("node:fs");
    const time = fs.statSync(${JSON.stringify(backing)}, { bigint: true }).mtimeNs;
    fs.writeFileSync(${JSON.stringify(observedTime)}, String(time));
  `)}
fi`,
  });

  const selected = await acceptedSnapshot(recorded.service, repositoryPath);
  const inspectedTime = await stat(backing, { bigint: true });
  assert.equal(selected.contentFingerprint, snapshot.contentFingerprint);
  assert.equal(
    (await observeAcceptance(recorded.service, selected, indexByteBaseline))
      .status,
    "unavailable",
  );
  assert.equal(
    (await stat(backing, { bigint: true })).mtimeNs,
    inspectedTime.mtimeNs,
  );
  assert.deepEqual(await indexBytes(fixture), mainBytes);
  assert.deepEqual(await readFile(backing), backingBytes);
  assert.equal(await recorded.addCalls(), 0);

  await writeFile(join(repositoryPath, "added.txt"), "stageable addition\n");
  const accepted = await acceptedSnapshot(recorded.service, repositoryPath);
  assert.equal(
    (await observeAcceptance(recorded.service, accepted, null)).status,
    "positive",
  );
  await recorded.service.stagePolishingHandoff(handoffOptions(accepted));
  assert.equal(await recorded.addCalls(), 1);
});

test("a real mode change is stageable and a conversion-clean inequality is not", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath, service } = fixture;
  const { indexByteBaseline } = await capturedPreflight(fixture);
  const tracked = join(repositoryPath, "tracked.txt");
  await chmod(tracked, 0o755);
  await runGit(repositoryPath, env, "config", "core.filemode", "yes");
  const mode = await acceptedSnapshot(service, repositoryPath);
  assert.equal(
    (await observeAcceptance(service, mode, indexByteBaseline)).status,
    "positive",
  );
  await runGit(repositoryPath, env, "config", "--unset", "core.filemode");
  const defaultMode = await acceptedSnapshot(service, repositoryPath);
  assert.equal(
    (await observeAcceptance(service, defaultMode, indexByteBaseline)).status,
    "positive",
  );

  await chmod(tracked, 0o644);
  await writeFile(
    join(repositoryPath, ".git", "info", "attributes"),
    "tracked.txt text eol=lf\n",
  );
  await writeFile(tracked, "base\r\n");
  const converted = await acceptedSnapshot(service, repositoryPath);
  assert.equal(
    (await observeAcceptance(service, converted, indexByteBaseline)).status,
    "unavailable",
  );
});

test("polishing stages an owner-only executable bit removal", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath, service } = fixture;
  const tracked = join(repositoryPath, "tracked.txt");
  await chmod(tracked, 0o755);
  await runGit(repositoryPath, env, "add", "tracked.txt");
  await runGit(repositoryPath, env, "commit", "-qm", "record executable file");
  const { indexByteBaseline } = await capturedPreflight(fixture);
  await chmod(tracked, 0o655);

  const accepted = await acceptedSnapshot(service, repositoryPath);
  const { entries, gitModeFingerprint } = observedSelections.get(accepted);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].mode, "100755");
  const proof = await observeAcceptance(service, accepted, indexByteBaseline);
  assert.equal(proof.status, "positive");
  const options = { ...handoffOptions(accepted), gitModeFingerprint };
  await service.stagePolishingHandoff(options, proof.witness);

  const indexEntry = await runGit(
    repositoryPath,
    env,
    "ls-files",
    "--stage",
    "--",
    "tracked.txt",
  );
  assert.match(indexEntry.stdout, /^100644 [a-f0-9]+ 0\ttracked\.txt\n$/u);
  assert.equal((await stat(tracked)).mode & 0o777, 0o655);
  assert.equal(await readFile(tracked, "utf8"), "base\n");
  assert.equal(
    (await service.inspectPolishingHandoff(options)).status,
    "complete",
  );
});

test("an unused clean helper stays inactive while inspecting ignored configuration", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, workspace, env } = fixture;
  const config = join(repositoryPath, "ignored.txt");
  const receipt = join(workspace, "helper-receipt");
  const helper = join(workspace, "clean-helper");
  await writeFile(helper, '#!/bin/sh\ntouch "$PROOF_HELPER_RECEIPT"\ncat\n', {
    mode: 0o755,
  });
  await runGit(repositoryPath, env, "config", "filter.proof.clean", helper);
  await writeFile(
    join(repositoryPath, ".git", "info", "attributes"),
    "ignored.txt filter=proof\n",
  );
  await writeFile(config, "protected configuration\n");
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  const spy = createGitService({
    env: { ...env, PROOF_HELPER_RECEIPT: receipt },
  });

  const proof = await spy.observePolishingAcceptance({
    observation: await spy.beginPolishingAcceptance({
      expected: snapshot,
      scopePaths: ["ignored.txt"],
    }),
    selection: observedSelections.get(snapshot),
    indexBaseline: indexByteBaseline,
    async discover(git, createBindings) {
      const binding = createBindings();
      await binding.bind(config, { bytes: true });
      const metadata = await git.inspectPath({
        path: config,
        projectPath: repositoryPath,
      });
      assert.equal(metadata.exists, true);
      assert.equal(metadata.ignored, true);
      assert.equal(metadata.tracked, false);
      return {
        verify: async () =>
          (await binding.verify()) ? null : { reason: "configuration" },
      };
    },
  });
  assert.equal(proof.status, "empty");
  assert.equal(await proof.verify(), null);
  await assert.rejects(readFile(receipt), { code: "ENOENT" });
  await writeFile(config, "late configuration drift\n");
  assert.deepEqual(await proof.verify(), { reason: "configuration" });
});

test("a replacement ref cannot turn literal worktree inequality into empty proof", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, env, service } = fixture;
  const original = (
    await runGit(repositoryPath, env, "rev-parse", "HEAD")
  ).stdout.trim();
  await writeFile(join(repositoryPath, "tracked.txt"), "replacement bytes\n");
  await runGit(repositoryPath, env, "add", "tracked.txt");
  const tree = (await runGit(repositoryPath, env, "write-tree")).stdout.trim();
  const replacement = (
    await runGit(
      repositoryPath,
      env,
      "commit-tree",
      tree,
      "-m",
      "replacement fixture",
    )
  ).stdout.trim();
  await runGit(repositoryPath, env, "replace", original, replacement);
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  assert.notEqual(
    (await observeAcceptance(service, snapshot, indexByteBaseline)).status,
    "empty",
  );
});

test("unsupported unborn lookup and a broken branch leave the completion proof unavailable", async (t) => {
  const fixture = await createFixture(t, { unborn: true });
  const { repositoryPath, service } = fixture;
  for (const name of [".gitignore", "tracked.txt", "deleted.txt"])
    await rm(join(repositoryPath, name));
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  const unsupported = await observeGitCalls(fixture, {
    after: `if has_arg show-ref "$@" && has_arg --exists "$@"; then
  run_git "$@"
  exit 129
fi`,
  });
  assert.equal(
    (await observeAcceptance(unsupported.service, snapshot, indexByteBaseline))
      .status,
    "unavailable",
  );
  await writeFile(
    join(repositoryPath, ".git", "refs", "heads", "main"),
    "broken\n",
  );
  assert.equal(
    (await observeAcceptance(service, snapshot, indexByteBaseline)).status,
    "unavailable",
  );
  assert.equal(await indexBytes(fixture), null);
});

test("a transient difference across acceptance cannot authorize staging", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, service } = fixture;
  const { indexByteBaseline } = await capturedPreflight(fixture);
  const file = join(repositoryPath, "tracked.txt");
  await writeFile(file, "accepted difference\n");
  const expected = await acceptedSnapshot(service, repositoryPath);
  const original = await indexBytes(fixture);
  const observed = await observeGitCalls(fixture, {
    after: `if has_arg --others "$@"; then
  run_git "$@"
  printf '%s\\n' base > ${shellQuote(file)} || exit 1
fi`,
  });
  assert.equal(
    (await observeAcceptance(observed.service, expected, indexByteBaseline))
      .status,
    "drift",
  );
  assert.equal(await observed.addCalls(), 0);
  assert.deepEqual(await indexBytes(fixture), original);
});

test("the added acceptance proof never dispatches a newly effective clean driver", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, workspace, env } = fixture;
  const helper = join(workspace, "late-clean");
  const receipt = join(workspace, "late-clean-ran");
  const attributes = join(repositoryPath, ".git", "info", "attributes");
  await writeFile(helper, '#!/bin/sh\ntouch "$PROOF_HELPER_RECEIPT"\ncat\n', {
    mode: 0o755,
  });
  await writeFile(join(repositoryPath, "tracked.txt"), "accepted work\n");
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  await runGit(repositoryPath, env, "config", "filter.late.clean", helper);
  await writeFile(attributes, "tracked.txt filter=late\n");
  fixture.env.PROOF_HELPER_RECEIPT = receipt;
  const recorded = await observeGitCalls(fixture);

  const proof = await observeAcceptance(
    recorded.service,
    snapshot,
    indexByteBaseline,
  );
  assert.equal(proof.status, "unavailable");
  assert.equal(await recorded.addCalls(), 0);
  assert.ok(
    (await recorded.invocations()).every(
      (args) => !args.includes("diff") || args.includes("--cached"),
    ),
  );
  await assert.rejects(readFile(receipt), { code: "ENOENT" });
});

test("normal Git exclude configuration remains bound when GIT_CONFIG redirects config queries", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, workspace, env } = fixture;
  const effective = join(workspace, "effective-ignore");
  const redirected = join(workspace, "redirected-config");
  await writeFile(effective, "protected.txt\n");
  await writeFile(
    redirected,
    '[core]\n\texcludesFile = unrelated-ignore\n[remote "redirected"]\n\turl = redirected-location\n',
  );
  await runGit(
    repositoryPath,
    env,
    "config",
    "remote.origin.url",
    "native-location",
  );
  await runGit(repositoryPath, env, "config", "core.excludesFile", effective);
  await writeFile(join(repositoryPath, "protected.txt"), "ignored source\n");
  const native = await capturedPreflight(fixture);
  env.GIT_CONFIG = redirected;
  fixture.service = createGitService({ env });
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  assert.notEqual(
    snapshot.remoteConfigurationFingerprint,
    native.snapshot.remoteConfigurationFingerprint,
  );
  assert.equal(
    (await observeAcceptance(fixture.service, snapshot, indexByteBaseline))
      .status,
    "empty",
  );
  const marker = join(workspace, "redirected-config-discovery");
  const recorded = await observeGitCalls(fixture, {
    after: `if has_arg --others "$@" && [ -e ${shellQuote(marker)} ]; then
  run_git "$@"
  printf '%s\\n' '# exposed in place' > ${shellQuote(effective)} || exit 1
fi`,
  });

  const proof = await observeAcceptance(
    recorded.service,
    snapshot,
    indexByteBaseline,
    async () => {
      await writeFile(marker, "discover");
      return { verify: async () => null };
    },
  );
  assert.deepEqual(proof.drift, { reason: "repository" });
  assert.equal(await recorded.addCalls(), 0);
});

test("literal text=unset does not prove that eol=lf preserves an accepted CRLF edit", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath } = fixture;
  // Retain a selected path from the existing observation, then introduce the
  // effective conversion that would make its sole difference stage cleanly.
  await writeFile(join(repositoryPath, "tracked.txt"), "base\r\n");
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  const original = await indexBytes(fixture);
  await writeFile(
    join(repositoryPath, ".git", "info", "attributes"),
    "tracked.txt text=unset eol=lf\n",
  );
  const recorded = await recordedService(fixture);

  const proof = await observeAcceptance(
    recorded.service,
    snapshot,
    indexByteBaseline,
  );
  assert.equal(proof.status, "unavailable");
  await assert.rejects(
    recorded.service.stagePolishingHandoff(handoffOptions(snapshot)),
    {
      code: /ERR_POLISHING_HANDOFF_(?:EFFECT_UNCERTAIN|CONTAMINATED)/u,
    },
  );
  assert.deepEqual(await indexBytes(fixture), original);
  await recorded.assertNoStaging();
});

test("saved staging refuses a previously unselected edit after the last content read", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, workspace, env } = fixture;
  await writeFile(join(repositoryPath, "tracked.txt"), "fully staged result\n");
  await runGit(repositoryPath, env, "add", "tracked.txt");
  const { snapshot } = await capturedPreflight(fixture);
  const before = await indexBytes(fixture);
  const marker = join(workspace, "checked-staged-hygiene");
  const unselected = join(repositoryPath, "deleted.txt");
  const recorded = await observeGitCalls(fixture, {
    after: `if has_arg --cached "$@" && has_arg --check "$@"; then
  run_git "$@"
  printf '%s' checked > ${shellQuote(marker)} || exit 1
fi
if has_arg --cached "$@" && has_arg --raw "$@" && [ -e ${shellQuote(marker)} ]; then
  run_git "$@"
  printf '%s\\n' 'late edit' > ${shellQuote(unselected)} || exit 1
fi`,
  });

  await assert.rejects(
    recorded.service.inspectPolishingHandoff(handoffOptions(snapshot)),
    {
      code: "ERR_POLISHING_HANDOFF_CONTAMINATED",
    },
  );
  assert.equal(await readFile(unselected, "utf8"), "late edit\n");
  assert.deepEqual(await indexBytes(fixture), before);
  assert.equal(await recorded.addCalls(), 0);
});

test("literal HEAD equality can retain cached deletions while the index stays absent", async (t) => {
  const fixture = await createFixture(t);
  await rm(join(fixture.repositoryPath, ".git", "index"));
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  const recorded = await recordedService(fixture);

  const proof = await observeAcceptance(
    recorded.service,
    snapshot,
    indexByteBaseline,
  );
  assert.deepEqual(indexByteBaseline, { kind: "absent", sha256: null });
  assert.equal(proof.status, "empty");
  assert.equal(proof.hasPreexistingStagedEntries, true);
  assert.equal(await proof.verify(), null);
  assert.equal(await indexBytes(fixture), null);
  await recorded.assertNoIndexWrites();
});

test("an unsupported unchanged configuration source supplies no repository drift evidence", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, workspace, env } = fixture;
  const target = join(workspace, "config-source");
  const alias = join(workspace, "linked-config");
  await writeFile(target, "");
  await symlink(target, alias);
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  const service = createGitService({
    env: { ...env, GIT_CONFIG_GLOBAL: alias },
  });

  const proof = await observeAcceptance(service, snapshot, indexByteBaseline);
  assert.equal(proof.status, "unavailable");
  assert.equal(proof.drift, undefined);
  assert.equal(
    await readFile(join(repositoryPath, "tracked.txt"), "utf8"),
    "base\n",
  );
});

test("terminal snapshot is bracketed even when native selection omits the changing bytes", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, env, service } = fixture;
  const tracked = join(repositoryPath, "tracked.txt");
  await writeFile(
    join(repositoryPath, ".git", "info", "attributes"),
    "tracked.txt text eol=lf\n",
  );
  await writeFile(tracked, "base\r\n");
  await runGit(repositoryPath, env, "add", "tracked.txt");
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  assert.equal(observedSelections.get(snapshot).entries.length, 0);
  const observation = await service.beginPolishingAcceptance({
    expected: snapshot,
    scopePaths: [],
  });
  const inspected = await acceptedSnapshot(service, repositoryPath);
  assert.equal(observedSelections.get(inspected).entries.length, 0);
  await writeFile(tracked, "base\n");

  const proof = await service.observePolishingAcceptance({
    observation,
    selection: observedSelections.get(inspected),
    indexBaseline: indexByteBaseline,
    discover: () => assert.fail("Raw drift must stop before discovery."),
  });
  assert.deepEqual(proof.drift, { reason: "repository" });
});

test("empty split-index HANDOFF adds no native index loads or backing freshness", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, workspace, env } = fixture;
  await runGit(repositoryPath, env, "update-index", "--split-index");
  const gitDir = join(repositoryPath, ".git");
  const sharedName = (await readdir(gitDir)).find((name) =>
    name.startsWith("sharedindex."),
  );
  const shared = join(gitDir, sharedName);
  const mainBytes = await indexBytes(fixture);
  const sharedBytes = await readFile(shared);
  await mkdir(join(repositoryPath, "empty"));
  const { snapshot } = await capturedPreflight(fixture);
  const lastOrdinaryRead = join(workspace, "last-ordinary-backing-time");
  const recorded = await observeGitCalls(fixture, {
    after: `if ! has_arg --no-pager "$@" || has_arg check-ignore "$@"; then
  run_git "$@"
  ${nodeHook(`const fs = require("node:fs");
    const args = process.argv.slice(1);
    const mtime = String(fs.statSync(${JSON.stringify(shared)}, { bigint: true }).mtimeNs);
    if (!args.includes("--no-pager"))
      fs.writeFileSync(${JSON.stringify(lastOrdinaryRead)}, mtime);
    if (args.includes("check-ignore") && mtime !== fs.readFileSync(${JSON.stringify(lastOrdinaryRead)}, "utf8"))
      throw new Error("Indexless ignore discovery freshened the backing index");
  `)}
fi`,
  });

  await assert.rejects(
    recorded.service.stagePolishingHandoff(handoffOptions(snapshot)),
    {
      code: "ERR_POLISHING_HANDOFF_EFFECT_UNCERTAIN",
    },
  );
  const calls = await recorded.invocations();
  assert.ok(calls.some((args) => args.includes("ls-files")));
  assert.ok(
    calls.some(
      (args) => args.includes("check-ignore") && args.includes("--no-index"),
    ),
  );
  assert.ok(
    calls.every(
      (args) =>
        !(
          args.includes("--no-pager") &&
          (args.includes("ls-files") ||
            args.includes("diff") ||
            (args.includes("check-ignore") && !args.includes("--no-index")))
        ),
    ),
  );
  assert.equal(
    (await stat(shared, { bigint: true })).mtimeNs,
    BigInt(await readFile(lastOrdinaryRead, "utf8")),
  );
  assert.deepEqual(await indexBytes(fixture), mainBytes);
  assert.deepEqual(await readFile(shared), sharedBytes);
  assert.equal(await recorded.addCalls(), 0);
});

for (const whitespace of [false, true]) {
  test(`changed-index recovery preserves ${whitespace ? "staged whitespace rejection" : "completion"} with a large unchanged tracked file and unsupported witness configuration`, async (t) => {
    const fixture = await createFixture(t);
    const { env, repositoryPath, workspace } = fixture;
    const large = join(repositoryPath, "large.bin");
    await writeFile(large, "");
    await truncate(large, 64 * 1024 * 1024 + 1);
    await runGit(repositoryPath, env, "add", "large.bin");
    await runGit(repositoryPath, env, "commit", "-qm", "add large fixture");
    const source = join(workspace, "global-config");
    const link = join(workspace, "global-link");
    await writeFile(source, "");
    await symlink(source, link);
    env.GIT_CONFIG_GLOBAL = link;
    fixture.service = createGitService({ env });
    await writeFile(
      join(repositoryPath, "tracked.txt"),
      whitespace ? "new bytes  \n" : "new bytes\n",
    );
    const { snapshot } = await capturedPreflight(fixture);
    await runGit(repositoryPath, env, "add", "tracked.txt");
    const retained = await indexBytes(fixture);
    const recorded = await recordedService(fixture);

    const inspected = recorded.service.inspectPolishingHandoff(
      handoffOptions(snapshot),
    );
    if (whitespace) {
      await assert.rejects(
        inspected,
        (error) =>
          error.code === "ERR_POLISHING_HANDOFF_WHITESPACE" &&
          error.inspection?.indexChanged === true,
      );
    } else {
      assert.equal((await inspected).status, "complete");
    }
    await recorded.assertNoStaging();
    assert.deepEqual(await indexBytes(fixture), retained);
  });
}

test("alternate attribute sources cannot authorize add before or after losing their blob", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath } = fixture;
  const attributes = join(repositoryPath, ".gitattributes");
  await writeFile(attributes, "tracked.txt text eol=lf\n");
  await runGit(repositoryPath, env, "add", ".gitattributes");
  const tree = (await runGit(repositoryPath, env, "write-tree")).stdout.trim();
  const blob = (
    await runGit(repositoryPath, env, "rev-parse", `${tree}:.gitattributes`)
  ).stdout.trim();
  await runGit(repositoryPath, env, "reset", "--", ".gitattributes");
  await rm(attributes);
  // A separate positive file exists even if the native Git version ignores attr.tree.
  await writeFile(join(repositoryPath, "change.txt"), "added\n");
  await runGit(repositoryPath, env, "config", "attr.tree", tree);
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  const bytes = await indexBytes(fixture);
  const recorded = await recordedService(fixture);

  assert.equal(
    (await observeAcceptance(recorded.service, snapshot, indexByteBaseline))
      .status,
    "unavailable",
  );
  await assert.rejects(
    recorded.service.stagePolishingHandoff(handoffOptions(snapshot)),
    {
      code: "ERR_POLISHING_HANDOFF_EFFECT_UNCERTAIN",
    },
  );
  await rm(
    join(repositoryPath, ".git", "objects", blob.slice(0, 2), blob.slice(2)),
  );
  assert.equal(
    (await observeAcceptance(recorded.service, snapshot, indexByteBaseline))
      .status,
    "unavailable",
  );
  assert.deepEqual(await indexBytes(fixture), bytes);
  await recorded.assertNoIndexWrites();
});

test("a sole CRLF addition cannot enter handoff under strict line-ending policy", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath } = fixture;
  await runGit(repositoryPath, env, "config", "core.safecrlf", "true");
  await writeFile(
    join(repositoryPath, ".git", "info", "attributes"),
    "added.txt text eol=lf\n",
  );
  await writeFile(join(repositoryPath, "added.txt"), "new CRLF file\r\n");
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  const bytes = await indexBytes(fixture);
  const recorded = await recordedService(fixture);

  assert.equal(
    (await observeAcceptance(recorded.service, snapshot, indexByteBaseline))
      .status,
    "unavailable",
  );
  await assert.rejects(
    recorded.service.stagePolishingHandoff(handoffOptions(snapshot)),
    {
      code: "ERR_POLISHING_HANDOFF_EFFECT_UNCERTAIN",
    },
  );
  await recorded.assertNoStaging();
  assert.deepEqual(await indexBytes(fixture), bytes);
});

test("a missing promised blob leaves proof unavailable without starting a transport", async (t) => {
  const fixture = await createFixture(t);
  const { env, repositoryPath, workspace } = fixture;
  const receipt = join(workspace, "transport-started");
  const ssh = join(workspace, "fixture-ssh");
  await writeFile(
    ssh,
    '#!/bin/sh\ntouch "$PROMISOR_TRANSPORT_RECEIPT"\nexit 1\n',
    { mode: 0o755 },
  );
  await runGit(
    repositoryPath,
    env,
    "config",
    "remote.origin.url",
    "ssh://example.invalid/fixture",
  );
  await runGit(repositoryPath, env, "config", "remote.origin.promisor", "true");
  await runGit(
    repositoryPath,
    env,
    "config",
    "remote.origin.partialclonefilter",
    "blob:none",
  );
  Object.assign(env, {
    GIT_SSH: ssh,
    GIT_SSH_VARIANT: "ssh",
    PROMISOR_TRANSPORT_RECEIPT: receipt,
  });
  fixture.service = createGitService({ env });
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);
  const blob = (
    await runGit(repositoryPath, env, "rev-parse", "HEAD:tracked.txt")
  ).stdout.trim();
  await rm(
    join(repositoryPath, ".git", "objects", blob.slice(0, 2), blob.slice(2)),
  );
  const bytes = await indexBytes(fixture);
  const recorded = await observeGitCalls(fixture);

  const proof = await observeAcceptance(
    recorded.service,
    snapshot,
    indexByteBaseline,
  );
  assert.equal(proof.status, "unavailable");
  await assert.rejects(readFile(receipt), { code: "ENOENT" });
  assert.ok(
    (await recorded.invocations()).some(
      (args) => args.includes("cat-file") && args.includes("--batch"),
    ),
  );
  assert.equal(await recorded.addCalls(), 0);
  assert.deepEqual(await indexBytes(fixture), bytes);
});

for (const cause of ["empty directory", "global excludes"]) {
  test(`changed-index recovery rejects late membership drift from ${cause}`, async (t) => {
    const fixture = await createFixture(t);
    const { env, repositoryPath, workspace } = fixture;
    const directory = join(repositoryPath, "empty");
    const excludes = join(workspace, "global-ignore");
    await mkdir(directory);
    if (cause === "global excludes") {
      await writeFile(excludes, "late.txt\n");
      await runGit(
        repositoryPath,
        env,
        "config",
        "core.excludesFile",
        excludes,
      );
      await writeFile(join(directory, "late.txt"), "already present\n");
    }
    await writeFile(join(repositoryPath, "tracked.txt"), "accepted change\n");
    const { snapshot } = await capturedPreflight(fixture);
    await runGit(repositoryPath, env, "add", "tracked.txt");
    const index = await indexBytes(fixture);
    const marker = join(workspace, "staged-hygiene-checked");
    const driftPath =
      cause === "global excludes" ? excludes : join(directory, "late.txt");
    const recorded = await observeGitCalls(fixture, {
      after: `if has_arg --cached "$@" && has_arg --check "$@"; then
  run_git "$@"
  printf '%s' checked > ${shellQuote(marker)} || exit 1
fi
if has_arg --others "$@" && [ -e ${shellQuote(marker)} ]; then
  run_git "$@"
  printf '%s\\n' '# late change' > ${shellQuote(driftPath)} || exit 1
fi`,
    });

    await assert.rejects(
      recorded.service.inspectPolishingHandoff(handoffOptions(snapshot)),
      {
        code: "ERR_POLISHING_HANDOFF_CONTAMINATED",
      },
    );
    assert.equal(await readFile(driftPath, "utf8"), "# late change\n");
    assert.equal(await recorded.addCalls(), 0);
    assert.deepEqual(await indexBytes(fixture), index);
  });
}

test("Git false aliases preserve an exact-byte CRLF witness", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, env, service } = fixture;
  await runGit(repositoryPath, env, "config", "core.autocrlf", "off");
  await runGit(repositoryPath, env, "config", "core.safecrlf", "0");
  await runGit(repositoryPath, env, "config", "core.whitespace", "cr-at-eol");
  await writeFile(join(repositoryPath, "tracked.txt"), "base\r\n");
  const { snapshot, indexByteBaseline } = await capturedPreflight(fixture);

  const proof = await observeAcceptance(service, snapshot, indexByteBaseline);
  assert.equal(proof.status, "positive");
  await service.stagePolishingHandoff(handoffOptions(snapshot), proof.witness);
  const staged = await runGit(repositoryPath, env, "show", ":tracked.txt");
  assert.equal(staged.stdout, "base\r\n");
});

test("saved staging refuses stale whitespace evidence after global attribute drift", async (t) => {
  const fixture = await createFixture(t);
  const { repositoryPath, workspace, env } = fixture;
  const attributes = join(workspace, "global-attributes");
  await writeFile(attributes, "tracked.txt -whitespace\n");
  await runGit(
    repositoryPath,
    env,
    "config",
    "core.attributesFile",
    attributes,
  );
  await writeFile(
    join(repositoryPath, "tracked.txt"),
    "accepted bytes with a trailing space \n",
  );
  const { snapshot } = await capturedPreflight(fixture);
  await runGit(repositoryPath, env, "add", "tracked.txt");
  const index = await indexBytes(fixture);
  const recorded = await observeGitCalls(fixture, {
    after: `if has_arg --cached "$@" && has_arg --check "$@"; then
  run_git "$@"
  if [ "$git_status" -eq 0 ]; then
    printf '%s\\n' 'tracked.txt whitespace' > ${shellQuote(attributes)} || exit 1
  fi
fi`,
  });

  await assert.rejects(
    recorded.service.inspectPolishingHandoff(handoffOptions(snapshot)),
    {
      code: "ERR_POLISHING_HANDOFF_CONTAMINATED",
    },
  );
  assert.equal(await readFile(attributes, "utf8"), "tracked.txt whitespace\n");
  assert.equal(await recorded.addCalls(), 0);
  assert.deepEqual(await indexBytes(fixture), index);
});
