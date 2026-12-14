import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

import { createGitService } from "../../src/git/index.js";

const executeFile = promisify(execFile);

export async function runGit(repositoryPath, env, ...argumentsList) {
  return executeFile("git", ["-C", repositoryPath, ...argumentsList], {
    env,
    encoding: "utf8",
  });
}

export async function createFixture(t, { unborn = false } = {}) {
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

export async function configureHook(fixture) {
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

export function shellQuote(value) {
  return "'" + value.replaceAll("'", "'\\''") + "'";
}

export async function observeGitCalls(
  fixture,
  { before = "", after = "" } = {},
) {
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

export async function recordedService(fixture, drift) {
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

export async function prepareChanges(fixture) {
  await rm(join(fixture.repositoryPath, "deleted.txt"));
  await writeFile(join(fixture.repositoryPath, "tracked.txt"), "updated\n");
  await writeFile(join(fixture.repositoryPath, "added.txt"), "added\n");
  await writeFile(join(fixture.repositoryPath, "ignored.txt"), "ignored\n");
  return fixture.service.snapshot({ projectPath: fixture.repositoryPath });
}

export function handoffOptions(snapshot) {
  return {
    expectedSnapshot: snapshot,
    finalizedFingerprint: snapshot.contentFingerprint,
    reviewedFingerprint: snapshot.contentFingerprint,
  };
}

export function hygieneOptions(snapshot) {
  return {
    expectedSnapshot: snapshot,
    contentFingerprint: snapshot.contentFingerprint,
  };
}

export async function indexBytes(fixture) {
  try {
    return await readFile(join(fixture.repositoryPath, ".git", "index"));
  } catch (cause) {
    if (cause.code === "ENOENT") return null;
    throw cause;
  }
}
