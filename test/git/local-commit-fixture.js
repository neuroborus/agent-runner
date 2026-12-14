import { execFile } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

import { createGitService, GitSafetyError } from "../../src/git/index.js";
import { createFixtureGitBinary } from "../support/git.js";

const executeFile = promisify(execFile);
export const SUBJECT = "feat(git): create authorized commit";

export function isGitError(code) {
  return (error) => error instanceof GitSafetyError && error.code === code;
}

export async function runGit(repositoryPath, env, ...argumentsList) {
  return executeFile("git", ["-C", repositoryPath, ...argumentsList], {
    env,
    encoding: "utf8",
  });
}

export async function createFixture(t) {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-commit-"));
  const repositoryPath = join(workspace, "repository");
  const configHome = join(workspace, "config");
  await mkdir(repositoryPath);
  await mkdir(configHome);
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: join(configHome, "global.gitconfig"),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_OPTIONAL_LOCKS: "0",
    GIT_TERMINAL_PROMPT: "0",
    HOME: workspace,
    LC_ALL: "C",
    XDG_CONFIG_HOME: configHome,
  };
  for (const name of [
    "EMAIL",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_NAME",
    "GIT_CEILING_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_COMMITTER_EMAIL",
    "GIT_COMMITTER_NAME",
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_DIR",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_SHALLOW_FILE",
    "GIT_WORK_TREE",
  ]) {
    delete env[name];
  }
  await runGit(repositoryPath, env, "init", "-q", "-b", "main");
  await runGit(repositoryPath, env, "config", "user.name", "Fixture User");
  await runGit(
    repositoryPath,
    env,
    "config",
    "user.email",
    "fixture@example.com",
  );
  await writeFile(join(repositoryPath, ".gitignore"), "ignored.txt\n");
  await writeFile(join(repositoryPath, "tracked.txt"), "initial\n");
  await runGit(repositoryPath, env, "add", ".gitignore", "tracked.txt");
  await runGit(repositoryPath, env, "commit", "-qm", "chore(test): initialize");
  t.after(() => rm(workspace, { force: true, recursive: true }));
  const gitBinary = await createFixtureGitBinary(workspace);
  let nextAuthorization = 0;
  const createService = (serviceEnv = env) =>
    createGitService({
      env: serviceEnv,
      gitBinary,
      authorizationIdFactory: () =>
        `commit-authorization-${(nextAuthorization += 1)}`,
    });
  return { createService, env, gitBinary, repositoryPath };
}

export async function reviewedSnapshot(fixture, content = "reviewed\n") {
  await writeFile(join(fixture.repositoryPath, "tracked.txt"), content);
  await writeFile(join(fixture.repositoryPath, "untracked.txt"), "new\n");
  return fixture.createService().snapshot({
    projectPath: fixture.repositoryPath,
  });
}

export async function prepareAndConsume(
  fixture,
  expectedSnapshot,
  subject = SUBJECT,
) {
  const service = fixture.createService();
  const authorization = await service.prepareCommit({
    expectedSnapshot,
    subject,
    persistPendingCommit: async () => {},
  });
  await service.consumeCommit(authorization, {
    consumePendingCommit: async () => {},
  });
  return { authorization, service };
}

export async function commitAll(fixture, subject = SUBJECT, ...extraArguments) {
  await runGit(fixture.repositoryPath, fixture.env, "add", "-A");
  await runGit(
    fixture.repositoryPath,
    fixture.env,
    "commit",
    "-qm",
    subject,
    ...extraArguments,
  );
}
