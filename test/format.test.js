import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { listValidationFiles } from "../scripts/validation-files.js";

const executeFile = promisify(execFile);
const FORMAT_SCRIPT = fileURLToPath(
  new URL("../scripts/format.js", import.meta.url),
);

test("formatter writes idempotently and rejects a non-ignored probe", async (t) => {
  const repositoryPath = await mkdtemp(join(tmpdir(), "agent-runner-format-"));
  t.after(() => rm(repositoryPath, { force: true, recursive: true }));
  await executeFile("git", ["init", "--quiet"], { cwd: repositoryPath });
  await Promise.all([
    writeFile(join(repositoryPath, ".gitignore"), "ignored.js\n"),
    writeFile(
      join(repositoryPath, "source.js"),
      "export  const value={answer:42}\n",
    ),
    writeFile(
      join(repositoryPath, "ignored.js"),
      "export  const ignored={answer:42}\n",
    ),
    mkdir(join(repositoryPath, "nested")),
  ]);
  await writeFile(
    join(repositoryPath, ".git", "info", "exclude"),
    "nested/local.js\n",
  );
  await writeFile(
    join(repositoryPath, "nested", "local.js"),
    "export  const local={answer:42}\n",
  );

  await executeFile(process.execPath, [FORMAT_SCRIPT, "--write"], {
    cwd: repositoryPath,
  });
  const formattedOnce = await readFile(
    join(repositoryPath, "source.js"),
    "utf8",
  );
  assert.equal(formattedOnce, "export const value = { answer: 42 };\n");
  assert.equal(
    await readFile(join(repositoryPath, "ignored.js"), "utf8"),
    "export  const ignored={answer:42}\n",
  );
  assert.equal(
    await readFile(join(repositoryPath, "nested", "local.js"), "utf8"),
    "export  const local={answer:42}\n",
  );

  await executeFile(process.execPath, [FORMAT_SCRIPT, "--write"], {
    cwd: repositoryPath,
  });
  assert.equal(
    await readFile(join(repositoryPath, "source.js"), "utf8"),
    formattedOnce,
  );
  await executeFile(process.execPath, [FORMAT_SCRIPT, "--check"], {
    cwd: repositoryPath,
  });

  await writeFile(
    join(repositoryPath, "probe.js"),
    "export  const probe={answer:42}\n",
  );
  await assert.rejects(
    executeFile(process.execPath, [FORMAT_SCRIPT, "--check"], {
      cwd: repositoryPath,
    }),
    (error) => error.code === 1,
  );
  assert.equal(
    await readFile(join(repositoryPath, "probe.js"), "utf8"),
    "export  const probe={answer:42}\n",
  );
});

test("validation discovery ignores staging-only index changes", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "agent-runner-discovery-"));
  t.after(() => rm(root, { force: true, recursive: true }));
  const repositoryPath = join(root, "repository");
  await mkdir(repositoryPath);
  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([name]) => !name.startsWith("GIT_")),
    ),
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_OPTIONAL_LOCKS: "0",
    GIT_TERMINAL_PROMPT: "0",
    HOME: root,
    LC_ALL: "C",
    XDG_CONFIG_HOME: root,
  };
  const git = (...args) =>
    executeFile("git", ["-C", repositoryPath, ...args], { env });
  await git("init", "-q", "-b", "main");
  await git("config", "user.name", "Fixture User");
  await git("config", "user.email", "fixture@example.com");
  await Promise.all([
    writeFile(join(repositoryPath, ".gitignore"), "ignored/\n"),
    writeFile(join(repositoryPath, "tracked.md"), "# Tracked\n"),
  ]);
  await git("add", ".gitignore", "tracked.md");
  await git("commit", "-qm", "fixture");
  await Promise.all([
    mkdir(join(repositoryPath, "ignored")),
    mkdir(join(repositoryPath, "vendor")),
  ]);
  await Promise.all(
    [
      "added.md",
      "ignored/artifact.md",
      "vendor/note.md",
      ":(literal)note.md",
      "\uFEFFguide.md",
    ].map((path) => writeFile(join(repositoryPath, path), "# Note\n")),
  );

  const clean = listValidationFiles(repositoryPath, { env });
  const { stdout: head } = await git("rev-parse", "--verify", "HEAD");
  await git("add", "-f", "ignored/artifact.md");
  await git("add", "added.md");
  await git("rm", "--cached", "--quiet", "tracked.md");
  await git(
    "update-index",
    "--add",
    "--cacheinfo",
    `160000,${head.trim()},vendor`,
  );
  const staged = listValidationFiles(repositoryPath, { env });

  assert.deepEqual(staged, clean);
  assert.deepEqual(clean.files, [
    ".gitignore",
    ":(literal)note.md",
    "added.md",
    "tracked.md",
    "vendor/note.md",
    "\uFEFFguide.md",
  ]);
  assert.deepEqual(clean.directories, new Set([".", "vendor"]));
});
