import assert from "node:assert/strict";
import { execFile, spawn, spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { renameSync } from "node:fs";
import {
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { availableParallelism, tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough, Writable } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify, stripVTControlCharacters } from "node:util";

import { listValidationFiles } from "../scripts/validation-files.js";

const executeFile = promisify(execFile);
const FORMAT_SCRIPT = fileURLToPath(
  new URL("../scripts/format.js", import.meta.url),
);

async function fixtureDirectory(t) {
  const repositoryPath = await mkdtemp(join(tmpdir(), "agent-runner-format-"));
  t.after(() => rm(repositoryPath, { force: true, recursive: true }));
  return repositoryPath;
}

test("formatter writes idempotently and rejects a non-ignored probe", async (t) => {
  const root = await realpath(await fixtureDirectory(t));
  const repositoryPath = join(root, "repository");
  const scratch = join(root, "scratch");
  const home = join(root, "home");
  await Promise.all([
    mkdir(repositoryPath),
    mkdir(scratch, { mode: 0o700 }),
    mkdir(home),
  ]);
  const env = fixtureGitEnvironment(home);
  env.TMPDIR = scratch;
  delete env.PRETTIER_EXPERIMENTAL_CLI;
  delete env.UV_THREADPOOL_SIZE;
  const options = { cwd: repositoryPath, env };
  await executeFile("git", ["init", "--quiet"], options);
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

  await executeFile(process.execPath, [FORMAT_SCRIPT, "--write"], options);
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

  await executeFile(process.execPath, [FORMAT_SCRIPT, "--write"], options);
  assert.equal(
    await readFile(join(repositoryPath, "source.js"), "utf8"),
    formattedOnce,
  );
  await executeFile(process.execPath, [FORMAT_SCRIPT, "--check"], options);

  const probePath = join(repositoryPath, "unformatted.js");
  const probeBytes = Buffer.from("export  const probe={answer:42}\n");
  await writeFile(probePath, probeBytes);
  const stdoutPath = join(scratch, "stdout");
  const stderrPath = join(scratch, "stderr");
  const stdout = await open(stdoutPath, "w");
  t.after(() => stdout.close());
  const stderr = await open(stderrPath, "w");
  t.after(() => stderr.close());
  const checked = spawnSync(process.execPath, [FORMAT_SCRIPT, "--check"], {
    ...options,
    stdio: ["ignore", stdout.fd, stderr.fd],
  });
  assert.ifError(checked.error);
  assert.equal(checked.signal, null);
  assert.equal(checked.status, 1);
  const warnings = stripVTControlCharacters(await readFile(stderrPath, "utf8"));
  assert.deepEqual(
    warnings.split("\n").filter((line) => line.endsWith("unformatted.js")),
    ["[warn] unformatted.js"],
  );
  assert.equal(
    (await readFile(stdoutPath, "utf8")).match(/^Checking formatting\.\.\.$/gmu)
      ?.length,
    Math.min(availableParallelism(), 3),
  );
  assert.deepEqual(await readFile(probePath), probeBytes);
});

test("formatter removes unusable scratch before falling back to a serial check", async (t) => {
  const root = await realpath(await fixtureDirectory(t));
  const repositoryPath = join(root, "repository");
  const scratch = join(root, "scratch");
  await Promise.all([mkdir(repositoryPath), mkdir(scratch, { mode: 0o700 })]);
  const env = fixtureGitEnvironment(root);
  env.TMPDIR = scratch;
  env.NODE_DISABLE_COMPILE_CACHE = "1";
  delete env.PRETTIER_EXPERIMENTAL_CLI;
  delete env.UV_THREADPOOL_SIZE;
  const options = { cwd: repositoryPath, env };
  await executeFile("git", ["init", "--quiet"], options);
  await Promise.all([
    writeFile(join(repositoryPath, "first.js"), "export const first = 1;\n"),
    writeFile(join(repositoryPath, "second.js"), "export const second = 2;\n"),
  ]);

  const capture = await open(join(root, "output"), "w+");
  t.after(() => capture.close());
  const checked = spawnSync(
    process.execPath,
    [
      "--import",
      "data:text/javascript,process.umask(0o100)",
      FORMAT_SCRIPT,
      "--check",
    ],
    { ...options, stdio: ["ignore", capture.fd, capture.fd] },
  );
  const output = stripVTControlCharacters(
    await readFile(join(root, "output"), "utf8"),
  );
  assert.ifError(checked.error);
  assert.equal(checked.status, 0, output);
  assert.equal(output.match(/^Checking formatting\.\.\.$/gmu)?.length, 1);
  assert.deepEqual(await readdir(scratch), []);
});

function fixtureGitEnvironment(root) {
  return {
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
}

test("validation discovery ignores staging-only index changes", async (t) => {
  const root = await fixtureDirectory(t);
  const repositoryPath = join(root, "repository");
  await mkdir(repositoryPath);
  const env = fixtureGitEnvironment(root);
  const git = (...args) =>
    executeFile("git", ["-C", repositoryPath, ...args], { env });
  await git("init", "-q", "-b", "main");
  await git("config", "user.name", "Fixture User");
  await git("config", "user.email", "fixture@example.com");
  await Promise.all([
    writeFile(
      join(repositoryPath, ".gitignore"),
      "ignored/\n*.tmp\n!keep.tmp\n",
    ),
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
      "drop.tmp",
      "keep.tmp",
    ].map((path) => writeFile(join(repositoryPath, path), "# Note\n")),
  );

  const clean = await listValidationFiles(repositoryPath, { env });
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
  const staged = await listValidationFiles(repositoryPath, { env });

  assert.deepEqual(staged, clean);
  assert.deepEqual(clean.files, [
    ".gitignore",
    ":(literal)note.md",
    "added.md",
    "keep.tmp",
    "tracked.md",
    "vendor/note.md",
    "\uFEFFguide.md",
  ]);
  assert.deepEqual(clean.directories, new Set([".", "vendor"]));
});

const OBJECT_ID = "1".repeat(40);
const UNMATCHED = ["", "", "", "./note.md", ""].join("\0");
const NEGATED = [".gitignore", "2", "!note.md", "./note.md", ""].join("\0");

function scriptedGit(repositoryPath, responses, events = []) {
  const defaults = {
    "rev-parse": { stdout: `${repositoryPath}\n` },
    "show-ref": { stdout: `${OBJECT_ID}\n` },
    "cat-file": { stdout: "commit\n" },
    "ls-tree": {},
  };

  return (file, [prefix, command, ...args], { stdio }) => {
    assert.equal(file, "git");
    assert.equal(prefix, "--no-replace-objects");
    const response = responses[command] ?? defaults[command];
    assert.ok(response, `unexpected Git command: ${command}`);
    events.push({ command, args });
    const child = new EventEmitter();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.stdin =
      stdio[0] === "pipe"
        ? new Writable({
            write(chunk, _encoding, done) {
              events.push({ input: chunk });
              if (!response.incompleteInput) done();
            },
          })
        : null;
    let stopped = false;
    child.kill = (signal) => {
      events.push({ signal });
      stopped = true;
      return true;
    };
    const closed = [child.stdout, child.stderr].map(
      (stream) => new Promise((resolve) => stream.once("close", resolve)),
    );
    queueMicrotask(async () => {
      if (response.incompleteInput) child.stdin.destroy();
      if (response.incompleteOutput) child.stdout.destroy();
      else child.stdout.end(response.stdout);
      if (response.readError) {
        child.stderr.destroy(new Error(response.readError));
      } else {
        child.stderr.end(response.stderr);
      }
      await Promise.all(closed);
      if (response.processError) {
        child.emit("error", new Error(response.processError));
      }
      const signal =
        response.status === undefined
          ? (response.signal ?? (stopped ? "SIGKILL" : null))
          : null;
      events.push({ closed: command });
      child.emit("close", response.status ?? (signal ? null : 0), signal);
    });
    return child;
  };
}

test("validation discovery rejects interrupted or failed Git capture", async (t) => {
  const repositoryPath = await fixtureDirectory(t);
  await writeFile(join(repositoryPath, "note.md"), "");

  for (const [failure, message] of [
    [{ incompleteInput: true }, /did not finish writing stdin/u],
    [{ incompleteOutput: true }, /did not reach stdout EOF/u],
    [{ readError: "fixture read failure" }, /stderr: fixture read failure/u],
    [{ signal: "SIGTERM" }, /terminated by SIGTERM/u],
  ]) {
    const spawnGit = scriptedGit(repositoryPath, {
      "check-ignore": { stdout: UNMATCHED, ...failure },
    });
    await assert.rejects(
      listValidationFiles(repositoryPath, { spawnGit }),
      message,
    );
  }
});

test("validation discovery checks framing and status before using Git output", async (t) => {
  const repositoryPath = await fixtureDirectory(t);
  await writeFile(join(repositoryPath, "note.md"), "");

  for (const [responses, message] of [
    [{ "show-ref": { stdout: OBJECT_ID } }, /unterminated HEAD object ID/u],
    [{ "ls-tree": { stdout: "first.md\0note.md" } }, /unterminated HEAD path/u],
    [
      {
        "show-ref": { status: 128 },
        "symbolic-ref": { stdout: "refs/heads/main\n" },
        "check-ref-format": { stdout: "unexpected\n" },
      },
      /unexpected stdout from git check-ref-format/u,
    ],
    [
      { "check-ignore": { stdout: NEGATED.slice(0, -1) } },
      /incomplete check-ignore record/u,
    ],
    [
      {
        "check-ignore": {
          stdout: UNMATCHED.replace("note", "other"),
          status: 1,
        },
      },
      /mismatched check-ignore path/u,
    ],
    [
      { "check-ignore": { stdout: UNMATCHED } },
      /inconsistent check-ignore exit status/u,
    ],
    [
      { "check-ignore": { stdout: NEGATED, status: 1 } },
      /inconsistent check-ignore exit status/u,
    ],
  ]) {
    const spawnGit = scriptedGit(repositoryPath, responses);
    await assert.rejects(
      listValidationFiles(repositoryPath, { spawnGit }),
      message,
    );
  }

  const spawnGit = scriptedGit(repositoryPath, {
    "check-ignore": { stdout: NEGATED },
  });
  assert.deepEqual(
    (await listValidationFiles(repositoryPath, { spawnGit })).files,
    ["note.md"],
  );
});

test("validation discovery rejects a worktree replaced during a Git read", async (t) => {
  const root = await fixtureDirectory(t);
  const repositoryPath = join(root, "repository");
  const replacementPath = join(root, "replacement");
  await Promise.all([mkdir(repositoryPath), mkdir(replacementPath)]);
  await writeFile(join(replacementPath, "note.md"), "");
  const launchGit = scriptedGit(repositoryPath, {
    "check-ignore": { stdout: UNMATCHED, status: 1 },
  });

  const spawnGit = (file, args, options) => {
    if (args[1] === "ls-tree") {
      renameSync(repositoryPath, join(root, "original"));
      renameSync(replacementPath, repositoryPath);
    }
    return launchGit(file, args, options);
  };

  await assert.rejects(
    listValidationFiles(repositoryPath, { spawnGit }),
    /worktree root changed/u,
  );
});

test("validation discovery bisects verbose overflow and classifies literal singletons", async (t) => {
  const root = await fixtureDirectory(t);
  const repositoryPath = join(root, "repository\nwith space \n");
  await mkdir(repositoryPath);
  const env = fixtureGitEnvironment(root);
  await executeFile("git", ["init", "--quiet"], { cwd: repositoryPath, env });
  const maxBuffer = Math.max(256, Buffer.byteLength(repositoryPath) + 1);
  const wildcard = "*".repeat(2 * maxBuffer);
  const paths = [".gitignore", ":(literal)drop.tmp", "keep.tmp", "note.md"];
  await Promise.all(
    paths.map((path) =>
      writeFile(
        join(repositoryPath, path),
        path === ".gitignore"
          ? `${wildcard}drop.tmp\n!${wildcard}keep.tmp\n`
          : "",
      ),
    ),
  );
  let verbose = 0;
  const quiet = [];
  let previousIgnoreClosed = true;
  const spawnGit = (file, args, options) => {
    assert.ok(previousIgnoreClosed);
    const child = spawn(file, args, options);
    if (args[1] === "check-ignore") {
      previousIgnoreClosed = false;
      child.once("close", () => {
        previousIgnoreClosed = true;
      });
      if (args.includes("--quiet")) quiet.push(args.slice(2));
      else verbose += 1;
    }
    return child;
  };
  const { files } = await listValidationFiles(repositoryPath, {
    env,
    spawnGit,
    maxBuffer,
  });

  assert.deepEqual(files, [".gitignore", "keep.tmp", "note.md"]);
  assert.ok(verbose > paths.length);
  assert.deepEqual(quiet.sort(), [
    ["--no-index", "--quiet", "--", "./:(literal)drop.tmp"],
    ["--no-index", "--quiet", "--", "./keep.tmp"],
  ]);
});

test("validation discovery reaps an overflowing Git child and forbids retries after another failure", async (t) => {
  const repositoryPath = await fixtureDirectory(t);
  await writeFile(join(repositoryPath, "note.md"), "");
  const maxBuffer = Math.max(256, Buffer.byteLength(repositoryPath) + 1);

  for (const [failure, message] of [
    [{ stderr: "fixture warning\n" }, /wrote to stderr: fixture warning/u],
    [
      { status: 128, processError: "fixture process failure" },
      /fixture process failure[\s\S]*exited with status 128/u,
    ],
  ]) {
    const events = [];
    const spawnGit = scriptedGit(
      repositoryPath,
      { "check-ignore": { stdout: Buffer.alloc(maxBuffer + 1), ...failure } },
      events,
    );
    await assert.rejects(
      listValidationFiles(repositoryPath, { spawnGit, maxBuffer }),
      message,
    );
    assert.deepEqual(events.slice(-4), [
      {
        command: "check-ignore",
        args: ["--no-index", "--verbose", "--non-matching", "-z", "--stdin"],
      },
      { input: Buffer.from("./note.md\0") },
      { signal: "SIGKILL" },
      { closed: "check-ignore" },
    ]);
  }
});
