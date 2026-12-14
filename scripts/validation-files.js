// Owns validation file discovery: the literal HEAD tree plus nonignored
// worktree bytes, without reading the index. The returned routing is verified
// only at discovery; consumers reopen the paths by name.
import { spawn } from "node:child_process";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  realpathSync,
} from "node:fs";

const MAX_BUFFER = 16 * 1024 * 1024;
const MAX_IGNORE_INPUT = 64 * 1024;
const IGNORE_STATUSES = [0, 1];
const OBJECT_ID = /^[a-f0-9]{40}(?:[a-f0-9]{24})?$/u;
const GIT_NAME = /^\.[gG][iI][tT]$/u;
const DIRECTORY_FLAGS =
  constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
const MISSING = new Set(["ENOENT", "ENOTDIR"]);

function decode(bytes, source) {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      bytes,
    );
  } catch {
    throw new Error(`Validation discovery found non-UTF-8 ${source}.`);
  }
}

function decodeLine(bytes, source) {
  if (bytes.at(-1) !== 0x0a) {
    throw new Error(`Validation discovery found unterminated ${source}.`);
  }
  return decode(bytes.subarray(0, -1), source);
}

function decodeNullList(bytes, source) {
  const text = decode(bytes, source);
  if (text === "") return [];
  if (!text.endsWith("\0")) {
    throw new Error(`Validation discovery found unterminated ${source}.`);
  }
  return text.slice(0, -1).split("\0");
}

// Missing promisor objects fail locally: newer Git skips lazy fetches, and
// the empty protocol allow-list stops older Git before any transport starts.
const LOCAL_ONLY = { GIT_ALLOW_PROTOCOL: "", GIT_NO_LAZY_FETCH: "1" };

function gitRunner(repositoryPath, env, spawnGit, maxBuffer) {
  return async (
    args,
    {
      accept = [0],
      input,
      environment = env,
      requireQuietStderr = false,
      allowStdoutOverflow = false,
    } = {},
  ) => {
    const child = spawnGit("git", ["--no-replace-objects", ...args], {
      cwd: repositoryPath,
      env: { ...environment, ...LOCAL_ONLY },
      stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"],
    });
    const failures = [];
    const fail = (message, cause) =>
      failures.push(new Error(`git ${args[0]} ${message}`, { cause }));
    child.on("error", (error) => fail(error.message, error));
    const closed = new Promise((resolve) =>
      child.once("close", (status, signal) => resolve({ status, signal })),
    );
    let stopAttempted = false;
    let stopSent = false;
    const capture = (stream, name) => {
      const result = { chunks: [], bytes: 0, overflow: false };
      stream?.on("error", (error) => fail(`${name}: ${error.message}`, error));
      stream?.on("data", (chunk) => {
        if (result.overflow) return;
        const remaining = maxBuffer - result.bytes;
        result.chunks.push(chunk.subarray(0, remaining));
        result.bytes += Math.min(chunk.length, remaining);
        if (chunk.length <= remaining) return;
        result.overflow = true;
        if (stopAttempted) return;
        stopAttempted = true;
        try {
          stopSent = child.kill("SIGKILL");
        } catch (error) {
          fail(
            `could not stop after ${name} overflow: ${error.message}`,
            error,
          );
        }
      });
      return result;
    };
    const stdout = capture(child.stdout, "stdout");
    const stderr = capture(child.stderr, "stderr");
    const stdin = child.stdin;
    let stdinClosed;
    if (stdin) {
      stdin.on("error", (error) => fail(`stdin: ${error.message}`, error));
      stdinClosed = new Promise((resolve) => stdin.once("close", resolve));
      stdin.end(input);
    }

    // Child `close` waits for stdout and stderr, but not the writable stdin.
    const [{ status, signal }] = await Promise.all([closed, stdinClosed]);
    if (input !== undefined && !stdin?.writableFinished) {
      fail("did not finish writing stdin.");
    }
    for (const name of ["stdout", "stderr"]) {
      if (!child[name]?.readableEnded) fail(`did not reach ${name} EOF.`);
    }
    if (stdout.overflow && !allowStdoutOverflow) {
      fail("exceeded the stdout capture limit.");
    }
    if (stderr.overflow) fail("exceeded the stderr capture limit.");
    const detail = Buffer.concat(stderr.chunks, Math.min(stderr.bytes, 4096))
      .toString("utf8")
      .trim();
    if (requireQuietStderr && stderr.bytes !== 0) {
      fail(`wrote to stderr${detail ? `: ${detail}` : "."}`);
    }
    if (signal !== null) {
      if (!stopSent || signal !== "SIGKILL") fail(`terminated by ${signal}.`);
    } else if (!accept.includes(status)) {
      fail(`exited with status ${status}${detail ? `: ${detail}` : "."}`);
    }
    if (failures.length === 1) throw failures[0];
    if (failures.length > 0) {
      throw new AggregateError(
        failures,
        failures.map(({ message }) => message).join("\n"),
      );
    }
    return {
      status,
      stdoutOverflow: stdout.overflow,
      stdout: stdout.overflow
        ? undefined
        : Buffer.concat(stdout.chunks, stdout.bytes),
    };
  };
}

function assertEmptyStdout({ stdout }, command) {
  if (stdout.length !== 0) {
    throw new Error(
      `Validation discovery found unexpected stdout from git ${command}.`,
    );
  }
}

async function resolveHead(git, env) {
  const head = await git(["show-ref", "--verify", "--hash", "--", "HEAD"], {
    accept: [0, 1, 128],
  });
  if (head.status === 0) {
    const objectId = decodeLine(head.stdout, "HEAD object ID");
    if (
      !OBJECT_ID.test(objectId) ||
      decodeLine(
        (await git(["cat-file", "-t", objectId])).stdout,
        "HEAD type",
      ) !== "commit"
    ) {
      throw new Error("Validation discovery requires HEAD to be a commit.");
    }
    return objectId;
  }

  assertEmptyStdout(head, "show-ref");
  const target = decodeLine(
    (await git(["symbolic-ref", "--quiet", "HEAD"])).stdout,
    "HEAD target",
  );
  if (!target.startsWith("refs/heads/")) {
    throw new Error("Validation discovery requires a branch HEAD target.");
  }
  assertEmptyStdout(
    await git(["check-ref-format", target]),
    "check-ref-format",
  );
  assertEmptyStdout(
    await git(["show-ref", "--verify", "--quiet", "--", target], {
      accept: [1],
    }),
    "show-ref",
  );
  const { stdout } = await git(["for-each-ref", "--format=%(refname)"], {
    environment: { ...env, GIT_REF_PARANOIA: "1" },
    requireQuietStderr: true,
  });
  const refs =
    stdout.length === 0 ? [] : decodeLine(stdout, "ref list").split("\n");
  for (const ref of refs) {
    if (ref === "") {
      throw new Error("Validation discovery found an empty ref name.");
    }
    if (
      ref === target ||
      target.startsWith(`${ref}/`) ||
      ref.startsWith(`${target}/`)
    ) {
      throw new Error(`Validation discovery found a ref blocking ${target}.`);
    }
  }
  return undefined;
}

// Mirrors safeRelativePath in src/git/materialization.js, rejecting any .git
// segment regardless of ASCII case.
function safeRelativePath(path) {
  return (
    path.length > 0 &&
    !path.startsWith("/") &&
    path
      .split("/")
      .every(
        (part) =>
          part.length > 0 &&
          part !== "." &&
          part !== ".." &&
          !GIT_NAME.test(part),
      )
  );
}

async function listHeadPaths(git, objectId) {
  if (objectId === undefined) return [];
  const { stdout } = await git([
    "ls-tree",
    "-r",
    "-z",
    "--full-tree",
    "--name-only",
    objectId,
  ]);
  const paths = decodeNullList(stdout, "HEAD path");
  for (const path of paths) {
    if (!safeRelativePath(path)) {
      throw new Error("Validation discovery found an unsafe HEAD path.");
    }
  }
  return paths;
}

function entryMetadata(directoryFd, name) {
  try {
    return lstatSync(`/proc/self/fd/${directoryFd}/${name}`, { bigint: true });
  } catch (error) {
    if (MISSING.has(error?.code)) return undefined;
    throw error;
  }
}

function sameIdentity(left, right) {
  return left.dev === right.dev && left.ino === right.ino;
}

// Opens directories component by component from the root descriptor without
// following links. Every component, including a reused open one, must still
// match the identity recorded when its parent listed it. Directories holding
// a .git entry are nested repositories and contribute nothing.
function directoryCursor(rootFd, identities) {
  const chain = [];
  const close = () => {
    while (chain.length > 0) closeSync(chain.pop().fd);
  };
  const open = (directory) => {
    const parts = directory === "." ? [] : directory.split("/");
    let parentFd = rootFd;
    for (const [depth, name] of parts.entries()) {
      const path = parts.slice(0, depth + 1).join("/");
      const current = entryMetadata(parentFd, name);
      if (!identities.has(path)) identities.set(path, current);
      const expected = identities.get(path);
      if (current === undefined || !expected?.isDirectory()) return undefined;
      if (!sameIdentity(current, expected)) {
        throw new Error(`Validation discovery directory changed: ${path}`);
      }
      let entry = chain[depth];
      if (entry?.name !== name) {
        while (chain.length > depth) closeSync(chain.pop().fd);
        let fd;
        try {
          fd = openSync(`/proc/self/fd/${parentFd}/${name}`, DIRECTORY_FLAGS);
        } catch (error) {
          if (MISSING.has(error?.code)) return undefined;
          throw error;
        }
        entry = { name, fd, nested: false };
        chain.push(entry);
        if (!sameIdentity(fstatSync(fd, { bigint: true }), expected)) {
          throw new Error(`Validation discovery directory changed: ${path}`);
        }
        entry.nested = entryMetadata(fd, ".git") !== undefined;
      }
      if (entry.nested) return undefined;
      parentFd = entry.fd;
    }
    while (chain.length > parts.length) closeSync(chain.pop().fd);
    return parentFd;
  };
  return { open, close };
}

function readIgnoreRecords({ stdout, status }, batch, ignored) {
  let offset = 0;
  let hasMatch = false;
  for (const { path, input } of batch) {
    const fields = [];
    for (let index = 0; index < 4; index += 1) {
      const end = stdout.indexOf(0, offset);
      if (end === -1) {
        throw new Error(
          "Validation discovery found an incomplete check-ignore record.",
        );
      }
      fields.push(stdout.subarray(offset, end));
      offset = end + 1;
    }
    const [source, line, pattern, echo] = fields;
    if (!echo.equals(input.subarray(0, -1))) {
      throw new Error(
        "Validation discovery found a mismatched check-ignore path.",
      );
    }
    if (source.length === 0 && line.length === 0 && pattern.length === 0) {
      continue;
    }
    if (
      source.length === 0 ||
      !/^[1-9][0-9]*$/u.test(line.toString("latin1")) ||
      pattern.length === 0
    ) {
      throw new Error(
        "Validation discovery found a malformed check-ignore match.",
      );
    }
    hasMatch = true;
    if (pattern[0] !== 0x21) ignored.add(path); // An initial ! negates the match.
  }
  if (offset !== stdout.length) {
    throw new Error("Validation discovery found extra check-ignore output.");
  }
  if (status !== (hasMatch ? 0 : 1)) {
    throw new Error(
      "Validation discovery found an inconsistent check-ignore exit status.",
    );
  }
}

async function classifyIgnoreBatch(git, batch, ignored) {
  const result = await git(
    [
      "check-ignore",
      "--no-index",
      "--verbose",
      "--non-matching",
      "-z",
      "--stdin",
    ],
    {
      accept: IGNORE_STATUSES,
      input: Buffer.concat(batch.map(({ input }) => input)),
      requireQuietStderr: true,
      allowStdoutOverflow: true,
    },
  );
  if (!result.stdoutOverflow) {
    readIgnoreRecords(result, batch, ignored);
  } else if (batch.length > 1) {
    const middle = Math.floor(batch.length / 2);
    await classifyIgnoreBatch(git, batch.slice(0, middle), ignored);
    await classifyIgnoreBatch(git, batch.slice(middle), ignored);
  } else {
    const [{ path }] = batch;
    const quiet = await git(
      ["check-ignore", "--no-index", "--quiet", "--", `./${path}`],
      { accept: IGNORE_STATUSES, requireQuietStderr: true },
    );
    assertEmptyStdout(quiet, "check-ignore --quiet");
    if (quiet.status === 0) ignored.add(path);
  }
}

async function ignoredPaths(git, entries) {
  const ignored = new Set();
  let batch = [];
  let bytes = 0;
  for (const { path } of entries) {
    const input = Buffer.from(`./${path}\0`);
    if (input.length > MAX_IGNORE_INPUT) {
      throw new Error(
        "Validation discovery found a path exceeding the check-ignore input limit.",
      );
    }
    if (bytes + input.length > MAX_IGNORE_INPUT) {
      await classifyIgnoreBatch(git, batch, ignored);
      batch = [];
      bytes = 0;
    }
    batch.push({ path, input });
    bytes += input.length;
  }
  if (batch.length > 0) await classifyIgnoreBatch(git, batch, ignored);
  return ignored;
}

async function listWorktreeCandidates(git, cursor, identities) {
  const candidates = [];
  let level = ["."];
  while (level.length > 0) {
    const children = [];
    try {
      for (const directory of level) {
        const fd = cursor.open(directory);
        if (fd === undefined) continue;
        const names = readdirSync(`/proc/self/fd/${fd}`, {
          encoding: "buffer",
        }).map((name) => decode(name, "worktree name"));
        for (const name of names) {
          if (GIT_NAME.test(name)) continue;
          const path = directory === "." ? name : `${directory}/${name}`;
          const metadata = entryMetadata(fd, name);
          if (metadata === undefined) continue;
          identities.set(path, metadata);
          children.push({ path, isDirectory: metadata.isDirectory() });
        }
      }
    } finally {
      cursor.close();
    }
    const ignored = await ignoredPaths(git, children);
    level = [];
    for (const { path, isDirectory } of children) {
      if (ignored.has(path)) continue;
      (isDirectory ? level : candidates).push(path);
    }
  }
  return candidates;
}

export async function listValidationFiles(
  repositoryPath,
  { env = process.env, spawnGit = spawn, maxBuffer = MAX_BUFFER } = {},
) {
  if (
    !Number.isSafeInteger(maxBuffer) ||
    maxBuffer < 1 ||
    maxBuffer > MAX_BUFFER
  ) {
    throw new RangeError("Invalid validation discovery capture limit.");
  }
  const topLevel = realpathSync(repositoryPath);
  const rootFd = openSync(topLevel, DIRECTORY_FLAGS);
  const identities = new Map();
  const cursor = directoryCursor(rootFd, identities);
  const files = [];
  const directories = new Set(["."]);
  try {
    // Git uses the worktree pathname while traversal uses the open descriptor.
    const rootIdentity = fstatSync(rootFd, { bigint: true });
    const assertRootBinding = () => {
      const current = lstatSync(topLevel, {
        bigint: true,
        throwIfNoEntry: false,
      });
      if (current === undefined || !sameIdentity(rootIdentity, current)) {
        throw new Error("Validation discovery worktree root changed.");
      }
    };
    const git = gitRunner(topLevel, env, spawnGit, maxBuffer);
    const { stdout } = await git(["rev-parse", "--show-toplevel"]);
    if (realpathSync(decodeLine(stdout, "top level")) !== topLevel) {
      throw new Error("Validation discovery requires the worktree top level.");
    }
    const tracked = await listHeadPaths(git, await resolveHead(git, env));
    assertRootBinding();

    const candidates = await listWorktreeCandidates(git, cursor, identities);
    assertRootBinding();
    for (const path of [...new Set([...tracked, ...candidates])].sort()) {
      const separator = path.lastIndexOf("/");
      const parent = separator === -1 ? "." : path.slice(0, separator);
      const parentFd = cursor.open(parent);
      if (parentFd === undefined) continue;
      const metadata = entryMetadata(parentFd, path.slice(separator + 1));
      // Rebinding from the root proves the leaf was reached at its own path.
      if (metadata === undefined || cursor.open(parent) !== parentFd) continue;
      for (let index = path.indexOf("/"); index !== -1;) {
        directories.add(path.slice(0, index));
        index = path.indexOf("/", index + 1);
      }
      if (metadata.isFile()) files.push(path);
    }
  } finally {
    cursor.close();
    closeSync(rootFd);
  }
  return { files, directories };
}
