import { spawn, spawnSync } from "node:child_process";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdtempSync,
  openSync,
  read,
  readdirSync,
  realpathSync,
  rmdirSync,
  unlinkSync,
  write,
} from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { isAbsolute, join, relative, sep } from "node:path";
import { setImmediate, setTimeout } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { listValidationFiles } from "./validation-files.js";

const MODES = new Set(["--check", "--write"]);
const SKIPPED_SEGMENTS = new Set([
  ".git",
  ".hg",
  ".jj",
  ".sl",
  ".svn",
  "node_modules",
]);
const SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"];
const OUTPUT_FDS = [1, 2];
const DIRECTORY_FLAGS =
  constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
const readChunk = promisify(read);
const writeChunk = promisify(write);

function checkGroups(paths) {
  const { PRETTIER_EXPERIMENTAL_CLI, UV_THREADPOOL_SIZE } = process.env;
  if (
    PRETTIER_EXPERIMENTAL_CLI ||
    (UV_THREADPOOL_SIZE !== undefined &&
      (!/^\d{1,4}$/u.test(UV_THREADPOOL_SIZE) ||
        Number(UV_THREADPOOL_SIZE) < 2 ||
        Number(UV_THREADPOOL_SIZE) > 1024))
  ) {
    return [];
  }

  // Match the explicit-path exclusions in Prettier's legacy CLI.
  const eligible = paths.map(
    (path) => !path.split("/").some((segment) => SKIPPED_SEGMENTS.has(segment)),
  );
  const count = eligible.filter(Boolean).length;
  const cap = Math.min(4, availableParallelism(), count);
  if (cap < 2) return [];

  const groupSize = Math.ceil(count / cap);
  const groups = [[]];
  let matches = 0;
  for (const [index, path] of paths.entries()) {
    if (eligible[index] && matches === groupSize) {
      groups.push([]);
      matches = 0;
    }
    groups.at(-1).push(path);
    if (eligible[index]) matches += 1;
  }
  return groups;
}

function allocateCaptureDirectory(repositoryPath) {
  const uid = BigInt(process.geteuid());
  let parent;
  let entry;
  let allocated = false;
  try {
    parent = openSync(realpathSync(tmpdir()), DIRECTORY_FLAGS);
    const root = `/proc/self/fd/${parent}`;
    const path = relative(realpathSync(repositoryPath), realpathSync(root));
    if (path !== ".." && !path.startsWith(`..${sep}`) && !isAbsolute(path))
      return;
    if (!protectsCaptures(fstatSync(parent, { bigint: true }), uid)) return;

    entry = mkdtempSync(join(root, "agent-runner-format-"));
    const identity = lstatSync(entry, { bigint: true });
    const scratch = { parent, entry, identity, uid };
    allocated = true;
    return scratch;
  } catch (error) {
    // A name allocated without a proven binding is left alone.
    if (entry !== undefined) throw error;
  } finally {
    if (!allocated && parent !== undefined) closeSync(parent);
  }
}

function bindCaptureDirectory(scratch) {
  assertScratchBinding(scratch);
  // A private directory can inherit setgid from its parent.
  if ((scratch.identity.mode & 0o5777n) !== 0o700n) return false;
  try {
    scratch.fd = openSync(scratch.entry, DIRECTORY_FLAGS);
  } catch {
    return false;
  }
  assertScratchBinding(scratch);
  scratch.anchor = `/proc/self/fd/${scratch.fd}`;
  let entries;
  try {
    entries = readdirSync(scratch.anchor);
  } catch {
    return false;
  }
  if (entries.length !== 0)
    throw new Error("Prettier capture directory is not empty.");
  return true;
}

function protectsCaptures(stat, uid) {
  return (
    (stat.uid === 0n || stat.uid === uid) &&
    ((stat.mode & 0o022n) === 0n || (stat.mode & 0o1000n) !== 0n)
  );
}

function sameInode(left, right) {
  return left.dev === right.dev && left.ino === right.ino;
}

function assertScratchBinding({ parent, entry, identity, fd, uid }) {
  const current = lstatSync(entry, { bigint: true, throwIfNoEntry: false });
  if (
    !protectsCaptures(fstatSync(parent, { bigint: true }), uid) ||
    !current?.isDirectory() ||
    current.uid !== uid ||
    current.mode !== identity.mode ||
    !sameInode(identity, current) ||
    (fd !== undefined && !sameInode(identity, fstatSync(fd, { bigint: true })))
  ) {
    throw new Error("Prettier capture directory changed.");
  }
}

function shareDestination() {
  try {
    const [stdout, stderr] = OUTPUT_FDS.map((fd) =>
      fstatSync(fd, { bigint: true }),
    );
    return stdout.dev === stderr.dev && stdout.ino === stderr.ino;
  } catch {
    return false;
  }
}

async function copyCapture(input, fd, buffer, interrupted) {
  while (!interrupted()) {
    const { bytesRead } = await readChunk(
      input,
      buffer,
      0,
      buffer.length,
      null,
    );
    if (bytesRead === 0) return;
    let offset = 0;
    while (offset < bytesRead && !interrupted()) {
      try {
        const { bytesWritten } = await writeChunk(
          fd,
          buffer,
          offset,
          bytesRead - offset,
          null,
        );
        if (bytesWritten === 0)
          throw new Error("Prettier replay made no write progress.");
        offset += bytesWritten;
      } catch (error) {
        if (error.code !== "EAGAIN") throw error;
        if (!interrupted()) await setTimeout(5);
      }
    }
  }
}

async function replayCaptures(checks, interrupted, assertScratchBinding) {
  let replayError;
  async function replay(destinations) {
    const buffer = Buffer.allocUnsafe(16 * 1024);
    const failed = new Set();
    for (const { captures } of checks) {
      for (const fd of destinations) {
        if (interrupted()) return;
        if (failed.has(fd)) continue;
        try {
          assertScratchBinding();
          await copyCapture(captures[fd - 1], fd, buffer, interrupted);
        } catch (error) {
          failed.add(fd);
          replayError ??= error;
        }
      }
    }
  }

  if (shareDestination()) await replay(OUTPUT_FDS);
  else await Promise.all(OUTPUT_FDS.map((fd) => replay([fd])));
  return replayError;
}

async function pollSignals() {
  // A second immediate crosses a poll even when called from an I/O callback.
  await setImmediate();
  await setImmediate();
}

async function groupedCheck(repositoryPath, prettierPath, paths, groups) {
  const children = new Set();
  const captureFds = new Set();
  const namedCaptures = new Map();
  let captureNumber = 0;
  let scratch;
  let spawnAttempted = false;
  let signal;
  let cleaned = false;
  let cleanupError;
  const interrupted = () => signal !== undefined;

  function ownCapture(path, flags) {
    const fd = openSync(path, flags, 0o600);
    captureFds.add(fd);
    return fd;
  }

  function closeCapture(fd) {
    if (captureFds.delete(fd)) closeSync(fd);
  }

  function unlinkCapture(path, fd) {
    assertScratchBinding(scratch);
    const current = lstatSync(path, { bigint: true, throwIfNoEntry: false });
    if (
      !current?.isFile() ||
      !sameInode(current, fstatSync(fd, { bigint: true }))
    )
      throw new Error("Prettier capture file changed.");
    unlinkSync(path);
    namedCaptures.delete(path);
    if (lstatSync(path, { throwIfNoEntry: false }) !== undefined)
      throw new Error("Prettier capture file was not unlinked.");
  }

  function createCapture() {
    const path = join(scratch.anchor, `capture-${captureNumber++}`);
    const writer = ownCapture(path, "wx");
    // Unlink only the bound file. Children and replay use descriptors.
    namedCaptures.set(path, writer);
    unlinkCapture(path, writer);
    return writer;
  }

  function closeForCleanup(fds) {
    for (const fd of fds) {
      if (fd === undefined) continue;
      try {
        closeSync(fd);
      } catch (error) {
        cleanupError ??= error;
      }
    }
  }

  function cleanup() {
    if (cleaned) return;
    cleaned = true;
    try {
      // Both replay workers may be blocked in writes when a signal arrives.
      if (!scratch) return;
      try {
        for (const [path, fd] of namedCaptures) unlinkCapture(path, fd);
      } finally {
        // Some filesystems keep a temporary entry until the last close.
        closeForCleanup(captureFds);
        captureFds.clear();
      }
      if (cleanupError) return;
      assertScratchBinding(scratch);
      rmdirSync(scratch.entry);
      if (
        scratch.fd !== undefined &&
        fstatSync(scratch.fd, { bigint: true }).nlink !== 0n
      )
        throw new Error("Prettier capture directory was not removed.");
    } catch (error) {
      cleanupError = error;
    } finally {
      if (scratch) closeForCleanup([scratch.fd, scratch.parent]);
    }
  }

  function removeSignalHandlers() {
    for (const name of SIGNALS) process.removeListener(name, interrupt);
  }

  function interrupt(received) {
    const forwarded = interrupted() ? "SIGKILL" : received;
    signal ??= received;
    for (const child of children) child.kill(forwarded);
    if (children.size === 0) {
      try {
        cleanup();
      } finally {
        removeSignalHandlers();
        process.kill(process.pid, signal);
      }
    }
  }

  async function launchCheck(paths, checks) {
    const writers = [];
    const captures = [];
    try {
      let preparationError;
      assertScratchBinding(scratch);
      try {
        for (const _ of OUTPUT_FDS) {
          const writer = createCapture();
          writers.push(writer);
          captures.push(ownCapture(`/proc/self/fd/${writer}`, "r"));
        }
      } catch (error) {
        preparationError = error;
      }
      await pollSignals();
      if (interrupted()) return;
      if (preparationError) {
        for (const fd of captures) closeCapture(fd);
        if (spawnAttempted) throw preparationError;
        return false;
      }
      assertScratchBinding(scratch);
      spawnAttempted = true;
      const child = spawn(
        process.execPath,
        [
          prettierPath,
          "--check",
          "--ignore-unknown",
          "--cache-location",
          "/proc/self/fd/3/cache",
          "--",
          ...paths,
        ],
        { cwd: repositoryPath, stdio: ["ignore", ...writers, scratch.fd] },
      );
      children.add(child);
      const check = { captures };
      checks.push(check);
      child.on("error", (error) => {
        if (child.pid === undefined) check.launchError ??= error;
        else check.error ??= error;
      });
      check.closed = new Promise((resolve) => {
        child.once("close", (status) => {
          children.delete(child);
          check.status = status;
          resolve();
        });
      });
      return true;
    } finally {
      for (const fd of writers) closeCapture(fd);
    }
  }

  async function captureRound(groups) {
    const checks = [];
    let launchError;
    for (const paths of groups) {
      await pollSignals();
      if (interrupted() || checks.at(-1)?.launchError) break;
      try {
        if ((await launchCheck(paths, checks)) === false) {
          return { preparationFailed: true };
        }
      } catch (error) {
        launchError = error;
        break;
      }
    }
    await Promise.all(checks.map(({ closed }) => closed));
    return {
      checks,
      launchError:
        checks.find((check) => check.launchError)?.launchError ?? launchError,
      childError: checks.find((check) => check.error)?.error,
      statuses: checks.map(({ status }) => status),
    };
  }

  for (const name of SIGNALS) process.on(name, interrupt);
  let failed = false;
  try {
    scratch = allocateCaptureDirectory(repositoryPath);
    if (!scratch || !bindCaptureDirectory(scratch)) return undefined;
    let round = await captureRound(groups);
    if (round.preparationFailed) {
      return undefined;
    }
    await pollSignals();
    if (interrupted()) return 0;
    if (
      round.statuses.length === groups.length &&
      !round.launchError &&
      !round.childError &&
      round.statuses.every((status) => typeof status === "number") &&
      round.statuses.includes(1) &&
      round.statuses.includes(2)
    ) {
      for (const { captures } of round.checks) {
        for (const fd of captures) closeCapture(fd);
      }
      round = await captureRound([paths]);
      await pollSignals();
      if (interrupted()) return 0;
    }

    const replayError = await replayCaptures(round.checks, interrupted, () =>
      assertScratchBinding(scratch),
    );
    if (interrupted()) return 0;
    if (round.launchError) throw round.launchError;
    if (round.childError) throw round.childError;
    if (round.statuses.includes(null))
      throw new Error("Prettier did not complete.");
    if (replayError) throw replayError;
    return Math.max(...round.statuses);
  } catch (error) {
    failed = true;
    throw error;
  } finally {
    cleanup();
    await pollSignals();
    removeSignalHandlers();
    if (interrupted()) process.kill(process.pid, signal);
    if (cleanupError && !failed) throw cleanupError;
  }
}

function serialFormat(repositoryPath, prettierPath, mode, paths) {
  const formatted = spawnSync(
    process.execPath,
    [prettierPath, mode, "--ignore-unknown", "--", ...paths],
    { cwd: repositoryPath, stdio: "inherit" },
  );
  if (formatted.status === null) {
    throw formatted.error ?? new Error("Prettier did not complete.");
  }
  return formatted.status;
}

async function run() {
  const [mode, ...extraArguments] = process.argv.slice(2);
  if (!MODES.has(mode) || extraArguments.length !== 0) {
    throw new Error("Usage: node scripts/format.js --check|--write");
  }

  const repositoryPath = process.cwd();
  const { files } = await listValidationFiles(repositoryPath);
  if (files.length === 0) return 0;

  const prettierPath = fileURLToPath(
    import.meta.resolve("prettier/bin/prettier.cjs"),
  );
  if (mode === "--write")
    return serialFormat(repositoryPath, prettierPath, mode, files);

  const paths = files.map((path) => `./${path}`);
  const groups = checkGroups(paths);
  if (groups.length >= 2) {
    const status = await groupedCheck(
      repositoryPath,
      prettierPath,
      paths,
      groups,
    );
    if (status !== undefined) return status;
  }
  return serialFormat(repositoryPath, prettierPath, mode, paths);
}

process.exitCode = await run();
