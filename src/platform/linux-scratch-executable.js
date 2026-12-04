import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { constants, fstatSync } from "node:fs";
import { lstat, mkdir, open, realpath, rmdir, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";

const hashes = Object.freeze({
  x64: "64f9fe32e5f87e9ba6929c0fcfff1f69d55247665fbbd219dd3e2aacb4d44b3d",
  arm64: "e4a9f18dfd2f25b17dccf3dc95b8680d32b22f28c39137dfb3b9168a02fb145d",
});
const maxExecutableBytes = 4 * 1024 * 1024;
const preparationMs = 10_000;
const probeMs = 5_000;
const teardownMs = 5_000;
const readFlags =
  constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const directoryFlags =
  constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
// Linux O_TMPFILE includes O_DIRECTORY. Node exposes only O_DIRECTORY.
const anonymousFile = 0o20000000 | constants.O_DIRECTORY;
const bindings = new WeakMap();
export const SCRATCH_EXECUTABLE_FD_PATH = "/proc/self/fd/6";

// Node filesystem operations cannot generally be canceled once issued. Fence
// subsequent effects, keep draining the original operation, and reject
// uncertainty at the caller's deadline.
async function withinDeadline(ms, label, operation) {
  const end = performance.now() + ms;
  const controller = new AbortController();
  const expired = new Error(`Scratch helper ${label} did not settle in time.`);
  const remaining = () => Math.ceil(end - performance.now());
  const check = () => {
    if (remaining() <= 0) controller.abort(expired);
    controller.signal.throwIfAborted();
  };
  let timer;
  try {
    return await Promise.race([
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          controller.abort(expired);
          reject(expired);
        }, ms);
      }),
      operation({ check, remaining, signal: controller.signal }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function teardown(operation) {
  return withinDeadline(teardownMs, "teardown", operation);
}

function closeHandles(...handles) {
  return teardown(async ({ check }) => {
    await Promise.all(handles.map((handle) => handle?.close()));
    check();
  });
}

async function executableBytes(handle, check) {
  const stat = await handle.stat();
  if (!stat.isFile() || stat.size < 1 || stat.size > maxExecutableBytes)
    throw new Error("Scratch retirement executable has an invalid size.");
  const buffer = Buffer.alloc(stat.size + 1);
  let length = 0;
  while (length < buffer.length) {
    check();
    const { bytesRead } = await handle.read(
      buffer,
      length,
      buffer.length - length,
      length,
    );
    if (bytesRead === 0) break;
    length += bytesRead;
  }
  if (length !== stat.size)
    throw new Error("Scratch retirement executable changed during read.");
  return buffer.subarray(0, length);
}

async function readVerifiedExecutable(source, check) {
  const expected = Object.hasOwn(hashes, process.arch)
    ? hashes[process.arch]
    : null;
  if (process.platform !== "linux" || expected === null) return null;
  const handle = await open(source, readFlags).catch(() => null);
  if (handle === null) return null;
  try {
    const bytes = await executableBytes(handle, check).catch(() => null);
    return bytes !== null &&
      createHash("sha256").update(bytes).digest("hex") === expected
      ? bytes
      : null;
  } finally {
    await closeHandles(handle);
  }
}

function sameInode(a, b) {
  return a.dev === b.dev && a.ino === b.ino;
}

async function statEntry(path) {
  try {
    return await lstat(path, { bigint: true });
  } catch (error) {
    if (error?.code !== "ENOENT") throw error;
    return null;
  }
}

async function openAnonymous(anchor) {
  return open(
    anchor,
    anonymousFile | constants.O_EXCL | constants.O_WRONLY,
    0o500,
  );
}

function protectsPrivateEntries(owner) {
  const trustedOwner = [0n, BigInt(process.geteuid())].includes(owner.uid);
  return (
    trustedOwner &&
    ((owner.mode & 0o022n) === 0n || (owner.mode & 0o1000n) !== 0n)
  );
}

async function copyForExecution(
  root,
  entry,
  bytes,
  { openTemporary, beforeUnlink, check },
) {
  const directory = await open(root, directoryFlags).catch(() => null);
  if (directory === null) return null;
  const anchor = `/proc/self/fd/${directory.fd}`;
  const privateEntry = join(anchor, basename(entry));
  let namedAttempted = false;
  let created = false;
  let privateDirectory;
  let privateIdentity;
  let target;
  let writer;
  let reader;
  let linked = false;
  let inode;
  let ready = false;
  let handedOver = false;
  const verifyParent = async () => {
    if (
      (await realpath(anchor)) !== root ||
      !sameInode(
        await directory.stat({ bigint: true }),
        await lstat(root, { bigint: true }),
      )
    )
      throw new Error("Scratch executable staging parent changed.");
  };
  const verifyPrivate = async () => {
    await verifyParent();
    if (
      !protectsPrivateEntries(await directory.stat({ bigint: true })) ||
      privateIdentity === undefined ||
      (await realpath(`/proc/self/fd/${privateDirectory.fd}`)) !== entry ||
      !sameInode(privateIdentity, await lstat(privateEntry, { bigint: true }))
    )
      throw new Error("Scratch executable staging directory changed.");
    const current = await privateDirectory.stat({ bigint: true });
    if (
      current.uid !== BigInt(process.geteuid()) ||
      (current.mode & 0o7777n) !== 0o700n
    )
      throw new Error("Scratch executable staging directory is unsafe.");
  };
  const removeHelper = async (checkEffect) => {
    await verifyPrivate();
    const present = await statEntry(target);
    if (inode === undefined || present === null || !sameInode(inode, present))
      throw new Error("Scratch retirement executable changed before unlink.");
    checkEffect();
    await unlink(target);
    linked = false;
    await verifyPrivate();
    if ((await statEntry(target)) !== null)
      throw new Error("Scratch executable staging file still exists.");
  };
  try {
    try {
      await verifyParent();
      try {
        check();
        writer = await openTemporary(anchor);
      } catch (error) {
        if (!["EISDIR", "EINVAL", "ENOENT", "EOPNOTSUPP"].includes(error?.code))
          return null;
        check();
        if (!protectsPrivateEntries(await directory.stat({ bigint: true })))
          return null;
        check();
        namedAttempted = true;
        await mkdir(privateEntry, { mode: 0o700 });
        created = true;
        privateDirectory = await open(privateEntry, directoryFlags);
        privateIdentity = await privateDirectory.stat({ bigint: true });
        await verifyPrivate();
        target = join(`/proc/self/fd/${privateDirectory.fd}`, "helper");
        check();
        writer = await open(target, "wx", 0o500);
        linked = true;
      }
      inode = await writer.stat({ bigint: true });
      check();
      await writer.writeFile(bytes);
      check();
      await writer.chmod(0o500);
      check();
      reader = await open(`/proc/self/fd/${writer.fd}`, constants.O_RDONLY);
      if (!sameInode(inode, await reader.stat({ bigint: true })))
        throw new Error("Scratch retirement executable was replaced.");
      if (linked) {
        check();
        beforeUnlink?.(entry);
        await removeHelper(check);
      }
      if (!(await executableBytes(reader, check)).equals(bytes))
        throw new Error("Scratch retirement executable copy changed.");
      ready = true;
    } catch {
      // Only the rollback below can certify that a refusal had no live effects.
    } finally {
      try {
        await teardown(async ({ check: checkEffect }) => {
          if (linked) await removeHelper(checkEffect);
          if (created) {
            await verifyPrivate();
            if (target !== undefined && (await statEntry(target)) !== null)
              throw new Error("Scratch executable staging file still exists.");
            checkEffect();
            await rmdir(privateEntry);
            await verifyParent();
            if ((await privateDirectory.stat({ bigint: true })).nlink !== 0n)
              throw new Error(
                "Scratch executable staging directory still exists.",
              );
          }
          if (namedAttempted) {
            await verifyParent();
            if ((await statEntry(privateEntry)) !== null)
              throw new Error(
                "Scratch executable staging directory still exists.",
              );
          }
          checkEffect();
        });
      } finally {
        await closeHandles(writer, privateDirectory, directory);
      }
    }
    check();
    handedOver = ready;
    if (handedOver) return reader;
  } finally {
    if (!handedOver) await closeHandles(reader);
  }
  return null;
}

export function scratchExecutableFd(binding) {
  const handle = bindings.get(binding);
  if (handle === undefined)
    throw new Error("Scratch retirement executable is unbound.");
  const stat = fstatSync(handle.fd, { bigint: true });
  if (
    !stat.isFile() ||
    stat.nlink !== 0n ||
    stat.uid !== BigInt(process.geteuid()) ||
    (stat.mode & 0o7777n) !== 0o500n
  )
    throw new Error("Scratch retirement executable custody is invalid.");
  return handle.fd;
}

export function verifyScratchExecutable(binding) {
  return withinDeadline(preparationMs, "verification", async ({ check }) => {
    const fd = scratchExecutableFd(binding);
    const bytes = await executableBytes(bindings.get(binding), check);
    if (
      createHash("sha256").update(bytes).digest("hex") !== hashes[process.arch]
    )
      throw new Error("Bound scratch retirement executable changed.");
    check();
    return fd;
  });
}

function probeScratchExecutable(path, args, { timeout, signal, ...options }) {
  const child = spawn(path, args, options);
  return new Promise((resolve) => {
    let error;
    const stop = () => child.kill("SIGKILL");
    const timer = setTimeout(stop, timeout);
    child.once("error", (cause) => {
      error = cause;
    });
    child.once("close", (status, exitSignal) => {
      clearTimeout(timer);
      signal.removeEventListener("abort", stop);
      resolve({ status, signal: exitSignal, error });
    });
    signal.addEventListener("abort", stop, { once: true });
    if (signal.aborted) stop();
  });
}

// A null result proves preparation never began or its names, descriptors and
// fixed probe have settled. Teardown uncertainty rejects instead.
export function bindScratchExecutable({
  assertOutside,
  roots = [tmpdir(), "/tmp", "/var/tmp"],
  source = new URL(`./native/scratch-rename-${process.arch}`, import.meta.url),
  openTemporary = openAnonymous,
  beforeUnlink,
  probeExecutable = probeScratchExecutable,
} = {}) {
  return withinDeadline(
    preparationMs,
    "preparation",
    async ({ check, remaining, signal }) => {
      const bytes = await readVerifiedExecutable(source, check);
      check();
      if (bytes === null) return null;
      for (const candidate of new Set(roots)) {
        check();
        let root;
        try {
          root = await realpath(candidate);
        } catch {
          continue;
        }
        const entry = join(
          root,
          `.agent-runner-scratch-rename-${randomUUID()}`,
        );
        try {
          await assertOutside?.(entry, signal);
        } catch {
          continue;
        }
        check();
        const handle = await copyForExecution(root, entry, bytes, {
          openTemporary,
          beforeUnlink,
          check,
        });
        if (handle === null) continue;
        const binding = Object.freeze({ close: () => closeHandles(handle) });
        bindings.set(binding, handle);
        let accepted = false;
        try {
          check();
          const probe = await probeExecutable(
            SCRATCH_EXECUTABLE_FD_PATH,
            ["--probe"],
            {
              cwd: "/",
              env: {},
              stdio: [
                "ignore",
                "ignore",
                "ignore",
                "ignore",
                "ignore",
                "ignore",
                scratchExecutableFd(binding),
              ],
              timeout: Math.min(probeMs, remaining()),
              signal,
            },
          );
          check();
          if (!probe.error && probe.status === 0) {
            accepted = true;
            return binding;
          }
          // The fixed probe has no child process or workspace descriptors.
          if (
            !Number.isInteger(probe.status) &&
            typeof probe.signal !== "string" &&
            ![
              "EACCES",
              "ENOENT",
              "ENOEXEC",
              "EPERM",
              "EAGAIN",
              "ENOMEM",
            ].includes(probe.error?.code)
          )
            throw new Error(
              "Scratch executable probe retirement is unverified.",
            );
        } finally {
          if (!accepted) await binding.close();
        }
      }
      check();
      return null;
    },
  );
}
