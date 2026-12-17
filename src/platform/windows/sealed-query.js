import { createHash, randomBytes } from "node:crypto";
import { addAbortListener } from "node:events";
import { realpath } from "node:fs/promises";
import { tmpdir } from "node:os";
import { win32 } from "node:path";

import { assertComponent, openWindowsQueryFilesystem } from "./filesystem.js";
import { launchJobProcess, provedNoJobPayload } from "./job-launch.js";
import { collectQueryImages } from "./query-images.js";
import { queryEntryBinding } from "./query-file-binding.js";
import { removeQueryScratch } from "./query-scratch.js";
import { workspaceInspection } from "./workspace-inspection.js";

function unavailable() {
  return new Error(
    "Windows sealed query custody or projection could not be verified.",
  );
}

const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");

async function collectOutput(stream, limit, failures) {
  let total = 0;
  const chunks = [];
  try {
    for await (const chunk of stream) {
      total += chunk.length;
      if (total > limit) {
        failures.outputLimit ??= unavailable();
        break;
      }
      chunks.push(chunk);
    }
  } catch {
    if (total <= limit) throw failures.transport;
  }
  if (total > limit) throw failures.outputLimit;
  return Buffer.concat(chunks, total);
}

function inputCompletion(stdin, transportFailure) {
  const { promise, resolve, reject } = Promise.withResolvers();
  const failed = () => reject(transportFailure);
  stdin.on("error", failed);
  stdin.once("close", failed);
  stdin.once("finish", () => {
    resolve();
    stdin.destroy();
  });
  if (stdin.destroyed || stdin.errored) failed();
  promise.catch(() => {});
  return promise;
}

function queryTransportFailure(receipt, primary) {
  const { resume, activeProcesses, totalProcesses } = receipt;
  const exitedBeforeStop = primary?.exitedBeforeStop === true;
  const nativeStatus = primary?.exitCode;
  const hasNativeExit =
    resume === "resumed" &&
    totalProcesses === 1 &&
    exitedBeforeStop &&
    Number.isInteger(nativeStatus) &&
    nativeStatus > 0 &&
    nativeStatus <= 0xffffffff;
  return Object.assign(
    new Error(
      hasNativeExit
        ? "The Windows sealed query payload exited with a native failure."
        : "A Windows sealed query payload pipe failed.",
    ),
    {
      code: hasNativeExit
        ? "ERR_WINDOWS_QUERY_NATIVE_EXIT"
        : "ERR_WINDOWS_QUERY_TRANSPORT",
      ...(hasNativeExit ? { nativeStatus } : {}),
      custody: { resume, activeProcesses, totalProcesses, exitedBeforeStop },
    },
  );
}

function restrictingSid() {
  const entropy = randomBytes(12);
  const fields = [0, 4, 8].map((offset) => entropy.readUInt32LE(offset) || 1);
  return `S-1-5-21-${fields.join("-")}-1000`;
}

function assertRetired(receipt) {
  if (
    receipt.activeProcesses !== 0 ||
    receipt.truncated ||
    receipt.capped ||
    receipt.unverified !== 0 ||
    receipt.totalProcesses !== receipt.members.length
  )
    throw unavailable();
}

function isJobSetupFailure(cause) {
  return provedNoJobPayload(cause) || cause?.code === "ERR_WINDOWS_JOB_SETUP";
}

function reconcileFailedRetirement(cause, custody) {
  try {
    assertRetired(cause.retirement);
    custody.uncertain = false;
  } catch {
    cause.retirementDiagnostic = "Windows query retirement was not verified.";
  }
}

// Owns the suspended Job and its payload pipes from launch through retirement.
export async function runJob(
  executable,
  args,
  options,
  { input, maxOutput, signal, verify, custody, launch = launchJobProcess },
) {
  signal?.throwIfAborted();
  custody.uncertain = true;
  let job;
  try {
    job = await launch(executable, args, options);
  } catch (cause) {
    if (isJobSetupFailure(cause)) {
      if (cause.retirement) reconcileFailedRetirement(cause, custody);
      else custody.uncertain = false;
    }
    throw cause;
  }

  const { stdin, stdout, stderr } = job.streams;
  const failures = { transport: new Error(), outputLimit: null };
  const published = inputCompletion(stdin, failures.transport);
  const completed = Promise.all([
    collectOutput(stdout, maxOutput, failures),
    collectOutput(stderr, 8192, failures),
    job.exited,
    published,
  ]);
  completed.catch(() => {});
  let result;
  let receipt;
  let bounded;
  let onAbort;
  try {
    // At custody the child is still suspended. ACL installation may change
    // file observations, so record the sealed digests now and before release.
    await verify();
    const timeout = AbortSignal.timeout(30_000);
    bounded = signal ? AbortSignal.any([signal, timeout]) : timeout;
    const aborted = Promise.withResolvers();
    aborted.promise.catch(() => {});
    onAbort = addAbortListener(bounded, () => aborted.reject(bounded.reason));
    const stopped = job.settled.then(() => {
      throw unavailable();
    });
    stopped.catch(() => {});
    const interrupted = [aborted.promise, stopped];
    const isEmpty = input.length === 0;
    try {
      bounded.throwIfAborted();
      if (isEmpty) {
        stdin.end();
        await Promise.race([published, completed, ...interrupted]);
      }
      bounded.throwIfAborted();
      await job.release(bounded);
      bounded.throwIfAborted();
      if (!isEmpty) stdin.end(input);
      result = await Promise.race([completed, ...interrupted]);
    } catch (cause) {
      // Only a pipe failure can yield to the released primary's exit status.
      if (cause !== failures.transport) throw cause;
      bounded.throwIfAborted();
    }
  } finally {
    try {
      receipt = await job.close();
      assertRetired(receipt);
      custody.uncertain = false;
    } catch (cause) {
      // A failed native release or wait may still prove exact retirement.
      // Keep that failure primary while running the normal cleanup.
      custody.closeFailure = cause;
      if (cause?.code === "ERR_WINDOWS_JOB_SETUP" && cause.retirement)
        reconcileFailedRetirement(cause, custody);
      throw cause;
    } finally {
      onAbort?.[Symbol.dispose]();
      stdin.destroy();
      stdout.destroy();
      stderr.destroy();
    }
  }
  const primary = receipt.members.find(({ id }) => id === 0);
  if (result === undefined) {
    // The collectors and deadline remain live while a pipe failure retires.
    bounded.throwIfAborted();
    if (failures.outputLimit !== null) throw failures.outputLimit;
    throw queryTransportFailure(receipt, primary);
  }
  if (!primary?.exitedBeforeStop || receipt.totalProcesses !== 1)
    throw unavailable();
  return {
    stdout: result[0],
    stderr: result[1],
    exitCode: primary.exitCode,
    retirement: receipt,
  };
}

// The production capability admits a stock Git distribution. The native
// probe substitutes the current Node image to observe Windows denial codes.
export function runSealedWindowsQuery(options) {
  return runSealedQuery(options, false);
}

export function probeSealedWindowsQuery(options) {
  return runSealedQuery(options, true);
}

// Keep verification and cleanup failures bounded when a Job failure is primary.
export async function withQueryProjection(
  { session, entries, custody, verifyInputs },
  prepare,
) {
  let primaryFailure;
  try {
    const run = await prepare();
    try {
      await session.verify();
      return await run();
    } catch (cause) {
      if (
        cause === custody.closeFailure ||
        isJobSetupFailure(cause) ||
        cause?.code === "ERR_WINDOWS_QUERY_NATIVE_EXIT" ||
        cause?.code === "ERR_WINDOWS_QUERY_TRANSPORT"
      )
        primaryFailure = cause;
      throw cause;
    } finally {
      if (!custody.uncertain) {
        try {
          await session.verify();
          await verifyInputs();
        } catch (cause) {
          if (primaryFailure === undefined) throw cause;
          primaryFailure.verificationDiagnostic =
            "Windows query input verification failed.";
        }
      }
    }
  } finally {
    try {
      await session.close();
      if (!custody.uncertain) await removeQueryScratch(entries);
    } catch (cause) {
      if (primaryFailure === undefined) throw cause;
      primaryFailure.cleanupDiagnostic =
        "Windows query scratch cleanup failed.";
    }
  }
}

// Private read-only launch primitive. The caller owns the query and supplies a
// complete projection manifest and the live paths to exclude from scratch.
async function runSealedQuery(
  { binary, excluded, files, directories, command, verifyInputs, signal },
  probe,
) {
  const custody = { uncertain: false };
  const entries = [];
  // Hold projection handles until Job retirement, including on cancellation.
  const session = await openWindowsQueryFilesystem();
  async function prepare() {
    const temp = await realpath(tmpdir());
    const { paths: nativePaths, identity } = workspaceInspection;
    const identities = new Set(
      excluded.flatMap((entry) =>
        entry.identity === undefined ? [] : [entry.identity.join(":")],
      ),
    );

    async function openOutside(path) {
      if (
        excluded.some((entry) =>
          nativePaths.withinIgnoringCase(entry.path, path),
        )
      )
        throw unavailable();
      const { root, components } = nativePaths.parts(path);
      let ancestor = await session.openDirectory(root);
      for (const component of [null, ...components]) {
        if (component !== null)
          ancestor = await ancestor.openDirectory(component);
        if (identities.has(identity(await ancestor.stat()).join(":")))
          throw unavailable();
      }
      return ancestor;
    }

    const tempDirectory = await openOutside(temp);
    const { images, executable, windowsDirectory, system32 } =
      await collectQueryImages(binary, {
        excluded,
        openOutside,
        probe,
        signal,
      });
    signal?.throwIfAborted();
    const scratchName = `agent-runner-query-${randomBytes(16).toString("hex")}`;
    const scratch = win32.join(temp, scratchName);
    const paths = new Map();
    const sealed = [];

    async function create(parent, name, kind) {
      const path = win32.join(parent.path, name);
      const { anchor, stat } = await parent.anchor.createScratch(
        name,
        kind === "directory" ? kind : "file",
      );
      entries.push({ path, kind, stat });
      return { path, anchor, stat };
    }

    async function directory(relative) {
      if (paths.has(relative)) return paths.get(relative);
      const parts = relative.split("/");
      const name = parts.pop();
      assertComponent(name);
      const parent = await directory(parts.join("/"));
      const entry = await create(parent, name, "directory");
      paths.set(relative, entry);
      return entry;
    }

    paths.set(
      "",
      await create(
        { path: temp, anchor: tempDirectory },
        scratchName,
        "directory",
      ),
    );
    for (const relative of directories) await directory(relative);
    for (const { path: relative, bytes, kind = "data" } of [
      ...files,
      ...images,
    ]) {
      signal?.throwIfAborted();
      const parts = relative.split("/");
      const name = parts.pop();
      assertComponent(name);
      const parent = await directory(parts.join("/"));
      const file = await create(parent, name, kind);
      try {
        await file.anchor.write(bytes, () => signal?.throwIfAborted());
      } finally {
        await file.anchor.close();
      }
      // Drop data-write access before the child opens the file. The read
      // anchor must still identify the entry whose exclusive handle wrote it.
      const anchor = await parent.anchor.openFile(name);
      const stat = await anchor.stat();
      if (
        identity(stat).join(":") !== identity(file.stat).join(":") ||
        stat.nlink !== file.stat.nlink
      )
        throw unavailable();
      paths.set(relative, { ...file, anchor });
      sealed.push({ anchor, bytes });
    }

    const projected = (relative) => {
      if (!paths.has(relative)) throw unavailable();
      return paths.get(relative).path;
    };
    const { args, input, maxOutput, env = {} } = command(projected);
    const osEnv = {
      ...env,
      SystemRoot: windowsDirectory,
      PATH: system32,
      TEMP: scratch,
      TMP: scratch,
    };
    const options = {
      cwd: scratch,
      env: osEnv,
      streams: true,
      restriction: {
        sid: restrictingSid(),
        // Keep the scratch root last. It remains held through launch and
        // verified closure, as do every projected directory and file.
        entries: [...entries].reverse().map(queryEntryBinding),
      },
    };
    const verify = async () => {
      for (const { anchor, bytes } of sealed) {
        signal?.throwIfAborted();
        const stats = await anchor.stat();
        const read = await anchor.readDigest(
          { maxBytes: bytes.length, links: "single" },
          stats,
          () => signal?.throwIfAborted(),
        );
        if (read.digest !== digest(bytes)) throw unavailable();
      }
      await session.verify();
    };

    return () =>
      runJob(projected(executable), args, options, {
        input,
        maxOutput,
        signal,
        verify,
        custody,
      });
  }
  return withQueryProjection(
    { session, entries, custody, verifyInputs },
    prepare,
  );
}
