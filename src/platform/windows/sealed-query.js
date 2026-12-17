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

async function collectOutput(stream, limit) {
  let total = 0;
  const chunks = [];
  for await (const chunk of stream) {
    total += chunk.length;
    if (total > limit) throw unavailable();
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, total);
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

async function runJob(
  executable,
  args,
  options,
  { input, maxOutput, signal, verify, custody },
) {
  signal?.throwIfAborted();
  custody.uncertain = true;
  let job;
  try {
    job = await launchJobProcess(executable, args, options);
  } catch (cause) {
    if (isJobSetupFailure(cause)) {
      try {
        if (cause.retirement) assertRetired(cause.retirement);
        custody.uncertain = false;
      } catch {
        // Keep scratch under custody when this receipt cannot prove retirement.
        cause.retirementDiagnostic =
          "Windows query retirement was not verified.";
      }
    }
    throw cause;
  }

  const { stdin, stdout, stderr } = job.streams;
  const transport = Promise.withResolvers();
  transport.promise.catch(() => {});
  stdin.on("error", transport.reject);
  const output = Promise.all([
    collectOutput(stdout, maxOutput),
    collectOutput(stderr, 8192),
    job.exited,
  ]);
  output.catch(() => {});
  let result;
  let receipt;
  let onAbort;
  try {
    // At custody the child is still suspended. ACL installation may change
    // file observations, so record the sealed digests now and before release.
    await verify();
    const timeout = AbortSignal.timeout(30_000);
    const bounded = signal ? AbortSignal.any([signal, timeout]) : timeout;
    const aborted = Promise.withResolvers();
    aborted.promise.catch(() => {});
    onAbort = addAbortListener(bounded, () => aborted.reject(bounded.reason));
    bounded.throwIfAborted();
    await job.release();
    stdin.end(input, () => stdin.destroy());
    result = await Promise.race([
      output,
      transport.promise,
      aborted.promise,
      job.settled.then(() => {
        throw unavailable();
      }),
    ]);
  } finally {
    try {
      receipt = await job.close();
      assertRetired(receipt);
      custody.uncertain = false;
    } finally {
      onAbort?.[Symbol.dispose]();
      stdin.destroy();
      stdout.destroy();
      stderr.destroy();
    }
  }
  const primary = receipt.members.find(({ id }) => id === 0);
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

// Keep secondary failures bounded while preserving the original Job setup failure.
export async function withQueryProjection(
  { session, entries, custody, verifyInputs },
  prepare,
) {
  let setupFailure;
  try {
    const run = await prepare();
    try {
      await session.verify();
      return await run();
    } catch (cause) {
      if (isJobSetupFailure(cause)) setupFailure = cause;
      throw cause;
    } finally {
      if (!custody.uncertain) {
        try {
          await session.verify();
          await verifyInputs();
        } catch (cause) {
          if (setupFailure === undefined) throw cause;
          setupFailure.verificationDiagnostic =
            "Windows query input verification failed.";
        }
      }
    }
  } finally {
    try {
      await session.close();
      if (!custody.uncertain) await removeQueryScratch(entries);
    } catch (cause) {
      if (setupFailure === undefined) throw cause;
      setupFailure.cleanupDiagnostic = "Windows query scratch cleanup failed.";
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
