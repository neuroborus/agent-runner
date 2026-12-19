import { createHash, randomBytes } from "node:crypto";
import { addAbortListener } from "node:events";
import { realpath } from "node:fs/promises";
import { tmpdir } from "node:os";
import { win32 } from "node:path";

import { assertComponent, openWindowsQueryFilesystem } from "./filesystem.js";
import { anchorError } from "./filesystem-host.js";
import { launchJobProcess, provedNoJobPayload } from "./job-launch.js";
import {
  attachProfileCleanup,
  closeQueryCustody,
  openQueryCustody,
} from "./query-custody.js";
import { queryEnvironment, queryLiveConfigPaths } from "./query-environment.js";
import { collectQueryImages } from "./query-images.js";
import { queryEntryBinding } from "./query-file-binding.js";
import { collectQueryPackages, queryDeadline } from "./query-packages.js";
import { currentStockSealFixture } from "./query-stock-seal-fixture.js";
import { STOCK_DLL_NAME, STOCK_DLL_PARENT } from "./query-stock-directory.js";
import { removeQueryScratch } from "./query-scratch.js";
import { workspaceInspection } from "./workspace-inspection.js";

function unavailable() {
  return new Error(
    "Windows sealed query custody or projection could not be verified.",
  );
}

const QUERY_PHASE_MS = 30_000;
const PACKAGE_COLLECTION_MS = 90_000;
const PACKAGE_VERIFICATION_MS = 120_000;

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

function queryPayloadFailure(receipt, primary, policyReceipt, transport) {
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
      ...(hasNativeExit && {
        nativeStatus,
        ...(transport ? {} : { stage: "query-exit" }),
      }),
      ...(policyReceipt === undefined ? {} : { policyReceipt }),
      custody: { resume, activeProcesses, totalProcesses, exitedBeforeStop },
    },
  );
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

function compactRetirement(receipt) {
  return {
    resume: receipt.resume,
    activeProcesses: receipt.activeProcesses,
    totalProcesses: receipt.totalProcesses,
    ...(receipt.stationRetirement && {
      stationRetirement: receipt.stationRetirement,
    }),
    members: receipt.members.map(({ id, pid, exitCode, exitedBeforeStop }) => ({
      id,
      pid,
      exitCode,
      exitedBeforeStop,
    })),
  };
}

function launchPolicyReceipt(job, retirement) {
  if (job.policy === undefined) return undefined;
  const { resume, activeProcesses, totalProcesses, members } = retirement;
  const primary = members.find(({ id }) => id === 0);
  return Object.freeze({
    generation: Object.freeze({ pid: job.pid, ...job.identity }),
    policy: job.policy,
    ...(job.stockDirectoryRights && {
      stockDirectoryRights: job.stockDirectoryRights,
    }),
    resume,
    activeProcesses,
    totalProcesses,
    ...(retirement.stationRetirement && {
      stationRetirement: retirement.stationRetirement,
    }),
    exitCode: primary.exitCode,
    exitedBeforeStop: primary.exitedBeforeStop,
  });
}

function reconcileFailedRetirement(cause, custody) {
  try {
    assertRetired(cause.retirement);
    custody.receipt = compactRetirement(cause.retirement);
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
  {
    input,
    maxOutput,
    signal,
    verify,
    beforeRelease,
    sampleBeforeRelease,
    custody,
    launch = launchJobProcess,
    suspendedBudget = QUERY_PHASE_MS,
    markPhase,
  },
) {
  signal?.throwIfAborted();
  custody.uncertain = true;
  let job;
  try {
    job = await launch(executable, args, { ...options, signal });
  } catch (cause) {
    if (isJobSetupFailure(cause)) {
      if (cause.retirement) reconcileFailedRetirement(cause, custody);
      else if (provedNoJobPayload(cause)) {
        custody.receipt = { noncreation: true };
        custody.uncertain = false;
      }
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
  let phase;
  let onAbort;
  let onPayloadAbort;
  let payloadDeadline;
  let payloadTimeout;
  let operationFailure;
  let checkingSuspended = true;
  let retirement;
  function retire() {
    retirement ??= job.close();
    return retirement;
  }
  function assertPayloadTime() {
    payloadTimeout?.throwIfAborted();
    if (payloadDeadline !== undefined && performance.now() >= payloadDeadline)
      throw new DOMException(
        "The Windows sealed query payload timed out.",
        "TimeoutError",
      );
  }
  try {
    // At custody the child is still suspended. ACL installation may change
    // file observations, so record the sealed digests now and before release.
    const deadline = performance.now() + suspendedBudget;
    const timeout = AbortSignal.timeout(suspendedBudget);
    const bounded = signal ? AbortSignal.any([signal, timeout]) : timeout;
    phase = queryDeadline(bounded, deadline);
    const aborted = Promise.withResolvers();
    aborted.promise.catch(() => {});
    onAbort = addAbortListener(bounded, () => {
      aborted.reject(bounded.reason);
      // Start retirement even while an in-flight verification or journal
      // exchange is settling. Keep its ownership until the callback returns.
      if (checkingSuspended) retire().catch(() => {});
    });
    const stopped = job.settled.then(() => {
      throw unavailable();
    });
    stopped.catch(() => {});
    const interrupted = [aborted.promise, stopped];
    const isEmpty = input.length === 0;
    try {
      phase();
      await verify(phase);
      await beforeRelease?.(job, phase, bounded);
      phase();
      if (isEmpty) {
        stdin.end();
        await Promise.race([published, completed, ...interrupted]);
      }
      phase();
      if (sampleBeforeRelease !== undefined) {
        await sampleBeforeRelease(phase);
        phase();
      }
      checkingSuspended = false;
      markPhase?.("payload-and-job-retirement");
      // The host can resume the primary before acknowledging release.
      payloadDeadline = performance.now() + QUERY_PHASE_MS;
      payloadTimeout = AbortSignal.timeout(QUERY_PHASE_MS);
      const release = job.release(bounded);
      const payloadExpired = new Promise((_, reject) => {
        onPayloadAbort = addAbortListener(payloadTimeout, () =>
          reject(payloadTimeout.reason),
        );
      });
      await Promise.race([release, payloadExpired, aborted.promise]);
      phase();
      assertPayloadTime();
      if (!isEmpty) stdin.end(input);
      result = await Promise.race([completed, payloadExpired, ...interrupted]);
      phase();
      assertPayloadTime();
      onPayloadAbort[Symbol.dispose]();
      onPayloadAbort = undefined;
    } catch (cause) {
      // Only a pipe failure can yield to the released primary's exit status.
      if (cause !== failures.transport) {
        operationFailure = cause;
        throw cause;
      }
      bounded.throwIfAborted();
    }
  } finally {
    try {
      receipt = await retire();
      assertRetired(receipt);
      custody.receipt = compactRetirement(receipt);
      custody.uncertain = false;
    } catch (cause) {
      // A failed native release or wait may still prove exact retirement.
      // Keep that failure primary while running the normal cleanup.
      if (cause?.code === "ERR_WINDOWS_JOB_SETUP" && cause.retirement)
        reconcileFailedRetirement(cause, custody);
      // The control's precreation stop can precede the sender's checked
      // duplication refusal. Report the native cause after joining both.
      if (cause?.stage === "query-station-duplicate") throw cause;
      if (operationFailure !== undefined) {
        if (custody.uncertain && operationFailure instanceof Error)
          operationFailure.retirementDiagnostic =
            "Windows query retirement was not verified.";
        throw operationFailure;
      }
      throw cause;
    } finally {
      onAbort?.[Symbol.dispose]();
      onPayloadAbort?.[Symbol.dispose]();
      stdin.destroy();
      stdout.destroy();
      stderr.destroy();
    }
  }
  const primary = receipt.members.find(({ id }) => id === 0);
  const policyReceipt = launchPolicyReceipt(job, receipt);
  if (result === undefined) {
    // The collectors and deadline remain live while a pipe failure retires.
    phase();
    assertPayloadTime();
    if (failures.outputLimit !== null) throw failures.outputLimit;
    throw queryPayloadFailure(receipt, primary, policyReceipt, true);
  }
  if (
    receipt.resume !== "resumed" ||
    !primary?.exitedBeforeStop ||
    receipt.totalProcesses !== 1
  )
    throw unavailable();
  // Classify the validated status before input verification and teardown can
  // fail. Those later failures attach bounded diagnostics to this refusal.
  if (primary.exitCode !== 0)
    throw queryPayloadFailure(receipt, primary, policyReceipt, false);
  return {
    stdout: result[0],
    stderr: result[1],
    exitCode: primary.exitCode,
    retirement: receipt,
    policyReceipt,
  };
}

// The production capability admits a stock Git distribution. The native
// probe substitutes the current Node image to observe Windows denial codes.
export function runSealedWindowsQuery(options) {
  return runSealedQuery(options, false);
}

export function probeSealedWindowsQuery(options, measurements) {
  return runSealedQuery(options, true, measurements);
}

// Keep existing components held and remember the first exact miss on each
// optional configuration route. Replaying names also refuses a new alias.
export async function bindQueryLiveConfigs(session, routes) {
  const { paths, isSameDirectory } = workspaceInspection;
  const bindings = [];
  const names = [];
  for (const route of routes) {
    const { root, components } = paths.parts(route);
    let path = root;
    let anchor = await session.openDirectory(root);
    let stat = await anchor.stat();
    for (const [index, name] of components.entries()) {
      const { entry, stats } = await anchor.queryRoutingName(name);
      if (!isSameDirectory(stat, stats)) throw unavailable();
      names.push({ anchor, name, stat, entry });
      if (entry === null) {
        bindings.push({ path: win32.join(path, ...components.slice(index)) });
        break;
      }
      if (
        !entry.admissible ||
        entry.name.toUpperCase() !== name.toUpperCase() ||
        (entry.kind !== "directory" &&
          (entry.kind !== "file" || index !== components.length - 1))
      )
        throw unavailable();
      path = win32.join(path, entry.name);
      anchor =
        entry.kind === "directory"
          ? await anchor.openDirectory(entry.name)
          : await anchor.openFile(entry.name);
      stat = await anchor.stat();
      if (stat.dev !== stats.dev || stat.ino !== entry.ino) throw unavailable();
      if (index === components.length - 1) bindings.push({ path, stat });
    }
  }
  return {
    bindings,
    async verify(phase) {
      for (const { anchor, name, stat, entry } of names) {
        const { entry: current, stats } = await anchor.queryRoutingName(
          name,
          phase,
        );
        if (
          !isSameDirectory(stat, stats) ||
          current?.name !== entry?.name ||
          current?.ino !== entry?.ino ||
          current?.kind !== entry?.kind
        )
          throw unavailable();
      }
    },
  };
}

// Keep verification and cleanup failures bounded when a Job failure is primary.
export async function withQueryProjection(
  { session, entries, custody, verifyInputs, retireProfile },
  prepare,
) {
  let primaryFailure;
  let verificationFailure;
  try {
    const run = await prepare();
    await session.verify();
    try {
      return await run();
    } catch (cause) {
      primaryFailure = cause;
      throw cause;
    } finally {
      if (!custody.uncertain) {
        try {
          let inputFailure;
          try {
            await session.verify({ afterQuery: true });
            await verifyInputs();
          } catch (cause) {
            inputFailure = cause;
            throw cause;
          } finally {
            try {
              await session.finishStockSeal?.();
            } catch (cause) {
              if (inputFailure === undefined) throw cause;
              if (inputFailure instanceof Error)
                inputFailure.stockSealFailure = {
                  stage: cause.stage ?? "query-stock-seal-retirement",
                  nativeStatus: cause.nativeStatus ?? null,
                };
            }
          }
          await session.finishGuards?.();
        } catch (cause) {
          if (primaryFailure === undefined) throw cause;
          verificationFailure = cause;
          if (primaryFailure instanceof Error) {
            primaryFailure.verificationDiagnostic =
              "Windows query input verification failed.";
            if (
              cause?.code === "ERR_WINDOWS_FILESYSTEM_ANCHOR" &&
              cause.stage
            ) {
              const evidence = {
                stage: cause.stage,
                nativeStatus: cause.nativeStatus,
              };
              if (cause.stage.startsWith("query-stock-seal-"))
                primaryFailure.stockSealFailure = evidence;
              else primaryFailure.packageVerification = evidence;
            }
            if (cause?.stockSealFailure !== undefined)
              primaryFailure.stockSealFailure ??= cause.stockSealFailure;
            if (cause?.packageCleanup !== undefined)
              primaryFailure.packageCleanup ??= cause.packageCleanup;
            if (cause?.packageListingClose !== undefined)
              primaryFailure.packageListingClose ??= cause.packageListingClose;
          }
        }
      }
    }
  } catch (cause) {
    if (cause instanceof Error) primaryFailure ??= cause;
    throw cause;
  } finally {
    let projectionSessionClosed = false;
    let retirementFailure;
    try {
      await session.close();
      projectionSessionClosed = true;
      if (!custody.uncertain) {
        try {
          await retireProfile?.(true);
        } catch (cause) {
          if (
            cause?.code !== "ERR_WINDOWS_QUERY_CUSTODY" ||
            cause.profileRetired !== true
          )
            throw cause;
          // A timeout still refuses the query, even if shutdown collected
          // the retirement proof needed for identity-checked scratch cleanup.
          retirementFailure = cause;
          if (primaryFailure === undefined) primaryFailure = cause;
          else attachProfileCleanup(primaryFailure, cause);
        }
        await removeQueryScratch(entries);
      }
    } catch (cause) {
      custody.cleanupUnproven = true;
      // The Job host can prove noncreation independently of projection
      // closure. Keep the projection if its closure failed.
      if (
        !projectionSessionClosed &&
        !custody.uncertain &&
        custody.receipt?.noncreation === true
      ) {
        try {
          await retireProfile?.(false);
        } catch (cleanup) {
          attachProfileCleanup(primaryFailure ?? cause, cleanup);
        }
      }
      if (primaryFailure === undefined) throw cause;
      attachProfileCleanup(primaryFailure, cause);
      if (primaryFailure instanceof Error) {
        if (cause?.hostCleanupDiagnostic !== undefined)
          primaryFailure.hostCleanupDiagnostic ??= cause.hostCleanupDiagnostic;
        if (cause?.packageCleanup !== undefined)
          primaryFailure.packageCleanup ??= cause.packageCleanup;
        primaryFailure.cleanupDiagnostic =
          "Windows query scratch cleanup failed.";
        if (
          cause?.code === "ERR_WINDOWS_FILESYSTEM_ANCHOR" &&
          cause.reason === "package-retirement" &&
          cause.nativeStatus !== undefined
        ) {
          primaryFailure.packageCleanup ??= {
            stage: cause.stage,
            nativeStatus: cause.nativeStatus,
          };
        }
      }
    }
    // Checked close can drain a refusal after verification has returned.
    if (
      primaryFailure instanceof Error &&
      verificationFailure?.latePackageFailure !== undefined
    )
      primaryFailure.latePackageFailure ??=
        verificationFailure.latePackageFailure;
    if (retirementFailure !== undefined && retirementFailure === primaryFailure)
      throw retirementFailure;
  }
}

// Private read-only launch primitive. The caller owns the query and supplies a
// complete projection manifest and the live paths to exclude from scratch.
async function runSealedQuery(
  {
    binary,
    excluded,
    files,
    directories,
    command,
    verifyInputs,
    signal,
    decoy,
    taskPath,
    taskDirectory,
    liveInputs = [],
    sharedProbe,
    verifyProfile,
  },
  probe,
  measurements,
) {
  if (
    process.platform !== "win32" ||
    process.arch !== "x64" ||
    (!probe && decoy !== undefined)
  )
    throw unavailable();
  const custody = { uncertain: false };
  const markPhase = measurements?.markPhase;
  markPhase?.("setup");
  const control = { uncertain: false };
  const entries = [];
  const temp = await realpath(tmpdir());
  signal?.throwIfAborted();
  let ledger;
  try {
    ledger = await openQueryCustody({
      excluded: [temp, ...excluded.map(({ path }) => path)],
      excludedBindings: excluded
        .filter(({ stat }) => stat !== undefined)
        .map(queryEntryBinding),
      taskPath: taskDirectory?.path ?? taskPath,
      taskBinding:
        taskDirectory === undefined ? null : queryEntryBinding(taskDirectory),
      signal,
    });
  } catch (cause) {
    if (cause?.code === "ERR_WINDOWS_QUERY_CUSTODY" && !cause.profileRetired)
      cause.queryCleanupUnproven = true;
    throw cause;
  }
  let session;
  let authorized = false;
  let bindingUnacknowledged = false;
  let primaryFailure;
  let packageInventory;
  let liveConfigBindings;
  const stockReaders = new Map();
  let retiredJob;
  let fixtureSourceAnchor;
  const stockFixture = probe ? undefined : currentStockSealFixture();
  const observeStock =
    stockFixture?.mode === "sample" ? stockFixture.observe : undefined;

  async function retireProfile(projectionSessionClosed) {
    if (control.uncertain) throw unavailable();
    if (ledger.profileRetired) return;
    if (bindingUnacknowledged) {
      await closeQueryCustody(ledger);
      return;
    }
    if (authorized) {
      if (custody.receipt === undefined) throw unavailable();
      await ledger.record("retired", {
        receipt: {
          projectionSessionClosed,
          primary: custody.receipt,
          control: control.receipt ?? null,
        },
      });
    }
    await ledger.finish();
  }

  const policyReceipt = (primary) =>
    Object.freeze({
      primary,
      control: control.policyReceipt ?? null,
      profileRetired: ledger.profileRetired,
    });

  async function prepare() {
    signal?.throwIfAborted();
    if (liveInputs.length > 512) throw unavailable();
    const profile = ledger.profile;
    if (probe)
      await verifyProfile?.({
        sid: profile.sid,
        packagePath: profile.package.path,
        applicationPath: profile.storage.path,
      });
    const filesystem = await session.generation();
    bindingUnacknowledged = true;
    const handle = await ledger.bindFilesystem(filesystem);
    bindingUnacknowledged = false;
    await session.bindOwnedPackage(handle, profile.package);
    const { paths: nativePaths, identity } = workspaceInspection;
    const task =
      taskDirectory ?? (taskPath === undefined ? null : { path: taskPath });
    const sourceExclusions = task === null ? excluded : [...excluded, task];
    async function openOutside(path, phase, exclusions = sourceExclusions) {
      if (
        exclusions.some((entry) =>
          nativePaths.withinIgnoringCase(entry.path, path),
        )
      )
        throw unavailable();
      const identities = new Set(
        exclusions
          .map(
            (entry) => entry.identity ?? (entry.stat && identity(entry.stat)),
          )
          .filter(Boolean)
          .map((parts) => parts.join(":")),
      );
      const { root, components } = nativePaths.parts(path);
      let ancestor = await session.openDirectory(root, phase);
      for (const component of [null, ...components]) {
        if (component !== null)
          ancestor = await ancestor.openDirectory(component, phase);
        if (identities.has(identity(await ancestor.stat(phase)).join(":")))
          throw unavailable();
      }
      return ancestor;
    }

    const tempDirectory = await openOutside(temp);
    const packages = win32.dirname(profile.package.path);
    const shared = new Set([
      profile.userProfile,
      profile.local,
      profile.roaming,
      temp,
    ]);
    const liveConfigs = probe ? [] : queryLiveConfigPaths(profile);
    async function openStockDirectory(path) {
      liveConfigBindings = await bindQueryLiveConfigs(session, liveConfigs);
      const stricter = [
        ...sourceExclusions,
        ...liveInputs,
        ...liveConfigs.map((path) => ({ path })),
        ...liveConfigBindings.bindings,
      ];
      for (const route of new Set([...shared, packages])) {
        const canonical = await realpath(route);
        const anchor =
          route === temp
            ? tempDirectory
            : await session.openDirectory(canonical);
        stricter.push(
          { path: route },
          { path: canonical, stat: await anchor.stat() },
        );
      }
      if (
        stricter.some((entry) =>
          nativePaths.withinIgnoringCase(path, entry.path),
        )
      )
        throw unavailable();
      return openOutside(path, undefined, stricter);
    }

    const fixtureSource = stockFixture?.source;
    const {
      images,
      executable,
      windowsDirectory,
      system32,
      sourceDirectory,
      stockDirectoryAnchor,
    } = await collectQueryImages(binary, {
      excluded: sourceExclusions,
      openOutside: probe ? openOutside : openStockDirectory,
      ...(fixtureSource !== undefined && {
        async openFixtureSource() {
          fixtureSourceAnchor = await session.openFile(fixtureSource.path);
          return fixtureSourceAnchor;
        },
      }),
      probe,
      signal,
    });
    let stockDirectory;
    if (!probe) {
      const { volume, fileId } = queryEntryBinding({
        path: sourceDirectory,
        kind: "directory",
        stat: await stockDirectoryAnchor.stat(),
      });
      stockDirectory = Object.freeze({ path: sourceDirectory, volume, fileId });
    }
    if (probe) shared.add(sourceDirectory);
    signal?.throwIfAborted();
    const scratchName = `agent-runner-query-${randomBytes(16).toString("hex")}`;
    const scratch = win32.join(temp, scratchName);
    const paths = new Map();
    const sealed = [];

    async function create(parent, name, kind, stock = false) {
      const path = win32.join(parent.path, name);
      const { anchor, stat } = stock
        ? await parent.anchor.createStockSeal(name, profile.sid)
        : await parent.anchor.createScratch(
            name,
            kind === "directory" ? kind : "file",
          );
      entries.push({ path, kind, stat });
      return { path, kind, anchor, stat };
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
    const projection = [...files, ...images];
    const manifestImages = new Set(images);
    if (stockFixture?.mode === "reparse" || stockFixture?.mode === "sample") {
      const index = projection.findIndex(
        (image) =>
          manifestImages.has(image) && image.stockName === STOCK_DLL_NAME,
      );
      if (index === -1) throw unavailable();
      projection.unshift(...projection.splice(index, 1));
    }
    for (const image of projection) {
      const { bytes, kind = "data" } = image;
      const stockName = manifestImages.has(image) ? image.stockName : undefined;
      const relative =
        stockName === undefined
          ? image.path
          : `${STOCK_DLL_PARENT}/${stockName}`;
      signal?.throwIfAborted();
      const parts = relative.split("/");
      const name = parts.pop();
      assertComponent(name);
      const parent = await directory(parts.join("/"));
      if (paths.has(relative) || stockReaders.has(stockName))
        throw unavailable();
      const file = await create(parent, name, kind, stockName !== undefined);
      try {
        let projectedBytes = bytes;
        if (stockFixture?.mode === "content" && stockName === STOCK_DLL_NAME) {
          projectedBytes = Buffer.from(bytes);
          projectedBytes[0] ^= 0xff;
        }
        await file.anchor.write(projectedBytes, () => signal?.throwIfAborted());
      } finally {
        await file.anchor.close();
      }
      // Drop data-write access before the child opens the file. The read
      // anchor must still identify the entry whose exclusive handle wrote it.
      const anchor =
        stockName === undefined
          ? await parent.anchor.openFile(name)
          : await parent.anchor.reopenStockSeal(name);
      const stat = await anchor.stat();
      if (
        identity(stat).join(":") !== identity(file.stat).join(":") ||
        stat.nlink !== file.stat.nlink
      )
        throw unavailable();
      if (stockName !== undefined) {
        stockReaders.set(stockName, {
          anchor,
          binding: {
            ...queryEntryBinding({ path: file.path, kind, stat }),
            parentId: queryEntryBinding(parent).fileId,
          },
          length: bytes.length,
          digest: digest(bytes),
        });
      }
      paths.set(relative, { ...file, anchor });
      sealed.push({ anchor, bytes });
    }

    const projected = (relative) => {
      if (!paths.has(relative)) throw unavailable();
      return paths.get(relative).path;
    };
    const { args, input, maxOutput, env = {} } = command(projected);
    const osEnv = queryEnvironment(env, {
      probe,
      projected,
      profile,
      windowsDirectory,
      system32,
    });
    let decoyBinding = null;
    let decoyAnchor;
    if (decoy !== undefined) {
      if (
        !probe ||
        !Buffer.isBuffer(decoy.bytes) ||
        decoy.stat?.nlink !== 1n ||
        decoy.bytes.length < 1 ||
        decoy.bytes.length > 256 ||
        !excluded.some(({ path }) =>
          nativePaths.withinIgnoringCase(path, decoy.path),
        )
      )
        throw unavailable();
      decoyAnchor = await session.openFile(decoy.path);
      const stat = await decoyAnchor.stat();
      const expected = queryEntryBinding({
        path: decoy.path,
        kind: "data",
        stat: decoy.stat,
      });
      const observed = queryEntryBinding({
        path: decoy.path,
        kind: "data",
        stat,
      });
      if (
        expected.volume !== observed.volume ||
        expected.fileId !== observed.fileId ||
        expected.creationTime !== observed.creationTime ||
        expected.links !== observed.links
      )
        throw unavailable();
      const read = await decoyAnchor.read({
        maxBytes: decoy.bytes.length,
        links: "single",
      });
      if (!read.bytes.equals(decoy.bytes)) throw unavailable();
      // Release the pre-ACL content observation. ACL installation updates
      // metadata, and the post-control recheck records a fresh observation.
      await decoyAnchor.close();
      decoyAnchor = await session.openFile(decoy.path);
      await decoy.session.verify();
      decoyBinding = { ...expected, bytes: decoy.bytes.toString("base64") };
    }
    const inventoryPhase = queryDeadline(
      signal,
      performance.now() + PACKAGE_COLLECTION_MS,
    );
    markPhase?.("collection");
    packageInventory = await collectQueryPackages(
      await openOutside(packages, inventoryPhase),
      profile.package,
      inventoryPhase,
    );
    markPhase?.("setup-after-collection");
    if (sharedProbe !== undefined) {
      const { parent, child } = sharedProbe;
      if (
        !probe ||
        !excluded.some(({ path }) =>
          nativePaths.withinIgnoringCase(path, parent),
        )
      )
        throw unavailable();
      await session.openDirectory(parent);
      await session.openFile(child);
      if (win32.dirname(child) !== parent) throw unavailable();
      shared.add(parent);
    }
    const restriction = {
      profile,
      control: false,
      decoy: decoyBinding,
      shared: [...shared],
      packages: packageInventory.request,
      sharedProbe: sharedProbe?.child ?? null,
      liveConfigs,
      liveInputs: liveInputs.map(({ path }) => path),
      // Keep the scratch root last. It remains held through launch and
      // verified closure, as do every projected directory and file.
      entries: [...entries].reverse().map(queryEntryBinding),
    };
    const options = {
      cwd: scratch,
      env: osEnv,
      streams: true,
      ...(decoyBinding !== null &&
        measurements?.loseStationReply && {
          testFailure: "station-reply-loss",
        }),
      async authorizeCreation(host) {
        authorized = true;
        await ledger.record("authorize", { host });
      },
      restriction: {
        ...restriction,
        ...(stockDirectory === undefined
          ? {}
          : {
              stockDirectory,
              stockImages: [...stockReaders.values()].map(
                ({ binding }) => binding,
              ),
            }),
      },
    };
    const verify = async (phase) => {
      markPhase?.("custody");
      await packageInventory.verify(phase);
      for (const { anchor, bytes } of sealed) {
        signal?.throwIfAborted();
        const stats = await anchor.stat(phase);
        const read = await anchor.readDigest(
          { maxBytes: bytes.length, links: "single" },
          stats,
          undefined,
          phase,
        );
        if (read.digest !== digest(bytes))
          throw Object.assign(anchorError("changed"), {
            stage: "query-projection-digest",
          });
      }
      await session.verify(undefined, phase);
      await session.verifyPackageGuards(phase);
      if (stockReaders.size !== 0) await session.verifyStockSeal(phase);
    };

    const beforeRelease = async (job, phase, bounded) => {
      markPhase?.("pre-release");
      let stationRetirement;
      if (decoyBinding !== null) {
        await verifyControl(
          projected(executable),
          args,
          {
            ...options,
            testFailure: undefined,
            probeControlRelease:
              measurements?.verifyControlRelease !== undefined,
            restriction: {
              ...restriction,
              control: true,
            },
            authorizeCreation: (host) =>
              ledger.record("authorize-control", { host }, phase),
            offerStation: (recipient) =>
              job.duplicateStation(recipient, bounded),
          },
          control,
          bounded,
          measurements?.verifyControlRelease,
        );
        stationRetirement = await job.settleStation(bounded);
        const read = await decoyAnchor.read(
          { maxBytes: decoy.bytes.length, links: "single" },
          phase,
        );
        if (!read.bytes.equals(decoy.bytes)) throw unavailable();
        await decoy.session.verify(undefined, phase);
        await session.verify(undefined, phase);
      }
      await verifyInputs();
      await ledger.record(
        "release",
        {
          primary: {
            pid: job.pid,
            ...job.identity,
            jobMembership: "sole-suspended-primary",
            policy: job.policy,
          },
          ...(stationRetirement && {
            stationRetirement,
            controlRetirement: control.receipt,
          }),
        },
        phase,
      );
      // The control only witnesses the bound decoy. The held observations
      // and continuous package watches still cover the inventory proved at
      // custody, including changes restored before this guard check.
      await stockDirectoryAnchor?.proveProtectedImageSource(phase);
      await liveConfigBindings?.verify(phase);
      await session.verifyPackageGuards(phase);
      if (stockReaders.size !== 0) await session.verifyStockSeal(phase);
    };
    return () => {
      markPhase?.("suspended-probe");
      const job = runJob(projected(executable), args, options, {
        input,
        maxOutput,
        signal,
        verify,
        beforeRelease,
        ...(stockReaders.size !== 0 && {
          async sampleBeforeRelease(phase) {
            if (observeStock !== undefined)
              await stockReaders
                .get(STOCK_DLL_NAME)
                .anchor.proveReadOnlyMapping(phase);
            await session.sampleStockBeforeRelease(stockReaders.keys(), phase);
          },
        }),
        custody,
        suspendedBudget: PACKAGE_VERIFICATION_MS,
        markPhase,
      });
      return job.then((result) => {
        retiredJob = result;
        return result;
      });
    };
  }
  try {
    try {
      session = await openWindowsQueryFilesystem({
        onQueryWork: measurements?.onQueryWork,
        stockFixture: ["content", "source"].includes(stockFixture?.mode)
          ? undefined
          : stockFixture?.mode,
      });
    } catch (cause) {
      try {
        await retireProfile(false);
      } catch (cleanup) {
        custody.cleanupUnproven = true;
        attachProfileCleanup(cause, cleanup);
      }
      throw cause;
    }
    const result = await withQueryProjection(
      {
        session: {
          async verify({ afterQuery = false } = {}) {
            markPhase?.(afterQuery ? "post-query" : "prelaunch");
            // Cancellation refuses launch but does not cancel the post-Job
            // checks needed before cleanup.
            const phase = queryDeadline(
              afterQuery ? undefined : signal,
              performance.now() + PACKAGE_VERIFICATION_MS,
            );
            await packageInventory.verify(phase);
            if (
              afterQuery &&
              retiredJob !== undefined &&
              stockReaders.size !== 0
            ) {
              const fixtureSource = stockFixture?.source;
              if (fixtureSource !== undefined) {
                if (fixtureSourceAnchor === undefined) throw unavailable();
                await fixtureSource.drift(retiredJob.retirement);
              }
              const admitted = await session
                .verifyRetiredStock(
                  new Map(
                    [...stockReaders].map(([name, { binding }]) => [
                      name,
                      binding,
                    ]),
                  ),
                  retiredJob.retirement,
                  phase,
                )
                .catch((cause) => {
                  if (
                    fixtureSource !== undefined &&
                    session.verificationFile(cause) === fixtureSourceAnchor
                  )
                    fixtureSource.refused(cause);
                  throw cause;
                });
              if (observeStock !== undefined) {
                observeStock("images", admitted);
                const reader = stockReaders.get(STOCK_DLL_NAME);
                const readback = await reader.anchor.readback(
                  reader.length,
                  phase,
                );
                observeStock("readback", {
                  ...readback,
                  expectedDigest: reader.digest,
                  expectedLength: reader.length,
                });
              }
            } else {
              await session.verify(undefined, phase);
            }
            await liveConfigBindings?.verify(phase);
            await session.verifyPackageGuards(phase);
            if (stockReaders.size !== 0) await session.verifyStockSeal(phase);
          },
          async finishStockSeal() {
            if (stockReaders.size === 0) return;
            await session.verifyStockSeal(
              queryDeadline(undefined, performance.now() + 10_000),
              true,
            );
            observeStock?.("fenced", true);
          },
          async finishGuards() {
            await session.finishPackageGuards(
              queryDeadline(undefined, performance.now() + 10_000),
            );
          },
          async close() {
            markPhase?.("cleanup");
            const results = await Promise.allSettled([
              session.close(),
              decoy?.session.close(),
            ]);
            const failure = results.find(({ status }) => status === "rejected");
            if (failure) throw failure.reason;
          },
        },
        entries,
        custody,
        verifyInputs,
        retireProfile,
      },
      prepare,
    );
    observeStock?.("job", result);
    return {
      ...result,
      profileRetired: ledger.profileRetired,
      policyReceipt: policyReceipt(result.policyReceipt),
    };
  } catch (cause) {
    if (
      cause?.code === "ERR_WINDOWS_QUERY_NATIVE_EXIT" &&
      cause.stage === "query-exit"
    ) {
      if (!probe) cause.stage = "git-exit";
      cause.policyReceipt = policyReceipt(cause.policyReceipt);
    }
    if (
      custody.uncertain ||
      control.uncertain ||
      custody.cleanupUnproven ||
      (cause?.code === "ERR_WINDOWS_QUERY_CUSTODY" && !ledger.profileRetired)
    ) {
      if (cause instanceof Error) cause.queryCleanupUnproven = true;
      else cause = Object.assign(unavailable(), { queryCleanupUnproven: true });
    }
    if (probe && cause instanceof Error && custody.receipt?.stationRetirement) {
      cause.stationRetirement = custody.receipt.stationRetirement;
      cause.primaryResume = custody.receipt.resume;
      cause.controlNoncreation = control.receipt?.noncreation === true;
    }
    primaryFailure = cause;
    throw cause;
  } finally {
    await closeQueryCustody(ledger, primaryFailure);
    if (primaryFailure instanceof Error && ledger.profileRetired)
      primaryFailure.profileRetired = true;
  }
}

async function verifyControl(
  file,
  args,
  options,
  custody,
  signal,
  verifyRelease,
) {
  signal.throwIfAborted();
  custody.uncertain = true;
  let job;
  try {
    job = await launchJobProcess(file, args, { ...options, signal });
  } catch (cause) {
    if (cause?.retirement !== undefined && cause.retirement !== null)
      reconcileFailedRetirement(cause, custody);
    else if (provedNoJobPayload(cause)) {
      custody.receipt = { noncreation: true };
      custody.uncertain = false;
    }
    throw cause;
  }

  try {
    try {
      await verifyRelease?.(
        () => job.release(signal),
        () => job.probeRelease(signal),
      );
    } finally {
      let receipt;
      let denial;
      try {
        receipt = await job.close();
      } catch (cause) {
        if (cause?.stage !== "query-control-release" || !cause.retirement)
          throw cause;
        receipt = cause.retirement;
        denial = cause;
      }
      assertRetired(receipt);
      if (
        receipt.resume !== "not-attempted" ||
        receipt.totalProcesses !== 1 ||
        receipt.stationRetirement !== "duplicate-closed"
      )
        throw unavailable();
      custody.receipt = compactRetirement(receipt);
      custody.policyReceipt = launchPolicyReceipt(job, receipt);
      custody.uncertain = false;
      const [member] = receipt.members;
      if (
        member.exitedBeforeStop ||
        member.exitCode !== receipt.terminationCode
      )
        throw unavailable();
      if (denial !== undefined) throw denial;
    }
  } finally {
    for (const stream of Object.values(job.streams)) stream.destroy();
  }
}
