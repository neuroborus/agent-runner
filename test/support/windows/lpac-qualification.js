import { AsyncLocalStorage } from "node:async_hooks";
import { randomBytes } from "node:crypto";
import { realpathSync } from "node:fs";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { win32 } from "node:path";

import {
  launchJobProcess,
  provedNoJobPayload,
} from "../../../src/platform/windows/job-launch.js";
import { openWindowsQueryFilesystem } from "../../../src/platform/windows/filesystem.js";
import { queryEntryBinding } from "../../../src/platform/windows/query-file-binding.js";
import { removeQueryScratch } from "../../../src/platform/windows/query-scratch.js";
import { runQueryHostScript } from "../../../src/platform/windows/query-host-script.js";
import { workspaceInspection } from "../../../src/platform/windows/workspace-inspection.js";

import { PROFILE_SCRIPT, profilelessHost } from "./lpac-native.js";

const LAB_ROOT = "AGENT_RUNNER_TEST_WINDOWS_LPAC_ROOT";
const PACKAGE_SID = /^S-1-15-2-(?:\d{1,10}-){6}\d{1,10}$/u;
const GIT_ARGS = ["--no-pager", "--no-replace-objects", "cat-file", "--batch"];
const MAX_FIXTURE_ENTRIES = 256;
const DRIVE_PATH = /^[A-Za-z]:\\/u;
const context = new AsyncLocalStorage();
const refusedBeforeLaunch = new WeakSet();
let isPreloadRequested = false;
let isLauncherSelected = false;

export function requestLpacQualification() {
  isPreloadRequested = true;
}

export function selectLpacLauncher() {
  isLauncherSelected = true;
}

function refusal(stage, reason, nativeStatus = null) {
  return Object.assign(
    new Error(`Windows LPAC qualification refused (${reason}).`),
    {
      code: "ERR_WINDOWS_LPAC_QUALIFICATION",
      qualification: { stage, reason, nativeStatus },
    },
  );
}

async function confinedTemp() {
  const root = process.env[LAB_ROOT];
  try {
    const temp = tmpdir();
    if (
      !DRIVE_PATH.test(root ?? "") ||
      root !== (await realpath(root)) ||
      !DRIVE_PATH.test(temp) ||
      process.env.TEMP !== temp ||
      process.env.TMP !== temp ||
      temp !== (await realpath(temp)) ||
      !workspaceInspection.paths.withinIgnoringCase(root, temp)
    )
      throw refusal("pre-setup", "unconfined-temp");
    return { root, temp };
  } catch {
    throw refusal("pre-setup", "unconfined-temp");
  }
}

export function lpacQualification(kind, run) {
  return (t) => withLpacQualification(t, kind, () => run(t));
}

async function withLpacQualification(t, kind, run) {
  if (process.platform !== "win32" || process.arch !== "x64") return run();
  if (!isPreloadRequested && process.env[LAB_ROOT] === undefined) return run();
  if (!isLauncherSelected) throw refusal("pre-setup", "missing-selection");
  const { root, temp } = await confinedTemp();
  const session = await openWindowsQueryFilesystem();
  const state = {
    t,
    kind,
    session,
    temp,
    decoy: null,
    isQueryUnsettled: false,
    isSessionClosed: false,
    qualified: 0,
  };
  let failed = false;
  try {
    await session.openDirectory(root);
    state.tempAnchor = await session.openDirectory(temp);
    await session.verify();
    const result = await context.run(state, run);
    if (state.qualified !== 1)
      throw refusal("qualification", "missing-qualified-launch");
    return result;
  } catch (cause) {
    failed = true;
    throw cause;
  } finally {
    try {
      await session.close();
      state.isSessionClosed = true;
    } catch {
      const error = refusal(
        "cleanup",
        "qualification-session-retirement-unproven",
      );
      if (!failed) throw error;
      t.diagnostic(error.message);
    }
  }
}

// Use the original allocation identity for the qualified cases. Ordinary
// fixture callers keep their existing temporary directory lifecycle.
export async function createLpacFixture(prefix) {
  const state = context.getStore();
  if (state === undefined) {
    const path = await mkdtemp(
      win32.join(realpathSync.native(tmpdir()), prefix),
    );
    return { path, cleanup: () => rm(path, { recursive: true, force: true }) };
  }
  const name = `agent-runner-query-${randomBytes(16).toString("hex")}`;
  const { stat } = await state.tempAnchor.createScratch(name, "directory");
  const path = win32.join(state.temp, name);
  const root = { path, kind: "directory", stat };
  return {
    path,
    async cleanup() {
      if (state.isQueryUnsettled || !state.isSessionClosed)
        throw refusal("cleanup", "fixture-custody-unproven");
      try {
        await removeLpacFixture(root);
      } catch {
        throw refusal("cleanup", "fixture-removal-unproven");
      }
    },
  };
}

async function removeLpacFixture(root) {
  const session = await workspaceInspection.openSession();
  const entries = [];
  const anchors = [];
  async function collect(parent, path) {
    const { entries: children } = await parent.list();
    for (const { name, kind, ino, admissible } of children) {
      if (
        !admissible ||
        entries.length >= MAX_FIXTURE_ENTRIES ||
        (kind !== "directory" && kind !== "file")
      )
        throw refusal("cleanup", "fixture-inventory-unproved");
      const directory = kind === "directory";
      const anchor = directory
        ? await parent.openDirectory(name)
        : await parent.openFile(name);
      anchors.push(anchor);
      const stat = await anchor.stat();
      if (stat.ino !== ino || (!directory && stat.nlink !== 1n))
        throw refusal("cleanup", "fixture-inventory-unproved");
      const childPath = win32.join(path, name);
      entries.push({ path: childPath, kind: directory ? kind : "data", stat });
      if (directory) await collect(anchor, childPath);
    }
  }
  try {
    const anchor = await session.openDirectory(root.path);
    if (!workspaceInspection.isSameDirectory(root.stat, await anchor.stat()))
      throw refusal("cleanup", "fixture-identity-changed");
    await collect(anchor, root.path);
    await session.verify();
    for (const child of anchors.reverse()) await child.close();
    // Keep the root and its parent chain held while the native remover binds
    // and deletes each descendant. The root is re-bound for its own deletion.
    await removeQueryScratch(entries, { ignoreReadOnly: true });
  } finally {
    await session.close();
  }
  await removeQueryScratch([root]);
}

export async function withLpacDecoy(path, run) {
  const state = context.getStore();
  if (state === undefined) return run();
  if (!workspaceInspection.paths.withinIgnoringCase(state.temp, path))
    throw refusal("pre-setup", "unconfined-decoy");
  const anchor = await state.session.openFile(path);
  try {
    const stat = await anchor.stat();
    if (stat.nlink !== 1n) throw refusal("pre-setup", "unconfined-decoy");
    state.decoy = {
      anchor,
      binding: queryEntryBinding({ path, kind: "data", stat }),
    };
    return await run();
  } finally {
    state.decoy = null;
    await anchor.close();
  }
}

async function requireAbsentProfile(name, sid, stage) {
  let evidence;
  try {
    evidence = JSON.parse(
      await runQueryHostScript(PROFILE_SCRIPT, { name, sid }),
    );
  } catch {
    throw refusal(stage, "profile-evidence-unavailable");
  }
  if (
    !Number.isInteger(evidence?.status) ||
    evidence.status < 0 ||
    evidence.status > 0xffffffff
  )
    throw refusal(stage, "profile-evidence-unavailable");
  if (evidence.status !== 0)
    throw refusal("derive-sid", "native-refusal", evidence.status);
  if (!PACKAGE_SID.test(evidence.sid) || (sid !== null && sid !== evidence.sid))
    throw refusal(stage, "profile-evidence-unavailable");
  if (evidence.absent !== true)
    throw refusal(stage, "profile-absence-unproven");
  return evidence.sid;
}

function assertStockQuery(state, file, args, options) {
  const { cwd, restriction, streams } = options;
  const relative = win32.relative(cwd, file);
  const isExpected =
    state.kind === "node"
      ? /^distribution\\node\.exe$/iu.test(relative) &&
        args.length === 6 &&
        args[0] === "--input-type=commonjs" &&
        args[1] === "--eval" &&
        args[3] === "--" &&
        args[5] === state.decoy.binding.path
      : /^distribution\\ucrt64\\bin\\git\.exe$/iu.test(relative) &&
        args.length === GIT_ARGS.length &&
        GIT_ARGS.every((arg, index) => arg === args[index]);
  if (
    !isExpected ||
    !streams ||
    restriction === undefined ||
    win32.dirname(cwd) !== state.temp ||
    !/^agent-runner-query-[0-9a-f]{32}$/u.test(win32.basename(cwd)) ||
    !restriction.entries.every(({ path }) =>
      workspaceInspection.paths.withinIgnoringCase(cwd, path),
    )
  )
    throw refusal("job-launch", "unexpected-query");
}

function qualifiedRetirement(receipt) {
  if (
    receipt?.activeProcesses !== 0 ||
    receipt.totalProcesses !== 1 ||
    receipt.members.length !== 1 ||
    receipt.members[0].id !== 0 ||
    receipt.truncated ||
    receipt.capped ||
    receipt.unverified !== 0
  )
    return null;
  const {
    resume,
    terminationCode,
    activeProcesses,
    totalProcesses,
    truncated,
    capped,
    unverified,
  } = receipt;
  const { id, exitCode, exitedBeforeStop } = receipt.members[0];
  return {
    resume,
    terminationCode,
    activeProcesses,
    totalProcesses,
    truncated,
    capped,
    unverified,
    members: [{ id, exitCode, exitedBeforeStop }],
  };
}

function redactJobError(cause, receipt, isRetired) {
  // The launcher validated the frame. Project only bounded failure details,
  // and strip native causes, PIDs and image paths from both error paths.
  return Object.assign(new Error("The Windows qualification Job failed."), {
    code: isRetired ? cause.code : "ERR_WINDOWS_LPAC_QUALIFICATION",
    stage: cause.stage ?? "job-launch",
    error: cause.error ?? null,
    ...(cause.reason === undefined ? {} : { reason: cause.reason }),
    ...(cause.ownershipDiagnostic === undefined
      ? {}
      : {
          ownershipDiagnostic: cause.ownershipDiagnostic,
        }),
    retirement: receipt,
  });
}

function record(state, { isControl, receipt, failure, hasCustody }, profiles) {
  const primary = receipt?.members[0];
  state.t.diagnostic(
    JSON.stringify({
      qualification: isControl
        ? "profileless-appcontainer-control"
        : "profileless-lpac",
      profiles,
      policy: hasCustody
        ? isControl
          ? "package-capability-and-decoy-read-verified"
          : "package-capability-and-lpac-verified"
        : null,
      stage: failure?.stage ?? "retired",
      nativeStatus:
        failure?.error ?? (primary?.exitedBeforeStop ? primary.exitCode : null),
      custody:
        receipt === null
          ? null
          : {
              resume: receipt.resume,
              activeProcesses: receipt.activeProcesses,
              totalProcesses: receipt.totalProcesses,
              exitedBeforeStop: primary.exitedBeforeStop,
            },
    }),
  );
}

async function verifyDecoy(state) {
  const { anchor, binding } = state.decoy;
  try {
    const current = queryEntryBinding({
      path: binding.path,
      kind: binding.kind,
      stat: await anchor.stat(),
    });
    if (Object.keys(binding).some((key) => current[key] !== binding[key]))
      throw refusal("decoy", "decoy-binding-changed");
    await state.session.verify();
  } catch {
    throw refusal("decoy", "decoy-binding-unproven");
  }
}

async function launchProfileless(
  state,
  attempts,
  file,
  args,
  options,
  sid,
  isControl,
) {
  const testHost = profilelessHost({
    sid,
    decoy: state.decoy?.binding ?? null,
    isControl,
  });
  const attempt = {
    isControl,
    receipt: null,
    failure: null,
    isRetired: false,
    hasCustody: false,
  };
  attempts.push(attempt);

  function fail(cause) {
    attempt.receipt = qualifiedRetirement(cause.retirement);
    attempt.isRetired =
      (attempt.receipt !== null &&
        (!isControl || attempt.receipt.resume === "not-attempted")) ||
      (!attempt.hasCustody &&
        cause.retirement == null &&
        (cause.code === "ERR_WINDOWS_JOB_SETUP" || provedNoJobPayload(cause)));
    attempt.failure = redactJobError(cause, attempt.receipt, attempt.isRetired);
    return attempt.failure;
  }

  let job;
  try {
    job = await launchJobProcess(file, args, { ...options, testHost });
  } catch (cause) {
    throw fail(cause);
  }
  attempt.hasCustody = true;
  let closing;
  const close = () =>
    (closing ??= job.close().then(
      (receipt) => {
        attempt.receipt = qualifiedRetirement(receipt);
        attempt.isRetired =
          attempt.receipt !== null &&
          (!isControl || attempt.receipt.resume === "not-attempted");
        if (!attempt.isRetired) {
          attempt.failure = redactJobError(
            { stage: "retirement" },
            attempt.receipt,
            false,
          );
          throw attempt.failure;
        }
        return attempt.receipt;
      },
      (cause) => {
        throw fail(cause);
      },
    ));
  return {
    ...job,
    close,
    async release(signal) {
      if (state.decoy !== null) await verifyDecoy(state);
      signal?.throwIfAborted();
      try {
        await job.release();
      } catch (cause) {
        throw redactJobError(
          cause,
          qualifiedRetirement(cause.retirement),
          false,
        );
      }
    },
  };
}

async function finishQualification(state, attempts, name, sid) {
  let profiles = "post-run-unproven";
  try {
    // The control and LPAC primary share the SID. Wait for proof about both
    // Jobs before treating any profile observation as post-run evidence.
    if (!attempts.every(({ isRetired }) => isRetired))
      throw refusal("cleanup", "job-retirement-unproven");
    await requireAbsentProfile(name, sid, "post-run-profile");
    profiles = "absent-before-and-after";
    if (state.decoy !== null) await verifyDecoy(state);
    state.isQueryUnsettled = false;
  } finally {
    for (const attempt of attempts) record(state, attempt, profiles);
  }
}

export async function launchLpacQuery(file, args, options) {
  const state = context.getStore();
  if (state === undefined || (state.kind === "node" && state.decoy === null))
    return launchJobProcess(file, args, options);
  try {
    assertStockQuery(state, file, args, options);
    await state.session.verify();
    const name = `agent-runner-qualification-${randomBytes(16).toString("hex")}`;
    const sid = await requireAbsentProfile(name, null, "pre-run-profile");
    const attempts = [];
    state.isQueryUnsettled = true;

    async function finish(failure) {
      try {
        await finishQualification(state, attempts, name, sid);
      } catch (cause) {
        if (failure === undefined) throw cause;
        failure.cleanupDiagnostic =
          "Windows qualification cleanup was not verified.";
        // A setup code alone would allow the sealed-query owner to delete
        // scratch even when profile absence or decoy custody is unproved.
        failure.code = "ERR_WINDOWS_LPAC_QUALIFICATION";
      }
      if (failure !== undefined) throw failure;
    }

    let job;
    try {
      job = await launchProfileless(
        state,
        attempts,
        file,
        args,
        options,
        sid,
        false,
      );
      if (state.kind === "node") {
        await requireAbsentProfile(name, sid, "pre-control-profile");
        const control = await launchProfileless(
          state,
          attempts,
          file,
          args,
          options,
          sid,
          true,
        );
        try {
          await control.close();
        } finally {
          for (const pipe of Object.values(control.streams)) pipe.destroy();
        }
        await requireAbsentProfile(name, sid, "post-control-profile");
      }
    } catch (cause) {
      if (job !== undefined) {
        try {
          await job.close();
        } catch {
          // The attempt's bounded retirement evidence is recorded by finish.
        } finally {
          for (const pipe of Object.values(job.streams)) pipe.destroy();
        }
      }
      return await finish(cause);
    }
    state.qualified += 1;
    let closing;
    return {
      ...job,
      close: () =>
        (closing ??= job.close().then(async (receipt) => {
          await finish();
          return receipt;
        }, finish)),
    };
  } catch (cause) {
    if (!state.isQueryUnsettled) refusedBeforeLaunch.add(cause);
    throw cause;
  }
}

export function provedNoLpacPayload(cause) {
  return refusedBeforeLaunch.has(cause) || provedNoJobPayload(cause);
}
