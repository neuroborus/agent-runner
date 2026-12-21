import { AsyncLocalStorage } from "node:async_hooks";
import { randomBytes } from "node:crypto";
import { realpathSync } from "node:fs";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { win32 } from "node:path";

import { openWindowsQueryFilesystem } from "../../../src/platform/windows/filesystem.js";
import { removeQueryScratch } from "../../../src/platform/windows/query-scratch.js";
import { workspaceInspection } from "../../../src/platform/windows/workspace-inspection.js";

const LAB_ROOT = "AGENT_RUNNER_TEST_WINDOWS_LPAC_ROOT";
const MAX_FIXTURE_ENTRIES = 256;
const DRIVE_PATH = /^[A-Za-z]:\\/u;
const context = new AsyncLocalStorage();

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

export function withWindowsQueryFixture(run) {
  return (t) => withQueryFixtureSession(t, () => run(t));
}

export function queryFixtureMustBeRetained(cause) {
  return Boolean(
    cause?.queryCleanupUnproven ||
    cause?.closeDiagnostic ||
    cause?.cause?.queryCleanupUnproven,
  );
}

export function retainUnsettledQueryFixture(cause) {
  const state = context.getStore();
  if (state !== undefined && queryFixtureMustBeRetained(cause))
    state.isQueryUnsettled = true;
}

async function withQueryFixtureSession(t, run) {
  if (process.platform !== "win32" || process.arch !== "x64") return run();
  const { root, temp } = await confinedTemp();
  const session = await openWindowsQueryFilesystem();
  const state = {
    session,
    temp,
    isQueryUnsettled: false,
    isSessionClosed: false,
  };
  let failed = false;
  try {
    await session.openDirectory(root);
    state.tempAnchor = await session.openDirectory(temp);
    await session.verify();
    return await context.run(state, run);
  } catch (cause) {
    failed = true;
    if (queryFixtureMustBeRetained(cause)) state.isQueryUnsettled = true;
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
export async function createWindowsQueryFixture(prefix) {
  const state = context.getStore();
  if (state === undefined) {
    const path = await mkdtemp(
      win32.join(realpathSync.native(tmpdir()), prefix),
    );
    return { path, cleanup: () => rm(path, { recursive: true, force: true }) };
  }
  const name = `agent-runner-query-${randomBytes(16).toString("hex")}`;
  const { anchor, stat } = await state.tempAnchor.createScratch(
    name,
    "directory",
  );
  const path = win32.join(state.temp, name);
  const root = { path, kind: "directory", stat };
  return {
    path,
    anchor,
    async cleanup() {
      if (state.isQueryUnsettled || !state.isSessionClosed)
        throw refusal("cleanup", "fixture-custody-unproven");
      try {
        await removeBoundWindowsFixture(root);
      } catch {
        throw refusal("cleanup", "fixture-removal-unproven");
      }
    },
  };
}

export async function removeBoundWindowsFixture(
  root,
  { maxEntries = MAX_FIXTURE_ENTRIES } = {},
) {
  const session = await workspaceInspection.openSession();
  const entries = [];
  const anchors = [];
  async function collect(parent, path) {
    const { entries: children } = await parent.list();
    for (const { name, kind, ino, admissible } of children) {
      if (
        !admissible ||
        entries.length >= maxEntries ||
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
