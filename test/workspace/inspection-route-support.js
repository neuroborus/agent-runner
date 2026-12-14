import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import * as fs from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { promisify } from "node:util";

import {
  createWorkspaceService,
  WorkspaceSafetyError,
} from "../../src/workspace/index.js";

export async function fixture(t) {
  const root = await fs.mkdtemp(join(tmpdir(), "agent-runner-workspace-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const workspacePath = join(root, "project");
  await fs.mkdir(workspacePath);
  return { root, workspacePath, stateRoot: join(root, "state") };
}

export const executeFile = promisify(execFile);

export const LISTING_CHANGED =
  "Workspace directories changed during control discovery.";

// Replace a directory's identity while keeping its children and their identity.
export async function rebind(path) {
  await fs.rename(path, `${path}.old`);
  await fs.mkdir(path);
  for (const name of await fs.readdir(`${path}.old`))
    await fs.rename(join(`${path}.old`, name), join(path, name));
  await fs.rmdir(`${path}.old`);
}

async function identityOf(path) {
  const stat = await fs.lstat(path, { bigint: true });
  return {
    device: String(stat.dev),
    inode: String(stat.ino),
    mode: String(stat.mode),
  };
}

// Hooks see resolved descriptor anchors. `stat` replaces fields of a listing
// guard's second descriptor stat; `realpath` may replace a resolved value.
export function routeService(hooks) {
  const counts = new Map();
  const resolve = async (path) => {
    const match = /^(\/proc\/self\/fd\/\d+)(.*)$/u.exec(path);
    return match ? `${await fs.realpath(match[1])}${match[2]}` : path;
  };
  return createWorkspaceService({
    fileSystem: {
      ...fs,
      async lstat(path, options) {
        const resolved = await resolve(path);
        counts.set(resolved, (counts.get(resolved) ?? 0) + 1);
        await hooks.lstat?.(resolved, counts.get(resolved), path);
        return fs.lstat(path, options);
      },
      async readdir(path, options) {
        const resolved = await resolve(path);
        await hooks.beforeList?.(resolved);
        const entries = await fs.readdir(path, options);
        await hooks.afterList?.(resolved);
        return entries;
      },
      async realpath(path, options) {
        const value = await fs.realpath(path, options);
        return (await hooks.realpath?.(path, value)) ?? value;
      },
      async open(path, flags) {
        const handle = await fs.open(path, flags);
        const { close, stat } = handle;
        let calls = 0;
        handle.stat = async (options) => {
          const value = await stat.call(handle, options);
          const change =
            ++calls === 2 ? await hooks.stat?.(path, value) : undefined;
          return change === undefined
            ? value
            : Object.assign(
                Object.create(Object.getPrototypeOf(value)),
                value,
                change,
              );
        };
        handle.close = async () => {
          await close.call(handle);
          await hooks.close?.(path);
        };
        return handle;
      },
    },
  });
}

export const churn = (value) => ({
  mtimeNs: value.mtimeNs + 1n,
  ctimeNs: value.ctimeNs + 1n,
});
export const raceOn =
  (selected, change = churn) =>
  (f) => ({
    stat: (path, value) => (path === selected(f) ? change(value) : undefined),
  });
export const raceGit = raceOn((f) => f.git);
// Probe-to-use substitutions fail inside the first attempt.
export const after = (selected, mutate) => (f) => {
  let done = false;
  return {
    async lstat(path, count, raw) {
      if (!done && selected(f, path, count, raw)) {
        done = true;
        await mutate(f);
      }
    },
  };
};

export async function runRouteCase(t, scenario) {
  const f = await fixture(t);
  const git = (...args) => executeFile("git", ["-C", f.workspacePath, ...args]);
  await git("init", "-q");
  const { layout } = scenario;
  const isLinked = layout === "linked" || layout === "linked-with-alternate";
  const linked = join(f.root, "linked");
  if (layout !== "rooted") {
    await git(
      ...["-c", "user.name=Test", "-c", "user.email=test@example.com"],
      ...["commit", "-q", "--allow-empty", "-m", "initial"],
    );
    if (isLinked) await git("worktree", "add", "-q", linked);
    if (layout === "linked-with-alternate")
      await git("worktree", "add", "-q", join(f.root, "other"));
    if (layout === "nested")
      await git(
        "worktree",
        "add",
        "-q",
        join(f.workspacePath, ".claude", "wt"),
      );
  }
  const workspacePath = isLinked ? linked : f.workspacePath;
  Object.assign(f, {
    git: join(f.workspacePath, ".git"),
    linked,
    metadata: join(f.workspacePath, ".git", "worktrees", "linked"),
    // Linked transcripts probe the linked `.git` file in both roles.
    transcript: join(workspacePath, "artifacts", "run", "notes.md"),
  });
  if (scenario.alias) {
    await fs.mkdir(join(f.workspacePath, "shared", "provider"), {
      recursive: true,
    });
    await fs.symlink("shared/provider", join(f.workspacePath, ".codex"));
  }
  if (scenario.transcript) {
    await fs.mkdir(dirname(f.transcript), { recursive: true });
    await fs.writeFile(f.transcript, "");
  }
  await scenario.setup?.(f);
  const query = {
    workspacePath,
    paths: [f.transcript],
    stateRoot: f.stateRoot,
  };
  const plain = createWorkspaceService();
  const undisturbed = await plain.inspectControls(query);
  const service = routeService(scenario.hooks(f));
  const first = await service
    .inspectControls({ ...query, reacquisition: null })
    .catch((error) => error);
  if (scenario.expect === "pass") {
    assert.deepEqual(first.controlPaths, undisturbed);
    return;
  }
  assert.ok(first instanceof WorkspaceSafetyError);
  assert.equal(first.message, LISTING_CHANGED);
  assert.equal(first.code, "ERR_WORKSPACE_SNAPSHOT_RACE");
  const kind = plain.classifyControlFailure(first);
  if (scenario.expect !== "retry") {
    assert.equal(
      kind,
      scenario.expect === "terminal" ? null : "binding_changed",
    );
    return;
  }
  assert.equal(kind, "listing_race");
  assert.equal(Object.keys(first).includes("evidence"), false);
  await scenario.between?.(f);
  const retry = plain.inspectControls({
    ...query,
    reacquisition: first.evidence,
  });
  if (scenario.between) {
    const error = await retry.catch((error) => error);
    assert.equal(plain.classifyControlFailure(error), "binding_changed");
    return;
  }
  const { controlPaths, evidence } = await retry;
  assert.deepEqual(controlPaths, undisturbed);
  if (!isLinked) return;
  // Pointer targets bind their resolved directories, never the pointer file.
  const entries = new Map(evidence.entries);
  const pointer = entries.get(`pointer:${join(f.linked, ".git")}`);
  assert.deepEqual(pointer.binding.identity, await identityOf(f.metadata));
  assert.notDeepEqual(
    pointer.binding.identity,
    await identityOf(join(f.linked, ".git")),
  );
  assert.deepEqual(
    entries.get(`pointer:${join(f.metadata, "commondir")}`).binding.identity,
    await identityOf(f.git),
  );
}
