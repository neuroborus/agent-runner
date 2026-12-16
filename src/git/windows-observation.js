import { win32 } from "node:path";

import { decodeLine, GitSafetyError, hashBuffer } from "./command.js";
import {
  unsupportedWindowsRepository,
  withWindowsGitBindings,
} from "./windows-bindings.js";
import {
  observeWindowsGitConfig,
  windowsGitConfigEnvironment,
} from "./windows-config.js";
import { inspectWindowsHead } from "./windows-head.js";

const POINTER_LIMIT = 8192;
const INDEX_LIMIT = 64 * 1024 * 1024;
const RULE_LIMIT = 1024 * 1024;

function notWorktree() {
  return new GitSafetyError(
    "Project path is not a proved Windows Git working tree.",
    {
      code: "ERR_NOT_GIT_REPOSITORY",
    },
  );
}

async function repositoryRouting(bindings, projectPath, env) {
  const { child, parent, read, route } = bindings;
  const base = win32.isAbsolute(projectPath)
    ? undefined
    : await route(process.cwd(), undefined, "directory");
  const requested = await route(projectPath, base, "directory");
  let root = requested;
  let marker;
  while (true) {
    marker = await child(root, ".git");
    if (marker !== null) break;
    const head = await child(root, "HEAD");
    if (
      head !== null &&
      ((await child(root, "commondir")) !== null ||
        ((await child(root, "objects")) !== null &&
          (await child(root, "refs")) !== null))
    )
      throw notWorktree();
    const ancestor = parent(root);
    if (ancestor === root) throw notWorktree();
    root = ancestor;
  }

  async function pointer(node, label) {
    const bytes = await read(node, POINTER_LIMIT);
    return { value: decodeLine(bytes, label), hash: hashBuffer(bytes) };
  }

  let gitDir = marker;
  let markerHash = null;
  if (marker.kind === "file") {
    const { value, hash } = await pointer(marker, "Git directory pointer");
    if (!value.startsWith("gitdir: ")) throw notWorktree();
    gitDir = await route(value.slice(8), root, "directory");
    markerHash = hash;
  }
  const commonPointer = await child(gitDir, "commondir", "file");
  let commonDir = gitDir;
  let commonHash = null;
  let backlinkHash = null;
  if (commonPointer !== null) {
    const { value, hash } = await pointer(
      commonPointer,
      "Git common directory",
    );
    commonDir = await route(value, gitDir, "directory");
    commonHash = hash;
    if (
      marker.kind !== "file" ||
      commonDir === gitDir ||
      (await child(commonDir, "commondir")) !== null
    )
      throw notWorktree();
    const backlink = await child(gitDir, "gitdir", "file");
    if (backlink === null) throw notWorktree();
    const back = await pointer(backlink, "Git worktree backlink");
    if ((await route(back.value, gitDir, "file")) !== marker)
      throw notWorktree();
    backlinkHash = back.hash;
  }
  if (
    [gitDir, commonDir].some((directory) =>
      workspaceContains(directory.path, root.path),
    )
  )
    throw notWorktree();
  const bindGlobalRules = await observeWindowsGitConfig(
    bindings,
    env,
    root,
    gitDir,
    commonDir,
  );

  const objects = await child(commonDir, "objects", "directory");
  const refs = await child(commonDir, "refs", "directory");
  const headFile = await child(gitDir, "HEAD", "file");
  if (objects === null || refs === null || headFile === null)
    throw notWorktree();
  return {
    requested,
    root,
    marker,
    gitDir,
    commonDir,
    objects,
    bindGlobalRules,
    pointerHashes: [markerHash, commonHash, backlinkHash],
  };
}

function workspaceContains(parent, path) {
  const relative = win32.relative(parent, path);
  return (
    relative === "" ||
    (!win32.isAbsolute(relative) &&
      relative !== ".." &&
      !relative.startsWith("..\\"))
  );
}

async function bindHeadInputs(
  bindings,
  { root, gitDir, commonDir, objects, bindGlobalRules },
) {
  const { child, read } = bindings;
  async function bind(parent, name, limit) {
    const node = await child(parent, name, "file");
    if (node !== null) await read(node, limit, true);
  }
  await bind(gitDir, "index", INDEX_LIMIT);
  await child(objects, "pack", "directory");
  const objectInfo = await child(objects, "info", "directory");
  if (objectInfo !== null) {
    for (const name of ["alternates", "http-alternates"])
      if ((await child(objectInfo, name)) !== null)
        throw unsupportedWindowsRepository(
          "Git alternate object routes are unavailable.",
        );
  }
  const info = await child(commonDir, "info", "directory");
  if (info !== null) {
    await bind(info, "attributes", RULE_LIMIT);
    await bind(info, "exclude", RULE_LIMIT);
  }
  await bind(root, ".gitattributes", RULE_LIMIT);
  await bindGlobalRules();
}

export function createWindowsGitObservation(env) {
  function observe(projectPath, project, signal) {
    if (typeof projectPath !== "string" || projectPath.trim() === "")
      throw new GitSafetyError("Project path must be a non-empty path.", {
        code: "ERR_INVALID_GIT_OPTIONS",
      });
    const settings = windowsGitConfigEnvironment(env);
    return withWindowsGitBindings(async (bindings) => {
      const routing = await repositoryRouting(bindings, projectPath, settings);
      return project(routing, bindings);
    }, signal);
  }
  return {
    async resolveProject(projectPath) {
      return observe(projectPath, ({ root }) => root.path);
    },
    async worktreeFingerprint(projectPath) {
      return observe(
        projectPath,
        ({ requested, root, marker, gitDir, commonDir, pointerHashes }) => {
          if (requested !== root) throw notWorktree();
          const identities = [root, marker, gitDir, commonDir].map(
            ({ path, identity }) => [path, identity],
          );
          return hashBuffer(
            Buffer.from(JSON.stringify([identities, pointerHashes])),
          );
        },
      );
    },
    async inspectHead(options) {
      if (
        options === null ||
        typeof options !== "object" ||
        Array.isArray(options) ||
        (options.signal !== undefined &&
          !(options.signal instanceof AbortSignal))
      ) {
        throw new GitSafetyError("HEAD-inspection options are invalid.", {
          code: "ERR_INVALID_GIT_OPTIONS",
        });
      }
      const { projectPath, signal } = options;
      return observe(
        projectPath,
        async (routing, bindings) => {
          await bindHeadInputs(bindings, routing);
          return inspectWindowsHead(bindings, routing);
        },
        signal,
      );
    },
  };
}
