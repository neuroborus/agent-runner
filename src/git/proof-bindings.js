import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { open, readdir, readlink } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve } from "node:path";

import { gitPathProbe } from "../platform/index.js";
import {
  decodeLine,
  decodeNullList,
  decodeUtf8,
  GitSafetyError,
  hashBuffer,
  isWithin,
  normalizeGitPathProbeError,
} from "./command.js";

export function proofError(
  code = "ERR_POLISHING_COMPLETION_PROOF_UNAVAILABLE",
) {
  return new GitSafetyError("Cannot verify the polishing completion proof.", {
    code,
  });
}

export function localProofRunner(
  runGit,
  { preserveConfigRedirect = false } = {},
) {
  return async (
    root,
    args,
    {
      extraEnv,
      allowMissingRef = false,
      allowUnavailableIdentity = false,
      ...options
    } = {},
  ) => {
    const result = await runGit(
      root,
      ["--no-pager", "--no-replace-objects", ...args],
      {
        ...options,
        extraEnv: {
          ...extraEnv,
          // Git config alone honors GIT_CONFIG as a file selector.
          ...(preserveConfigRedirect ? {} : { GIT_CONFIG: undefined }),
          GIT_ALLOW_PROTOCOL: "",
          GIT_NO_LAZY_FETCH: "1",
          GIT_NO_REPLACE_OBJECTS: "1",
          GIT_OPTIONAL_LOCKS: "0",
        },
      },
    );
    if (
      result.stderr.length !== 0 &&
      !(
        allowMissingRef &&
        result.exitCode === 2 &&
        result.stderr.toString() === "error: reference does not exist\n"
      ) &&
      !(allowUnavailableIdentity && result.exitCode === 128)
    )
      throw proofError();
    return result;
  };
}

async function metadata(path) {
  try {
    return await gitPathProbe.lstat(path, { bigint: true });
  } catch (cause) {
    if (["ENOENT", "ENOTDIR"].includes(cause?.code)) return null;
    throw normalizeGitPathProbeError(cause);
  }
}

function stamp(stat, directoryIdentityOnly = false) {
  if (stat === null) return null;
  const identity = [stat.dev, stat.ino, stat.mode];
  return directoryIdentityOnly
    ? identity.join(":")
    : [...identity, stat.size, stat.mtimeNs, stat.ctimeNs].join(":");
}

async function assertCanonicalPath(path, driftCode) {
  let hasCanonicalName;
  try {
    hasCanonicalName = await gitPathProbe.hasCanonicalName(path);
  } catch (cause) {
    if (["ENOENT", "ENOTDIR", "ELOOP"].includes(cause?.code))
      throw proofError(driftCode);
    throw cause;
  }
  if (!hasCanonicalName) throw proofError(driftCode);
}

async function readObservedPath(path, stat, identityOnly, driftCode, read) {
  try {
    return await read();
  } catch (cause) {
    if (
      ["ENOENT", "ENOTDIR", "ELOOP"].includes(cause?.code) ||
      (cause?.code === "EINVAL" && stat.isSymbolicLink()) ||
      stamp(await metadata(path), identityOnly) !== stamp(stat, identityOnly)
    )
      throw proofError(driftCode);
    throw cause;
  }
}

async function readFileBound(path, stat, { sharedIndex, digest }, driftCode) {
  if (!digest && stat.size > 64n * 1024n * 1024n) throw proofError();
  const signature = stamp(stat, sharedIndex);
  const handle = await readObservedPath(
    path,
    stat,
    sharedIndex,
    driftCode,
    () =>
      open(
        path,
        constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
      ),
  );
  try {
    if (signature !== stamp(await handle.stat({ bigint: true }), sharedIndex))
      throw proofError(driftCode);
    await assertCanonicalPath(path, driftCode);
    let result;
    if (digest) {
      const hash = createHash("sha256");
      for await (const chunk of handle.createReadStream({ autoClose: false }))
        hash.update(chunk);
      result = { hash: hash.digest("hex") };
    } else {
      const content = await handle.readFile();
      result = { content, hash: hashBuffer(content) };
    }
    if (
      signature !== stamp(await handle.stat({ bigint: true }), sharedIndex) ||
      signature !== stamp(await metadata(path), sharedIndex)
    )
      throw proofError(driftCode);
    await assertCanonicalPath(path, driftCode);
    return result;
  } finally {
    await handle.close();
  }
}

// Bind paths before asking Git or another reader to interpret them. Verification
// checks only the retained paths and cannot expand the discovery scope.
export function createProofBindings(driftCode, worktreeRoot) {
  const observations = new Map();

  async function readBound(path, stat, options) {
    if (!stat?.isSymbolicLink())
      return readFileBound(path, stat, options, driftCode);
    const parent = dirname(path);
    await assertCanonicalPath(parent, driftCode);
    const target = await readObservedPath(path, stat, false, driftCode, () =>
      readlink(path, { encoding: "buffer" }),
    );
    if (stamp(await metadata(path)) !== stamp(stat))
      throw proofError(driftCode);
    await assertCanonicalPath(parent, driftCode);
    return { content: target, hash: hashBuffer(target) };
  }

  async function bind(
    path,
    {
      bytes = false,
      digest = false,
      directory = false,
      sharedIndex = false,
      link = false,
    } = {},
    worktree = false,
  ) {
    if (!isAbsolute(path) || path !== resolve(path) || path.includes("\0"))
      throw proofError();
    const parent = dirname(path);
    const worktreeParent =
      worktree && parent !== worktreeRoot && isWithin(worktreeRoot, parent);
    if (
      path !== parent &&
      !(
        await bind(parent, { link: worktreeParent }, worktreeParent)
      )?.stat?.isDirectory()
    ) {
      // Missing components and replacement leaves bind absence below them.
      return null;
    }
    const before = await metadata(path);
    const identityOnly = sharedIndex || (before?.isDirectory() && !directory);
    const signature = stamp(before, identityOnly);
    const key = JSON.stringify([path, directory, sharedIndex, link]);
    const existing = observations.get(key);
    if (existing && existing.signature !== signature)
      throw proofError(driftCode);
    if (before?.isSymbolicLink() && !link) throw proofError();
    if (
      before &&
      !before.isDirectory() &&
      !before.isFile() &&
      !before.isSymbolicLink() &&
      !gitPathProbe.isNullDevice(path, before)
    )
      throw proofError();
    const options = { sharedIndex, digest };
    const readBytes =
      bytes || digest || sharedIndex || (worktree && before?.isSymbolicLink());
    const { content, hash } =
      readBytes && (before?.isFile() || before?.isSymbolicLink())
        ? await readBound(path, before, options)
        : {};
    if (
      existing?.hash !== undefined &&
      existing.hash !== hash &&
      hash !== undefined
    )
      throw proofError(driftCode);
    if (observations.size >= 100_000 && !existing) throw proofError();
    observations.set(key, {
      path,
      signature,
      identityOnly,
      options: hash === undefined && existing ? existing.options : options,
      hash: hash ?? existing?.hash,
    });
    return { stat: before, content, hash };
  }

  async function verify() {
    try {
      // Parents were acquired first. Recheck them again after the leaf reads.
      for (const {
        path,
        signature,
        identityOnly,
        options,
        hash,
      } of observations.values()) {
        const before = await metadata(path);
        if (stamp(before, identityOnly) !== signature) return false;
        if (
          hash !== undefined &&
          (await readBound(path, before, options)).hash !== hash
        )
          return false;
      }
      for (const { path, signature, identityOnly } of observations.values()) {
        if (stamp(await metadata(path), identityOnly) !== signature)
          return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  return {
    bind,
    bindWorktree: (path, options) =>
      bind(path, options, worktreeRoot !== undefined),
    verify,
    readDirectory: (path, stat, options) =>
      readBoundDirectory(path, stat, options, driftCode),
  };
}

export async function proofGitPaths(runGit, root) {
  const result = await runGit(root, [
    "rev-parse",
    "--path-format=absolute",
    "--absolute-git-dir",
    "--git-common-dir",
    "--git-path",
    "index",
    "--git-path",
    "info/exclude",
    "--git-path",
    "info/attributes",
    "--git-path",
    "objects",
  ]);
  const paths = decodeUtf8(result.stdout, "Git proof paths")
    .trimEnd()
    .split("\n");
  if (
    paths.length !== 6 ||
    paths.some((path) => !isAbsolute(path) || path !== resolve(path))
  )
    throw proofError();
  const [gitDir, commonDir, index, infoExclude, infoAttributes, objects] =
    paths;
  if (
    index !== join(gitDir, "index") ||
    objects !== join(commonDir, "objects") ||
    ![gitDir, commonDir].some(
      (dir) => infoExclude === join(dir, "info/exclude"),
    ) ||
    ![gitDir, commonDir].some(
      (dir) => infoAttributes === join(dir, "info/attributes"),
    )
  )
    throw proofError();
  return { gitDir, commonDir, index, infoExclude, infoAttributes, objects };
}

async function gitVariable(runGit, root, name) {
  const { stdout, exitCode } = await runGit(root, ["var", name], {
    allowedExitCodes: [0, 1],
  });
  if (exitCode !== 0 && stdout.length !== 0) throw proofError();
  return decodeUtf8(stdout, "Git configuration locations")
    .split("\n")
    .filter(Boolean);
}

async function configPath(runGit, root, key) {
  const { stdout, exitCode } = await runGit(
    root,
    ["config", "--path", "--get", key],
    {
      allowedExitCodes: [0, 1],
    },
  );
  return exitCode === 1 ? null : resolve(root, decodeLine(stdout, key));
}

async function readBoundDirectory(path, stat, options, driftCode) {
  const handle = await readObservedPath(path, stat, true, driftCode, () =>
    gitPathProbe.openDirectory(path),
  );
  try {
    if (stamp(await handle.stat({ bigint: true }), true) !== stamp(stat, true))
      throw proofError(driftCode);
    await assertCanonicalPath(path, driftCode);
    return await readdir(gitPathProbe.directoryPath(handle), options);
  } finally {
    await handle.close();
  }
}

async function bindControlTree(bindings, path, bytes = false) {
  const entry = await bindings.bind(path, { directory: true, bytes });
  if (!entry?.stat?.isDirectory()) return;
  for (const name of await bindings.readDirectory(path, entry.stat))
    await bindControlTree(bindings, join(path, name), bytes);
}

async function bindConfigSources(
  runGit,
  root,
  bind,
  sources,
  { link = false } = {},
) {
  const seen = new Set();
  async function visit(path, depth) {
    if (depth > 10 || seen.size > 256) throw proofError();
    if (seen.has(path)) return;
    seen.add(path);
    let selected = path;
    let entry = await bind(path, { bytes: true, link });
    for (let links = 0; entry?.stat?.isSymbolicLink(); links++) {
      if (links >= 10) throw proofError();
      selected = resolve(
        dirname(selected),
        decodeUtf8(entry.content, "Git configuration link"),
      );
      entry = await bind(selected, { bytes: true, link });
    }
    if (!entry?.stat?.isFile()) return;
    // Git resolves relative includes against the original configuration path.
    const { stdout } = await runGit(
      root,
      [
        "config",
        "--file",
        path,
        "--no-includes",
        "--null",
        "--path",
        "--get-regexp",
        "^include(if)?\\..*path$",
      ],
      { allowedExitCodes: [0, 1] },
    );
    for (const setting of decodeNullList(stdout, "Git include configuration")) {
      const separator = setting.indexOf("\n");
      if (separator === -1) throw proofError();
      const destination = setting.slice(separator + 1);
      if (!destination || /[\r\n]/u.test(destination)) throw proofError();
      // Keep dormant conditional includes bound as well. A changed condition
      // or newly created file must never select an unobserved configuration.
      await visit(resolve(dirname(path), destination), depth + 1);
    }
  }
  for (const path of sources) await visit(resolve(root, path), 0);
  const { stdout } = await runGit(
    root,
    [
      "config",
      "--show-scope",
      "--no-includes",
      "--null",
      "--get-regexp",
      "^include(if)?\\..*path$",
    ],
    { allowedExitCodes: [0, 1] },
  );
  const settings = decodeNullList(stdout, "Git include scopes");
  if (
    settings.length % 2 !== 0 ||
    settings.some((entry, index) => index % 2 === 0 && entry === "command")
  )
    throw proofError();
}

export async function bindGitStorage(
  runGit,
  root,
  bindings,
  { split = false } = {},
) {
  const { bind } = bindings;
  await bind(join(root, ".git"), { bytes: true });
  const locations = await proofGitPaths(runGit, root);
  const { gitDir, commonDir, index, infoExclude, infoAttributes } = locations;
  const controlDirs = [...new Set([gitDir, commonDir])];
  for (const dir of controlDirs) {
    const directory = await bind(dir);
    if (!directory?.stat?.isDirectory()) throw proofError();
    for (const name of [
      "HEAD",
      "commondir",
      "gitdir",
      "config",
      "config.worktree",
      "packed-refs",
      "shallow",
    ])
      await bind(join(dir, name), { bytes: true });
    if ((await bind(join(dir, "reftable")))?.stat) throw proofError();
    await bindControlTree(bindings, join(dir, "refs"), true);
    if (split) {
      // Native index observations can freshen shared backing timestamps.
      // Compare their verified bytes and identities independently of freshness.
      for (const name of await bindings.readDirectory(dir, directory.stat))
        if (name.startsWith("sharedindex."))
          await bind(join(dir, name), { sharedIndex: true });
    }
  }
  await bind(index, { bytes: true });
  await bind(infoExclude, { bytes: true });
  await bind(infoAttributes, { bytes: true });
  return locations;
}

async function bindNativeConfigSources(
  runGit,
  root,
  bind,
  { gitDir, commonDir },
  options,
) {
  const sources = [...new Set([gitDir, commonDir])].flatMap((dir) =>
    ["config", "config.worktree"].map((name) => join(dir, name)),
  );
  sources.push(
    ...(await gitVariable(runGit, root, "GIT_CONFIG_SYSTEM")),
    ...(await gitVariable(runGit, root, "GIT_CONFIG_GLOBAL")),
  );
  await bindConfigSources(runGit, root, bind, sources, options);
}

export async function bindGlobalExcludes(
  { runGit, env },
  root,
  { bind },
  locations,
) {
  if (locations) {
    // Recovery certifies ignore inputs even when the stricter witness cannot
    // use a linked global configuration source.
    await bindNativeConfigSources(runGit, root, bind, locations, {
      link: true,
    });
  }
  async function effectivePath() {
    const configured = await configPath(runGit, root, "core.excludesFile");
    if (configured !== null) return configured;
    const xdg = env.XDG_CONFIG_HOME || (env.HOME && join(env.HOME, ".config"));
    if (!xdg) throw proofError();
    return resolve(root, xdg, "git", "ignore");
  }
  const path = await effectivePath();
  await bind(path, { bytes: true });
  return async () => (await effectivePath()) === path;
}

// Git reports effective system and global attribute paths even if their
// files are absent. Retain the absence so a newly created file counts as drift.
export async function bindExternalAttributes(runGit, root, { bind }) {
  for (const variable of ["GIT_ATTR_SYSTEM", "GIT_ATTR_GLOBAL"])
    for (const path of await gitVariable(runGit, root, variable))
      await bind(resolve(root, path), { bytes: true });
}

export async function bindGitProofControls(context, root, bindings, options) {
  const { runGit, identityGit, env } = context;
  const { bind } = bindings;
  const locations = await bindGitStorage(runGit, root, bindings, options);
  const { objects } = locations;
  if (
    !(await bind(objects))?.stat?.isDirectory() ||
    (await bind(join(objects, "info", "alternates")))?.stat
  )
    throw proofError();
  await bindControlTree(bindings, join(objects, "pack"));
  // The persisted remote fingerprint also includes a plain git config query.
  // Bind that query's redirection separately from native repository settings.
  if (env.GIT_CONFIG !== undefined) {
    if (!env.GIT_CONFIG) throw proofError();
    await bindConfigSources(runGit, root, bind, [
      resolve(root, env.GIT_CONFIG),
    ]);
  }
  for (const execute of [runGit, identityGit])
    await bindNativeConfigSources(execute, root, bind, locations);
  await bindExternalAttributes(runGit, root, bindings);
  await bindGlobalExcludes(context, root, bindings);
  return locations;
}

export async function bindMembership(context, root, bindings, paths) {
  const { bindWorktree: bind, readDirectory } = bindings;
  const trackedDirectories = new Set([root]);
  const possibleFallbacks = new Set();
  for (const path of paths) {
    const absolute = join(root, path);
    for (
      let parent = dirname(absolute);
      parent !== root;
      parent = dirname(parent)
    )
      trackedDirectories.add(parent);
    if (path === ".gitignore" || path.endsWith("/.gitignore")) {
      const entry = await bind(absolute, { link: true, bytes: true });
      if (!entry?.stat?.isFile()) possibleFallbacks.add(dirname(absolute));
    }
  }
  // Git prunes ignored directories. Where an index fallback could affect
  // visibility, a no-index classification cannot justify pruning.
  const unpruned = new Set();
  const queue = [root];
  for (const directory of queue) {
    const entry = await bind(directory, { directory: true });
    if (!entry?.stat?.isDirectory()) continue;
    await bind(join(directory, ".gitignore"), { link: true, bytes: true });
    const children = (
      await readDirectory(directory, entry.stat, { withFileTypes: true })
    )
      .filter((entry) => entry.isDirectory() && entry.name !== ".git")
      .map((entry) => join(directory, entry.name));
    if (!children.length) continue;
    if (unpruned.has(directory) || possibleFallbacks.has(directory)) {
      for (const child of children) unpruned.add(child);
      for (const child of children) queue.push(child);
      continue;
    }
    const names = children.map((child) => child.slice(root.length + 1) + "/");
    const result = await context.runGit(
      root,
      ["check-ignore", "--no-index", "-z", "--stdin"],
      {
        allowedExitCodes: [0, 1],
        stdin: Buffer.from(names.join("\0") + "\0"),
      },
    );
    if (result.inputFailed) throw proofError();
    const ignored = new Set(
      decodeNullList(result.stdout, "Git ignored directories"),
    );
    for (const [index, child] of children.entries())
      if (!ignored.has(names[index]) || trackedDirectories.has(child))
        queue.push(child);
  }
  for (const directory of trackedDirectories)
    await bind(join(directory, ".gitignore"), { link: true, bytes: true });
}
