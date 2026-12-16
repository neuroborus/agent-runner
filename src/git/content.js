import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { open, readlink } from "node:fs/promises";
import { dirname, relative, resolve, sep } from "node:path";

import { gitPathProbe } from "../platform/index.js";
import {
  decodeLine,
  decodeNullList,
  decodeUtf8,
  GitSafetyError,
  hashBuffer,
  isWithin,
} from "./command.js";
import {
  inspectContentDirectories,
  supportedTrackedPaths,
  unsupportedNestedRepository,
} from "./nested.js";

const NO_FOLLOW = constants.O_NOFOLLOW ?? 0;

export function hashEntries(entries) {
  const hash = createHash("sha256");
  for (const entry of [...entries].sort((left, right) =>
    Buffer.compare(Buffer.from(left.path), Buffer.from(right.path)),
  )) {
    const path = Buffer.from(entry.path);
    const descriptor = Buffer.from(
      JSON.stringify({
        hash: entry.hash,
        kind: entry.kind,
        mode: entry.mode,
        size: entry.size,
      }),
    );
    const lengths = Buffer.allocUnsafe(8);
    lengths.writeUInt32BE(path.length, 0);
    lengths.writeUInt32BE(descriptor.length, 4);
    hash.update(lengths).update(path).update(descriptor);
  }
  return hash.digest("hex");
}

export async function pathsFingerprintAtRoot(
  context,
  repositoryPath,
  requestedPaths,
) {
  const locations = await Promise.all(
    requestedPaths.map((path) => normalizeRepositoryPath(repositoryPath, path)),
  );
  const relativePaths = [
    ...new Set(locations.map(({ relativePath }) => relativePath)),
  ].sort();
  const trackedPaths = await supportedTrackedPaths(
    context,
    repositoryPath,
    await context.currentHead(repositoryPath),
  );
  const verify = await inspectContentDirectories(repositoryPath, [
    ...trackedPaths,
    ...relativePaths,
  ]);
  const entries = await Promise.all(
    relativePaths.map((path) =>
      contentEntry(context, repositoryPath, path, {
        allowedPaths: [],
        missingAllowed: true,
      }),
    ),
  );
  await verify();
  return hashEntries(entries);
}

function literalPathspec(relativePath) {
  return `:(top,literal)${relativePath}`;
}

function hiddenIndexPaths(value) {
  // Git diff hides skip-worktree and assume-unchanged paths.
  return decodeNullList(value, "Git index paths").flatMap((entry) => {
    if (entry.length < 3 || entry[1] !== " ") {
      throw new GitSafetyError("Git index path is invalid.", {
        code: "ERR_UNSUPPORTED_GIT_PATH",
      });
    }
    const tag = entry[0];
    return tag === "S" || (tag >= "a" && tag <= "z") ? [entry.slice(2)] : [];
  });
}

async function canonicalPotentialPath(requestedPath) {
  const missing = [];
  let currentPath = resolve(requestedPath);
  while (true) {
    try {
      const canonicalParent = await gitPathProbe.realpath(currentPath);
      return resolve(canonicalParent, ...missing.reverse());
    } catch (cause) {
      if (cause?.code !== "ENOENT") {
        throw cause;
      }
      if (await pathExists(currentPath)) {
        throw cause;
      }
      const parentPath = dirname(currentPath);
      if (parentPath === currentPath) {
        throw cause;
      }
      missing.push(currentPath.slice(parentPath.length + 1));
      currentPath = parentPath;
    }
  }
}

async function pathExists(path) {
  try {
    await gitPathProbe.lstat(path);
    return true;
  } catch (cause) {
    if (cause?.code === "ENOENT") {
      return false;
    }
    throw cause;
  }
}

function snapshotRace(cause) {
  return new GitSafetyError("Repository content changed during snapshot.", {
    cause,
    code: "ERR_GIT_SNAPSHOT_RACE",
  });
}

function deletedEntry(path) {
  return Object.freeze({
    hash: null,
    kind: "deleted",
    mode: null,
    path,
    size: 0,
  });
}

function metadataChanged(before, after) {
  return (
    before.dev !== after.dev ||
    before.ino !== after.ino ||
    before.mode !== after.mode ||
    before.size !== after.size ||
    before.mtimeNs !== after.mtimeNs ||
    before.ctimeNs !== after.ctimeNs
  );
}

async function hashRegularFile(filePath, { includeContent, includeGitMode }) {
  try {
    let handle;
    try {
      handle = await open(filePath, constants.O_RDONLY | NO_FOLLOW);
      const before = await handle.stat({ bigint: true });
      if (!before.isFile()) {
        throw snapshotRace();
      }
      const hash = createHash("sha256");
      const chunks = [];
      for await (const chunk of handle.createReadStream({ autoClose: false })) {
        hash.update(chunk);
        if (includeContent) chunks.push(chunk);
      }
      const after = await handle.stat({ bigint: true });
      const pathAfter = await gitPathProbe.lstat(filePath, { bigint: true });
      if (
        !pathAfter.isFile() ||
        metadataChanged(before, after) ||
        metadataChanged(after, pathAfter)
      ) {
        throw snapshotRace();
      }
      const mode = (before.mode & 0o111n) === 0n ? "100644" : "100755";
      const gitMode = (before.mode & 0o100n) === 0n ? "100644" : "100755";
      return {
        hash: hash.digest("hex"),
        mode,
        // Keep the historical mode in fingerprints. Git's owner-execute mode
        // is transient evidence for literal and staged entry comparisons.
        ...(includeGitMode && gitMode !== mode ? { gitMode } : {}),
        size: Number(before.size),
        ...(includeContent ? { content: Buffer.concat(chunks) } : {}),
      };
    } finally {
      await handle?.close();
    }
  } catch (cause) {
    if (cause instanceof GitSafetyError) {
      throw cause;
    }
    throw snapshotRace(cause);
  }
}

async function contentParentIsSafe(
  repositoryPath,
  absolutePath,
  { missingAllowed },
) {
  const parentPath = dirname(absolutePath);
  try {
    const canonicalParent = await gitPathProbe.realpath(parentPath);
    if (
      canonicalParent === parentPath &&
      isWithin(repositoryPath, canonicalParent)
    ) {
      return true;
    }
  } catch (cause) {
    if (
      !missingAllowed ||
      (cause?.code !== "ENOENT" && cause?.code !== "ENOTDIR")
    ) {
      throw snapshotRace(cause);
    }
    return false;
  }
  if (missingAllowed) {
    return false;
  }
  throw new GitSafetyError(
    "Repository content path escapes through a symlink.",
    {
      code: "ERR_UNSUPPORTED_GIT_PATH",
    },
  );
}

export async function normalizeRepositoryPath(repositoryPath, requestedPath) {
  if (
    typeof requestedPath !== "string" ||
    requestedPath.length === 0 ||
    requestedPath.includes("\0")
  ) {
    throw new GitSafetyError("Repository path is invalid.", {
      code: "ERR_UNSAFE_REPOSITORY_PATH",
    });
  }
  const absolutePath = resolve(repositoryPath, requestedPath);
  let canonicalPath;
  try {
    canonicalPath = await canonicalPotentialPath(absolutePath);
  } catch (cause) {
    throw new GitSafetyError("Cannot resolve repository path.", {
      cause,
      code: "ERR_UNSAFE_REPOSITORY_PATH",
    });
  }
  if (
    canonicalPath !== absolutePath ||
    !isWithin(repositoryPath, canonicalPath)
  ) {
    throw new GitSafetyError("Repository path escapes through a symlink.", {
      code: "ERR_UNSAFE_REPOSITORY_PATH",
    });
  }
  const relativePath = relative(repositoryPath, canonicalPath)
    .split(sep)
    .join("/");
  if (
    relativePath.length === 0 ||
    relativePath === ".git" ||
    relativePath.startsWith(".git/")
  ) {
    throw new GitSafetyError("Repository path is outside project content.", {
      code: "ERR_UNSAFE_REPOSITORY_PATH",
    });
  }
  return Object.freeze({
    path: canonicalPath,
    relativePath,
  });
}

export async function inspectPathAtRoot(
  { currentHead, runGit },
  repositoryPath,
  requestedPath,
) {
  const location = await normalizeRepositoryPath(repositoryPath, requestedPath);
  const pathspec = literalPathspec(location.relativePath);
  const indexResult = await runGit(
    repositoryPath,
    ["ls-files", "--error-unmatch", "--", pathspec],
    { allowedExitCodes: [0, 1] },
  );
  let tracked = indexResult.exitCode === 0;
  const head = await currentHead(repositoryPath);
  if (!tracked && head !== null) {
    const headResult = await runGit(repositoryPath, [
      "ls-tree",
      "-r",
      "--name-only",
      "-z",
      head,
      "--",
      pathspec,
    ]);
    tracked = headResult.stdout.length > 0;
  }
  const ignoredResult = await runGit(
    repositoryPath,
    ["check-ignore", "--no-index", "-q", "--", location.relativePath],
    { allowedExitCodes: [0, 1] },
  );
  const changedResult = await runGit(repositoryPath, [
    "status",
    "--porcelain=v1",
    "-z",
    "--untracked-files=all",
    "--ignore-submodules=all",
    "--",
    pathspec,
  ]);
  const { changedPaths } = await contentChangesAtRoot(
    { currentHead, runGit },
    repositoryPath,
    [],
    { baseHead: head },
  );
  const prefix = `${location.relativePath}/`;
  const exists = await pathExists(location.path);
  const metadata = exists ? await gitPathProbe.lstat(location.path) : null;
  return Object.freeze({
    ...location,
    changed:
      changedResult.stdout.length > 0 ||
      changedPaths.some(
        (path) => path === location.relativePath || path.startsWith(prefix),
      ),
    exists,
    kind:
      metadata === null
        ? null
        : metadata.isFile()
          ? "file"
          : metadata.isDirectory()
            ? "directory"
            : "other",
    ignored: ignoredResult.exitCode === 0,
    tracked,
  });
}

export async function inspectPathMetadataAtRoot(
  { currentHead, runGit },
  repositoryPath,
  requestedPath,
) {
  const { relativePath } = await normalizeRepositoryPath(
    repositoryPath,
    requestedPath,
  );
  const verify = await inspectContentDirectories(repositoryPath, [
    `${relativePath}/`,
  ]);
  const head = await currentHead(repositoryPath);
  const treeEntries = async (tree, path) => {
    if (tree === null) return [];
    const result = await runGit(repositoryPath, [
      "--no-replace-objects",
      "ls-tree",
      "-z",
      tree,
      "--",
      literalPathspec(path),
    ]);
    return decodeNullList(result.stdout, "Git tree entries");
  };
  let supportsSparseListing = true;
  const listIndex = async (args) => {
    if (supportsSparseListing) {
      const result = await runGit(
        repositoryPath,
        [
          "-c",
          "sparse.expectFilesOutsideOfPatterns=true",
          "ls-files",
          "--sparse",
          ...args,
        ],
        { allowedExitCodes: [0, 129] },
      );
      if (result.exitCode === 0) return result.stdout;
      if (
        !/^error: unknown option `sparse'\n/u.test(result.stderr.toString())
      ) {
        throw new GitSafetyError("Git command failed.", {
          code: "ERR_GIT_COMMAND_FAILED",
        });
      }
      supportsSparseListing = false;
    }
    // A plain listing can expand sparse directories. Keep the real index
    // selected but make all object stores and transports unavailable.
    const result = await runGit(
      repositoryPath,
      ["-c", "core.sparseCheckout=false", "ls-files", ...args],
      {
        allowedExitCodes: [0, 128],
        extraEnv: {
          GIT_ALTERNATE_OBJECT_DIRECTORIES: "",
          GIT_ALLOW_PROTOCOL: "",
          GIT_NO_LAZY_FETCH: "1",
          GIT_OBJECT_DIRECTORY: gitPathProbe.legacyObjectDenialPath(),
        },
      },
    );
    // Git can report a missing sparse tree on stderr and still exit zero.
    if (result.exitCode !== 0 || result.stderr.length !== 0)
      throw new GitSafetyError(
        "Git could not complete the legacy index query without object access.",
        { code: "ERR_UNSUPPORTED_GIT_PATH" },
      );
    return result.stdout;
  };
  const paths = [];
  for (let path = relativePath; path !== "."; path = dirname(path))
    paths.push(path);
  let sparseDirectory = null;
  let tracked = false;
  // Find a containing sparse directory before asking Git for entries beneath it.
  for (const path of paths.reverse()) {
    const target = path === relativePath;
    let indexEntries;
    if (sparseDirectory !== null) {
      indexEntries = await treeEntries(
        sparseDirectory.tree,
        path.slice(sparseDirectory.prefix.length),
      );
    } else {
      const args = ["--stage", "-z", "--", literalPathspec(path)];
      if (!target) {
        // Exclude descendants while retaining exact entries, including sparse
        // directories whose index names end with a slash.
        const escapedPath = path.replace(/[\\*?[]/gu, "\\$&");
        args.push(
          `:(top,glob,exclude)${escapedPath}/**/?*`,
          `:(top,glob,exclude)${escapedPath}/?*/**`,
        );
      }
      indexEntries = decodeNullList(await listIndex(args), "Git index entries");
      if (!target) {
        const prefix = `${path}/`;
        const directoryEntry = indexEntries.find(
          (entry) => entry.slice(entry.indexOf("\t") + 1) === prefix,
        );
        if (directoryEntry !== undefined) {
          const match = /^040000 ([a-f0-9]{40}(?:[a-f0-9]{24})?) 0\t/u.exec(
            directoryEntry,
          );
          if (match === null) {
            throw new GitSafetyError("Git sparse index entry is invalid.", {
              code: "ERR_UNSUPPORTED_GIT_PATH",
            });
          }
          sparseDirectory = { prefix, tree: match[1] };
        }
      }
    }
    const headEntries = await treeEntries(head, path);
    if (
      [indexEntries, headEntries].some((entries) =>
        entries.some((entry) => entry.startsWith("160000 ")),
      )
    )
      throw unsupportedNestedRepository();
    if (target) tracked = indexEntries.length > 0 || headEntries.length > 0;
  }
  const ignored = await runGit(
    repositoryPath,
    ["check-ignore", "--no-index", "-q", "--", `./${relativePath}`],
    { allowedExitCodes: [0, 1] },
  );
  await verify();
  return Object.freeze({ tracked, ignored: ignored.exitCode === 0 });
}

export async function normalizeAllowedPaths(repositoryPath, allowedPaths) {
  const locations = await Promise.all(
    allowedPaths.map((path) => normalizeRepositoryPath(repositoryPath, path)),
  );
  return Object.freeze(
    [...new Set(locations.map((location) => location.relativePath))].sort(),
  );
}

export async function fileContentEntry(
  absolutePath,
  path,
  metadata,
  { includeContent = false, includeGitMode = false } = {},
) {
  if (metadata.isFile()) {
    return Object.freeze({
      ...(await hashRegularFile(absolutePath, {
        includeContent,
        includeGitMode,
      })),
      kind: "file",
      path,
    });
  }
  if (metadata.isSymbolicLink()) {
    try {
      const target = await readlink(absolutePath, { encoding: "buffer" });
      const after = await gitPathProbe.lstat(absolutePath, { bigint: true });
      if (!after.isSymbolicLink() || metadataChanged(metadata, after)) {
        throw snapshotRace();
      }
      return Object.freeze({
        hash: hashBuffer(target),
        kind: "symlink",
        mode: "120000",
        path,
        size: target.length,
        ...(includeContent ? { content: target } : {}),
      });
    } catch (cause) {
      if (cause instanceof GitSafetyError) {
        throw cause;
      }
      throw snapshotRace(cause);
    }
  }
  return null;
}

export async function contentEntry(
  context,
  repositoryPath,
  path,
  { missingAllowed, includeContent = false, includeGitMode = false },
) {
  const absolutePath = resolve(repositoryPath, ...path.split("/"));
  if (
    !(await contentParentIsSafe(repositoryPath, absolutePath, {
      missingAllowed,
    }))
  ) {
    return deletedEntry(path);
  }
  let metadata;
  try {
    metadata = await gitPathProbe.lstat(absolutePath, { bigint: true });
  } catch (cause) {
    if (
      missingAllowed &&
      (cause?.code === "ENOENT" || cause?.code === "ENOTDIR")
    ) {
      return deletedEntry(path);
    }
    throw snapshotRace(cause);
  }
  const file = await fileContentEntry(absolutePath, path, metadata, {
    includeContent,
    includeGitMode,
  });
  if (file !== null) return file;
  if (metadata.isDirectory()) {
    // Ordinary file/directory replacement: children are enumerated separately.
    // A directory is never a reason to invoke Git under content-selected config.
    const verify = await inspectContentDirectories(repositoryPath, [
      `${path}/`,
    ]);
    await verify();
    if (missingAllowed) return deletedEntry(path);
    throw unsupportedNestedRepository();
  }
  throw new GitSafetyError("Changed repository path has unsupported type.", {
    code: "ERR_UNSUPPORTED_GIT_PATH",
  });
}

export async function headContentEntry(
  { runGit },
  repositoryPath,
  head,
  path,
  { includeContent = false } = {},
) {
  const result = await runGit(repositoryPath, [
    "ls-tree",
    "-z",
    head,
    "--",
    literalPathspec(path),
  ]);
  const records = decodeNullList(result.stdout, "Git tree entries");
  const record = records.find((entry) => entry.endsWith(`\t${path}`));
  if (record === undefined) {
    return null;
  }
  const separator = record.indexOf("\t");
  const [mode, type, objectId, ...extra] = record
    .slice(0, separator)
    .split(" ");
  if (
    separator === -1 ||
    extra.length > 0 ||
    !/^[0-7]{6}$/u.test(mode) ||
    !/^[a-f0-9]{40}(?:[a-f0-9]{24})?$/u.test(objectId)
  ) {
    throw new GitSafetyError("Git tree entry is invalid.", {
      code: "ERR_UNSUPPORTED_GIT_PATH",
    });
  }
  if (type === "commit" && mode === "160000") {
    throw unsupportedNestedRepository();
  }
  // A worktree file can replace a baseline directory; its children are deletions.
  if (type === "tree" && mode === "040000") return null;
  if (type !== "blob" || !["100644", "100755", "120000"].includes(mode)) {
    throw new GitSafetyError("Git tree entry has unsupported type.", {
      code: "ERR_UNSUPPORTED_GIT_PATH",
    });
  }
  const blob = await runGit(repositoryPath, ["cat-file", "blob", objectId]);
  return Object.freeze({
    hash: hashBuffer(blob.stdout),
    kind: mode === "120000" ? "symlink" : "file",
    mode,
    path,
    size: blob.stdout.length,
    ...(includeContent ? { content: blob.stdout } : {}),
  });
}

async function indexContentEntry(runGit, repositoryPath, path, entry) {
  if (entry === undefined) {
    return deletedEntry(path);
  }
  const { mode, objectId, stage } = entry;
  if (stage !== "0") {
    throw new GitSafetyError("Git index contains an unresolved entry.", {
      code: "ERR_UNSAFE_GIT_STATE",
    });
  }
  if (mode === "160000") {
    throw unsupportedNestedRepository();
  }
  if (!["100644", "100755", "120000"].includes(mode)) {
    throw new GitSafetyError("Git index entry has unsupported type.", {
      code: "ERR_UNSUPPORTED_GIT_PATH",
    });
  }
  const blob = await runGit(repositoryPath, ["cat-file", "blob", objectId]);
  return Object.freeze({
    hash: hashBuffer(blob.stdout),
    kind: mode === "120000" ? "symlink" : "file",
    mode,
    path,
    size: blob.stdout.length,
  });
}

async function stagedEntriesAtRoot(
  { currentHead, runGit },
  repositoryPath,
  allowedPaths,
) {
  const excludedPaths = new Set(allowedPaths);
  const head = await currentHead(repositoryPath);
  await supportedTrackedPaths({ runGit }, repositoryPath, head);
  const changedResult =
    head === null
      ? await runGit(repositoryPath, ["ls-files", "--cached", "-z"])
      : await runGit(repositoryPath, [
          "diff",
          "--cached",
          "--name-only",
          "--ita-invisible-in-index",
          "--no-ext-diff",
          "--no-textconv",
          "--no-renames",
          "--ignore-submodules=all",
          "-z",
          head,
          "--",
        ]);
  const changedPaths = decodeNullList(
    changedResult.stdout,
    "Staged Git paths",
  ).filter((path) => !excludedPaths.has(path));
  const entriesResult = await runGit(repositoryPath, [
    "ls-files",
    "--stage",
    "-z",
  ]);
  const entries = new Map();
  for (const record of decodeNullList(
    entriesResult.stdout,
    "Git index entries",
  )) {
    const separator = record.indexOf("\t");
    const metadata =
      separator === -1 ? [] : record.slice(0, separator).split(" ");
    const path = separator === -1 ? "" : record.slice(separator + 1);
    if (
      metadata.length !== 3 ||
      !/^[0-7]{6}$/u.test(metadata[0]) ||
      !/^[a-f0-9]{40}(?:[a-f0-9]{24})?$/u.test(metadata[1]) ||
      !/^[0-3]$/u.test(metadata[2]) ||
      path.length === 0
    ) {
      throw new GitSafetyError("Git index entry is invalid.", {
        code: "ERR_UNSUPPORTED_GIT_PATH",
      });
    }
    if (entries.has(path)) {
      throw new GitSafetyError("Git index contains unresolved entries.", {
        code: "ERR_UNSAFE_GIT_STATE",
      });
    }
    entries.set(path, {
      mode: metadata[0],
      objectId: metadata[1],
      stage: metadata[2],
    });
  }
  return { changedPaths, entries };
}

// Unlike check-attr's display values, this reports Git's effective text action.
export async function effectiveLineEndingAttribute(
  runGit,
  repositoryPath,
  path,
) {
  const { stdout } = await runGit(repositoryPath, [
    "ls-files",
    "--eol",
    "-z",
    "--",
    literalPathspec(path),
  ]);
  if (stdout.length === 0) return null;
  const records = decodeNullList(stdout, "Git line endings");
  if (records.length !== 1 || stdout.at(-1) !== 0) return null;
  const match =
    /^i\/(?:-text|none|lf|crlf|mixed)? +w\/(?:-text|none|lf|crlf|mixed)? +attr\/([^\t]*)\t(.*)$/su.exec(
      records[0],
    );
  return match?.[2] === path ? match[1].trimEnd() : null;
}

export function withGitMode(entry) {
  return entry.gitMode === undefined
    ? entry
    : { ...entry, mode: entry.gitMode };
}

function hashGitModeEntries(entries) {
  return hashEntries(entries.map(withGitMode));
}

export async function gitTrustsExecutableBit(runGit, repositoryPath) {
  const { stdout } = await runGit(
    repositoryPath,
    ["config", "--type=bool", "--default=true", "--get", "core.filemode"],
    { extraEnv: { GIT_CONFIG: undefined } },
  );
  return decodeLine(stdout, "core.filemode") === "true";
}

export async function stagedContentMatchesAtRoot(
  context,
  repositoryPath,
  allowedPaths,
  fingerprint,
  gitModeFingerprint,
) {
  const { runGit, hashCheckin } = context;
  const worktree = await inspectContentChangesAtRoot(
    context,
    repositoryPath,
    allowedPaths,
    { includeGitMode: gitModeFingerprint !== undefined },
  );
  if (
    worktree.contentFingerprint !== fingerprint ||
    (gitModeFingerprint !== undefined &&
      (worktree.hasHiddenGitModeChanges ||
        worktree.gitModeFingerprint !== gitModeFingerprint))
  )
    return false;
  const { changedPaths, entries } = await stagedEntriesAtRoot(
    context,
    repositoryPath,
    allowedPaths,
  );
  const flags = await runGit(repositoryPath, ["ls-files", "-v", "-z"]);
  const union = new Set([...changedPaths, ...worktree.changedPaths]);
  if (hiddenIndexPaths(flags.stdout).some((path) => union.has(path)))
    return false;
  const staged = await Promise.all(
    changedPaths.map((path) =>
      indexContentEntry(runGit, repositoryPath, path, entries.get(path)),
    ),
  );
  const useGitMode =
    worktree.entries.some((entry) => entry.gitMode !== undefined) &&
    (await gitTrustsExecutableBit(runGit, repositoryPath));
  const comparable = useGitMode
    ? worktree.entries.map(withGitMode)
    : worktree.entries;
  if (hashEntries(staged) === (useGitMode ? gitModeFingerprint : fingerprint))
    return true;
  const accepted = new Map(comparable.map((entry) => [entry.path, entry]));
  if (accepted.size !== staged.length) return false;
  let configuration;
  for (const stored of staged) {
    const entry = accepted.get(stored.path);
    if (!entry || entry.kind !== stored.kind || entry.mode !== stored.mode)
      return false;
    if (entriesMatch(entry, stored)) continue;
    if (entry.kind !== "file" || entries.get(entry.path).objectId.length !== 40)
      return false;
    const attributes = await effectiveLineEndingAttribute(
      runGit,
      repositoryPath,
      entry.path,
    );
    if (!["text", "text eol=lf", "text eol=crlf"].includes(attributes))
      return false;
    // check-attr takes literal filenames, unlike ls-files pathspecs.
    const result = await runGit(repositoryPath, [
      "check-attr",
      "-z",
      "--all",
      "--",
      entry.path,
    ]);
    const values = decodeNullList(result.stdout, "Git attributes");
    if (
      values.length % 3 !== 0 ||
      (values.length && result.stdout.at(-1) !== 0)
    )
      return false;
    for (let index = 0; index < values.length; index += 3) {
      if (
        values[index] !== entry.path ||
        ["filter", "ident", "working-tree-encoding"].includes(values[index + 1])
      )
        return false;
    }
    if (configuration === undefined) {
      configuration = [];
      for (const key of ["core.autocrlf", "core.eol", "core.safecrlf"]) {
        const config = await runGit(
          repositoryPath,
          ["config", "--null", "--get", key],
          { allowedExitCodes: [0, 1] },
        );
        if (config.exitCode === 1) continue;
        const value = decodeUtf8(config.stdout, "Git text configuration");
        if (!/^[A-Za-z0-9]+\0$/u.test(value)) return false;
        configuration.push([key, value.slice(0, -1)]);
      }
    }
    const candidate = await contentEntry(context, repositoryPath, entry.path, {
      missingAllowed: false,
      includeContent: true,
      includeGitMode: useGitMode,
    });
    if (!entriesMatch(withGitMode(candidate), entry)) return false;
    if (
      (await hashCheckin(
        repositoryPath,
        candidate.content,
        attributes,
        configuration,
      )) !== entries.get(entry.path).objectId
    )
      return false;
  }
  return true;
}

export function entriesMatch(left, right) {
  return (
    right !== null &&
    left.hash === right.hash &&
    left.kind === right.kind &&
    left.mode === right.mode &&
    left.size === right.size
  );
}

export async function isFullStagingAtRoot(
  context,
  repositoryPath,
  fingerprint,
) {
  // Content equality alone cannot certify hidden, intent-to-add or resolve-undo
  // state. Full staging has ordinary stage-zero entries with no semantic flags.
  // Split-index CE_UPDATE_IN_BASE (0x8000000) is storage bookkeeping only.
  const debug = await context.runGit(repositoryPath, [
    "ls-files",
    "--debug",
    "-z",
  ]);
  let offset = 0;
  while (offset < debug.stdout.length) {
    const end = debug.stdout.indexOf(0, offset);
    if (end === -1) return false;
    let metadataEnd = end;
    for (let line = 0; line < 5; line++) {
      metadataEnd = debug.stdout.indexOf(0x0a, metadataEnd + 1);
      if (metadataEnd === -1) return false;
    }
    const metadata = debug.stdout
      .subarray(end + 1, metadataEnd + 1)
      .toString("utf8");
    if (
      !/^(?:  [^\n]*\n){4}  size: [^\n]*\tflags: (?:0|8000000)\n$/u.test(
        metadata,
      )
    )
      return false;
    offset = metadataEnd + 1;
  }
  const undo = await context.runGit(repositoryPath, [
    "ls-files",
    "--resolve-undo",
    "-z",
  ]);
  return (
    undo.stdout.length === 0 &&
    (await stagedContentMatchesAtRoot(context, repositoryPath, [], fingerprint))
  );
}

export async function inspectContentChangesAtRoot(
  context,
  repositoryPath,
  allowedPaths,
  { baseHead, observePaths, includeGitMode = false } = {},
) {
  const { currentHead, runGit } = context;
  const excludedPaths = new Set(allowedPaths);
  const current = await currentHead(repositoryPath);
  const head = baseHead === undefined ? current : baseHead;
  const sourcePaths = await supportedTrackedPaths(
    context,
    repositoryPath,
    head,
  );
  if (current !== head) {
    sourcePaths.push(
      ...(await supportedTrackedPaths(context, repositoryPath, current)),
    );
  }
  await observePaths?.(sourcePaths);
  const trackedResult =
    head === null
      ? await runGit(repositoryPath, ["ls-files", "--cached", "-z"])
      : await runGit(repositoryPath, [
          "diff",
          "--name-only",
          "--ita-invisible-in-index",
          "--no-ext-diff",
          "--no-textconv",
          "--no-renames",
          "--ignore-submodules=all",
          "-z",
          head,
          "--",
        ]);
  const untrackedResult = await runGit(repositoryPath, [
    "ls-files",
    "--others",
    "--exclude-standard",
    "-z",
  ]);
  const untrackedSelection = decodeNullList(
    untrackedResult.stdout,
    "Untracked Git paths",
  );
  await observePaths?.(
    untrackedSelection.map((path) => path.replace(/\/$/u, "")),
  );
  const verifyDirectories = await inspectContentDirectories(repositoryPath, [
    ...sourcePaths,
    ...untrackedSelection,
  ]);
  const indexResult = await runGit(repositoryPath, ["ls-files", "-v", "-z"]);
  const trackedPaths = new Set(
    decodeNullList(trackedResult.stdout, "Tracked Git paths").filter(
      (path) => !excludedPaths.has(path),
    ),
  );
  const hiddenGitModeChanges = [];
  for (const path of hiddenIndexPaths(indexResult.stdout)) {
    if (excludedPaths.has(path) || trackedPaths.has(path)) {
      continue;
    }
    if (head === null) {
      trackedPaths.add(path);
      continue;
    }
    const entry = await contentEntry(context, repositoryPath, path, {
      allowedPaths,
      missingAllowed: true,
      includeGitMode,
    });
    const headEntry = await headContentEntry(
      context,
      repositoryPath,
      head,
      path,
    );
    if (!entriesMatch(entry, headEntry)) {
      trackedPaths.add(path);
    } else if (includeGitMode && !entriesMatch(withGitMode(entry), headEntry)) {
      // Owner-only differences belong to polishing's separate mode evidence.
      hiddenGitModeChanges.push(entry);
    }
  }
  const untrackedPaths = [
    ...new Set(
      untrackedSelection.map((path) =>
        path.endsWith("/") ? path.slice(0, -1) : path,
      ),
    ),
  ].filter((path) => !excludedPaths.has(path));
  const trackedEntries = [];
  for (const path of trackedPaths) {
    const entry = await contentEntry(context, repositoryPath, path, {
      allowedPaths,
      missingAllowed: true,
      includeGitMode,
    });
    if (head !== null || entry.kind !== "deleted") {
      trackedEntries.push(entry);
    }
  }
  const untrackedEntries = [];
  for (const path of untrackedPaths) {
    untrackedEntries.push(
      await contentEntry(context, repositoryPath, path, {
        allowedPaths,
        missingAllowed: false,
        includeGitMode,
      }),
    );
  }
  const combinedEntries = new Map();
  for (const entry of [...trackedEntries, ...untrackedEntries]) {
    combinedEntries.set(entry.path, entry);
  }
  await verifyDirectories();
  return Object.freeze({
    changedPaths: Object.freeze(
      [...new Set([...trackedPaths, ...untrackedPaths])].sort(),
    ),
    contentFingerprint: hashEntries(combinedEntries.values()),
    trackedContentFingerprint: hashEntries(trackedEntries),
    untrackedContentFingerprint: hashEntries(untrackedEntries),
    entries: Object.freeze([...combinedEntries.values()]),
    ...(includeGitMode
      ? {
          gitModeFingerprint: hashGitModeEntries([
            ...combinedEntries.values(),
            ...hiddenGitModeChanges,
          ]),
          hasHiddenGitModeChanges: hiddenGitModeChanges.length > 0,
        }
      : {}),
  });
}

export async function contentChangesAtRoot(
  context,
  repositoryPath,
  allowedPaths,
  options,
) {
  const { entries: _entries, ...changes } = await inspectContentChangesAtRoot(
    context,
    repositoryPath,
    allowedPaths,
    options,
  );
  return Object.freeze(changes);
}

export async function sourceChangesAtRoot(context, repositoryPath, options) {
  // Source projections bind immutable object IDs, not mutable replacement refs.
  const sourceContext = {
    currentHead: context.currentHead,
    runGit(path, argumentsList, commandOptions) {
      return context.runGit(
        path,
        ["--no-replace-objects", ...argumentsList],
        commandOptions,
      );
    },
  };
  return inspectContentChangesAtRoot(
    sourceContext,
    repositoryPath,
    [],
    options,
  );
}

export async function contentFingerprintsAtRoot(
  context,
  repositoryPath,
  allowedPaths,
  options,
) {
  const { changedPaths: _changedPaths, ...fingerprints } =
    await contentChangesAtRoot(context, repositoryPath, allowedPaths, options);
  return Object.freeze(fingerprints);
}
