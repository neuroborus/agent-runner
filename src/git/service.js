import { createHash } from "node:crypto";
import { isAbsolute, join, resolve } from "node:path";

import { gitPathProbe, workspaceInspection } from "../platform/index.js";
import {
  createCheckinHasher,
  createGitCommandRunner,
  decodeLine,
  decodeUtf8,
  GitSafetyError,
  hashBuffer,
  isEnvironment,
  isWithin,
  resolveRepository,
} from "./command.js";
import { createGitCommitService } from "./commit.js";
import {
  contentFingerprintsAtRoot,
  inspectContentChangesAtRoot,
  isFullStagingAtRoot,
  inspectPathAtRoot,
  inspectPathMetadataAtRoot,
  normalizeAllowedPaths,
  normalizeRepositoryPath,
  pathsFingerprintAtRoot,
  stagedContentMatchesAtRoot,
} from "./content.js";
import { isolateGitEnvironment } from "./environment.js";
import { createGitHandoffService } from "./handoff.js";
import { createPolishingProofService } from "./polishing-proof.js";
import { createSourceMaterializer } from "./materialization.js";
import { measureChangesAtRoot } from "./measurement.js";
import { createGitPreservationService } from "./preservation.js";
import {
  createProofBindings,
  localProofRunner,
  proofGitPaths,
} from "./proof-bindings.js";
import { selectSourcesAtRoot } from "./selection.js";
import { createWindowsGitObservation } from "./windows-observation.js";

export { GitSafetyError };

const GIT_SNAPSHOT_SCHEMA_VERSION = 1;
const SNAPSHOT_COMPARISONS = Object.freeze([
  ["head", "head"],
  ["branch", "branch"],
  ["refsFingerprint", "refs"],
  ["trackedContentFingerprint", "tracked-content"],
  ["untrackedContentFingerprint", "untracked-content"],
  ["indexFingerprint", "index"],
  ["remoteConfigurationFingerprint", "remote-configuration"],
  ["identityFingerprint", "identity"],
]);
// The only canonical read-only snapshot change-domain labels, in comparison
// order. Diagnostics may name these labels but never the compared values.
const READ_ONLY_SNAPSHOT_CHANGES = Object.freeze(
  SNAPSHOT_COMPARISONS.map(([, change]) => change),
);
const SNAPSHOT_FINGERPRINT_FIELDS = Object.freeze([
  "contentFingerprint",
  ...SNAPSHOT_COMPARISONS.slice(2).map(([field]) => field),
]);
const INTERRUPTED_CONTROL_COMPARISONS = Object.freeze([
  ["projectPath", "project-path"],
  ["allowedPaths", "allowed-paths"],
  ["head", "head"],
  ["branch", "branch"],
  ["detached", "detached-head"],
  ["refsFingerprint", "refs"],
  ["remoteConfigurationFingerprint", "remote-configuration"],
  ["identityFingerprint", "identity"],
]);
const OBJECT_ID_PATTERN = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u;
const SHA256_PATTERN = /^[a-f0-9]{64}$/u;

// Total and pure: return the known labels in canonical order, or null for
// anything malformed, unknown, duplicated, empty, oversized, or unreadable.
// Elements are read once by index, so custom iterators are never invoked.
export function normalizeReadOnlySnapshotChanges(value) {
  try {
    if (!Array.isArray(value)) return null;
    const { length } = value;
    if (
      !Number.isSafeInteger(length) ||
      length < 1 ||
      length > READ_ONLY_SNAPSHOT_CHANGES.length
    ) {
      return null;
    }
    const labels = new Set();
    for (let index = 0; index < length; index += 1) {
      const label = value[index];
      if (!READ_ONLY_SNAPSHOT_CHANGES.includes(label) || labels.has(label)) {
        return null;
      }
      labels.add(label);
    }
    return Object.freeze(
      READ_ONLY_SNAPSHOT_CHANGES.filter((label) => labels.has(label)),
    );
  } catch {
    return null;
  }
}

function readOnlyChanges(cause) {
  try {
    return cause?.code === "ERR_READ_ONLY_REPOSITORY_CHANGED"
      ? normalizeReadOnlySnapshotChanges(cause.changes)
      : null;
  } catch {
    return null;
  }
}

function isRecord(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function isDirectoryIdentity(value) {
  return (
    isRecord(value) &&
    Object.keys(value).length === 2 &&
    ["device", "inode"].every(
      (field) =>
        Object.hasOwn(value, field) &&
        typeof value[field] === "string" &&
        /^\d+$/u.test(value[field]),
    )
  );
}

function assertOptions(value, name) {
  if (!isRecord(value)) {
    throw new GitSafetyError(`${name} must be an object.`, {
      code: "ERR_INVALID_GIT_OPTIONS",
    });
  }
  return value;
}

function assertBoolean(value, name) {
  if (typeof value !== "boolean") {
    throw new GitSafetyError(`${name} must be a boolean.`, {
      code: "ERR_INVALID_GIT_OPTIONS",
    });
  }
  return value;
}

function isPathList(value, maximum = 256) {
  if (!Array.isArray(value) || value.length > maximum) {
    return false;
  }
  for (const entry of value) {
    if (typeof entry !== "string" || entry.length === 0) {
      return false;
    }
  }
  return true;
}

function assertPathList(value, name, maximum = 256) {
  if (!isPathList(value, maximum)) {
    throw new GitSafetyError(`${name} must be an array of paths.`, {
      code: "ERR_INVALID_GIT_OPTIONS",
    });
  }
  return value;
}

function assertSnapshot(value) {
  if (
    !isRecord(value) ||
    value.schemaVersion !== GIT_SNAPSHOT_SCHEMA_VERSION ||
    typeof value.projectPath !== "string" ||
    value.projectPath.length === 0 ||
    !isPathList(value.allowedPaths) ||
    (value.head !== null &&
      (typeof value.head !== "string" ||
        !OBJECT_ID_PATTERN.test(value.head))) ||
    (value.branch !== null &&
      (typeof value.branch !== "string" || value.branch.length === 0)) ||
    typeof value.detached !== "boolean" ||
    value.detached !== (value.branch === null && value.head !== null) ||
    typeof value.clean !== "boolean" ||
    typeof value.identityAvailable !== "boolean" ||
    SNAPSHOT_FINGERPRINT_FIELDS.some(
      (field) =>
        typeof value[field] !== "string" || !SHA256_PATTERN.test(value[field]),
    )
  ) {
    throw new GitSafetyError("Previous Git snapshot is invalid.", {
      code: "ERR_INVALID_GIT_SNAPSHOT",
    });
  }
  return value;
}

// Shape-only validation; it never inspects the live repository.
export { assertSnapshot as assertGitSnapshot };

export function createGitService(options = {}) {
  assertOptions(options, "Git-service options");
  const {
    authorizationIdFactory,
    env = process.env,
    gitBinary = "git",
  } = options;
  if (
    !isEnvironment(env) ||
    typeof gitBinary !== "string" ||
    gitBinary.trim().length === 0 ||
    /[\0\r\n]/u.test(gitBinary) ||
    (authorizationIdFactory !== undefined &&
      typeof authorizationIdFactory !== "function")
  ) {
    throw new GitSafetyError("Git-service options are invalid.", {
      code: "ERR_INVALID_GIT_OPTIONS",
    });
  }
  const runGit = createGitCommandRunner({ env, gitBinary });
  // Identity queries read the same sources as the isolated commit executors.
  const runIdentityGit = createGitCommandRunner({
    env: isolateGitEnvironment(env),
    gitBinary,
  });

  async function currentHead(repositoryPath, execute = runGit) {
    const result = await execute(
      repositoryPath,
      ["rev-parse", "--verify", "HEAD"],
      { allowedExitCodes: [0, 128] },
    );
    return result.exitCode === 0 ? decodeLine(result.stdout, "Git HEAD") : null;
  }

  const contentContext = Object.freeze({
    currentHead,
    runGit,
    hashCheckin: createCheckinHasher({ env, gitBinary, runGit }),
  });
  const sourceMaterializer = createSourceMaterializer(contentContext);

  async function inspectHead(options) {
    assertOptions(options, "HEAD-inspection options");
    const repositoryPath = await resolveRepository(runGit, options.projectPath);
    const head = await currentHead(repositoryPath);
    if (head === null) return Object.freeze({ head, subject: null });
    // Read the immutable object selected above, never a second resolution of HEAD.
    const result = await runGit(repositoryPath, [
      "--no-replace-objects",
      "show",
      "--no-patch",
      "--no-show-signature",
      "--no-notes",
      "--no-decorate",
      "--encoding=UTF-8",
      "--format=%s",
      head,
      "--",
    ]);
    return Object.freeze({
      head,
      subject: decodeUtf8(result.stdout, "Git HEAD subject").replace(
        /\n$/u,
        "",
      ),
    });
  }

  async function resolveProject(projectPath) {
    return resolveRepository(runGit, projectPath);
  }

  async function selectSources(options) {
    assertOptions(options, "Source-selection options");
    const { projectPath, expectedSelectionFingerprint, signal } = options;
    if (
      Object.keys(options).some(
        (key) =>
          !["projectPath", "expectedSelectionFingerprint", "signal"].includes(
            key,
          ),
      ) ||
      (signal !== undefined && !(signal instanceof AbortSignal)) ||
      (expectedSelectionFingerprint !== undefined &&
        (typeof expectedSelectionFingerprint !== "string" ||
          !SHA256_PATTERN.test(expectedSelectionFingerprint)))
    ) {
      throw new GitSafetyError("Source-selection options are invalid.", {
        code: "ERR_INVALID_GIT_OPTIONS",
      });
    }
    const execute = (path, args, options) =>
      runGit(path, args, { ...options, signal });
    let repositoryPath;
    try {
      repositoryPath = await resolveRepository(execute, projectPath);
    } finally {
      signal?.throwIfAborted();
    }
    return selectSourcesAtRoot(
      {
        currentHead: (path) => currentHead(path, execute),
        indexFingerprint: (path) => indexFingerprint(path, execute),
        runGit: execute,
        signal,
      },
      repositoryPath,
      expectedSelectionFingerprint,
    );
  }

  async function inspectPath(options) {
    assertOptions(options, "Path-inspection options");
    const { path, projectPath } = options;
    const repositoryPath = await resolveRepository(runGit, projectPath);
    return inspectPathAtRoot(contentContext, repositoryPath, path);
  }

  async function inspectPathMetadata(options) {
    assertOptions(options, "Path-inspection options");
    const { path, projectPath } = options;
    const repositoryPath = await resolveRepository(runGit, projectPath);
    return inspectPathMetadataAtRoot(contentContext, repositoryPath, path);
  }

  async function refsFingerprints(
    repositoryPath,
    excludedRef = null,
    execute = runGit,
  ) {
    const result = await execute(repositoryPath, [
      "for-each-ref",
      "--format=%(refname)%00%(objectname)%00%(symref)",
    ]);
    const all = hashBuffer(result.stdout);
    if (excludedRef === null) {
      return Object.freeze({ all, excluding: all });
    }
    const excludedPrefix = Buffer.from(`${excludedRef}\0`);
    const hash = createHash("sha256");
    let offset = 0;
    while (offset < result.stdout.length) {
      const newline = result.stdout.indexOf(0x0a, offset);
      const end = newline === -1 ? result.stdout.length : newline + 1;
      const record = result.stdout.subarray(offset, end);
      if (!record.subarray(0, excludedPrefix.length).equals(excludedPrefix)) {
        hash.update(record);
      }
      offset = end;
    }
    return Object.freeze({ all, excluding: hash.digest("hex") });
  }

  async function inspectSemanticIndex(repositoryPath, execute = runGit) {
    const results = await Promise.allSettled([
      execute(repositoryPath, ["ls-files", "--stage", "--resolve-undo", "-z"]),
      execute(repositoryPath, ["ls-files", "-v", "-z"]),
      execute(repositoryPath, [
        "diff",
        "--cached",
        "--raw",
        "--abbrev=64",
        "--ita-invisible-in-index",
        "--ignore-submodules=all",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "-z",
      ]),
    ]);
    for (const result of results)
      if (result.status === "rejected") throw result.reason;
    const [entries, flags, cachedChanges] = results.map(({ value }) => value);
    const fingerprint = createHash("sha256")
      .update(entries.stdout)
      .update("\0")
      .update(flags.stdout)
      .update("\0")
      .update(cachedChanges.stdout)
      .digest("hex");
    return { fingerprint, hasStagedEntries: cachedChanges.stdout.length > 0 };
  }

  async function indexFingerprint(repositoryPath, execute) {
    return (await inspectSemanticIndex(repositoryPath, execute)).fingerprint;
  }

  async function remoteConfigurationFingerprint(
    repositoryPath,
    execute = runGit,
  ) {
    const remotesResult = await execute(repositoryPath, ["remote"]);
    const remotes = decodeUtf8(remotesResult.stdout, "Git remote names")
      .split(/\r?\n/u)
      .filter(Boolean)
      .sort();
    const hash = createHash("sha256");
    for (const remote of remotes) {
      if (/\0|\r|\n/u.test(remote)) {
        throw new GitSafetyError("Git remote name is invalid.", {
          code: "ERR_UNSUPPORTED_GIT_CONFIGURATION",
        });
      }
      const fetch = await execute(
        repositoryPath,
        ["remote", "get-url", "--all", "--", remote],
        { allowedExitCodes: [0, 2] },
      );
      const push = await execute(
        repositoryPath,
        ["remote", "get-url", "--push", "--all", "--", remote],
        { allowedExitCodes: [0, 2] },
      );
      hash
        .update(Buffer.from(remote))
        .update("\0")
        .update(fetch.stdout)
        .update("\0")
        .update(push.stdout)
        .update("\0");
    }
    const configuration = await execute(
      repositoryPath,
      ["config", "--null", "--get-regexp", "^(remote|url)\\."],
      { allowedExitCodes: [0, 1] },
    );
    hash.update(configuration.stdout);
    return hash.digest("hex");
  }

  async function identitySnapshot(repositoryPath, execute = runIdentityGit) {
    const fixedDates = {
      GIT_AUTHOR_DATE: "2000-01-01T00:00:00Z",
      GIT_COMMITTER_DATE: "2000-01-01T00:00:00Z",
    };
    const author = await execute(
      repositoryPath,
      ["-c", "user.useConfigOnly=true", "var", "GIT_AUTHOR_IDENT"],
      { allowedExitCodes: [0, 128], extraEnv: fixedDates },
    );
    const committer = await execute(
      repositoryPath,
      ["-c", "user.useConfigOnly=true", "var", "GIT_COMMITTER_IDENT"],
      { allowedExitCodes: [0, 128], extraEnv: fixedDates },
    );
    const configuration = await execute(
      repositoryPath,
      ["config", "--null", "--get-regexp", "^user\\.(name|email)$"],
      { allowedExitCodes: [0, 1] },
    );
    const identityFingerprint = createHash("sha256")
      .update(`${author.exitCode}\0`)
      .update(author.stdout)
      .update(`\0${committer.exitCode}\0`)
      .update(committer.stdout)
      .update("\0")
      .update(configuration.stdout)
      .digest("hex");
    function valueFingerprint(result, name) {
      if (result.exitCode !== 0) {
        return createHash("sha256")
          .update(`${result.exitCode}\0`)
          .update(result.stdout)
          .digest("hex");
      }
      const value = decodeLine(result.stdout, name);
      const match = /^(.*) <([^<>]+)> -?\d+ [+-]\d{4}$/u.exec(value);
      if (match === null) {
        throw new GitSafetyError(`${name} is invalid.`, {
          code: "ERR_UNSUPPORTED_GIT_CONFIGURATION",
        });
      }
      return hashBuffer(Buffer.from(`${match[1]}\0${match[2]}`));
    }
    return Object.freeze({
      identityAvailable: author.exitCode === 0 && committer.exitCode === 0,
      identityFingerprint,
      authorIdentityFingerprint: valueFingerprint(
        author,
        "Git author identity",
      ),
      committerIdentityFingerprint: valueFingerprint(
        committer,
        "Git committer identity",
      ),
    });
  }

  async function snapshot(options, observeEntries, observePaths) {
    assertOptions(options, "Git-snapshot options");
    const { allowedPaths = [], projectPath } = options;
    assertPathList(allowedPaths, "allowedPaths");
    const repositoryPath = await resolveRepository(runGit, projectPath);
    const normalizedAllowedPaths = await normalizeAllowedPaths(
      repositoryPath,
      allowedPaths,
    );
    const head = await currentHead(repositoryPath);
    const branchResult = await runGit(
      repositoryPath,
      ["symbolic-ref", "-q", "HEAD"],
      { allowedExitCodes: [0, 1] },
    );
    const branch =
      branchResult.exitCode === 0
        ? decodeLine(branchResult.stdout, "Git branch")
        : null;
    const status = await runGit(repositoryPath, [
      "status",
      "--porcelain=v1",
      "-z",
      "--untracked-files=all",
      "--ignore-submodules=all",
    ]);
    const {
      changedPaths,
      entries,
      gitModeFingerprint,
      hasHiddenGitModeChanges,
      ...content
    } = await inspectContentChangesAtRoot(
      contentContext,
      repositoryPath,
      normalizedAllowedPaths,
      { observePaths, includeGitMode: observeEntries !== undefined },
    );
    observeEntries?.({
      entries,
      ...content,
      gitModeFingerprint,
      hasHiddenGitModeChanges,
    });
    const identity = await identitySnapshot(repositoryPath);
    return Object.freeze({
      schemaVersion: GIT_SNAPSHOT_SCHEMA_VERSION,
      projectPath: repositoryPath,
      allowedPaths: normalizedAllowedPaths,
      head,
      branch,
      detached: branch === null && head !== null,
      clean: status.stdout.length === 0 && changedPaths.length === 0,
      refsFingerprint: (await refsFingerprints(repositoryPath)).all,
      ...content,
      indexFingerprint: await indexFingerprint(repositoryPath),
      remoteConfigurationFingerprint:
        await remoteConfigurationFingerprint(repositoryPath),
      identityAvailable: identity.identityAvailable,
      identityFingerprint: identity.identityFingerprint,
    });
  }

  async function contentFingerprintAgainst(repositoryPath, baseHead) {
    return (
      await contentFingerprintsAtRoot(contentContext, repositoryPath, [], {
        baseHead,
      })
    ).contentFingerprint;
  }

  // Capture routing and directory identity without binding mutable Git data
  // such as HEAD, refs, or the index.
  async function worktreeFingerprint(projectPath) {
    const execute = localProofRunner(runGit);
    const bindings = createProofBindings("ERR_GIT_SNAPSHOT_RACE");
    const root = await bindings.bind(projectPath);
    const marker = await bindings.bind(join(projectPath, ".git"), {
      digest: true,
    });
    const invalid = () =>
      new GitSafetyError("Cannot verify the Git worktree identity.", {
        code: "ERR_GIT_SNAPSHOT_RACE",
      });
    if (
      !root?.stat?.isDirectory() ||
      !(marker?.stat?.isDirectory() || marker?.stat?.isFile()) ||
      (await resolveRepository(execute, projectPath)) !== projectPath
    )
      throw invalid();
    const { gitDir, commonDir } = await proofGitPaths(execute, projectPath);
    const routing = await bindings.bind(join(gitDir, "commondir"), {
      digest: true,
    });
    const directories = new Map([
      [projectPath, root],
      [join(projectPath, ".git"), marker],
    ]);
    for (const path of new Set([gitDir, commonDir])) {
      const directory = await bindings.bind(path);
      if (!directory?.stat?.isDirectory()) throw invalid();
      directories.set(path, directory);
    }
    const current = await proofGitPaths(execute, projectPath);
    if (
      current.gitDir !== gitDir ||
      current.commonDir !== commonDir ||
      !(await bindings.verify())
    )
      throw invalid();
    const identities = [...directories].map(([path, { stat, hash }]) => [
      path,
      stat.dev.toString(),
      stat.ino.toString(),
      stat.birthtimeNs.toString(),
      hash ?? null,
    ]);
    return createHash("sha256")
      .update(JSON.stringify([identities, routing?.hash ?? null]))
      .digest("hex");
  }

  async function contentFingerprint(options) {
    assertOptions(options, "Content-fingerprint options");
    const { allowedPaths = [], projectPath } = options;
    assertPathList(allowedPaths, "allowedPaths");
    const repositoryPath = await resolveRepository(runGit, projectPath);
    const normalizedAllowedPaths = await normalizeAllowedPaths(
      repositoryPath,
      allowedPaths,
    );
    return (
      await contentFingerprintsAtRoot(
        contentContext,
        repositoryPath,
        normalizedAllowedPaths,
      )
    ).contentFingerprint;
  }

  // Measure the worktree once against a caller-verified immutable step baseline.
  // The expected fingerprint binds the result to the inspected candidate.
  async function measureChanges(options) {
    assertOptions(options, "Change-measurement options");
    const { baseHead, expectedContentFingerprint, projectPath } = options;
    if (
      (baseHead !== null &&
        (typeof baseHead !== "string" || !OBJECT_ID_PATTERN.test(baseHead))) ||
      typeof expectedContentFingerprint !== "string" ||
      !SHA256_PATTERN.test(expectedContentFingerprint)
    ) {
      throw new GitSafetyError("Change-measurement options are invalid.", {
        code: "ERR_INVALID_GIT_OPTIONS",
      });
    }
    const repositoryPath = await resolveRepository(runGit, projectPath);
    return measureChangesAtRoot(contentContext, repositoryPath, {
      baseHead,
      expectedContentFingerprint,
    });
  }

  async function validationInfrastructureFingerprint(
    options,
    context = contentContext,
  ) {
    assertOptions(options, "Validation-infrastructure options");
    const { paths, projectPath } = options;
    assertPathList(paths, "paths", 512);
    const repositoryPath = await resolveRepository(context.runGit, projectPath);
    return pathsFingerprintAtRoot(context, repositoryPath, paths);
  }

  async function materializeSource(options) {
    assertOptions(options, "Source-materialization options");
    const {
      baseHead,
      destinationIdentity,
      destinationPath,
      expectedContentFingerprint,
      projectPath,
      protectedPaths = [],
      signal,
    } = options;
    if (
      (baseHead !== null &&
        (typeof baseHead !== "string" || !OBJECT_ID_PATTERN.test(baseHead))) ||
      !isDirectoryIdentity(destinationIdentity) ||
      typeof destinationPath !== "string" ||
      !isAbsolute(destinationPath) ||
      resolve(destinationPath) !== destinationPath ||
      typeof expectedContentFingerprint !== "string" ||
      !SHA256_PATTERN.test(expectedContentFingerprint) ||
      !isPathList(protectedPaths) ||
      protectedPaths.some(
        (path) => !isAbsolute(path) || resolve(path) !== path,
      ) ||
      (signal !== undefined && !(signal instanceof AbortSignal))
    ) {
      throw new GitSafetyError("Source-materialization options are invalid.", {
        code: "ERR_INVALID_GIT_OPTIONS",
      });
    }
    const repositoryPath = await resolveRepository(runGit, projectPath);
    if (
      isWithin(repositoryPath, destinationPath) ||
      isWithin(destinationPath, repositoryPath)
    ) {
      throw new GitSafetyError(
        "Source-materialization destination overlaps the repository.",
        { code: "ERR_UNSAFE_REPOSITORY_PATH" },
      );
    }
    return sourceMaterializer({
      baseHead,
      destinationIdentity,
      destinationPath,
      expectedContentFingerprint,
      protectedPaths,
      repositoryPath,
      signal,
    });
  }

  async function preflight(options, observeEntries) {
    assertOptions(options, "Git-preflight options");
    const {
      allowedPaths = [],
      projectPath,
      requireClean = false,
      requireIdentity = false,
      requiredIgnoredPaths = [],
      captureIndexBytes = false,
    } = options;
    assertPathList(allowedPaths, "allowedPaths");
    assertBoolean(requireClean, "requireClean");
    assertBoolean(requireIdentity, "requireIdentity");
    assertPathList(requiredIgnoredPaths, "requiredIgnoredPaths");
    const repositoryPath = await resolveRepository(runGit, projectPath);
    const indexBefore = captureIndexBytes
      ? await proofService.capturePolishingIndex(repositoryPath)
      : null;
    const ignoredPaths = [];
    for (const path of requiredIgnoredPaths) {
      const inspected = await inspectPathAtRoot(
        contentContext,
        repositoryPath,
        path,
      );
      if (inspected.tracked || !inspected.ignored) {
        throw new GitSafetyError(
          "Repository-local artifact path must be ignored and untracked.",
          { code: "ERR_REPOSITORY_ARTIFACT_NOT_IGNORED" },
        );
      }
      ignoredPaths.push(inspected);
    }
    const repositorySnapshot = await snapshot(
      {
        allowedPaths,
        projectPath: repositoryPath,
      },
      observeEntries,
    );
    const indexAfter = captureIndexBytes
      ? await proofService.capturePolishingIndex(repositoryPath)
      : null;
    if (requireClean && !repositorySnapshot.clean) {
      throw new GitSafetyError("Repository must be clean before this run.", {
        code: "ERR_REPOSITORY_NOT_CLEAN",
      });
    }
    if (requireIdentity && !repositorySnapshot.identityAvailable) {
      throw new GitSafetyError(
        "Repository must have an existing Git author and committer identity.",
        { code: "ERR_GIT_IDENTITY_REQUIRED" },
      );
    }
    return Object.freeze({
      ignoredPaths: Object.freeze(ignoredPaths),
      snapshot: repositorySnapshot,
      ...(captureIndexBytes
        ? {
            indexByteBaseline:
              indexBefore?.kind === indexAfter?.kind &&
              indexBefore?.sha256 === indexAfter?.sha256
                ? indexBefore
                : null,
          }
        : {}),
    });
  }

  async function assertUnchanged(previousSnapshot, observeEntries) {
    assertSnapshot(previousSnapshot);
    const currentSnapshot = await snapshot(
      {
        allowedPaths: previousSnapshot.allowedPaths,
        projectPath: previousSnapshot.projectPath,
      },
      observeEntries,
    );
    const changes = SNAPSHOT_COMPARISONS.filter(
      ([field]) => previousSnapshot[field] !== currentSnapshot[field],
    ).map(([, change]) => change);
    if (changes.length > 0) {
      throw new GitSafetyError("Read-only repository snapshot changed.", {
        changes,
        code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
      });
    }
    return currentSnapshot;
  }

  async function reconcileInterrupted(
    previousSnapshot,
    {
      allowWorkspaceChanges = false,
      allowIndexChanges = allowWorkspaceChanges,
    } = {},
  ) {
    assertSnapshot(previousSnapshot);
    assertBoolean(allowWorkspaceChanges, "allowWorkspaceChanges");
    assertBoolean(allowIndexChanges, "allowIndexChanges");
    if (allowIndexChanges && !allowWorkspaceChanges) {
      throw new GitSafetyError(
        "allowIndexChanges requires allowWorkspaceChanges.",
        { code: "ERR_INVALID_GIT_OPTIONS" },
      );
    }
    if (!allowWorkspaceChanges) {
      return assertUnchanged(previousSnapshot);
    }
    const currentSnapshot = await snapshot({
      allowedPaths: previousSnapshot.allowedPaths,
      projectPath: previousSnapshot.projectPath,
    });
    const changes = INTERRUPTED_CONTROL_COMPARISONS.filter(
      ([field]) =>
        !Object.is(previousSnapshot[field], currentSnapshot[field]) &&
        !(
          field === "allowedPaths" &&
          previousSnapshot.allowedPaths.length ===
            currentSnapshot.allowedPaths.length &&
          previousSnapshot.allowedPaths.every(
            (path, index) => path === currentSnapshot.allowedPaths[index],
          )
        ),
    ).map(([, change]) => change);
    if (
      !allowIndexChanges &&
      previousSnapshot.indexFingerprint !== currentSnapshot.indexFingerprint
    ) {
      changes.push("index");
    }
    if (changes.length > 0) {
      throw new GitSafetyError(
        "Repository controls changed during an interrupted writable turn.",
        {
          changes,
          code: "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED",
        },
      );
    }
    return currentSnapshot;
  }

  const commitService = createGitCommitService({
    assertSnapshot,
    authorizationIdFactory,
    contentFingerprintAgainst,
    isFullStaging: (repositoryPath, fingerprint) =>
      isFullStagingAtRoot(contentContext, repositoryPath, fingerprint),
    identitySnapshot,
    refsFingerprints,
    runGit,
    snapshot,
  });
  const proofService = createPolishingProofService({
    ...contentContext,
    env,
    identityGit: runIdentityGit,
    async controls(root, context) {
      const execute = context.runGit;
      const projectPath = await resolveRepository(execute, root);
      const head = await context.currentHead(root);
      const result = await execute(root, ["symbolic-ref", "-q", "HEAD"], {
        allowedExitCodes: [0, 1],
      });
      const branch =
        result.exitCode === 0 ? decodeLine(result.stdout, "Git branch") : null;
      const identity = await identitySnapshot(root, (path, args, options) =>
        context.identityGit(path, args, {
          ...options,
          allowUnavailableIdentity: args[2] === "var",
        }),
      );
      const index = await inspectSemanticIndex(root, execute);
      return {
        hasStagedEntries: index.hasStagedEntries,
        controls: {
          projectPath,
          head,
          branch,
          detached: branch === null && head !== null,
          refsFingerprint: (await refsFingerprints(root, null, execute)).all,
          indexFingerprint: index.fingerprint,
          remoteConfigurationFingerprint: await remoteConfigurationFingerprint(
            root,
            context.remoteGit,
          ),
          identityAvailable: identity.identityAvailable,
          identityFingerprint: identity.identityFingerprint,
        },
      };
    },
    async inspectPath({ projectPath, path }, context) {
      const location = await normalizeRepositoryPath(projectPath, path);
      const metadata = await inspectPathMetadataAtRoot(
        context,
        projectPath,
        path,
      );
      let file;
      try {
        file = await gitPathProbe.lstat(location.path);
      } catch (cause) {
        if (!["ENOENT", "ENOTDIR"].includes(cause?.code)) throw cause;
      }
      return Object.freeze({
        ...location,
        ...metadata,
        exists: file !== undefined,
        kind: file?.isFile()
          ? "file"
          : file?.isDirectory()
            ? "directory"
            : file
              ? "other"
              : null,
      });
    },
    validationInfrastructureFingerprint,
  });

  function beginPolishingAcceptance({ expected, scopePaths }) {
    return proofService.beginPolishingAcceptance(
      assertSnapshot(expected),
      scopePaths,
    );
  }

  const handoffService = createGitHandoffService({
    assertSnapshot,
    bindHandoffInspection: proofService.bindHandoffInspection,
    proveWitness: proofService.witness,
    proofGit: proofService.proofGit,
    stagedContentMatches: (
      repositoryPath,
      allowedPaths,
      fingerprint,
      gitModeFingerprint,
    ) =>
      stagedContentMatchesAtRoot(
        contentContext,
        repositoryPath,
        allowedPaths,
        fingerprint,
        gitModeFingerprint,
      ),
    runGit,
    snapshot,
  });

  const service = {
    assertUnchanged,
    ...createGitPreservationService({
      contentContext,
      assertSnapshot,
      assertUnchanged,
      reconcileInterrupted,
      snapshot,
    }),
    ...commitService,
    ...handoffService,
    beginPolishingAcceptance,
    observePolishingAcceptance: proofService.observePolishingAcceptance,
    contentFingerprint,
    inspectPath,
    inspectPathMetadata,
    preflight,
    readOnlyChanges,
    reconcileInterrupted,
    inspectHead,
    materializeSource,
    measureChanges,
    resolveProject,
    selectSources,
    snapshot,
    validationInfrastructureFingerprint,
    worktreeFingerprint,
  };
  if (workspaceInspection.openSession !== undefined) {
    const observation = createWindowsGitObservation(env, gitBinary);
    const admitted = { ...observation, readOnlyChanges };
    async function unavailable() {
      throw new GitSafetyError(
        "This Git operation is unavailable on Windows.",
        {
          code: "ERR_GIT_UNAVAILABLE",
        },
      );
    }
    return Object.freeze(
      Object.fromEntries(
        Object.keys(service).map((name) => [
          name,
          Object.hasOwn(admitted, name) ? admitted[name] : unavailable,
        ]),
      ),
    );
  }
  return Object.freeze(service);
}
