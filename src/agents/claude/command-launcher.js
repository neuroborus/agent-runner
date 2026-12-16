import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import {
  access,
  chmod,
  mkdtemp,
  mkdir,
  lstat,
  open,
  readdir,
  readFile,
  realpath,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import {
  basename,
  delimiter,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
} from "node:path";

import { canReadFiles } from "../file-access.js";
import {
  CLAUDE_COMMAND_SHELL_PROOF,
  createCommandShell,
  createToolHome,
  nativeLauncherSource,
  projectionSource,
  refusalSource,
  toolHomeArguments,
  toolHomePlacements,
} from "./projection.js";

export { CLAUDE_COMMAND_SHELL_PROOF };

import { createClaudeSeccompFilter } from "./seccomp-filter.js";

const PRIVATE_TEMPORARY_ROOT = "/tmp";
const PRIVATE_RUNTIME_ROOT = "/run";
const CLAUDE_MANAGED_SETTINGS_DIRECTORY = "/etc/claude-code";

export const CLAUDE_COMMAND_LAUNCHER_TOKEN =
  "AGENT_RUNNER_CLAUDE_COMMAND_LAUNCHER_TOKEN";

export function claudeCommandLauncherSettings(path) {
  return JSON.stringify({ sandbox: { bwrapPath: path } });
}

function containsPath(parent, child) {
  const path = relative(resolve(parent), resolve(child));
  return path === "" || (path !== ".." && !path.startsWith(`..${sep}`));
}

// Pin the bash or zsh shell Claude would otherwise select before the turn
// environment names the Runner shell instead.
async function commandShell(environment) {
  for (const candidate of [environment.CLAUDE_CODE_SHELL, environment.SHELL]) {
    if (
      typeof candidate !== "string" ||
      !isAbsolute(candidate) ||
      !/bash|zsh/u.test(basename(candidate))
    )
      continue;
    try {
      return await resolveExecutable(candidate, environment);
    } catch {
      // Claude also falls back to shell detection.
    }
  }
  return resolveExecutable("bash", environment);
}

// Resolve bwrap as Claude does when its policy tier leaves bwrapPath unset.
export function selectedClaudeBubblewrap(environment) {
  return resolveExecutable("bwrap", environment);
}

// Administrator managed settings outrank the spawning-parent policy, and Claude
// takes the first bwrapPath across that tier before consulting PATH. Report
// whether the documented Linux managed-settings file or a drop-in may select
// another executable: an explicit bwrapPath, a policy helper whose tier cannot
// be inspected, or a document that cannot be read or parsed.
export async function claudeManagedBubblewrapOverride(
  directory = CLAUDE_MANAGED_SETTINGS_DIRECTORY,
) {
  const dropIns = join(directory, "managed-settings.d");
  const paths = [join(directory, "managed-settings.json")];
  try {
    for (const entry of await readdir(dropIns, { withFileTypes: true })) {
      if (
        (entry.isFile() || entry.isSymbolicLink()) &&
        entry.name.endsWith(".json") &&
        !entry.name.startsWith(".")
      )
        paths.push(join(dropIns, entry.name));
    }
  } catch (cause) {
    if (!["ENOENT", "ENOTDIR"].includes(cause?.code)) return true;
  }
  for (const path of paths) {
    let settings;
    try {
      settings = JSON.parse(await readFile(path, "utf8"));
    } catch (cause) {
      if (["ENOENT", "ENOTDIR"].includes(cause?.code)) continue;
      return true;
    }
    if (
      settings?.sandbox?.bwrapPath !== undefined ||
      settings?.policyHelper !== undefined ||
      settings?.policyHelpers !== undefined
    )
      return true;
  }
  return false;
}

export async function canReadClaudeFiles(
  paths,
  isolationPolicy,
  readMounts = [],
) {
  if (!["native", "runner-boundary"].includes(isolationPolicy)) return false;
  if (!Array.isArray(paths) || paths.length === 0) return false;
  for (const path of paths) {
    if (
      !(await canReadFiles(
        [path],
        [
          "/dev",
          "/proc",
          ...(isolationPolicy === "runner-boundary" &&
          !readMounts.some(
            (root) => typeof path === "string" && containsPath(root, path),
          )
            ? [PRIVATE_TEMPORARY_ROOT, PRIVATE_RUNTIME_ROOT]
            : []),
        ],
      ))
    )
      return false;
  }
  return true;
}

async function resolveExecutable(binary, environment) {
  if (isAbsolute(binary)) {
    await access(binary, constants.X_OK);
    const path = await realpath(binary);
    if (!(await stat(path)).isFile()) {
      throw new Error("Claude command isolation executable is unavailable.");
    }
    return path;
  }
  for (const directory of (environment.PATH ?? "")
    .split(delimiter)
    .filter(isAbsolute)) {
    const candidate = join(directory, binary);
    try {
      await access(candidate, constants.X_OK);
      const path = await realpath(candidate);
      if ((await stat(path)).isFile()) return path;
    } catch {
      // Continue past unusable absolute PATH entries.
    }
  }
  throw new Error("Claude command isolation executable is unavailable.");
}

async function claudeIncidentalWritablePaths(environment) {
  const homeDirectory =
    typeof environment.HOME === "string" && isAbsolute(environment.HOME)
      ? environment.HOME
      : homedir();
  const candidates = [
    "/tmp/claude",
    "/private/tmp/claude",
    join(homeDirectory, ".npm/_logs"),
    join(homeDirectory, ".claude/debug"),
    join(
      environment.CLAUDE_CONFIG_DIR ?? join(homeDirectory, ".claude"),
      ".cc-writes",
    ),
  ];
  const paths = new Set(candidates.map((path) => resolve(path)));
  for (const path of candidates) {
    try {
      paths.add(await realpath(path));
    } catch {
      // Claude omits missing default write paths from its bubblewrap arguments.
    }
  }
  return [...paths];
}

function runnerBoundaryArguments({
  access,
  cwd,
  gitDirectories,
  hiddenDirectory,
  directoryPolicy,
}) {
  const filesystemArguments = [
    "--tmpfs",
    PRIVATE_TEMPORARY_ROOT,
    "--dir",
    "/tmp/claude",
    "--tmpfs",
    PRIVATE_RUNTIME_ROOT,
  ];
  // Each mounted destination in order, with how its strict descendants are
  // proved: a namespace tree holds only bubblewrap-created entries, including
  // the directory bubblewrap creates inside the private /tmp, and a host
  // self-bind shows the host tree at its own spelling.
  const placements = [
    [PRIVATE_TEMPORARY_ROOT, "namespace"],
    ["/tmp/claude", "namespace"],
    [PRIVATE_RUNTIME_ROOT, "namespace"],
  ];
  if (
    !containsPath("/tmp", hiddenDirectory) &&
    !containsPath("/run", hiddenDirectory) &&
    !containsPath("/dev", hiddenDirectory)
  ) {
    filesystemArguments.push("--tmpfs", hiddenDirectory);
    placements.push([hiddenDirectory, "namespace"]);
  }
  filesystemArguments.push(
    access === "workspace-write" && directoryPolicy === undefined
      ? "--bind"
      : "--ro-bind",
    cwd,
    cwd,
    ...(directoryPolicy?.writablePaths ?? []).flatMap((path) => [
      "--bind",
      path,
      path,
    ]),
  );
  placements.push(
    [cwd, "host"],
    ...(directoryPolicy?.writablePaths ?? []).map((path) => [path, "host"]),
  );
  const finalArguments = ["--as-pid-1", "--cap-drop", "ALL", "--proc", "/proc"];
  // Bubblewrap fills /proc with its own entries and symlinks.
  const finalPlacements = [["/proc", "opaque"]];
  for (const gitDirectory of new Set(gitDirectories)) {
    // Directory bindings precede Claude's descendant masks so those masks
    // remain effective. Repository Git mounts retain their established order.
    (directoryPolicy === undefined ? finalArguments : filesystemArguments).push(
      "--ro-bind",
      gitDirectory,
      gitDirectory,
    );
    (directoryPolicy === undefined ? finalPlacements : placements).push([
      gitDirectory,
      "host",
    ]);
  }
  return { filesystemArguments, finalArguments, placements, finalPlacements };
}

function launcherSource({
  access,
  bubblewrapBinary,
  canonicalCwd,
  canonicalGitDirectories,
  canonicalTemporaryRoot,
  privateTemporaryRoot,
  claudeWritablePaths,
  cwd,
  providerCwd,
  filter,
  filesystemArguments,
  finalArguments,
  placements,
  finalPlacements,
  gitDirectories,
  hiddenDirectory,
  token,
  home,
  proof,
  unsetEnvironmentNames,
  directoryPolicy,
  socketStatisticsBinary,
  producerIdentity,
}) {
  // Bubblewrap fills /dev with its own entries and symlinks.
  const suffixPlacements = [
    ["/dev", "opaque"],
    ...finalPlacements,
    ...toolHomePlacements(home),
  ];
  return `#!${process.execPath}
const { spawnSync } = require("node:child_process");
const { createHash, timingSafeEqual } = require("node:crypto");
const {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdtempSync,
  openSync,
  readSync,
  readdirSync,
  readlinkSync,
  realpathSync,
  rmdirSync,
  rmSync,
  unlinkSync,
  writeSync,
} = require("node:fs");
const {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
} = require("node:path");
${refusalSource}
const tokenName = ${JSON.stringify(CLAUDE_COMMAND_LAUNCHER_TOKEN)};
if (process.env[tokenName] !== ${JSON.stringify(token)}) refuse(process.env[tokenName] === undefined ? "token_absent" : "token_mismatch");
const access = ${JSON.stringify(access)};
const directoryPolicy = ${JSON.stringify(directoryPolicy ?? null)};
const cwd = ${JSON.stringify(cwd)};
const canonicalCwd = ${JSON.stringify(canonicalCwd)};
const canonicalGitDirectories = ${JSON.stringify(canonicalGitDirectories)};
const canonicalTemporaryRoot = ${JSON.stringify(canonicalTemporaryRoot)};
const claudeWritablePaths = new Set(${JSON.stringify(claudeWritablePaths)});
const expectedFilter = Buffer.from(${JSON.stringify(filter.base64)}, "base64");
const expectedFilterByteLength = ${JSON.stringify(filter.byteLength)};
const expectedFilterSha256 = ${JSON.stringify(filter.sha256)};
const hiddenDirectory = ${JSON.stringify(hiddenDirectory)};
const privateTemporaryDirectory = ${JSON.stringify(join(hiddenDirectory, "tmp"))};
const gitDirectories = new Set(
  ${JSON.stringify([...new Set(gitDirectories)])},
);
const protectedEnvironmentNames = new Set(${JSON.stringify([
    "ARGV0",
    CLAUDE_COMMAND_LAUNCHER_TOKEN,
    ...unsetEnvironmentNames,
  ])});
${projectionSource({ access, cwd, providerCwd, home, proof, injectHome: false, directoryPolicy, claudeWritablePaths, gitDirectories, privateDirectory: join(hiddenDirectory, "tmp"), socketStatisticsBinary, producerIdentity })}
const producerDescriptors = {};
let sourceArguments;
try { sourceArguments = projectArguments(process.argv.slice(2), producerDescriptors); } catch { refuse("projection"); }
const validatedArguments = [];
const presentUnsetEnvironmentNames = [];
const environmentOperations = new Set();
const privateWorkspaceMasks = new Map();
const readOnlyWorkspacePaths = new Set();
const placements = [];
const discardedTargets = [];
const temporaryBindDescriptors = [];
let index = 0;
let section = "grammar_prefix";

function fail(mountStage = section) {
  // Canonical lookup can also fail while validating the prefix's proxy binds.
  refuse(section === "grammar_mounts" ? mountStage : section);
}
function take(expected, mountStage) {
  if (sourceArguments[index] !== expected) fail(mountStage);
  validatedArguments.push(sourceArguments[index]);
  index += 1;
}
function takeValue() {
  const value = sourceArguments[index];
  if (typeof value !== "string" || value.includes("\\0")) {
    fail();
  }
  index += 1;
  return value;
}
function validEnvironmentName(name) {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(name);
}
function validPath(path) {
  return isAbsolute(path) && resolve(path) === path;
}
function containsPath(parent, child) {
  const path = relative(parent, child);
  return path === "" || (path !== ".." && !path.startsWith(".." + sep));
}
function canonicalPath(path, failureStage) {
  let candidate = path;
  const missing = [];
  while (true) {
    try {
      const metadata = lstatSync(candidate);
      if (missing.length > 0 && !metadata.isDirectory()) {
        fail(failureStage ?? "mount_path_parent");
      }
      return resolve(realpathSync(candidate), ...missing);
    } catch (cause) {
      if (!["ENOENT", "ENOTDIR"].includes(cause?.code)) {
        fail(failureStage ?? "mount_path_resolve");
      }
      const parent = dirname(candidate);
      if (parent === candidate) fail(failureStage ?? "mount_path_resolve");
      missing.unshift(basename(candidate));
      candidate = parent;
    }
  }
}
function validClaudeEmptyMask(path) {
  try {
    const metadata = lstatSync(path);
    const canonical = realpathSync(path);
    return (
      metadata.isDirectory() &&
      !metadata.isSymbolicLink() &&
      (process.getuid === undefined || metadata.uid === process.getuid()) &&
      (metadata.mode & 0o077) === 0 &&
      basename(path).startsWith("claude-empty-") &&
      canonical !== canonicalTemporaryRoot &&
      containsPath(canonicalTemporaryRoot, canonical) &&
      readdirSync(path).length === 0
    );
  } catch {
    return false;
  }
}
function pathKind(path) {
  try {
    return lstatSync(path).isDirectory() ? "directory" : "file";
  } catch (cause) {
    if (["ENOENT", "ENOTDIR"].includes(cause?.code)) return "missing";
    fail("mount_path_stat");
  }
}
function overlaps(a, b) {
  return containsPath(a, b) || containsPath(b, a);
}
// Effective backing comes from the latest of the first count placements that
// contains path. It hides earlier placements inside it, and a later placement
// on a prefix of path would itself be a later container, so its backing alone
// decides every component down to path. A namespace tree holds only
// bubblewrap-created entries, and the grammar has no symlink operation. File
// masks, descriptor binds, /dev and /proc never prove descendants: the mounted
// file, the pinned tree or bubblewrap's entries are not what a host pathname
// lookup below them describes. Host state is read at validation time, the
// existing basis of every pathname mount.
function landsAtSpelling(path, count) {
  const container = placements
    .slice(0, count)
    .findLast((placement) => containsPath(placement.path, path));
  if (container.path === path || container.backing === "namespace") return true;
  if (container.backing !== "host") return false;
  const names = relative(container.path, path).split(sep);
  let current = container.path;
  try {
    return names.every((name, position) => {
      current = join(current, name);
      const metadata = lstatSync(current);
      return (
        !metadata.isSymbolicLink() &&
        (position === names.length - 1 || metadata.isDirectory())
      );
    });
  } catch {
    return false;
  }
}
function placementsLandAtSpellings() {
  return placements.every(
    (placement, count) => count === 0 || landsAtSpelling(placement.path, count),
  );
}
// Record each destination bubblewrap mounts, in order. Runner prefix spellings
// carry no canonical lookup unless checking a discarded target. Once a nested
// target has been discarded, every later placement must land at its spelling
// and stay disjoint from each discarded target in both spellings, so the
// target keeps its cover.
function place(path, canonical, backing, enclosing = false) {
  if (discardedTargets.length > 0) {
    canonical ??= canonicalPath(path, "mount_tmpfs_in_tmpfs");
    if (
      !landsAtSpelling(path, placements.length) ||
      discardedTargets.some(
        (target) => overlaps(path, target) || overlaps(canonical, target),
      )
    ) fail("mount_tmpfs_in_tmpfs");
  }
  placements.push({ path, canonical, backing, enclosing });
}
function closeDescriptor(descriptor) {
  if (descriptor === undefined) return true;
  try {
    closeSync(descriptor);
    return true;
  } catch {
    return false;
  }
}
function createSeccompDescriptor() {
  let directory;
  let path;
  let readDescriptor;
  let writeDescriptor;
  try {
    if (
      expectedFilter.length !== expectedFilterByteLength ||
      createHash("sha256").update(expectedFilter).digest("hex") !==
        expectedFilterSha256 ||
      !Number.isInteger(constants.O_NOFOLLOW)
    ) throw new Error("invalid filter");
    directory = mkdtempSync(
      join(${JSON.stringify(privateTemporaryRoot)}, "agent-runner-claude-seccomp-"),
    );
    path = join(directory, "filter.bpf");
    writeDescriptor = openSync(
      path,
      constants.O_CREAT |
        constants.O_EXCL |
        constants.O_NOFOLLOW |
        constants.O_WRONLY,
      0o600,
    );
    let offset = 0;
    while (offset < expectedFilter.length) {
      const written = writeSync(
        writeDescriptor,
        expectedFilter,
        offset,
        expectedFilter.length - offset,
        offset,
      );
      if (written <= 0) throw new Error("incomplete filter");
      offset += written;
    }
    fsyncSync(writeDescriptor);
    if (!closeDescriptor(writeDescriptor)) throw new Error("close failed");
    writeDescriptor = undefined;
    chmodSync(path, 0o400);
    readDescriptor = openSync(
      path,
      constants.O_NOFOLLOW | constants.O_RDONLY,
    );
    const metadata = fstatSync(readDescriptor);
    if (
      !metadata.isFile() ||
      metadata.nlink !== 1 ||
      metadata.size !== expectedFilter.length ||
      (metadata.mode & 0o777) !== 0o400 ||
      (process.getuid !== undefined && metadata.uid !== process.getuid())
    ) throw new Error("invalid filter descriptor");
    unlinkSync(path);
    path = undefined;
    const sealed = fstatSync(readDescriptor);
    if (
      sealed.dev !== metadata.dev ||
      sealed.ino !== metadata.ino ||
      sealed.nlink !== 0 ||
      sealed.size !== metadata.size ||
      (sealed.mode & 0o777) !== 0o400
    ) throw new Error("unsealed filter descriptor");
    rmdirSync(directory);
    directory = undefined;
    const actualFilter = Buffer.alloc(expectedFilter.length);
    offset = 0;
    while (offset < actualFilter.length) {
      const count = readSync(
        readDescriptor,
        actualFilter,
        offset,
        actualFilter.length - offset,
        offset,
      );
      if (count <= 0) throw new Error("incomplete filter");
      offset += count;
    }
    if (!timingSafeEqual(actualFilter, expectedFilter)) {
      throw new Error("unexpected filter");
    }
    return readDescriptor;
  } catch {
    closeDescriptor(writeDescriptor);
    closeDescriptor(readDescriptor);
    if (path !== undefined) {
      try {
        unlinkSync(path);
      } catch {
        // The authenticated launcher still fails closed below.
      }
    }
    if (directory !== undefined) {
      try {
        rmSync(directory, { force: true, recursive: true });
      } catch {
        // Process exit closes descriptors when cleanup cannot complete.
      }
    }
    return undefined;
  }
}

function takeEnvironmentOperations(networkUnshared = false) {
  while (["--unsetenv", "--setenv"].includes(sourceArguments[index])) {
    const assignment = sourceArguments[index] === "--setenv";
    index += 1;
    const name = takeValue();
    const value = assignment ? takeValue() : undefined;
    if (!validEnvironmentName(name)) fail();
    // Claude points assignments after network unsharing at its proxy bridge,
    // which the private runtime trees discard. Each becomes a removal, so
    // neither the rewrite nor an inherited value reaches commands.
    const removal = !assignment || networkUnshared;
    if (assignment && removal && presentUnsetEnvironmentNames.includes(name)) continue;
    if (
      environmentOperations.has(name) ||
      (!removal && protectedEnvironmentNames.has(name))
    ) fail();
    environmentOperations.add(name);
    if (removal) {
      presentUnsetEnvironmentNames.push(name);
      validatedArguments.push("--unsetenv", name);
    } else {
      validatedArguments.push("--setenv", name, value);
    }
  }
}
// The launcher replaces /tmp, /run and its hidden allocation with private
// mounts, so Claude's other mounts strictly inside them are discarded.
function privateDestination(path) {
  const canonical = canonicalPath(path);
  const strictlyPrivate = (value) =>
    ["/tmp", "/run", hiddenDirectory].some(
      (root) => root !== value && containsPath(root, value),
    );
  return (
    strictlyPrivate(path) &&
    strictlyPrivate(canonical) &&
    ![canonicalCwd, ...canonicalGitDirectories].some(
      (root) => containsPath(root, canonical) || containsPath(canonical, root),
    )
  );
}
// Claude's shell exports its selected temporary directory and writes the cwd
// receipt its parent reads there, so an existing owner-only self-bind strictly
// inside the private temporary directory survives the private tmpfs mounts.
// Bubblewrap binds the validated directory through an inherited descriptor, so
// a later substitution of its path cannot redirect the mount.
function retainedTemporaryBind(operation, source, destination) {
  if (
    operation !== "--bind" ||
    source !== destination ||
    destination === privateTemporaryDirectory ||
    !containsPath(privateTemporaryDirectory, destination) ||
    !privateDestination(destination) ||
    pathKind(destination) === "missing"
  ) return false;
  // Keep the predicate when a metadata lookup or open throws.
  let stage = "mount_tmp_parent_stat";
  try {
    const parent = lstatSync(privateTemporaryDirectory);
    const owned = (value) =>
      process.getuid === undefined || value.uid === process.getuid();
    stage = "mount_tmp_parent_type";
    if (!parent.isDirectory()) fail(stage);
    stage = "mount_tmp_parent_owner";
    if (!owned(parent)) fail(stage);
    stage = "mount_tmp_parent_mode";
    if ((parent.mode & 0o077) !== 0) fail(stage);
    stage = "mount_tmp_parent_path";
    if (realpathSync(privateTemporaryDirectory) !== privateTemporaryDirectory) fail(stage);
    stage = section;
    if (
      !Number.isInteger(constants.O_DIRECTORY) ||
      !Number.isInteger(constants.O_NOFOLLOW)
    ) fail();
    stage = "mount_tmp_open";
    const descriptor = openSync(
      destination,
      constants.O_DIRECTORY | constants.O_NOFOLLOW | constants.O_RDONLY,
    );
    stage = section;
    temporaryBindDescriptors.push(descriptor);
    stage = "mount_tmp_fd_stat";
    const metadata = fstatSync(descriptor);
    stage = section;
    if (!metadata.isDirectory()) fail();
    stage = "mount_tmp_fd_owner";
    if (!owned(metadata)) fail(stage);
    stage = "mount_tmp_fd_target";
    if (readlinkSync("/proc/self/fd/" + descriptor) !== destination) fail(stage);
  } catch {
    fail(stage);
  }
  // Bubblewrap mounts the pinned tree, which a pathname lookup below the
  // destination cannot prove, and the descriptor names this exact spelling.
  place(destination, destination, "opaque");
  // Child descriptor 3 carries the seccomp filter.
  validatedArguments.push(
    "--bind-fd",
    String(3 + temporaryBindDescriptors.length),
    destination,
  );
  return true;
}

take("--new-session");
take("--die-with-parent");
takeEnvironmentOperations();
take("--unshare-net");
// Claude binds its proxy bridge sockets inside its private temporary tree.
for (
  takeEnvironmentOperations(true);
  sourceArguments[index] === "--bind";
  takeEnvironmentOperations(true)
) {
  index += 1;
  const source = takeValue();
  const destination = takeValue();
  if (
    !validPath(source) ||
    source !== destination ||
    !privateDestination(destination)
  ) fail();
}
section = "grammar_mounts";
take("--ro-bind", "mount_root");
take("/", "mount_root");
take("/", "mount_root");
place("/", "/", "host");
validatedArguments.push(...${JSON.stringify(filesystemArguments)});
for (const [path, backing] of ${JSON.stringify(placements)}) {
  place(path, undefined, backing);
}
while (["--bind", "--ro-bind", "--tmpfs"].includes(sourceArguments[index])) {
  const operation = sourceArguments[index];
  index += 1;
  if (operation === "--tmpfs") {
    const path = takeValue();
    if (!validPath(path)) fail();
    if (["/tmp", "/run"].includes(path) || privateDestination(path)) continue;
    // Claude hides denied outside directories behind empty tmpfs mounts.
    const canonical = canonicalPath(path);
    // The launcher no longer emits mount_tmpfs_type or mount_tmpfs_missing,
    // which stay accepted for historical observations.
    const kind = pathKind(path);
    if (kind === "missing") {
      const strictlyContains = (parent, child) =>
        parent !== child && containsPath(parent, child);
      if (
        placements.some(
          (placement) =>
            placement.enclosing &&
            (strictlyContains(placement.path, path) ||
              strictlyContains(placement.canonical, canonical)),
        )
      ) {
        // A missing target nested in an accepted tmpfs is discarded, like
        // Claude's mounts inside the private trees, only while that tmpfs
        // still covers it. The cover is the latest lexical container, and
        // identical spellings keep the target in its empty, writable tree.
        // Every placement lands at its spelling, and none after the cover
        // overlaps the target in either recorded spelling, so nothing
        // reaches or materializes it. The forwarded vector equals one the
        // grammar already accepts, so later host changes can affect only
        // mounts it already places. Any unproved nested relation keeps
        // mount_tmpfs_in_tmpfs.
        const cover = placements.findLast((placement) =>
          containsPath(placement.path, path),
        );
        if (
          !cover.enclosing ||
          path !== canonical ||
          !strictlyContains(cover.path, path) ||
          !strictlyContains(cover.canonical, canonical) ||
          (discardedTargets.length === 0 && !placementsLandAtSpellings()) ||
          placements
            .slice(placements.indexOf(cover) + 1)
            .some(
              (placement) =>
                overlaps(placement.path, path) ||
                overlaps(placement.canonical, path),
            )
        ) fail("mount_tmpfs_in_tmpfs");
        if (
          [
            cwd,
            canonicalCwd,
            ...gitDirectories,
            ...canonicalGitDirectories,
            ...(directoryPolicy?.writablePaths ?? []),
            "/dev",
            "/proc",
            "/run",
            "/tmp",
            hiddenDirectory,
          ].some((root) => overlaps(root, path))
        ) fail("mount_tmpfs_overlap");
        // Both spellings are equal.
        discardedTargets.push(path);
        continue;
      }
      // Name the observed relation of a missing target from values already
      // computed. A missing target cannot equal an existing scope root, so
      // equality folds into containment. privateDestination discards only
      // targets whose spellings both lie strictly inside /tmp, /run or the
      // allocation while the canonical target avoids the workspace and Git
      // metadata, so private spellings still arrive here for those protected
      // targets and through the device and process trees. The labels describe
      // the relation only and imply no safe coverage.
      const scope = (value) =>
        [canonicalCwd, ...canonicalGitDirectories].some((root) =>
          containsPath(root, value),
        )
          ? "prot"
          : ["/dev", "/proc", "/run", "/tmp", hiddenDirectory].some((root) =>
                containsPath(root, value),
              )
            ? "priv"
            : "out";
      const lexicalScope = scope(path);
      const canonicalScope = scope(canonical);
      if (lexicalScope === "prot") {
        if (canonicalScope === "prot") fail("mount_tmpfs_prot_prot");
        if (canonicalScope === "priv") fail("mount_tmpfs_prot_priv");
        if (canonicalScope === "out") fail("mount_tmpfs_prot_out");
      }
      if (lexicalScope === "priv") {
        if (canonicalScope === "prot") fail("mount_tmpfs_priv_prot");
        if (canonicalScope === "priv") fail("mount_tmpfs_priv_priv");
        if (canonicalScope === "out") fail("mount_tmpfs_priv_out");
      }
      if (canonicalScope === "prot") fail("mount_tmpfs_out_prot");
      if (canonicalScope === "priv") fail("mount_tmpfs_out_priv");
      fail("mount_tmpfs_out_out");
    }
    if (kind !== "directory") fail("mount_tmpfs_not_directory");
    if (
      [
        canonicalCwd,
        ...canonicalGitDirectories,
        "/dev",
        "/proc",
        "/run",
        "/tmp",
        hiddenDirectory,
      ].some(
        (root) =>
          containsPath(root, path) ||
          containsPath(root, canonical) ||
          containsPath(path, root) ||
          containsPath(canonical, root),
      )
    ) fail("mount_tmpfs_overlap");
    place(path, canonical, "namespace", true);
    validatedArguments.push(operation, path);
    continue;
  }
  const source = takeValue();
  const destination = takeValue();
  if (!validPath(source) || !validPath(destination)) fail();
  if (retainedTemporaryBind(operation, source, destination)) continue;
  // Runner-owned workspace authority replaces Claude's exact workspace mounts.
  const runnerWorkspaceMount = source === cwd && destination === cwd;
  const runnerGitMount =
    operation === "--ro-bind" &&
    source === destination &&
    gitDirectories.has(destination);
  const discardedClaudeWriteMount =
    operation === "--bind" &&
    source === destination &&
    claudeWritablePaths.has(destination);
  if (
    !runnerWorkspaceMount &&
    !runnerGitMount &&
    !discardedClaudeWriteMount &&
    !privateDestination(destination)
  ) {
    if (source === destination && pathKind(source) === "missing") fail("mount_self_missing");
    const canonicalDestination = canonicalPath(destination);
    if (operation === "--bind") {
      if (access !== "workspace-write") fail();
      if (source !== destination) fail("mount_write_relocated");
      if (!containsPath(canonicalCwd, canonicalDestination)) fail("mount_write_outside");
      if (
        directoryPolicy !== null &&
        !directoryPolicy.writablePaths.some((path) => containsPath(path, canonicalDestination))
      ) fail();
      if (
        canonicalGitDirectories.some((path) =>
          containsPath(path, canonicalDestination),
        )
      ) fail("mount_write_git");
      if (
        [...readOnlyWorkspacePaths].some(
          (path) =>
            containsPath(path, canonicalDestination) ||
            containsPath(canonicalDestination, path),
        )
      ) fail("mount_write_ro_overlap");
    } else {
      const withinWorkspace = containsPath(
        canonicalCwd,
        canonicalDestination,
      );
      const withinGit = canonicalGitDirectories.some((path) =>
        containsPath(path, canonicalDestination),
      );
      const emptyMask =
        source !== destination && validClaudeEmptyMask(source);
      const safeMask =
        source !== destination &&
        (source === "/dev/null" || emptyMask);
      const maskKind = emptyMask
        ? "directory"
        : source === "/dev/null"
          ? "file"
          : undefined;
      const maskIdentity =
        maskKind === undefined
          ? undefined
          : JSON.stringify([maskKind, destination]);
      if (withinGit) {
        if (source !== destination && !safeMask) fail("mount_mask_source");
        if (directoryPolicy === null || source === destination) continue;
      }
      if (withinWorkspace) {
        const overlapsPrivateMask = [...privateWorkspaceMasks.keys()].some(
          (path) =>
            containsPath(path, canonicalDestination) ||
            containsPath(canonicalDestination, path),
        );
        const existingMaskIdentity = privateWorkspaceMasks.get(
          canonicalDestination,
        );
        if (canonicalDestination === canonicalCwd) fail("mount_ro_root");
        if (source !== destination && !safeMask) fail("mount_mask_source");
        if (emptyMask && pathKind(destination) === "file") fail("mount_dir_mask_on_file");
        if (source === "/dev/null" && pathKind(destination) === "directory") fail("mount_file_mask_on_dir");
        if (overlapsPrivateMask && !(safeMask && existingMaskIdentity === maskIdentity)) fail("mount_mask_overlap");
        readOnlyWorkspacePaths.add(canonicalDestination);
        if (emptyMask) {
          if (existingMaskIdentity === undefined) {
            privateWorkspaceMasks.set(canonicalDestination, maskIdentity);
            place(destination, canonicalDestination, "namespace");
            validatedArguments.push(
              "--tmpfs",
              destination,
              "--remount-ro",
              destination,
            );
          }
          continue;
        }
        if (source === "/dev/null") {
          if (existingMaskIdentity !== undefined) continue;
          privateWorkspaceMasks.set(canonicalDestination, maskIdentity);
        }
      } else if (source !== destination) {
        if (source !== "/dev/null") fail("mount_ro_relocated");
        if (pathKind(destination) !== "file") fail("mount_ro_null_nonfile");
      }
      if (
        access === "workspace-write" &&
        containsPath(canonicalDestination, canonicalCwd)
      ) fail("mount_ro_ancestor");
      if (
        !withinWorkspace &&
        ["/dev", "/proc", "/run", "/tmp", hiddenDirectory].some(
          (path) =>
            containsPath(path, destination) ||
            containsPath(path, canonicalDestination) ||
            containsPath(destination, path) ||
            containsPath(canonicalDestination, path),
        )
      ) fail("mount_ro_reserved");
    }
    // Only /dev/null file masks change the source.
    place(
      destination,
      canonicalDestination,
      source === destination ? "host" : "opaque",
    );
    validatedArguments.push(operation, source, destination);
  }
}
// Record the Runner suffix before leaving the mount section, so its refusals
// keep the mount stage label.
for (const [path, backing] of ${JSON.stringify(suffixPlacements)}) {
  place(path, undefined, backing);
}
if (sourceArguments[index] === "--remount-ro") {
  // Prove the whole ordered mount program before trusting lexical containment.
  // The Runner suffix is included so it cannot hide the remounted tmpfs.
  if (!placementsLandAtSpellings()) fail();
  const remounted = new Set();
  while (sourceArguments[index] === "--remount-ro") {
    index += 1;
    const path = takeValue();
    if (!validPath(path) || remounted.has(path)) fail();
    const cover = placements.findLast((placement) =>
      containsPath(placement.path, path),
    );
    if (!cover.enclosing || cover.path !== path || cover.canonical !== path)
      fail();
    remounted.add(path);
    validatedArguments.push("--remount-ro", path);
  }
}
section = "grammar_namespaces";
take("--dev");
take("/dev");
take("--unshare-pid");
take("--unshare-user");
// The launcher supplies its own empty capability set.
if (
  sourceArguments[index] === "--cap-drop" &&
  sourceArguments[index + 1] === "ALL"
) index += 2;
if (
  sourceArguments[index] !== "--bind" ||
  sourceArguments[index + 1] !== "/proc" ||
  sourceArguments[index + 2] !== "/proc"
) fail();
index += 3;
takeEnvironmentOperations();
section = "grammar_command";
if (sourceArguments[index] !== "--") fail();
index += 1;
const shell = takeValue();
const shellOption = takeValue();
const payload = takeValue();
if (
  !validPath(shell) ||
  shellOption !== "-c" ||
  index !== sourceArguments.length
) {
  fail();
}

const environment = { ...process.env };
for (const name of protectedEnvironmentNames) delete environment[name];
const missingUnsetArguments = [...protectedEnvironmentNames]
  .filter((name) => !presentUnsetEnvironmentNames.includes(name))
  .flatMap((name) => ["--unsetenv", name]);
const filterDescriptor = createSeccompDescriptor();
if (filterDescriptor === undefined) refuse("seccomp_filter");
// Claude's info descriptor follows the filter and bind descriptors; its end
// descriptor stays here, open until bubblewrap has exited.
const infoDescriptors =
  producerDescriptors.info === undefined ? [] : [producerDescriptors.info];
let result;
try {
  result = spawnSync(
    ${JSON.stringify(bubblewrapBinary)},
    [
      ...validatedArguments,
      ...${JSON.stringify(finalArguments)},
      ...${JSON.stringify(toolHomeArguments(home, proof))},
      "--seccomp",
      "3",
      ...(infoDescriptors.length === 0
        ? []
        : ["--info-fd", String(4 + temporaryBindDescriptors.length)]),
      ...missingUnsetArguments,
      "--chdir",
      cwd,
      "--",
      shell,
      shellOption,
      payload,
    ],
    {
      env: environment,
      stdio: [
        "inherit",
        "inherit",
        "inherit",
        filterDescriptor,
        ...temporaryBindDescriptors,
        ...infoDescriptors,
      ],
    },
  );
} catch {
  result = undefined;
}
if (
  ![
    filterDescriptor,
    ...temporaryBindDescriptors,
    ...Object.values(producerDescriptors),
  ]
    .map(closeDescriptor)
    .every(Boolean)
) refuse("cleanup");
if (result === undefined || result.error !== undefined) refuse("bubblewrap_spawn");
if (result.signal !== null) refuse("bubblewrap_signal");
if (result.status === null) refuse("bubblewrap_status_missing");
// Bubblewrap, the shell guard or the command may have returned 125.
if (result.status === 125) refuse("child_status_125");
process.exit(result.status);
`;
}

export async function createClaudeCommandLauncher({
  access,
  directory,
  isolationPolicy = "runner-boundary",
  architecture = process.arch,
  bubblewrapBinary,
  cwd,
  providerCwd,
  environment,
  producerBinary,
  gitDirectories,
  unsetEnvironmentNames,
  directoryPolicy,
}) {
  let launcherDirectory;
  let launcherIdentity;
  async function remove() {
    const current = await lstat(launcherDirectory);
    if (
      !launcherIdentity ||
      current.dev !== launcherIdentity.dev ||
      current.ino !== launcherIdentity.ino ||
      !current.isDirectory() ||
      (await realpath(launcherDirectory)) !== launcherDirectory
    ) {
      throw new Error("Claude launcher identity changed.");
    }
    await chmod(launcherDirectory, 0o700);
    await rm(launcherDirectory, { force: true, recursive: true });
  }
  try {
    const filter =
      isolationPolicy === "runner-boundary"
        ? createClaudeSeccompFilter(architecture)
        : undefined;
    const temporaryRoot = await realpath(tmpdir());
    const canonicalCwd = await realpath(cwd);
    const canonicalGitDirectories = await Promise.all(
      [...new Set(gitDirectories)].map((path) => realpath(path)),
    );
    // Real turns carry bindings from the workspace snapshot. Disposable probes
    // use the same ordinary-file and canonical-path admission rules below.
    if (
      directoryPolicy !== undefined &&
      directoryPolicy.bindings === undefined
    ) {
      const bindings = await Promise.all(
        [
          ...new Set([
            cwd,
            ...directoryPolicy.writablePaths,
            ...directoryPolicy.protectedPaths,
          ]),
        ].map(async (path) => {
          const metadata = await lstat(path, { bigint: true });
          const canonical = await realpath(path);
          if (
            canonical !== path ||
            !(
              metadata.isDirectory() ||
              (metadata.isFile() && metadata.nlink === 1n)
            )
          )
            throw new Error("Claude directory mount is unsafe.");
          return {
            path,
            realpath: canonical,
            dev: String(metadata.dev),
            ino: String(metadata.ino),
          };
        }),
      );
      directoryPolicy = { ...directoryPolicy, bindings };
    }
    const claudeWritablePaths =
      await claudeIncidentalWritablePaths(environment);
    const protectedRoots = [canonicalCwd, ...canonicalGitDirectories];
    if (protectedRoots.some((path) => containsPath(path, temporaryRoot))) {
      throw new Error("Claude command launcher temporary root is unsafe.");
    }
    const resolvedBubblewrapBinary = await resolveExecutable(
      bubblewrapBinary,
      environment,
    );
    const resolvedShell = await commandShell(environment);
    if (
      protectedRoots.some(
        (path) =>
          containsPath(path, resolvedBubblewrapBinary) ||
          containsPath(path, resolvedShell),
      )
    ) {
      throw new Error("Claude command isolation executable is unsafe.");
    }
    // Only a producer that passes sandbox descriptors needs the socket table;
    // without a safe one those descriptors fail closed.
    let socketStatisticsBinary = await resolveExecutable(
      "ss",
      environment,
    ).catch(() => null);
    if (
      socketStatisticsBinary !== null &&
      protectedRoots.some((path) => containsPath(path, socketStatisticsBinary))
    )
      socketStatisticsBinary = null;
    // Missing executables still permit legacy programs without IPC options.
    // Descriptor-bearing programs additionally need this exact producer file.
    const producerIdentity = await (async () => {
      if (producerBinary === undefined) return null;
      const path = await resolveExecutable(producerBinary, environment);
      if (protectedRoots.some((root) => containsPath(root, path))) return null;
      const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
      try {
        const metadata = await file.stat({ bigint: true });
        const header = Buffer.alloc(256);
        const { bytesRead } = await file.read(header, 0, header.length, 0);
        const script = header.subarray(0, 2).toString() === "#!";
        let interpreter = null;
        if (script) {
          const line = header.subarray(0, bytesRead).toString().split("\n")[0];
          const shebang =
            /^#![ \t]*(\/[^ \t]+?)(?:[ \t]+([^ \t]+))?[ \t]*$/u.exec(line);
          if (shebang === null) return null;
          let executable = await resolveExecutable(shebang[1], environment);
          // env replaces itself with its command. Pin that executable rather
          // than env; ambiguous arguments cannot establish a script binding.
          if (shebang[2] !== undefined) {
            if (
              executable !== (await realpath("/usr/bin/env")) ||
              shebang[2].startsWith("-") ||
              shebang[2].includes("=")
            )
              return null;
            executable = await resolveExecutable(shebang[2], environment);
          }
          if (protectedRoots.some((root) => containsPath(root, executable)))
            return null;
          const current = await stat(executable, { bigint: true });
          interpreter = { dev: String(current.dev), ino: String(current.ino) };
        }
        return {
          path,
          dev: String(metadata.dev),
          ino: String(metadata.ino),
          script,
          interpreter,
        };
      } finally {
        await file.close();
      }
    })().catch(() => null);
    launcherDirectory =
      directory === undefined
        ? await mkdtemp(join(temporaryRoot, "agent-runner-claude-command-"))
        : join(directory, "launcher");
    if (directory !== undefined)
      await mkdir(launcherDirectory, { mode: 0o700 });
    launcherIdentity = await lstat(launcherDirectory);
    const home = await createToolHome(launcherDirectory);
    const proof = randomUUID();
    const shell = await createCommandShell(home, resolvedShell, proof);
    const path = join(launcherDirectory, "bwrap");
    const packagePath = join(launcherDirectory, "package.json");
    const token = randomUUID();
    const { filesystemArguments, finalArguments, placements, finalPlacements } =
      runnerBoundaryArguments({
        access,
        cwd,
        gitDirectories,
        hiddenDirectory: directory ?? launcherDirectory,
        directoryPolicy,
      });
    await Promise.all([
      writeFile(
        path,
        isolationPolicy === "native"
          ? nativeLauncherSource({
              bubblewrapBinary: resolvedBubblewrapBinary,
              cwd,
              providerCwd,
              home,
              proof,
              tokenName: CLAUDE_COMMAND_LAUNCHER_TOKEN,
              token,
              unsetEnvironmentNames,
              access,
              directoryPolicy,
              claudeWritablePaths,
              gitDirectories,
              privateDirectory: join(directory ?? launcherDirectory, "tmp"),
              socketStatisticsBinary,
              producerIdentity,
            })
          : launcherSource({
              access,
              bubblewrapBinary: resolvedBubblewrapBinary,
              canonicalCwd,
              canonicalGitDirectories,
              // Turn masks must lie beneath the TMPDIR Claude receives.
              canonicalTemporaryRoot:
                directory === undefined
                  ? temporaryRoot
                  : join(directory, "tmp"),
              privateTemporaryRoot: directory ?? temporaryRoot,
              claudeWritablePaths,
              cwd,
              providerCwd,
              filter,
              filesystemArguments,
              finalArguments,
              placements,
              finalPlacements,
              gitDirectories,
              hiddenDirectory: directory ?? launcherDirectory,
              token,
              home,
              proof,
              unsetEnvironmentNames,
              directoryPolicy,
              socketStatisticsBinary,
              producerIdentity,
            }),
        { mode: 0o500 },
      ),
      writeFile(packagePath, '{"type":"commonjs"}\n', { mode: 0o400 }),
    ]);
    await Promise.all([chmod(path, 0o500), chmod(packagePath, 0o400)]);
    if (directory === undefined) await chmod(launcherDirectory, 0o500);
    return Object.freeze({
      // Claude honors the managed bwrapPath only when that tier takes part in
      // its policy and otherwise resolves bwrap through PATH. Both selections
      // reach this non-writable launcher; the real executable is already pinned.
      // A higher policy tier may still select another bubblewrap, so Claude's
      // command shell also refuses every command the launcher did not start.
      environment(environment) {
        return Object.freeze({
          ...environment,
          PATH: [launcherDirectory, environment.PATH]
            .filter((value) => typeof value === "string" && value !== "")
            .join(delimiter),
          CLAUDE_CODE_SHELL: shell,
          [CLAUDE_COMMAND_SHELL_PROOF]: proof,
          [CLAUDE_COMMAND_LAUNCHER_TOKEN]: token,
        });
      },
      path,
      remove,
      shell,
    });
  } catch (cause) {
    if (directory === undefined && launcherDirectory !== undefined) {
      try {
        await remove();
      } catch {
        // Preserve the construction failure; preflight still fails closed.
      }
    }
    throw cause;
  }
}
