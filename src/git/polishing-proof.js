import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { isDeepStrictEqual } from "node:util";

import {
  decodeLine,
  decodeNullList,
  decodeUtf8,
  hashBuffer,
} from "./command.js";
import {
  contentEntry,
  effectiveLineEndingAttribute,
  entriesMatch,
  gitTrustsExecutableBit,
  hashEntries,
  withGitMode,
} from "./content.js";
import { safeRelativePath } from "./materialization.js";
import { inspectContentDirectories } from "./nested.js";
import {
  bindGitProofControls,
  bindGitStorage,
  bindExternalAttributes,
  bindGlobalExcludes,
  bindMembership,
  createProofBindings,
  localProofRunner,
  proofError,
  proofGitPaths,
} from "./proof-bindings.js";

const UNAVAILABLE = Object.freeze({ status: "unavailable" });
const MODES = ["100644", "100755", "120000"];
const CONTROL_FIELDS = [
  "projectPath",
  "head",
  "branch",
  "detached",
  "indexFingerprint",
  "refsFingerprint",
  "remoteConfigurationFingerprint",
  "identityAvailable",
  "identityFingerprint",
];

function completeNullList(value, label) {
  if (value.length > 0 && value.at(-1) !== 0) throw proofError();
  return decodeNullList(value, label);
}

function isProofDrift(cause) {
  return ["ERR_POLISHING_COMPLETION_DRIFT", "ERR_GIT_SNAPSHOT_RACE"].includes(
    cause?.code,
  );
}

function sameControls(before, after) {
  return CONTROL_FIELDS.every((field) => before[field] === after[field]);
}

function indexIsSplit(bytes, format) {
  const size = format === "sha1" ? 20 : format === "sha256" ? 32 : 0;
  if (
    !size ||
    bytes.length < 12 + size ||
    bytes.toString("ascii", 0, 4) !== "DIRC"
  )
    throw proofError();
  const end = bytes.length - size;
  const checksum = bytes.subarray(end);
  if (
    !checksum.every((byte) => byte === 0) &&
    !createHash(format).update(bytes.subarray(0, end)).digest().equals(checksum)
  )
    throw proofError();
  const version = bytes.readUInt32BE(4);
  if (![2, 3, 4].includes(version)) throw proofError();
  const entries = bytes.readUInt32BE(8);
  let offset = 12;
  for (let entry = 0; entry < entries; entry++) {
    const start = offset;
    offset += 40 + size;
    if (offset + 2 > end) throw proofError();
    const flags = bytes.readUInt16BE(offset);
    offset += flags & 0x4000 ? 4 : 2;
    if (version === 4) {
      // v4 replaces pathname padding with a variable-length prefix removal.
      while (offset < end && bytes[offset] & 0x80) offset++;
      offset++;
    }
    const nul = bytes.indexOf(0, offset);
    if (nul === -1 || nul >= end) throw proofError();
    offset =
      version === 4 ? nul + 1 : start + Math.ceil((nul + 1 - start) / 8) * 8;
  }
  while (offset < end) {
    if (offset + 8 > end) throw proofError();
    const name = bytes.toString("ascii", offset, offset + 4);
    offset += 8 + bytes.readUInt32BE(offset + 4);
    if (offset > end) throw proofError();
    if (name === "link") return true;
    if (name[0] === name[0].toLowerCase()) throw proofError();
  }
  if (offset !== end) throw proofError();
  return false;
}

async function inspectIndex(context, root, bindings) {
  await bindings.bind(join(root, ".git"), { bytes: true });
  const locations = await proofGitPaths(context.runGit, root);
  const entry = await bindings.bind(locations.index, { bytes: true });
  if (!entry?.stat)
    return { baseline: { kind: "absent", sha256: null }, split: false };
  if (!entry.stat.isFile()) throw proofError();
  const { stdout } = await context.runGit(root, [
    "rev-parse",
    "--show-object-format",
  ]);
  return {
    baseline: { kind: "file", sha256: entry.hash },
    split: indexIsSplit(entry.content, decodeLine(stdout, "Git object format")),
  };
}

async function literalHead(context, root, expected, bindings) {
  const head = await context.currentHead(root);
  if (head !== expected) throw proofError("ERR_POLISHING_COMPLETION_DRIFT");
  if (head !== null) {
    const type = await context.runGit(root, ["cat-file", "-t", head]);
    if (decodeLine(type.stdout, "HEAD object type") !== "commit")
      throw proofError();
    return head;
  }
  const symbolic = await context.runGit(root, [
    "symbolic-ref",
    "--no-recurse",
    "HEAD",
  ]);
  const branch = decodeLine(symbolic.stdout, "Unborn branch");
  if (!branch.startsWith("refs/heads/")) throw proofError();
  await context.runGit(root, ["check-ref-format", branch]);
  const { gitDir, commonDir } = await proofGitPaths(context.runGit, root);
  for (const dir of new Set([gitDir, commonDir])) {
    if ((await bindings.bind(join(dir, branch)))?.stat) throw proofError();
  }
  const found = await context.runGit(root, ["show-ref", "--exists", branch], {
    allowedExitCodes: [0, 1, 2],
    // A genuinely absent ref has a fixed diagnostic and exit status.
    allowMissingRef: true,
  });
  if (found.exitCode !== 2) throw proofError();
  return null;
}

async function bindObject(bindings, objects, id) {
  if (!/^[a-f0-9]{40}(?:[a-f0-9]{24})?$/u.test(id)) throw proofError();
  await bindings.bind(join(objects, id.slice(0, 2), id.slice(2)));
}

async function bindHeadTree(context, root, head, bindStorage) {
  if (head === null) return;
  const { stdout } = await context.runGit(root, [
    "rev-parse",
    "--verify",
    `${head}^{tree}`,
  ]);
  await bindStorage(decodeLine(stdout, "HEAD tree object"));
}

async function readTree(context, root, head, bindStorage) {
  const entries = new Map();
  if (head === null) return entries;
  const { stdout } = await context.runGit(root, [
    "ls-tree",
    ...(bindStorage ? ["-t"] : []),
    "-r",
    "-z",
    "--full-tree",
    head,
  ]);
  for (const record of completeNullList(stdout, "Literal HEAD tree")) {
    const tab = record.indexOf("\t");
    const path = record.slice(tab + 1);
    const [mode, kind, object, ...extra] = record.slice(0, tab).split(" ");
    if (
      tab < 0 ||
      !safeRelativePath(path) ||
      !/^[a-f0-9]{40}(?:[a-f0-9]{24})?$/u.test(object) ||
      extra.length ||
      entries.has(path)
    )
      throw proofError();
    if (bindStorage) await bindStorage(object);
    if (kind === "tree" && mode === "040000") continue;
    if (kind !== "blob" || !MODES.includes(mode)) throw proofError();
    entries.set(path, { mode, object });
  }
  return entries;
}

async function readIndexPaths(context, root, bindStorage) {
  const { stdout } = await context.runGit(root, ["ls-files", "--stage", "-z"]);
  const paths = [];
  for (const record of completeNullList(stdout, "Polishing index entries")) {
    const tab = record.indexOf("\t");
    const path = record.slice(tab + 1);
    const match =
      /^(100644|100755|120000) ([a-f0-9]{40}(?:[a-f0-9]{24})?) 0$/u.exec(
        record.slice(0, tab),
      );
    if (!match || !safeRelativePath(path)) throw proofError();
    if (/(^|\/)\.git(ignore|attributes)$/u.test(path))
      await bindStorage(match[2]);
    paths.push(path);
  }
  return paths;
}

async function listUntracked(context, root) {
  const { stdout } = await context.runGit(root, [
    "ls-files",
    "--others",
    "--exclude-standard",
    "-z",
  ]);
  const paths = completeNullList(stdout, "Polishing untracked entries");
  if (paths.some((path) => !safeRelativePath(path))) throw proofError();
  return paths;
}

function sameEntry(left, right) {
  return left.kind === "deleted"
    ? right === null || right.kind === "deleted"
    : entriesMatch(left, right);
}

function matchesAcceptedEntry(current, accepted) {
  return sameEntry(current, accepted) && current.gitMode === accepted.gitMode;
}

async function readLiteralBlobs(context, root, tree, paths) {
  const objects = [
    ...new Set(paths.map((path) => tree.get(path)?.object).filter(Boolean)),
  ];
  const blobs = new Map();
  async function readBatch(batch) {
    const stdin = Buffer.from(batch.join("\n") + "\n");
    let stdout;
    try {
      ({ stdout } = await context.runGit(root, ["cat-file", "--batch"], {
        stdin,
      }));
    } catch (cause) {
      if (cause?.code !== "ERR_GIT_OUTPUT_TOO_LARGE") throw cause;
      // Retain the command limit without applying it to the whole selection.
      // Raw blobs also avoid counting the batch framing against that limit.
      const { stdout: types } = await context.runGit(
        root,
        ["cat-file", "--batch-check=%(objectname) %(objecttype)"],
        { stdin },
      );
      const expectedTypes = Buffer.from(
        batch.map((id) => `${id} blob\n`).join(""),
      );
      if (!types.equals(expectedTypes)) throw proofError();
      for (const object of batch) {
        const { stdout: bytes } = await context.runGit(root, [
          "cat-file",
          "blob",
          object,
        ]);
        blobs.set(object, { hash: hashBuffer(bytes), size: bytes.length });
      }
      return;
    }
    let offset = 0;
    for (const object of batch) {
      const newline = stdout.indexOf(10, offset);
      if (newline === -1) throw proofError();
      const [id, type, length, ...extra] = stdout
        .toString("ascii", offset, newline)
        .split(" ");
      const size = Number(length);
      if (
        id !== object ||
        type !== "blob" ||
        extra.length ||
        !/^\d+$/u.test(length) ||
        !Number.isSafeInteger(size) ||
        stdout[newline + size + 1] !== 10
      )
        throw proofError();
      offset = newline + size + 2;
      blobs.set(object, {
        hash: hashBuffer(stdout.subarray(newline + 1, offset - 1)),
        size,
      });
    }
    if (offset !== stdout.length) throw proofError();
  }
  for (let start = 0; start < objects.length; start += 16)
    await readBatch(objects.slice(start, start + 16));
  return blobs;
}

function literalEntry(tree, path, blobs) {
  const entry = tree.get(path);
  return entry
    ? {
        ...blobs.get(entry.object),
        mode: entry.mode,
        kind: entry.mode === "120000" ? "symlink" : "file",
      }
    : null;
}

async function rawObservation(context, expected, scopePaths) {
  const root = expected.projectPath;
  const bindings = createProofBindings("ERR_POLISHING_COMPLETION_DRIFT", root);
  const index = await inspectIndex(context, root, bindings);
  if (index.split) return null;
  const { objects } = await bindGitProofControls(context, root, bindings);
  const bindStorage = (id) => bindObject(bindings, objects, id);
  if (expected.head !== null) await bindStorage(expected.head);
  const head = await literalHead(context, root, expected.head, bindings);
  await bindHeadTree(context, root, head, bindStorage);
  const tree = await readTree(context, root, head, bindStorage);
  const tracked = [
    ...new Set([
      ...tree.keys(),
      ...(await readIndexPaths(context, root, bindStorage)),
    ]),
  ];
  await bindMembership(context, root, bindings, [...tracked, ...scopePaths]);
  const untracked = await listUntracked(context, root);
  const all = [...new Set([...tracked, ...untracked])].sort();
  const verifyDirectories = await inspectContentDirectories(root, all);
  const entries = new Map();
  const differences = [];
  const excluded = new Set(expected.allowedPaths);
  const blobs = await readLiteralBlobs(
    context,
    root,
    tree,
    all.filter((path) => !excluded.has(path)),
  );
  for (const path of all) {
    if (excluded.has(path)) continue;
    const binding = await bindings.bindWorktree(join(root, path), {
      link: true,
      bytes: true,
    });
    const live = await contentEntry(context, root, path, {
      missingAllowed: true,
      includeGitMode: true,
    });
    if (live.kind !== "deleted" && binding?.hash !== live.hash)
      throw proofError("ERR_POLISHING_COMPLETION_DRIFT");
    const original = literalEntry(tree, path, blobs);
    if (!sameEntry(withGitMode(live), original)) differences.push(path);
    entries.set(path, live);
  }
  const { controls, hasStagedEntries } = await context.controls(root);
  await verifyDirectories();
  if (!sameControls(controls, expected) || !(await bindings.verify()))
    throw proofError("ERR_POLISHING_COMPLETION_DRIFT");
  return {
    index,
    tree,
    entries,
    differences,
    untracked,
    hasStagedEntries,
    bindings,
  };
}

function matchesSelection(entries, selection, expected) {
  return (
    selection.contentFingerprint === expected.contentFingerprint &&
    selection.entries.every((entry) => {
      const current = entries.get(entry.path);
      return current !== undefined && matchesAcceptedEntry(current, entry);
    }) &&
    hashEntries(selection.entries.map(({ path }) => entries.get(path))) ===
      selection.contentFingerprint
  );
}

async function gitValue(context, root, key, options = []) {
  const result = await context.runGit(
    root,
    ["config", ...options, "--get", key],
    {
      allowedExitCodes: [0, 1],
    },
  );
  return result.exitCode === 1
    ? null
    : decodeLine(result.stdout, key).toLowerCase();
}

async function checkinDifference(context, root, entry, original, treeEntry) {
  if (entry.kind === "deleted" || entry.kind === "symlink") return true;
  const result = await context.runGit(root, [
    "check-attr",
    "-z",
    "--all",
    "--",
    entry.path,
  ]);
  const values = completeNullList(result.stdout, "Check-in attributes");
  const attributes = new Map();
  if (values.length % 3 !== 0) return false;
  for (let index = 0; index < values.length; index += 3) {
    if (values[index] !== entry.path) return false;
    attributes.set(values[index + 1], values[index + 2]);
  }
  if (
    ["filter", "ident", "working-tree-encoding"].some((key) =>
      attributes.has(key),
    )
  )
    return false;
  const addition = original?.kind !== "file";
  const modeChanged =
    !addition &&
    withGitMode(entry).mode !== original.mode &&
    (await gitTrustsExecutableBit(context.runGit, root));
  if (!addition && original.hash === entry.hash && !modeChanged) return false;

  const configuration = [];
  for (const key of ["core.autocrlf", "core.eol", "core.safecrlf"]) {
    const type = key === "core.eol" ? [] : ["--type=bool-or-str"];
    const value = await gitValue(context, root, key, type);
    if (value !== null) configuration.push([key, value]);
  }
  const effective = await effectiveLineEndingAttribute(
    context.runGit,
    root,
    entry.path,
  );
  const autocrlf = configuration.find(([key]) => key === "core.autocrlf")?.[1];
  const safecrlf = configuration.find(([key]) => key === "core.safecrlf")?.[1];
  const automatic = autocrlf !== undefined && autocrlf !== "false";
  const strict =
    safecrlf !== undefined && !["false", "warn"].includes(safecrlf);
  if (
    effective === "-text" ||
    (!automatic && ["text", "eol", "crlf"].every((key) => !attributes.has(key)))
  )
    return true;
  // The isolated hasher does not certify native add’s safe-CRLF round trip.
  if (strict) return false;
  if (addition || modeChanged || !entry.content.includes(Buffer.from("\r\n")))
    return true;
  if (
    !["text", "text eol=lf", "text eol=crlf"].includes(effective) ||
    treeEntry.object.length !== 40
  )
    return false;
  const converted = await context.hashCheckin(
    root,
    entry.content,
    effective,
    configuration,
  );
  return converted !== null && converted !== treeEntry.object;
}

async function bindAttributes(bindings, root, path) {
  for (
    let directory = dirname(join(root, path));
    ;
    directory = dirname(directory)
  ) {
    await bindings.bindWorktree(join(directory, ".gitattributes"), {
      link: true,
      bytes: true,
    });
    if (directory === root) return;
  }
}

async function positiveWitness(context, expected, selection, scopePaths) {
  if (
    selection?.contentFingerprint !== expected.contentFingerprint ||
    selection.hasHiddenGitModeChanges ||
    hashEntries(selection.entries) !== expected.contentFingerprint ||
    scopePaths.some((path) => !safeRelativePath(path))
  )
    return null;
  const root = expected.projectPath;
  const bindings = createProofBindings("ERR_POLISHING_COMPLETION_DRIFT", root);
  const candidates = [];
  // On split storage, require a literal candidate difference before any
  // added native read that can load or freshen the shared index.
  const head = await literalHead(context, root, expected.head, bindings);
  const tree = await readTree(context, root, head);
  const blobs = await readLiteralBlobs(
    context,
    root,
    tree,
    selection.entries.map(({ path }) => path),
  );
  for (const accepted of selection.entries) {
    const path = accepted.path;
    if (!safeRelativePath(path) || expected.allowedPaths.includes(path))
      throw proofError();
    const binding = await bindings.bindWorktree(join(root, path), {
      link: true,
      bytes: true,
    });
    const live = await contentEntry(context, root, path, {
      missingAllowed: true,
      includeGitMode: true,
    });
    if (
      !matchesAcceptedEntry(live, accepted) ||
      (live.kind !== "deleted" && binding?.hash !== live.hash)
    )
      throw proofError("ERR_POLISHING_COMPLETION_DRIFT");
    const original = literalEntry(tree, path, blobs);
    if (!sameEntry(withGitMode(live), original))
      candidates.push({ live, original });
  }
  if (candidates.length === 0) return null;

  let split = true;
  try {
    ({ split } = await inspectIndex(context, root, bindings));
  } catch (cause) {
    if (isProofDrift(cause)) throw cause;
    // Unclassified storage rules out a no-write proof. The actual live
    // candidate permits the existing semantic checks with split bookkeeping.
  }
  const { objects } = await bindGitProofControls(context, root, bindings, {
    split,
  });
  if (
    context.env.GIT_ATTR_SOURCE !== undefined ||
    (await gitValue(context, root, "attr.tree")) !== null
  )
    return null;
  const bindStorage = (id) => bindObject(bindings, objects, id);
  if (head !== null) await bindStorage(head);
  await bindHeadTree(context, root, head, bindStorage);
  const currentTree = await readTree(context, root, head, bindStorage);
  if (!isDeepStrictEqual(tree, currentTree))
    throw proofError("ERR_POLISHING_COMPLETION_DRIFT");
  const indexPaths = new Set(await readIndexPaths(context, root, bindStorage));
  const tracked = [...new Set([...tree.keys(), ...indexPaths])];
  await bindMembership(context, root, bindings, [...tracked, ...scopePaths]);
  const untracked = new Set(await listUntracked(context, root));
  for (const path of new Set([...tracked, ...untracked])) {
    if (!expected.allowedPaths.includes(path))
      await bindings.bindWorktree(join(root, path), { link: true });
  }
  const flags = completeNullList(
    (await context.runGit(root, ["ls-files", "-v", "-z"])).stdout,
    "Index flags",
  );
  const hidden = new Set(
    flags.filter((line) => /^[a-zS] /u.test(line)).map((line) => line.slice(2)),
  );
  // An independently stageable sibling cannot certify a complete handoff
  // while another accepted path would be omitted by native staging.
  if (selection.entries.some(({ path }) => hidden.has(path))) return null;
  for (const { live, original } of candidates) {
    if (
      live.kind !== "deleted" &&
      !indexPaths.has(live.path) &&
      !untracked.has(live.path)
    )
      continue;
    await bindAttributes(bindings, root, live.path);
    const candidate =
      live.kind === "file"
        ? await contentEntry(context, root, live.path, {
            missingAllowed: false,
            includeContent: true,
            includeGitMode: true,
          })
        : live;
    if (!matchesAcceptedEntry(live, candidate))
      throw proofError("ERR_POLISHING_COMPLETION_DRIFT");
    if (
      !(await checkinDifference(
        context,
        root,
        candidate,
        original,
        tree.get(live.path),
      ))
    )
      continue;
    const { controls } = await context.controls(root);
    if (!sameControls(controls, expected) || !(await bindings.verify()))
      throw proofError("ERR_POLISHING_COMPLETION_DRIFT");
    return Object.freeze({ verify: bindings.verify });
  }
  return null;
}

export function createPolishingProofService(context) {
  const local = {
    ...context,
    env: { ...context.env },
    runGit: localProofRunner(context.runGit),
    identityGit: localProofRunner(context.identityGit),
    remoteGit: localProofRunner(context.runGit, {
      preserveConfigRedirect: true,
    }),
  };
  local.currentHead = async (root) => {
    const result = await local.runGit(
      root,
      ["rev-parse", "--verify", "--quiet", "HEAD"],
      {
        allowedExitCodes: [0, 1],
      },
    );
    return result.exitCode === 1 ? null : decodeLine(result.stdout, "Git HEAD");
  };
  local.controls = (root) => context.controls(root, local);
  local.inspectPath = (options) => context.inspectPath(options, local);
  local.validationInfrastructureFingerprint = (options) =>
    context.validationInfrastructureFingerprint(options, local);

  async function bindHandoffInspection(expected) {
    const root = expected.projectPath;
    const bindings = createProofBindings(
      "ERR_POLISHING_COMPLETION_DRIFT",
      root,
    );
    // Stable effect inspection uses the existing snapshot's path listings.
    // These control reads never open the index through Git, even on split storage.
    const locations = await bindGitStorage(local.runGit, root, bindings, {
      split: true,
    });
    const verifyExcludes = await bindGlobalExcludes(
      local,
      root,
      bindings,
      locations,
    );
    await bindExternalAttributes(local.runGit, root, bindings);
    const excluded = new Set(expected.allowedPaths);
    const observed = new Set();
    let membershipBound = false;
    return {
      async observePaths(paths) {
        if (paths.some((path) => !safeRelativePath(path))) throw proofError();
        if (!membershipBound) {
          // The snapshot just listed tracked paths. Bind the directories
          // before its untracked listing without loading the index again.
          await bindMembership(local, root, bindings, paths);
          membershipBound = true;
        }
        for (const path of paths) {
          if (observed.has(path)) continue;
          observed.add(path);
          if (!excluded.has(path))
            await bindings.bindWorktree(join(root, path), {
              link: true,
              digest: true,
            });
          for (
            let directory = dirname(join(root, path));
            ;
            directory = dirname(directory)
          ) {
            await bindings.bindWorktree(directory, {
              directory: true,
              link: true,
            });
            await bindings.bindWorktree(join(directory, ".gitignore"), {
              link: true,
              bytes: true,
            });
            if (directory === root) break;
          }
          await bindAttributes(bindings, root, path);
        }
      },
      async verify() {
        try {
          return (await verifyExcludes()) && (await bindings.verify());
        } catch {
          return false;
        }
      },
    };
  }

  async function capturePolishingIndex(projectPath) {
    try {
      const bindings = createProofBindings();
      const { baseline, split } = await inspectIndex(
        local,
        projectPath,
        bindings,
      );
      return !split && (await bindings.verify()) ? baseline : null;
    } catch {
      return null;
    }
  }

  async function witness(expected, selection, scopePaths = []) {
    try {
      return await positiveWitness(local, expected, selection, scopePaths);
    } catch (cause) {
      if (isProofDrift(cause)) throw cause;
      return null;
    }
  }

  const proofGit = Object.freeze({
    inspectPath: local.inspectPath,
    validationInfrastructureFingerprint:
      local.validationInfrastructureFingerprint,
  });

  async function beginPolishingAcceptance(expected, scopePaths) {
    if (
      !Array.isArray(scopePaths) ||
      scopePaths.some((path) => !safeRelativePath(path))
    )
      throw proofError();
    try {
      return {
        expected,
        scopePaths,
        before: await rawObservation(local, expected, scopePaths),
      };
    } catch (failure) {
      return { expected, scopePaths, failure };
    }
  }

  async function observePolishingAcceptance({
    observation,
    indexBaseline,
    selection,
    discover,
  }) {
    const { expected, scopePaths, before, failure } = observation;
    const contentFingerprint = expected.contentFingerprint;
    if (
      !selection ||
      hashEntries(selection.entries) !== contentFingerprint ||
      selection.contentFingerprint !== contentFingerprint ||
      selection.trackedContentFingerprint !==
        expected.trackedContentFingerprint ||
      selection.untrackedContentFingerprint !==
        expected.untrackedContentFingerprint
    )
      return { ...UNAVAILABLE, contentFingerprint };

    try {
      if (isProofDrift(failure)) throw failure;
      if (before) {
        // The existing read-only guard supplied the exact selection. Confirm it
        // with raw descriptors rather than running another worktree diff.
        let after;
        try {
          if (!matchesSelection(before.entries, selection, expected))
            throw proofError("ERR_POLISHING_COMPLETION_DRIFT");
          after = await rawObservation(local, expected, scopePaths);
        } catch (cause) {
          if (!(await before.bindings.verify()))
            throw proofError("ERR_POLISHING_COMPLETION_DRIFT");
          throw cause;
        }
        if (
          !after ||
          !isDeepStrictEqual(before.entries, after.entries) ||
          !isDeepStrictEqual(before.tree, after.tree) ||
          !isDeepStrictEqual(before.differences, after.differences) ||
          !isDeepStrictEqual(before.untracked, after.untracked) ||
          !isDeepStrictEqual(before.index, after.index) ||
          before.hasStagedEntries !== after.hasStagedEntries ||
          !matchesSelection(after.entries, selection, expected) ||
          !(await before.bindings.verify())
        )
          throw proofError("ERR_POLISHING_COMPLETION_DRIFT");
        if (after.differences.length === 0) {
          if (
            indexBaseline === null ||
            !isDeepStrictEqual(indexBaseline, after.index.baseline)
          )
            return { ...UNAVAILABLE, contentFingerprint };
          const scope = await discover(proofGit, (code) =>
            createProofBindings(code),
          );
          if (scope.drift)
            return { ...scope, status: "drift", contentFingerprint };
          if (scope.unavailable) return { ...UNAVAILABLE, contentFingerprint };
          // Discovery reads may consult the index and ignore/configuration
          // inputs. None run after the guard supplied to the journal.
          const verify = async () => {
            const drift = await scope.verify();
            return (
              drift ??
              ((await after.bindings.verify())
                ? null
                : { reason: "repository" })
            );
          };
          let finalUntracked;
          let finalControls;
          try {
            finalUntracked = await listUntracked(local, expected.projectPath);
            finalControls = await local.controls(expected.projectPath);
          } catch (cause) {
            const drift = await verify();
            if (drift) return { status: "drift", contentFingerprint, drift };
            throw cause;
          }
          const drift = await verify();
          if (drift) return { status: "drift", contentFingerprint, drift };
          if (
            !isDeepStrictEqual(finalUntracked, after.untracked) ||
            !sameControls(finalControls.controls, expected) ||
            finalControls.hasStagedEntries !== after.hasStagedEntries
          )
            return {
              status: "drift",
              contentFingerprint,
              drift: { reason: "repository" },
            };
          return {
            status: "empty",
            contentFingerprint,
            verify,
            hasPreexistingStagedEntries: after.hasStagedEntries,
          };
        }
      }
      const positive = await witness(expected, selection);
      return positive
        ? { status: "positive", contentFingerprint, witness: positive }
        : { ...UNAVAILABLE, contentFingerprint };
    } catch (cause) {
      return isProofDrift(cause)
        ? {
            status: "drift",
            contentFingerprint,
            drift: { reason: "repository" },
          }
        : { ...UNAVAILABLE, contentFingerprint };
    }
  }

  return {
    beginPolishingAcceptance,
    bindHandoffInspection,
    capturePolishingIndex,
    observePolishingAcceptance,
    witness,
    proofGit,
  };
}
