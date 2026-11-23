// Owns validation file discovery: the literal HEAD tree plus nonignored
// worktree bytes, without reading the index. The returned routing is verified
// only at discovery; consumers reopen the paths by name.
import { spawnSync } from "node:child_process";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  realpathSync,
} from "node:fs";

const MAX_BUFFER = 16 * 1024 * 1024;
const OBJECT_ID = /^[a-f0-9]{40}(?:[a-f0-9]{24})?$/u;
const GIT_NAME = /^\.[gG][iI][tT]$/u;
const DIRECTORY_FLAGS =
  constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
const MISSING = new Set(["ENOENT", "ENOTDIR"]);

function decode(bytes, source) {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      bytes,
    );
  } catch {
    throw new Error(`Validation discovery found non-UTF-8 ${source}.`);
  }
}

function decodeLine(bytes, source) {
  return decode(bytes, source).replace(/\n$/u, "");
}

function decodeNullList(bytes, source) {
  const text = decode(bytes, source);
  if (text === "") return [];
  if (!text.endsWith("\0")) {
    throw new Error(`Validation discovery found unterminated ${source}.`);
  }
  return text.slice(0, -1).split("\0");
}

// Missing promisor objects fail locally: newer Git skips lazy fetches, and
// the empty protocol allow-list stops older Git before any transport starts.
const LOCAL_ONLY = { GIT_ALLOW_PROTOCOL: "", GIT_NO_LAZY_FETCH: "1" };

function gitRunner(repositoryPath, env) {
  return (args, { accept = [0], input, environment = env } = {}) => {
    const result = spawnSync("git", ["--no-replace-objects", ...args], {
      cwd: repositoryPath,
      env: { ...environment, ...LOCAL_ONLY },
      input,
      maxBuffer: MAX_BUFFER,
    });
    if (result.error) throw result.error;
    if (!accept.includes(result.status)) {
      const detail = result.stderr.toString("utf8").trim();
      throw new Error(
        `git ${args[0]} failed during validation discovery${detail ? `: ${detail}` : "."}`,
      );
    }
    return result;
  };
}

function resolveHead(git, env) {
  const head = git(["show-ref", "--verify", "--hash", "--", "HEAD"], {
    accept: [0, 1, 128],
  });
  if (head.status === 0) {
    const objectId = decodeLine(head.stdout, "HEAD object ID");
    if (
      !OBJECT_ID.test(objectId) ||
      decodeLine(git(["cat-file", "-t", objectId]).stdout, "HEAD type") !==
        "commit"
    ) {
      throw new Error("Validation discovery requires HEAD to be a commit.");
    }
    return objectId;
  }

  const target = decodeLine(
    git(["symbolic-ref", "--quiet", "HEAD"]).stdout,
    "HEAD target",
  );
  if (!target.startsWith("refs/heads/")) {
    throw new Error("Validation discovery requires a branch HEAD target.");
  }
  git(["check-ref-format", target]);
  git(["show-ref", "--verify", "--quiet", "--", target], { accept: [1] });
  const listed = git(["for-each-ref", "--format=%(refname)"], {
    environment: { ...env, GIT_REF_PARANOIA: "1" },
  });
  if (listed.stderr.length !== 0) {
    throw new Error(
      `Validation discovery found incomplete refs: ${listed.stderr.toString("utf8").trim()}`,
    );
  }
  const refs = decode(listed.stdout, "ref list").split("\n").filter(Boolean);
  for (const ref of refs) {
    if (
      ref === target ||
      target.startsWith(`${ref}/`) ||
      ref.startsWith(`${target}/`)
    ) {
      throw new Error(`Validation discovery found a ref blocking ${target}.`);
    }
  }
  return undefined;
}

// Mirrors safeRelativePath in src/git/materialization.js, rejecting any .git
// segment regardless of ASCII case.
function safeRelativePath(path) {
  return (
    path.length > 0 &&
    !path.startsWith("/") &&
    path
      .split("/")
      .every(
        (part) =>
          part.length > 0 &&
          part !== "." &&
          part !== ".." &&
          !GIT_NAME.test(part),
      )
  );
}

function listHeadPaths(git, objectId) {
  if (objectId === undefined) return [];
  const paths = decodeNullList(
    git(["ls-tree", "-r", "-z", "--full-tree", "--name-only", objectId]).stdout,
    "HEAD path",
  );
  for (const path of paths) {
    if (!safeRelativePath(path)) {
      throw new Error("Validation discovery found an unsafe HEAD path.");
    }
  }
  return paths;
}

function entryMetadata(directoryFd, name) {
  try {
    return lstatSync(`/proc/self/fd/${directoryFd}/${name}`, { bigint: true });
  } catch (error) {
    if (MISSING.has(error?.code)) return undefined;
    throw error;
  }
}

function sameIdentity(left, right) {
  return left.dev === right.dev && left.ino === right.ino;
}

// Opens directories component by component from the root descriptor without
// following links. Every component, including a reused open one, must still
// match the identity recorded when its parent listed it. Directories holding
// a .git entry are nested repositories and contribute nothing.
function directoryCursor(rootFd, identities) {
  const chain = [];
  const close = () => {
    while (chain.length > 0) closeSync(chain.pop().fd);
  };
  const open = (directory) => {
    const parts = directory === "." ? [] : directory.split("/");
    let parentFd = rootFd;
    for (const [depth, name] of parts.entries()) {
      const path = parts.slice(0, depth + 1).join("/");
      const current = entryMetadata(parentFd, name);
      if (!identities.has(path)) identities.set(path, current);
      const expected = identities.get(path);
      if (current === undefined || !expected?.isDirectory()) return undefined;
      if (!sameIdentity(current, expected)) {
        throw new Error(`Validation discovery directory changed: ${path}`);
      }
      let entry = chain[depth];
      if (entry?.name !== name) {
        while (chain.length > depth) closeSync(chain.pop().fd);
        let fd;
        try {
          fd = openSync(`/proc/self/fd/${parentFd}/${name}`, DIRECTORY_FLAGS);
        } catch (error) {
          if (MISSING.has(error?.code)) return undefined;
          throw error;
        }
        entry = { name, fd, nested: false };
        chain.push(entry);
        if (!sameIdentity(fstatSync(fd, { bigint: true }), expected)) {
          throw new Error(`Validation discovery directory changed: ${path}`);
        }
        entry.nested = entryMetadata(fd, ".git") !== undefined;
      }
      if (entry.nested) return undefined;
      parentFd = entry.fd;
    }
    while (chain.length > parts.length) closeSync(chain.pop().fd);
    return parentFd;
  };
  return { open, close };
}

function ignoredPaths(git, paths) {
  if (paths.length === 0) return new Set();
  const { stdout } = git(["check-ignore", "--no-index", "-z", "--stdin"], {
    accept: [0, 1],
    input: Buffer.from(paths.map((path) => `./${path}\0`).join("")),
  });
  return new Set(
    decodeNullList(stdout, "ignored path").map((path) => {
      if (!path.startsWith("./")) {
        throw new Error(`Validation discovery found a foreign path: ${path}`);
      }
      return path.slice(2);
    }),
  );
}

function listWorktreeCandidates(git, cursor, identities) {
  const candidates = [];
  let level = ["."];
  while (level.length > 0) {
    const children = [];
    try {
      for (const directory of level) {
        const fd = cursor.open(directory);
        if (fd === undefined) continue;
        const names = readdirSync(`/proc/self/fd/${fd}`, {
          encoding: "buffer",
        }).map((name) => decode(name, "worktree name"));
        for (const name of names) {
          if (GIT_NAME.test(name)) continue;
          const path = directory === "." ? name : `${directory}/${name}`;
          const metadata = entryMetadata(fd, name);
          if (metadata === undefined) continue;
          identities.set(path, metadata);
          children.push({ path, isDirectory: metadata.isDirectory() });
        }
      }
    } finally {
      cursor.close();
    }
    const ignored = ignoredPaths(
      git,
      children.map(({ path }) => path),
    );
    level = [];
    for (const { path, isDirectory } of children) {
      if (ignored.has(path)) continue;
      (isDirectory ? level : candidates).push(path);
    }
  }
  return candidates;
}

export function listValidationFiles(
  repositoryPath,
  { env = process.env } = {},
) {
  const git = gitRunner(repositoryPath, env);
  const topLevel = realpathSync(
    decodeLine(git(["rev-parse", "--show-toplevel"]).stdout, "top level"),
  );
  if (realpathSync(repositoryPath) !== topLevel) {
    throw new Error("Validation discovery requires the worktree top level.");
  }
  const tracked = listHeadPaths(git, resolveHead(git, env));

  const rootFd = openSync(topLevel, DIRECTORY_FLAGS);
  const identities = new Map();
  const cursor = directoryCursor(rootFd, identities);
  const files = [];
  const directories = new Set(["."]);
  try {
    const candidates = listWorktreeCandidates(git, cursor, identities);
    for (const path of [...new Set([...tracked, ...candidates])].sort()) {
      const separator = path.lastIndexOf("/");
      const parent = separator === -1 ? "." : path.slice(0, separator);
      const parentFd = cursor.open(parent);
      if (parentFd === undefined) continue;
      const metadata = entryMetadata(parentFd, path.slice(separator + 1));
      // Rebinding from the root proves the leaf was reached at its own path.
      if (metadata === undefined || cursor.open(parent) !== parentFd) continue;
      for (let index = path.indexOf("/"); index !== -1;) {
        directories.add(path.slice(0, index));
        index = path.indexOf("/", index + 1);
      }
      if (metadata.isFile()) files.push(path);
    }
  } finally {
    cursor.close();
    closeSync(rootFd);
  }
  return { files, directories };
}
