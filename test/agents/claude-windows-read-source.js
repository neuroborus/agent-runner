import { createHash } from "node:crypto";
import { lstat, open, readlink, realpath } from "node:fs/promises";
import { dirname, join, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";

import { observeWitness, witness } from "./claude-native-fixture.js";
import { SCENARIO } from "./claude-windows-read-fixture.js";

function rows(output) {
  if (output === "") return [];
  if (!output.endsWith("\0")) throw new Error("Incomplete Git output.");
  return output.slice(0, -1).split("\0");
}

function gitPath(root, path) {
  const segments = path.split("/");
  if (
    segments.some(
      (part) =>
        !part ||
        part === "." ||
        part === ".." ||
        part.toLowerCase() === ".git" ||
        /[\\:*?"<>|~\p{Cc}]|[. ]$/u.test(part),
    )
  )
    throw new Error("Invalid checkout path.");
  return join(root, ...segments);
}

const observation = (stat) =>
  [stat.dev, stat.ino, stat.birthtimeNs, stat.mtimeNs, stat.ctimeNs, stat.size]
    .map(String)
    .join(":");

async function exactBlob(root, path, mode, signal) {
  const file = gitPath(root, path);
  const parent = dirname(file);
  if (relative(parent, await realpath(parent)) !== "") return null;
  const before = await lstat(file, { bigint: true });
  const binding = observation(before);
  let bytes;
  if (mode === "120000" && before.isSymbolicLink()) {
    bytes = Buffer.from((await readlink(file)).replaceAll("\\", "/"));
  } else {
    // Git for Windows can materialize a symlink as a regular file containing
    // its literal target. The bytes still have to match the committed blob.
    if (!before.isFile() || relative(file, await realpath(file)) !== "")
      return null;
    const handle = await open(file, "r");
    try {
      if (binding !== observation(await handle.stat({ bigint: true })))
        return null;
      bytes = await handle.readFile({ signal });
      if (binding !== observation(await handle.stat({ bigint: true })))
        return null;
    } finally {
      await handle.close();
    }
  }
  if (binding !== observation(await lstat(file, { bigint: true }))) return null;
  return {
    binding,
    oid: createHash("sha1")
      .update(`blob ${bytes.length}\0`)
      .update(bytes)
      .digest("hex"),
  };
}

export async function verifyWindowsTree({ git, root, sourceCommit, signal }) {
  // These queries compare Git metadata and enumerate untracked names. They
  // never ask Git to open a worktree file through its conversion machinery.
  const tracked = await observeWitness(
    SCENARIO,
    "source-checkout-unverified",
    async () => {
      const tree = new Map();
      for (const record of rows(
        await git("ls-tree", "-r", "-z", sourceCommit),
      )) {
        const match =
          /^(100644|100755|120000) blob ([a-f0-9]{40})\t(.+)$/su.exec(record);
        if (!match || tree.has(match[3]))
          throw new Error("Invalid or unsupported Git tree.");
        tree.set(match[3], { mode: match[1], oid: match[2] });
      }
      const index = rows(await git("ls-files", "-v", "--stage", "-z"));
      if (tree.size !== index.length) return null;
      const indexed = new Set();
      for (const record of index) {
        // Only ordinary stage-zero entries. S and lowercase tags can hide edits.
        const match =
          /^H (100644|100755|120000) ([a-f0-9]{40}) 0\t(.+)$/su.exec(record);
        if (!match || indexed.has(match[3])) return null;
        const entry = tree.get(match[3]);
        if (entry?.mode !== match[1] || entry.oid !== match[2]) return null;
        indexed.add(match[3]);
      }
      if (await git("ls-files", "--others", "--exclude-standard", "-z"))
        return null;
      for (const [path, entry] of tree) {
        signal.throwIfAborted();
        const current = await exactBlob(root, path, entry.mode, signal);
        if (current?.oid !== entry.oid) return null;
        entry.binding = current.binding;
      }
      return tree;
    },
  );
  witness(SCENARIO, "source-checkout-dirty", tracked !== null);
  return tracked;
}

// The preload imports the expected entry itself. Supplying a positional
// script would let Node resolve that path before the hooks are registered.
async function installSourceGuard(
  { root, manifest, digest, entryURL },
  {
    registerHooks,
    createHash,
    readFileSync,
    realpathSync,
    fileURLToPath,
    relative,
    sep,
  },
) {
  const source = readFileSync(manifest);
  const checksum = createHash("sha256").update(source).digest("hex");
  if (checksum !== digest)
    throw new Error("Read host source manifest changed.");
  const tracked = new Map(JSON.parse(source));
  const local = (url) => {
    if (!url?.startsWith("file:")) return null;
    const path = relative(root, fileURLToPath(url)).split(sep).join("/");
    return /^(src|test)\//u.test(path) || path === "package.json" ? path : null;
  };
  if (!local(entryURL))
    throw new Error("Read host entry is outside the verified source.");
  const entryPath = fileURLToPath(entryURL);
  if (relative(entryPath, realpathSync.native(entryPath)) !== "")
    throw new Error("Read host entry was redirected.");
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      const resolved = next(specifier, context);
      if (specifier === entryURL && resolved.url !== entryURL)
        throw new Error("Read host entry was redirected.");
      if (
        local(context.parentURL) &&
        /^(?:\.{1,2}[\\/]|file:)/u.test(specifier)
      ) {
        const requested = new URL(specifier, context.parentURL).href;
        if (!local(requested) || resolved.url !== requested)
          throw new Error("Read host local import was redirected.");
      }
      return resolved;
    },
    load(url, context, next) {
      const path = local(url);
      if (path === null) return next(url, context);
      const entry = tracked.get(path);
      if (!entry || entry.mode === "120000" || !/\.(js|json)$/u.test(path))
        throw new Error("Read host module is outside the verified source.");
      const bytes = readFileSync(fileURLToPath(url));
      const oid = createHash("sha1")
        .update(`blob ${bytes.length}\0`)
        .update(bytes)
        .digest("hex");
      if (oid !== entry.oid) throw new Error("Read host module changed.");
      return {
        format: path.endsWith(".json") ? "json" : "module",
        source: bytes,
        shortCircuit: true,
      };
    },
  });
  try {
    await import(entryURL);
  } finally {
    hooks.deregister();
  }
}

export function guardedHostArguments(checkout, manifest, bytes, entry) {
  const binding = {
    root: resolve(checkout),
    manifest,
    digest: createHash("sha256").update(bytes).digest("hex"),
    entryURL: pathToFileURL(entry).href,
  };
  const bootstrap = `
import { registerHooks } from "node:module";
import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { relative, sep } from "node:path";
await (${installSourceGuard})(${JSON.stringify(binding)}, {
  registerHooks, createHash, readFileSync, realpathSync, fileURLToPath, relative, sep,
});
`;
  return [
    "--import",
    "data:text/javascript;base64," + Buffer.from(bootstrap).toString("base64"),
    "--eval",
    "void 0",
  ];
}
