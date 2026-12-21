import { addAbortListener } from "node:events";
import { win32 } from "node:path";

import { openWindowsFilesystem, parseAnchorPath } from "./filesystem.js";
import { anchorError } from "./filesystem-host.js";
import { resolveWindowsDirectory } from "./process-facts/index.js";
import { workspaceInspection } from "./workspace-inspection.js";

// The npm global shim for Codex 0.179.0 resolves its Windows x64 optional
// dependency here. Its script and any alternate package layouts are ignored.
const CODEX_VENDOR_IMAGE = Object.freeze([
  "node_modules",
  "@openai",
  "codex",
  "node_modules",
  "@openai",
  "codex-win32-x64",
  "vendor",
  "x86_64-pc-windows-msvc",
  "bin",
  "codex.exe",
]);
const ANCHOR_REFUSALS = Object.freeze({
  path: "path",
  query: "ambiguous",
  "reparse-point": "redirected",
  alias: "redirected",
  missing: "missing",
  kind: "changed",
  changed: "changed",
  busy: "busy",
  aliased: "aliased",
  untrusted: "untrusted",
  timeout: "lost",
  host: "lost",
  closed: "lost",
  protocol: "lost",
});

const bindings = new WeakMap();
const retained = new Set();

function refusal(reason) {
  return Object.assign(
    new Error(`Windows provider executable unavailable: ${reason}.`),
    { code: "ERR_PROVIDER_EXECUTABLE_UNAVAILABLE", reason },
  );
}

function anchorRefusal(cause) {
  return cause?.code === "ERR_WINDOWS_FILESYSTEM_ANCHOR" &&
    Object.hasOwn(ANCHOR_REFUSALS, cause.reason)
    ? ANCHOR_REFUSALS[cause.reason]
    : "unsupported";
}

function resolutionReason(cause) {
  return cause?.code === "ERR_PROVIDER_EXECUTABLE_UNAVAILABLE"
    ? cause.reason
    : anchorRefusal(cause);
}

function sameFile(left, right) {
  return left.dev === right.dev && left.ino === right.ino;
}

function contains(node, stat) {
  for (let entry = node; entry !== null; entry = entry.parent)
    if (sameFile(entry.stat, stat)) return true;
  return false;
}

async function openMatch(parent, entry, kind) {
  if (entry === null) return null;
  if (entry.kind === "reparse") throw refusal("redirected");
  if (!entry.admissible || (kind !== undefined && entry.kind !== kind))
    throw refusal("unsupported");
  let anchor;
  try {
    anchor =
      entry.kind === "directory"
        ? await parent.anchor.openDirectory(entry.name)
        : await parent.anchor.openFile(entry.name);
  } catch (cause) {
    // Once a name matched, disappearance cannot authorize PATH fallthrough.
    if (anchorRefusal(cause) === "missing") throw refusal("changed");
    throw cause;
  }
  const stat = await anchor.stat();
  if (stat.ino !== entry.ino || stat.dev !== parent.stat.dev)
    throw refusal("changed");
  return { anchor, stat, parent, path: win32.join(parent.path, entry.name) };
}

async function walk(parent, components, kind) {
  for (const [index, name] of components.entries()) {
    const { entry } = await parent.anchor.queryName(name);
    parent = await openMatch(
      parent,
      entry,
      index === components.length - 1 ? kind : "directory",
    );
    if (parent === null) return null;
  }
  return parent;
}

async function resolveRoute(session, { drive, components }, kind) {
  const path = `${drive}:\\`;
  let anchor;
  try {
    anchor = await session.openDirectory(path);
  } catch (cause) {
    if (anchorRefusal(cause) === "missing") return null;
    throw cause;
  }
  return walk(
    { anchor, path, stat: await anchor.stat(), parent: null },
    components,
    kind,
  );
}

async function selectImage(session, routes) {
  for (const route of routes) {
    const directory = await resolveRoute(session, route, "directory");
    if (directory === null) continue;
    const exe = await directory.anchor.queryName("codex.exe");
    const cmd = await directory.anchor.queryName("codex.cmd");
    if (!workspaceInspection.sameObservation(exe.stats, cmd.stats))
      throw refusal("changed");
    if (exe.entry?.kind === "reparse" || cmd.entry?.kind === "reparse")
      throw refusal("redirected");
    if (exe.entry && cmd.entry) throw refusal("ambiguous");
    if (exe.entry) return openMatch(directory, exe.entry, "file");
    if (cmd.entry) {
      await openMatch(directory, cmd.entry, "file");
      const image = await walk(directory, CODEX_VENDOR_IMAGE, "file");
      if (image === null) throw refusal("unsupported");
      return image;
    }
  }
  throw refusal("missing");
}

async function checkDisjoint(session, image, roots) {
  for (const path of roots) {
    let root;
    try {
      root = await resolveRoute(session, parseAnchorPath(path));
    } catch (cause) {
      if (
        ["path", "ambiguous", "redirected", "unsupported"].includes(
          resolutionReason(cause),
        )
      )
        throw refusal("forbidden-unresolved");
      throw cause;
    }
    if (
      root &&
      (contains(image, root.stat) || contains(root, image.parent.stat))
    )
      throw refusal("forbidden");
  }
}

async function closeSession(session, closing) {
  try {
    await (closing ?? session.close());
  } finally {
    if (!(await session.retired).verified) throw anchorError("retirement");
  }
}

function launchIdentity(stat) {
  return Object.freeze({ volume: stat.dev, fileId: stat.ino });
}

function issueBinding(session, image, identity, directory, windowsDirectory) {
  const scope = {
    state: "active",
    // The kernel-resolved value that bound provider commands require; the
    // caller environment never supplies it.
    systemEnvironment: Object.freeze({ SYSTEMROOT: windowsDirectory }),
    launches: new Set(),
    imageIdentity: launchIdentity(image.stat),
    imageDirectoryIdentity: launchIdentity(image.parent.stat),
    workingDirectoryIdentity: directory && launchIdentity(directory.stat),
  };
  let retirement;
  const handle = Object.freeze({
    path: image.path,
    platform: "windows",
    imageDirectory: image.parent.path,
    workingDirectory: directory?.path ?? null,
    identity,
    systemEnvironment: scope.systemEnvironment,
    get state() {
      return scope.state;
    },
    async verify() {
      if (scope.state !== "active") throw refusal(scope.state);
      try {
        await session.verify();
      } catch (cause) {
        if (anchorRefusal(cause) === "lost") markProviderBindingLost(handle);
        throw refusal(scope.state === "active" ? "changed" : scope.state);
      }
      if (scope.state !== "active") throw refusal(scope.state);
    },
    retire() {
      if (scope.state === "custody-retained")
        return Promise.reject(refusal("custody-retained"));
      if (retirement === undefined) {
        scope.state = "retiring";
        // A caller can close launch admission immediately, but the live
        // launches must decide custody before the anchors can be released.
        const closing =
          scope.launches.size === 0
            ? closeSession(session)
            : Promise.all(scope.launches).then(() => {
                if (scope.state === "custody-retained")
                  throw refusal(scope.state);
                return closeSession(session);
              });
        retirement = closing.then(
          () => {
            scope.state = "retired";
          },
          (cause) => {
            if (scope.state !== "custody-retained")
              scope.state = "retirement-unproved";
            throw cause;
          },
        );
      }
      return retirement;
    },
  });
  bindings.set(handle, scope);
  // Host loss also invalidates a binding between verification requests.
  void session.retired.then(() => markProviderBindingLost(handle));
  return handle;
}

export function activeProviderBinding(handle, operation, file, cwd) {
  const scope = bindings.get(handle);
  if (scope?.state !== "active" || file !== handle.path) return null;
  if (operation === "ordinary" && cwd === handle.imageDirectory)
    return Object.freeze({
      imageIdentity: scope.imageIdentity,
      cwdIdentity: scope.imageDirectoryIdentity,
    });
  if (
    (operation === "codex-mcp-discovery" ||
      operation === "native-sandbox-provider") &&
    scope.workingDirectoryIdentity &&
    cwd === handle.workingDirectory
  )
    return Object.freeze({
      imageIdentity: scope.imageIdentity,
      cwdIdentity: scope.workingDirectoryIdentity,
      ...(operation === "native-sandbox-provider"
        ? { systemRoot: scope.systemEnvironment.SYSTEMROOT }
        : {}),
    });
  return null;
}

export function retainProviderBinding(handle, owner) {
  const scope = bindings.get(handle);
  if (
    scope?.state !== "active" &&
    scope?.state !== "lost" &&
    scope?.state !== "custody-retained" &&
    !(scope?.state === "retiring" && scope.launches.size > 0)
  )
    return false;
  scope.state = "custody-retained";
  retained.add(Object.freeze({ handle, owner }));
  return true;
}

// Only an admitted launch holds this lease, through its custody disposition.
export function holdProviderBinding(handle) {
  const { launches } = bindings.get(handle);
  const { promise, resolve } = Promise.withResolvers();
  launches.add(promise);
  return () => {
    launches.delete(promise);
    resolve();
  };
}

export function markProviderBindingLost(handle) {
  const scope = bindings.get(handle);
  if (scope?.state === "active") scope.state = "lost";
}

export function providerLaunchFenced() {
  return retained.size !== 0;
}

// Private fixture inspection of the owners recorded by the real fence.
export function retainedProviderBindingOwners(handle) {
  return [...retained]
    .filter((entry) => entry.handle === handle)
    .map(({ owner }) => owner);
}

function pathRoutes(env) {
  const keys = Object.keys(env).filter((name) => name.toLowerCase() === "path");
  if (keys.length > 1) throw refusal("ambiguous");
  const value = keys.length === 0 ? undefined : env[keys[0]];
  if (typeof value !== "string") throw refusal("missing");
  const routes = [];
  for (const path of value.split(";")) {
    try {
      routes.push(parseAnchorPath(path));
    } catch (cause) {
      if (anchorRefusal(cause) !== "path") throw cause;
    }
  }
  if (routes.length === 0) throw refusal("missing");
  return routes;
}

async function bind(
  { env = {}, forbiddenPaths = [], workingDirectory, signal },
  openSession,
  resolveDirectory,
) {
  signal?.throwIfAborted();
  const routes = pathRoutes(env);
  const roots = [...forbiddenPaths];
  const workspace = workingDirectory && {
    path: workingDirectory.path,
    identity: { ...workingDirectory.identity },
  };
  const controller = new AbortController();
  let session;
  let closing;
  const abort =
    signal &&
    addAbortListener(signal, () => {
      if (session === undefined) controller.abort(signal.reason);
      else {
        // Stop admitting requests while still allowing checked session closure.
        closing = session.close();
        void closing.catch(() => {});
      }
    });
  try {
    session = await openSession({
      providerImage: true,
      signal: controller.signal,
    });
    signal?.throwIfAborted();
    const image = await selectImage(session, routes);
    const identity = await image.anchor.bindProviderImage();
    if (
      identity.volume !== image.stat.dev ||
      identity.fileId !== image.stat.ino
    )
      throw refusal("changed");
    await checkDisjoint(session, image, roots);
    const directory = workspace
      ? await resolveRoute(session, parseAnchorPath(workspace.path))
      : null;
    if (workspace) {
      const { device, inode, mode } = workspace.identity;
      if (
        directory === null ||
        !directory.stat.isDirectory() ||
        String(directory.stat.dev) !== device ||
        String(directory.stat.ino) !== inode ||
        String(directory.stat.mode) !== mode
      )
        throw refusal("changed");
    }
    await session.verify();
    signal?.throwIfAborted();
    return issueBinding(
      session,
      image,
      identity,
      directory,
      resolveDirectory(),
    );
  } catch (cause) {
    if (session !== undefined) await closeSession(session, closing);
    else if (
      cause?.code === "ERR_WINDOWS_FILESYSTEM_ANCHOR" &&
      cause.reason === "retirement"
    )
      throw cause;
    signal?.throwIfAborted();
    if (cause?.code === "ERR_PROVIDER_EXECUTABLE_UNAVAILABLE") throw cause;
    throw refusal(anchorRefusal(cause));
  } finally {
    abort?.[Symbol.dispose]();
  }
}

export function createProviderExecutableResolver(
  openSession,
  { resolveWindowsDirectory: resolveDirectory = resolveWindowsDirectory } = {},
) {
  return (provider) => {
    if (provider !== "codex") throw refusal("unsupported");
    return Object.freeze({
      platform: "windows",
      bind: (options) => bind(options, openSession, resolveDirectory),
    });
  };
}

export const providerExecutableResolver = createProviderExecutableResolver(
  openWindowsFilesystem,
);
