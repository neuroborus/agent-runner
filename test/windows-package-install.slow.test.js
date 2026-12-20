import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { realpathSync } from "node:fs";
import {
  link,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  readlink,
  rename,
  rm,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import {
  basename,
  delimiter,
  dirname,
  isAbsolute,
  join,
  posix,
  relative,
  sep,
} from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";

import { inspectCandidate } from "../scripts/publish-release.js";
import {
  assertSuccess,
  installExamples,
  npmEnvironment,
  startProcess,
} from "./support/package-install.js";

const windowsX64 = process.platform === "win32" && process.arch === "x64";
const CHECKOUT = fileURLToPath(new URL("../", import.meta.url));
// The shared 120 s timer starts termination; closure must follow within 15 s.
const SETTLEMENT = 135_000;
const MODULES = [
  "src/runtime/index.js",
  "src/platform/runtime-package/index.js",
  "test/support/windows/index.js",
].map((path) => pathToFileURL(join(CHECKOUT, path)).href);
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const integrity = (bytes) =>
  "sha512-" + createHash("sha512").update(bytes).digest("base64");
const inside = (root, path) => {
  const child = relative(root, path);
  return (
    child !== "" &&
    child !== ".." &&
    !child.startsWith(`..${sep}`) &&
    !isAbsolute(child)
  );
};

// Bounds settlement beyond the shared termination deadline. An unsettled
// child is released, never awaited, and the caller's failure retains custody.
// `onOutput` receives the raw output before any success assertion.
async function nativeCommand(command, args, options, onOutput) {
  const running = startProcess(command, args, options);
  running.child.stdin.end();
  let timer;
  const result = await Promise.race([
    running.closed,
    new Promise((resolve) => {
      timer = setTimeout(resolve, SETTLEMENT, null);
    }),
  ]);
  clearTimeout(timer);
  if (result === null) {
    onOutput?.(running.output());
    const { child } = running;
    child.unref();
    for (const stream of [child.stdin, child.stdout, child.stderr])
      stream?.destroy();
    assert.fail(`${basename(command)} did not settle within its bound.`);
  }
  onOutput?.(result);
  // A recorded timeout or output-bound failure stays a failure even when the
  // child later exits zero.
  assertSuccess(result);
  return result;
}

// Reads reviewed LF blobs from the checkout with the operator's own Git and
// environment, so checkout line-ending conversion cannot affect the binding.
async function bindCandidate() {
  const receipt = process.env.AGENT_RUNNER_RELEASE_CANDIDATE;
  assert.ok(
    receipt,
    "AGENT_RUNNER_RELEASE_CANDIDATE must name the candidate receipt.",
  );
  const git = async (...args) =>
    (await nativeCommand("git", args, { cwd: CHECKOUT })).stdout;
  const head = (await git("rev-parse", "--verify", "HEAD")).trim();
  const candidate = await inspectCandidate(receipt, { commit: head });
  assert.equal(
    sha256(await git("cat-file", "blob", "HEAD:package-lock.json")),
    candidate.manifest.lockSha256,
  );
  const document = await git(
    "cat-file",
    "blob",
    "HEAD:docs/user/candidates.md",
  );
  return { candidate, document };
}

const firstLine = (error) => String(error?.message ?? error).split("\n")[0];

async function createFixture(t) {
  const root = await mkdtemp(
    join(realpathSync.native(tmpdir()), "agent-runner-windows-package-"),
  );
  let identity = null;
  const paths = Object.fromEntries(
    ["prefix", "work", "profile", "holding"].map((name) => [
      name,
      join(root, name),
    ]),
  );
  const fixture = {
    root,
    paths,
    retained: null,
    junction: null,
    retain(reason) {
      fixture.retained ??= reason;
    },
    // Any failure retains the fixture: no rollback or removal runs without
    // the self-retirement evidence of every completed probe.
    async custody(action) {
      try {
        return await action();
      } catch (error) {
        fixture.retain(firstLine(error));
        throw error;
      }
    },
  };
  t.after(async () => {
    const retained = (reason) =>
      t.diagnostic(`cleanup: retained ${root} (${reason})`);
    if (fixture.retained !== null) return retained(fixture.retained);
    try {
      const current = await lstat(root, { bigint: true });
      assert.ok(
        current.isDirectory() &&
          current.dev === identity.dev &&
          current.ino === identity.ino &&
          current.birthtimeNs === identity.birthtimeNs,
        "The fixture root identity changed before removal.",
      );
      if (fixture.junction !== null) {
        const { path, target } = fixture.junction;
        const metadata = await lstat(path);
        const linked = metadata.isSymbolicLink()
          ? (await readlink(path)).replace(/^\\\\\?\\/u, "")
          : null;
        assert.equal(
          linked,
          target,
          "The fixture junction changed before removal.",
        );
        await unlink(path);
      }
      await rm(root, { recursive: true });
    } catch (error) {
      retained(firstLine(error));
      throw error;
    }
    t.diagnostic("cleanup: removed");
  });
  await fixture.custody(async () => {
    identity = await lstat(root, { bigint: true });
    for (const path of Object.values(paths)) await mkdir(path);
  });
  return fixture;
}

// Installs the verified bytes offline into the fixture prefix with only
// fixture-local profile, temporary and npm configuration.
async function installCandidate(fixture, { candidate, document }) {
  const { root, paths } = fixture;
  const profile = Object.fromEntries(
    ["home", "roaming", "local", "temp"].map((name) => [
      name,
      join(paths.profile, name),
    ]),
  );
  for (const path of Object.values(profile)) await mkdir(path);
  const npm = await npmEnvironment(root, join(profile.local, "npm-cache"));
  const node = realpathSync.native(process.execPath);
  const systemRoot = process.env.SystemRoot;
  assert.ok(systemRoot && isAbsolute(systemRoot), "SystemRoot is required.");
  const env = {
    USERPROFILE: profile.home,
    APPDATA: profile.roaming,
    LOCALAPPDATA: profile.local,
    TEMP: profile.temp,
    TMP: profile.temp,
    ...npm,
    PATH: [dirname(node), join(systemRoot, "System32")].join(delimiter),
    SystemRoot: systemRoot,
  };
  const npmCli = join(
    dirname(node),
    "node_modules",
    "npm",
    "bin",
    "npm-cli.js",
  );
  assert.ok(
    (await lstat(npmCli).catch(() => null))?.isFile(),
    "The npm CLI prerequisite must be a regular file.",
  );
  const tarball = join(root, "candidate.tgz");
  await writeFile(tarball, candidate.tarballBytes, { flag: "wx" });
  assert.equal(integrity(await readFile(tarball)), candidate.integrity);
  const { install } = installExamples(document, paths.prefix, tarball);
  await nativeCommand(node, [npmCli, ...install.slice(1)], {
    cwd: paths.work,
    env,
  });
  assert.equal(integrity(await readFile(tarball)), candidate.integrity);
  const installed = join(
    paths.prefix,
    "node_modules",
    ...candidate.manifest.name.split("/"),
  );
  assert.equal(realpathSync.native(installed), installed);
  return { node, env, installed };
}

const PROBE = `
import { spawn } from "node:child_process";
import { isAbsolute, relative, sep } from "node:path";
const [runtimeHref, facadeHref, supportHref, root, fixture] = process.argv.slice(1);
const { inspectInstalledRuntimePackage, resolveRuntimeRoot } = await import(runtimeHref);
const { captureRuntimePackage } = await import(facadeHref);
const { observeNativeHost, within } = await import(supportHref);
const local = process.env.LOCALAPPDATA;
const child = typeof local === "string" ? relative(fixture, local) : "";
if (child === "" || child === ".." || child.startsWith(".." + sep) || isAbsolute(child))
  throw new Error("LOCALAPPDATA must lie inside the fixture.");
if (typeof captureRuntimePackage !== "function")
  throw new Error("The Windows runtime package capture is unavailable.");
const record = {
  outcome: null, payloadId: null, name: null, version: null,
  runtimeRoot: resolveRuntimeRoot(), reason: null, path: null,
  retirementVerified: null, spawned: 0, selfRetired: 0, terminated: 0,
  intervened: 0, elapsedMs: null, verifyMs: null, continuations: 0,
};
const hosts = [];
let verifyStarted = null;
const started = performance.now();
const signal = AbortSignal.timeout(90_000);
let unexpected = null;
try {
  const result = await inspectInstalledRuntimePackage(root, {
    signal,
    capturePackage: (rootPath, options) =>
      captureRuntimePackage(rootPath, {
        ...options,
        spawn: (...args) => {
          const child = spawn(...args);
          // Any termination attempt, by the verifier or this probe, disqualifies
          // self-retirement even when retirement is later verified.
          const host = { killed: 0, exit: null };
          const kill = child.kill.bind(child);
          child.kill = (...signals) => {
            host.killed += 1;
            return kill(...signals);
          };
          child.once("close", (code, signal) => {
            host.exit = { code, signal };
          });
          // Times verification from its first request to the next request of
          // another type and counts its continuations.
          const write = child.stdin.write.bind(child.stdin);
          child.stdin.write = (chunk, ...rest) => {
            const text = String(chunk);
            if (text.startsWith("{")) {
              const { type } = JSON.parse(text);
              const now = performance.now();
              if (type === "verify") verifyStarted = now;
              else if (type === "verify-next") record.continuations += 1;
              else if (verifyStarted !== null && record.verifyMs === null)
                record.verifyMs = now - verifyStarted;
            }
            return write(chunk, ...rest);
          };
          hosts.push(Object.assign(host, observeNativeHost(child)));
          return child;
        },
      }),
  });
  Object.assign(record, {
    outcome: "verified", payloadId: result.payloadId, name: result.manifest.name,
    version: result.manifest.version, retirementVerified: result.retirementVerified,
  });
} catch (error) {
  if (signal.aborted && Object.is(error, signal.reason)) record.outcome = "cancelled";
  else if (error?.code === "ERR_RUNTIME_PAYLOAD" && Object.hasOwn(error, "reason"))
    Object.assign(record, {
      outcome: "refused", reason: error.reason, path: error.path,
      retirementVerified: error.retirementVerified,
    });
  else unexpected = error;
}
// A host self-retires only with a clean, unsignalled exit within 10 s and no
// termination attempt. Only a host still running is terminated here, and that
// intervention is reported.
record.spawned = hosts.length;
const waits = await Promise.allSettled(
  hosts.map((host) => within(host.closed, 10_000, "Native host did not retire.")),
);
record.elapsedMs = performance.now() - started;
// A failed cleanup still reports the record and never displaces an earlier
// inspection error; its own failure goes to stderr.
let cleanupFailure = null;
for (const [index, wait] of waits.entries()) {
  const host = hosts[index];
  if (wait.status === "rejected") {
    record.intervened += 1;
    try {
      await host.ensureClosed();
    } catch (error) {
      cleanupFailure ??= error;
    }
  } else if (host.killed === 0 && host.exit?.code === 0 && host.exit.signal === null)
    record.selfRetired += 1;
  if (host.killed > 0) record.terminated += 1;
}
process.stdout.write(JSON.stringify(record));
if (cleanupFailure !== null)
  process.stderr.write(String(cleanupFailure?.stack ?? cleanupFailure) + String.fromCharCode(10));
if (unexpected !== null) throw unexpected;
if (cleanupFailure !== null) throw cleanupFailure;
`;

// Rewrites one byte in place and closes the handle before any probe opens it.
async function writeFirstByte(path, replace) {
  const handle = await open(path, "r+");
  try {
    const { buffer } = await handle.read(Buffer.alloc(1), 0, 1, 0);
    await handle.write(Buffer.of(replace(buffer[0])), 0, 1, 0);
    return buffer[0];
  } finally {
    await handle.close();
  }
}

const SELF_RETIRED = {
  spawned: 1,
  selfRetired: 1,
  terminated: 0,
  intervened: 0,
  retirementVerified: true,
};
const UNVERIFIED = { payloadId: null, name: null, version: null };

// A session-backed record counts only with one self-retired host and verified
// retirement; the root path refusal must spawn nothing. Every probe settles
// within the 90 s inspection budget, measured through host retirement.
async function verify(t, fixture, installation, label, root, expected) {
  const result = await nativeCommand(
    installation.node,
    ["--input-type=module", "--eval", PROBE, ...MODULES, root, fixture.root],
    { cwd: fixture.paths.work, env: installation.env },
    ({ stdout, stderr }) =>
      t.diagnostic(`${label}: ${JSON.stringify({ stdout, stderr })}`),
  );
  const { runtimeRoot, elapsedMs, verifyMs, continuations, ...record } =
    JSON.parse(result.stdout);
  assert.ok(inside(fixture.root, runtimeRoot), runtimeRoot);
  assert.ok(Number.isFinite(elapsedMs) && elapsedMs <= 90_000, label);
  if (record.outcome === "verified") {
    assert.ok(Number.isSafeInteger(continuations) && continuations > 0, label);
    assert.ok(
      Number.isFinite(verifyMs) && verifyMs > 0 && verifyMs < elapsedMs,
      label,
    );
  }
  assert.deepEqual(record, expected);
}

const verified = (candidate) => ({
  outcome: "verified",
  payloadId: candidate.manifestSha256,
  name: candidate.name,
  version: candidate.version,
  reason: null,
  path: null,
  ...SELF_RETIRED,
});
const refused = (reason, path) => ({
  outcome: "refused",
  ...UNVERIFIED,
  reason,
  path,
  ...SELF_RETIRED,
});

test(
  "a Windows offline-installed candidate verifies through held anchors",
  { skip: !windowsX64 },
  async (t) => {
    const binding = await bindCandidate();
    const fixture = await createFixture(t);
    await fixture.custody(async () => {
      const installation = await installCandidate(fixture, binding);
      await verify(
        t,
        fixture,
        installation,
        "installed",
        installation.installed,
        verified(binding.candidate),
      );
      const entries = await readdir(fixture.paths.profile, { recursive: true });
      assert.equal(
        entries.some(
          (entry) => basename(entry).toLowerCase() === "agent-runner",
        ),
        false,
      );
    });
  },
);

test(
  "a changed Windows runtime package is refused with attribution",
  { skip: !windowsX64 },
  async (t) => {
    const binding = await bindCandidate();
    const fixture = await createFixture(t);
    await fixture.custody(async () => {
      const installation = await installCandidate(fixture, binding);
      const { installed } = installation;
      const { holding } = fixture.paths;
      const declared = binding.candidate.manifest.files.find(
        ({ path, size }) => path.includes("/") && size > 0,
      );
      assert.ok(declared, "A nested non-empty declared file is required.");
      const directory = posix.dirname(declared.path);
      const native = (path) => join(installed, ...path.split("/"));
      const file = native(declared.path);
      const parent = native(directory);
      // Rollback runs only after the probe proved self-retirement.
      const expect = (label, reason, path) =>
        verify(
          t,
          fixture,
          installation,
          label,
          installed,
          refused(reason, path),
        );

      const original = await writeFirstByte(file, (byte) => byte ^ 0x01);
      await expect("same-size byte flip", "content", declared.path);
      await writeFirstByte(file, () => original);

      const extra = join(parent, "undeclared-fixture.txt");
      await writeFile(extra, "undeclared\n", { flag: "wx" });
      await expect("extra file", "undeclared", directory);
      await unlink(extra);

      const stream = `${file}:fixture`;
      await writeFile(stream, "stream\n", { flag: "wx" });
      await expect("alternate data stream", "streams", declared.path);
      await unlink(stream);

      const hardLink = join(holding, "hard-link");
      await link(file, hardLink);
      await expect("hard link", "links", declared.path);
      await unlink(hardLink);

      const moved = join(holding, "directory");
      await rename(parent, moved);
      await symlink(moved, parent, "junction");
      fixture.junction = { path: parent, target: moved };
      await expect("directory junction", "reparse-point", directory);
      await unlink(parent);
      fixture.junction = null;
      await rename(moved, parent);

      const away = join(holding, "file");
      await rename(file, away);
      await expect("missing file", "missing", declared.path);
      await rename(away, file);

      await verify(
        t,
        fixture,
        installation,
        "namespaced root",
        `\\\\?\\${installed}`,
        {
          outcome: "refused",
          ...UNVERIFIED,
          reason: "path",
          path: null,
          spawned: 0,
          selfRetired: 0,
          terminated: 0,
          intervened: 0,
          retirementVerified: null,
        },
      );

      await verify(
        t,
        fixture,
        installation,
        "restored",
        installed,
        verified(binding.candidate),
      );
    });
  },
);
