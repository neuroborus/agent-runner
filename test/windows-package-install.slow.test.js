import assert from "node:assert/strict";
import {
  link,
  open,
  readdir,
  rename,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { basename, isAbsolute, join, posix, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";

import {
  bindWindowsCandidate,
  createWindowsPackageFixture,
  installWindowsCandidate,
  runNativeCommand,
} from "./support/windows-package-install.js";

const windowsX64 = process.platform === "win32" && process.arch === "x64";
const CHECKOUT = fileURLToPath(new URL("../", import.meta.url));
const MODULES = [
  "src/runtime/index.js",
  "src/platform/runtime-package/index.js",
  "test/support/windows/index.js",
].map((path) => pathToFileURL(join(CHECKOUT, path)).href);
const inside = (root, path) => {
  const child = relative(root, path);
  return (
    child !== "" &&
    child !== ".." &&
    !child.startsWith(`..${sep}`) &&
    !isAbsolute(child)
  );
};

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
  const result = await runNativeCommand(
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
    const binding = await bindWindowsCandidate(CHECKOUT);
    const fixture = await createWindowsPackageFixture(t);
    await fixture.custody(async () => {
      const installation = await installWindowsCandidate(fixture, binding);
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
    const binding = await bindWindowsCandidate(CHECKOUT);
    const fixture = await createWindowsPackageFixture(t);
    await fixture.custody(async () => {
      const installation = await installWindowsCandidate(fixture, binding);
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
