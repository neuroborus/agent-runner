import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { realpathSync } from "node:fs";
import {
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readlink,
  rm,
  unlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, delimiter, dirname, isAbsolute, join } from "node:path";

import { inspectCandidate } from "../../scripts/publish-release.js";
import {
  assertSuccess,
  installExamples,
  npmEnvironment,
  startProcess,
} from "./package-install.js";

// The shared 120 s timer starts termination; closure must follow within 15 s.
const SETTLEMENT = 135_000;
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const integrity = (bytes) =>
  "sha512-" + createHash("sha512").update(bytes).digest("base64");

// Bounds settlement beyond the shared termination deadline. An unsettled
// child is released, never awaited, and the caller's failure retains custody.
// `onOutput` receives the raw output before any success assertion.
export async function runNativeCommand(command, args, options, onOutput) {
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
export async function bindWindowsCandidate(checkout) {
  const receipt = process.env.AGENT_RUNNER_RELEASE_CANDIDATE;
  assert.ok(
    receipt,
    "AGENT_RUNNER_RELEASE_CANDIDATE must name the candidate receipt.",
  );
  const git = async (...args) =>
    (await runNativeCommand("git", args, { cwd: checkout })).stdout;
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

export async function createWindowsPackageFixture(t, { remove } = {}) {
  const root = await mkdtemp(
    join(realpathSync.native(tmpdir()), "agent-runner-windows-package-"),
  );
  let identity = null;
  let inFlight = 0;
  let closing = false;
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
      assert.ok(!closing, "Fixture cleanup has started.");
      t.signal.throwIfAborted();
      inFlight++;
      try {
        return await action();
      } catch (error) {
        fixture.retain(firstLine(error));
        throw error;
      } finally {
        inFlight--;
      }
    },
  };
  t.after(async () => {
    closing = true;
    const retained = (reason) =>
      t.diagnostic(`cleanup: retained ${root} (${reason})`);
    if (inFlight !== 0 || t.signal.aborted)
      fixture.retain("fixture custody did not settle before teardown");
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
      if (remove !== undefined) {
        assert.equal(fixture.junction, null);
        await remove(root);
      } else {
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
      }
      await assert.rejects(lstat(root), { code: "ENOENT" });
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
export async function installWindowsCandidate(
  fixture,
  { candidate, document },
) {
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
  await runNativeCommand(node, [npmCli, ...install.slice(1)], {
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
