import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { utimesSync, writeFileSync } from "node:fs";
import filesystem, {
  copyFile,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { promisify } from "node:util";
import test from "node:test";

import {
  assertGitSnapshot,
  createGitService,
  GitSafetyError,
  normalizeReadOnlySnapshotChanges,
} from "../../src/git/index.js";
import {
  WindowsGitQueryError,
  withWindowsGitBindings,
} from "../../src/git/windows-bindings.js";
import {
  withStockSealFixture,
  withStockSourceDriftFixture,
} from "../../src/platform/windows/query-stock-seal-fixture.js";
import {
  STOCK_DLL_NAME,
  STOCK_DLL_NAMES,
} from "../../src/platform/windows/query-stock-directory.js";
import { createFixtureGitBinary } from "../support/git.js";
import { grantRestrictedPackageRead } from "../support/windows/index.js";
import {
  queryFixtureMustBeRetained,
  withWindowsQueryFixture,
} from "../support/windows/query-fixture.js";
import {
  createWindowsGitFixture,
  initWindowsUnborn,
  windowsX64,
} from "./windows-fixture.js";

const executeFile = promisify(execFile);

function isGitError(code) {
  return (error) => error instanceof GitSafetyError && error.code === code;
}

function readOnlyChangesAre(service, expected) {
  return (error) => {
    assert.ok(isGitError("ERR_READ_ONLY_REPOSITORY_CHANGED")(error));
    assert.deepEqual(service.readOnlyChanges(error), expected);
    return true;
  };
}

async function runGit(repositoryPath, env, ...argumentsList) {
  return executeFile("git", ["-C", repositoryPath, ...argumentsList], {
    env,
    encoding: "utf8",
  });
}

async function createFixture(t, { identity = true } = {}) {
  const workspace = await mkdtemp(join(tmpdir(), "agent-runner-git-"));
  const repositoryPath = join(workspace, "repository");
  const configHome = join(workspace, "config");
  await mkdir(repositoryPath);
  await mkdir(configHome);
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: join(configHome, "global.gitconfig"),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_OPTIONAL_LOCKS: "0",
    GIT_TERMINAL_PROMPT: "0",
    HOME: workspace,
    LC_ALL: "C",
    XDG_CONFIG_HOME: configHome,
  };
  for (const name of [
    "EMAIL",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_NAME",
    "GIT_CEILING_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_COMMITTER_EMAIL",
    "GIT_COMMITTER_NAME",
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_DIR",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_SHALLOW_FILE",
    "GIT_WORK_TREE",
  ]) {
    delete env[name];
  }
  await runGit(repositoryPath, env, "init", "-q", "-b", "main");
  if (identity) {
    await runGit(repositoryPath, env, "config", "user.name", "Fixture User");
    await runGit(
      repositoryPath,
      env,
      "config",
      "user.email",
      "fixture@example.com",
    );
  }
  await writeFile(join(repositoryPath, ".gitignore"), "ignored.txt\n");
  await writeFile(join(repositoryPath, "tracked.txt"), "initial\n");
  await runGit(repositoryPath, env, "add", ".gitignore", "tracked.txt");
  await runGit(
    repositoryPath,
    env,
    "-c",
    "user.name=Fixture User",
    "-c",
    "user.email=fixture@example.com",
    "commit",
    "-qm",
    "initial",
  );
  t.after(() => rm(workspace, { force: true, recursive: true }));
  const gitBinary = await createFixtureGitBinary(workspace);
  return {
    env,
    gitBinary,
    repositoryPath,
    service: createGitService({ env, gitBinary }),
    workspace,
  };
}

test("Windows Git refuses unadmitted operations before dispatch", async () => {
  const gitModule = new URL("../../src/git/index.js", import.meta.url);
  await executeFile(process.execPath, [
    "--input-type=module",
    "--eval",
    `import assert from "node:assert/strict";
    Object.defineProperty(process, "platform", { value: "win32" });
    const { createGitService, GitSafetyError } = await import(process.argv[1]);
    const service = createGitService({
      authorizationIdFactory() { assert.fail("Unexpected authorization"); },
    });
    const admitted = new Set(["resolveProject", "worktreeFingerprint", "inspectHead", "readOnlyChanges"]);
    const poison = new Proxy({}, {
      get() { assert.fail("Unexpected access to operation inputs"); }
    });
    for (const method of Object.keys(service).filter((name) => !admitted.has(name))) {
      await assert.rejects(service[method](poison), (error) =>
        error instanceof GitSafetyError && error.code === "ERR_GIT_UNAVAILABLE"
      );
    }`,
    gitModule.href,
  ]);
});

test(
  "Windows Git binds linked worktree routing before discovery",
  { skip: !windowsX64 },
  async (t) => {
    const { env, root, repositoryPath, git, observe, service } =
      await createWindowsGitFixture(t);
    const linked = join(root, "linked");
    await git("-C", repositoryPath, "worktree", "add", "-qb", "linked", linked);
    const expected = await git("-C", linked, "rev-parse", "HEAD");
    const child = join(linked, "child");
    await mkdir(child);
    const gitDir = join(repositoryPath, ".git", "worktrees", "linked");
    await writeFile(join(gitDir, "commondir"), "../..\n");
    await writeFile(join(gitDir, "gitdir"), "../../../../linked/.git\n");
    const marker = join(linked, ".git");
    await rm(marker);
    await writeFile(marker, "gitdir: ../repository/.git/worktrees/linked\n", {
      flag: "wx",
    });
    assert.equal(await observe(() => service.resolveProject(child)), linked);
    for (const override of [
      { GIT_CONFIG_GLOBAL: "~/global.gitconfig" },
      { GIT_CONFIG_NOSYSTEM: "0", GIT_CONFIG_SYSTEM: "~/global.gitconfig" },
    ]) {
      const overridden = createGitService({ env: { ...env, ...override } });
      await assert.rejects(
        observe(() => overridden.resolveProject(child)),
        {
          code: "ERR_UNSUPPORTED_GIT_CONFIGURATION",
          message: "A Git configuration route requires a drive-rooted path.",
        },
      );
    }
    const fingerprint = await observe(() =>
      service.worktreeFingerprint(linked),
    );
    assert.match(fingerprint, /^[a-f0-9]{64}$/u);
    assert.deepEqual(
      await observe(() => service.inspectHead({ projectPath: linked })),
      {
        head: expected,
        subject: "Initial subject",
      },
    );
    const common = join(repositoryPath, ".git");
    const include = join(common, "worktree-routing.conf");
    await writeFile(include, "[core]\n\tworktree = ../../../../linked\n");
    await git(
      "-C",
      repositoryPath,
      "config",
      "--local",
      "include.path",
      "worktree-routing.conf",
    );
    assert.equal(
      await observe(() => service.worktreeFingerprint(linked)),
      fingerprint,
    );
    await writeFile(include, "[core]\n\tworktree = ../../../../repository\n");
    await assert.rejects(
      observe(() => service.resolveProject(child)),
      /effective Git worktree could not be proved/u,
    );
    await mkdir(join(gitDir, "~", "linked"), { recursive: true });
    await writeFile(include, "[core]\n\tworktree = ~/linked\n");
    await assert.rejects(
      observe(() => service.resolveProject(child)),
      /effective Git worktree could not be proved/u,
    );
  },
);

async function packWindowsHead(fixture) {
  const { git, repositoryPath } = fixture;
  const head = await git("-C", repositoryPath, "rev-parse", "HEAD");
  await git("-C", repositoryPath, "repack", "-ad");
  await git("-C", repositoryPath, "prune-packed");
  const controls = join(repositoryPath, ".git");
  const pack = join(controls, "objects", "pack");
  await assert.rejects(
    stat(join(controls, "objects", head.slice(0, 2), head.slice(2))),
    { code: "ENOENT" },
  );
  const names = await readdir(pack);
  assert.equal(names.filter((name) => name.endsWith(".pack")).length, 1);
  assert.equal(names.filter((name) => name.endsWith(".idx")).length, 1);
  return { head, controls, pack, names };
}

async function assertPackedWindowsHead(
  fixture,
  service,
  projectPath,
  packed,
  t,
) {
  const { head, controls, pack, names } = packed;
  const { observe, repositoryPath } = fixture;
  const packName = names.find((name) => name.endsWith(".pack"));
  const packStem = packName.replace(/\.pack$/u, "");
  const indexName = `${packStem}.idx`;
  const reverseIndexName = `${packStem}.rev`;
  assert.ok(names.includes(indexName));
  const controlPaths = [
    join(controls, "index"),
    join(controls, "HEAD"),
    join(controls, "refs", "heads", "main"),
    join(controls, "config"),
  ];
  const paths = [...controlPaths, ...names.map((name) => join(pack, name))];
  const readInputs = () => Promise.all(paths.map((path) => readFile(path)));
  const before = await readInputs();
  const launches = [];
  const receipts = [];
  const taskBindings = [];
  assert.deepEqual(
    await observe(
      () =>
        service.inspectHead({
          projectPath,
          taskPath: fixture.root,
          signal: t.signal,
          onQueryReceipt: (receipt) => receipts.push(receipt),
        }),
      (request) => {
        if (request.file) launches.push(request);
        if (request.taskBinding) taskBindings.push(request.taskBinding);
      },
    ),
    { head, subject: "Initial subject" },
  );
  assert.equal(launches.length, 1);
  assert.equal(receipts.length, 1);
  assert.equal(taskBindings.length, 1);
  assert.equal(taskBindings[0].path, fixture.root);
  const [receipt] = receipts;
  t.diagnostic(JSON.stringify(receipt));
  assert.equal(receipt.profileRetired, true);
  assert.equal(receipt.primary.policy.mode, "lpac");
  assert.equal(receipt.primary.policy.capability, "registryRead");
  assert.match(
    receipt.primary.policy.optOutProof,
    /^(?:token-information|synthetic-access)$/u,
  );
  assert.match(receipt.primary.generation.startTicks, /^[1-9][0-9]*$/u);
  assert.equal(receipt.primary.activeProcesses, 0);
  assert.equal(receipt.primary.totalProcesses, 1);
  assert.equal(receipt.primary.exitCode, 0);
  const [request] = launches;
  assert.match(request.file, /\\distribution\\ucrt64\\bin\\git\.exe$/iu);
  assert.ok(request.restriction.profile.sid.startsWith("S-1-15-2-"));
  assert.equal(request.restriction.control, false);
  assert.equal(
    receipt.primary.policy.packageSid,
    request.restriction.profile.sid,
  );
  const { stockDirectory } = request.restriction;
  assert.match(stockDirectory.path, /\\ucrt64\\bin$/iu);
  assert.equal(request.restriction.shared.includes(stockDirectory.path), false);
  const rights = receipt.primary.stockDirectoryRights;
  assert.equal(rights.volume, stockDirectory.volume);
  assert.equal(rights.fileId, stockDirectory.fileId);
  assert.equal(rights.generation.pid, receipt.primary.generation.pid);
  assert.equal(
    rights.generation.creationTime,
    receipt.primary.generation.startTicks,
  );
  assert.equal(rights.listGrant, "verified-list-grant");
  assert.deepEqual(
    rights.denied,
    [0x2, 0x4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x80000],
  );
  const { liveInputs } = request.restriction;
  for (const path of [
    ...controlPaths,
    fixture.env.GIT_CONFIG_GLOBAL,
    join(pack, indexName),
    join(pack, packName),
  ])
    assert.ok(liveInputs.includes(path), `Missing live input ${path}`);
  if (names.includes(reverseIndexName))
    assert.equal(liveInputs.includes(join(pack, reverseIndexName)), false);
  for (const name of ["HOME", "USERPROFILE", "XDG_CONFIG_HOME"])
    assert.ok(request.env.includes(`${name}=${request.cwd}`));
  assert.ok(
    request.env.includes(`GIT_CONFIG_GLOBAL=${join(request.cwd, "global")}`),
  );
  assert.ok(
    request.env.includes(`APPDATA=${request.restriction.profile.roaming}`),
  );
  assert.ok(
    request.env.includes(`LOCALAPPDATA=${request.restriction.profile.local}`),
  );
  assert.ok(relative(repositoryPath, request.cwd).startsWith(".."));
  assert.ok(request.env.includes("GIT_CONFIG_NOSYSTEM=1"));
  assert.ok(request.env.includes("GIT_OPTIONAL_LOCKS=0"));
  assert.ok(request.env.includes("GIT_NO_LAZY_FETCH=1"));
  assert.ok(request.env.includes("GIT_ALLOW_PROTOCOL="));
  assert.ok(request.env.includes(`GIT_DIR=${join(request.cwd, "git")}`));
  assert.equal(
    request.env.some((value) =>
      /^(?:GIT_INDEX_FILE|GIT_ALTERNATE_OBJECT_DIRECTORIES|GIT_SSH|EMAIL)=/iu.test(
        value,
      ),
    ),
    false,
  );
  await assert.rejects(stat(request.cwd), { code: "ENOENT" });
  assert.deepEqual(await readInputs(), before);
  assert.deepEqual(await readdir(pack), names);
}

function rethrowPackedHeadFailure(t, error) {
  try {
    if (error instanceof WindowsGitQueryError && error.closeDiagnostic)
      t.diagnostic(error.closeDiagnostic);
    const cause = error.cause;
    if (
      error.code === "ERR_GIT_UNAVAILABLE" &&
      typeof cause?.code === "string" &&
      cause.code.startsWith("ERR_WINDOWS_")
    )
      t.diagnostic(JSON.stringify(cause));
  } finally {
    throw error;
  }
}

test("Windows Git keeps a sealed query refusal when held inputs fail to close", async () => {
  const native = Object.assign(new Error("Synthetic native failure."), {
    code: "ERR_WINDOWS_QUERY_NATIVE_EXIT",
    nativeStatus: 0xc0000022,
    custody: {
      resume: "resumed",
      activeProcesses: 0,
      totalProcesses: 1,
      exitedBeforeStop: true,
    },
    verificationDiagnostic: "Windows query input verification failed.",
  });
  const closeFailure = new Error("Synthetic private close detail.");
  const openSession = async () => ({
    close: async () => {
      throw closeFailure;
    },
  });
  await assert.rejects(
    withWindowsGitBindings(
      async () => {
        throw new WindowsGitQueryError(native);
      },
      undefined,
      openSession,
    ),
    (error) => {
      assert.equal(error.code, "ERR_GIT_UNAVAILABLE");
      assert.equal(error.cause, native);
      assert.equal(
        error.closeDiagnostic,
        "Windows Git input session closure failed.",
      );
      assert.equal(JSON.stringify(error).includes(closeFailure.message), false);
      const diagnostics = [];
      assert.throws(
        () =>
          rethrowPackedHeadFailure(
            { diagnostic: (message) => diagnostics.push(message) },
            error,
          ),
        (rethrow) => rethrow === error,
      );
      assert.deepEqual(diagnostics, [
        "Windows Git input session closure failed.",
        JSON.stringify(native),
      ]);
      assert.equal(
        diagnostics.some((message) => message.includes(closeFailure.message)),
        false,
      );
      return true;
    },
  );
  await assert.rejects(
    withWindowsGitBindings(
      async () => {
        throw new WindowsGitQueryError(
          new DOMException("Synthetic deadline.", "TimeoutError"),
        );
      },
      undefined,
      openSession,
    ),
    (error) => {
      assert.equal(error.cause.code, 23);
      const diagnostics = [];
      assert.throws(
        () =>
          rethrowPackedHeadFailure(
            { diagnostic: (message) => diagnostics.push(message) },
            error,
          ),
        (rethrow) => rethrow === error,
      );
      assert.deepEqual(diagnostics, [
        "Windows Git input session closure failed.",
      ]);
      return true;
    },
  );
  await assert.rejects(
    withWindowsGitBindings(async () => "subject", undefined, openSession),
    (error) => error === closeFailure,
  );
  for (const nativeUnsettled of [true, false]) {
    const controller = new AbortController();
    const uncertain = new WindowsGitQueryError(
      Object.assign(native, {
        queryCleanupUnproven: nativeUnsettled,
      }),
    );
    await assert.rejects(
      withWindowsGitBindings(
        async () => {
          controller.abort();
          throw uncertain;
        },
        controller.signal,
        nativeUnsettled ? async () => ({ close: async () => {} }) : openSession,
      ),
      (error) => error === uncertain && queryFixtureMustBeRetained(error),
    );
  }
  const controller = new AbortController();
  const projectionFailure = Object.assign(
    new Error("Projection close failed."),
    { code: "ERR_WINDOWS_FILESYSTEM_ANCHOR", queryCleanupUnproven: true },
  );
  await assert.rejects(
    withWindowsGitBindings(
      async () => {
        controller.abort();
        throw projectionFailure;
      },
      controller.signal,
      openSession,
    ),
    (error) =>
      error instanceof WindowsGitQueryError &&
      error.cause === projectionFailure &&
      queryFixtureMustBeRetained(error),
  );
});

test(
  "Windows Git reads a packed HEAD from sealed inputs",
  { skip: !windowsX64, timeout: 720_000 },
  withWindowsQueryFixture(async (t) => {
    const fixture = await createWindowsGitFixture(t);
    const packed = await packWindowsHead(fixture);
    await assertPackedWindowsHead(
      fixture,
      createGitService({ env: fixture.env, gitBinary: fixture.gitBinary }),
      fixture.repositoryPath,
      packed,
      t,
    ).catch((error) => rethrowPackedHeadFailure(t, error));
  }),
);

test(
  "Windows Git verifies continuity of the projected stock DLL",
  { skip: !windowsX64, timeout: 900_000 },
  withWindowsQueryFixture(async (t) => {
    const fixture = await createWindowsGitFixture(t);
    const { head } = await packWindowsHead(fixture);
    const service = createGitService({
      env: fixture.env,
      gitBinary: fixture.gitBinary,
    });
    const output = new Map();
    let stockDirectory;
    const inspect = () =>
      fixture
        .observe(
          () =>
            service.inspectHead({
              projectPath: fixture.repositoryPath,
              taskPath: fixture.root,
              signal: t.signal,
              onQueryReceipt: (receipt) => output.set("policy", receipt),
            }),
          ({ restriction }) => {
            if (restriction?.stockDirectory !== undefined)
              stockDirectory = restriction.stockDirectory.path;
          },
        )
        .catch((error) => {
          const cause = error.cause ?? error;
          t.diagnostic(
            JSON.stringify({
              code: error.code,
              stage: cause.stage,
              nativeStatus: cause.nativeStatus,
              reason: cause.reason,
              stockSealFailure: cause.stockSealFailure,
            }),
          );
          throw error;
        });

    await assert.rejects(
      withStockSealFixture("reparse", undefined, inspect),
      (error) => {
        assert.equal(error.code, "ERR_GIT_UNAVAILABLE");
        assert.equal(error.cause?.stage, "query-stock-seal-route-attributes");
        assert.equal(error.cause?.nativeStatus, 0);
        assert.equal(error.cause?.profileRetired, true);
        assert.equal(queryFixtureMustBeRetained(error), false);
        return true;
      },
    );

    for (const [mode, code, stage] of [
      ["security", "ERR_GIT_UNAVAILABLE", "query-stock-seal-security"],
      ["content", "ERR_GIT_SNAPSHOT_RACE", "query-projection-digest"],
    ]) {
      await assert.rejects(
        withStockSealFixture(mode, undefined, inspect),
        (error) => {
          assert.equal(error.code, code);
          assert.equal(error.cause?.stage, stage);
          assert.equal(error.cause?.profileRetired, true);
          assert.equal(queryFixtureMustBeRetained(error), false);
          return true;
        },
      );
    }

    assert.deepEqual(
      await withStockSealFixture(
        "sample",
        (phase, value) => output.set(phase, value),
        inspect,
      ),
      { head, subject: "Initial subject" },
    );
    assert.equal(output.get("fenced"), true);
    const { stdout, stderr, exitCode, retirement } = output.get("job");
    assert.equal(exitCode, 0);
    assert.equal(stderr.length, 0);
    assert.equal(retirement.resume, "resumed");
    assert.equal(retirement.totalProcesses, 1);
    assert.equal(retirement.activeProcesses, 0);
    assert.equal(retirement.members.length, 1);
    assert.equal(retirement.members[0].exitedBeforeStop, true);
    const boundary = stdout.indexOf(0x0a);
    assert.ok(boundary > 0 && stdout.at(-1) === 0x0a);
    const bytes = stdout.subarray(boundary + 1, -1);
    assert.equal(
      stdout.subarray(0, boundary).toString(),
      `${head} commit ${bytes.length}`,
    );
    assert.equal(
      createHash("sha1")
        .update(`commit ${bytes.length}\0`)
        .update(bytes)
        .digest("hex"),
      head,
    );
    assert.equal(
      bytes.toString().split("\n\n", 2)[1]?.split("\n", 1)[0],
      "Initial subject",
    );

    const receipt = output.get("policy");
    assert.equal(receipt.profileRetired, true);
    const images = output.get("images");
    assert.deepEqual([...images.keys()].sort(), [...STOCK_DLL_NAMES].sort());
    assert.equal(images.get(STOCK_DLL_NAME).admission, "advanced");
    const { generation, policy } = receipt.primary;
    assert.equal(policy.mode, "lpac");
    assert.equal(policy.capability, "registryRead");
    assert.match(
      policy.optOutProof,
      /^(?:token-information|synthetic-access)$/u,
    );
    t.diagnostic(
      JSON.stringify({
        generation,
        policy,
        retirement,
        profileRetired: receipt.profileRetired,
        guardFenced: output.get("fenced"),
      }),
    );
    for (const image of images.values()) {
      assert.equal(image.createdSeen, true);
      assert.equal(image.writerClosed, true);
      assert.equal(image.links, "1");
      t.diagnostic(
        JSON.stringify({
          ...image,
          standardAccountWriteDenied: true,
          suspendedLpacWriteDenied: true,
        }),
      );
    }
    const { stats, digest, expectedDigest, expectedLength } =
      output.get("readback");
    const libiconv = images.get(STOCK_DLL_NAME);
    assert.equal(stats.size, BigInt(expectedLength));
    assert.equal(stats.ino, BigInt(`0x${libiconv.fileId}`));
    assert.equal(stats.dev, BigInt(`0x${libiconv.volume}`));
    assert.equal(digest, expectedDigest);

    // Keep a byte-identical disposable source in the same verifier sweep as
    // the real stock sources and the corresponding protected projection.
    assert.ok(stockDirectory);
    const sourceCopy = join(fixture.root, STOCK_DLL_NAME);
    await copyFile(join(stockDirectory, STOCK_DLL_NAME), sourceCopy);
    const source = await open(sourceCopy, "r+");
    try {
      const firstByte = Buffer.alloc(1);
      assert.equal((await source.read(firstByte, 0, 1, 0)).bytesRead, 1);
      firstByte[0] ^= 0xff;
      let refused;
      await assert.rejects(
        withStockSourceDriftFixture(
          {
            path: sourceCopy,
            async drift(retirement) {
              assert.equal(retirement.resume, "resumed");
              assert.equal(retirement.activeProcesses, 0);
              assert.equal(retirement.totalProcesses, 1);
              assert.equal(
                (await source.write(firstByte, 0, 1, 0)).bytesWritten,
                1,
              );
            },
            refused(cause) {
              refused = cause;
            },
          },
          inspect,
        ),
        (error) => {
          assert.equal(error.code, "ERR_GIT_SNAPSHOT_RACE");
          assert.ok(refused, "verify-next must refuse the bound stock source");
          assert.equal(error.cause, refused);
          assert.equal(error.cause.profileRetired, true);
          assert.equal(queryFixtureMustBeRetained(error), false);
          return true;
        },
      );
    } finally {
      await source.close();
    }
  }),
);

test(
  "Windows Git refuses unconfined pathname reopens",
  { skip: !windowsX64, timeout: 720_000 },
  withWindowsQueryFixture(async (t) => {
    const fixture = await createWindowsGitFixture(t);
    const { env, git, gitBinary, observe, repositoryPath } = fixture;
    const service = createGitService({ env, gitBinary });
    const { controls, pack, names } = await packWindowsHead(fixture);
    for (const [parent, reason] of [
      [
        repositoryPath,
        "Windows Git image source overlaps live repository paths.",
      ],
      [
        fixture.root,
        "Windows Git image source does not match the machine installation.",
      ],
    ]) {
      const lookalike = join(parent, "ucrt64", "bin", "git.exe");
      await mkdir(join(parent, "ucrt64", "bin"), { recursive: true });
      await copyFile(gitBinary, lookalike);
      const untrusted = createGitService({ env, gitBinary: lookalike });
      await assert.rejects(
        observe(
          () => untrusted.inspectHead({ projectPath: repositoryPath }),
          (request) => {
            assert.equal(
              request.file,
              undefined,
              "Untrusted images must be refused before query launch.",
            );
          },
        ),
        (cause) =>
          cause.code === "ERR_GIT_UNAVAILABLE" &&
          cause.cause?.message === reason,
      );
    }
    const includedConfig = join(fixture.root, "included.gitconfig");
    await writeFile(includedConfig, "", { flag: "wx" });
    await writeFile(
      env.GIT_CONFIG_GLOBAL,
      "[include]\npath = included.gitconfig\n",
    );
    await grantRestrictedPackageRead(includedConfig);
    await assert.rejects(
      observe(() =>
        service.inspectHead({
          projectPath: repositoryPath,
          taskPath: fixture.root,
          signal: t.signal,
        }),
      ),
      (error) => {
        if (queryFixtureMustBeRetained(error)) throw error;
        return (
          error.cause?.stage === "query-live-input" &&
          error.cause?.policyDisposition === "mismatch"
        );
      },
    );
    await writeFile(env.GIT_CONFIG_GLOBAL, "");
    const decoy = await fixture.createRepository("decoy", "Decoy subject");
    const decoyObjects = join(decoy, ".git", "objects");
    const alternate = join(controls, "objects", "info", "alternates");
    const decoyHead = await git("-C", decoy, "rev-parse", "HEAD");
    await writeFile(alternate, `${decoyObjects}\n`, { flag: "wx" });
    const inspect = () =>
      observe(
        () => service.inspectHead({ projectPath: repositoryPath }),
        (request) => {
          assert.equal(
            request.file,
            undefined,
            "Refusal must precede query launch.",
          );
        },
      );
    await assert.rejects(inspect, {
      code: "ERR_UNSUPPORTED_GIT_CONFIGURATION",
      message: "Git alternate object routes are unavailable.",
    });
    assert.equal(await readFile(alternate, "utf8"), `${decoyObjects}\n`);
    await rm(alternate);
    const index = join(controls, "index");
    const packIndex = join(
      pack,
      names.find((name) => name.endsWith(".idx")),
    );
    const temporary = join(pack, "substituted.idx");
    const aliased = join(
      pack,
      names.find((name) => name.endsWith(".idx")).toUpperCase(),
    );
    await rename(packIndex, temporary);
    await rename(temporary, aliased);
    await assert.rejects(inspect, {
      code: "ERR_UNSUPPORTED_GIT_CONFIGURATION",
    });
    await rename(aliased, temporary);
    await rename(temporary, packIndex);

    await git("-C", repositoryPath, "update-index", "--split-index");
    const before = await readFile(index);
    await assert.rejects(inspect, {
      code: "ERR_UNSUPPORTED_GIT_CONFIGURATION",
      message: "Windows Git index uses split storage.",
    });
    assert.deepEqual(await readFile(index), before);
    assert.equal(await git("-C", decoy, "rev-parse", "HEAD"), decoyHead);
  }),
);

async function inspectWindowsHeadFixture(t) {
  const fixture = await createWindowsGitFixture(t);
  const { repositoryPath, observe, service } = fixture;
  const paths = ["HEAD", "refs/heads/main", "index"].map((name) =>
    join(repositoryPath, ".git", name),
  );
  const before = await Promise.all(paths.map((path) => readFile(path)));
  const head = before[1].toString().trim();
  const expected = { head, subject: "Initial subject" };
  const inspectHead = (beforeRequest) =>
    observe(
      () => service.inspectHead({ projectPath: repositoryPath }),
      beforeRequest,
    );
  assert.deepEqual(await inspectHead(), expected);
  assert.deepEqual(
    await Promise.all(paths.map((path) => readFile(path))),
    before,
  );

  // Keep the fixture root traversal-only. The missing global rules are below it.
  await mkdir(fixture.env.XDG_CONFIG_HOME);
  const sibling = join(fixture.root, "sibling.txt");
  assert.deepEqual(
    await inspectHead(({ type }) => {
      if (type !== "verify") return;
      writeFileSync(sibling, "unrelated\n", { flag: "wx" });
      // Make the timestamp drift explicit even on a coarse or coalescing clock.
      utimesSync(fixture.root, 1, 1);
    }),
    expected,
  );
  assert.equal(await readFile(sibling, "utf8"), "unrelated\n");

  // Keep the commit loose and resolve the branch only through packed refs.
  await rm(paths[1]);
  const packedRefs = join(repositoryPath, ".git", "packed-refs");
  const writePackedRefs = (names) =>
    writeFile(
      packedRefs,
      "# pack-refs with: sorted \n" +
        names.map((name) => `${head} refs/heads/${name}\n`).join(""),
    );
  await writePackedRefs(["a", "main", "z"]);
  assert.deepEqual(await inspectHead(), expected);
  await writePackedRefs(["main", "a", "z"]);
  await assert.rejects(inspectHead, { code: "ERR_UNSUPPORTED_GIT_HEAD" });

  const projectPath = await initWindowsUnborn(fixture);
  const headFile = join(projectPath, ".git", "HEAD");
  const unbornFiles = [
    headFile,
    join(projectPath, ".git", "refs", "heads", "main"),
    join(projectPath, ".git", "index"),
  ];
  const readUnborn = () =>
    Promise.all(
      unbornFiles.map((path) =>
        readFile(path).catch((cause) => {
          if (cause.code === "ENOENT") return null;
          throw cause;
        }),
      ),
    );
  const unborn = await readUnborn();
  assert.deepEqual(unborn.slice(1), [null, null]);
  assert.deepEqual(await observe(() => service.inspectHead({ projectPath })), {
    head: null,
    subject: null,
  });
  assert.deepEqual(await readUnborn(), unborn);
  let branchQueries = 0;
  await assert.rejects(
    observe(
      () => service.inspectHead({ projectPath }),
      ({ type, name }) => {
        if (type === "query-routing-name" && name === "main") branchQueries++;
        if (type !== "verify") return;
        assert.equal(branchQueries, 2);
        writeFileSync(unbornFiles[1], `${head}\n`, { flag: "wx" });
      },
    ),
    { code: "ERR_GIT_SNAPSHOT_RACE" },
  );
  assert.equal(await readFile(unbornFiles[1], "utf8"), `${head}\n`);

  await writeFile(headFile, "not a HEAD\n");
  const malformed = await readUnborn();
  await assert.rejects(
    observe(() => service.inspectHead({ projectPath })),
    {
      code: "ERR_UNSUPPORTED_GIT_HEAD",
    },
  );
  assert.deepEqual(await readUnborn(), malformed);
}

test("inspects immutable HEAD subjects without changing repository state", async (t) => {
  if (windowsX64) return inspectWindowsHeadFixture(t);
  if (process.platform === "win32") return t.skip("Requires Windows x64.");
  const { env, repositoryPath, service, workspace } = await createFixture(t);
  const before = await service.snapshot({ projectPath: repositoryPath });
  assert.deepEqual(await service.inspectHead({ projectPath: repositoryPath }), {
    head: before.head,
    subject: "initial",
  });
  await service.assertUnchanged(before);
  const tree = (
    await runGit(repositoryPath, env, "rev-parse", "HEAD^{tree}")
  ).stdout.trim();
  const replacement = (
    await runGit(
      repositoryPath,
      env,
      "commit-tree",
      tree,
      "-m",
      "Replacement subject",
    )
  ).stdout.trim();
  await runGit(repositoryPath, env, "replace", before.head, replacement);
  assert.equal(
    (await service.inspectHead({ projectPath: repositoryPath })).subject,
    "initial",
  );
  await runGit(repositoryPath, env, "replace", "-d", before.head);
  await runGit(
    repositoryPath,
    env,
    "commit",
    "--allow-empty",
    "-qm",
    "feat(test): exact subject\n\nBody is not the subject.",
  );
  assert.equal(
    (await service.inspectHead({ projectPath: repositoryPath })).subject,
    "feat(test): exact subject",
  );
  await runGit(
    repositoryPath,
    env,
    "config",
    "i18n.logOutputEncoding",
    "ISO-8859-1",
  );
  await runGit(
    repositoryPath,
    env,
    "commit",
    "--allow-empty",
    "-qm",
    "feat(test): handle café",
  );
  assert.equal(
    (await service.inspectHead({ projectPath: repositoryPath })).subject,
    "feat(test): handle café",
  );
  await runGit(
    repositoryPath,
    env,
    "commit",
    "--allow-empty",
    "--allow-empty-message",
    "-qm",
    "",
  );
  assert.equal(
    (await service.inspectHead({ projectPath: repositoryPath })).subject,
    "",
  );
  const unborn = join(workspace, "unborn");
  await runGit(workspace, env, "init", "-q", unborn);
  assert.deepEqual(await service.inspectHead({ projectPath: unborn }), {
    head: null,
    subject: null,
  });
});

test("preflights clean repositories and records branch or detached state", async (t) => {
  const { env, repositoryPath, service, workspace } = await createFixture(t);
  const result = await service.preflight({
    projectPath: repositoryPath,
    requireClean: true,
    requireIdentity: true,
  });

  assert.equal(result.snapshot.clean, true);
  assert.equal(result.snapshot.branch, "refs/heads/main");
  assert.equal(result.snapshot.detached, false);
  assert.match(result.snapshot.head, /^[a-f0-9]{40,64}$/u);
  for (const fingerprint of [
    result.snapshot.contentFingerprint,
    result.snapshot.identityFingerprint,
    result.snapshot.indexFingerprint,
    result.snapshot.refsFingerprint,
    result.snapshot.remoteConfigurationFingerprint,
  ]) {
    assert.match(fingerprint, /^[a-f0-9]{64}$/u);
  }
  assert.doesNotMatch(
    JSON.stringify(result.snapshot),
    /Fixture User|fixture@example\.com/u,
  );
  assert.ok(Object.isFrozen(result.snapshot));

  await runGit(repositoryPath, env, "checkout", "--detach", "-q");
  const detached = await service.snapshot({ projectPath: repositoryPath });
  assert.equal(detached.branch, null);
  assert.equal(detached.detached, true);
  assert.equal(assertGitSnapshot(detached), detached);
  assert.throws(
    () =>
      assertGitSnapshot({ ...detached, contentFingerprint: "0".repeat(63) }),
    isGitError("ERR_INVALID_GIT_SNAPSHOT"),
  );

  const nonWorkingTree = join(workspace, "bare.git");
  await runGit(workspace, env, "init", "--bare", "-q", nonWorkingTree);
  await assert.rejects(
    service.snapshot({ projectPath: nonWorkingTree }),
    isGitError("ERR_NOT_GIT_REPOSITORY"),
  );
  await assert.rejects(
    service.snapshot({
      allowedPaths: new Array(1),
      projectPath: repositoryPath,
    }),
    isGitError("ERR_INVALID_GIT_OPTIONS"),
  );
  await assert.rejects(
    service.assertUnchanged({
      ...result.snapshot,
      indexFingerprint: null,
    }),
    isGitError("ERR_INVALID_GIT_SNAPSHOT"),
  );
});

test(
  "ignores ambient repository redirection",
  withWindowsQueryFixture(async (t) => {
    if (windowsX64) {
      const fixture = await createWindowsGitFixture(t);
      const { env, git, gitBinary, observe, repositoryPath } = fixture;
      const packed = await packWindowsHead(fixture);
      const decoy = await fixture.createRepository("decoy", "Decoy subject");
      const decoyHead = await git("-C", decoy, "rev-parse", "HEAD");
      assert.notEqual(decoyHead, packed.head);
      const projectPath = join(repositoryPath, "nested");
      await mkdir(projectPath);
      const redirected = {
        ...env,
        gIt_CeIlInG_dIrEcToRiEs: repositoryPath,
        GiT_DiR: join(decoy, ".git"),
        Git_Work_Tree: decoy,
        Git_Common_Dir: join(decoy, ".git"),
        Git_Index_File: join(decoy, ".git", "index"),
        Git_Object_Directory: join(decoy, ".git", "objects"),
        Git_Alternate_Object_Directories: join(decoy, ".git", "objects"),
        Git_Ssh: join(decoy, "helper.exe"),
        Email: "decoy@example.invalid",
      };
      const service = createGitService({ env: redirected, gitBinary });
      assert.equal(
        await observe(() => service.resolveProject(projectPath)),
        repositoryPath,
      );
      await assertPackedWindowsHead(fixture, service, projectPath, packed, t);

      const duplicate = createGitService({
        env: { ...redirected, GIT_DIR: join(repositoryPath, ".git") },
        gitBinary,
      });
      let launches = 0;
      await assert.rejects(
        observe(
          () => duplicate.inspectHead({ projectPath }),
          undefined,
          () => launches++,
        ),
        { code: "ERR_UNSUPPORTED_GIT_CONFIGURATION" },
      );
      assert.equal(launches, 0);
      return;
    }
    if (process.platform === "win32") return t.skip("Requires Windows x64.");
    const target = await createFixture(t);
    const redirected = await createFixture(t);
    const projectPath = join(target.repositoryPath, "nested");
    await mkdir(projectPath);
    const service = createGitService({
      env: {
        ...target.env,
        GIT_CEILING_DIRECTORIES: target.repositoryPath,
        GIT_DIR: join(redirected.repositoryPath, ".git"),
        GIT_INDEX_FILE: join(redirected.repositoryPath, ".git", "index"),
        GIT_WORK_TREE: redirected.repositoryPath,
      },
    });

    const snapshot = await service.snapshot({
      projectPath,
    });
    assert.equal(snapshot.projectPath, target.repositoryPath);
    assert.equal(
      snapshot.head,
      (
        await target.service.snapshot({
          projectPath: target.repositoryPath,
        })
      ).head,
    );
  }),
);

test("enforces caller-selected cleanliness and identity requirements", async (t) => {
  const clean = await createFixture(t);
  await writeFile(join(clean.repositoryPath, "untracked.txt"), "dirty\n");
  await assert.rejects(
    clean.service.preflight({
      projectPath: clean.repositoryPath,
      requireClean: true,
    }),
    isGitError("ERR_REPOSITORY_NOT_CLEAN"),
  );
  const preserved = await clean.service.preflight({
    projectPath: clean.repositoryPath,
    requireClean: false,
  });
  assert.equal(preserved.snapshot.clean, false);

  const missingIdentity = await createFixture(t, { identity: false });
  const missingSnapshot = await missingIdentity.service.snapshot({
    projectPath: missingIdentity.repositoryPath,
  });
  assert.equal(missingSnapshot.identityAvailable, false);
  assert.match(missingSnapshot.identityFingerprint, /^[a-f0-9]{64}$/u);
  await assert.rejects(
    missingIdentity.service.preflight({
      projectPath: missingIdentity.repositoryPath,
      requireIdentity: true,
    }),
    isGitError("ERR_GIT_IDENTITY_REQUIRED"),
  );

  await runGit(
    missingIdentity.repositoryPath,
    missingIdentity.env,
    "config",
    "user.name",
    "Partial Identity",
  );
  await assert.rejects(
    missingIdentity.service.assertUnchanged(missingSnapshot),
    (error) =>
      isGitError("ERR_READ_ONLY_REPOSITORY_CHANGED")(error) &&
      error.changes.includes("identity"),
  );
});

test("evaluates identity in the isolated commit-executor environment", async (t) => {
  const configured = await createFixture(t);
  const clean = await configured.service.snapshot({
    projectPath: configured.repositoryPath,
  });
  const overrideConfiguration = join(
    configured.workspace,
    "override.gitconfig",
  );
  await writeFile(
    overrideConfiguration,
    [
      "[user]",
      "\tname = Override User",
      "\temail = override@example.test",
      "[author]",
      "\tname = Override Author",
      "\temail = override-author@example.test",
      "[committer]",
      "\tname = Override Committer",
      "\temail = override-committer@example.test",
      "",
    ].join("\n"),
  );
  const ambientIdentity = {
    GIT_AUTHOR_EMAIL: "ambient-author@example.test",
    GIT_AUTHOR_NAME: "Ambient Author",
    GIT_COMMITTER_EMAIL: "ambient-committer@example.test",
    GIT_COMMITTER_NAME: "Ambient Committer",
  };
  for (const overrides of [
    ambientIdentity,
    { EMAIL: "ambient@example.test", Email: "mixed@example.test" },
    {
      GIT_CONFIG_COUNT: "1",
      GIT_CONFIG_KEY_0: "user.name",
      GIT_CONFIG_VALUE_0: "Counted User",
    },
    { GIT_CONFIG_PARAMETERS: "'user.name'='Parameter User'" },
    { GIT_CONFIG_GLOBAL: overrideConfiguration },
  ]) {
    const snapshot = await createGitService({
      env: { ...configured.env, ...overrides },
      gitBinary: configured.gitBinary,
    }).snapshot({ projectPath: configured.repositoryPath });
    const family = Object.keys(overrides).join(",");
    assert.equal(snapshot.identityAvailable, true, family);
    assert.equal(
      snapshot.identityFingerprint,
      clean.identityFingerprint,
      family,
    );
  }

  const missing = await createFixture(t, { identity: false });
  const ambient = createGitService({
    env: { ...missing.env, ...ambientIdentity, EMAIL: "ambient@example.test" },
    gitBinary: missing.gitBinary,
  });
  const snapshot = await ambient.snapshot({
    projectPath: missing.repositoryPath,
  });
  assert.equal(snapshot.identityAvailable, false);
  await assert.rejects(
    ambient.preflight({
      projectPath: missing.repositoryPath,
      requireIdentity: true,
    }),
    isGitError("ERR_GIT_IDENTITY_REQUIRED"),
  );
});

test("ignores target-repository runner configuration files", async (t) => {
  const { env, repositoryPath, service } = await createFixture(t);
  await writeFile(
    join(repositoryPath, ".agent-runner.json"),
    '{"schemaVersion":99}\n',
  );

  const untracked = await service.preflight({ projectPath: repositoryPath });
  assert.equal(untracked.configuration, undefined);

  await runGit(repositoryPath, env, "add", ".agent-runner.json");
  await runGit(repositoryPath, env, "commit", "-qm", "track local config");
  const tracked = await service.preflight({ projectPath: repositoryPath });
  assert.equal(tracked.snapshot.clean, true);
});

test("validates ignored repository-local artifact paths without creating them", async (t) => {
  const { env, repositoryPath, service, workspace } = await createFixture(t);
  await writeFile(join(repositoryPath, ".gitignore"), "LOCAL_ARTIFACTS/\n");
  await runGit(repositoryPath, env, "add", ".gitignore");
  await runGit(repositoryPath, env, "commit", "-qm", "ignore local artifacts");
  const clarificationPath = join(
    repositoryPath,
    "LOCAL_ARTIFACTS",
    "agent-runner",
    "run-id",
    "clarifications.md",
  );

  const accepted = await service.preflight({
    projectPath: repositoryPath,
    requiredIgnoredPaths: [clarificationPath],
  });
  assert.equal(accepted.ignoredPaths[0].exists, false);
  assert.equal(accepted.ignoredPaths[0].kind, null);
  assert.equal(accepted.ignoredPaths[0].changed, false);
  assert.equal(accepted.ignoredPaths[0].ignored, true);
  assert.equal(accepted.ignoredPaths[0].tracked, false);

  await assert.rejects(
    service.preflight({
      projectPath: repositoryPath,
      requiredIgnoredPaths: [join(repositoryPath, "visible.md")],
    }),
    isGitError("ERR_REPOSITORY_ARTIFACT_NOT_IGNORED"),
  );
  await assert.rejects(
    service.inspectPath({
      path: join(workspace, "outside.md"),
      projectPath: repositoryPath,
    }),
    isGitError("ERR_UNSAFE_REPOSITORY_PATH"),
  );

  const outsideDirectory = join(workspace, "outside");
  await mkdir(outsideDirectory);
  await symlink(outsideDirectory, join(repositoryPath, "linked"));
  await assert.rejects(
    service.inspectPath({
      path: join(repositoryPath, "linked", "artifact.md"),
      projectPath: repositoryPath,
    }),
    isGitError("ERR_UNSAFE_REPOSITORY_PATH"),
  );

  await symlink(join(workspace, "missing"), join(repositoryPath, "dangling"));
  await assert.rejects(
    service.inspectPath({
      path: join(repositoryPath, "dangling", "artifact.md"),
      projectPath: repositoryPath,
    }),
    isGitError("ERR_UNSAFE_REPOSITORY_PATH"),
  );
});

test("identifies paths that belong to a dirty worktree change set", async (t) => {
  const { repositoryPath, service } = await createFixture(t);
  const trackedPath = join(repositoryPath, "tracked.txt");
  const untrackedPath = join(repositoryPath, "untracked.txt");
  const ignoredPath = join(repositoryPath, "ignored.txt");

  await writeFile(trackedPath, "changed\n");
  await writeFile(untrackedPath, "untracked\n");
  await writeFile(ignoredPath, "ignored\n");

  const [tracked, untracked, ignored] = await Promise.all(
    [trackedPath, untrackedPath, ignoredPath].map((path) =>
      service.inspectPath({ path, projectPath: repositoryPath }),
    ),
  );

  assert.equal(tracked.tracked, true);
  assert.equal(tracked.kind, "file");
  assert.equal(tracked.changed, true);
  assert.equal(untracked.tracked, false);
  assert.equal(untracked.ignored, false);
  assert.equal(untracked.changed, true);
  assert.equal(ignored.tracked, false);
  assert.equal(ignored.ignored, true);
  assert.equal(ignored.changed, false);
});

test("content fingerprints ignore staging placement and ignored files", async (t) => {
  const { env, repositoryPath, service } = await createFixture(t);
  const initial = await service.contentFingerprint({
    projectPath: repositoryPath,
  });

  await writeFile(join(repositoryPath, "tracked.txt"), "changed\n");
  await writeFile(join(repositoryPath, "untracked.txt"), "new\n");
  await writeFile(join(repositoryPath, "ignored.txt"), "ignored one\n");
  await symlink("tracked.txt", join(repositoryPath, "linked.txt"));
  const beforeStaging = await service.snapshot({
    projectPath: repositoryPath,
  });
  assert.notEqual(beforeStaging.contentFingerprint, initial);

  await runGit(
    repositoryPath,
    env,
    "add",
    "linked.txt",
    "tracked.txt",
    "untracked.txt",
  );
  const afterStaging = await service.snapshot({ projectPath: repositoryPath });
  assert.equal(
    afterStaging.contentFingerprint,
    beforeStaging.contentFingerprint,
  );
  assert.notEqual(
    afterStaging.indexFingerprint,
    beforeStaging.indexFingerprint,
  );

  await writeFile(join(repositoryPath, "ignored.txt"), "ignored two\n");
  assert.equal(
    await service.contentFingerprint({ projectPath: repositoryPath }),
    afterStaging.contentFingerprint,
  );

  await rm(join(repositoryPath, "tracked.txt"));
  const deletedBeforeStaging = await service.contentFingerprint({
    projectPath: repositoryPath,
  });
  await runGit(repositoryPath, env, "add", "-u");
  assert.equal(
    await service.contentFingerprint({ projectPath: repositoryPath }),
    deletedBeforeStaging,
  );
});

test("validation-infrastructure fingerprints cover only the selected files", async (t) => {
  const { repositoryPath, service } = await createFixture(t);
  const validationPath = "validation  strict.json";
  await writeFile(join(repositoryPath, validationPath), '{"strict":true}\n');
  const initial = await service.validationInfrastructureFingerprint({
    paths: [validationPath],
    projectPath: repositoryPath,
  });

  await writeFile(join(repositoryPath, "tracked.txt"), "unrelated\n");
  assert.equal(
    await service.validationInfrastructureFingerprint({
      paths: [validationPath],
      projectPath: repositoryPath,
    }),
    initial,
  );

  await writeFile(join(repositoryPath, validationPath), '{"strict":false}\n');
  assert.notEqual(
    await service.validationInfrastructureFingerprint({
      paths: [validationPath],
      projectPath: repositoryPath,
    }),
    initial,
  );
});

test("content fingerprints follow worktree content when index content diverges", async (t) => {
  const { env, repositoryPath, service } = await createFixture(t);
  const initial = await service.contentFingerprint({
    projectPath: repositoryPath,
  });

  await writeFile(join(repositoryPath, "tracked.txt"), "staged\n");
  await runGit(repositoryPath, env, "add", "tracked.txt");
  await writeFile(join(repositoryPath, "tracked.txt"), "initial\n");
  assert.equal(
    await service.contentFingerprint({ projectPath: repositoryPath }),
    initial,
  );
  assert.equal(
    (await service.snapshot({ projectPath: repositoryPath })).clean,
    false,
  );
  await assert.rejects(
    service.preflight({
      projectPath: repositoryPath,
      requireClean: true,
    }),
    isGitError("ERR_REPOSITORY_NOT_CLEAN"),
  );

  await writeFile(join(repositoryPath, "new.txt"), "staged new\n");
  await runGit(repositoryPath, env, "add", "new.txt");
  await rm(join(repositoryPath, "new.txt"));
  assert.equal(
    await service.contentFingerprint({ projectPath: repositoryPath }),
    initial,
  );
});

test("content fingerprints ignore index-only additions without a HEAD", async (t) => {
  const { env, repositoryPath, service } = await createFixture(t);
  await runGit(repositoryPath, env, "checkout", "--orphan", "unborn");
  await runGit(repositoryPath, env, "rm", "-qf", "tracked.txt");
  const initial = await service.contentFingerprint({
    projectPath: repositoryPath,
  });

  const newPath = join(repositoryPath, "new.txt");
  await writeFile(newPath, "new\n");
  const beforeStaging = await service.contentFingerprint({
    projectPath: repositoryPath,
  });
  await runGit(repositoryPath, env, "add", "new.txt");
  assert.equal(
    await service.contentFingerprint({ projectPath: repositoryPath }),
    beforeStaging,
  );

  await rm(newPath);
  assert.equal(
    await service.contentFingerprint({ projectPath: repositoryPath }),
    initial,
  );
});

test("content fingerprints guard index-hidden tracked paths", async (t) => {
  const { env, repositoryPath, service } = await createFixture(t);
  const trackedPath = join(repositoryPath, "tracked.txt");

  await runGit(
    repositoryPath,
    env,
    "update-index",
    "--assume-unchanged",
    "tracked.txt",
  );
  const assumed = await service.snapshot({ projectPath: repositoryPath });
  assert.equal(assumed.clean, true);
  await writeFile(trackedPath, "changed while assumed\n");
  assert.equal(
    (
      await service.inspectPath({
        path: trackedPath,
        projectPath: repositoryPath,
      })
    ).changed,
    true,
  );
  assert.equal(
    (await service.snapshot({ projectPath: repositoryPath })).clean,
    false,
  );
  await assert.rejects(
    service.assertUnchanged(assumed),
    (error) =>
      isGitError("ERR_READ_ONLY_REPOSITORY_CHANGED")(error) &&
      error.changes.includes("tracked-content"),
  );

  await writeFile(trackedPath, "initial\n");
  await runGit(
    repositoryPath,
    env,
    "update-index",
    "--no-assume-unchanged",
    "--skip-worktree",
    "tracked.txt",
  );
  const skipped = await service.snapshot({ projectPath: repositoryPath });
  assert.equal(skipped.clean, true);
  await writeFile(trackedPath, "changed while skipped\n");
  assert.equal(
    (
      await service.inspectPath({
        path: trackedPath,
        projectPath: repositoryPath,
      })
    ).changed,
    true,
  );
  assert.equal(
    (await service.snapshot({ projectPath: repositoryPath })).clean,
    false,
  );
  await assert.rejects(
    service.assertUnchanged(skipped),
    (error) =>
      isGitError("ERR_READ_ONLY_REPOSITORY_CHANGED")(error) &&
      error.changes.includes("tracked-content"),
  );
});

test("content fingerprints support staged file, directory and symlink replacements", async (t) => {
  const { env, repositoryPath, service, workspace } = await createFixture(t);
  const trackedPath = join(repositoryPath, "tracked.txt");
  const replacedPath = join(repositoryPath, "replaced-directory");
  const linkedPath = join(repositoryPath, "linked-directory");
  for (const path of [replacedPath, linkedPath]) {
    await mkdir(path);
    await writeFile(join(path, "nested.txt"), "nested\n");
  }
  await runGit(
    repositoryPath,
    env,
    "add",
    "replaced-directory",
    "linked-directory",
  );
  await runGit(repositoryPath, env, "commit", "-qm", "add directories");
  const { stdout: seedHead } = await runGit(
    repositoryPath,
    env,
    "rev-parse",
    "HEAD",
  );

  await t.test("file replaced by directory", async () => {
    const previous = await service.contentFingerprint({
      projectPath: repositoryPath,
    });
    await rm(trackedPath);
    await mkdir(trackedPath);
    await writeFile(join(trackedPath, "nested.txt"), "nested\n");
    const beforeStaging = await service.contentFingerprint({
      projectPath: repositoryPath,
    });
    assert.notEqual(beforeStaging, previous);

    await runGit(repositoryPath, env, "add", "-A");
    assert.equal(
      await service.contentFingerprint({ projectPath: repositoryPath }),
      beforeStaging,
    );
  });

  await t.test("directory replaced by file", async () => {
    const previous = await service.contentFingerprint({
      projectPath: repositoryPath,
    });
    await rm(replacedPath, { recursive: true });
    await writeFile(replacedPath, "replacement\n");
    const beforeStaging = await service.contentFingerprint({
      projectPath: repositoryPath,
    });
    assert.notEqual(beforeStaging, previous);

    await runGit(repositoryPath, env, "add", "-A");
    assert.equal(
      await service.contentFingerprint({ projectPath: repositoryPath }),
      beforeStaging,
    );
  });

  await t.test("directory replaced by outside symlink", async () => {
    const previous = await service.contentFingerprint({
      projectPath: repositoryPath,
    });
    const outsidePath = join(workspace, "outside");
    await mkdir(outsidePath);
    await writeFile(join(outsidePath, "nested.txt"), "outside one\n");
    await rm(linkedPath, { recursive: true });
    await symlink(outsidePath, linkedPath);
    const beforeStaging = await service.contentFingerprint({
      projectPath: repositoryPath,
    });
    assert.notEqual(beforeStaging, previous);

    await writeFile(join(outsidePath, "nested.txt"), "outside two\n");
    assert.equal(
      await service.contentFingerprint({ projectPath: repositoryPath }),
      beforeStaging,
    );
    await runGit(repositoryPath, env, "add", "-A");
    assert.equal(
      await service.contentFingerprint({ projectPath: repositoryPath }),
      beforeStaging,
    );
  });

  const { stdout: head } = await runGit(
    repositoryPath,
    env,
    "rev-parse",
    "HEAD",
  );
  assert.equal(head, seedHead);
  const { stdout: staged } = await runGit(
    repositoryPath,
    env,
    "diff",
    "--cached",
    "--no-renames",
    "--name-only",
  );
  assert.deepEqual(staged.trim().split("\n").sort(), [
    "linked-directory",
    "linked-directory/nested.txt",
    "replaced-directory",
    "replaced-directory/nested.txt",
    "tracked.txt",
    "tracked.txt/nested.txt",
  ]);
});

test("content fingerprints reject a gitlink without its own worktree", async (t) => {
  const { env, repositoryPath, service } = await createFixture(t);
  const { stdout: head } = await runGit(
    repositoryPath,
    env,
    "rev-parse",
    "HEAD",
  );
  await mkdir(join(repositoryPath, "nested"));
  await runGit(
    repositoryPath,
    env,
    "update-index",
    "--add",
    "--cacheinfo",
    "160000",
    head.trim(),
    "nested",
  );

  await assert.rejects(
    service.contentFingerprint({ projectPath: repositoryPath }),
    isGitError("ERR_UNSUPPORTED_GIT_PATH"),
  );
});

async function nestedRepository(
  fixture,
  path = join(fixture.repositoryPath, "nested"),
) {
  await mkdir(path);
  await runGit(path, fixture.env, "init", "-q", "-b", "main");
  await writeFile(join(path, "nested.txt"), "nested\n");
  await writeFile(join(path, ".gitattributes"), "*.txt filter=fixture\n");
  await runGit(path, fixture.env, "add", ".");
  await runGit(
    path,
    fixture.env,
    "-c",
    "user.name=Fixture User",
    "-c",
    "user.email=fixture@example.com",
    "commit",
    "-qm",
    "nested fixture",
  );
  return path;
}

async function nestedFilter(fixture, path, kind) {
  const script = join(fixture.workspace, "filter.cjs");
  const marker = join(fixture.workspace, "filter-marker");
  await writeFile(
    script,
    [
      'const fs = require("node:fs");',
      'const path = require("node:path");',
      'fs.writeFileSync(path.join(__dirname, "filter-marker"), "executed\\n");',
      kind === "clean"
        ? "process.stdin.pipe(process.stdout);"
        : "process.exit(1);",
    ].join("\n"),
  );
  const quote = (value) => "'" + value.replaceAll("'", "'\\''") + "'";
  await runGit(
    path,
    fixture.env,
    "config",
    `filter.fixture.${kind}`,
    `${quote(process.execPath)} ${quote(script)}`,
  );
  await runGit(path, fixture.env, "config", "filter.fixture.required", "true");
  await writeFile(join(path, "nested.txt"), "changed\n");
  return marker;
}

for (const kind of ["clean", "process"]) {
  test(`observations reject a newly embedded repository without running its ${kind} filter`, async (t) => {
    const f = await createFixture(t);
    const { repositoryPath: projectPath, service } = f;
    const baseline = await service.snapshot({ projectPath });
    // Represents a new repository created within one writable command after
    // the baseline's absence scan, before the runner's post-turn observation.
    const nested = await nestedRepository(f);
    const marker = await nestedFilter(f, nested, kind);
    for (const observe of [
      () => service.contentFingerprint({ projectPath }),
      () => service.snapshot({ projectPath }),
      () => service.assertUnchanged(baseline),
      () =>
        service.reconcileInterrupted(baseline, { allowWorkspaceChanges: true }),
      () => service.inspectPath({ projectPath, path: nested }),
      () =>
        service.validationInfrastructureFingerprint({
          projectPath,
          paths: [nested],
        }),
      () =>
        service.measureChanges({
          projectPath,
          baseHead: baseline.head,
          expectedContentFingerprint: baseline.contentFingerprint,
        }),
      () => service.snapshot({ projectPath, allowedPaths: [nested] }),
    ]) {
      await assert.rejects(observe(), isGitError("ERR_UNSUPPORTED_GIT_PATH"));
      await assert.rejects(readFile(marker), { code: "ENOENT" });
    }
  });
}

test("observations reject empty embedded repositories but preserve ignored trees", async (t) => {
  const f = await createFixture(t);
  const projectPath = f.repositoryPath;
  const baseline = await f.service.snapshot({ projectPath });
  const nested = join(projectPath, "nested");
  await mkdir(nested);
  await runGit(nested, f.env, "init", "-q", "-b", "main");
  await assert.rejects(
    f.service.assertUnchanged(baseline),
    isGitError("ERR_UNSUPPORTED_GIT_PATH"),
  );
  await rename(nested, join(projectPath, "ignored.txt"));
  assert.deepEqual(await f.service.snapshot({ projectPath }), baseline);
});

test("observations reject initialized HEAD and index gitlinks despite ignore settings", async (t) => {
  const f = await createFixture(t);
  const { repositoryPath: projectPath, service, env } = f;
  const nested = await nestedRepository(f);
  const head = (await runGit(nested, env, "rev-parse", "HEAD")).stdout.trim();
  await runGit(
    projectPath,
    env,
    "update-index",
    "--add",
    "--cacheinfo",
    `160000,${head},nested`,
  );
  await assert.rejects(
    service.snapshot({ projectPath }),
    isGitError("ERR_UNSUPPORTED_GIT_PATH"),
  );
  await runGit(projectPath, env, "commit", "-qm", "add gitlink");
  await runGit(projectPath, env, "config", "submodule.nested.ignore", "all");
  await runGit(projectPath, env, "config", "diff.submodule", "diff");
  const marker = await nestedFilter(f, nested, "clean");
  await assert.rejects(
    service.snapshot({ projectPath }),
    isGitError("ERR_UNSUPPORTED_GIT_PATH"),
  );
  await assert.rejects(readFile(marker), { code: "ENOENT" });
  // HEAD alone remains unsupported after both index and worktree deletion.
  await runGit(projectPath, env, "update-index", "--force-remove", "nested");
  await rm(nested, { recursive: true });
  await assert.rejects(
    service.contentFingerprint({ projectPath }),
    isGitError("ERR_UNSUPPORTED_GIT_PATH"),
  );
});

test("observations reject nested control markers in otherwise unchanged tracked directories", async (t) => {
  const f = await createFixture(t);
  const { repositoryPath: projectPath, env, service, workspace } = f;
  const directory = join(projectPath, "directory");
  await mkdir(directory);
  await writeFile(join(directory, "child.txt"), "tracked\n");
  await runGit(projectPath, env, "add", "directory");
  await runGit(projectPath, env, "commit", "-qm", "add directory");
  const baseline = await service.snapshot({ projectPath });
  const metadata = join(workspace, "metadata");
  await mkdir(metadata);
  for (const create of [
    () => writeFile(join(directory, ".git"), `gitdir: ${metadata}\n`),
    () => symlink(metadata, join(directory, ".git")),
    async () => {
      await writeFile(join(directory, "HEAD"), "ref: refs/heads/main\n");
      await mkdir(join(directory, "objects"));
      await mkdir(join(directory, "refs"));
    },
  ]) {
    await create();
    await assert.rejects(
      service.assertUnchanged(baseline),
      isGitError("ERR_UNSUPPORTED_GIT_PATH"),
    );
    await assert.rejects(
      service.selectSources({ projectPath }),
      isGitError("ERR_UNSUPPORTED_GIT_PATH"),
    );
    await rm(join(directory, ".git"), { force: true });
  }
});

test("observation rejects directory substitution and late Git pointers without following controls", async (t) => {
  for (const substitution of ["link", "directory", "pointer"]) {
    const f = await createFixture(t);
    const { repositoryPath: projectPath, env, service, workspace } = f;
    const directory = join(projectPath, "directory");
    const child = join(directory, "child.txt");
    await mkdir(directory);
    await writeFile(child, "tracked\n");
    await runGit(projectPath, env, "add", "directory");
    await runGit(projectPath, env, "commit", "-qm", "add directory");
    const baseline = await service.snapshot({ projectPath });
    await writeFile(child, "changed\n");
    const outside = await nestedRepository(f, join(workspace, "outside"));
    const marker = await nestedFilter(f, outside, "process");
    const nativeOpen = filesystem.open;
    let changed = false;
    const mocked = t.mock.method(filesystem, "open", async (path, ...args) => {
      assert.ok(!String(path).startsWith(outside));
      const handle = await nativeOpen(path, ...args);
      try {
        if (
          !changed &&
          path === (substitution === "pointer" ? child : directory)
        ) {
          changed = true;
          if (substitution !== "pointer") {
            await rename(directory, join(projectPath, "previous"));
            if (substitution === "link") await symlink(outside, directory);
            else await rename(outside, directory);
          } else {
            await writeFile(
              join(directory, ".git"),
              `gitdir: ${join(outside, ".git")}\n`,
            );
          }
        }
        return handle;
      } catch (cause) {
        await handle.close();
        throw cause;
      }
    });
    syncBuiltinESMExports();
    try {
      await assert.rejects(
        service.assertUnchanged(baseline),
        isGitError("ERR_GIT_SNAPSHOT_RACE"),
      );
      assert.equal(changed, true);
      await assert.rejects(readFile(marker), { code: "ENOENT" });
    } finally {
      mocked.mock.restore();
      syncBuiltinESMExports();
    }
  }
});

test("read-only guards preserve dirty baselines and constrain allowed paths", async (t) => {
  const dirty = await createFixture(t);
  await writeFile(join(dirty.repositoryPath, "tracked.txt"), "baseline\n");
  const dirtyBaseline = await dirty.service.snapshot({
    projectPath: dirty.repositoryPath,
  });
  await assert.doesNotReject(dirty.service.assertUnchanged(dirtyBaseline));
  await writeFile(join(dirty.repositoryPath, "other.txt"), "mutation\n");
  await assert.rejects(
    dirty.service.assertUnchanged(dirtyBaseline),
    readOnlyChangesAre(dirty.service, ["untracked-content"]),
  );

  const allowed = await createFixture(t);
  const allowedBaseline = await allowed.service.snapshot({
    allowedPaths: [join(allowed.repositoryPath, "tracked.txt")],
    projectPath: allowed.repositoryPath,
  });
  await writeFile(join(allowed.repositoryPath, "tracked.txt"), "runner edit\n");
  await assert.doesNotReject(allowed.service.assertUnchanged(allowedBaseline));
  await runGit(allowed.repositoryPath, allowed.env, "add", "tracked.txt");
  await assert.rejects(
    allowed.service.assertUnchanged(allowedBaseline),
    readOnlyChangesAre(allowed.service, ["index"]),
  );
});

test("reconciles interrupted writable drift without accepting Git control changes", async (t) => {
  const { env, repositoryPath, service } = await createFixture(t);
  const baseline = await service.snapshot({ projectPath: repositoryPath });

  await writeFile(join(repositoryPath, "tracked.txt"), "interrupted work\n");
  await runGit(repositoryPath, env, "add", "tracked.txt");
  const reconciled = await service.reconcileInterrupted(baseline, {
    allowWorkspaceChanges: true,
  });
  assert.notEqual(reconciled.contentFingerprint, baseline.contentFingerprint);
  assert.notEqual(reconciled.indexFingerprint, baseline.indexFingerprint);
  await assert.rejects(
    service.reconcileInterrupted(baseline, {
      allowIndexChanges: false,
      allowWorkspaceChanges: true,
    }),
    (error) =>
      error.code === "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED" &&
      error.changes.includes("index"),
  );
  await assert.rejects(
    service.reconcileInterrupted(baseline, {
      allowWorkspaceChanges: false,
    }),
    (error) => error.code === "ERR_READ_ONLY_REPOSITORY_CHANGED",
  );

  await runGit(repositoryPath, env, "config", "user.name", "Changed Identity");
  await assert.rejects(
    service.reconcileInterrupted(baseline, {
      allowWorkspaceChanges: true,
    }),
    (error) => {
      assert.equal(error.code, "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED");
      assert.deepEqual(error.changes, ["identity"]);
      return true;
    },
  );
});

test("index fingerprints ignore stat-cache refreshes and include semantic flags", async (t) => {
  const { env, repositoryPath, service } = await createFixture(t);
  const baseline = await service.snapshot({ projectPath: repositoryPath });
  const trackedPath = join(repositoryPath, "tracked.txt");
  const metadata = await stat(trackedPath);
  await utimes(trackedPath, metadata.atime, new Date(metadata.mtimeMs + 2_000));
  await runGit(repositoryPath, env, "status", "--short");

  await assert.doesNotReject(service.assertUnchanged(baseline));

  await runGit(
    repositoryPath,
    env,
    "update-index",
    "--skip-worktree",
    "tracked.txt",
  );
  await assert.rejects(
    service.assertUnchanged(baseline),
    (error) =>
      isGitError("ERR_READ_ONLY_REPOSITORY_CHANGED")(error) &&
      error.changes.includes("index"),
  );
});

test("index fingerprints distinguish intent-to-add from staged content", async (t) => {
  const { env, repositoryPath, service } = await createFixture(t);
  const newPath = join(repositoryPath, "new.txt");
  await writeFile(newPath, "");
  const untracked = await service.snapshot({ projectPath: repositoryPath });
  await runGit(repositoryPath, env, "add", "-N", "new.txt");
  const intended = await service.snapshot({ projectPath: repositoryPath });
  assert.equal(intended.contentFingerprint, untracked.contentFingerprint);

  await runGit(repositoryPath, env, "add", "new.txt");
  const staged = await service.snapshot({ projectPath: repositoryPath });
  assert.equal(staged.contentFingerprint, intended.contentFingerprint);
  assert.notEqual(staged.indexFingerprint, intended.indexFingerprint);
  await assert.rejects(
    service.assertUnchanged(intended),
    (error) =>
      isGitError("ERR_READ_ONLY_REPOSITORY_CHANGED")(error) &&
      error.changes.includes("index"),
  );
});

test("snapshots do not modify the Git index", async (t) => {
  const { repositoryPath, service } = await createFixture(t);
  const indexPath = join(repositoryPath, ".git", "index");
  const before = await readFile(indexPath);

  await service.snapshot({ projectPath: repositoryPath });

  assert.deepEqual(await readFile(indexPath), before);
});

test("snapshots detect refs, remote configuration, and identity without exposing values", async (t) => {
  const { env, repositoryPath, service } = await createFixture(t);
  const beforeRef = await service.snapshot({ projectPath: repositoryPath });
  await runGit(repositoryPath, env, "tag", "unexpected-tag");
  await assert.rejects(
    service.assertUnchanged(beforeRef),
    readOnlyChangesAre(service, ["refs"]),
  );

  await runGit(
    repositoryPath,
    env,
    "config",
    "remote.-mirror.url",
    "https://example.com/mirror.git",
  );
  const beforeRemote = await service.snapshot({ projectPath: repositoryPath });
  const credential = "highly-secret-credential";
  await runGit(
    repositoryPath,
    env,
    "remote",
    "add",
    "origin",
    `https://user:${credential}@example.com/repository.git`,
  );
  const afterRemote = await service.snapshot({ projectPath: repositoryPath });
  assert.doesNotMatch(JSON.stringify(afterRemote), new RegExp(credential, "u"));
  await assert.rejects(
    service.assertUnchanged(beforeRemote),
    readOnlyChangesAre(service, ["remote-configuration"]),
  );

  await runGit(
    repositoryPath,
    env,
    "config",
    "extensions.worktreeConfig",
    "true",
  );
  const beforeWorktreeRemote = await service.snapshot({
    projectPath: repositoryPath,
  });
  await runGit(
    repositoryPath,
    env,
    "config",
    "--worktree",
    "remote.origin.fetch",
    "+refs/heads/main:refs/remotes/origin/main",
  );
  await assert.rejects(
    service.assertUnchanged(beforeWorktreeRemote),
    (error) =>
      isGitError("ERR_READ_ONLY_REPOSITORY_CHANGED")(error) &&
      error.changes.includes("remote-configuration"),
  );

  const beforeIdentity = await service.snapshot({
    projectPath: repositoryPath,
  });
  await runGit(repositoryPath, env, "config", "user.name", "Changed Identity");
  await assert.rejects(
    service.assertUnchanged(beforeIdentity),
    readOnlyChangesAre(service, ["identity"]),
  );
});

test("read-only change labels accept only known snapshot domains", () => {
  const labels = [
    "head",
    "branch",
    "refs",
    "tracked-content",
    "untracked-content",
    "index",
    "remote-configuration",
    "identity",
  ];
  const all = normalizeReadOnlySnapshotChanges([...labels].reverse());
  assert.deepEqual(all, labels);
  assert.ok(Object.isFrozen(all));
  assert.deepEqual(normalizeReadOnlySnapshotChanges(["index", "head"]), [
    "head",
    "index",
  ]);
  for (const value of [
    undefined,
    null,
    "head",
    { 0: "head", length: 1 },
    [],
    ["unknown-domain"],
    ["head", "unknown-domain"],
    ["head", "head"],
    [...labels, "head"],
    [1],
    [null],
    ["head\nrefs"],
    ["HEAD"],
    ["refs/heads/main"],
    ["/tmp/project/index"],
  ]) {
    assert.equal(normalizeReadOnlySnapshotChanges(value), null);
  }
  const throwing = () => {
    throw new Error("Hostile diagnostic access.");
  };
  const iterated = ["head"];
  iterated[Symbol.iterator] = function* () {
    yield "head";
    yield "index";
  };
  assert.deepEqual(normalizeReadOnlySnapshotChanges(iterated), ["head"]);
  const throwingIterator = ["head"];
  throwingIterator[Symbol.iterator] = throwing;
  assert.deepEqual(normalizeReadOnlySnapshotChanges(throwingIterator), [
    "head",
  ]);
  const throwingElement = ["head"];
  Object.defineProperty(throwingElement, 0, { get: throwing });
  for (const value of [
    throwingElement,
    new Proxy(["head"], { get: throwing }),
    new Proxy(["head"], {
      get: (target, key) => (key === "length" ? -1 : target[key]),
    }),
  ]) {
    assert.equal(normalizeReadOnlySnapshotChanges(value), null);
  }

  const service = createGitService();
  const cause = new GitSafetyError("Read-only repository snapshot changed.", {
    changes: ["index", "head"],
    code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
  });
  assert.deepEqual(service.readOnlyChanges(cause), ["head", "index"]);
  for (const value of [
    undefined,
    null,
    { code: "ERR_READ_ONLY_REPOSITORY_CHANGED" },
    { code: "ERR_READ_ONLY_REPOSITORY_CHANGED", changes: ["unknown-domain"] },
    { code: "ERR_INTERRUPTED_REPOSITORY_CONTROL_CHANGED", changes: ["head"] },
    Object.defineProperty(
      { code: "ERR_READ_ONLY_REPOSITORY_CHANGED" },
      "changes",
      { get: throwing },
    ),
    Object.defineProperty({}, "code", { get: throwing }),
  ]) {
    assert.equal(service.readOnlyChanges(value), null);
  }
});

test("validation-infrastructure fingerprints accept 512 paths without widening other path lists", async (t) => {
  const { repositoryPath, service } = await createFixture(t);
  const paths = Array.from(
    { length: 512 },
    (_, index) => `validation-${index}.json`,
  );
  await Promise.all(
    paths.map((path) => writeFile(join(repositoryPath, path), "{}\n")),
  );
  const before = await service.validationInfrastructureFingerprint({
    projectPath: repositoryPath,
    paths,
  });
  assert.equal(
    await service.validationInfrastructureFingerprint({
      projectPath: repositoryPath,
      paths: [...paths].reverse(),
    }),
    before,
  );
  await writeFile(join(repositoryPath, paths[511]), '{"changed":true}\n');
  assert.notEqual(
    await service.validationInfrastructureFingerprint({
      projectPath: repositoryPath,
      paths,
    }),
    before,
  );
  await assert.rejects(
    service.validationInfrastructureFingerprint({
      projectPath: repositoryPath,
      paths: [...paths, "extra.json"],
    }),
    { code: "ERR_INVALID_GIT_OPTIONS" },
  );
  await assert.rejects(
    service.contentFingerprint({
      projectPath: repositoryPath,
      allowedPaths: paths.slice(0, 257),
    }),
    { code: "ERR_INVALID_GIT_OPTIONS" },
  );
});
