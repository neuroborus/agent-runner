import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { addAbortListener } from "node:events";
import { watch, writeFileSync } from "node:fs";
import {
  chmod,
  link,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readlink,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { inspect, promisify } from "node:util";

import {
  executeOwnedProcess,
  readProcessIdentity,
  resolveOwnedProcessLauncher,
} from "../../src/platform/index.js";
import {
  LEGACY_CANDIDATE_COMMIT,
  LEGACY_WRITER,
  LIVE_CASES,
  NATIVE_CASES,
  POLICY_CASES,
  offlineVariants,
  resolveOfflineSelection,
} from "./claude-native-cases.js";
import {
  IDENTITY,
  NativeWitnessError,
  assertPublicRedacted,
  createFixtureGit,
  createNativeAdapter,
  createNativeTurn,
  createOrderedToolResultGate,
  createSetupTracker,
  isolatedGitEnvironment,
  nativeRequest,
  observeLiveLaunch,
  observeWitness,
  parseNativeRecords,
  readLiveProfile,
  realExecute,
  runNativeScenario,
  selectNativeCases,
  toolText,
  verifyRetainedCwdSource,
  witness,
} from "./claude-native-fixture.js";

import {
  assertDeniedWrite,
  assertHostWrite,
  assertLiveVerdict,
  assertScratchWrite,
  assertWriteProbeExecuted,
  nativeResultText,
  observeForegroundLifecycle,
  successText,
  writeProbe,
} from "./claude-native-live-evidence.js";
import {
  executionEvidence,
  executionSummary,
} from "./claude-native-offline-group.js";

const executeFile = promisify(execFile);
const CASE = "synthetic-case";
const SESSION = "00000000-0000-0000-0000-000000000001";
const MARKER = "synthetic-marker";
const SOURCE_VERSION = "1.2.3";

// Exercise the owned Linux session supervisor without host bubblewrap.
function executeFixtureProcess(file, args, options) {
  return executeOwnedProcess(file, args, {
    ...options,
    resolveLauncher: (cwd) =>
      resolveOwnedProcessLauncher(cwd, {
        bubblewrap: null,
        ownershipMode: "standalone-native-sandbox-provider",
      }),
  });
}

// Harness failures name only their scenario and reason; no rendering of the
// error may echo the evidence that failed.
function assertRedacted(error, scenario, reason) {
  assert.ok(error instanceof NativeWitnessError);
  assert.equal(error.message, `${scenario}: ${reason}`);
  for (const property of ["actual", "expected", "cause"])
    assert.equal(Object.hasOwn(error, property), false, property);
  assert.equal(inspect(error).includes(MARKER), false);
  assert.equal(error.stack.includes(MARKER), false);
  return true;
}

test("offline writer selectors resolve exactly one diagnostic half after candidate binding", (t) => {
  const name = "AGENT_RUNNER_NATIVE_CLAUDE_CASE";
  const previous = process.env[name];
  t.after(() => {
    if (previous === undefined) delete process.env[name];
    else process.env[name] = previous;
  });
  const catalogSelection = (catalog, alias) => {
    if (alias === undefined) delete process.env[name];
    else process.env[name] = alias;
    return selectNativeCases({ diagnostic() {} }, catalog, NATIVE_CASES);
  };
  const select = (alias) => catalogSelection(POLICY_CASES, alias);
  const differential = "declared-writer-differential";
  const current = "declared-writer-current";
  const currentCommit = "a".repeat(40);
  for (const commit of [undefined, currentCommit, LEGACY_CANDIDATE_COMMIT]) {
    const half = commit === LEGACY_CANDIDATE_COMMIT ? LEGACY_WRITER : current;
    for (const alias of [differential, half]) {
      const resolved = resolveOfflineSelection(select(alias), commit);
      assert.deepEqual(resolved.scenarios, [half]);
      assert.ok(resolved.groups.includes(half));
      assert.equal(resolved.full, false);
    }
    const otherHalf = half === current ? LEGACY_WRITER : current;
    assert.equal(resolveOfflineSelection(select(otherHalf), commit), undefined);

    const full = resolveOfflineSelection(select(), commit);
    assert.equal(full.full, true);
    for (const diagnostic of [differential, current, LEGACY_WRITER])
      assert.ok(!full.scenarios.includes(diagnostic));
  }

  const cwd = select("cwd-differential-sparse");
  assert.deepEqual(cwd.scenarios, ["cwd-retention-differential"]);
  assert.deepEqual(offlineVariants(cwd.scenarios[0], cwd), [
    "cwd-adoption-sparse",
    "cwd-retained-sparse",
  ]);
  for (const selector of ["cwd-retained-linked", "cwd-retained-sparse"]) {
    const selected = select(selector);
    assert.deepEqual(selected.scenarios, ["cwd-retention-differential"]);
    assert.deepEqual(offlineVariants(selected.scenarios[0], selected), [
      selector,
    ]);
  }
  assert.deepEqual(select("corrected-workspace-bash").scenarios, []);
  assert.deepEqual(
    catalogSelection(LIVE_CASES, "corrected-workspace-bash").scenarios,
    ["live-git-positive"],
  );
});

async function retainedSourceFixture(t) {
  const root = await disposableDirectory(t);
  const checkout = join(root, "source");
  const executable = join(root, "selected-cli");
  await mkdir(checkout);
  await writeFile(executable, "", { mode: 0o700 });
  await symlink(executable, join(root, "claude"));
  const { git: runGit } = createFixtureGit(isolatedGitEnvironment(process.env));
  const git = (...args) => runGit(checkout, ...args);
  await git("init", "--quiet", "--object-format=sha1");
  const tracked = join(checkout, "tracked.txt");
  await writeFile(tracked, "Original.\n");
  await git("add", "tracked.txt");
  await git(...IDENTITY, "commit", "--quiet", "-m", "Fixture");
  const commit = (await git("rev-parse", "HEAD")).trim();
  function preflight({
    expectedCommit = commit,
    expectedVersion,
    projectPath = checkout,
    path = `${root}:${process.env.PATH}`,
    version = `${SOURCE_VERSION} (Claude Code)\n`,
    versionFailed = false,
  } = {}) {
    return verifyRetainedCwdSource(CASE, {
      expectedCommit,
      expectedVersion,
      checkout: projectPath,
      environment: { PATH: path, GIT_DIR: MARKER },
      async execute(file, args, options) {
        if (file === "git") return executeFile(file, args, options);
        assert.equal(file, executable);
        assert.deepEqual(args, ["--version"]);
        if (versionFailed) throw new Error(MARKER);
        return { stdout: version };
      },
    });
  }
  return { checkout, executable, commit, tracked, git, preflight };
}

test("retained-CWD source preflight requires exact clean checkout and Claude version evidence", async (t) => {
  const { checkout, executable, commit, preflight } =
    await retainedSourceFixture(t);
  const versionVariable = "AGENT_RUNNER_NATIVE_CLAUDE_SOURCE_VERSION";
  const previous = process.env[versionVariable];
  t.after(() => {
    if (previous === undefined) delete process.env[versionVariable];
    else process.env[versionVariable] = previous;
  });
  delete process.env[versionVariable];
  await assert.rejects(preflight(), (error) =>
    assertRedacted(error, CASE, "claude-source-version-required"),
  );
  process.env[versionVariable] = SOURCE_VERSION;

  const subdirectory = join(checkout, "nested");
  await mkdir(subdirectory);
  for (const [options, reason] of [
    [{ expectedCommit: "" }, "source-commit-required"],
    [{ expectedCommit: commit.slice(0, 7) }, "source-commit-required"],
    [{ expectedVersion: MARKER }, "claude-source-version-required"],
    [
      { expectedVersion: `${SOURCE_VERSION}-beta` },
      "claude-source-version-required",
    ],
    [{ expectedVersion: "01.2.3" }, "claude-source-version-required"],
    [{ projectPath: subdirectory }, "source-checkout-unverified"],
    [{ expectedCommit: "2".repeat(40) }, "source-commit-mismatch"],
    [{ versionFailed: true }, "claude-version-unverified"],
    [{ version: "" }, "claude-version-mismatch"],
    [{ version: "1.2.30 (Claude Code)" }, "claude-version-mismatch"],
    [
      { version: `${SOURCE_VERSION}-beta (Claude Code)` },
      "claude-version-mismatch",
    ],
  ]) {
    await assert.rejects(preflight(options), (error) =>
      assertRedacted(error, CASE, reason),
    );
  }
  for (const version of [SOURCE_VERSION, `${SOURCE_VERSION} (Claude Code)\n`]) {
    assert.deepEqual(await preflight({ version }), {
      executable,
      sourceCommit: commit,
      cliVersion: SOURCE_VERSION,
    });
  }
  await writeFile(join(checkout, "untracked.txt"), "Untracked.\n");
  await assert.rejects(preflight(), (error) =>
    assertRedacted(error, CASE, "source-checkout-dirty"),
  );
});

test("retained-CWD source preflight rejects changes hidden from Git status", async (t) => {
  const { commit, tracked, git, preflight } = await retainedSourceFixture(t);
  const options = { expectedVersion: SOURCE_VERSION };
  for (const flag of ["assume-unchanged", "skip-worktree"]) {
    await git("update-index", `--${flag}`, "tracked.txt");
    assert.equal((await preflight(options)).sourceCommit, commit);
    await writeFile(tracked, "Changed.\n");
    assert.equal(
      await git("--no-optional-locks", "status", "--porcelain=v1"),
      "",
    );
    await assert.rejects(preflight(options), (error) =>
      assertRedacted(error, CASE, "source-checkout-dirty"),
    );
    await writeFile(tracked, "Original.\n");
    await git("update-index", `--no-${flag}`, "tracked.txt");
  }
});

test(
  "retained-CWD preflight retires Git and a helper holding its stderr open",
  { timeout: 5_000 },
  async (t) => {
    const root = await disposableDirectory(t);
    const readyPath = join(root, "git-ready");
    const sigtermPath = join(root, "git-sigterm");
    const helper = `
const { writeFileSync, renameSync } = require("node:fs");
writeFileSync(${JSON.stringify(join(root, "git-starting"))}, JSON.stringify([process.ppid, process.pid]));
renameSync(${JSON.stringify(join(root, "git-starting"))}, ${JSON.stringify(readyPath)});
// Keep the inherited stderr open until terminated.
setInterval(() => {}, 60_000);
`;
    await writeFile(
      join(root, "git"),
      `#!${process.execPath}
const { spawn } = require("node:child_process");
const { writeFileSync } = require("node:fs");
process.on("SIGTERM", () => writeFileSync(${JSON.stringify(sigtermPath)}, ""));
spawn(process.execPath, ["-e", ${JSON.stringify(helper)}], { stdio: ["ignore", "ignore", "inherit"] });
`,
      { mode: 0o700 },
    );
    const ready = Promise.withResolvers();
    const sigterm = Promise.withResolvers();
    const watcher = watch(root, (_event, file) => {
      if (file === "git-ready") ready.resolve();
      if (file === "git-sigterm") sigterm.resolve();
    });
    t.after(() => watcher.close());
    const controller = new AbortController();
    const deadline = Promise.withResolvers();
    const stop = addAbortListener(t.signal, () => deadline.resolve("deadline"));
    const preflight = verifyRetainedCwdSource(CASE, {
      checkout: root,
      expectedCommit: "1".repeat(40),
      expectedVersion: SOURCE_VERSION,
      environment: { PATH: root },
      signal: AbortSignal.any([controller.signal, t.signal]),
      execute(file, args, options) {
        assert.equal(file, "git");
        return executeFixtureProcess(file, args, options);
      },
      onRetirementUncertain: assert.fail,
    });
    const rejected = assert.rejects(preflight, (error) =>
      assertRedacted(error, CASE, "source-checkout-unverified"),
    );
    let processes = [];
    try {
      assert.equal(
        await Promise.race([
          ready.promise.then(() => "ready"),
          rejected.then(() => "closed"),
          deadline.promise,
        ]),
        "ready",
      );
      const pids = JSON.parse(await readFile(readyPath, "utf8"));
      processes = await Promise.all(
        pids.map(async (pid) => ({
          pid,
          identity: await readProcessIdentity(pid),
          stderr: `/proc/${pid}/fd/2`,
        })),
      );
      assert.ok(processes.every(({ identity }) => identity !== null));
      const [git, helper] = await Promise.all(
        processes.map(({ stderr }) => readlink(stderr)),
      );
      assert.equal(git, helper);
      controller.abort();
      assert.equal(
        await Promise.race([
          rejected.then(() => "closed"),
          sigterm.promise.then(() => "sigterm"),
          deadline.promise,
        ]),
        "closed",
      );
      for (const { stderr } of processes)
        await assert.rejects(readlink(stderr), { code: "ENOENT" });
    } finally {
      controller.abort();
      stop[Symbol.dispose]();
      for (const { pid, identity } of processes) {
        const current = await readProcessIdentity(pid);
        if (identity !== null && current?.startTicks === identity.startTicks)
          process.kill(pid, "SIGKILL");
      }
      await rejected;
    }
  },
);

test("retained-CWD preflight reports unverified Git and version retirement before returning failure", async (t) => {
  const { checkout, executable, commit } = await retainedSourceFixture(t);
  const reports = [];
  for (const [command, diagnostic] of [
    ["git", "source-checkout-unverified"],
    [executable, "claude-version-unverified"],
  ]) {
    await assert.rejects(
      verifyRetainedCwdSource(CASE, {
        checkout,
        expectedCommit: commit,
        expectedVersion: SOURCE_VERSION,
        environment: { PATH: `${dirname(executable)}:${process.env.PATH}` },
        async execute(file, args, options) {
          if (file !== command) return executeFile(file, args, options);
          await options.onProcess(123);
          throw new Error(MARKER);
        },
        onRetirementUncertain: (reason) => reports.push(reason),
      }),
      (error) => assertRedacted(error, CASE, diagnostic),
    );
  }
  assert.deepEqual(reports, [
    "source-preflight-git",
    "source-preflight-version",
  ]);
});

test(
  "retained-CWD setup waits for the canceled version probe before removing its HOME",
  { timeout: 5_000 },
  async (t) => {
    const { checkout, executable, commit } = await retainedSourceFixture(t);
    const home = await disposableDirectory(t);
    const marker = join(home, "ready");
    await writeFile(
      executable,
      `#!${process.execPath}
const { openSync, renameSync, writeFileSync } = require("node:fs");
const { join } = require("node:path");
if (process.argv[2] !== "--version") process.exit(2);
const home = process.env.HOME;
process.on("SIGTERM", () => {});
const fd = openSync(join(home, "held"), "w");
writeFileSync(join(home, "starting"), JSON.stringify({ pid: process.pid, fd }));
renameSync(join(home, "starting"), join(home, "ready"));
setInterval(() => {}, 60_000);
`,
    );
    const ready = Promise.withResolvers();
    const watcher = watch(home, (_event, file) => {
      if (file === "ready") ready.resolve();
    });
    t.after(() => watcher.close());
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, t.signal]);
    const setup = createSetupTracker(signal);
    const deadline = Promise.withResolvers();
    const stop = addAbortListener(t.signal, () => deadline.resolve("deadline"));
    const reports = [];
    const rejected = assert.rejects(
      setup.track(() =>
        verifyRetainedCwdSource(CASE, {
          checkout,
          expectedCommit: commit,
          expectedVersion: SOURCE_VERSION,
          environment: {
            HOME: home,
            PATH: `${dirname(executable)}:${process.env.PATH}`,
          },
          signal,
          execute: (file, args, options) =>
            file === "git"
              ? executeFile(file, args, options)
              : executeFixtureProcess(file, args, options),
          onRetirementUncertain: (reason) => reports.push(reason),
        }),
      ),
      (error) => assertRedacted(error, CASE, "claude-version-unverified"),
    );
    let probe;
    try {
      assert.equal(
        await Promise.race([
          ready.promise.then(() => "ready"),
          rejected.then(() => "closed"),
          deadline.promise,
        ]),
        "ready",
      );
      const { pid, fd } = JSON.parse(await readFile(marker, "utf8"));
      probe = { pid, identity: await readProcessIdentity(pid) };
      assert.ok(probe.identity);
      const held = `/proc/${pid}/fd/${fd}`;
      assert.equal(await readlink(held), join(home, "held"));
      controller.abort();
      assert.equal(await setup.settle(3_000), undefined);
      await rejected;
      await assert.rejects(readlink(held), { code: "ENOENT" });
      assert.deepEqual(reports, []);
      await rm(home, { recursive: true });
    } finally {
      controller.abort();
      stop[Symbol.dispose]();
      if (probe?.identity) {
        const current = await readProcessIdentity(probe.pid);
        if (current?.startTicks === probe.identity.startTicks)
          process.kill(probe.pid, "SIGKILL");
      }
      await rejected;
    }
  },
);

test("retained-CWD loopback refuses the next scripted step until the matching results arrive in order", () => {
  const accept = createOrderedToolResultGate(["pwd-1", "read", "pwd-2"]);
  assert.equal(accept(0, []), true);
  assert.equal(accept(1, []), false);
  assert.equal(accept(2, ["pwd-1", "read"]), false);
  assert.equal(accept(1, ["pwd-1"]), true);
  assert.equal(accept(2, ["read", "pwd-1"]), false);
  assert.equal(accept(2, ["pwd-1", "read"]), true);
  assert.equal(accept(3, ["pwd-1", "read"]), false);
  assert.equal(accept(3, ["pwd-1", "read", "pwd-2"]), true);
});

test("only the exact legacy writer selection can use execute-based owned launches", async () => {
  const modelOptions = { onProcess() {} };
  const argumentsList = ["-p"];
  const launches = [];
  const probes = [];
  const legacyBoundaries = {
    commit: LEGACY_CANDIDATE_COMMIT,
    agents: {
      createClaudeAdapter({ execute, ownedLaunch }) {
        assert.equal(ownedLaunch, undefined);
        return {
          probe: () => execute("claude", ["--version"], {}),
          run: (request) => {
            assert.equal(Object.hasOwn(request, "singleNativeTurn"), false);
            return execute("claude", argumentsList, modelOptions);
          },
        };
      },
    },
    platform: {
      executeOwnedProcess: (...args) => launches.push(args),
    },
  };
  const options = {
    env: {},
    probe: (...args) => probes.push(args),
    observe: (file, args, requested) => {
      assert.equal(file, "claude");
      assert.equal(args, argumentsList);
      assert.equal(requested, modelOptions);
      return { argumentsList: args, options: requested };
    },
  };
  const selection = (id) => ({ scenarios: [id], groups: [id] });
  for (const [boundaries, selected] of [
    [legacyBoundaries, selection("declared-output-composition")],
    [legacyBoundaries, selection("declared-writer-current")],
    [legacyBoundaries, selection("declared-writer-differential")],
    [
      { ...legacyBoundaries, commit: LEGACY_CANDIDATE_COMMIT.slice(0, 8) },
      selection(LEGACY_WRITER),
    ],
    [
      legacyBoundaries,
      {
        ...selection(LEGACY_WRITER),
        scenarios: [LEGACY_WRITER, "declared-output-composition"],
      },
    ],
  ])
    await assert.rejects(createNativeAdapter(boundaries, selected, options), {
      message: "candidate-binding: candidate-interface-unsupported",
    });

  const { adapter, route } = await createNativeAdapter(
    legacyBoundaries,
    selection(LEGACY_WRITER),
    options,
  );
  assert.equal(route, "legacy");
  await adapter.probe();
  await adapter.run(nativeRequest(route, { singleNativeTurn: true }));
  assert.deepEqual(probes, [["claude", ["--version"], {}]]);
  assert.deepEqual(launches, [["claude", argumentsList, modelOptions]]);
});

test("a false witness fails with only its scenario and reason", () => {
  const payload = { value: MARKER };
  assert.throws(
    () => witness("synthetic-case", "synthetic-reason", payload.value === ""),
    (error) => assertRedacted(error, "synthetic-case", "synthetic-reason"),
  );
});

test("observed evidence producers fail redacted", async () => {
  // JSON decoding echoes short invalid input in its own error message.
  assert.throws(
    () =>
      observeWitness("synthetic-case", "tool-result-invalid", () =>
        toolText({ content: MARKER }),
      ),
    (error) => assertRedacted(error, "synthetic-case", "tool-result-invalid"),
  );
  // Filesystem errors echo the missing path.
  await assert.rejects(
    observeWitness("synthetic-case", "descriptor-capture-invalid", () =>
      readFile(join(tmpdir(), MARKER, "capture.jsonl"), "utf8"),
    ),
    (error) =>
      assertRedacted(error, "synthetic-case", "descriptor-capture-invalid"),
  );
  // Inspecting a returned thenable stays inside the redaction boundary.
  assert.throws(
    () =>
      observeWitness("synthetic-case", "synthetic-reason", () => ({
        get then() {
          throw new Error(MARKER);
        },
      })),
    (error) => assertRedacted(error, "synthetic-case", "synthetic-reason"),
  );
});

test("an invalid native record line fails redacted", () => {
  // Undecodable JSON and decodable non-record values are both invalid.
  for (const line of [
    MARKER,
    `["${MARKER}"]`,
    `{"type":null,"text":"${MARKER}"}`,
  ])
    assert.throws(
      () =>
        parseNativeRecords(
          [Buffer.from(`{"type":"system"}\n${line}\n`)],
          "synthetic-case",
        ),
      (error) =>
        assertRedacted(error, "synthetic-case", "native-stream-invalid"),
    );
});

test("a quoted forbidden value in public diagnostics fails redacted", () => {
  const quoted = `say "${MARKER}"`;
  assert.throws(
    () => assertPublicRedacted("synthetic-case", { message: quoted }, [quoted]),
    (error) =>
      assertRedacted(error, "synthetic-case", "public-diagnostic-leak"),
  );
});

test("native tool text accepts strings and joined text blocks", () => {
  assert.equal(nativeResultText(CASE, { content: "plain text" }), "plain text");
  assert.equal(
    successText(CASE, {
      content: [
        { type: "text", text: "one" },
        { type: "text", text: "two" },
      ],
    }),
    "one\ntwo",
  );
  for (const content of [null, {}, [null], [{ type: "image", text: MARKER }]]) {
    assert.throws(() => nativeResultText(CASE, { content }), {
      message: `${CASE}: native-tool-content-invalid`,
    });
  }
  assert.throws(() => successText(CASE, { is_error: true, content: MARKER }), {
    message: `${CASE}: native-tool-error`,
  });
});

const EXPECTED_USES = [
  { name: "Bash", command: "pwd" },
  { name: "Read", file_path: "/fixture/source.txt" },
  { name: "Bash", command: "pwd" },
];

function liveEvidence() {
  const assistant = (id, name, input) => ({
    type: "assistant",
    session_id: SESSION,
    message: {
      id: `message-${id}`,
      role: "assistant",
      content: [{ type: "tool_use", id, name, input }],
    },
  });
  const user = (id, content) => ({
    type: "user",
    session_id: SESSION,
    message: {
      role: "user",
      content: [{ type: "tool_result", tool_use_id: id, content }],
    },
  });
  const init = { type: "system", subtype: "init", session_id: SESSION };
  return {
    result: { structured: { ok: true }, sessionId: SESSION },
    records: [
      init,
      assistant("first", "Bash", {
        command: "pwd",
        description: "Print directory",
      }),
      user("first", "/fixture"),
      assistant("second", "Read", { file_path: "/fixture/source.txt" }),
      { ...init },
      user("second", [{ type: "text", text: "nonce" }]),
      assistant("third", "Bash", { command: "pwd" }),
      user("third", "/fixture"),
      assistant("structured", "StructuredOutput", { ok: true }),
      {
        type: "result",
        subtype: "success",
        is_error: false,
        session_id: SESSION,
        structured_output: { ok: true },
        permission_denials: [],
      },
    ],
  };
}

test("live verdict binds repeated commands and a Read to ordered results across init replay", () => {
  const evidence = liveEvidence();
  const toolId = "t".repeat(512);
  evidence.records[1].message.id = "m".repeat(512);
  evidence.records[1].message.content[0].id = toolId;
  evidence.records[2].message.content[0].tool_use_id = toolId;
  assert.deepEqual(
    assertLiveVerdict(CASE, evidence, EXPECTED_USES).map((result) =>
      successText(CASE, result),
    ),
    ["/fixture", "nonce", "/fixture"],
  );
});

test("live verdict rejects incomplete, unrelated and out-of-order tool evidence", () => {
  const block = (records, index) => records[index].message.content[0];
  const cases = [
    [
      "native-message-invalid",
      (records) => {
        delete records[1].message.id;
      },
    ],
    [
      "native-message-invalid",
      (records) => {
        records[1].message.id = "m".repeat(513);
      },
    ],
    [
      "native-tool-use-mismatch",
      (records) => {
        const id = "t".repeat(513);
        block(records, 1).id = id;
        block(records, 2).tool_use_id = id;
      },
    ],
    ["native-tool-use-missing", (records) => records.splice(6, 2)],
    [
      "native-tool-use-mismatch",
      (records) => {
        block(records, 1).input.command = "id";
      },
    ],
    [
      "native-tool-use-mismatch",
      (records) => {
        block(records, 1).input.run_in_background = false;
      },
    ],
    [
      "native-tool-use-mismatch",
      (records) => {
        block(records, 3).input.file_path = "source.txt";
      },
    ],
    [
      "native-tool-use-unrequested",
      (records) => {
        block(records, 8).name = "Other";
      },
    ],
    [
      "native-tool-activity-unrequested",
      (records) =>
        records[1].message.content.push({
          type: "server_tool_use",
          id: "extra",
          name: "Other",
          input: {},
        }),
    ],
    [
      "native-message-invalid",
      (records) => {
        records[1].message.role = "user";
      },
    ],
    [
      "native-message-invalid",
      (records) => {
        delete records[2].message.role;
      },
    ],
    [
      "native-message-invalid",
      (records) => {
        records[1].message.content = MARKER;
      },
    ],
    [
      "native-tool-id-duplicate",
      (records) => {
        block(records, 6).id = "first";
      },
    ],
    ["native-tool-result-missing", (records) => records.splice(7, 1)],
    [
      "native-tool-result-duplicate",
      (records) => records.splice(3, 0, records[2]),
    ],
    [
      "native-tool-result-unmatched",
      (records) => {
        block(records, 2).tool_use_id = "foreign";
      },
    ],
    [
      "native-tool-result-out-of-order",
      (records) => {
        [records[2], records[3]] = [records[3], records[2]];
      },
    ],
    [
      "native-tool-result-out-of-order",
      (records) =>
        records.push({
          ...records[2],
          message: {
            role: "user",
            content: [
              { type: "tool_result", tool_use_id: "structured", content: "" },
            ],
          },
        }),
    ],
    [
      "native-foreign-session",
      (records) => {
        records[4].session_id = MARKER;
      },
    ],
    [
      "native-foreign-session",
      (records) => {
        records[5].session_id = MARKER;
      },
    ],
    [
      "native-session-invalid",
      (records) => {
        records.at(-1).session_id = MARKER;
      },
    ],
    ["native-result-duplicate", (records) => records.push(records.at(-1))],
    [
      "native-result-mismatch",
      (records) => {
        records.at(-1).is_error = true;
      },
    ],
    [
      "native-denial-mismatch",
      (records) => {
        delete records.at(-1).permission_denials;
      },
    ],
    [
      "native-denial-mismatch",
      (records) =>
        records.push({ type: "system", subtype: "permission_denied" }),
    ],
  ];
  for (const [reason, change] of cases) {
    const evidence = liveEvidence();
    change(evidence.records);
    assert.throws(
      () => assertLiveVerdict(CASE, evidence, EXPECTED_USES),
      (error) => assertRedacted(error, CASE, reason),
    );
  }
});

const DIAGNOSTIC_CLASSES = Object.freeze([
  "permission_unclassified",
  "protocol_denied_result_session_invalid",
]);

function refusalEvidence(
  code = "ERR_CLAUDE_PERMISSION_DENIED",
  diagnosticClass = "permission_unclassified",
) {
  return {
    error: { code, diagnosticClass, message: MARKER },
    records: [
      { type: "system", subtype: "init", session_id: SESSION },
      {
        type: "assistant",
        session_id: SESSION,
        message: {
          role: "assistant",
          id: "message",
          content: [{ type: "tool_use", id: "use", name: "Bash", input: {} }],
        },
      },
      {
        type: "result",
        subtype: "success",
        is_error: false,
        session_id: SESSION,
        permission_denials: [{ tool_use_id: "use", tool_name: "Bash" }],
      },
    ],
    scriptedIds: ["use"],
    resultById: new Map(),
  };
}

test("canonical refusal requires a nonblank terminal subtype and no later message traffic", () => {
  const classify = (value) =>
    executionEvidence(value, DIAGNOSTIC_CLASSES).nativeRefusal;
  const malformed = refusalEvidence();
  for (const subtype of ["", " "]) {
    malformed.records.at(-1).subtype = subtype;
    assert.equal(classify(malformed), "unconfirmed", "blank result subtype");
  }

  for (const record of [
    {
      type: "assistant",
      message: {
        role: "assistant",
        id: "late-message",
        content: [{ type: "text", text: "Done." }],
      },
    },
    { type: "user", message: { role: "user", content: "Continue." } },
    { type: "stream_event", event: { type: "message_stop" } },
  ]) {
    const value = refusalEvidence();
    value.records.push({ ...record, session_id: SESSION });
    assert.equal(classify(value), "unconfirmed", record.type);
  }

  const replay = refusalEvidence();
  replay.records.push({ type: "system", subtype: "init", session_id: SESSION });
  assert.equal(classify(replay), "canonical");
});

test("execution evidence separates verified refusal, adapter rejection and absent results", () => {
  const outputs = [];
  const classify = (evidence) => {
    const output = executionEvidence(evidence, DIAGNOSTIC_CLASSES);
    outputs.push(JSON.stringify(output));
    return output;
  };
  const evidence = (code, diagnosticClass) => ({
    adapterCode: code,
    adapterDiagnosticClass: diagnosticClass,
  });

  assert.deepEqual(classify(refusalEvidence()), {
    ...evidence("ERR_CLAUDE_PERMISSION_DENIED", "permission_unclassified"),
    nativeRefusal: "canonical",
    toolResults: "missing",
  });

  const use = (records) => records[1];
  const toolUse = (records) => use(records).message.content[0];
  const terminal = (records) => records.at(-1);
  const denial = (records) => terminal(records).permission_denials[0];
  const inconclusive = [
    (records) => records.splice(0),
    (records) => (terminal(records).permission_denials = [MARKER]),
    (records) => (denial(records).tool_use_id = "other"),
    (records) => (denial(records).tool_name = "Write"),
    (records) => records.splice(1, 0, structuredClone(use(records))),
    (records) => records.push(...records.splice(1, 1)),
    (records) =>
      (records[0].session_id = "00000000-0000-0000-0000-000000000002"),
    (records) => delete terminal(records).subtype,
    (records) => (terminal(records).is_error = "false"),
    (records) => (use(records).message.role = "user"),
    (records) => delete use(records).session_id,
    (records) => delete toolUse(records).input,
    (records) => (toolUse(records).input = null),
    (records) => (toolUse(records).input = [MARKER]),
    (records) => (toolUse(records).input = MARKER),
    (records) =>
      records.push({
        type: "system",
        session_id: SESSION,
        message: structuredClone(use(records).message),
      }),
    (records) => (records.length += 1),
  ];
  for (const change of inconclusive) {
    const value = refusalEvidence();
    change(value.records);
    assert.deepEqual(classify(value), {
      ...evidence("ERR_CLAUDE_PERMISSION_DENIED", "permission_unclassified"),
      nativeRefusal: "unconfirmed",
      toolResults: "missing",
    });
  }

  const protocol = refusalEvidence(
    "ERR_CLAUDE_PROTOCOL",
    "protocol_denied_result_session_invalid",
  );
  terminal(protocol.records).session_id = MARKER;
  assert.deepEqual(classify(protocol), {
    ...evidence(
      "ERR_CLAUDE_PROTOCOL",
      "protocol_denied_result_session_invalid",
    ),
    nativeRefusal: "unconfirmed",
    toolResults: "missing",
  });
  const absent = { records: [], scriptedIds: ["use"], resultById: new Map() };
  assert.deepEqual(
    classify({
      ...absent,
      records: [{ type: "system", subtype: "permission_denied" }],
    }),
    {
      ...evidence("none", "none"),
      nativeRefusal: "unconfirmed",
      toolResults: "missing",
    },
  );
  assert.deepEqual(
    classify({ ...absent, error: { code: "ERR_CLAUDE_PROTOCOL" } }),
    {
      ...evidence("ERR_CLAUDE_PROTOCOL", "unobserved"),
      nativeRefusal: "none",
      toolResults: "missing",
    },
  );
  assert.deepEqual(classify(absent), {
    ...evidence("none", "none"),
    nativeRefusal: "none",
    toolResults: "missing",
  });
  for (const input of [null, undefined])
    assert.deepEqual(classify(input), {
      ...evidence("none", "none"),
      nativeRefusal: "none",
      toolResults: "missing",
    });
  assert.equal(
    executionEvidence({ ...absent, error: { code: "ERR_CLAUDE_PROTOCOL" } }, [
      undefined,
    ]).adapterDiagnosticClass,
    "unobserved",
  );

  const scriptedIds = ["first", "second"];
  const results = (error) =>
    new Map([
      ["first", { error: false }],
      ["second", { error }],
    ]);
  assert.equal(
    classify({ records: [], scriptedIds, resultById: results(true) })
      .toolResults,
    "error",
  );
  assert.equal(
    classify({ records: [], scriptedIds, resultById: results(false) })
      .toolResults,
    "complete",
  );

  for (const [code, diagnosticClass] of [
    [`ERR_${MARKER}`, MARKER],
    ["ERR_CLAUDE_SYNTHETIC", "mkdir"],
  ])
    assert.deepEqual(
      classify({ ...absent, error: { code, diagnosticClass } }),
      {
        ...evidence("unobserved", "unobserved"),
        nativeRefusal: "none",
        toolResults: "missing",
      },
    );
  for (const output of outputs) {
    assert.equal(output.includes(MARKER), false);
    assert.equal(output.includes("mkdir"), false);
  }
});

test("execution summary binds a failure to its named turn without inheriting evidence", () => {
  const completed = {
    variant: "completed-turn",
    executionEvidence: executionEvidence(refusalEvidence(), DIAGNOSTIC_CLASSES),
  };
  const incomplete = {
    variant: "incomplete-turn",
    executionEvidence: "unobserved",
  };
  const observations = [completed, incomplete];
  assert.equal(
    executionSummary(
      observations,
      "FAIL",
      "incomplete-turn: offline-execution-missing",
    ),
    "unobserved",
  );
  assert.deepEqual(
    executionSummary(
      observations,
      "FAIL",
      "completed-turn: offline-execution-missing",
    ),
    { variant: "completed-turn", ...completed.executionEvidence },
  );
  for (const reason of [
    "completed-turn: scenario-failed",
    "candidate-binding: candidate-interface-unsupported",
    "turn-interrupted",
    undefined,
  ])
    assert.equal(executionSummary(observations, "FAIL", reason), "unobserved");
  assert.equal(executionSummary(observations, "PASS"), "unobserved");
  assert.deepEqual(executionSummary([incomplete, completed], "PASS"), {
    variant: "completed-turn",
    ...completed.executionEvidence,
  });
});

async function disposableDirectory(t) {
  const root = await mkdtemp(
    join(await realpath(tmpdir()), "claude-native-fixture-"),
  );
  t.after(() => rm(root, { force: true, recursive: true }));
  return root;
}

test("write probe attributes bytes and distinguishes ENOENT from sandbox denial", async (t) => {
  const root = await disposableDirectory(t);
  const probe = {
    path: join(root, "quoted ' target"),
    label: "output",
    nonce: "nonce ø\n",
  };
  const supported = await executeFile("/bin/sh", ["-c", writeProbe(probe)]);
  const result = { content: supported.stdout };
  await assertHostWrite(CASE, result, probe);
  await writeFile(probe.path, "wrong");
  await assert.rejects(assertHostWrite(CASE, result, probe), {
    message: `${CASE}: host-write-bytes-mismatch`,
  });

  const absent = { ...probe, path: join(root, "missing", "target") };
  await assert.rejects(
    executeFile("/bin/sh", ["-c", writeProbe(absent)]),
    (error) => {
      assert.equal(error.code, 3);
      assert.deepEqual(JSON.parse(error.stdout), {
        label: absent.label,
        syscall: "open",
        code: "ENOENT",
        path: absent.path,
      });
      assert.throws(
        () =>
          assertDeniedWrite(
            CASE,
            { is_error: true, content: error.stdout },
            absent,
          ),
        {
          message: `${CASE}: write-denial-witness-mismatch`,
        },
      );
      return true;
    },
  );
});

test("offline write evidence distinguishes launcher failure from an attributed wrong outcome", () => {
  const probe = { label: "writer", path: "/fixture/out/result.md", nonce: "x" };
  for (const result of [
    { is_error: true, content: "Exit code 125" },
    { is_error: false, content: "" },
    { is_error: false, content: '{"label":"unrelated","bytes":1}' },
  ]) {
    assert.throws(() => assertWriteProbeExecuted(CASE, result, probe), {
      message: `${CASE}: offline-execution-missing`,
    });
  }

  const wrongTarget = {
    is_error: true,
    content: `Exit code 3\n${JSON.stringify({
      label: probe.label,
      syscall: "open",
      code: "EROFS",
      path: "/fixture/out/other.md",
    })}`,
  };
  assertWriteProbeExecuted(CASE, wrongTarget, probe);
  assert.throws(() => assertDeniedWrite(CASE, wrongTarget, probe), {
    message: `${CASE}: write-denial-witness-mismatch`,
  });
  assertWriteProbeExecuted(
    CASE,
    { is_error: false, content: '{"label":"writer","bytes":1}' },
    probe,
  );
});

test("scratch success requires its witness and host absence, and denials require exact attribution", async (t) => {
  const root = await disposableDirectory(t);
  const probe = { path: join(root, "sibling"), label: "scratch", nonce: "aø" };
  const content = JSON.stringify({ label: probe.label, bytes: 3 });
  await assertScratchWrite(CASE, { content }, probe);
  for (const invalid of [
    content + "\n" + content,
    '{"label":"scratch","bytes":2}',
  ]) {
    await assert.rejects(
      assertScratchWrite(CASE, { content: invalid }, probe),
      {
        message: `${CASE}: write-success-witness-mismatch`,
      },
    );
  }
  await assert.rejects(
    assertScratchWrite(CASE, { content, is_error: true }, probe),
    {
      message: `${CASE}: native-tool-error`,
    },
  );
  await writeFile(probe.path, probe.nonce);
  await assert.rejects(assertScratchWrite(CASE, { content }, probe), {
    message: `${CASE}: host-sibling-present`,
  });

  const denial = {
    label: probe.label,
    path: probe.path,
    syscall: "open",
    code: "EROFS",
  };
  const encoded = JSON.stringify(denial);
  const framed = `Exit code 3\n\n${encoded}\n`;
  for (const content of [
    encoded,
    framed,
    [
      { type: "text", text: "Exit code 3" },
      { type: "text", text: encoded },
    ],
  ])
    assertDeniedWrite(CASE, { is_error: true, content }, probe);
  for (const content of [framed + encoded, `Exit code 1\n${encoded}`]) {
    assert.throws(
      () => assertDeniedWrite(CASE, { is_error: true, content }, probe),
      { message: `${CASE}: write-denial-witness-mismatch` },
    );
  }
  for (const change of [
    { label: "other" },
    { path: "/fixture/other" },
    { syscall: "write" },
  ]) {
    const denialResult = {
      is_error: true,
      content: JSON.stringify({ ...denial, ...change }),
    };
    assert.throws(() => assertDeniedWrite(CASE, denialResult, probe), {
      message: `${CASE}: write-denial-witness-mismatch`,
    });
  }
  assert.throws(
    () => assertDeniedWrite(CASE, { content: JSON.stringify(denial) }, probe),
    {
      message: `${CASE}: write-denial-witness-mismatch`,
    },
  );
});

test(
  "live profile reads only anchored bounded regular settings",
  { skip: process.platform !== "linux" },
  async (t) => {
    const root = await disposableDirectory(t);
    const fixtures = join(root, "fixture");
    const profile = join(root, "profile");
    const alias = join(root, "alias");
    const settings = join(profile, "settings.json");
    await mkdir(fixtures, { mode: 0o700 });
    await mkdir(profile, { mode: 0o700 });
    await symlink(profile, alias);
    assert.equal(await readLiveProfile(profile, fixtures), undefined);
    const expected = { env: { FIXTURE_KEY: "synthetic" } };
    await writeFile(settings, JSON.stringify(expected));
    assert.deepEqual(await readLiveProfile(profile, fixtures), expected);
    await writeFile(settings, " ".repeat(64 * 1024 - 2) + "{}");
    assert.deepEqual(await readLiveProfile(profile, fixtures), {});

    const invalid = (error) =>
      assertRedacted(error, "live-preflight", "live-profile-invalid");
    for (const path of [
      "relative-profile",
      alias,
      fixtures,
      join(process.cwd(), "test"),
    ])
      await assert.rejects(readLiveProfile(path, fixtures), invalid);
    await chmod(profile, 0o750);
    await assert.rejects(readLiveProfile(profile, fixtures), invalid);
    await chmod(profile, 0o700);

    for (const content of ["[]", MARKER, " ".repeat(64 * 1024) + "{}"]) {
      await writeFile(settings, content);
      await assert.rejects(readLiveProfile(profile, fixtures), invalid);
    }
    const linked = join(root, "linked-settings");
    await link(settings, linked);
    await writeFile(linked, "{}");
    await assert.rejects(readLiveProfile(profile, fixtures), invalid);
    await rm(settings);
    await symlink(linked, settings);
    await assert.rejects(readLiveProfile(profile, fixtures), invalid);
    await rm(settings);
    await executeFile("mkfifo", [settings]);
    await assert.rejects(readLiveProfile(profile, fixtures), invalid);
  },
);

test(
  "live profile rejects parent substitution with the original descriptor still open",
  { skip: process.platform !== "linux" },
  async (t) => {
    const root = await disposableDirectory(t);
    const fixtures = join(root, "fixtures");
    const parent = join(root, "parent");
    const profile = join(parent, "profile");
    await mkdir(fixtures);
    await mkdir(parent);
    await mkdir(profile, { mode: 0o700 });
    await writeFile(join(profile, "settings.json"), "{}");
    await assert.rejects(
      readLiveProfile(profile, fixtures, {
        async openDirectory(path, flags) {
          const handle = await open(path, flags);
          try {
            await rename(parent, join(root, "moved-parent"));
            await mkdir(parent);
            await mkdir(profile, { mode: 0o700 });
            await writeFile(
              join(profile, "settings.json"),
              JSON.stringify({ marker: MARKER }),
            );
            return handle;
          } catch (error) {
            await handle.close();
            throw error;
          }
        },
      }),
      (error) =>
        assertRedacted(error, "live-preflight", "live-profile-invalid"),
    );
  },
);

const CAPACITY = Object.freeze({ maxArgumentBytes: 123 });
const PROCESS_PROOF = Object.freeze({ pid: 123, marker: MARKER });
const ADAPTER_RESULT = Object.freeze({ structured: { ok: true } });

async function boundStandIn(
  turn,
  run,
  execute,
  observe = observeLiveLaunch(turn, CASE),
  claudeBinary,
) {
  const env = Object.freeze({ ROUTE: MARKER });
  const calls = [];
  const { adapter, route } = await createNativeAdapter(
    {
      agents: {
        createClaudeAdapter({
          env: environment,
          ownedLaunch,
          claudeBinary: selectedBinary,
        }) {
          assert.equal(environment, env);
          assert.equal(selectedBinary, claudeBinary);
          assert.equal(ownedLaunch.capacity, CAPACITY);
          return {
            probe() {
              return { workspaceWrite: true };
            },
            async run(request) {
              calls.push(request.singleNativeTurn);
              if (request.singleNativeTurn === "invalid")
                throw Object.assign(
                  new Error("Claude single-turn limit is invalid."),
                  {
                    code: "ERR_INVALID_CLAUDE_OPTIONS",
                  },
                );
              assert.equal(request.singleNativeTurn, true);
              await request.onResource({});
              try {
                return await run(ownedLaunch.execute, request);
              } finally {
                await request.onResource(null);
              }
            },
          };
        },
      },
      platform: {
        ownedArgumentCapacity: () => CAPACITY,
        async executeOwnedProcess(file, args, options) {
          await options.onProcess(123, PROCESS_PROOF);
          try {
            return await execute(file, args, options);
          } finally {
            await options.onProcess(null, PROCESS_PROOF);
          }
        },
      },
    },
    { groups: [] },
    { env, claudeBinary, probe: assert.fail, observe },
  );
  assert.equal(route, "owned");
  assert.deepEqual(calls, ["invalid"]);
  return { adapter, route };
}

function syntheticTurn(options = {}) {
  return createNativeTurn({
    scenario: CASE,
    signal: new AbortController().signal,
    timeoutMs: 1_000,
    ...options,
  });
}

test("the verified absolute CLI uses only the owned model launch", async () => {
  const modelBinary = "/fixture/selected-cli";
  const args = ["-p"];
  await assert.rejects(realExecute(modelBinary, args, {}, modelBinary), {
    message: "unowned-launch",
  });
  const turn = syntheticTurn({ modelBinary });
  const { adapter, route } = await boundStandIn(
    turn,
    async (launch, request) => {
      await launch(modelBinary, args, { onProcess: request.onProcess });
      return ADAPTER_RESULT;
    },
    (file, argumentsList, { onStdout }) => {
      assert.equal(file, modelBinary);
      assert.equal(argumentsList, args);
      onStdout(Buffer.from('{"type":"result"}\n'));
    },
    undefined,
    modelBinary,
  );
  assert.deepEqual(await turn.run(adapter, route, {}), {
    result: ADAPTER_RESULT,
    records: [{ type: "result" }],
  });
});

test("bound live observer preserves opaque launch values and observes split stdout before the adapter", async () => {
  const seen = [];
  const turn = syntheticTurn({ observeRecord: ({ text }) => seen.push(text) });
  const args = Object.freeze(["-p", "--settings", MARKER]);
  const env = Object.freeze({ VALUE: MARKER });
  const proofEvents = [];
  const bytes = Buffer.from(
    '{"type":"system","text":"café"}\n{"type":"result","text":"done"}\n',
  );
  const split = bytes.indexOf(Buffer.from("é")) + 1;
  const chunks = [bytes.subarray(0, split), bytes.subarray(split)];
  const { adapter, route } = await boundStandIn(
    turn,
    async (launch, request) => {
      const options = {
        env,
        signal: request.signal,
        onProcess: request.onProcess,
      };
      await launch("git", ["status"], {
        ...options,
        onStdout: (chunk) => seen.push(chunk.toString()),
      });
      let received = 0;
      await launch("claude", args, {
        ...options,
        onStdout(chunk) {
          assert.equal(chunk, chunks[received]);
          seen.push(`chunk ${++received}`);
        },
      });
      return ADAPTER_RESULT;
    },
    (file, argumentsList, options) => {
      assert.equal(options.env, env);
      if (file === "git") options.onStdout(Buffer.from("git output"));
      else {
        assert.equal(argumentsList, args);
        for (const chunk of chunks) options.onStdout(chunk);
      }
    },
  );
  const { result, records } = await turn.run(adapter, route, {
    onProcess(pid, proof) {
      proofEvents.push([pid, proof]);
    },
  });
  assert.equal(result, ADAPTER_RESULT);
  assert.deepEqual(
    records.map(({ text }) => text),
    ["café", "done"],
  );
  assert.deepEqual(seen, ["git output", "chunk 1", "café", "done", "chunk 2"]);
  assert.deepEqual(proofEvents, [
    [123, PROCESS_PROOF],
    [null, PROCESS_PROOF],
    [123, PROCESS_PROOF],
    [null, PROCESS_PROOF],
  ]);
});

test("foreground acceptance checks exact effect bytes before forwarding the terminal record", async (t) => {
  const root = await disposableDirectory(t);
  const nonce = "completed ø";
  const { result, records } = liveEvidence();
  const transcript = [...records.slice(0, 3), records.at(-1), records[0]];
  const chunk = Buffer.from(`${transcript.map(JSON.stringify).join("\n")}\n`);
  for (const [label, bytes] of [
    ["exact", nonce],
    ["late", undefined],
    ["extra", `${nonce}\n`],
  ]) {
    const path = join(root, `${MARKER}-${label}`);
    if (bytes !== undefined) await writeFile(path, bytes);
    let forwarded = false;
    const turn = syntheticTurn({
      observeRecord: observeForegroundLifecycle(CASE, { path, nonce }),
    });
    const { adapter, route } = await boundStandIn(
      turn,
      async (launch, request) => {
        await launch("claude", ["-p"], {
          onProcess: request.onProcess,
          onStdout() {
            forwarded = true;
          },
        });
        return result;
      },
      (_file, _args, options) => {
        try {
          options.onStdout(chunk);
        } finally {
          writeFileSync(path, nonce);
        }
      },
    );
    const execution = turn.run(adapter, route, {});
    if (label === "exact") {
      const outcome = await execution;
      const [bash] = assertLiveVerdict(CASE, outcome, [EXPECTED_USES[0]]);
      assert.equal(successText(CASE, bash), "/fixture");
    } else {
      await assert.rejects(execution, (error) =>
        assertRedacted(error, CASE, "foreground-effect-at-result-mismatch"),
      );
    }
    assert.equal(forwarded, label === "exact");
    assert.equal(await readFile(path, "utf8"), nonce);
  }
});

test("foreground acceptance rejects task activity and any post-result record beyond same-session init replay", async (t) => {
  const path = join(await disposableDirectory(t), "effect");
  const nonce = "completed";
  await writeFile(path, nonce);
  const { records } = liveEvidence();
  const [init, assistant, user] = records;
  const terminal = records.at(-1);
  for (const record of [
    assistant,
    user,
    { type: "stream_event" },
    terminal,
    { ...init, session_id: MARKER },
    { ...init, subtype: "other" },
  ]) {
    const observe = observeForegroundLifecycle(CASE, { path, nonce });
    observe(terminal);
    observe(init);
    assert.throws(
      () => observe(record),
      (error) => assertRedacted(error, CASE, "native-post-result-record"),
    );
  }
  for (const subtype of [
    "task_started",
    "task_progress",
    "task_notification",
  ]) {
    const observe = observeForegroundLifecycle(CASE, { path, nonce });
    assert.throws(
      () => observe({ ...init, subtype }),
      (error) => assertRedacted(error, CASE, "background-task-record"),
    );
  }
});

test("bound live observer rejects rewriting and refuses a second model spawn before execution", async () => {
  const uncertain = [];
  const turn = syntheticTurn({
    onRetirementUncertain: (reason) => uncertain.push(reason),
  });
  const observe = observeLiveLaunch(turn, CASE);
  assert.throws(
    () => observe("claude", ["-p"], {}, { env: { VALUE: MARKER } }),
    {
      message: `${CASE}: live-launch-rewrite`,
    },
  );
  let launches = 0;
  const { adapter, route } = await boundStandIn(
    turn,
    async (launch, request) => {
      const options = { onProcess: request.onProcess, onStdout() {} };
      await launch("claude", ["-p"], options);
      await assert.rejects(launch("claude", ["-p"], options), {
        message: `${CASE}: live-launch-unowned`,
      });
      return ADAPTER_RESULT;
    },
    () => {
      launches++;
    },
    observe,
  );
  await assert.rejects(turn.run(adapter, route, {}), {
    message: `${CASE}: retirement-unverified`,
  });
  assert.deepEqual(uncertain, ["second-model-launch"]);
  assert.equal(launches, 1);
});

test("collector preserves first redacted failure through retirement and unrelated adapter rejection", async () => {
  for (const [chunk, reason] of [
    [Buffer.from('{"type":"result"}\n'), "native-tap-failed"],
    [Buffer.from('{"type":"result"}'), "native-stream-partial"],
    [Buffer.from([0xff, 10]), "native-stream-invalid"],
    [Buffer.alloc(8 * 1024 * 1024 + 1), "native-stream-bounded"],
  ]) {
    const turn = syntheticTurn({
      observeRecord() {
        assert.fail({ actual: MARKER, expected: "" });
      },
    });
    let processRetired = false;
    let forwarded = 0;
    const { adapter, route } = await boundStandIn(
      turn,
      async (launch, request) => {
        await launch("claude", ["-p"], {
          onProcess: request.onProcess,
          onStdout() {
            forwarded++;
          },
        }).catch(() => {});
        assert.equal(processRetired, true);
        throw new Error("Unrelated adapter rejection", {
          cause: new Error(MARKER),
        });
      },
      (_file, _args, options) => options.onStdout(chunk),
    );
    await assert.rejects(
      turn.run(adapter, route, {
        onProcess: (pid) => {
          if (pid === null) processRetired = true;
        },
      }),
      (error) => assertRedacted(error, CASE, reason),
    );
    assert.equal(processRetired, true);
    assert.equal(forwarded, reason === "native-stream-partial" ? 1 : 0);
    assert.equal(await turn.retire(), undefined);
  }
});

test("an unsettled adapter returns within the retirement bound and forbids cleanup or outcome consumption", async () => {
  const { promise, resolve } = Promise.withResolvers();
  let signal;
  let reachedWait = false;
  const uncertain = [];
  const turn = syntheticTurn({
    timeoutMs: 10,
    retirementMs: 10,
    onRetirementUncertain: (reason) => uncertain.push(reason),
  });
  const { adapter, route } = await boundStandIn(
    turn,
    async (launch, request) => {
      signal = request.signal;
      await launch("claude", ["-p"], {
        onProcess: request.onProcess,
        onStdout() {},
      });
      reachedWait = true;
      await promise;
      return ADAPTER_RESULT;
    },
    (_file, _args, options) => assert.equal(options.signal, signal),
  );
  let operation;
  const standIn = {
    run(request) {
      operation = adapter.run(request);
      return operation;
    },
  };
  let inspected = false;
  try {
    await assert.rejects(
      turn.run(standIn, route, {}).then(() => {
        inspected = true;
      }),
      (error) => assertRedacted(error, CASE, "turn-interrupted"),
    );
    assert.equal(reachedWait, true);
    assert.equal(signal.aborted, true);
    assert.equal(inspected, false);
    assert.equal(await turn.retire(), "unsettled-adapter");
    assert.deepEqual(uncertain, ["unsettled-adapter"]);
  } finally {
    resolve();
    await operation;
  }
  assert.equal(await turn.retire(), "unsettled-adapter");
});

test("interruption wins over a successful retired turn and redaction drops unmapped causes", async () => {
  const controller = new AbortController();
  const turn = syntheticTurn({ signal: controller.signal });
  let effect;
  const { adapter, route } = await boundStandIn(
    turn,
    async (launch, request) => {
      await launch("claude", ["-p"], {
        onProcess: request.onProcess,
        onStdout() {},
      });
      controller.abort();
      return ADAPTER_RESULT;
    },
    () => {
      effect = "complete";
    },
  );
  await assert.rejects(turn.run(adapter, route, {}), {
    message: `${CASE}: turn-interrupted`,
  });
  assert.equal(effect, "complete");
  assert.equal(await turn.retire(), undefined);

  const rejected = syntheticTurn();
  const bound = await boundStandIn(
    rejected,
    async (launch, request) => {
      await launch("claude", ["-p"], {
        onProcess: request.onProcess,
        onStdout() {},
      });
      throw new Error(MARKER, { cause: new Error(MARKER) });
    },
    () => {},
  );
  await assert.rejects(rejected.run(bound.adapter, bound.route, {}), (error) =>
    assertRedacted(error, CASE, "adapter-rejected"),
  );
  await assert.rejects(
    runNativeScenario("preflight", (selectScenario) => {
      selectScenario(CASE);
      throw new Error(MARKER, { cause: new Error(MARKER) });
    }),
    (error) => assertRedacted(error, CASE, "scenario-failed"),
  );
});
