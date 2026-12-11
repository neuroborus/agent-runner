import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { watch } from "node:fs";
import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { temporaryRoots } from "../scripts/test-storage.js";
import {
  processIsAlive,
  readProcessIdentity,
} from "../src/platform/process-facts/index.js";
import { STORAGE_PATHS } from "../src/trusted-validation/resources.js";

const execute = promisify(execFile);
const script = fileURLToPath(new URL("../scripts/test.js", import.meta.url));
const batchScript = fileURLToPath(
  new URL("../scripts/test-batch.js", import.meta.url),
);
const REGISTRATION_FAILED_AFTER_RETIREMENT = 73;
const hasOrderedBatch =
  process.platform === "linux" &&
  process.arch === "x64" &&
  ["24.0.0", "24.14.0", "24.22.1"].includes(process.versions.node);

test("temporary roots honor overrides without filtering or fallback", () => {
  for (const override of ["test-storage", "/run/agent-runner/scratch"]) {
    assert.deepEqual(
      temporaryRoots({
        override,
        runtimeRoot: "/run/user/1000",
        systemRoot: "/tmp",
      }),
      [resolve(override)],
    );
  }
});

test("temporary roots preserve ordinary host ordering", () => {
  assert.deepEqual(
    temporaryRoots({ runtimeRoot: "/run/user/1000", systemRoot: "/tmp" }),
    ["/run/user/1000", "/tmp"],
  );
  assert.deepEqual(temporaryRoots({ override: "", systemRoot: "/var/tmp" }), [
    "/var/tmp",
  ]);
  assert.deepEqual(
    temporaryRoots({
      runtimeRoot: "/run/agent-runner-other",
      systemRoot: "/run/agent-runner-other/tmp",
    }),
    ["/run/agent-runner-other", "/run/agent-runner-other/tmp"],
  );
});

test("temporary roots replace reserved system storage and drop reserved runtime storage", () => {
  assert.deepEqual(temporaryRoots({ systemRoot: "/run/agent-runner" }), [
    "/tmp",
  ]);
  assert.deepEqual(
    temporaryRoots({
      runtimeRoot: "/run/user/1000",
      systemRoot: "/run/agent-runner/scratch",
    }),
    ["/run/user/1000", "/tmp"],
  );
  assert.deepEqual(
    temporaryRoots({
      runtimeRoot: "/run/agent-runner/scratch/nested",
      systemRoot: "/var/tmp",
    }),
    ["/var/tmp"],
  );
});

test("temporary roots reject every fixed trusted storage mount", () => {
  for (const root of Object.values(STORAGE_PATHS)) {
    assert.deepEqual(temporaryRoots({ runtimeRoot: root, systemRoot: root }), [
      "/tmp",
    ]);
  }
});

test("test command partitions coverage, propagates failures, and cleans private storage", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "test-command-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const storage = join(root, "scratch");
  await Promise.all([mkdir(join(root, "test")), mkdir(storage)]);
  for (const [file, name, fails] of [
    ["fast.test.js", "fast", false],
    ["timing.slow.test.js", "timed-slow", false],
    ["recovery.slow.test.js", "slow", true],
  ]) {
    await writeFile(
      join(root, "test", file),
      `
import test from "node:test";
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
test("${name} boundary", () => {
  writeFileSync("${name}.ran", process.env.TMPDIR);
  assert.equal(${fails}, false, "deliberate command failure");
});
`,
    );
  }
  const env = { ...process.env, AGENT_RUNNER_TEST_TMPDIR: storage };
  delete env.NODE_TEST_CONTEXT;
  delete env.AGENT_RUNNER_SCRATCH;
  const run = (...args) =>
    execute(process.execPath, [script, ...args], { cwd: root, env });

  const fast = await run();
  assert.match(fast.stderr, /Tests: 1 files/u);
  assert.match(fast.stdout, /^\.+\n$/u);
  assert.ok(
    (await readFile(join(root, "fast.ran"), "utf8")).startsWith(storage + "/"),
  );
  await assert.rejects(readFile(join(root, "slow.ran")), { code: "ENOENT" });
  assert.deepEqual(await readdir(storage), []);

  await assert.rejects(run("--slow"), (error) => {
    assert.equal(error.code, 1);
    assert.match(
      error.stdout,
      /^✔ (?:timed-slow boundary|test\/timing\.slow\.test\.js) \(\d+(?:\.\d+)?(?:ms|s)\)$/mu,
    );
    assert.match(error.stdout, /slow boundary/u);
    assert.match(error.stdout, /deliberate command failure/u);
    assert.match(error.stdout, /AssertionError/u);
    assert.match(error.stdout, /at TestContext/u);
    assert.match(
      error.stderr,
      /Failure diagnostics: test\/recovery\.slow\.test\.js/u,
    );
    return true;
  });
  await Promise.all([
    readFile(join(root, "slow.ran")),
    readFile(join(root, "timed-slow.ran")),
  ]);
  assert.deepEqual(await readdir(storage), []);
  await run("test/fast.test.js");
  assert.deepEqual(await readdir(storage), []);

  await assert.rejects(
    execute(process.execPath, [script], {
      cwd: root,
      env: { ...env, AGENT_RUNNER_TEST_TMPDIR: join(root, "missing") },
    }),
    { code: 1 },
  );
});

test("the ordinary primary batch starts priority files once and keeps literal and shard fallbacks", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "test-order-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const storage = join(root, "storage");
  await mkdir(storage);
  const priorities = [
    "pipelines/plan-execution/test/replacement-execution.test.js",
    "test/agents/claude.test.js",
    "pipelines/plan-execution/test/convergence-and-finalization.test.js",
    "test/runner-directory.test.js",
    "test/runner-authoring.test.js",
    "test/runner-audit-publication.test.js",
    "test/agents/codex.test.js",
    "test/state/journal-checkpoints.test.js",
  ];
  const remainder = ["test/a.test.js", "test/z.test.js"];
  const primary = [...priorities, ...remainder].sort();
  const containment = "test/platform/owned-process.test.js";
  const bracketed = "test/z[a].test.js";
  const makeFixture = async (path) => {
    await mkdir(dirname(join(root, path)), { recursive: true });
    await writeFile(
      join(root, path),
      `require("node:fs").appendFileSync("started", ${JSON.stringify(path + "\n")});\n`,
    );
  };
  await Promise.all([...primary, containment].map(makeFixture));
  const probe = join(root, "probe.cjs");
  const observe = join(root, "observe.cjs");
  // Give the fixture one worker and observe exactly what the launcher selects.
  await writeFile(
    probe,
    `const childProcess = require("node:child_process");
const { appendFileSync } = require("node:fs");
const spawnSync = childProcess.spawnSync;
require("node:os").availableParallelism = () => 1;
childProcess.spawnSync = (command, args, options) => {
  if (command === process.execPath) {
    appendFileSync("vectors", JSON.stringify(args) + "\\n");
    if (args[1] === ${JSON.stringify(batchScript)}) {
      args = [args[0], "--require", ${JSON.stringify(observe)}, ...args.slice(1)];
    }
  }
  return spawnSync(command, args, options);
};
require("node:module").syncBuiltinESMExports();
`,
  );
  await writeFile(
    observe,
    `if (process.env.NODE_TEST_CONTEXT === undefined) {
  const test = require("node:test");
  const { appendFileSync } = require("node:fs");
  const { relative } = require("node:path");
  const run = test.run;
  test.run = (options) => {
    const stream = run(options);
    stream.on("test:dequeue", ({ nesting, file }) => {
      if (nesting === 0) appendFileSync("dequeued", relative(process.cwd(), file) + "\\n");
    });
    return stream;
  };
  require("node:module").syncBuiltinESMExports();
}
`,
  );
  const env = { ...process.env, AGENT_RUNNER_TEST_TMPDIR: storage };
  for (const name of Object.keys(env)) {
    if (name.startsWith("NODE_") || name === "AGENT_RUNNER_SCRATCH")
      delete env[name];
  }
  const cli = (...paths) => [
    "--test",
    "--test-concurrency=1",
    "--test-reporter=dot",
    ...paths,
  ];
  const run = async ({ paths = [], envOverrides = {}, slow = false } = {}) => {
    const logs = ["vectors", "started", "dequeued"];
    await Promise.all(logs.map((name) => writeFile(join(root, name), "")));
    await execute(
      process.execPath,
      ["--require", probe, script, ...(slow ? ["--slow"] : []), ...paths],
      { cwd: root, env: { ...env, ...envOverrides }, timeout: 10_000 },
    );
    assert.deepEqual(await readdir(storage), []);
    const [vectors, started, dequeued] = await Promise.all(
      logs.map(async (name) =>
        (await readFile(join(root, name), "utf8")).split("\n").filter(Boolean),
      ),
    );
    return {
      vectors: vectors.map((line) => JSON.parse(line)),
      started,
      dequeued,
    };
  };

  const expectedOrder = hasOrderedBatch
    ? [...priorities, ...remainder]
    : primary;
  assert.deepEqual(await run(), {
    vectors: [
      hasOrderedBatch
        ? ["--test-concurrency=1", batchScript, ...expectedOrder]
        : cli(...primary),
      cli(containment),
    ],
    started: [...expectedOrder, containment],
    dequeued: hasOrderedBatch ? expectedOrder : [],
  });
  assert.deepEqual(
    await run({ envOverrides: { NODE_OPTIONS: "--test-shard=1/2" } }),
    {
      vectors: [cli(...primary), cli(containment)],
      started: [...primary.filter((_, index) => index % 2 === 0), containment],
      dequeued: [],
    },
  );
  await makeFixture(bracketed);
  assert.deepEqual((await run()).vectors, [
    cli(...[...primary, bracketed].sort()),
    cli(containment),
  ]);
  await makeFixture("test/index.js");
  for (const path of [remainder[0], "test", "test/*.test.js"]) {
    assert.deepEqual((await run({ paths: [path] })).vectors, [cli(path)]);
  }
  const slowPath = "test/selected.slow.test.js";
  await makeFixture(slowPath);
  for (const paths of [[], [slowPath]]) {
    assert.deepEqual(await run({ paths, slow: true }), {
      vectors: [
        ["--test", "--test-concurrency=1", "--test-reporter=spec", slowPath],
      ],
      started: [slowPath],
      dequeued: [],
    });
  }
  for (const path of [...primary, bracketed]) await rm(join(root, path));
  assert.deepEqual(await run(), {
    vectors: [cli(containment)],
    started: [containment],
    dequeued: [],
  });
});

async function beforeDeadline(promise, message) {
  let timeout;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timeout = setTimeout(() => reject(new Error(message)), 10_000);
      }),
    ]);
  } finally {
    clearTimeout(timeout);
  }
}

async function isSameProcess({ pid, identity }) {
  assert.ok(
    identity?.bootId && identity.startTicks,
    "Missing process identity.",
  );
  const current = await readProcessIdentity(pid);
  if (current === null) {
    assert.ok(!processIsAlive(pid), `Cannot verify fixture process ${pid}.`);
    return false;
  }
  return (
    current.bootId === identity.bootId &&
    current.startTicks === identity.startTicks
  );
}

async function waitForRetirement(processRecord) {
  const deadline = performance.now() + 5_000;
  while (await isSameProcess(processRecord)) {
    if (performance.now() >= deadline) {
      throw new Error(`Fixture process ${processRecord.pid} did not retire.`);
    }
    await delay(20);
  }
}

async function signalFixture(processRecord, signal) {
  if (!(await isSameProcess(processRecord))) return;
  try {
    process.kill(processRecord.pid, signal);
  } catch (error) {
    if (error.code !== "ESRCH") throw error;
  }
}

test(
  "interrupting the ordered batch retires a default-disposition worker",
  { skip: !hasOrderedBatch },
  async (t) => {
    const root = await mkdtemp(join(tmpdir(), "test-batch-interrupt-"));
    let runner;
    let finished;
    let watcher;
    const readWorker = async () => {
      try {
        const worker = JSON.parse(
          await readFile(join(root, "worker.json"), "utf8"),
        );
        assert.ok(worker?.identity, "Worker launch was not registered.");
        return worker;
      } catch (error) {
        if (error.code !== "ENOENT") throw error;
        const files = await readdir(root);
        assert.ok(
          !files.includes("worker-starting"),
          "Worker launch was not registered.",
        );
        return null;
      }
    };
    t.after(async () => {
      watcher?.close();
      let outcome;
      if (runner) {
        await signalFixture(runner, "SIGTERM");
        try {
          outcome = await beforeDeadline(
            finished,
            "Batch did not finish during cleanup.",
          );
        } catch {
          await signalFixture(runner, "SIGKILL");
          outcome = await beforeDeadline(
            finished,
            "Batch did not exit after SIGKILL.",
          );
        }
      }
      if (outcome?.code !== REGISTRATION_FAILED_AFTER_RETIREMENT) {
        const worker = await readWorker();
        if (worker) {
          await signalFixture(worker, "SIGKILL");
          await waitForRetirement(worker);
        }
      }
      await rm(root, { recursive: true, force: true });
    });
    const register = join(root, "register.cjs");
    // Record custody in the batch process before the worker reports readiness.
    // The test-only exit code proves retirement through the owned child handle
    // when the registration cannot be published.
    await writeFile(
      register,
      `if (process.env.NODE_TEST_CONTEXT === undefined) {
  const { ChildProcess } = require("node:child_process");
  const { readFileSync, renameSync, writeFileSync } = require("node:fs");
  const spawn = ChildProcess.prototype.spawn;
  ChildProcess.prototype.spawn = function (options) {
    const bootId = readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
    writeFileSync("worker-starting", "", { flag: "wx" });
    const result = spawn.call(this, options);
    try {
      const stat = readFileSync("/proc/" + this.pid + "/stat", "utf8");
      const startTicks = stat.slice(stat.lastIndexOf(")") + 2).trim().split(/\\s+/u)[19];
      if (!startTicks) throw new Error("Missing worker identity.");
      writeFileSync("worker.tmp", JSON.stringify({ pid: this.pid, identity: { bootId, startTicks } }));
      renameSync("worker.tmp", "worker.json");
    } catch {
      this.once("exit", () => {
        process.once("exit", () => {
          process.exitCode = ${REGISTRATION_FAILED_AFTER_RETIREMENT};
        });
      });
      // Return the spawn result so node:test can finish attaching its listeners.
      queueMicrotask(() => this.kill("SIGTERM"));
    }
    return result;
  };
}
`,
    );
    await writeFile(
      join(root, "waiting.test.mjs"),
      `import { writeFileSync } from "node:fs";
setInterval(() => {}, 60_000);
writeFileSync("ready", "");
`,
    );
    const ready = Promise.withResolvers();
    const pending = new Set(["ready", "worker.json"]);
    watcher = watch(root, (event, path) => {
      if (event === "rename" && pending.delete(path) && pending.size === 0)
        ready.resolve();
    });
    const outcome = Promise.withResolvers();
    const child = execFile(
      process.execPath,
      [
        "--test-concurrency=1",
        "--require",
        register,
        batchScript,
        "waiting.test.mjs",
      ],
      { cwd: root, env: { TMPDIR: root, NO_COLOR: "1" } },
      (error, stdout, stderr) => {
        outcome.resolve({
          code: error?.code,
          signal: error?.signal,
          stdout,
          stderr,
        });
      },
    );
    finished = outcome.promise;
    runner = { pid: child.pid, identity: await readProcessIdentity(child.pid) };
    assert.ok(runner.identity);
    await beforeDeadline(
      Promise.race([
        ready.promise,
        finished.then((result) => {
          assert.notEqual(
            result.code,
            REGISTRATION_FAILED_AFTER_RETIREMENT,
            "Worker registration failed before readiness.",
          );
          assert.fail(
            `Batch exited before worker readiness: ${JSON.stringify(result)}`,
          );
        }),
      ]),
      "Worker did not report readiness.",
    );
    const worker = await readWorker();
    assert.ok(worker);
    assert.ok(await isSameProcess(worker));
    assert.ok(await isSameProcess(runner));
    await signalFixture(runner, "SIGTERM");
    assert.deepEqual(
      await beforeDeadline(finished, "Interrupted batch did not exit."),
      {
        code: 1,
        signal: null,
        stdout: "",
        stderr: "",
      },
    );
    await waitForRetirement(worker);
  },
);

test("requested reports collect original failures from both fast batches and selected slow files without nested overwrite", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "test-command-report-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const storage = join(root, "storage");
  const scratch = join(root, "scratch");
  const attribution = join(scratch, ".agent-runner-test-attribution");
  await Promise.all([
    mkdir(join(root, "test/platform"), { recursive: true }),
    mkdir(storage),
    mkdir(attribution, { recursive: true, mode: 0o700 }),
  ]);
  const request = { nonce: "a".repeat(64), commandIdentity: "b".repeat(64) };
  const reset = async () => {
    await rm(join(attribution, "claim"), { force: true });
    for (const [name, value] of [
      ["request", request],
      ["report", { ...request, locations: [] }],
    ]) {
      await writeFile(join(attribution, name), JSON.stringify(value), {
        mode: 0o600,
      });
    }
  };
  await reset();
  for (const file of [
    "first.test.js",
    "second.test.js",
    "third.test.js",
    "platform/owned-process.test.js",
    "trusted-validation.test.js",
    "selected.slow.test.js",
    "nested.slow.test.js",
  ]) {
    const body =
      file === "selected.slow.test.js"
        ? `test("private failure title", () => {
  if (process.env.NODE_TEST_CONTEXT) assert.fail("private assertion value");
  appendFileSync(${JSON.stringify(join(root, "diagnostic-passed"))}, "passed\\n");
});`
        : `writeSync(2, "private fixture output\\n");
process.exit(1);`;
    await writeFile(
      join(root, "test", file),
      `
import test from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, writeSync } from "node:fs";
appendFileSync(${JSON.stringify(join(root, "invocations"))}, ${JSON.stringify(file + "\n")});
${body}
`,
    );
  }
  await writeFile(
    join(root, "test/first.test.js"),
    `
import { spawnSync } from "node:child_process";
import { strictEqual } from "node:assert";
const env = { ...process.env };
delete env.NODE_TEST_CONTEXT;
const nested = spawnSync(process.execPath, [${JSON.stringify(script)}, "test/nested.slow.test.js"], { env, stdio: "ignore" });
strictEqual(nested.status, 1);
` + (await readFile(join(root, "test/first.test.js"), "utf8")),
  );
  const env = {
    ...process.env,
    AGENT_RUNNER_TEST_TMPDIR: storage,
    AGENT_RUNNER_SCRATCH: scratch,
  };
  delete env.NODE_TEST_CONTEXT;
  const run = (...args) =>
    execute(process.execPath, [script, ...args], { cwd: root, env });
  await assert.rejects(run(), (error) => {
    assert.equal(error.code, 1);
    assert.equal(error.stdout, "");
    assert.equal((error.stderr.match(/Test batch:/gu) ?? []).length, 2);
    assert.doesNotMatch(error.stderr, /private|Failure diagnostics/u);
    return true;
  });
  const fast = JSON.parse(await readFile(join(attribution, "report"), "utf8"));
  assert.deepEqual(
    fast.locations,
    [
      "test/first.test.js",
      "test/second.test.js",
      "test/third.test.js",
      "test/platform/owned-process.test.js",
    ].map((path) => ({ path, line: 1, column: 1, class: "test-failure" })),
  );
  const invocations = (await readFile(join(root, "invocations"), "utf8"))
    .trim()
    .split("\n")
    .sort();
  assert.deepEqual(invocations, [
    "first.test.js",
    "nested.slow.test.js",
    "platform/owned-process.test.js",
    "second.test.js",
    "third.test.js",
    "trusted-validation.test.js",
  ]);
  assert.deepEqual(await readdir(storage), []);

  await reset();
  await assert.rejects(run("--slow", "test/selected.slow.test.js"), (error) => {
    assert.equal(error.code, 1);
    assert.equal(error.stdout, "");
    assert.match(error.stderr, /Tests: 1 files/u);
    return true;
  });
  const text = await readFile(join(attribution, "report"), "utf8");
  const slow = JSON.parse(text);
  assert.equal(slow.nonce, request.nonce);
  assert.equal(slow.commandIdentity, request.commandIdentity);
  assert.deepEqual(
    slow.locations.map(({ path, class: kind }) => [path, kind]),
    [["test/selected.slow.test.js", "test-failure"]],
  );
  assert.doesNotMatch(text, /private|AssertionError|stack|stdout|stderr/u);
  const ordinaryEnv = { ...env };
  delete ordinaryEnv.AGENT_RUNNER_SCRATCH;
  await assert.rejects(
    execute(
      process.execPath,
      [script, "--slow", "test/selected.slow.test.js"],
      {
        cwd: root,
        env: ordinaryEnv,
      },
    ),
    (error) => {
      assert.equal(error.code, 1);
      assert.match(
        error.stderr,
        /Failure diagnostics: test\/selected\.slow\.test\.js/u,
      );
      return true;
    },
  );
  assert.equal(
    await readFile(join(root, "diagnostic-passed"), "utf8"),
    "passed\n",
  );
  assert.equal(await readFile(join(attribution, "report"), "utf8"), text);
  assert.deepEqual(await readdir(storage), []);
});
