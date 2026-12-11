import { spawnSync } from "node:child_process";
import {
  closeSync,
  globSync,
  lstatSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  statfsSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { claimTestAttribution } from "../src/trusted-validation/index.js";
import { temporaryRoots } from "./test-storage.js";

const CONTAINMENT_TESTS = new Set([
  "test/platform/owned-process.test.js",
  "test/trusted-validation.test.js",
]);

const PRIORITY_TESTS = [
  "pipelines/plan-execution/test/replacement-execution.test.js",
  "test/agents/claude.test.js",
  "pipelines/plan-execution/test/convergence-and-finalization.test.js",
  "test/runner-directory.test.js",
  "test/runner-authoring.test.js",
  "test/runner-audit-publication.test.js",
  "test/agents/codex.test.js",
  "test/state/journal-checkpoints.test.js",
];
const PROVEN_NODE_VERSIONS = new Set(["24.0.0", "24.14.0", "24.22.1"]);
const TEST_BATCH = fileURLToPath(new URL("./test-batch.js", import.meta.url));

function isLiteralTestFile(path) {
  if (
    !/^(?:[\w-][\w.-]*\/)+[\w-][\w.-]*\.test\.js$/u.test(path) ||
    path.split("/").includes("node_modules")
  ) {
    return false;
  }
  try {
    return lstatSync(path).isFile();
  } catch {
    return false;
  }
}

function canUseOrderedBatch(files) {
  return (
    process.platform === "linux" &&
    process.arch === "x64" &&
    PROVEN_NODE_VERSIONS.has(process.versions.node) &&
    [
      "AGENT_RUNNER_SCRATCH",
      "NODE_OPTIONS",
      "NODE_TEST_CONTEXT",
      "NODE_V8_COVERAGE",
      "NODE_COMPILE_CACHE",
      "NODE_DEBUG",
      "NODE_DEBUG_NATIVE",
    ].every((name) => process.env[name] === undefined) &&
    files.every(isLiteralTestFile)
  );
}

function prioritize(files) {
  const remaining = new Set(files);
  return [
    ...PRIORITY_TESTS.filter((path) => remaining.delete(path)),
    ...remaining,
  ];
}

function report(message) {
  writeSync(process.stderr.fd, `${message}\n`);
}

function forward(fd, output) {
  if (output.length > 0) writeSync(fd, output);
}

function runCaptured(argumentsList, outputPath, env) {
  const output = openSync(outputPath, "w");
  let result;
  try {
    result = spawnSync(process.execPath, argumentsList, {
      env,
      stdio: ["ignore", output, output],
    });
  } finally {
    closeSync(output);
  }
  const content = readFileSync(outputPath, "utf8");
  rmSync(outputPath);
  return { content, result };
}

// Keep the real filesystem and fsync calls without charging every fixture for
// physical-disk latency. Never change the runner's own storage policy.
function temporaryDirectory() {
  // /dev/shm is hidden by the owned-process namespace's private /dev mount.
  const runtimeDirectory =
    process.env.XDG_RUNTIME_DIR ??
    (process.platform === "linux"
      ? `/run/user/${process.getuid()}`
      : undefined);
  let memoryRoot;
  try {
    if (runtimeDirectory && statfsSync(runtimeDirectory).type === 0x01021994)
      memoryRoot = runtimeDirectory;
  } catch {
    // A runtime tmpfs is optional; the system temporary directory remains valid.
  }
  const roots = temporaryRoots({
    override: process.env.AGENT_RUNNER_TEST_TMPDIR,
    runtimeRoot: memoryRoot,
    systemRoot: tmpdir(),
  });
  for (const root of roots) {
    let directory;
    try {
      directory = mkdtempSync(join(root, "agent-runner-tests-"));
      const probe = join(directory, "executable-probe");
      writeFileSync(probe, "#!/bin/sh\nexit 0\n", { mode: 0o700 });
      if (spawnSync(probe).status !== 0) {
        throw new Error("Test storage must permit executable fixtures.");
      }
      rmSync(probe);
      return directory;
    } catch (error) {
      if (directory) rmSync(directory, { recursive: true, force: true });
      if (process.env.AGENT_RUNNER_TEST_TMPDIR) throw error;
    }
  }
  throw new Error("No writable, executable temporary test directory.");
}

const argumentsList = process.argv.slice(2);
const slow = argumentsList[0] === "--slow";
if (slow) argumentsList.shift();
const files = argumentsList.length
  ? argumentsList
  : globSync([
      "test/**/*.test.js",
      "pipelines/*/test/**/*.test.js",
      "packages/*/test/**/*.test.js",
    ])
      .filter((path) => path.endsWith(".slow.test.js") === slow)
      .sort();
if (files.length === 0) throw new Error("No test files selected.");

const attribution = claimTestAttribution();
const directory = temporaryDirectory();
const concurrency = Math.min(slow ? 4 : 12, availableParallelism());
const batches = slow
  ? [{ concurrency, files }]
  : [
      {
        concurrency,
        files: files.filter((path) => !CONTAINMENT_TESTS.has(path)),
        ordered: argumentsList.length === 0 && canUseOrderedBatch(files),
      },
      {
        concurrency: Math.min(4, availableParallelism()),
        files: files.filter((path) => CONTAINMENT_TESTS.has(path)),
      },
    ].filter((batch) => batch.files.length > 0);
const started = performance.now();
try {
  report(
    `Tests: ${files.length} files; concurrency: up to ${concurrency}; temporary storage: ${directory}`,
  );
  const env = {
    ...process.env,
    TMPDIR: directory,
    TMP: directory,
    TEMP: directory,
  };
  let exitCode = 0;
  let output = "";
  for (const [index, batch] of batches.entries()) {
    if (batches.length > 1) {
      report(
        `Test batch: ${batch.files.length} files; concurrency: ${batch.concurrency}`,
      );
    }
    const concurrencyFlag = `--test-concurrency=${batch.concurrency}`;
    const testArguments = batch.ordered
      ? [concurrencyFlag, TEST_BATCH, ...prioritize(batch.files)]
      : [
          "--test",
          concurrencyFlag,
          `--test-reporter=${attribution ? new URL("./test-reporter.js", import.meta.url).href : slow ? "spec" : "dot"}`,
          ...batch.files,
        ];
    const captured = attribution
      ? {
          content: "",
          result: spawnSync(process.execPath, testArguments, {
            env,
            stdio: "ignore",
          }),
        }
      : runCaptured(
          testArguments,
          join(directory, `test-output-${index}.log`),
          env,
        );
    if (captured.result.error) throw captured.result.error;
    output += captured.content;
    forward(process.stdout.fd, captured.content);
    if (captured.result.status !== 0 && exitCode === 0) {
      exitCode = captured.result.status ?? 1;
    }
    if (captured.result.signal) {
      report(`Tests terminated by ${captured.result.signal}.`);
    }
  }
  if (exitCode !== 0 && !attribution) {
    const failedFiles = [
      ...new Set(
        [
          ...output.matchAll(
            /^(?:✖ (.+?\.test\.js) \(|test at (.+?\.test\.js):\d+:\d+$)/gmu,
          ),
        ]
          .map((match) => match[1] ?? match[2])
          .filter((path) => files.includes(path)),
      ),
    ];
    for (const [index, path] of failedFiles.entries()) {
      report(`Failure diagnostics: ${path}`);
      const { content, result: diagnostic } = runCaptured(
        [path],
        join(directory, `diagnostic-${index}.log`),
        env,
      );
      if (diagnostic.error) throw diagnostic.error;
      forward(process.stdout.fd, content);
    }
  }
  process.exitCode = exitCode;
} finally {
  rmSync(directory, { recursive: true, force: true });
  report(
    `Tests elapsed: ${((performance.now() - started) / 1000).toFixed(1)}s`,
  );
}
