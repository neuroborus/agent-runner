import { lstatSync } from "node:fs";
import { resolve } from "node:path";
import { run } from "node:test";
import { spec } from "node:test/reporters";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPOSITORY = fileURLToPath(new URL("..", import.meta.url));
const LAUNCHER = "test/agents/claude-launcher.slow.test.js";
const STORAGE = "test/agents/claude-storage.slow.test.js";
const DESCRIPTORS = "test/agents/claude-descriptors.slow.test.js";
const PINNING = "test/runtime-pinning.slow.test.js";
const TEST_SELECTION_FLAGS = new Set([
  "--env-file",
  "--env-file-if-exists",
  "--experimental-config-file",
  "--experimental-default-config-file",
  "--test-name-pattern",
  "--test-only",
  "--test-rerun-failures",
  "--test-shard",
  "--test-skip-pattern",
]);

// Each gate runs whole existing files; named witnesses must pass, not skip.
export const GATES = Object.freeze({
  "linux-platform": Object.freeze({
    platform: "linux",
    arch: "x64",
    concurrency: 4,
    files: [LAUNCHER, STORAGE, DESCRIPTORS, PINNING],
    requiredWitnesses: [
      {
        file: LAUNCHER,
        name: "keeps a discarded nested tmpfs empty and writable through direct bubblewrap",
      },
      {
        file: LAUNCHER,
        name: "runs read-only inspection and denies mutations through direct bubblewrap seccomp",
      },
      {
        file: STORAGE,
        name: "refuses bind aliases and file and directory mounts in owned custody fixtures",
      },
      {
        file: STORAGE,
        name: "keeps Claude's literal temporary directory and cwd receipt under both policies",
      },
      {
        file: DESCRIPTORS,
        name: "passes only Claude's sandbox info descriptor to bubblewrap under both policies",
      },
      {
        file: PINNING,
        name: "running and detached processes stay pinned after outer replacement; drift rejects another launch",
      },
    ],
    allowedSkips: [],
  }),
});

function present(value) {
  return value !== undefined && value !== false;
}

export async function collectGateEvents(
  files,
  { cwd = process.cwd(), concurrency } = {},
) {
  if (process.env.NODE_TEST_CONTEXT !== undefined) {
    throw new Error(
      "Refusing a nested test run: NODE_TEST_CONTEXT is set and would report zero tests.",
    );
  }
  // Isolated workers inherit startup options, which can omit cases silently.
  const selectionSource = process.env.NODE_OPTIONS
    ? "NODE_OPTIONS"
    : process.execArgv
        .map((arg) => arg.split("=", 1)[0].replaceAll("_", "-"))
        .find((flag) => TEST_SELECTION_FLAGS.has(flag));
  if (selectionSource !== undefined) {
    throw new Error(
      `Refusing ${selectionSource}: the test gate requires unfiltered test execution.`,
    );
  }
  const events = [];
  // node:test resolves relative files against the parent's working directory.
  const selected =
    resolve(cwd) === process.cwd()
      ? files
      : files.map((file) => resolve(cwd, file));
  const stream = run({
    files: selected,
    cwd,
    concurrency,
    isolation: "process",
  });
  for (const type of ["test:pass", "test:fail"]) {
    stream.on(type, (data) =>
      events.push({
        type,
        name: data.name,
        file: data.file,
        nesting: data.nesting,
        suite: data.details?.type === "suite",
        skip: present(data.skip),
        todo: present(data.todo),
        failureType: data.details?.error?.failureType,
      }),
    );
  }
  for await (const chunk of stream.compose(spec)) process.stderr.write(chunk);
  return events;
}

export function assessGateEvents(events, gate, { cwd = process.cwd() } = {}) {
  const key = (file, name) => `${resolve(cwd, file)}\0${name}`;
  const label = (file, name) => `${resolve(cwd, file)} › ${name}`;
  const failures = [];
  const synthetic = [];
  const cases = [];
  for (const event of events) {
    const file = resolve(cwd, event.file);
    // Node reports a file's own result under its relative path.
    (resolve(cwd, event.name) === file ? synthetic : cases).push({
      ...event,
      file,
    });
  }
  for (const event of [...synthetic, ...cases]) {
    if (event.type === "test:fail") {
      failures.push(
        `failed (${event.failureType}): ${label(event.file, event.name)}`,
      );
    }
    if (event.todo) failures.push(`todo: ${label(event.file, event.name)}`);
  }
  const allowed = new Set(
    gate.allowedSkips.map(({ file, name }) => key(file, name)),
  );
  // Allowances name test cases; a skipped file or suite wrapper never matches.
  for (const event of [...synthetic, ...cases.filter((event) => event.suite)]) {
    if (event.skip) {
      failures.push(`unexpected skip: ${label(event.file, event.name)}`);
    }
  }
  const skipped = cases.filter((event) => event.skip && !event.suite);
  for (const event of skipped) {
    if (!allowed.has(key(event.file, event.name))) {
      failures.push(`unexpected skip: ${label(event.file, event.name)}`);
    }
  }
  const count = (list, file, name) =>
    list.filter((event) => key(event.file, event.name) === key(file, name))
      .length;
  for (const { file, name } of gate.allowedSkips) {
    const occurrences = count(skipped, file, name);
    if (occurrences !== 1) {
      failures.push(
        `allowed skip observed ${occurrences} times: ${label(file, name)}`,
      );
    }
  }
  // A passing suite wrapper executes no case of its own.
  const passed = cases.filter(
    (event) =>
      event.type === "test:pass" && !event.suite && !event.skip && !event.todo,
  );
  for (const { file, name } of gate.requiredWitnesses) {
    const occurrences = count(passed, file, name);
    if (occurrences !== 1) {
      failures.push(
        `witness passed ${occurrences} times: ${label(file, name)}`,
      );
    }
  }
  for (const file of gate.files) {
    if (!passed.some((event) => event.file === resolve(cwd, file))) {
      failures.push(`no real passing case: ${resolve(cwd, file)}`);
    }
  }
  return { failures, synthetic };
}

function isFile(path) {
  try {
    return lstatSync(path).isFile();
  } catch {
    return false;
  }
}

async function main([name, ...extra]) {
  const gate = Object.hasOwn(GATES, name) ? GATES[name] : undefined;
  if (gate === undefined || extra.length > 0) {
    throw new Error(
      `Usage: node scripts/test-gate.js <${Object.keys(GATES).join("|")}>`,
    );
  }
  if (process.platform !== gate.platform || process.arch !== gate.arch) {
    throw new Error(
      `Gate ${name} requires ${gate.platform}/${gate.arch}; this host is ${process.platform}/${process.arch}.`,
    );
  }
  const missing = gate.files.filter(
    (file) => !isFile(resolve(REPOSITORY, file)),
  );
  if (missing.length > 0) {
    throw new Error(`Gate ${name} is missing files: ${missing.join(", ")}`);
  }
  const events = await collectGateEvents(gate.files, {
    cwd: REPOSITORY,
    concurrency: gate.concurrency,
  });
  const { failures, synthetic } = assessGateEvents(events, gate, {
    cwd: REPOSITORY,
  });
  for (const event of synthetic) {
    console.log(
      `Synthetic file result (not counted): ${event.type} ${event.file}`,
    );
  }
  for (const failure of failures) console.log(`Gate failure: ${failure}`);
  console.log(
    `Gate ${name}: ${failures.length === 0 ? "passed" : "FAILED"}; ${gate.requiredWitnesses.length} required witnesses, ${gate.allowedSkips.length} allowed skips.`,
  );
  process.exitCode = failures.length === 0 ? 0 : 1;
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href
) {
  try {
    await main(process.argv.slice(2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
