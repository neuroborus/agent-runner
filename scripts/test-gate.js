import { lstatSync, realpathSync } from "node:fs";
import { resolve } from "node:path";
import { run } from "node:test";
import { spec } from "node:test/reporters";
import { fileURLToPath } from "node:url";

const REPOSITORY = fileURLToPath(new URL("..", import.meta.url));
const LAUNCHER = "test/agents/claude-launcher.slow.test.js";
const STORAGE = "test/agents/claude-storage.slow.test.js";
const DESCRIPTORS = "test/agents/claude-descriptors.slow.test.js";
const PINNING = "test/runtime-pinning.slow.test.js";
const WINDOWS_ADAPTER = "test/platform/windows-adapter.test.js";
const WINDOWS_JOB = "test/platform/windows-job.test.js";
const WINDOWS_FILESYSTEM = "test/platform/windows-filesystem.test.js";
const WINDOWS_HOSTED = "test/platform/windows-hosted.test.js";
const WINDOWS_DETACHED = "test/platform/windows-detached.test.js";
const WINDOWS_CUSTODY_RECOVERY =
  "test/platform/windows-query-custody-recovery.test.js";
const WINDOWS_HOSTED_WITNESSES = Object.freeze([
  {
    file: WINDOWS_HOSTED,
    name: "aborting the Windows filesystem host before ready verifies its exit",
  },
  {
    file: WINDOWS_HOSTED,
    name: "Windows profile custody requires absence of the reserved terminal witness",
  },
  {
    file: WINDOWS_HOSTED,
    name: "the Windows private-state initializer compiles both typed operations",
  },
]);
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
  "windows-hosted": Object.freeze({
    platform: "win32",
    arch: "x64",
    concurrency: 1,
    files: [WINDOWS_HOSTED],
    requiredWitnesses: WINDOWS_HOSTED_WITNESSES,
    allowedSkips: [],
  }),
  "windows-adapter": Object.freeze({
    platform: "win32",
    arch: "x64",
    // Native Job and process fixtures inspect the whole system.
    concurrency: 1,
    files: [
      WINDOWS_ADAPTER,
      WINDOWS_JOB,
      WINDOWS_FILESYSTEM,
      WINDOWS_HOSTED,
      WINDOWS_DETACHED,
      WINDOWS_CUSTODY_RECOVERY,
    ],
    requiredWitnesses: [
      {
        file: WINDOWS_ADAPTER,
        name: "Windows x64 build 26300 returns repeatable process identities within one boot",
      },
      {
        file: WINDOWS_ADAPTER,
        name: "owned Windows buffered execution preserves decoded output and exit after retirement",
      },
      {
        file: WINDOWS_ADAPTER,
        name: "owned Windows streams carry payload bytes in both directions",
      },
      {
        file: WINDOWS_ADAPTER,
        name: "owned Windows termination does not wait for a paused reader",
      },
      {
        file: WINDOWS_ADAPTER,
        name: "owned Windows streams end on denied registration and cancellation",
      },
      {
        file: WINDOWS_ADAPTER,
        name: "owned Windows process exits normally after verified registration",
      },
      {
        file: WINDOWS_ADAPTER,
        name: "owned Windows registration mismatch or denial never releases",
      },
      {
        file: WINDOWS_ADAPTER,
        name: "owned Windows termination retires a released tree with descendants",
      },
      {
        file: WINDOWS_JOB,
        name: "a Windows Job Object withholds, releases and retires its payload",
      },
      {
        file: WINDOWS_JOB,
        name: "a Windows Job Object stream launch carries directional payload bytes",
      },
      {
        file: WINDOWS_JOB,
        name: "a restricted Windows Git query reads sealed inputs and denies outside access",
      },
      {
        file: WINDOWS_JOB,
        name: "a restricted Windows Git query preserves prelaunch and filesystem controls",
      },
      {
        file: WINDOWS_JOB,
        name: "a sealed Windows query refuses a fixture-owned derived station",
      },
      {
        file: WINDOWS_JOB,
        name: "a sealed Windows query settles station handoff loss and denies control release",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "the Windows filesystem host reports ready for build 26300 and retires on close",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "the Windows filesystem host refuses malformed and oversized requests before acting",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows package slices stop before another open and retire refused listing groups",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows package enumeration retains a pending buffer after a wait fault",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows native name queries refuse incomplete and failed results",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows anchors allow the root and descendants",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows anchor requests settle in order",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows anchors refuse aliases",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows anchors query long names, absence and DOS names independently",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows anchors refuse reparse points without following them",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows anchors apply link and identity policy",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows anchors detect a rebound name",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows package guards detect a restored name",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows package retirement refuses reparse metadata set and restored on the held Packages root",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows package retirement requires a terminal record even when cancellation settles a rearm",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows package retirement rejects contradictory witness records in one batch",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows package retirement observes and removes terminal witnesses",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows package retirement refuses overflow buffered after a clean drain",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows package binding refuses files linked outside the watched tree",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows package retirement refuses a transient hard link outside both watched paths",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows package binding refuses a transient hard link drained after listing",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows custody duplicate blocks deletion after original handle closes",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows anchors retire their handles",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows anchors list directories through held handles",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows listings refuse an observed directory change",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows anchors read regular files through held handles",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows reads bound concurrent change",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows anchor verification rereads recorded content",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows batched anchor verification rereads and attributes recorded content",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "Windows private state observes a held predecessor across replacement",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "the Windows filesystem host refuses malformed anchor fields before acting",
      },
      {
        file: WINDOWS_DETACHED,
        name: "Windows detached controllers outlive dispatcher loss with one execution owner",
      },
      {
        file: WINDOWS_CUSTODY_RECOVERY,
        name: "Windows v2 ordinary retirement requires held custody or verified absence and filesystem exit",
      },
      ...WINDOWS_HOSTED_WITNESSES,
    ],
    allowedSkips: [
      {
        file: WINDOWS_ADAPTER,
        name: "Windows detached launches refuse the admission channel off Windows x64",
      },
      {
        file: WINDOWS_ADAPTER,
        name: "non-Windows hosts keep the Linux adapter",
      },
      {
        file: WINDOWS_ADAPTER,
        name: "Windows owned launches with valid options refuse off Windows x64",
      },
      {
        file: WINDOWS_JOB,
        name: "the Job Object launcher refuses off Windows x64 before any spawn",
      },
      {
        file: WINDOWS_FILESYSTEM,
        name: "the Windows filesystem host refuses off Windows x64 before spawn",
      },
    ],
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
  const skipResults = gate.allowedSkips.map(({ file, name }) => ({
    file,
    name,
    skips: count(skipped, file, name),
  }));
  for (const { file, name, skips } of skipResults) {
    if (skips !== 1) {
      failures.push(
        `allowed skip observed ${skips} times: ${label(file, name)}`,
      );
    }
  }
  // A passing suite wrapper executes no case of its own.
  const passed = cases.filter(
    (event) =>
      event.type === "test:pass" && !event.suite && !event.skip && !event.todo,
  );
  const witnessResults = gate.requiredWitnesses.map(({ file, name }) => ({
    file,
    name,
    passes: count(passed, file, name),
  }));
  for (const { file, name, passes } of witnessResults) {
    if (passes !== 1) {
      failures.push(`witness passed ${passes} times: ${label(file, name)}`);
    }
  }
  for (const file of gate.files) {
    if (!passed.some((event) => event.file === resolve(cwd, file))) {
      failures.push(`no real passing case: ${resolve(cwd, file)}`);
    }
  }
  return { failures, synthetic, witnessResults, skipResults };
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
  const { failures, synthetic, witnessResults, skipResults } = assessGateEvents(
    events,
    gate,
    { cwd: REPOSITORY },
  );
  for (const event of synthetic) {
    console.log(
      `Synthetic file result (not counted): ${event.type} ${event.file}`,
    );
  }
  for (const failure of failures) console.log(`Gate failure: ${failure}`);
  if (gate.platform === "win32") {
    console.log(JSON.stringify({ gate: name, witnessResults, skipResults }));
  }
  console.log(
    `Gate ${name}: ${failures.length === 0 ? "passed" : "FAILED"}; ${gate.requiredWitnesses.length} required witnesses, ${gate.allowedSkips.length} allowed skips.`,
  );
  process.exitCode = failures.length === 0 ? 0 : 1;
}

function isMainModule() {
  if (import.meta.main !== undefined) return import.meta.main;
  // Node 24.0 and 24.1 predate import.meta.main.
  const entry = process.argv[1];
  if (entry === undefined) return false;
  try {
    return (
      realpathSync.native(fileURLToPath(import.meta.url)) ===
      realpathSync.native(entry)
    );
  } catch {
    return false;
  }
}

if (isMainModule()) {
  try {
    await main(process.argv.slice(2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
