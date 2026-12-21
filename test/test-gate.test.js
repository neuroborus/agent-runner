import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import {
  mkdtemp,
  readFile,
  realpath,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { GATES, assessGateEvents } from "../scripts/test-gate.js";

const executeFile = promisify(execFile);
const REPOSITORY = fileURLToPath(new URL("..", import.meta.url));
const GATE_SCRIPT = new URL("../scripts/test-gate.js", import.meta.url).href;

test("gate assessment counts only real named cases from isolated runs", async (t) => {
  const directory = await realpath(
    await mkdtemp(join(tmpdir(), "agent-runner-test-gate-")),
  );
  t.after(() => rm(directory, { force: true, recursive: true }));
  await Promise.all([
    writeFile(
      join(directory, "cases.test.js"),
      [
        'import test, { describe } from "node:test";',
        'test("witness", () => {});',
        'describe("wrapper", () => {});',
        'test("skipped", { skip: true }, () => {});',
        'test("later", { todo: true }, () => {});',
        'test("fails", () => { throw new Error("fixture"); });',
        "",
      ].join("\n"),
    ),
    writeFile(join(directory, "empty.test.js"), 'import "node:path";\n'),
    // A `-e` driver would be re-evaluated by every isolated child.
    writeFile(
      join(directory, "collect.mjs"),
      [
        `import { collectGateEvents } from ${JSON.stringify(GATE_SCRIPT)};`,
        "const events = await collectGateEvents(",
        '  ["cases.test.js", "empty.test.js"],',
        "  { concurrency: 2 },",
        ");",
        "const cwd = process.cwd();",
        'process.chdir("..");',
        'const distinct = await collectGateEvents(["empty.test.js"], { cwd });',
        "process.stdout.write(JSON.stringify({ events, distinct }));",
        "",
      ].join("\n"),
    ),
  ]);
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  delete env.NODE_OPTIONS;
  const { stdout } = await executeFile(process.execPath, ["collect.mjs"], {
    cwd: directory,
    env,
  });
  const { events, distinct } = JSON.parse(stdout);
  const cases = join(directory, "cases.test.js");
  const empty = join(directory, "empty.test.js");
  const fileOnly = events.filter((event) => event.file === empty);
  assert.deepEqual(
    fileOnly.map(({ type, name }) => ({ type, name })),
    [{ type: "test:pass", name: "empty.test.js" }],
  );

  const gate = {
    files: ["cases.test.js"],
    requiredWitnesses: [{ file: "cases.test.js", name: "witness" }],
    allowedSkips: [{ file: "cases.test.js", name: "skipped" }],
  };
  const assess = (selected, override = {}) =>
    assessGateEvents(
      selected,
      { ...gate, ...override },
      { cwd: directory },
    ).failures.join("\n");

  const raw = assessGateEvents(
    events,
    { ...gate, files: ["cases.test.js", "empty.test.js"] },
    { cwd: directory },
  );
  assert.deepEqual(raw.synthetic, fileOnly);
  assert.match(raw.failures.join("\n"), /no real passing case: .*empty/u);
  // A collector cwd other than the process cwd still selects its own files.
  assert.deepEqual(
    assessGateEvents(
      distinct,
      { ...gate, files: ["empty.test.js"], requiredWitnesses: [] },
      { cwd: directory },
    ).synthetic.map(({ type, file }) => ({ type, file })),
    [{ type: "test:pass", file: empty }],
  );

  const expected = events.filter(
    (event) =>
      event.file === cases && !event.todo && event.type !== "test:fail",
  );
  assert.equal(assess(expected), "");
  assert.match(
    assess(expected, {
      requiredWitnesses: [{ file: "cases.test.js", name: "skipped" }],
    }),
    /witness passed 0 times: .*skipped/u,
  );
  assert.match(
    assess(expected, { allowedSkips: [] }),
    /unexpected skip: .*skipped/u,
  );
  assert.match(
    assess(expected, {
      requiredWitnesses: [{ file: "cases.test.js", name: "wrapper" }],
    }),
    /witness passed 0 times: .*wrapper/u,
  );
  assert.match(
    assess([...expected, { ...fileOnly[0], skip: true }]),
    /unexpected skip: .*empty\.test\.js/u,
  );
  assert.match(
    assess(expected.filter((event) => !event.skip)),
    /allowed skip observed 0 times: .*skipped/u,
  );
  const [wrapper] = events.filter((event) => event.name === "wrapper");
  assert.equal(wrapper.suite, true);
  const skippedSuite = assess([
    ...expected.filter((event) => !event.skip),
    { ...wrapper, name: "skipped", skip: true },
  ]);
  assert.match(skippedSuite, /unexpected skip: .*skipped/u);
  assert.match(skippedSuite, /allowed skip observed 0 times: .*skipped/u);
  const of = (name) => events.filter((event) => event.name === name);
  assert.match(
    assess([...expected, ...of("witness")]),
    /witness passed 2 times: .*witness/u,
  );
  assert.match(assess([...expected, ...of("later")]), /todo: .*later/u);
  assert.match(
    assess([...expected, ...of("fails")]),
    /failed \(testCodeFailure\): .*fails/u,
  );

  // Both filters retain the witness while silently omitting the failing case.
  await assert.rejects(
    executeFile(
      process.execPath,
      ["--test_name_pattern", "^witness$", "collect.mjs"],
      { cwd: directory, env },
    ),
    { code: 1, stderr: /Refusing --test-name-pattern/u },
  );
  await assert.rejects(
    executeFile(process.execPath, ["collect.mjs"], {
      cwd: directory,
      env: { ...env, NODE_OPTIONS: '--test-skip-pattern="^fails$"' },
    }),
    { code: 1, stderr: /Refusing NODE_OPTIONS/u },
  );
});

test("declared gates name existing files and literal case names", async () => {
  for (const [name, gate] of Object.entries(GATES)) {
    for (const file of gate.files) {
      await readFile(join(REPOSITORY, file));
    }
    for (const entry of [...gate.requiredWitnesses, ...gate.allowedSkips]) {
      assert.ok(gate.files.includes(entry.file), `${name}: ${entry.file}`);
      const source = await readFile(join(REPOSITORY, entry.file), "utf8");
      assert.ok(
        source.includes(JSON.stringify(entry.name)),
        `${name}: ${entry.name}`,
      );
    }
  }
});

test("the hosted Windows gate requires three native cases with zero skips", () => {
  const file = "test/platform/windows-hosted.test.js";
  const cases = [
    "aborting the Windows filesystem host before ready verifies its exit",
    "Windows profile custody requires absence of the reserved terminal witness",
    "the Windows private-state initializer compiles both typed operations",
  ].map((name) => ({ file, name }));
  const hosted = GATES["windows-hosted"];
  const full = GATES["windows-adapter"];
  assert.equal(hosted.platform, "win32");
  assert.equal(hosted.arch, "x64");
  assert.deepEqual(hosted.files, [file]);
  assert.deepEqual(hosted.requiredWitnesses, cases);
  assert.deepEqual(hosted.allowedSkips, []);
  assert.ok(full.files.includes(file));
  assert.deepEqual(
    full.requiredWitnesses.filter((witness) => witness.file === file),
    cases,
  );
  assert.equal(full.allowedSkips.length, 5);
});

test("the gate runs when its checkout is reached through an alias", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "agent-runner-gate-alias-"));
  t.after(() => rm(directory, { force: true, recursive: true }));
  const alias = join(directory, "checkout");
  await symlink(
    REPOSITORY,
    alias,
    process.platform === "win32" ? "junction" : "dir",
  );
  await assert.rejects(
    executeFile(process.execPath, [
      join(alias, "scripts", "test-gate.js"),
      "invalid-gate",
    ]),
    { code: 1, stderr: /^Usage: node scripts\/test-gate\.js /u },
  );
});

test(
  "the hosted Windows gate exits with a diagnostic off Windows x64",
  { skip: process.platform === "win32" && process.arch === "x64" },
  async () => {
    await assert.rejects(
      executeFile(process.execPath, [
        fileURLToPath(GATE_SCRIPT),
        "windows-hosted",
      ]),
      {
        code: 1,
        stderr: `Gate windows-hosted requires win32/x64; this host is ${process.platform}/${process.arch}.\n`,
      },
    );
  },
);
