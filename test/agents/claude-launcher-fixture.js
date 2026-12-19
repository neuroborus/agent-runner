import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import {
  access,
  mkdir,
  mkdtemp,
  open,
  readFile,
  realpath,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { delimiter, dirname, isAbsolute, join, relative } from "node:path";

import {
  COMMAND_LAUNCHER_TOKEN,
  PROJECT_PATH,
  createFixture,
  executeFile,
  request,
} from "./claude-fixture.js";

export const CLAUDE_LOG_PATH = join(homedir(), ".npm/_logs");

export const COMMON_DENY_POLICY = ["Agent", "Task", "WebFetch", "WebSearch"];
export const PROTECTED_DIRECTORY_EDIT_DENIALS = [
  "Edit(//<protected-directory>)",
  "Edit(//<protected-directory>/**)",
];

const EXPECTED_SECCOMP_INSTRUCTIONS = Object.freeze({
  arm64: Object.freeze([
    [0x20, 0, 0, 4],
    [0x15, 1, 0, 0xc00000b7],
    [0x06, 0, 0, 0x80000000],
    [0x20, 0, 0, 0],
    [0x15, 6, 0, 425],
    [0x15, 5, 0, 426],
    [0x15, 4, 0, 427],
    [0x15, 0, 2, 198],
    [0x20, 0, 0, 16],
    [0x15, 1, 0, 1],
    [0x06, 0, 0, 0x7fff0000],
    [0x06, 0, 0, 0x00050001],
  ]),
  x64: Object.freeze([
    [0x20, 0, 0, 4],
    [0x15, 1, 0, 0xc000003e],
    [0x06, 0, 0, 0x80000000],
    [0x20, 0, 0, 0],
    [0x15, 10, 0, 425],
    [0x15, 9, 0, 426],
    [0x15, 8, 0, 427],
    [0x15, 7, 0, 0x40000000 | 425],
    [0x15, 6, 0, 0x40000000 | 426],
    [0x15, 5, 0, 0x40000000 | 427],
    [0x15, 1, 0, 41],
    [0x15, 0, 2, 0x40000000 | 41],
    [0x20, 0, 0, 16],
    [0x15, 1, 0, 1],
    [0x06, 0, 0, 0x7fff0000],
    [0x06, 0, 0, 0x00050001],
  ]),
});

export function expectedSeccompFilter(architecture) {
  const instructions = EXPECTED_SECCOMP_INSTRUCTIONS[architecture];
  const buffer = Buffer.alloc(instructions.length * 8);
  for (const [
    index,
    [code, trueOffset, falseOffset, value],
  ] of instructions.entries()) {
    const offset = index * 8;
    buffer.writeUInt16LE(code, offset);
    buffer.writeUInt8(trueOffset, offset + 2);
    buffer.writeUInt8(falseOffset, offset + 3);
    buffer.writeUInt32LE(value, offset + 4);
  }
  return buffer;
}

function expectedSeccompIdentity(architecture) {
  const sha256 = createHash("sha256")
    .update(expectedSeccompFilter(architecture))
    .digest("hex");
  return `claude-restricted-host-seccomp-v1:${architecture}:${sha256}`;
}

export async function createFallbackProject(t, parentPath = tmpdir()) {
  // The launcher validates real paths; do not depend on this checkout's Git layout.
  const projectPath = await mkdtemp(
    join(parentPath, "claude-fallback-project-"),
  );
  t.after(() => rm(projectPath, { force: true, recursive: true }));
  await Promise.all([
    mkdir(join(projectPath, ".git")),
    mkdir(join(projectPath, ".claude")),
  ]);
  await Promise.all([
    writeFile(join(projectPath, ".git/config"), "[core]\n\tbare = false\n"),
    writeFile(join(projectPath, "package.json"), '{"private":true}\n'),
    writeFile(join(projectPath, "README.md"), "Fixture project.\n"),
  ]);
  return projectPath;
}

export function claudeBubblewrapArguments({
  access,
  emptyMaskPath,
  payload,
  projectPath = PROJECT_PATH,
  temporaryPath,
}) {
  const argumentsList = [
    "--new-session",
    "--die-with-parent",
    "--unsetenv",
    "ANTHROPIC_API_KEY",
    "--unshare-net",
    "--ro-bind",
    "/",
    "/",
    // Claude self-binds the temporary directory its shell exports.
    ...(temporaryPath === undefined
      ? []
      : ["--bind", temporaryPath, temporaryPath]),
  ];
  if (access === "workspace-write") {
    argumentsList.push(
      "--bind",
      projectPath,
      projectPath,
      "--ro-bind",
      projectPath,
      projectPath,
    );
  }
  argumentsList.push(
    "--bind",
    CLAUDE_LOG_PATH,
    CLAUDE_LOG_PATH,
    "--ro-bind",
    `${projectPath}/.git`,
    `${projectPath}/.git`,
    ...(access !== "workspace-write"
      ? []
      : [
          "--ro-bind",
          `${projectPath}/.git/config`,
          `${projectPath}/.git/config`,
          "--ro-bind",
          `${projectPath}/package.json`,
          `${projectPath}/package.json`,
          ...(emptyMaskPath === undefined
            ? []
            : ["--ro-bind", emptyMaskPath, `${projectPath}/.claude`]),
        ]),
    "--dev",
    "/dev",
    "--unshare-pid",
    "--unshare-user",
    "--bind",
    "/proc",
    "/proc",
    "--",
    "/bin/sh",
    "-c",
    payload,
  );
  return argumentsList;
}

export function shellArgument(value) {
  return `'${value.replaceAll("'", `'\\''`)}'`;
}

export function includesSequence(argumentsList, sequence) {
  return argumentsList.some((_, index) =>
    sequence.every((value, offset) => argumentsList[index + offset] === value),
  );
}

export async function createFakeBubblewrap(t, beforeRemove = () => {}) {
  const directory = await mkdtemp(
    join(tmpdir(), "agent-runner-fake-claude-bwrap-"),
  );
  const logPath = join(directory, "arguments.jsonl");
  const filterLogPath = join(directory, "filters.jsonl");
  const helperLogPath = join(directory, "helper.jsonl");
  const bindLogPath = join(directory, "binds.jsonl");
  await Promise.all([
    writeFile(
      join(directory, "claude"),
      `#!${process.execPath}\n` +
        `const { appendFileSync } = require("node:fs");\n` +
        `appendFileSync(${JSON.stringify(helperLogPath)}, "invoked\\n");\n` +
        `process.exit(125);\n`,
      { mode: 0o700 },
    ),
    writeFile(
      join(directory, "bwrap"),
      `#!${process.execPath}\n` +
        `const { spawnSync } = require("node:child_process");\n` +
        `const { appendFileSync, fstatSync, readFileSync, writeSync, existsSync, mkdirSync, writeFileSync } = require("node:fs");\n` +
        `if (process.env.ARGV0 !== undefined || ` +
        `process.env.${COMMAND_LAUNCHER_TOKEN} !== undefined || ` +
        `process.env.ANTHROPIC_API_KEY !== undefined || ` +
        `process.env.HTTPS_PROXY !== undefined || ` +
        `process.env.AGENT_RUNNER_CLAUDE_PROBE_CREDENTIAL !== undefined) ` +
        `process.exit(12);\n` +
        `const args = process.argv.slice(2);\n` +
        // Record every non-standard socket received and, like bubblewrap,
        // write the child-pid record to the info descriptor and close it.
        `if (process.env.AGENT_RUNNER_FAKE_BWRAP_DESCRIPTORS) {\n` +
        `  const { closeSync, readdirSync, readlinkSync } = require("node:fs");\n` +
        `  const sockets = readdirSync("/proc/self/fd").filter((fd) => {\n` +
        `    try { return Number(fd) > 2 && readlinkSync("/proc/self/fd/" + fd).startsWith("socket:"); } catch { return false; }\n` +
        `  });\n` +
        `  const info = args.includes("--info-fd") ? args[args.indexOf("--info-fd") + 1] : null;\n` +
        `  appendFileSync(process.env.AGENT_RUNNER_FAKE_BWRAP_DESCRIPTORS, JSON.stringify({ info, sockets }) + "\\n");\n` +
        `  if (info !== null) {\n` +
        `    writeSync(Number(info), '{\\n    "child-pid": ' + process.pid + "\\n}\\n");\n` +
        `    closeSync(Number(info));\n` +
        `    if (process.env.AGENT_RUNNER_FAKE_BWRAP_HOLD === "1") Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);\n` +
        `  }\n` +
        `}\n` +
        `if (process.env.AGENT_RUNNER_FAKE_BWRAP_MATERIALIZE) {\n` +
        `  for (let i = 0; i < args.indexOf("--"); i++) {\n` +
        `    if (args[i] !== "--ro-bind" || args[i+1] === args[i+2]) continue;\n` +
        `    const target = args[i+2];\n` +
        `    if (!target.startsWith(process.env.AGENT_RUNNER_FAKE_BWRAP_MATERIALIZE + "/") || existsSync(target)) continue;\n` +
        `    mkdirSync(require("node:path").dirname(target), { recursive: true });\n` +
        `    writeFileSync(target, "", { mode: 0o400 });\n` +
        `  }\n` +
        `}\n` +
        `if (process.env.AGENT_RUNNER_FAKE_BWRAP_NATIVE === "1") {\n` +
        `  appendFileSync(process.env.AGENT_RUNNER_FAKE_BWRAP_LOG, JSON.stringify(args) + "\\n");\n` +
        `  writeSync(1, "agent-runner-claude-isolation-ok");\n` +
        `  process.exit(Number(process.env.AGENT_RUNNER_FAKE_BWRAP_STATUS ?? 0));\n` +
        `}\n` +
        `const seccompIndex = args.indexOf("--seccomp");\n` +
        `if (seccompIndex === -1 || args[seccompIndex + 1] !== "3" || ` +
        `args.indexOf("--seccomp", seccompIndex + 1) !== -1) process.exit(13);\n` +
        `for (let i = 0; i < args.indexOf("--"); i++) {\n` +
        `  if (args[i] !== "--bind-fd") continue;\n` +
        `  const outside = process.env.AGENT_RUNNER_FAKE_BWRAP_SUBSTITUTE;\n` +
        `  if (outside) { require("node:fs").renameSync(args[i+2], args[i+2] + "-validated"); ` +
        `require("node:fs").symlinkSync(outside, args[i+2]); }\n` +
        `  const { dev, ino } = fstatSync(Number(args[i+1]));\n` +
        `  appendFileSync(${JSON.stringify(bindLogPath)}, JSON.stringify({ dev, ino }) + "\\n");\n` +
        `}\n` +
        `const filter = readFileSync(3);\n` +
        `const metadata = fstatSync(3);\n` +
        `let writeError;\n` +
        `try { writeSync(3, Buffer.from([0])); } catch (cause) { writeError = cause?.code; }\n` +
        `appendFileSync(${JSON.stringify(filterLogPath)}, ` +
        `JSON.stringify({ base64: filter.toString("base64"), ` +
        `descriptor: args[seccompIndex + 1], mode: metadata.mode & 0o777, ` +
        `nlink: metadata.nlink, writeError }) + "\\n");\n` +
        `appendFileSync(process.env.AGENT_RUNNER_FAKE_BWRAP_LOG, ` +
        `JSON.stringify(args) + "\\n");\n` +
        `if (process.env.AGENT_RUNNER_FAKE_BWRAP_REJECT_SECCOMP === "1") ` +
        `process.exit(15);\n` +
        `if (process.env.AGENT_RUNNER_FAKE_BWRAP_EXECUTE_PAYLOAD === "1") {\n` +
        `  const separator = args.indexOf("--");\n` +
        `  const environment = { ...process.env };\n` +
        `  for (let index = 0; index < separator; index += 1) {\n` +
        `    if (args[index] === "--unsetenv") {\n` +
        `      delete environment[args[index + 1]];\n` +
        `      index += 1;\n` +
        `    } else if (args[index] === "--setenv") {\n` +
        `      environment[args[index + 1]] = args[index + 2];\n` +
        `      index += 2;\n` +
        `    }\n` +
        `  }\n` +
        `  const result = spawnSync(args[separator + 1], args.slice(separator + 2), ` +
        `{ env: environment, stdio: "inherit" });\n` +
        `  process.exit(result.status ?? 125);\n` +
        `}\n` +
        `writeSync(1, "agent-runner-claude-isolation-ok");\n`,
      { mode: 0o700 },
    ),
    writeFile(join(directory, "package.json"), '{"type":"commonjs"}\n'),
  ]);
  t.after(async () => {
    beforeRemove();
    await rm(directory, { force: true, recursive: true });
  });
  return { bindLogPath, directory, filterLogPath, helperLogPath, logPath };
}

const BUBBLEWRAP_ARITY = Object.freeze({
  "--bind": 2,
  "--ro-bind": 2,
  "--setenv": 2,
  "--cap-drop": 1,
  "--chdir": 1,
  "--dev": 1,
  "--dir": 1,
  "--perms": 1,
  "--proc": 1,
  "--remount-ro": 1,
  "--seccomp": 1,
  "--tmpfs": 1,
  "--unsetenv": 1,
});

function isWithin(path, parent) {
  return (
    path === parent || path.startsWith(parent === "/" ? "/" : `${parent}/`)
  );
}

// Replays bubblewrap mounts independently of the launcher. Bind sources come
// from the host, and a later mount hides every earlier mount at or beneath
// its destination, so only the final tree decides what commands can change.
export function effectiveMountTree(argumentsList) {
  const end = argumentsList.indexOf("--");
  assert.ok(end >= 0, "missing bubblewrap payload separator");
  let mounts = [];
  for (
    let index = 0;
    index < end;
    index += 1 + (BUBBLEWRAP_ARITY[argumentsList[index]] ?? 0)
  ) {
    const [operation, first, second] = argumentsList.slice(index, index + 3);
    if (operation === "--remount-ro") {
      mounts.find(({ destination }) => destination === first).writable = false;
    } else if (
      ["--bind", "--ro-bind", "--tmpfs", "--dev", "--proc"].includes(operation)
    ) {
      const bind = operation.endsWith("bind");
      const destination = bind ? second : first;
      mounts = mounts.filter(
        (mount) => !isWithin(mount.destination, destination),
      );
      mounts.push({
        destination,
        source: bind ? first : operation,
        writable: operation !== "--ro-bind",
      });
    }
  }
  const covering = (path) =>
    mounts
      .filter(({ destination }) => isWithin(path, destination))
      .sort(
        (left, right) => right.destination.length - left.destination.length,
      )[0];
  // Namespace-local tmpfs content never reaches the host.
  const hostWritable = (path) => {
    const { source, writable } = covering(path);
    return writable && source.startsWith("/");
  };
  // Creating, renaming or unlinking needs a writable parent; a mount point stays busy.
  const movable = (path) =>
    !mounts.some(({ destination }) => destination === path) &&
    hostWritable(dirname(path));
  return {
    covering,
    hostWritable,
    movable,
    // Rename-and-replace needs one movable entry between the workspace and the path.
    replaceable(path, root) {
      for (let current = path; current !== root; current = dirname(current))
        if (movable(current)) return true;
      return false;
    },
  };
}

// Claude's producer order for the read-only preparation settings: its
// default workspace write, then the reservation that omits covered masks.
export function gitMountProducerArguments(
  project,
  { native, before = [], after = [] },
) {
  return [
    "--new-session",
    "--die-with-parent",
    "--unsetenv",
    "ANTHROPIC_API_KEY",
    "--unshare-net",
    "--ro-bind",
    "/",
    "/",
    ...before,
    "--bind",
    project,
    project,
    "--ro-bind",
    project,
    project,
    ...after,
    "--dev",
    "/dev",
    "--unshare-pid",
    "--unshare-user",
    "--cap-drop",
    "ALL",
    ...(native ? ["--proc", "/proc"] : ["--bind", "/proc", "/proc"]),
    "--unsetenv",
    "SRT_ALLOW_NESTED_USERNS",
    "--",
    "/bin/sh",
    "-c",
    "edit",
  ];
}

export async function createGitMountFixture(t) {
  const root = await realpath(await mkdtemp(join(tmpdir(), "claude-mounts-")));
  t.after(() => rm(root, { recursive: true, force: true }));
  const project = join(root, "project");
  const outside = join(root, "outside");
  const nested = join(project, "nested");
  const selected = join(nested, "RUNNER.md");
  const control = join(nested, ".mcp.json");
  const notes = join(nested, "notes.md");
  const source = join(project, "src", "module.js");
  await mkdir(join(project, ".git"), { recursive: true });
  await Promise.all(
    [join(project, ".claude"), join(project, "src"), nested, outside].map(
      (path) => mkdir(path),
    ),
  );
  await Promise.all([
    writeFile(join(project, ".git", "config"), ""),
    writeFile(join(project, "package.json"), "{}"),
    writeFile(join(project, ".claude", "settings.json"), "{}\n"),
    writeFile(join(outside, "external.md"), "External.\n"),
    writeFile(control, "{}\n"),
    writeFile(selected, "Run checks.\n"),
    writeFile(notes, "Notes.\n"),
    writeFile(source, "export {};\n"),
  ]);
  const bwrap = await createFakeBubblewrap(t);
  const readLog = () => readFile(bwrap.logPath, "utf8");

  const runTurn = async ({ native, access }, inspect) => {
    let inspectionError;
    const fixture = createFixture({
      nativeSandbox: native ? true : "nested-denied",
      env: {
        ...process.env,
        ANTHROPIC_API_KEY: "provider-token",
        AGENT_RUNNER_FAKE_BWRAP_LOG: bwrap.logPath,
        AGENT_RUNNER_FAKE_BWRAP_NATIVE: native ? "1" : "0",
        PATH: `${bwrap.directory}${delimiter}${process.env.PATH ?? ""}`,
      },
      async handle({ call }) {
        if (call.file === "git" && call.argumentsList.includes("rev-parse"))
          return { stdout: `${project}/.git\n.git\n`, stderr: "" };
        if (call.file !== "claude" || !call.argumentsList.includes("-p"))
          return;
        try {
          const launcher = await resolveTestExecutable(
            "bwrap",
            call.options.env.PATH,
          );
          assert.equal(launcher, call.commandLauncherPath);
          const launch = (argumentsList) =>
            executeFile(launcher, argumentsList, { env: call.options.env });
          const producer = (mounts) =>
            gitMountProducerArguments(project, { native, ...mounts });
          await inspect({ launch, producer });
        } catch (cause) {
          inspectionError = cause;
          throw cause;
        }
      },
    });
    await fixture.adapter
      .run(request({ cwd: project, access, readPaths: [selected] }))
      .catch((cause) => {
        throw inspectionError ?? cause;
      });
  };

  return {
    root,
    project,
    nested,
    selected,
    control,
    notes,
    source,
    outside,
    readLog,
    runTurn,
    async launchTree(launch, args) {
      await launch(args);
      return effectiveMountTree(
        JSON.parse((await readLog()).trim().split("\n").at(-1)),
      );
    },
  };
}

export function assertGitWorkspaceWriteMounts(
  tree,
  { project, selected, control, outside, nested, source },
) {
  assert.equal(tree.hostWritable(source), true);
  // Ordinary source files can be created, renamed and unlinked.
  for (const path of [source, join(project, "src", "created.js")])
    assert.equal(tree.movable(path), true);
  const settings = join(project, ".claude", "settings.json");
  for (const path of [
    selected,
    control,
    join(project, ".git", "config"),
    settings,
  ]) {
    assert.equal(tree.hostWritable(path), false, path);
    assert.equal(tree.replaceable(path, project), false, path);
  }
  const external = join(outside, "external.md");
  assert.equal(tree.hostWritable(external), false, external);
  assert.equal(tree.movable(external), false, external);
  assert.equal(tree.movable(nested), false);
  // Both files remain visible at their original host paths.
  for (const path of [selected, settings]) {
    const { source, destination } = tree.covering(path);
    assert.equal(join(source, relative(destination, path)), path);
  }
}

export async function resolveTestExecutable(binary, path = process.env.PATH) {
  for (const directory of (path ?? "").split(delimiter).filter(isAbsolute)) {
    const candidate = join(directory, binary);
    try {
      await access(candidate, constants.X_OK);
      const path = await realpath(candidate);
      if ((await stat(path)).isFile()) return path;
    } catch {
      // The real-process regression is capability-gated.
    }
  }
  return undefined;
}

// Real-process regressions need a supported architecture and a bubblewrap
// that accepts the direct seccomp filter.
export async function directSeccompBubblewrap() {
  const bubblewrapBinary = await resolveTestExecutable("bwrap");
  if (
    bubblewrapBinary === undefined ||
    !Object.hasOwn(EXPECTED_SECCOMP_INSTRUCTIONS, process.arch)
  )
    return undefined;
  const capabilityDirectory = await mkdtemp(
    join(tmpdir(), "agent-runner-bwrap-seccomp-"),
  );
  let capabilityResult;
  try {
    const filterPath = join(capabilityDirectory, "filter.bpf");
    await writeFile(filterPath, expectedSeccompFilter(process.arch), {
      mode: 0o400,
    });
    const descriptor = await open(filterPath, constants.O_RDONLY);
    try {
      await rm(filterPath);
      capabilityResult = spawnSync(
        bubblewrapBinary,
        [
          "--new-session",
          "--die-with-parent",
          "--unshare-net",
          "--ro-bind",
          "/",
          "/",
          "--dev",
          "/dev",
          "--unshare-pid",
          "--unshare-user",
          "--as-pid-1",
          "--cap-drop",
          "ALL",
          "--proc",
          "/proc",
          "--seccomp",
          "3",
          "--",
          "/bin/true",
        ],
        {
          env: process.env,
          stdio: ["ignore", "ignore", "ignore", descriptor.fd],
          timeout: 10_000,
        },
      );
    } finally {
      await descriptor.close();
    }
  } finally {
    await rm(capabilityDirectory, { force: true, recursive: true });
  }
  return capabilityResult.error === undefined && capabilityResult.status === 0
    ? bubblewrapBinary
    : undefined;
}

export function policyFingerprint(
  contract,
  policies,
  version = "2.1.233",
  architecture = "x64",
  directoryDeny,
) {
  const fallbackFilterIdentity = Object.values(policies).includes(
    "runner-boundary",
  )
    ? expectedSeccompIdentity(architecture)
    : undefined;
  const accessPolicies = Object.fromEntries(
    Object.entries(policies).map(([access, isolationPolicy]) => {
      const readOnly = access !== "workspace-write";
      return [
        access,
        {
          autoMode: { classifyAllShell: true },
          disableBypassPermissionsMode: "disable",
          permissionMode: "auto",
          permissions: {
            deny: directoryDeny ?? COMMON_DENY_POLICY,
            protectedDirectoryDeny: PROTECTED_DIRECTORY_EDIT_DENIALS,
          },
          sandbox: {
            allowUnsandboxedCommands: false,
            autoAllowBashIfSandboxed: true,
            credentials: { denyDiscoveredEnvironment: true },
            enabled: true,
            enableWeakerNestedSandbox: isolationPolicy === "runner-boundary",
            excludedCommands: [],
            failIfUnavailable: true,
            filesystem: {
              disabled: false,
              gitMetadataWrite: false,
              outsideWrite: false,
              workspaceWrite: !readOnly,
            },
            isolationPolicy,
            ...(isolationPolicy === "runner-boundary"
              ? { seccompFilter: fallbackFilterIdentity }
              : {}),
            network: {
              allowedDomains: [],
              allowAllUnixSockets: isolationPolicy === "runner-boundary",
              deniedDomains: ["*"],
              strictAllowlist: true,
            },
          },
          tools:
            readOnly || directoryDeny !== undefined
              ? "Bash,Read,Glob,Grep"
              : "Bash,Read,Edit,Write,Glob,Grep",
        },
      ];
    }),
  );
  return createHash("sha256")
    .update(JSON.stringify({ accessPolicies, contract, policies, version }))
    .digest("hex");
}
