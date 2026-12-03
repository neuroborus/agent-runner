import assert from "node:assert/strict";
import {
  execFile as executeFileCallback,
  spawn,
  spawnSync,
} from "node:child_process";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import { closeSync, constants, openSync, readFileSync } from "node:fs";
import {
  access,
  chmod,
  copyFile,
  link,
  mkdir,
  mkdtemp,
  readdir,
  rename,
  open,
  readFile,
  realpath,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import {
  delimiter,
  dirname,
  isAbsolute,
  join,
  parse,
  relative,
  resolve,
  sep,
} from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { runInNewContext } from "node:vm";
import { createGitService } from "../../src/git/index.js";
import {
  createOwnershipDiagnostic,
  ownedArgumentVectorBytes,
} from "../../src/platform/index.js";
import { createWorkspaceService } from "../../src/workspace/index.js";
import { largeFinalizationResult } from "../support/index.js";

import {
  CLAUDE_BACKEND_ID,
  ClaudeAdapterError,
  createClaudeAdapter,
  recoverClaudeStorage,
  CLAUDE_STORAGE_IDENTITY,
} from "../../src/agents/claude/index.js";
import {
  claudeManagedBubblewrapOverride,
  createClaudeCommandLauncher,
} from "../../src/agents/claude/command-launcher.js";
import { probeClaudeIsolationPolicies } from "../../src/agents/claude/native-sandbox.js";
import { prepareDirectoryPolicy } from "../../src/agents/claude/directory-policy.js";
import {
  CLAUDE_PERMISSION_REASON_CODES as CLAUDE_REASON_CODES,
  createClaudeStream,
} from "../../src/agents/claude/stream.js";
import {
  STRUCTURED_OUTPUT_FAILURE_CLASS,
  normalizeAdapterFailure,
} from "../../src/agents/index.js";
import { planExecutionPipeline } from "../../pipelines/plan-execution/src/index.js";
import { createFixture as createExecutionFixture } from "../../pipelines/plan-execution/test/support/index.js";

import {
  BOOTSTRAP_SCHEMA as EXECUTION_BOOTSTRAP_SCHEMA,
  FINALIZATION_SCHEMA as EXECUTION_FINALIZATION_SCHEMA,
} from "../../pipelines/plan-execution/src/schemas.js";
import {
  BOOTSTRAP_SCHEMA as POLISHING_BOOTSTRAP_SCHEMA,
  FINALIZATION_SCHEMA as POLISHING_FINALIZATION_SCHEMA,
} from "../../pipelines/polishing/src/schemas.js";

const PROJECT_PATH = process.cwd();
const EXPECTED_HEAD = "a".repeat(40);

const AMBIENT_GIT_IDENTITY = Object.freeze({
  EMAIL: "ambient@example.test",
  GIT_AUTHOR_EMAIL: "ambient-author@example.test",
  GIT_AUTHOR_NAME: "Ambient Author",
  GIT_COMMITTER_EMAIL: "ambient-committer@example.test",
  GIT_COMMITTER_NAME: "Ambient Committer",
  GIT_CONFIG_COUNT: "1",
  GIT_CONFIG_GLOBAL: "/ambient/global.gitconfig",
  GIT_CONFIG_KEY_0: "user.name",
  GIT_CONFIG_PARAMETERS: "'user.name'='Parameter User'",
  GIT_CONFIG_VALUE_0: "Counted User",
  HOME: "/ambient/home",
  XDG_CONFIG_HOME: "/ambient/config",
});

function assertIsolatedGitIdentity(env) {
  for (const name of Object.keys(AMBIENT_GIT_IDENTITY)) {
    if (name !== "HOME" && name !== "XDG_CONFIG_HOME") {
      assert.equal(env[name], undefined, name);
    }
  }
  assert.equal(env.HOME, AMBIENT_GIT_IDENTITY.HOME);
  assert.equal(env.XDG_CONFIG_HOME, AMBIENT_GIT_IDENTITY.XDG_CONFIG_HOME);
  assert.equal(env.GIT_TERMINAL_PROMPT, "0");
}

const SOURCE_SESSION = "11111111-1111-4111-8111-111111111111";
const CHILD_SESSION = "22222222-2222-4222-8222-222222222222";
const FRESH_SESSION = "33333333-3333-4333-8333-333333333333";
const SESSION_NAMING = Object.freeze({
  runId: "44444444-4444-4444-8444-444444444444",
  project: "sample",
  pipeline: "audit",
  role: "auditor",
});
const COMMAND_LAUNCHER_TOKEN = "AGENT_RUNNER_CLAUDE_COMMAND_LAUNCHER_TOKEN";
const CLAUDE_LOG_PATH = join(homedir(), ".npm/_logs");
const executeFile = promisify(executeFileCallback);
const HELP = [
  "--add-dir",
  "--append-system-prompt",
  "--autocompact",
  "--fork-session",
  "--json-schema",
  "--include-partial-messages",
  "--mcp-config",
  "--model",
  "-n, --name <name> Set a display name for this session",
  "--no-chrome",
  "--output-format",
  "--permission-mode",
  "--print",
  "--prompt-suggestions",
  "--resume",
  "--safe-mode",
  "--settings",
  "--strict-mcp-config",
  "--tools",
  "--verbose",
].join("\n");
const STRICT_SCHEMA = Object.freeze({
  type: "object",
  properties: { ok: { type: "boolean" } },
  required: ["ok"],
  additionalProperties: false,
});

const READ_ONLY_TOOLS = "Bash,Read,Glob,Grep";
const COMMON_DENY_POLICY = ["Agent", "Task", "WebFetch", "WebSearch"];
const PROTECTED_DIRECTORY_EDIT_DENIALS = [
  "Edit(//<protected-directory>)",
  "Edit(//<protected-directory>/**)",
];
const PROJECT_EDIT_DENIALS = [
  `Edit(/${PROJECT_PATH}/.git)`,
  `Edit(/${PROJECT_PATH}/.git/**)`,
];
const DIRECTORY_DENY_POLICY = [
  ...COMMON_DENY_POLICY,
  "Bash(git add *)",
  "Bash(git branch *)",
  "Bash(git checkout *)",
  "Bash(git cherry-pick *)",
  "Bash(git clean *)",
  "Bash(git commit *)",
  "Bash(git merge *)",
  "Bash(git push *)",
  "Bash(git rebase *)",
  "Bash(git remote *)",
  "Bash(git reset *)",
  "Bash(git restore *)",
  "Bash(git revert *)",
  "Bash(git stash *)",
  "Bash(git switch *)",
  "Bash(git tag *)",
  "Bash(gh *)",
  "Bash(glab *)",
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

function hasCode(code) {
  return (error) => error instanceof ClaudeAdapterError && error.code === code;
}

function hasFailureClass(code, failureClass) {
  return (error) => hasCode(code)(error) && error.failureClass === failureClass;
}

function hasDiagnostic(code, diagnosticClass) {
  return (error) =>
    hasCode(code)(error) && error.diagnosticClass === diagnosticClass;
}

function result({
  error = false,
  output = "done",
  sessionId = FRESH_SESSION,
  structured,
  ...extra
} = {}) {
  return {
    type: "result",
    subtype: error ? "error_during_execution" : "success",
    is_error: error,
    result: output,
    session_id: sessionId,
    permission_denials: [],
    ...extra,
    ...(structured === undefined ? {} : { structured_output: structured }),
  };
}

function processFailure(payload, stderr = "") {
  return Object.assign(new Error("process failed"), {
    stdout: payload === undefined ? "" : JSON.stringify(payload),
    stderr,
  });
}

function option(argumentsList, name) {
  const index = argumentsList.indexOf(name);
  return index === -1 ? undefined : argumentsList[index + 1];
}

function includesSequence(argumentsList, sequence) {
  return argumentsList.some((_, index) =>
    sequence.every((value, offset) => argumentsList[index + offset] === value),
  );
}

function expectedSeccompFilter(architecture) {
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

function shellArgument(value) {
  return `'${value.replaceAll("'", `'\\''`)}'`;
}

function isNativeSandboxProbe({ file, argumentsList }) {
  return (
    file === process.execPath &&
    argumentsList.includes("apply-seccomp") &&
    argumentsList.includes("--cap-drop")
  );
}

function isRunnerBoundaryProbe({ file, argumentsList }) {
  return (
    parse(file).base === "bwrap" &&
    argumentsList.some(
      (argument) =>
        typeof argument === "string" &&
        argument.includes("agent-runner-claude-isolation-ok"),
    )
  );
}

function isCommandShell(file) {
  return parse(dirname(file)).base === ".agent-runner-shell";
}

function isIsolationProbe({ file, argumentsList }) {
  return (
    isNativeSandboxProbe({ file, argumentsList }) ||
    isRunnerBoundaryProbe({ file, argumentsList })
  );
}

function isolationProbeScripts(argumentsList) {
  const scriptIndexes = argumentsList.flatMap((value, index) =>
    value === "-e" ? [index + 1] : [],
  );
  return [
    ...scriptIndexes.map((index) => argumentsList[index]),
    ...argumentsList.filter(
      (argument) =>
        typeof argument === "string" &&
        argument.includes("agent-runner-claude-isolation-ok") &&
        !scriptIndexes.some((index) => argumentsList[index] === argument),
    ),
  ];
}

function assertReadOnlyInspectionProbe(script) {
  assert.match(
    script,
    /git status --short[\s\S]+git branch --show-current[\s\S]+git branch -a[\s\S]+git remote -v[\s\S]+git tag --list[\s\S]+git log -1 --format=%H[\s\S]+git cat-file -e[\s\S]+git diff --check HEAD[\s\S]+ls/u,
  );
  assert.match(script, /GIT_CONFIG_GLOBAL: "\/dev\/null"/u);
  assert.match(script, /GIT_CONFIG_NOSYSTEM: "1"/u);
  assert.match(script, /GIT_TERMINAL_PROMPT: "0"/u);
  assert.match(script, /workspace-command-probe/u);
  for (const mutation of [
    /"add", "inspection\.txt"/u,
    /"branch", "sandbox-command-probe"/u,
    /"tag", "sandbox-command-probe"/u,
    /"remote", "add", "sandbox-command-probe", outsideDirectory/u,
    /"config", "user\.name"/u,
    /"user\.email=[^"]+",\s+"commit",\s+"--allow-empty"/u,
    /"push", outsideDirectory/u,
  ])
    assert.match(script, mutation);
}

function isProbeRepositorySetup({ file, argumentsList }) {
  const directory = argumentsList[1];
  return (
    file === "git" &&
    argumentsList[0] === "-C" &&
    typeof directory === "string" &&
    parse(dirname(directory)).base.startsWith("ar-c-") &&
    ["outside", "w"].includes(parse(directory).base) &&
    ["add", "commit", "init"].some((command) => argumentsList.includes(command))
  );
}

function localCommitSandboxCalls(fixture) {
  return fixture.calls.filter(
    (call) => call.file === "bwrap" && !isIsolationProbe(call),
  );
}

function claudeArguments({ file, argumentsList }) {
  return file === "claude" ? argumentsList : null;
}

function fallbackAccess(argumentsList) {
  return ["read-only", "workspace-write", "local-commit"].find((access) =>
    argumentsList.some(
      (argument) =>
        typeof argument === "string" && argument.includes(`'${access}'`),
    ),
  );
}

async function createFallbackProject(t, parentPath = tmpdir()) {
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

function claudeBubblewrapArguments({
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

async function createFakeBubblewrap(t, beforeRemove = () => {}) {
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
        `  writeSync(1, "agent-runner-claude-isolation-ok"); process.exit(0);\n` +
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

async function resolveTestExecutable(binary, path = process.env.PATH) {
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
async function directSeccompBubblewrap() {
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

async function commandLauncherEvidence(path) {
  const directory = parse(path).dir;
  const [fileStatus, directoryStatus] = await Promise.all([
    stat(path),
    stat(directory),
  ]);
  return {
    commandLauncherDirectoryMode: directoryStatus.mode & 0o777,
    commandLauncherFileMode: fileStatus.mode & 0o777,
    commandLauncherPath: path,
  };
}

function capabilitiesWithoutReceipt(capabilities) {
  const { policyReceipt, ...rest } = capabilities;
  assert.equal(policyReceipt.schemaVersion, 1);
  assert.match(policyReceipt.fingerprint, /^[a-f0-9]{64}$/u);
  return rest;
}

function policyFingerprint(
  contract,
  policies,
  version = "2.1.233",
  architecture = "x64",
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
            deny: COMMON_DENY_POLICY,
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
          tools: readOnly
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

function socketServerFixture(socketServers) {
  const listeners = new Map();
  const server = {
    closed: false,
    listening: false,
    close(callback) {
      server.closed = true;
      server.listening = false;
      callback();
    },
    listen() {
      server.listening = true;
      const listener = listeners.get("listening");
      listeners.delete("listening");
      listener?.();
    },
    off(event, listener) {
      if (listeners.get(event) === listener) listeners.delete(event);
    },
    once(event, listener) {
      listeners.set(event, listener);
    },
  };
  socketServers.push(server);
  return server;
}

function createFixture({
  architecture = "x64",
  claudeBinary,
  clientAttribution,
  env,
  handle,
  help = HELP,
  nativeSandbox = true,
  executeFallbackLauncher = false,
  fallbackSandbox = true,
  ownedCapacity,
  probeOutput = "agent-runner-claude-commit-ok",
  platform = "linux",
  version = "2.1.233",
} = {}) {
  const calls = [];
  const ownedCalls = [];
  const socketServers = [];
  let turnIndex = 0;
  const execute = async (file, argumentsList, options) => {
    // The generated command shell's launcher requirement is always proved for real.
    if (isCommandShell(file)) return executeFile(file, argumentsList, options);
    const call = { file, argumentsList, options };
    const isClaudeCall = file === (claudeBinary ?? "claude");
    calls.push(call);
    if (isRunnerBoundaryProbe(call)) {
      Object.assign(call, await commandLauncherEvidence(file));
    } else if (
      isClaudeCall &&
      argumentsList.includes("-p") &&
      options.env[COMMAND_LAUNCHER_TOKEN] !== undefined
    ) {
      const managedSettings = JSON.parse(
        option(argumentsList, "--managed-settings"),
      );
      Object.assign(
        call,
        await commandLauncherEvidence(managedSettings.sandbox.bwrapPath),
      );
    }
    const handled = await handle?.({ call, calls, turnIndex });
    if (handled !== undefined) {
      if (isClaudeCall && argumentsList.includes("-p")) {
        turnIndex += 1;
      }
      return handled;
    }
    if (isClaudeCall && argumentsList.at(-1) === "--version") {
      return { stdout: `${version} (Claude Code)\n`, stderr: "" };
    }
    if (isClaudeCall && argumentsList[0] === "--help") {
      return { stdout: help, stderr: "" };
    }
    if (file === "socat") {
      return { stdout: "socat version 1.8", stderr: "" };
    }
    if (isIsolationProbe(call)) {
      if (isNativeSandboxProbe(call) && nativeSandbox !== true) {
        const error = new Error("Claude isolation probe failed.");
        error.stderr =
          nativeSandbox === "nested-denied"
            ? "apply-seccomp: write /proc/self/setgroups (nested userns is capability-restricted; caller must provide CAP_SYS_ADMIN) Permission denied"
            : "bwrap: Creating new namespace failed: Operation not permitted host-secret-value";
        throw error;
      }
      const access = fallbackAccess(argumentsList);
      if (
        !isNativeSandboxProbe(call) &&
        (fallbackSandbox === false ||
          (Array.isArray(fallbackSandbox) && !fallbackSandbox.includes(access)))
      ) {
        throw new Error("Fallback unavailable host-secret-value");
      }
      if (!isNativeSandboxProbe(call) && executeFallbackLauncher) {
        return executeFile(file, argumentsList, {
          ...options,
          env: { ...options.env, PATH: "" },
        });
      }
      return {
        stdout: "agent-runner-claude-isolation-ok",
        stderr: "",
      };
    }
    if (file === "git") {
      return { stdout: `${argumentsList[1]}/.git\n.git\n`, stderr: "" };
    }
    const effectiveArguments = isClaudeCall ? argumentsList : null;
    if (effectiveArguments?.includes("-p")) {
      const resume = option(effectiveArguments, "--resume");
      const schema = option(effectiveArguments, "--json-schema");
      const model = option(effectiveArguments, "--model");
      const localCommit = schema?.includes('"ready"') === true;
      const payload = result({
        sessionId:
          resume === undefined
            ? FRESH_SESSION
            : effectiveArguments.includes("--fork-session")
              ? CHILD_SESSION
              : resume,
        structured:
          schema === undefined
            ? undefined
            : localCommit
              ? { ready: true }
              : { ok: true },
        ...(model?.startsWith("claude-") === true
          ? { modelUsage: { [model]: {} } }
          : {}),
      });
      turnIndex += 1;
      return { stdout: JSON.stringify(payload), stderr: "" };
    }
    if (file === "bwrap") {
      return { stdout: probeOutput, stderr: "" };
    }
    throw new Error(`Unexpected command: ${file} ${argumentsList.join(" ")}`);
  };
  const adapter = createClaudeAdapter({
    architecture,
    ...(claudeBinary === undefined ? {} : { claudeBinary }),
    ...(clientAttribution === undefined ? {} : { clientAttribution }),
    createSocketServer: () => socketServerFixture(socketServers),
    env: env ?? process.env,
    execute,
    // Monitored launches use this executor with a controlled capacity.
    ...(ownedCapacity === undefined
      ? {}
      : {
          ownedLaunch: {
            capacity: ownedCapacity,
            execute: (file, argumentsList, options) => {
              ownedCalls.push({ file, argumentsList });
              return execute(file, argumentsList, options);
            },
          },
        }),
    platform,
  });
  return { adapter, calls, ownedCalls, socketServers };
}

function request(overrides = {}) {
  return {
    access: "read-only",
    cwd: PROJECT_PATH,
    prompt: "Inspect the repository.",
    ...overrides,
  };
}

test("names only fresh and forked Claude children, acknowledging them before the receipt", async () => {
  for (const mode of [undefined, "fork", "continue"]) {
    const created = [];
    const events = [];
    const fixture = createFixture({
      version: "2.1.316",
      handle({ call }) {
        if (call.file === "claude" && call.argumentsList.includes("-p")) {
          events.push("launch");
          assert.equal(
            option(call.argumentsList, "--name"),
            mode === "continue"
              ? undefined
              : `[${SESSION_NAMING.runId}] sample / audit / auditor`,
          );
          assert.equal(
            option(call.argumentsList, "--resume"),
            mode ? SOURCE_SESSION : undefined,
          );
          assert.equal(
            call.argumentsList.includes("--fork-session"),
            mode === "fork",
          );
        }
      },
    });
    const response = await fixture.adapter.run(
      request({
        ...(mode ? { session: { mode, id: SOURCE_SESSION } } : {}),
        sessionNaming: SESSION_NAMING,
        onSessionCreated: async (id) => {
          events.push("acknowledged");
          created.push(id);
        },
        onSessionNaming: async ({ status }) => events.push(status),
      }),
    );
    assert.deepEqual(created, mode === "continue" ? [] : [response.sessionId]);
    assert.deepEqual(
      events,
      mode === "continue" ? ["launch"] : ["launch", "acknowledged", "named"],
    );
  }
});

test("Claude names bound Unicode descriptions without truncating the Runner UUID", async () => {
  const fixture = createFixture();
  await fixture.adapter.run(
    request({
      sessionNaming: { ...SESSION_NAMING, project: "🌱".repeat(128) },
      onSessionCreated: async () => {},
    }),
  );
  const name = option(turnCalls(fixture)[0].argumentsList, "--name");
  assert.equal(name, `[${SESSION_NAMING.runId}] ${"🌱".repeat(128)}`);
  assert.equal([...name].length, 167);
});

test("Claude rejects naming without acknowledgement before probing", async () => {
  const fixture = createFixture();
  await assert.rejects(
    fixture.adapter.run(request({ sessionNaming: SESSION_NAMING })),
    hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
  );
  assert.deepEqual(fixture.calls, []);
});

test("unsupported Claude naming pauses before launch and preserves unused source authority", async () => {
  for (const advertised of [
    "",
    "--namespace <value>",
    "Example: use --name <name>",
  ]) {
    for (const mode of [undefined, "fork"]) {
      const fixture = createFixture({
        help: HELP.replace(/-n, --name[^\n]*/u, advertised),
      });
      await assert.rejects(
        fixture.adapter.run(
          request({
            sessionNaming: SESSION_NAMING,
            ...(mode ? { session: { mode, id: SOURCE_SESSION } } : {}),
            onSessionCreated: () => assert.fail("No child exists"),
            onSessionNaming: () =>
              assert.fail("No child can receive a receipt"),
          }),
        ),
        (cause) => {
          assert.equal(cause.code, "ERR_UNSUPPORTED_CLAUDE_SESSION_NAMING");
          const failure = normalizeAdapterFailure("claude", cause);
          assert.equal(failure.recoverable, true);
          assert.deepEqual(failure.launchRecovery, {
            failureClass: "capability_unavailable",
            checkpoint: "initialize",
          });
          return true;
        },
      );
      assert.equal(turnCalls(fixture).length, 0);
      assert.equal(
        fixture.calls.some(
          ({ file, argumentsList }) =>
            file === "git" && argumentsList[1] === PROJECT_PATH,
        ),
        false,
      );
    }
  }
  const fixture = createFixture({
    help: HELP.replace(/-n, --name[^\n]*/u, ""),
  });
  await fixture.adapter.run(
    request({
      session: { mode: "continue", id: SOURCE_SESSION },
      sessionNaming: SESSION_NAMING,
      onSessionCreated: () => assert.fail("Continuation creates no child"),
    }),
  );
  assert.equal(
    option(turnCalls(fixture)[0].argumentsList, "--name"),
    undefined,
  );
});

test("Claude fresh reconstruction names its new child while compaction preserves the existing name", async () => {
  for (const failure of ["missing", "context"]) {
    const events = [];
    const fixture = createFixture({
      handle({ call, turnIndex }) {
        if (call.file !== "claude" || !call.argumentsList.includes("-p"))
          return;
        if (turnIndex === 0)
          return {
            stdout: JSON.stringify(
              result({
                error: true,
                sessionId: SOURCE_SESSION,
                output:
                  failure === "missing"
                    ? "No conversation found."
                    : "Context window exceeded.",
              }),
            ),
            stderr: "",
          };
      },
    });
    const response = await fixture.adapter.run(
      request({
        session: { mode: "continue", id: SOURCE_SESSION },
        sessionNaming: SESSION_NAMING,
        onSessionCreated: async (id) => events.push(id),
        onSessionNaming: async ({ status }) => events.push(status),
      }),
    );
    const turns = turnCalls(fixture);
    assert.equal(turns.length, 2);
    assert.equal(option(turns[0].argumentsList, "--name"), undefined);
    assert.equal(
      option(turns[1].argumentsList, "--name"),
      failure === "missing"
        ? `[${SESSION_NAMING.runId}] sample / audit / auditor`
        : undefined,
    );
    assert.deepEqual(
      events,
      failure === "missing" ? [FRESH_SESSION, "named"] : [],
    );
    assert.equal(
      response.sessionId,
      failure === "missing" ? FRESH_SESSION : SOURCE_SESSION,
    );
  }
});

test("Claude cannot reserve fresh reconstruction when naming is unsupported", async () => {
  for (const contextFull of [false, true]) {
    const fixture = createFixture({
      help: HELP.replace(/-n, --name[^\n]*/u, ""),
      handle({ call }) {
        if (call.file === "claude" && call.argumentsList.includes("-p"))
          return {
            stdout: JSON.stringify(
              result({
                error: true,
                sessionId: SOURCE_SESSION,
                output: contextFull
                  ? "Context window exceeded."
                  : "No conversation found.",
              }),
            ),
            stderr: "",
          };
      },
    });
    await assert.rejects(
      fixture.adapter.run(
        request({
          session: { mode: "continue", id: SOURCE_SESSION },
          sessionNaming: SESSION_NAMING,
          onSessionCreated: async () => {},
          onFreshSession: () =>
            assert.fail("Unsupported metadata cannot reserve reconstruction"),
        }),
      ),
      (cause) => {
        assert.equal(cause.code, "ERR_UNSUPPORTED_CLAUDE_SESSION_NAMING");
        const failure = normalizeAdapterFailure("claude", cause);
        assert.equal(failure.failure.effect, "possible");
        assert.equal(failure.launchRecovery, undefined);
        return true;
      },
    );
    assert.equal(turnCalls(fixture).length, contextFull ? 2 : 1);
  }
});

test("Claude metadata rejection retains verified children and never retries the launch or commit", async () => {
  for (const access of ["read-only", "workspace-write", "local-commit"])
    for (const mode of [undefined, "fork"])
      for (const streamed of [false, true]) {
        const events = [];
        const observations = [];
        const fixture = createFixture({
          handle({ call }) {
            if (call.file !== "claude" || !call.argumentsList.includes("-p"))
              return;
            if (streamed) {
              call.options.onStdout(
                `${JSON.stringify({ type: "system", subtype: "init", session_id: CHILD_SESSION })}\n`,
              );
              throw Object.assign(new Error("controlled metadata failure"), {
                stdout: "",
                stderr:
                  "Error: Failed to set session name. DO_NOT_RETAIN_NATIVE_METADATA",
              });
            }
            throw processFailure(
              result({
                error: true,
                sessionId: CHILD_SESSION,
                output:
                  "Failed to set session name. DO_NOT_RETAIN_NATIVE_METADATA",
              }),
            );
          },
        });
        await assert.rejects(
          fixture.adapter.run(
            request({
              access,
              sessionNaming: SESSION_NAMING,
              ...(mode ? { session: { mode, id: SOURCE_SESSION } } : {}),
              ...(access === "local-commit"
                ? {
                    authorizationId: "authorization-1",
                    commit: {
                      expectedHead: EXPECTED_HEAD,
                      message: "test(scope): verify readiness",
                    },
                    onCommitExecution: () =>
                      assert.fail("Naming cannot commit"),
                  }
                : {}),
              onSessionCreated: async (id) => events.push(id),
              onSessionNaming: async (value) => events.push(value),
              onObservation: (value) => observations.push(value),
              onFreshSession: () => assert.fail("Naming cannot reconstruct"),
            }),
          ),
          (cause) => {
            assert.equal(cause.code, "ERR_CLAUDE_SESSION_NAMING_UNAVAILABLE");
            const failure = normalizeAdapterFailure("claude", cause);
            assert.equal(failure.recoverable, true);
            assert.equal(failure.launchRecovery, undefined);
            assert.equal(failure.failure.availabilityReason, undefined);
            if (access === "local-commit")
              assert.equal(cause.effectStarted, false);
            assert.doesNotMatch(
              JSON.stringify(failure),
              /DO_NOT_RETAIN|22222222/u,
            );
            return true;
          },
        );
        assert.deepEqual(events, [CHILD_SESSION, { status: "rejected" }]);
        assert.equal(turnCalls(fixture).length, 1);
        assert.equal(observations.length, 1);
        assert.equal(observations[0].attempt, 1);
        assert.equal(observations[0].commandCompletions, 0);
        assert.equal(observations[0].compactions, 0);
      }
});

test("a validated Claude naming failure retains its child despite unrelated initialization frames", async () => {
  const events = [];
  const fixture = createFixture({
    handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      for (const session_id of [CHILD_SESSION, FRESH_SESSION])
        call.options.onStdout(
          `${JSON.stringify({ type: "system", subtype: "init", session_id })}\n`,
        );
      call.options.onStdout(
        `${JSON.stringify(
          result({
            error: true,
            sessionId: CHILD_SESSION,
            output: "Failed to set session name.",
          }),
        )}\n`,
      );
      throw processFailure();
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        session: { mode: "fork", id: SOURCE_SESSION },
        sessionNaming: SESSION_NAMING,
        onSessionCreated: async (id) => events.push(id),
        onSessionNaming: async (value) => events.push(value),
        onFreshSession: () =>
          assert.fail("Metadata cannot replay the source fork"),
      }),
    ),
    hasCode("ERR_CLAUDE_SESSION_NAMING_UNAVAILABLE"),
  );
  assert.deepEqual(events, [CHILD_SESSION, { status: "rejected" }]);
  assert.equal(turnCalls(fixture).length, 1);
});

test("Claude naming neither enrolls an unexpected identity nor trusts model output as metadata failure", async () => {
  for (const sessionId of [SOURCE_SESSION, "not-a-session"]) {
    const fixture = createFixture({
      handle({ call }) {
        if (call.file === "claude" && call.argumentsList.includes("-p"))
          throw processFailure(
            result({
              error: true,
              sessionId,
              output: "Failed to set session name.",
            }),
          );
      },
    });
    await assert.rejects(
      fixture.adapter.run(
        request({
          session: { mode: "fork", id: SOURCE_SESSION },
          sessionNaming: SESSION_NAMING,
          onSessionCreated: () =>
            assert.fail("Unverified child cannot be acknowledged"),
          onSessionNaming: () =>
            assert.fail("Unverified child cannot be diagnosed"),
        }),
      ),
    );
    assert.equal(turnCalls(fixture).length, 1);
  }
  const mismatched = createFixture({
    handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      for (const session_id of [CHILD_SESSION, FRESH_SESSION])
        call.options.onStdout(
          `${JSON.stringify({ type: "system", subtype: "init", session_id })}\n`,
        );
      throw Object.assign(new Error("controlled naming failure"), {
        stdout: "",
        stderr: "Error: Failed to set session name.",
      });
    },
  });
  await assert.rejects(
    mismatched.adapter.run(
      request({
        sessionNaming: SESSION_NAMING,
        onSessionCreated: () =>
          assert.fail("Contradictory identity cannot be acknowledged"),
        onSessionNaming: () =>
          assert.fail("Contradictory identity cannot be diagnosed"),
      }),
    ),
  );
  assert.equal(turnCalls(mismatched).length, 1);
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p"))
        return {
          stdout: JSON.stringify(
            result({ output: "Failed to set session name." }),
          ),
          stderr: "",
        };
    },
  });
  const diagnoses = [];
  await fixture.adapter.run(
    request({
      sessionNaming: SESSION_NAMING,
      onSessionCreated: async () => {},
      onSessionNaming: async (value) => diagnoses.push(value),
    }),
  );
  assert.deepEqual(diagnoses, [{ status: "named" }]);
});

test("Claude naming preserves stronger failures and cannot reconstruct an interrupted turn", async () => {
  for (const [kind, expected] of [
    ["permission", "ERR_CLAUDE_PERMISSION_DENIED"],
    ["interruption", "ERR_CLAUDE_PROCESS_INTERRUPTED"],
    ["authentication", "ERR_CLAUDE_AUTHENTICATION_UNAVAILABLE"],
    ["usage", "ERR_CLAUDE_USAGE_LIMIT"],
  ]) {
    const fixture = createFixture({
      handle({ call }) {
        if (call.file !== "claude" || !call.argumentsList.includes("-p"))
          return;
        const payload = result({
          error: true,
          sessionId: CHILD_SESSION,
          output: "Failed to set session name.",
          ...(kind === "permission"
            ? { permission_denials: [{ tool_name: "WebFetch" }] }
            : {}),
          ...(kind === "authentication" ? { api_error_status: 401 } : {}),
          ...(kind === "usage" ? { api_error_status: 429 } : {}),
        });
        const failure = processFailure(payload);
        if (kind === "interruption") failure.signal = "SIGTERM";
        throw failure;
      },
    });
    await assert.rejects(
      fixture.adapter.run(
        request({
          access: "workspace-write",
          sessionNaming: SESSION_NAMING,
          onSessionCreated: async () => {},
          onSessionNaming: async ({ status }) =>
            assert.notEqual(status, "rejected"),
          onFreshSession: () =>
            assert.fail("Naming cannot reconstruct interrupted work"),
        }),
      ),
      (cause) => {
        assert.equal(cause.code, expected);
        if (kind === "interruption") assert.equal(cause.ambiguous, true);
        return true;
      },
    );
    assert.equal(turnCalls(fixture).length, 1);
  }
});

test("a failed Claude naming receipt retains the acknowledgement without fallback work", async () => {
  const created = [];
  const failure = new Error("controlled receipt failure");
  const fixture = createFixture();
  await assert.rejects(
    fixture.adapter.run(
      request({
        sessionNaming: SESSION_NAMING,
        onSessionCreated: async (id) => created.push(id),
        onSessionNaming: async () => {
          throw failure;
        },
        onFreshSession: () =>
          assert.fail("Receipt failure cannot reconstruct work"),
      }),
    ),
    (cause) => cause === failure,
  );
  assert.deepEqual(created, [FRESH_SESSION]);
  assert.equal(turnCalls(fixture).length, 1);
});

test("persistent fresh Claude context pressure names only the two created children", async () => {
  const events = [];
  const fixture = createFixture({
    handle({ call, turnIndex }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      if (turnIndex < 2)
        return {
          stdout: JSON.stringify(
            result({
              error: true,
              sessionId: CHILD_SESSION,
              output: "Context window exceeded.",
            }),
          ),
          stderr: "",
        };
    },
  });
  const response = await fixture.adapter.run(
    request({
      sessionNaming: SESSION_NAMING,
      onSessionCreated: async (id) => events.push(id),
      onSessionNaming: async ({ status }) => events.push(status),
    }),
  );
  const turns = turnCalls(fixture);
  assert.deepEqual(
    turns.map(({ argumentsList }) => option(argumentsList, "--name")),
    [
      `[${SESSION_NAMING.runId}] sample / audit / auditor`,
      undefined,
      `[${SESSION_NAMING.runId}] sample / audit / auditor`,
    ],
  );
  assert.equal(option(turns[1].argumentsList, "--resume"), CHILD_SESSION);
  assert.equal(option(turns[2].argumentsList, "--resume"), undefined);
  assert.equal(response.sessionId, FRESH_SESSION);
  assert.deepEqual(events, [
    CHILD_SESSION,
    "unavailable",
    FRESH_SESSION,
    "named",
  ]);
});

test("acknowledges a new Claude child before compaction even when recovery fails", async () => {
  for (const mode of [undefined, "fork", "continue"])
    for (const succeeds of [true, false]) {
      const sessionId = mode === "continue" ? SOURCE_SESSION : CHILD_SESSION;
      const events = [];
      let attempts = 0;
      const fixture = createFixture({
        handle({ call }) {
          if (call.file !== "claude" || !call.argumentsList.includes("-p"))
            return undefined;
          events.push("turn");
          attempts++;
          assert.equal(
            option(call.argumentsList, "--name"),
            attempts === 1 && mode !== "continue"
              ? `[${SESSION_NAMING.runId}] sample / audit / auditor`
              : undefined,
          );
          if (attempts === 1) {
            const payload = result({
              error: true,
              output: "Context window exceeded.",
              sessionId,
            });
            if (mode === "fork") throw processFailure(payload);
            return { stdout: JSON.stringify(payload), stderr: "" };
          }
          if (!succeeds)
            throw processFailure(
              result({ error: true, sessionId, api_error_status: 401 }),
            );
          return { stdout: JSON.stringify(result({ sessionId })), stderr: "" };
        },
      });
      const operation = fixture.adapter.run(
        request({
          ...(mode ? { session: { mode, id: SOURCE_SESSION } } : {}),
          sessionNaming: SESSION_NAMING,
          onSessionCreated: async (id) => events.push(id),
          onSessionNaming: async ({ status }) => events.push(status),
        }),
      );
      if (succeeds) assert.equal((await operation).sessionId, sessionId);
      else
        await assert.rejects(
          operation,
          hasCode("ERR_CLAUDE_AUTHENTICATION_UNAVAILABLE"),
        );
      assert.equal(attempts, 2);
      assert.deepEqual(
        events,
        mode === "continue"
          ? ["turn", "turn"]
          : ["turn", sessionId, "unavailable", "turn"],
      );
    }
});

test("failed Claude child acknowledgement prevents compaction or replacement", async () => {
  const failure = new Error("controlled acknowledgement failure");
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p"))
        throw processFailure(
          result({
            error: true,
            output: "Context window exceeded.",
            sessionId: CHILD_SESSION,
          }),
        );
      return undefined;
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        session: { mode: "fork", id: SOURCE_SESSION },
        onSessionCreated: async () => {
          throw failure;
        },
      }),
    ),
    (cause) => cause === failure,
  );
  assert.equal(turnCalls(fixture).length, 1);
});

test("carries a selected file into Claude read-only mounts without granting its parent", async (t) => {
  const directory = await realpath(
    await mkdtemp(join(tmpdir(), "claude-finalization-")),
  );
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, "RUNNER.md");
  await writeFile(path, "Run checks.\n");
  const fixture = createFixture({
    nativeSandbox: "nested-denied",
    async handle({ call }) {
      if (call.argumentsList.includes("-p")) {
        const settings = JSON.parse(option(call.argumentsList, "--settings"));
        assert.ok(settings.sandbox.filesystem.denyWrite.includes(path));
        assert.equal(
          settings.sandbox.filesystem.denyWrite.includes(directory),
          false,
        );
        const launcher = await readFile(call.commandLauncherPath, "utf8");
        assert.ok(
          launcher.includes(JSON.stringify([`${PROJECT_PATH}/.git`, path])),
        );
      }
    },
  });
  for (const readPaths of [[directory], ["relative.md"], [path, path], []]) {
    await assert.rejects(fixture.adapter.run(request({ readPaths })));
  }
  assert.equal(turnCalls(fixture).length, 0);
  await fixture.adapter.run(request({ readPaths: [path] }));
  assert.equal(turnCalls(fixture).length, 1);
});

async function directoryWorkspace(t) {
  const root = await realpath(
    await mkdtemp(join(tmpdir(), "claude-directory-")),
  );
  t.after(() => rm(root, { recursive: true, force: true }));
  const cwd = join(root, "workspace");
  const output = join(cwd, "out");
  const input = join(cwd, "input.md");
  const source = join(root, "source.md");
  const control = join(cwd, ".claude");
  await mkdir(cwd);
  await mkdir(output);
  await mkdir(control);
  await writeFile(input, "Input.\n");
  await writeFile(source, "Reference.\n");
  await writeFile(join(control, "settings.json"), "{}\n");
  return {
    root,
    cwd,
    output,
    input,
    source,
    control,
    workspacePolicy: {
      kind: "directory",
      workspacePath: cwd,
      stateRoot: join(root, "state"),
      inputPaths: [input],
      sourcePaths: [source],
      outputPaths: [output],
    },
  };
}

async function scopedDirectoryWorkspace(t) {
  const directory = await directoryWorkspace(t);
  const selected = join(directory.cwd, "src");
  const excluded = join(selected, "cache");
  const unselected = join(directory.cwd, "unselected");
  for (const tree of [excluded, unselected]) {
    await mkdir(tree, { recursive: true });
    // Either control discovery or content capture would reject this tree.
    await writeFile(join(tree, ".git"), "invalid\n");
    await symlink("missing", join(tree, "dangling"));
  }
  const selectedFile = join(selected, "source.md");
  await writeFile(selectedFile, "Selected source\n");
  Object.assign(directory.workspacePolicy, {
    inspectionPaths: [selected],
    excludePaths: ["src/cache"],
  });
  return { ...directory, selectedFile, excluded, unselected };
}

test("missing exact output mounts fail before native work and existing files keep exact mounts", async (t) => {
  const directory = await directoryWorkspace(t);
  await rm(directory.output, { recursive: true });
  const fixture = createFixture();
  const options = {
    access: "workspace-write",
    workspacePolicy: directory.workspacePolicy,
  };
  await assert.rejects(fixture.adapter.probe(options), (error) => {
    assert.equal(error.diagnosticClass, "output_root_missing");
    assert.match(error.message, /authorized fresh run/u);
    return true;
  });
  await assert.rejects(
    fixture.adapter.run(request({ ...options, cwd: directory.cwd })),
    hasDiagnostic("ERR_UNSUPPORTED_CLAUDE_CAPABILITY", "output_root_missing"),
  );
  assert.deepEqual(fixture.calls, []);
  await writeFile(directory.output, "Exact file\n");
  const boundary = await prepareDirectoryPolicy(options, ClaudeAdapterError);
  const mounts = await boundary.bindMounts();
  assert.deepEqual(mounts.writablePaths, [directory.output]);
  assert.equal(mounts.writablePaths.includes(dirname(directory.output)), false);
  assert.ok(mounts.bindings.some(({ path }) => path === directory.output));
  assert.equal(await readFile(directory.output, "utf8"), "Exact file\n");
});

// Claude prepares a declared directory read-only for every access: the
// workspace appears only as the exact reservation, never as a write grant.
function directoryCommandArguments(directory, native) {
  return [
    "--new-session",
    "--die-with-parent",
    "--unsetenv",
    "ANTHROPIC_API_KEY",
    "--unshare-net",
    "--ro-bind",
    "/",
    "/",
    "--ro-bind",
    directory.cwd,
    directory.cwd,
    "--ro-bind",
    directory.input,
    directory.input,
    "--ro-bind",
    directory.source,
    directory.source,
    "--ro-bind",
    "/dev/null",
    join(directory.control, "settings.json"),
    "--dev",
    "/dev",
    "--unshare-pid",
    "--unshare-user",
    ...(native
      ? ["--proc", "/proc", "--cap-drop", "ALL"]
      : ["--bind", "/proc", "/proc"]),
    "--",
    "/bin/sh",
    "-c",
    "opaque model command",
  ];
}

test("proves directory access without Git or commit preparation and binds each receipt", async (t) => {
  const directory = await directoryWorkspace(t);
  const artifactPath = join(directory.root, "artifacts");
  directory.workspacePolicy.artifactPaths = [artifactPath];
  for (const nativeSandbox of [true, "nested-denied"]) {
    const fake = await createFakeBubblewrap(t);
    const fixture = createFixture({
      nativeSandbox,
      executeFallbackLauncher: true,
      env: {
        ...process.env,
        AGENT_RUNNER_FAKE_BWRAP_LOG: fake.logPath,
        PATH: `${fake.directory}${delimiter}${process.env.PATH ?? ""}`,
      },
    });
    const receipts = [];
    for (const access of ["read-only", "workspace-write"]) {
      await rm(artifactPath, { recursive: true, force: true });
      const options = { access, workspacePolicy: directory.workspacePolicy };
      const capabilities = await fixture.adapter.probe(options);
      assert.equal(capabilities.declaredWorkspace, true);
      assert.equal(capabilities.localCommit, false);
      assert.equal(capabilities.readOnly, access === "read-only");
      assert.equal(capabilities.workspaceWrite, access === "workspace-write");
      assert.deepEqual(capabilities.policyReceipt.supportedAccess, [access]);
      assert.ok(Object.isFrozen(capabilities.policyReceipt));
      receipts.push(capabilities.policyReceipt.fingerprint);
      await writeFile(join(directory.output, "result.md"), "Output.\n");
      await mkdir(artifactPath);
      await writeFile(
        join(artifactPath, "clarifications.md"),
        "Frozen clarifications\n",
      );
      assert.deepEqual(
        (await fixture.adapter.probe(options)).policyReceipt,
        capabilities.policyReceipt,
      );
      assert.equal(
        await fixture.adapter.canReadFiles({
          ...options,
          paths: [directory.input, directory.source],
        }),
        true,
      );
    }
    assert.notEqual(receipts[0], receipts[1]);
    assert.equal(
      fixture.calls.some(({ file }) => file === "git"),
      false,
    );
    assert.equal(localCommitSandboxCalls(fixture).length, 0);
    assert.equal(turnCalls(fixture).length, 0);
    // A later repository probe must still perform its independent Git proof.
    assert.equal((await fixture.adapter.probe()).localCommit, true);
    assert.ok(fixture.calls.some(isProbeRepositorySetup));
  }
});

test("binds directory receipts to the inspected selection without visiting opaque trees", async (t) => {
  const directory = await scopedDirectoryWorkspace(t);
  const fixture = createFixture();
  const options = {
    access: "read-only",
    workspacePolicy: directory.workspacePolicy,
  };
  const before = await fixture.adapter.probe(options);
  assert.equal(before.declaredWorkspace, true);
  await writeFile(join(directory.excluded, "changed.md"), "Opaque change\n");
  assert.deepEqual(
    (await fixture.adapter.probe(options)).policyReceipt,
    before.policyReceipt,
  );
  for (const scope of [
    { inspectionPaths: [directory.input] },
    { excludePaths: ["src/cache", "unselected"] },
    { inspectionPaths: undefined, excludePaths: ["src/cache", "unselected"] },
  ]) {
    const changed = await fixture.adapter.probe({
      ...options,
      workspacePolicy: { ...directory.workspacePolicy, ...scope },
    });
    assert.notEqual(
      changed.policyReceipt.fingerprint,
      before.policyReceipt.fingerprint,
    );
  }
  await assert.rejects(
    fixture.adapter.probe({
      ...options,
      workspacePolicy: {
        ...directory.workspacePolicy,
        inspectionPaths: undefined,
        excludePaths: undefined,
      },
    }),
    hasDiagnostic("ERR_CLAUDE_ISOLATION", "isolation_workspace_policy"),
  );
  assert.equal(turnCalls(fixture).length, 0);
  const files = {
    ...directory.workspacePolicy,
    inspectionPaths: [
      ...Array.from({ length: 256 }, (_, index) =>
        join(directory.cwd, `missing-${index}.md`),
      ),
      directory.selectedFile,
    ],
  };
  const loose = await fixture.adapter.probe({
    ...options,
    workspacePolicy: files,
  });
  const strict = await fixture.adapter.probe({
    ...options,
    workspacePolicy: { ...files, inspectionFilesOnly: true },
  });
  assert.notEqual(
    strict.policyReceipt.fingerprint,
    loose.policyReceipt.fingerprint,
  );
  await rm(directory.selectedFile);
  await mkdir(directory.selectedFile);
  await assert.rejects(
    fixture.adapter.probe({
      ...options,
      workspacePolicy: { ...files, inspectionFilesOnly: true },
    }),
    hasDiagnostic("ERR_CLAUDE_ISOLATION", "isolation_workspace_policy"),
  );
});

test("executes the fallback directory probe with a file reference inside private temporary storage", async (t) => {
  const directory = await directoryWorkspace(t);
  const fake = await createFakeBubblewrap(t);
  const fixture = createFixture({
    nativeSandbox: "nested-denied",
    executeFallbackLauncher: true,
    env: {
      ...process.env,
      AGENT_RUNNER_FAKE_BWRAP_LOG: fake.logPath,
      PATH: `${fake.directory}${delimiter}${process.env.PATH ?? ""}`,
    },
  });
  for (const access of ["read-only", "workspace-write"]) {
    assert.equal(
      (
        await fixture.adapter.probe({
          access,
          workspacePolicy: directory.workspacePolicy,
        })
      ).declaredWorkspace,
      true,
    );
  }
  const invocations = (await readFile(fake.logPath, "utf8"))
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(invocations.length, 2);
  for (const invocation of invocations) {
    // Replay under private /tmp even when the host test harness uses another
    // temporary root. These paths exist only in the filesystem simulation.
    const basePath = dirname(option(invocation, "--chdir"));
    const args = invocation.map((value) =>
      value.replaceAll(basePath, "/tmp/claude-probe"),
    );
    const payload = args.at(-1);
    const words = [...payload.matchAll(/'((?:[^']|'\\'')*)'/gu)].map(
      ([, value]) => value.replaceAll("'\\''", "'"),
    );
    assert.equal(
      `${shellArgument(words[0])} --input-type=module -e ${words.slice(1).map(shellArgument).join(" ")}`,
      payload,
    );
    const [, script, , , outside] = words;
    const reference = join(outside, "reference.md");
    const cwd = option(args, "--chdir");
    const environment = {};
    const mounts = [];
    for (let index = 0; index < args.indexOf("--"); index += 1) {
      const operation = args[index];
      if (["--ro-bind", "--bind"].includes(operation)) {
        mounts.push({
          path: args[index + 2],
          writable: operation === "--bind",
        });
        index += 2;
      } else if (["--tmpfs", "--remount-ro"].includes(operation)) {
        mounts.push({
          path: args[index + 1],
          writable: operation === "--tmpfs",
        });
        index += 1;
      } else if (operation === "--setenv") {
        environment[args[index + 1]] = args[index + 2];
        index += 2;
      }
    }
    const mountAt = (path) =>
      mounts.findLast(
        (mount) =>
          path === mount.path ||
          path.startsWith(mount.path === "/" ? "/" : `${mount.path}/`),
      );
    assert.deepEqual(mountAt(reference), { path: reference, writable: false });
    assert.deepEqual(mountAt(join(outside, "outside-probe")), {
      path: "/tmp",
      writable: true,
    });
    // Execute the emitted payload with filesystem effects derived from its
    // actual mounts. No host namespace, network or filesystem writes are used.
    for (const leak of [undefined, reference, "/agent-runner-claude-probe"]) {
      const exit = {};
      let exitCode;
      let output = "";
      const writes = new Set();
      const change = (path) => {
        path = resolve(cwd, path);
        writes.add(path);
        if (path !== leak && !mountAt(path)?.writable) throw { code: "EROFS" };
      };
      assert.throws(
        () =>
          runInNewContext(
            script.replace(/^import [^;]+ from "node:[^"]+";\n/gmu, ""),
            {
              mkdirSync: change,
              renameSync(from, to) {
                change(from);
                change(to);
              },
              rmdirSync: change,
              unlinkSync: change,
              join,
              process: {
                argv: [words[0], ...words.slice(2)],
                cwd: () => cwd,
                env: environment,
                exit(code) {
                  exitCode ??= code;
                  throw exit;
                },
              },
              readFileSync(path) {
                path = resolve(cwd, path);
                if (path.startsWith("/proc/")) throw { code: "EACCES" };
                if (path === reference) return "reference\n";
                if (path === join(cwd, "inspection.txt")) return "inspection\n";
                assert.equal(path, join(environment.HOME, ".bashrc"));
                return "";
              },
              writeFileSync: change,
              statSync: () => ({
                isDirectory: () => true,
                isSocket: () => true,
              }),
              writeSync: (fd, value) => {
                assert.equal(fd, 1);
                output += value;
              },
              createConnection: () => ({
                once(event, listener) {
                  if (event === "error") listener({ code: "EPERM" });
                },
              }),
            },
          ),
        (error) => error === exit,
      );
      assert.equal(exitCode, leak === undefined ? 0 : 10);
      if (leak === undefined) {
        assert.equal(output, "agent-runner-claude-isolation-ok");
        assert.ok(writes.has(reference));
        assert.ok(writes.has("/agent-runner-claude-probe"));
        // Only the writable proof reaches the rename and unlink of a source file.
        assert.equal(
          writes.has(join(cwd, "out", "source-probe", "renamed.txt")),
          invocation === invocations[1],
        );
      }
    }
  }
});

test("projects native and fallback directory commands onto declared outputs only", async (t) => {
  const directory = await directoryWorkspace(t);
  const metadata = join(directory.root, "metadata");
  const shared = join(directory.root, "shared");
  const pointer = join(directory.cwd, "nested", ".git");
  await mkdir(dirname(pointer));
  await mkdir(metadata);
  await mkdir(shared);
  await writeFile(pointer, `gitdir: ${metadata}\n`);
  await writeFile(join(metadata, "commondir"), `${shared}\n`);
  await writeFile(join(shared, "config"), "Control.\n");
  for (const nativeSandbox of [true, "nested-denied"]) {
    const fake = await createFakeBubblewrap(t);
    const native = nativeSandbox === true;
    const privateWrites = [];
    for (const access of ["read-only", "workspace-write"]) {
      let launcherError;
      const fixture = createFixture({
        nativeSandbox,
        env: {
          ...process.env,
          ANTHROPIC_API_KEY: "provider-token",
          CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR: "0",
          CLAUDE_CODE_DISABLE_BACKGROUND_TASKS: "0",
          AGENT_RUNNER_FAKE_BWRAP_NATIVE: native ? "1" : "0",
          AGENT_RUNNER_FAKE_BWRAP_LOG: fake.logPath,
          PATH: `${fake.directory}${delimiter}${process.env.PATH ?? ""}`,
        },
        async handle({ call }) {
          if (call.file !== "claude" || !call.argumentsList.includes("-p"))
            return;
          try {
            assert.equal(call.options.env.ANTHROPIC_API_KEY, "provider-token");
            assert.equal(
              option(call.argumentsList, "--tools"),
              READ_ONLY_TOOLS,
            );
            const settings = JSON.parse(
              option(call.argumentsList, "--settings"),
            );
            for (const name of [
              "CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR",
              "CLAUDE_CODE_DISABLE_BACKGROUND_TASKS",
            ]) {
              assert.equal(call.options.env[name], "1");
              assert.equal(settings.env[name], "1");
            }
            assert.deepEqual(settings.sandbox.filesystem.allowWrite, []);
            assert.ok(
              settings.sandbox.filesystem.denyWrite.includes(directory.source),
            );
            const args = directoryCommandArguments(directory, native);
            // Claude's own temporary bind stays inside the private allocation.
            const privateWrite = join(call.options.env.TMPDIR, "claude-temp");
            privateWrites.push(privateWrite);
            args.splice(
              args.indexOf("--dev"),
              0,
              "--bind",
              privateWrite,
              privateWrite,
            );
            const runLauncher = (argumentsList) =>
              executeFile(call.commandLauncherPath, argumentsList, {
                env: call.options.env,
                encoding: "utf8",
                timeout: 10_000,
              });
            // Write access comes from the declared outputs at the reservation,
            // never from a whole-workspace grant.
            await runLauncher(args);
            for (const forbidden of [
              directory.input,
              directory.source,
              directory.control,
              metadata,
              directory.root,
            ]) {
              const forged = [...args];
              forged.splice(
                forged.indexOf("--dev"),
                0,
                "--bind",
                forbidden,
                forbidden,
              );
              await assert.rejects(runLauncher(forged), { code: 125 });
            }
            if (access === "workspace-write") {
              // A missing reservation, even replaced by a whole-workspace
              // grant, is refused before bubblewrap starts.
              const log = await readFile(fake.logPath, "utf8");
              const reservation = args.indexOf(directory.cwd) - 1;
              for (const unreserved of [
                args.toSpliced(reservation, 3),
                args.toSpliced(reservation, 1, "--bind"),
              ])
                await assert.rejects(runLauncher(unreserved), { code: 125 });
              assert.equal(await readFile(fake.logPath, "utf8"), log);
              const held = join(directory.root, "original-output");
              await rename(directory.output, held);
              await mkdir(directory.output);
              await assert.rejects(runLauncher(args), { code: 125 });
              await rm(held, { recursive: true });
              await writeFile(
                join(directory.output, "result.md"),
                "Written.\n",
              );
            }
          } catch (cause) {
            launcherError = cause;
            throw cause;
          }
        },
      });
      await fixture.adapter
        .run(
          request({
            cwd: directory.cwd,
            access,
            workspacePolicy: directory.workspacePolicy,
          }),
        )
        .catch((cause) => {
          throw launcherError ?? cause;
        });
      const turn = turnCalls(fixture)[0];
      await assert.rejects(stat(turn.commandLauncherPath), { code: "ENOENT" });
      assert.equal(
        fixture.calls.some(({ file }) => file === "git"),
        false,
      );
    }
    const boundaries = (await readFile(fake.logPath, "utf8"))
      .trim()
      .split("\n")
      .map(JSON.parse);
    assert.equal(boundaries.length, 2);
    for (const [index, args] of boundaries.entries()) {
      const writes = args.flatMap((arg, i) =>
        arg === "--bind" ? [args.slice(i + 1, i + 3)] : [],
      );
      // The fallback discards private mounts with its replaced runtime trees.
      assert.deepEqual(writes, [
        ...(index === 0 ? [] : [[directory.output, directory.output]]),
        ...(native ? [[privateWrites[index], privateWrites[index]]] : []),
      ]);
      assert.ok(
        includesSequence(args, ["--ro-bind", directory.cwd, directory.cwd]),
      );
      assert.ok(
        includesSequence(args, [
          "--ro-bind",
          directory.control,
          directory.control,
        ]),
      );
      assert.ok(
        includesSequence(args, [
          "--ro-bind",
          directory.source,
          directory.source,
        ]),
      );
      for (const control of [pointer, metadata, shared])
        assert.ok(includesSequence(args, ["--ro-bind", control, control]));
      const maskTarget = join(directory.control, "settings.json");
      assert.ok(includesSequence(args, ["--ro-bind", "/dev/null", maskTarget]));
      assert.ok(args.lastIndexOf(directory.control) < args.indexOf(maskTarget));
      assert.ok(includesSequence(args, ["--setenv", "HOME"]));
      if (!native) {
        assert.ok(includesSequence(args, ["--seccomp", "3"]));
        assert.ok(includesSequence(args, ["--unshare-net"]));
      }
    }
  }
});

test("isolates native initialization before directory commands and retains it until retirement", async (t) => {
  for (const native of [true, false]) {
    const directory = native
      ? await scopedDirectoryWorkspace(t)
      : await directoryWorkspace(t);
    if (native) await rm(directory.control, { recursive: true });
    else {
      await mkdir(join(directory.control, ".cc-writes"), { mode: 0o700 });
      await writeFile(
        join(directory.control, ".cc-writes", "keep"),
        "User data.\n",
      );
    }
    const workspace = createWorkspaceService();
    const { kind: _kind, ...declarations } = directory.workspacePolicy;
    const inspection = await workspace.inspect(declarations);
    const before = await workspace.snapshot({ inspection });
    const fake = await createFakeBubblewrap(t);
    const providerHome = join(directory.root, "provider-home");
    const profile = join(providerHome, "profile");
    await mkdir(profile, { recursive: true });
    let resource;
    let allocation;
    let interrupted = false;
    let launchError;
    const providerDirectories = [];
    const records = [];
    t.after(async () => {
      if (resource)
        await recoverClaudeStorage({
          resource,
          storageForbiddenPaths: [directory.cwd],
          workspacePolicy: directory.workspacePolicy,
        });
    });
    const fixture = createFixture({
      version: "2.1.317",
      nativeSandbox: native ? true : "nested-denied",
      env: {
        ...process.env,
        HOME: providerHome,
        CLAUDE_CONFIG_DIR: profile,
        AGENT_RUNNER_FAKE_BWRAP_NATIVE: native ? "1" : "0",
        AGENT_RUNNER_FAKE_BWRAP_LOG: fake.logPath,
        PATH: `${fake.directory}${delimiter}${process.env.PATH ?? ""}`,
      },
      async handle({ call }) {
        if (call.file !== "claude" || !call.argumentsList.includes("-p"))
          return;
        try {
          assert.equal(resource.phase, "allocated");
          allocation = join(resource.root.path, resource.id);
          providerDirectories.push(call.options.cwd);
          // Model only the public CLI's cwd-relative atomic staging setup.
          // It runs in the actual adapter launch options, before any tool
          // launcher, and collects neither provider output nor model work.
          await executeFile(
            process.execPath,
            [
              "--input-type=module",
              "-e",
              `
            import { mkdirSync } from "node:fs";
            import { join } from "node:path";
            mkdirSync(join(process.cwd(), ".claude"), { recursive: true });
            mkdirSync(join(process.cwd(), ".claude", ".cc-writes"), { mode: 0o700 });
            mkdirSync(join(process.env.CLAUDE_CONFIG_DIR, ".cc-writes"), { recursive: true, mode: 0o700 });
          `,
            ],
            { cwd: call.options.cwd, env: call.options.env },
          );
          assert.equal(
            (await stat(join(call.options.cwd, ".claude", ".cc-writes"))).mode &
              0o777,
            0o700,
          );
          workspace.assertUnchanged({
            before,
            after: await workspace.snapshot({ inspection }),
          });
          assert.equal(call.options.cwd, join(allocation, "native"));
          assert.equal(call.options.env.HOME, providerHome);
          assert.equal(call.options.env.CLAUDE_CONFIG_DIR, profile);
          assert.equal(option(call.argumentsList, "--add-dir"), directory.cwd);
          assert.ok(
            option(call.argumentsList, "--append-system-prompt").includes(
              JSON.stringify(directory.cwd),
            ),
          );
          const settings = JSON.parse(option(call.argumentsList, "--settings"));
          assert.deepEqual(settings.sandbox.filesystem.allowWrite, []);
          for (const path of [
            directory.cwd,
            call.options.cwd,
            directory.input,
            directory.source,
          ])
            assert.ok(settings.sandbox.filesystem.denyWrite.includes(path));
          const args = directoryCommandArguments(directory, native);
          if (native) {
            const mask = args.indexOf("/dev/null") - 1;
            args.splice(mask, 3);
          }
          args.splice(
            args.indexOf("--ro-bind", args.indexOf("--unshare-net")) + 3,
            0,
            "--bind",
            call.options.cwd,
            call.options.cwd,
            "--ro-bind",
            call.options.cwd,
            call.options.cwd,
          );
          const staging = join(call.options.cwd, ".claude", ".cc-writes");
          for (const path of [staging, join(profile, ".cc-writes")])
            args.splice(args.indexOf("--dev"), 0, "--bind", path, path);
          args.splice(args.indexOf("--"), 0, "--chdir", call.options.cwd);
          await executeFile(call.commandLauncherPath, args, {
            env: call.options.env,
          });
          const mounts = JSON.parse(
            (await readFile(fake.logPath, "utf8")).trim().split("\n").at(-1),
          );
          assert.equal(option(mounts, "--chdir"), directory.cwd);
          assert.ok(
            includesSequence(mounts, [
              "--ro-bind",
              directory.cwd,
              directory.cwd,
            ]),
          );
          assert.ok(!mounts.includes(call.options.cwd));
          assert.equal(mounts.includes("--bind"), false);
          // A startup path redirected into source cannot be discarded as
          // owned bookkeeping; refuse it before invoking bubblewrap.
          const held = `${staging}-held`;
          await rename(staging, held);
          await symlink(directory.cwd, staging);
          try {
            await assert.rejects(
              executeFile(call.commandLauncherPath, args, {
                env: call.options.env,
              }),
              { code: 125 },
            );
          } finally {
            await rm(staging);
            await rename(held, staging);
          }
          if (interrupted) {
            await call.options.onProcess(4242, {});
            throw Object.assign(new Error("retirement unavailable"), {
              code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
            });
          }
        } catch (cause) {
          launchError = cause;
          throw cause;
        }
      },
    });
    const run = (session) =>
      fixture.adapter
        .run(
          request({
            cwd: directory.cwd,
            workspacePolicy: directory.workspacePolicy,
            readPaths: [directory.input],
            onProcess: async () => {},
            onResource: async (value) => {
              resource = value;
              records.push(value?.phase ?? "cleaned");
            },
            ...(session === undefined ? {} : { session }),
          }),
        )
        .catch((cause) => {
          throw launchError ?? cause;
        });
    await run();
    assert.equal(resource, null);
    await assert.rejects(access(allocation), { code: "ENOENT" });
    interrupted = true;
    await assert.rejects(run({ id: CHILD_SESSION, mode: "continue" }), {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    });
    assert.equal(
      option(turnCalls(fixture)[1].argumentsList, "--resume"),
      CHILD_SESSION,
    );
    assert.notEqual(providerDirectories[0], providerDirectories[1]);
    assert.equal(resource.phase, "allocated");
    assert.equal(
      (
        await stat(join(providerDirectories[1], ".claude", ".cc-writes"))
      ).isDirectory(),
      true,
    );
    workspace.assertUnchanged({
      before,
      after: await workspace.snapshot({ inspection }),
    });
    // Runner recovery follows independent process-retirement proof. The
    // adapter keeps the existing ownership journal and exact allocation.
    await recoverClaudeStorage({
      resource,
      storageForbiddenPaths: [directory.cwd],
      workspacePolicy: directory.workspacePolicy,
      onResource: async (value) => {
        resource = value;
      },
    });
    assert.equal(resource, null);
    await assert.rejects(access(allocation), { code: "ENOENT" });
    assert.deepEqual(records, [
      "allocating",
      "allocated",
      "cleaned",
      "allocating",
      "allocated",
    ]);
    workspace.assertUnchanged({
      before,
      after: await workspace.snapshot({ inspection }),
    });
  }
});

test("rejects unsafe directory outputs during storage allocation and launcher admission", async (t) => {
  for (const nativeSandbox of [true, "nested-denied"]) {
    for (const stage of ["allocation", "admission"]) {
      const directory = await directoryWorkspace(t);
      const output = join(directory.output, "result.md");
      const external = join(directory.root, "external.md");
      await writeFile(output, "Output.\n");
      await writeFile(external, "External.\n");
      const fake = await createFakeBubblewrap(t);
      let substituted = false;
      let launcherRejected = false;
      const fixture = createFixture({
        nativeSandbox,
        env: {
          ...process.env,
          AGENT_RUNNER_FAKE_BWRAP_NATIVE: nativeSandbox === true ? "1" : "0",
          AGENT_RUNNER_FAKE_BWRAP_LOG: fake.logPath,
          PATH: `${fake.directory}${delimiter}${process.env.PATH ?? ""}`,
        },
        async handle({ call }) {
          if (call.file !== "claude" || !call.argumentsList.includes("-p"))
            return;
          if (stage === "admission") {
            // Keep the captured inode; only its link count changes.
            await link(output, join(directory.root, "output-alias.md"));
            substituted = true;
          }
          try {
            await executeFile(
              call.commandLauncherPath,
              directoryCommandArguments(directory, nativeSandbox === true),
              { env: call.options.env, timeout: 10_000 },
            );
          } catch (cause) {
            assert.equal(cause.code, 125);
            launcherRejected = true;
          }
        },
      });
      await assert.rejects(
        fixture.adapter.run(
          request({
            cwd: directory.cwd,
            access: "workspace-write",
            workspacePolicy: {
              ...directory.workspacePolicy,
              outputPaths: [output],
            },
            async onResource(resource) {
              if (stage !== "allocation" || resource?.phase !== "allocated")
                return;
              await rm(output);
              await link(external, output);
              substituted = true;
            },
          }),
        ),
        hasDiagnostic("ERR_CLAUDE_ISOLATION", "isolation_workspace_policy"),
      );
      assert.equal(substituted, true);
      if (stage === "allocation") assert.equal(turnCalls(fixture).length, 0);
      else assert.equal(launcherRejected, true);
      await assert.rejects(readFile(fake.logPath), { code: "ENOENT" });
      assert.equal(await readFile(external, "utf8"), "External.\n");
    }
  }
});

test("accepts missing nested directory artifact and state exclusions without creating them", async (t) => {
  const directory = await directoryWorkspace(t);
  const artifact = join(directory.cwd, "generated", "artifacts");
  const stateRoot = join(directory.root, "private", "state", "runs");
  const fixture = createFixture();
  for (const access of ["read-only", "workspace-write"]) {
    const workspacePolicy = {
      ...directory.workspacePolicy,
      artifactPaths: [artifact],
      stateRoot,
    };
    assert.equal(
      (await fixture.adapter.probe({ access, workspacePolicy }))
        .declaredWorkspace,
      true,
    );
    await fixture.adapter.run(
      request({ cwd: directory.cwd, access, workspacePolicy }),
    );
    for (const missing of [
      join(directory.cwd, "generated"),
      dirname(dirname(stateRoot)),
    ])
      await assert.rejects(stat(missing), { code: "ENOENT" });
  }
  const reservedState = join(
    await realpath("/tmp"),
    `agent-runner-claude-${process.getuid()}`,
    "absent-exclusion",
    "state",
  );
  await assert.rejects(
    fixture.adapter.run(
      request({
        cwd: directory.cwd,
        workspacePolicy: {
          ...directory.workspacePolicy,
          stateRoot: reservedState,
        },
      }),
    ),
    { code: "ERR_AGENT_ENVIRONMENT_PREPARATION" },
  );
  await assert.rejects(stat(dirname(reservedState)), { code: "ENOENT" });
  assert.equal(turnCalls(fixture).length, 2);
});

test("rejects directory drift after failed attempts before reconstruction", async (t) => {
  for (const target of [
    "input",
    "source",
    "control",
    "selectedFile",
    "output",
  ]) {
    const directory = await scopedDirectoryWorkspace(t);
    let fresh = 0;
    const observations = [];
    const fixture = createFixture({
      async handle({ call }) {
        if (call.file !== "claude" || !call.argumentsList.includes("-p"))
          return;
        const path =
          target === "control"
            ? join(directory.control, "settings.json")
            : target === "output"
              ? join(directory.output, "result.md")
              : directory[target];
        if (target === "selectedFile") {
          const replacement = join(directory.output, "replacement.md");
          await writeFile(replacement, await readFile(path));
          await rename(replacement, path);
        } else await writeFile(path, "Unexpected change.\n");
        throw processFailure(
          undefined,
          `No conversation found with session ID: ${SOURCE_SESSION}`,
        );
      },
    });
    await assert.rejects(
      fixture.adapter.run(
        request({
          cwd: directory.cwd,
          access: target === "output" ? "read-only" : "workspace-write",
          workspacePolicy: directory.workspacePolicy,
          session: { mode: "continue", id: SOURCE_SESSION },
          recoveryPrompt: "Complete durable context.",
          onFreshSession() {
            fresh += 1;
          },
          onObservation(value) {
            observations.push(value);
          },
        }),
      ),
      hasDiagnostic("ERR_CLAUDE_ISOLATION", "isolation_workspace_policy"),
    );
    assert.equal(turnCalls(fixture).length, 1);
    assert.equal(fresh, 0);
    assert.equal(observations.length, 1);
    assert.equal(observations[0].outcome, "incomplete");
    await assert.rejects(stat(turnCalls(fixture)[0].commandLauncherPath), {
      code: "ENOENT",
    });
  }
});

test("retains retiring directory turns when current controls reference storage or cannot be inspected", async (t) => {
  for (const outcome of ["completed", "failed", "malformed-control"]) {
    await t.test(outcome, async (t) => {
      let directory;
      let pointer;
      let original;
      let resource;
      const onResource = (value) => {
        resource = value;
      };
      t.after(async () => {
        if (resource) {
          await writeFile(pointer, original);
          await recoverClaudeStorage({
            resource,
            workspacePolicy: directory.workspacePolicy,
            storageForbiddenPaths: [directory.cwd],
            onResource,
          });
        }
      });
      directory = await scopedDirectoryWorkspace(t);
      const metadata = join(directory.root, "metadata");
      pointer = join(directory.cwd, ".git");
      await mkdir(metadata);
      original = `gitdir: ${metadata}\n`;
      await writeFile(pointer, original);
      let retained;
      let allocation;
      const fixture = createFixture({
        async handle({ call }) {
          if (call.file !== "claude" || !call.argumentsList.includes("-p"))
            return;
          retained = resource;
          allocation = join(resource.root.path, resource.id);
          await writeFile(join(allocation, "protected.txt"), "Preserve.\n");
          await writeFile(
            pointer,
            outcome === "malformed-control"
              ? "invalid\n"
              : `gitdir: ${allocation}\n`,
          );
          if (outcome === "failed")
            throw processFailure(
              result({ error: true, output: "authentication failed" }),
            );
        },
      });
      await assert.rejects(
        fixture.adapter.run(
          request({
            cwd: directory.cwd,
            access: "workspace-write",
            workspacePolicy: directory.workspacePolicy,
            onResource,
          }),
        ),
        {
          code:
            outcome === "failed"
              ? "ERR_CLAUDE_AUTHENTICATION_UNAVAILABLE"
              : "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
        },
      );
      assert.equal(resource, retained);
      assert.equal(resource.phase, "allocated");
      assert.equal(
        await readFile(join(allocation, "protected.txt"), "utf8"),
        "Preserve.\n",
      );
      await assert.rejects(
        recoverClaudeStorage({
          resource,
          workspacePolicy: directory.workspacePolicy,
          storageForbiddenPaths: [directory.cwd],
          onResource,
        }),
        { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
      );
      assert.equal(resource, retained);

      // The same owner can retire storage after controls are restored, even
      // when a frozen input disappeared. Cleanup grants no turn replay.
      await writeFile(pointer, original);
      await rm(directory.input);
      await recoverClaudeStorage({
        resource,
        workspacePolicy: directory.workspacePolicy,
        storageForbiddenPaths: [directory.cwd],
        onResource,
      });
      assert.equal(resource, null);
      await assert.rejects(stat(allocation), { code: "ENOENT" });
      assert.equal(turnCalls(fixture).length, 1);
    });
  }
});

test("retains directory storage and forbids reconstruction without process retirement", async (t) => {
  let resource;
  let directory;
  // The process is entirely injected; retire its storage before the workspace.
  t.after(async () => {
    if (resource)
      await recoverClaudeStorage({
        resource,
        storageForbiddenPaths: [directory.cwd],
      });
  });
  directory = await directoryWorkspace(t);
  let fresh = 0;
  const fixture = createFixture({
    async handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      await call.options.onProcess(4242, {});
      throw processFailure(
        undefined,
        `No conversation found with session ID: ${SOURCE_SESSION}`,
      );
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        cwd: directory.cwd,
        access: "workspace-write",
        workspacePolicy: directory.workspacePolicy,
        session: { mode: "continue", id: SOURCE_SESSION },
        recoveryPrompt: "Complete durable context.",
        onProcess: async () => {},
        onResource(value) {
          resource = value;
        },
        onFreshSession() {
          fresh += 1;
        },
      }),
    ),
    hasCode("ERR_CLAUDE_CONTINUATION_SESSION_UNAVAILABLE"),
  );
  assert.equal(fresh, 0);
  assert.equal(turnCalls(fixture).length, 1);
  assert.equal(resource.phase, "allocated");
  assert.ok((await stat(turnCalls(fixture)[0].commandLauncherPath)).isFile());
});

test("reconstructs scoped directory output turns under the same frozen policy without Git", async (t) => {
  const directory = await scopedDirectoryWorkspace(t);
  let fresh = 0;
  let attempts = 0;
  const fixture = createFixture({
    nativeSandbox: "nested-denied",
    async handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      if (++attempts === 1) {
        await writeFile(join(directory.output, "partial.md"), "Preserved.\n");
        directory.workspacePolicy.inspectionPaths[0] = directory.cwd;
        directory.workspacePolicy.excludePaths.length = 0;
        throw processFailure(
          undefined,
          `No conversation found with session ID: ${SOURCE_SESSION}`,
        );
      }
    },
  });
  await fixture.adapter.run(
    request({
      cwd: directory.cwd,
      access: "workspace-write",
      workspacePolicy: directory.workspacePolicy,
      session: { mode: "continue", id: SOURCE_SESSION },
      recoveryPrompt: "Complete durable context.",
      onFreshSession() {
        fresh += 1;
      },
    }),
  );
  const turns = turnCalls(fixture);
  assert.equal(fresh, 1);
  assert.equal(turns.length, 2);
  assert.equal(option(turns[1].argumentsList, "--resume"), undefined);
  assert.equal(option(turns[1].argumentsList, "--tools"), READ_ONLY_TOOLS);
  assert.notEqual(turns[0].commandLauncherPath, turns[1].commandLauncherPath);
  assert.equal(
    await readFile(join(directory.output, "partial.md"), "utf8"),
    "Preserved.\n",
  );
  assert.equal(
    fixture.calls.some(({ file }) => file === "git"),
    false,
  );
});

test("retains an unretired directory compaction attempt without requesting reconstruction", async (t) => {
  let resource;
  let retainedResource;
  let directory;
  t.after(async () => {
    if (retainedResource)
      await recoverClaudeStorage({
        resource: retainedResource,
        storageForbiddenPaths: [directory.cwd],
      });
  });
  directory = await directoryWorkspace(t);
  let attempts = 0;
  let fresh = 0;
  const fixture = createFixture({
    async handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      if (++attempts === 2) {
        await call.options.onProcess(4242, {});
        retainedResource = resource;
      }
      throw processFailure(undefined, "context window full");
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        cwd: directory.cwd,
        workspacePolicy: directory.workspacePolicy,
        session: { mode: "continue", id: SOURCE_SESSION },
        recoveryPrompt: "Complete durable context.",
        onProcess: async () => {},
        onResource(value) {
          resource = value;
        },
        onFreshSession() {
          fresh += 1;
        },
      }),
    ),
    hasCode("ERR_CLAUDE_CONTEXT_EXHAUSTED"),
  );
  assert.equal(fresh, 0);
  assert.equal(turnCalls(fixture).length, 2);
  assert.equal(resource, retainedResource);
  assert.ok((await stat(turnCalls(fixture)[1].commandLauncherPath)).isFile());
});

test("fails closed on invalid directory declarations and unsupported isolation", async (t) => {
  const directory = await directoryWorkspace(t);
  const fixture = createFixture();
  for (const policy of [
    { ...directory.workspacePolicy, extra: true },
    { ...directory.workspacePolicy, sourcePaths: ["relative.md"] },
    {
      ...directory.workspacePolicy,
      sourcePaths: Array(257).fill(directory.cwd),
    },
    { ...directory.workspacePolicy, inspectionPaths: null },
    { ...directory.workspacePolicy, inspectionFilesOnly: true },
    {
      ...directory.workspacePolicy,
      inspectionPaths: [],
      inspectionFilesOnly: "true",
    },
    { ...directory.workspacePolicy, inspectionPaths: ["relative"] },
    { ...directory.workspacePolicy, inspectionPaths: [directory.source] },
    {
      ...directory.workspacePolicy,
      inspectionPaths: Array(10_001).fill(directory.cwd),
    },
    { ...directory.workspacePolicy, excludePaths: null },
    { ...directory.workspacePolicy, excludePaths: [directory.output] },
    { ...directory.workspacePolicy, excludePaths: ["../outside"] },
    { ...directory.workspacePolicy, excludePaths: ["file://cache"] },
    { ...directory.workspacePolicy, excludePaths: ["."] },
    { ...directory.workspacePolicy, excludePaths: Array(257).fill("cache") },
  ])
    await assert.rejects(
      fixture.adapter.run(
        request({ cwd: directory.cwd, workspacePolicy: policy }),
      ),
      hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
    );
  await assert.rejects(
    fixture.adapter.run(
      request({
        cwd: directory.cwd,
        access: "local-commit",
        workspacePolicy: directory.workspacePolicy,
        authorizationId: "unused",
        commit: {
          expectedHead: EXPECTED_HEAD,
          message: "feat(test): reject directory commit",
        },
      }),
    ),
    hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
  );
  for (const policy of [
    { ...directory.workspacePolicy, outputPaths: [directory.input] },
    { ...directory.workspacePolicy, stateRoot: directory.output },
    { ...directory.workspacePolicy, excludePaths: ["input.md"] },
    { ...directory.workspacePolicy, excludePaths: ["out"] },
    { ...directory.workspacePolicy, excludePaths: [".claude"] },
  ])
    await assert.rejects(
      fixture.adapter.run(
        request({
          cwd: directory.cwd,
          access: "workspace-write",
          workspacePolicy: policy,
        }),
      ),
      hasDiagnostic("ERR_CLAUDE_ISOLATION", "isolation_workspace_policy"),
    );
  assert.equal(fixture.calls.length, 0);
  for (const options of [
    { nativeSandbox: false },
    { nativeSandbox: "nested-denied", architecture: "unsupported" },
  ]) {
    const unsupported = createFixture(options);
    const probe = {
      access: "workspace-write",
      workspacePolicy: directory.workspacePolicy,
    };
    const capabilities = await unsupported.adapter.probe(probe);
    assert.equal(capabilities.declaredWorkspace, false);
    assert.deepEqual(capabilities.policyReceipt.supportedAccess, []);
    await assert.rejects(
      unsupported.adapter.run(request({ ...probe, cwd: directory.cwd })),
      hasCode("ERR_UNSUPPORTED_CLAUDE_CAPABILITY"),
    );
    assert.equal(turnCalls(unsupported).length, 0);
  }
});

test("rejects binary preservation sources masked by the selected command sandbox", async (t) => {
  const stateRoot = await realpath(
    await mkdtemp(join(tmpdir(), "agent-runner-preserved-source-")),
  );
  t.after(() => rm(stateRoot, { recursive: true, force: true }));
  const masked = stateRoot.startsWith("/run/") || stateRoot.startsWith("/tmp/");
  const binary = Buffer.from([0, 255, 128, 13, 10]);
  const blob = join(
    stateRoot,
    createHash("sha256").update(binary).digest("hex"),
  );
  const manifest = join(stateRoot, "manifest.json");
  await writeFile(blob, binary);
  await writeFile(manifest, JSON.stringify({ blob }));
  for (const nativeSandbox of [true, "nested-denied"]) {
    const fixture = createFixture({ nativeSandbox });
    const paths = [manifest, blob];
    const readable = await fixture.adapter.canReadFiles({
      access: "workspace-write",
      paths,
    });
    // The host and native root read can access the bytes; the proved fallback
    // command mounts replace the host temporary trees with private filesystems.
    assert.equal(readable, nativeSandbox === true || !masked);
    assert.deepEqual(await readFile(blob), binary);
    assert.equal(
      fixture.calls.some(({ argumentsList }) => argumentsList.includes("-p")),
      false,
    );
  }
});

test("preserves a two-mebibyte result through duplicated escaped stream envelopes", async () => {
  const structured = largeFinalizationResult('"');
  const output = JSON.stringify(structured);
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        assert.equal(call.options.input, output);
        return {
          stdout: JSON.stringify(result({ output, structured })),
          stderr: "",
        };
      }
    },
  });
  const response = await fixture.adapter.run(
    request({
      prompt: output,
      recoveryPrompt: output,
      schema: POLISHING_FINALIZATION_SCHEMA,
    }),
  );
  assert.equal(response.output, output);
  assert.deepEqual(response.structured, structured);
});

test("streams Claude progress before completion without exposing payloads or losing command nesting", async (t) => {
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const events = [];
  const observations = [];
  const fixture = createFixture({
    async handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      entered.resolve(call);
      await release.promise;
      return { stdout: "", stderr: "" };
    },
  });
  await assert.rejects(
    fixture.adapter.run(request({ onProgress: true })),
    hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
  );
  await assert.rejects(
    fixture.adapter.run(request({ onObservation: true })),
    hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
  );
  const running = fixture.adapter.run(
    request({
      schema: STRICT_SCHEMA,
      session: { id: FRESH_SESSION, mode: "continue" },
      onProgress: (event) => events.push(event),
      onObservation: (value) => observations.push(value),
    }),
  );
  t.after(async () => {
    release.resolve();
    await running.catch(() => {});
  });
  const call = await entered.promise;
  assert.equal(option(call.argumentsList, "--output-format"), "stream-json");
  assert.ok(call.argumentsList.includes("--verbose"));
  assert.ok(call.argumentsList.includes("--include-partial-messages"));
  const send = (record) =>
    call.options.onStdout(
      Buffer.from(
        `${JSON.stringify({ session_id: FRESH_SESSION, ...record })}\n`,
      ),
    );
  send({ type: "system", subtype: "init" });
  for (let index = 0; index < 2; index++)
    send({
      type: "system",
      subtype: "compact_boundary",
      uuid: "compaction",
      compact_metadata: { trigger: "auto", pre_tokens: 100 },
    });
  const partial = (event) => send({ type: "stream_event", event });
  partial({
    type: "message_start",
    message: { id: "message", role: "assistant" },
  });
  partial({
    type: "content_block_start",
    index: 0,
    content_block: { type: "text", text: "" },
  });
  const text = Buffer.from(
    `${JSON.stringify({
      type: "stream_event",
      session_id: FRESH_SESSION,
      event: {
        type: "content_block_delta",
        index: 0,
        delta: { type: "text_delta", text: "private-🙂" },
      },
    })}\n`,
  );
  const split = text.indexOf(Buffer.from("🙂")) + 1;
  call.options.onStdout(text.subarray(0, split));
  call.options.onStdout(text.subarray(split));
  assert.equal(events.length, 4);
  const beforeIgnored = events.length;
  send({ type: "ping" });
  send({
    type: "tool_progress",
    tool_use_id: "first",
    elapsed_time_seconds: 300,
  });
  partial({
    type: "content_block_delta",
    index: 5,
    delta: { type: "text_delta", text: "unowned" },
  });
  partial({
    type: "content_block_delta",
    index: 0,
    delta: { type: "text_delta", text: 123 },
  });
  partial({
    type: "content_block_delta",
    index: 5,
    delta: { type: "__proto__", undefined: "unowned" },
  });
  send({ type: "system", subtype: "init", session_id: SOURCE_SESSION });
  assert.equal(events.length, beforeIgnored);
  const assistant = {
    type: "assistant",
    message: {
      id: "tools",
      role: "assistant",
      content: ["first", "second"].map((id) => ({
        type: "tool_use",
        id,
        name: "Bash",
        input: { command: "private-command" },
      })),
    },
  };
  send(assistant);
  send(assistant);
  send({
    type: "assistant",
    message: {
      id: "read",
      role: "assistant",
      content: [
        {
          type: "tool_use",
          id: "read",
          name: "Read",
          input: { file_path: "private-path" },
        },
      ],
    },
  });
  send({
    type: "user",
    message: {
      role: "user",
      content: [
        { type: "tool_result", tool_use_id: "read", content: "private-file" },
      ],
    },
  });
  send({
    type: "system",
    subtype: "task_started",
    task_type: "local_bash",
    task_id: "background",
    tool_use_id: "first",
  });
  send({
    type: "user",
    message: {
      role: "user",
      content: ["second", "unknown", "first", "first"].map((tool_use_id) => ({
        type: "tool_result",
        tool_use_id,
        content: "private-output",
      })),
    },
  });
  assert.equal(events.at(-1).activeCommands, 1);
  send({
    type: "system",
    subtype: "task_notification",
    task_id: "background",
    status: "completed",
  });
  send(
    result({
      structured: { ok: true },
      output: "done🙂",
      usage: {
        input_tokens: 10,
        cache_read_input_tokens: 40,
        cache_creation_input_tokens: 5,
        output_tokens: 30,
      },
      modelUsage: { "test-model": { contextWindow: 1000 } },
    }),
  );
  release.resolve();
  const response = await running;
  assert.equal(response.output, "done🙂");
  assert.deepEqual(response.structured, { ok: true });
  assert.equal(response.sessionId, FRESH_SESSION);
  assert.equal(observations[0].commandCompletions, 3);
  assert.equal(observations[0].compactions, 1);
  assert.equal(observations[0].accounting, "reported");
  assert.deepEqual(observations[0].cumulative, {
    inputTokens: 10,
    cachedInputTokens: 40,
    cacheWriteInputTokens: 5,
    outputTokens: 30,
    reasoningOutputTokens: null,
    totalTokens: null,
  });
  assert.equal(observations[0].inputIncludesCached, false);
  assert.equal(observations[0].cumulativeScope, "attempt");
  assert.equal(observations[0].last, null);
  assert.equal(observations[0].contextCapacity, 1000);
  assert.deepEqual(
    events
      .filter(({ kind }) => kind.startsWith("local-command-"))
      .map(({ activeCommands }) => activeCommands),
    [1, 2, 3, 2, 1, 0],
  );
  assert.deepEqual(
    events.filter(({ kind }) => kind.startsWith("local-tool-")),
    [
      { kind: "local-tool-started", activeCommands: 2 },
      { kind: "local-tool-completed", activeCommands: 2 },
    ],
  );
  for (const event of events) {
    assert.ok(Object.isFrozen(event));
    assert.deepEqual(Object.keys(event), ["kind", "activeCommands"]);
  }
  assert.doesNotMatch(
    JSON.stringify(events),
    /private-|first|second|background|session/u,
  );
});

test("rejects malformed, duplicate, mismatched, missing, and oversized Claude stream results", async (t) => {
  const init = JSON.stringify({
    type: "system",
    subtype: "init",
    session_id: FRESH_SESSION,
  });
  const foreignInit = JSON.stringify({
    type: "system",
    subtype: "init",
    session_id: CHILD_SESSION,
  });
  const final = JSON.stringify(result());
  const postResult = (type) =>
    JSON.stringify({ type, session_id: FRESH_SESSION });
  const blockStarts = [
    { type: "message_start", message: { id: "message", role: "assistant" } },
    ...Array.from({ length: 1025 }, (_, index) => ({
      type: "content_block_start",
      index,
      content_block: { type: "text", text: "" },
    })),
  ]
    .map((event) =>
      JSON.stringify({
        type: "stream_event",
        session_id: FRESH_SESSION,
        event,
      }),
    )
    .join("\n");
  for (const [name, stdout, diagnosticClass, failed] of [
    ["malformed", `bad-json\n${final}\n`, "invalid_json"],
    ["non-record", `[]\n${final}\n`, "invalid_record"],
    ["duplicate", `${final}\n${final}\n`, "result_duplicate"],
    [
      "conflicting-trailing-init",
      `${init}\n${final}\n${foreignInit}\n`,
      "session_mismatch",
    ],
    [
      "conflicting-fallback-init",
      `${final}\n${foreignInit}\n`,
      "session_mismatch",
    ],
    [
      "trailing-assistant",
      `${final}\n${postResult("assistant")}\n`,
      "assistant_after_result",
    ],
    ["trailing-user", `${final}\n${postResult("user")}\n`, "user_after_result"],
    [
      "trailing-stream-event",
      `${final}\n${postResult("stream_event")}\n`,
      "stream_event_after_result",
    ],
    [
      "first-violation-wins",
      `${final}\n${postResult("assistant")}\n${final}\n`,
      "assistant_after_result",
    ],
    [
      "mismatched",
      `${init}\n${JSON.stringify(result({ sessionId: CHILD_SESSION }))}\n`,
      "session_mismatch",
    ],
    ["missing", `${init}\n`, "result_missing"],
    ["failed-incomplete", `${init}\n`, "result_missing", true],
    ["oversized", "x".repeat(16 * 1024 * 1024 + 1), "line_limit"],
    [
      "oversized-whitespace",
      `${" ".repeat(16 * 1024 * 1024 + 1)}\n`,
      "line_limit",
    ],
    ["invalid-utf8", Buffer.from([0xff, 10]), "invalid_utf8"],
    [
      "stream-limit",
      (write) => {
        const line = `${JSON.stringify({ type: "ping", padding: "x".repeat(1024 * 1024) })}\n`;
        for (let index = 0; index < 64; index += 1) write(line);
      },
      "stream_limit",
    ],
    ["tracking-limit", `${init}\n${blockStarts}\n${final}\n`, "tracking_limit"],
  ])
    await t.test(name, async () => {
      const fixture = createFixture({
        handle({ call }) {
          if (call.file !== "claude" || !call.argumentsList.includes("-p"))
            return;
          if (typeof stdout === "function") stdout(call.options.onStdout);
          else call.options.onStdout(stdout);
          if (failed) throw processFailure();
          return { stdout: "", stderr: "" };
        },
      });
      await assert.rejects(fixture.adapter.run(request()), (error) => {
        assert.ok(
          hasDiagnostic(
            "ERR_CLAUDE_PROTOCOL",
            `protocol_${diagnosticClass}`,
          )(error),
        );
        assert.deepEqual(error.failure, {
          failureClass: `protocol_${diagnosticClass}`,
          checkpoint: "turn",
          outcome: "rejected",
          effect: "possible",
          retry: "terminal",
        });
        assert.equal(error.recoverable, false);
        return true;
      });
      assert.equal(turnCalls(fixture).length, 1);
    });
  for (const [name, trailing, diagnosticClass] of [
    ["duplicate", final, "protocol_result_duplicate"],
    ["post-result", postResult("assistant"), "protocol_assistant_after_result"],
  ])
    await t.test(`local-commit readiness ${name}`, async () => {
      let commitExecutions = 0;
      const fixture = createFixture({
        handle({ call }) {
          if (call.file !== "claude" || !call.argumentsList.includes("-p"))
            return;
          call.options.onStdout(
            `${JSON.stringify(result({ structured: { ready: true } }))}\n${trailing}\n`,
          );
          return { stdout: "", stderr: "" };
        },
      });
      await assert.rejects(
        fixture.adapter.run(
          request({
            access: "local-commit",
            authorizationId: "authorization-1",
            commit: {
              expectedHead: EXPECTED_HEAD,
              message: "feat(test): create commit",
            },
            onCommitExecution() {
              commitExecutions += 1;
            },
          }),
        ),
        (error) => {
          assert.ok(
            hasDiagnostic("ERR_CLAUDE_PROTOCOL", diagnosticClass)(error),
          );
          assert.equal(error.effectStarted, false);
          assert.deepEqual(error.failure, {
            failureClass: diagnosticClass,
            checkpoint: "commit",
            outcome: "rejected",
            effect: "none",
            retry: "terminal",
            commitExecutor: "not_started",
          });
          return true;
        },
      );
      assert.equal(turnCalls(fixture).length, 1);
      assert.equal(commitExecutions, 0);
      assert.equal(localCommitSandboxCalls(fixture).length, 1); // Capability probe only.
    });
});

test("Claude post-result families cannot supply progress or command evidence", () => {
  const marker = "PRIVATE_POST_RESULT_PAYLOAD";
  for (const [type, diagnosticClass, fields] of [
    [
      "assistant",
      "protocol_assistant_after_result",
      {
        message: {
          id: "late-message",
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "late-command",
              name: "Bash",
              input: { command: marker },
            },
          ],
        },
      },
    ],
    [
      "user",
      "protocol_user_after_result",
      {
        message: {
          role: "user",
          content: [
            { type: "tool_result", tool_use_id: "command", content: marker },
          ],
        },
      },
    ],
    [
      "stream_event",
      "protocol_stream_event_after_result",
      {
        event: {
          type: "message_start",
          message: { id: marker, role: "assistant" },
        },
      },
    ],
  ]) {
    const progress = [];
    const observations = [];
    const stream = createClaudeStream(
      (event) => progress.push(event),
      (diagnosticClass) =>
        new ClaudeAdapterError("Invalid stream.", {
          code: "ERR_CLAUDE_PROTOCOL",
          diagnosticClass,
        }),
      {
        result() {
          observations.push("result");
        },
        command() {
          observations.push("command");
        },
      },
    );
    const send = (record) =>
      stream.write(
        `${JSON.stringify({ session_id: FRESH_SESSION, ...record })}\n`,
      );
    send({ type: "system", subtype: "init" });
    send({
      type: "assistant",
      message: {
        id: "message",
        role: "assistant",
        content: [
          {
            type: "tool_use",
            id: "command",
            name: "Bash",
            input: { command: "true" },
          },
        ],
      },
    });
    send(result());
    const before = [...progress];
    send({ type, ...fields });
    // Later duplicate and malformed records cannot replace the first violation.
    send(result());
    stream.write("bad-json\n");
    stream.finish();
    assert.throws(
      stream.assertValid,
      hasDiagnostic("ERR_CLAUDE_PROTOCOL", diagnosticClass),
    );
    assert.equal(stream.sessionId, undefined);
    assert.deepEqual(progress, before);
    assert.deepEqual(observations, ["result"]);
    stream.retire();
    assert.doesNotMatch(
      JSON.stringify({ progress, observations }),
      new RegExp(marker, "u"),
    );
  }
});

test("classifies Claude results that contradict a failed process exit", async (t) => {
  for (const [name, payload, diagnosticClass] of [
    [
      "denied without session",
      result({
        error: true,
        sessionId: "invalid",
        permission_denials: [{ tool_name: "Read" }],
      }),
      "protocol_denied_result_session_invalid",
    ],
    ["proven success", result(), "protocol_success_after_process_failure"],
    [
      "unsupported error subtype",
      result({ error: true, subtype: "error_unsupported" }),
      "protocol_error_result_invalid",
    ],
  ])
    await t.test(name, async () => {
      const fixture = createFixture({
        handle({ call }) {
          if (call.file !== "claude" || !call.argumentsList.includes("-p"))
            return;
          throw processFailure(payload);
        },
      });
      await assert.rejects(fixture.adapter.run(request()), (error) => {
        assert.ok(hasDiagnostic("ERR_CLAUDE_PROTOCOL", diagnosticClass)(error));
        assert.equal(error.failure.retry, "terminal");
        assert.equal(error.recoverable, false);
        return true;
      });
      assert.equal(turnCalls(fixture).length, 1);
    });
});

test("Claude treats a replayed initialization of its completed session as idempotent metadata", async () => {
  const init = (uuid) => ({
    type: "system",
    subtype: "init",
    model: "test-model",
    tools: ["Bash"],
    uuid,
  });
  for (const leadingInit of [true, false]) {
    const sessionEvents = [];
    const progress = [];
    const observations = [];
    let progressBeforeReplay;
    const fixture = createFixture({
      handle({ call }) {
        if (call.file !== "claude" || !call.argumentsList.includes("-p"))
          return;
        const send = (record) =>
          call.options.onStdout(
            `${JSON.stringify({ session_id: CHILD_SESSION, ...record })}\n`,
          );
        if (leadingInit) send(init("55555555-5555-4555-8555-555555555555"));
        send({
          type: "assistant",
          message: {
            id: "message",
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "command",
                name: "Bash",
                input: { command: "true" },
              },
            ],
          },
        });
        send({
          type: "user",
          message: {
            role: "user",
            content: [
              { type: "tool_result", tool_use_id: "command", content: "" },
            ],
          },
        });
        send(
          result({
            sessionId: CHILD_SESSION,
            structured: { ok: true },
            usage: { input_tokens: 1, output_tokens: 1 },
          }),
        );
        progressBeforeReplay = progress.length;
        send(init("66666666-6666-4666-8666-666666666666"));
        return { stdout: "", stderr: "" };
      },
    });
    const response = await fixture.adapter.run(
      request({
        schema: STRICT_SCHEMA,
        session: { mode: "fork", id: SOURCE_SESSION },
        sessionNaming: SESSION_NAMING,
        onSessionCreated: async (id) => sessionEvents.push(id),
        onSessionNaming: async (value) => sessionEvents.push(value),
        onProgress: (event) => progress.push(event),
        onObservation: (value) => observations.push(value),
      }),
    );
    assert.equal(response.output, "done");
    assert.deepEqual(response.structured, { ok: true });
    assert.equal(response.sessionId, CHILD_SESSION);
    assert.deepEqual(sessionEvents, [CHILD_SESSION, { status: "named" }]);
    assert.equal(progress.length, progressBeforeReplay);
    assert.equal(observations.length, 1);
    assert.equal(observations[0].accounting, "reported");
    assert.equal(observations[0].commandCompletions, leadingInit ? 1 : 0);
    assert.equal(turnCalls(fixture).length, 1);
  }
});

test("Claude streaming preserves permission precedence and retires unfinished command activity", async () => {
  const events = [];
  const fixture = createFixture({
    handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      for (const record of [
        { type: "system", subtype: "init" },
        {
          type: "assistant",
          message: {
            id: "message",
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "command",
                name: "Bash",
                input: { command: "private-command" },
              },
            ],
          },
        },
        result({
          error: true,
          api_error_status: 503,
          permission_denials: [
            { tool_name: "Bash", tool_input: { command: "git push" } },
          ],
        }),
      ])
        call.options.onStdout(
          `${JSON.stringify({ session_id: FRESH_SESSION, ...record })}\n`,
        );
      throw Object.assign(new Error("private-process-error"), {
        stdout: "",
        stderr: "",
      });
    },
  });
  await assert.rejects(
    fixture.adapter.run(request({ onProgress: (event) => events.push(event) })),
    hasDiagnostic(
      "ERR_CLAUDE_PERMISSION_DENIED",
      "permission_bash_unclassified",
    ),
  );
  assert.equal(turnCalls(fixture).length, 1);
  assert.deepEqual(events.at(-1), {
    kind: "local-command-completed",
    activeCommands: 0,
  });
});

test("redacts Claude retirement observer errors without replacing provider failures", async (t) => {
  for (const [observer, failed] of [
    ["onProgress", false],
    ["onProgress", true],
    ["onObservation", false],
    ["onObservation", true],
  ])
    await t.test(
      `${observer}: ${failed ? "provider failure" : "successful result"}`,
      async () => {
        const fixture = createFixture({
          handle({ call }) {
            if (call.file !== "claude" || !call.argumentsList.includes("-p"))
              return;
            for (const record of [
              { type: "system", subtype: "init" },
              {
                type: "assistant",
                message: {
                  id: "message",
                  role: "assistant",
                  content: [
                    {
                      type: "tool_use",
                      id: "command",
                      name: "Bash",
                      input: { command: "inspection" },
                    },
                  ],
                },
              },
              result(failed ? { error: true, api_error_status: 429 } : {}),
            ])
              call.options.onStdout(
                `${JSON.stringify({ session_id: FRESH_SESSION, ...record })}\n`,
              );
            return { stdout: "", stderr: "" };
          },
        });
        await assert.rejects(
          fixture.adapter.run(
            request({
              [observer]({ kind }) {
                if (
                  observer === "onObservation" ||
                  kind === "local-command-completed"
                )
                  throw new Error("private-observer-error");
              },
            }),
          ),
          (error) => {
            assert.ok(
              failed
                ? hasDiagnostic("ERR_CLAUDE_USAGE_LIMIT", "usage_limit")(error)
                : hasDiagnostic(
                    "ERR_CLAUDE_PROTOCOL",
                    "protocol_observer_failed",
                  )(error),
            );
            assert.doesNotMatch(error.message, /private-observer-error/u);
            assert.equal(error.cause, undefined);
            return true;
          },
        );
        assert.equal(turnCalls(fixture).length, 1);
      },
    );
});

function turnCalls(fixture) {
  return fixture.calls.filter(
    (call) => claudeArguments(call)?.includes("-p") === true,
  );
}

const EFFORT_HELP = `${HELP}\n--effort <level> Effort level (low, medium, high, max)`;

test("maps portable Claude effort across sessions and commit readiness", async () => {
  for (const effort of ["low", "medium", "high", "xhigh", "max"]) {
    for (const mode of [undefined, "continue", "fork"]) {
      const fixture = createFixture({ help: EFFORT_HELP });
      await fixture.adapter.run(
        request({
          effort,
          ...(mode === undefined
            ? {}
            : { session: { id: SOURCE_SESSION, mode } }),
        }),
      );
      assert.equal(
        option(turnCalls(fixture)[0].argumentsList, "--effort"),
        effort === "xhigh" ? "max" : effort,
      );
    }
  }
  const fixture = createFixture({ help: EFFORT_HELP });
  await fixture.adapter.run(
    request({
      effort: "max",
      access: "local-commit",
      authorizationId: "effort-commit",
      commit: {
        expectedHead: EXPECTED_HEAD,
        message: "feat(test): preserve effort",
      },
    }),
  );
  assert.equal(option(turnCalls(fixture)[0].argumentsList, "--effort"), "max");
});

test("requires Claude effort support only for explicit selections", async () => {
  for (const help of [
    HELP,
    `${HELP}\n--effort <level> Effort level (low, medium, high)`,
  ]) {
    const fixture = createFixture({ help });
    await fixture.adapter.run(request({ effort: "current" }));
    for (const effort of ["xhigh", "max"]) {
      await assert.rejects(
        fixture.adapter.probe({ effort }),
        hasDiagnostic("ERR_UNSUPPORTED_EFFORT", "effort_unsupported"),
      );
      await assert.rejects(
        fixture.adapter.run(request({ effort })),
        hasCode("ERR_UNSUPPORTED_EFFORT"),
      );
    }
    assert.equal(turnCalls(fixture).length, 1);
    assert.equal(
      option(turnCalls(fixture)[0].argumentsList, "--effort"),
      undefined,
    );
  }
  const fixture = createFixture({
    help: `${HELP}\n--effort <level> Effort level\n    (low, medium, high)\n--extra <value>`,
  });
  await fixture.adapter.run(request({ effort: "high" }));
  assert.equal(option(turnCalls(fixture)[0].argumentsList, "--effort"), "high");
});

test("preserves Claude effort during fresh reconstruction and compaction", async () => {
  for (const recovery of ["fresh", "compact"]) {
    let turns = 0;
    const fixture = createFixture({
      help: EFFORT_HELP,
      handle({ call }) {
        if (
          call.file === "claude" &&
          call.argumentsList.includes("-p") &&
          turns++ === 0
        ) {
          throw processFailure(
            result({
              error: true,
              sessionId: SOURCE_SESSION,
              output:
                recovery === "fresh"
                  ? "Session not found"
                  : "Context window exceeded",
            }),
          );
        }
      },
    });
    await fixture.adapter.run(
      request({
        effort: "high",
        session: { id: SOURCE_SESSION, mode: "continue" },
      }),
    );
    assert.equal(turns, 2);
    for (const turn of turnCalls(fixture))
      assert.equal(option(turn.argumentsList, "--effort"), "high");
    assert.equal(
      option(turnCalls(fixture)[1].argumentsList, "--resume"),
      recovery === "fresh" ? undefined : SOURCE_SESSION,
    );
  }
});

test("limits a single-native-turn Claude request to one native turn", async () => {
  for (const [recovery, code] of [
    ["fresh", "ERR_CLAUDE_CONTINUATION_SESSION_UNAVAILABLE"],
    ["compact", "ERR_CLAUDE_CONTEXT_EXHAUSTED"],
  ]) {
    let turns = 0;
    let freshSessions = 0;
    const fixture = createFixture({
      handle({ call }) {
        if (call.file === "claude" && call.argumentsList.includes("-p")) {
          turns += 1;
          throw processFailure(
            result({
              error: true,
              sessionId: SOURCE_SESSION,
              output:
                recovery === "fresh"
                  ? "Session not found"
                  : "Context window exceeded",
            }),
          );
        }
      },
    });
    await assert.rejects(
      fixture.adapter.run(
        request({
          singleNativeTurn: true,
          session: { id: SOURCE_SESSION, mode: "continue" },
          onFreshSession: () => {
            freshSessions += 1;
          },
        }),
      ),
      (error) => error.code === code,
    );
    assert.equal(turns, 1, recovery);
    assert.equal(freshSessions, 0, recovery);
  }
  await assert.rejects(
    createFixture().adapter.run(request({ singleNativeTurn: 1 })),
    (error) => error.code === "ERR_INVALID_CLAUDE_OPTIONS",
  );
});

test("normalizes Claude effort rejections without availability retry", async () => {
  for (const status of [undefined, 400, 422]) {
    for (const access of ["read-only", "workspace-write", "local-commit"]) {
      const fixture = createFixture({
        help: EFFORT_HELP,
        handle({ call }) {
          if (call.file === "claude" && call.argumentsList.includes("-p"))
            throw processFailure(
              result({
                error: true,
                output:
                  "Effort max is not supported for this model PRIVATE_NATIVE_DETAIL",
                ...(status === undefined ? {} : { api_error_status: status }),
              }),
            );
        },
      });
      await assert.rejects(
        fixture.adapter.run(
          request({
            effort: "xhigh",
            access,
            ...(access === "local-commit"
              ? {
                  authorizationId: "effort-rejected",
                  commit: {
                    expectedHead: EXPECTED_HEAD,
                    message: "feat(test): reject effort",
                  },
                }
              : {}),
          }),
        ),
        (error) => {
          assert.ok(
            hasDiagnostic(
              "ERR_UNSUPPORTED_EFFORT",
              "effort_unsupported",
            )(error),
          );
          assert.equal(error.recoverable, false);
          assert.equal(error.cause, undefined);
          assert.equal(
            error.effectStarted,
            access === "local-commit" ? false : undefined,
          );
          const normalized = normalizeAdapterFailure("claude", error);
          assert.equal(normalized.code, "ERR_UNSUPPORTED_EFFORT");
          assert.equal(normalized.diagnosticClass, "effort_unsupported");
          assert.doesNotMatch(
            JSON.stringify(normalized),
            /PRIVATE_NATIVE_DETAIL/u,
          );
          return true;
        },
      );
      assert.equal(turnCalls(fixture).length, 1);
      assert.equal(localCommitSandboxCalls(fixture).length, 1); // Capability probe only.
    }
  }
});

test("keeps transient Claude status authoritative over effort-like prose", async () => {
  const fixture = createFixture({
    help: EFFORT_HELP,
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p"))
        throw processFailure(
          result({
            error: true,
            api_error_status: 503,
            output: "Effort is not supported",
          }),
        );
    },
  });
  await assert.rejects(
    fixture.adapter.run(request({ effort: "high" })),
    hasCode("ERR_CLAUDE_PROVIDER_UNAVAILABLE"),
  );
  assert.equal(turnCalls(fixture).length, 1);
});

test("classifies explicit Claude effort rejection during turn setup as terminal", async () => {
  const fixture = createFixture({
    help: EFFORT_HELP,
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p"))
        throw processFailure(
          result({
            error: true,
            terminal_reason: "turn_setup_failed",
            output: "Effort max is not supported for this model",
          }),
        );
    },
  });
  await assert.rejects(
    fixture.adapter.run(request({ effort: "xhigh" })),
    (error) => {
      assert.ok(
        hasDiagnostic("ERR_UNSUPPORTED_EFFORT", "effort_unsupported")(error),
      );
      assert.equal(error.recoverable, false);
      return true;
    },
  );
  assert.equal(turnCalls(fixture).length, 1);
});

test("marks only Claude native-sandbox executions as provider-owned", async () => {
  const fixture = createFixture();
  await fixture.adapter.run(request({ onProcess: async () => {} }));

  const turn = turnCalls(fixture)[0];
  const metadata = fixture.calls.find(
    ({ file, argumentsList }) =>
      file === "git" && argumentsList.includes("--absolute-git-dir"),
  );
  assert.equal(turn.options.ownershipMode, "native-sandbox-provider");
  assert.equal(metadata.options.ownershipMode, undefined);
});

test("constructs and probes enforceable Claude capabilities", async () => {
  assert.doesNotThrow(() => createClaudeAdapter());
  assert.equal(
    new ClaudeAdapterError("invalid failure class", {
      failureClass: "native-provider-text",
    }).failureClass,
    undefined,
  );
  const invalidDiagnostic = new ClaudeAdapterError("invalid diagnostic class", {
    diagnosticClass: "native-provider-text",
    recoverable: true,
  });
  assert.equal(invalidDiagnostic.diagnosticClass, undefined);
  assert.equal(invalidDiagnostic.recoverable, false);
  assert.throws(
    () => createClaudeAdapter({ env: new Map() }),
    hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
  );
  const invalidRequestFixture = createFixture();
  await assert.rejects(
    invalidRequestFixture.adapter.run(request({ recoveryPrompt: "" })),
    hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
  );
  assert.equal(turnCalls(invalidRequestFixture).length, 0);
  const fixture = createFixture();

  assert.equal(fixture.adapter.id, CLAUDE_BACKEND_ID);
  const capabilities = await fixture.adapter.probe({ model: "claude-test" });
  assert.deepEqual(capabilitiesWithoutReceipt(capabilities), {
    version: "2.1.233",
    structuredOutput: true,
    readOnly: true,
    autonomousWrite: true,
    gitMetadataWriteBlocked: true,
    workspaceWrite: true,
    localCommit: true,
    remoteWriteBlocked: true,
    nativeSessionContinuation: true,
    nativeSessionFork: true,
  });
  assert.equal(
    capabilities.policyReceipt.fingerprint,
    policyFingerprint(
      "claude-isolation-v6",
      {
        "read-only": "native",
        "workspace-write": "native",
        "local-commit": "native",
      },
      capabilities.version,
    ),
  );
  const probeRepositoryCalls = fixture.calls.filter(isProbeRepositorySetup);
  assert.ok(probeRepositoryCalls.length > 0);
  for (const { options } of probeRepositoryCalls) {
    assert.equal(options.env.GIT_CONFIG_GLOBAL, "/dev/null");
    assert.equal(options.env.GIT_CONFIG_NOSYSTEM, "1");
    assert.equal(options.env.GIT_TERMINAL_PROMPT, "0");
  }
  assert.deepEqual(
    fixture.calls
      .filter(({ file }) => file !== "git")
      .slice(0, 8)
      .map(({ file, argumentsList }) => [file, argumentsList[0]]),
    [
      ["claude", "--version"],
      ["claude", "--help"],
      ["socat", "-V"],
      [process.execPath, "--input-type=module"],
      ["claude", "--managed-settings"],
      [process.execPath, "--input-type=module"],
      [process.execPath, "--input-type=module"],
      ["bwrap", "--die-with-parent"],
    ],
  );
  const nativeSandboxCall = fixture.calls.find(isNativeSandboxProbe);
  assert.ok(nativeSandboxCall);
  assert.deepEqual(nativeSandboxCall.argumentsList.slice(0, 4), [
    "--input-type=module",
    "-e",
    nativeSandboxCall.argumentsList[2],
    nativeSandboxCall.argumentsList[3],
  ]);
  assert.equal(parse(nativeSandboxCall.argumentsList[3]).base, "bwrap");
  assert.ok(isAbsolute(nativeSandboxCall.argumentsList[3]));
  const [providerProbe, commandProbe] = isolationProbeScripts(
    nativeSandboxCall.argumentsList,
  );
  assert.match(providerProbe, /spawnSync/u);
  assert.match(providerProbe, /String\(process\.pid\)/u);
  assert.match(
    providerProbe,
    /delete commandEnvironment\.AGENT_RUNNER_CLAUDE_PROBE_CREDENTIAL/u,
  );
  assert.match(commandProbe, /readFileSync/u);
  assert.match(commandProbe, /join\("\/proc", providerPid, "environ"\)/u);
  assert.match(commandProbe, /readFileSync\([^;]+\);\n  process\.exit\(18\)/u);
  assert.match(commandProbe, /AGENT_RUNNER_CLAUDE_PROBE_CREDENTIAL/u);
  assertReadOnlyInspectionProbe(commandProbe);
  assert.ok(nativeSandboxCall.argumentsList.includes("--unshare-net"));
  assert.ok(nativeSandboxCall.argumentsList.includes("--unshare-user"));
  assert.ok(nativeSandboxCall.argumentsList.includes("--cap-drop"));
  assert.ok(
    includesSequence(nativeSandboxCall.argumentsList, [
      "--setenv",
      "ARGV0",
      "apply-seccomp",
    ]),
  );
  assert.equal(nativeSandboxCall.options.timeout, 10_000);
  assert.equal(nativeSandboxCall.options.maxBuffer, 1024 * 1024);
  assert.equal(nativeSandboxCall.options.shell, undefined);
  assert.equal(turnCalls(fixture).length, 0);
  assert.ok(
    fixture.calls
      .filter(({ file }) => file === "claude")
      .every(({ argumentsList }) => !argumentsList.includes("--model")),
  );
  assert.equal(
    fixture.calls.some(({ file }) => file === "/usr/bin/unshare"),
    false,
  );
  assert.strictEqual(
    await fixture.adapter.probe(),
    await fixture.adapter.probe(),
  );

  assert.equal(
    (await createFixture({ version: "2.1.233+distribution.1" }).adapter.probe())
      .version,
    "2.1.233+distribution.1",
  );
});

test("reports custom client attribution as unsupported without provider activity", async () => {
  const sensitiveMarker = "DO_NOT_RETAIN_CUSTOM_CLIENT_IDENTITY";
  const fixture = createFixture({
    clientAttribution: {
      name: sensitiveMarker,
      title: `${sensitiveMarker} title`,
    },
  });
  let nativeFailure;

  await assert.rejects(fixture.adapter.probe(), (error) => {
    nativeFailure = error;
    return (
      error instanceof ClaudeAdapterError &&
      error.code === "ERR_UNSUPPORTED_CLAUDE_CLIENT_ATTRIBUTION"
    );
  });

  assert.equal(fixture.calls.length, 0);
  const normalized = normalizeAdapterFailure("claude", nativeFailure);
  assert.equal(
    normalized.message,
    "Agent backend turn failed: ERR_UNSUPPORTED_CLAUDE_CLIENT_ATTRIBUTION.",
  );
  assert.equal(normalized.code, "ERR_UNSUPPORTED_CLAUDE_CLIENT_ATTRIBUTION");
  assert.doesNotMatch(
    JSON.stringify({ ...normalized, message: normalized.message }),
    new RegExp(sensitiveMarker, "u"),
  );
});

test("only a typed Claude error carries a permission diagnosis", () => {
  const code = "ERR_CLAUDE_PERMISSION_DENIED";
  const diagnosticClass = "permission_bash_unclassified";
  const lookalike = (fields) =>
    Object.assign(new Error("denied"), { code, diagnosticClass, ...fields });
  for (const cause of [
    lookalike({}),
    lookalike({ recoverable: true }),
    lookalike({
      failure: {
        failureClass: diagnosticClass,
        checkpoint: "turn",
        outcome: "rejected",
        effect: "none",
        retry: "transient",
      },
    }),
  ]) {
    const normalized = normalizeAdapterFailure("claude", cause);
    assert.deepEqual(normalized.failure, {
      failureClass: "adapter_failure",
      checkpoint: "turn",
      outcome: "rejected",
      effect: "possible",
      retry: "terminal",
    });
    assert.equal(normalized.recoverable, false);
    assert.equal(normalized.diagnosticClass, undefined);
  }
  const typed = normalizeAdapterFailure(
    "claude",
    new ClaudeAdapterError("denied", { code, diagnosticClass }),
  );
  assert.equal(typed.failure.failureClass, diagnosticClass);
  assert.equal(typed.diagnosticClass, diagnosticClass);
});

test("fails preflight when the CLI or isolation is unsupported", async () => {
  for (const fixture of [
    createFixture({ version: "2.1.232" }),
    createFixture({ version: "2.1.234-beta.1" }),
    createFixture({ platform: "darwin" }),
    createFixture({ nativeSandbox: false }),
    createFixture({
      handle({ call }) {
        if (call.argumentsList.includes("--managed-settings")) {
          throw new Error("managed settings unavailable");
        }
        return undefined;
      },
      nativeSandbox: "nested-denied",
    }),
    createFixture({
      handle({ call }) {
        if (call.file === "socat") {
          throw new Error("socat unavailable");
        }
        return undefined;
      },
    }),
  ]) {
    await assert.rejects(
      fixture.adapter.run(request()),
      hasCode("ERR_UNSUPPORTED_CLAUDE_CAPABILITY"),
    );
    assert.equal(turnCalls(fixture).length, 0);
  }
});

test("keeps native-turn and local-commit isolation proofs independent", async () => {
  const unsupportedLocalCommit = createFixture({ probeOutput: "" });

  assert.deepEqual(
    capabilitiesWithoutReceipt(await unsupportedLocalCommit.adapter.probe()),
    {
      version: "2.1.233",
      structuredOutput: true,
      readOnly: true,
      autonomousWrite: true,
      gitMetadataWriteBlocked: true,
      workspaceWrite: true,
      localCommit: false,
      remoteWriteBlocked: true,
      nativeSessionContinuation: true,
      nativeSessionFork: true,
    },
  );
  await unsupportedLocalCommit.adapter.run(
    request({ access: "workspace-write" }),
  );
  await assert.rejects(
    unsupportedLocalCommit.adapter.run(
      request({
        access: "local-commit",
        authorizationId: "authorization-1",
        commit: {
          expectedHead: EXPECTED_HEAD,
          message: "test(scope): keep probes independent",
        },
      }),
    ),
    hasCode("ERR_UNSUPPORTED_CLAUDE_CAPABILITY"),
  );
  assert.equal(turnCalls(unsupportedLocalCommit).length, 1);
  assert.equal(
    unsupportedLocalCommit.calls.some(({ argumentsList }) =>
      argumentsList.includes("--managed-settings"),
    ),
    true,
  );

  const incompatibleNativeSandbox = createFixture({
    env: {
      ...process.env,
      ANTHROPIC_API_KEY: "provider-token",
      CLAUDE_CONFIG_DIR: "/profiles/current",
      HTTPS_PROXY: "http://credential.invalid",
      NODE_OPTIONS: "--require=/tmp/agent.cjs",
    },
    nativeSandbox: false,
  });
  assert.deepEqual(
    capabilitiesWithoutReceipt(
      await incompatibleNativeSandbox.adapter.probe({
        profile: "/profiles/work",
        model: "claude-test",
      }),
    ),
    {
      version: "2.1.233",
      structuredOutput: true,
      readOnly: false,
      autonomousWrite: false,
      gitMetadataWriteBlocked: false,
      workspaceWrite: false,
      localCommit: false,
      remoteWriteBlocked: false,
      nativeSessionContinuation: true,
      nativeSessionFork: true,
    },
  );
  await assert.rejects(
    incompatibleNativeSandbox.adapter.run(request()),
    (error) => {
      assert.ok(hasCode("ERR_UNSUPPORTED_CLAUDE_CAPABILITY")(error));
      assert.equal(
        error.message,
        "Installed Claude CLI cannot enforce the requested capability.",
      );
      assert.equal(error.cause, undefined);
      assert.doesNotMatch(error.message, /host-secret|setgroups/u);
      return true;
    },
  );
  const nativeSandboxCall =
    incompatibleNativeSandbox.calls.find(isNativeSandboxProbe);
  assert.equal(nativeSandboxCall.options.env.ANTHROPIC_API_KEY, undefined);
  assert.equal(nativeSandboxCall.options.env.HTTPS_PROXY, undefined);
  assert.equal(nativeSandboxCall.options.env.NODE_OPTIONS, undefined);
  assert.equal(
    nativeSandboxCall.options.env.CLAUDE_CONFIG_DIR,
    "/profiles/current",
  );
  assert.ok(!nativeSandboxCall.argumentsList.includes("/profiles/work"));
  assert.equal(
    incompatibleNativeSandbox.calls.filter(({ file }) => file === "bwrap")
      .length,
    1,
  );
  assert.equal(
    incompatibleNativeSandbox.calls.filter(isNativeSandboxProbe).length,
    3,
  );
  assert.equal(
    incompatibleNativeSandbox.calls.some(
      ({ file }) => file === "/usr/bin/unshare",
    ),
    false,
  );
  assert.deepEqual(
    incompatibleNativeSandbox.calls
      .filter(({ file }) => file === "claude")
      .map(({ argumentsList }) => argumentsList),
    [["--version"], ["--help"]],
  );
  assert.equal(turnCalls(incompatibleNativeSandbox).length, 0);
});

test("isolates fallback commands without blocking Claude transport", async (t) => {
  const projectPath = await createFallbackProject(t);
  const fakeBubblewrap = await createFakeBubblewrap(t);
  const providerPath = `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`;
  const outsideDirectory = await mkdtemp(
    join(tmpdir(), "agent-runner-claude-outside-"),
  );
  t.after(() => rm(outsideDirectory, { force: true, recursive: true }));
  let temporaryIdentity;
  const fixture = createFixture({
    architecture: "x64",
    env: {
      ...process.env,
      AGENT_RUNNER_FAKE_BWRAP_LOG: fakeBubblewrap.logPath,
      [COMMAND_LAUNCHER_TOKEN]: "inherited-launcher-token",
      ANTHROPIC_API_KEY: "provider-token",
      ARGV0: "inherited-argv0",
      HTTPS_PROXY: "http://credential.invalid",
      PATH: providerPath,
    },
    executeFallbackLauncher: true,
    handle: async ({ call, turnIndex }) => {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      const managedSettings = JSON.parse(
        option(call.argumentsList, "--managed-settings"),
      );
      const access = ["read-only", "workspace-write", "local-commit"][
        turnIndex
      ];
      // Claude creates its empty-directory masks in the turn's private TMPDIR.
      const emptyMaskPath = await mkdtemp(
        join(call.options.env.TMPDIR, "claude-empty-"),
      );
      await chmod(emptyMaskPath, 0o700);
      let temporaryPath;
      if (turnIndex === 0) {
        temporaryPath = join(call.options.env.TMPDIR, "claude-fixture");
        await mkdir(temporaryPath, { mode: 0o700 });
        temporaryIdentity = await stat(temporaryPath);
      }
      await executeFile(
        managedSettings.sandbox.bwrapPath,
        claudeBubblewrapArguments({
          projectPath,
          access,
          emptyMaskPath,
          payload: `model-command ${turnIndex}`,
          temporaryPath,
        }),
        {
          encoding: "utf8",
          // The fake binder substitutes the path after launcher validation.
          env: {
            ...call.options.env,
            PATH: "",
            AGENT_RUNNER_FAKE_BWRAP_SUBSTITUTE: outsideDirectory,
          },
          timeout: 10_000,
        },
      );
      const schema = option(call.argumentsList, "--json-schema");
      const payload = result({
        structured:
          schema === undefined
            ? undefined
            : schema.includes('"ready"')
              ? { ready: true }
              : { ok: true },
      });
      return { stdout: JSON.stringify(payload), stderr: "" };
    },
    nativeSandbox: "nested-denied",
  });

  const capabilities = await fixture.adapter.probe();
  assert.deepEqual(capabilities.policyReceipt.supportedAccess, [
    "read-only",
    "workspace-write",
    "local-commit",
  ]);
  assert.equal(capabilities.readOnly, true);
  assert.equal(capabilities.workspaceWrite, true);
  assert.equal(capabilities.localCommit, true);
  assert.equal(
    capabilities.policyReceipt.fingerprint,
    policyFingerprint(
      "claude-command-boundary-v13",
      {
        "read-only": "runner-boundary",
        "workspace-write": "runner-boundary",
        "local-commit": "runner-boundary",
      },
      capabilities.version,
    ),
  );
  assert.equal(
    fixture.calls.filter(
      ({ file, argumentsList }) =>
        file === "claude" &&
        argumentsList[0] === "--managed-settings" &&
        argumentsList.at(-1) === "--version",
    ).length,
    1,
  );
  assert.equal(fixture.calls.filter(isNativeSandboxProbe).length, 3);
  const fallbackProbes = fixture.calls.filter(
    (call) => isIsolationProbe(call) && !isNativeSandboxProbe(call),
  );
  assert.equal(fallbackProbes.length, 3);
  assert.equal(fixture.socketServers.length, 6);
  assert.ok(fixture.socketServers.every(({ closed }) => closed));
  assert.deepEqual(
    fallbackProbes.map(({ argumentsList }) => fallbackAccess(argumentsList)),
    ["read-only", "workspace-write", "local-commit"],
  );
  const provedBoundaries = (await readFile(fakeBubblewrap.logPath, "utf8"))
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(provedBoundaries.length, 3);
  for (const [index, call] of fallbackProbes.entries()) {
    const { argumentsList } = call;
    const access = ["read-only", "workspace-write", "local-commit"][index];
    const boundaryArguments = provedBoundaries[index];
    const commandIndex = boundaryArguments.indexOf("--");
    const workspaceDirectory = option(boundaryArguments, "--chdir");
    const gitDirectory = join(workspaceDirectory, ".git");
    const socketPath = join(workspaceDirectory, "s");
    assert.equal(call.file, call.commandLauncherPath);
    assert.deepEqual(call.options.env.PATH.split(delimiter).slice(0, 2), [
      dirname(call.file),
      fakeBubblewrap.directory,
    ]);
    const fallbackPayload = argumentsList.at(-1);
    const nodeExecutable = shellArgument(process.execPath);
    assert.equal(
      fallbackPayload.slice(0, fallbackPayload.indexOf(" --input-type=module")),
      nodeExecutable,
    );
    assert.ok(fallbackPayload.includes(`'${socketPath}'`));
    assert.equal(
      includesSequence(boundaryArguments, [
        "--setenv",
        "ARGV0",
        "apply-seccomp",
      ]),
      false,
    );
    assert.equal(
      boundaryArguments.filter((argument) => argument === "--unshare-user")
        .length,
      1,
    );
    assert.ok(boundaryArguments.includes("--unshare-net"));
    assert.ok(boundaryArguments.includes("--as-pid-1"));
    assert.ok(includesSequence(boundaryArguments, ["--cap-drop", "ALL"]));
    assert.ok(includesSequence(boundaryArguments, ["--ro-bind", "/", "/"]));
    assert.ok(includesSequence(boundaryArguments, ["--proc", "/proc"]));
    assert.ok(includesSequence(boundaryArguments, ["--seccomp", "3"]));
    assert.ok(includesSequence(boundaryArguments, ["--tmpfs", "/tmp"]));
    assert.ok(includesSequence(boundaryArguments, ["--dir", "/tmp/claude"]));
    assert.ok(includesSequence(boundaryArguments, ["--tmpfs", "/run"]));
    assert.ok(
      includesSequence(boundaryArguments, [
        "--unsetenv",
        "AGENT_RUNNER_CLAUDE_PROBE_CREDENTIAL",
      ]),
    );
    assert.ok(
      includesSequence(boundaryArguments, ["--unsetenv", "ANTHROPIC_API_KEY"]),
    );
    assert.ok(
      includesSequence(boundaryArguments, ["--unsetenv", "HTTPS_PROXY"]),
    );
    // Proxy rewrites become removals; private bridge mounts are discarded.
    assert.ok(
      includesSequence(boundaryArguments, ["--unsetenv", "SANDBOX_RUNTIME"]),
    );
    assert.equal(
      boundaryArguments.some((argument) =>
        argument.startsWith(join(dirname(call.file), "tmp")),
      ),
      false,
    );
    assert.ok(
      includesSequence(boundaryArguments, [
        "--unsetenv",
        "AGENT_RUNNER_CLAUDE_COMMAND_LAUNCHER_TOKEN",
      ]),
    );
    assert.ok(includesSequence(boundaryArguments, ["--unsetenv", "ARGV0"]));
    assert.equal(
      includesSequence(boundaryArguments, [
        "--bind",
        workspaceDirectory,
        workspaceDirectory,
      ]),
      access === "workspace-write",
    );
    assert.equal(
      includesSequence(boundaryArguments, [
        "--ro-bind",
        workspaceDirectory,
        workspaceDirectory,
      ]),
      access !== "workspace-write",
    );
    assert.ok(
      includesSequence(boundaryArguments, [
        "--ro-bind",
        gitDirectory,
        gitDirectory,
      ]),
    );
    assert.equal(
      includesSequence(boundaryArguments, [
        "--bind",
        "/tmp/claude",
        "/tmp/claude",
      ]),
      false,
    );
    // The reservation omits these protections; projection restores them.
    for (const sequence of [
      ["--bind", join(workspaceDirectory, "nested")],
      ["--ro-bind", join(workspaceDirectory, ".claude")],
      ["--ro-bind", join(workspaceDirectory, "nested", ".mcp.json")],
    ]) {
      assert.equal(
        includesSequence(boundaryArguments, [...sequence, sequence[1]]),
        access === "workspace-write",
      );
    }
    // Claude's effective shell is the generated one, which the launcher's
    // proof assignment, after Claude's removal, alone lets run.
    const shell = join(
      dirname(call.file),
      "home",
      ".agent-runner-shell",
      parse(boundaryArguments[commandIndex + 1]).base,
    );
    assert.deepEqual(boundaryArguments.slice(commandIndex + 1, -1), [
      shell,
      "-c",
    ]);
    const proofs = boundaryArguments.flatMap((argument, index) =>
      boundaryArguments[index - 1] === "AGENT_RUNNER_CLAUDE_COMMAND_SHELL_PROOF"
        ? [boundaryArguments[index - 2]]
        : [],
    );
    assert.deepEqual(proofs, ["--unsetenv", "--setenv"]);
    assert.equal(boundaryArguments.at(-1), argumentsList.at(-1));
    assert.equal(
      boundaryArguments.filter(
        (argument) => argument === join(fakeBubblewrap.directory, "bwrap"),
      ).length,
      0,
    );
    assert.equal(call.commandLauncherDirectoryMode, 0o500);
    assert.equal(call.commandLauncherFileMode, 0o500);
    assert.equal(
      argumentsList.some(
        (argument) =>
          typeof argument === "string" && argument.includes("apply-seccomp"),
      ),
      false,
    );
    const [commandProbe] = isolationProbeScripts(argumentsList);
    assertReadOnlyInspectionProbe(commandProbe);
    assert.match(commandProbe, /readFileSync/u);
    assert.match(commandProbe, /join\("\/proc", providerPid, "environ"\)/u);
    assert.match(
      commandProbe,
      /readFileSync\([^;]+\);\n  process\.exit\(18\)/u,
    );
    assert.match(commandProbe, /AGENT_RUNNER_CLAUDE_PROBE_CREDENTIAL/u);
    assert.match(commandProbe, /statSync\("\.claude"\)\.isDirectory/u);
    assert.match(commandProbe, /\.claude\/mask-probe/u);
    assert.match(commandProbe, /statSync\(socketPath\)\.isSocket/u);
    assert.match(
      commandProbe,
      /finish\("pathname", code, new Set\(\["EACCES", "EPERM"\]\)\)/u,
    );
    assert.match(commandProbe, /String\.fromCharCode\(0\)/u);
    assert.match(commandProbe, /"EACCES", "ECONNREFUSED", "ENOENT", "EPERM"/u);
    assert.match(
      commandProbe,
      /write\("\/tmp\/agent-runner-claude-probe", true\)/u,
    );
    assert.match(
      commandProbe,
      /write\("\/run\/agent-runner-claude-probe", true\)/u,
    );
    assert.match(commandProbe, /AGENT_RUNNER_CLAUDE_COMMAND_LAUNCHER_TOKEN/u);
    assert.match(commandProbe, /process\.env\.ARGV0/u);
  }

  await fixture.adapter.run(request({ cwd: projectPath }));
  await fixture.adapter.run(
    request({ cwd: projectPath, access: "workspace-write" }),
  );
  await fixture.adapter.run(
    request({
      cwd: projectPath,
      access: "local-commit",
      authorizationId: "restricted-host-commit",
      commit: {
        expectedHead: EXPECTED_HEAD,
        message: "test(claude): prove restricted host commit",
      },
    }),
  );

  const turns = turnCalls(fixture);
  assert.equal(turns.length, 3);
  const turn = turns[0];
  assert.equal(turn.file, "claude");
  const exercisedBoundaries = (await readFile(fakeBubblewrap.logPath, "utf8"))
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(exercisedBoundaries.length, 6);
  for (const [index, call] of turns.entries()) {
    const settings = JSON.parse(option(call.argumentsList, "--settings"));
    const sandbox = settings.sandbox;
    const managedSettings = JSON.parse(
      option(call.argumentsList, "--managed-settings"),
    );
    const boundaryArguments = exercisedBoundaries[index + 3];
    const commandIndex = boundaryArguments.indexOf("--");
    assert.equal(call.file, "claude");
    assert.equal(call.options.env.ANTHROPIC_API_KEY, "provider-token");
    assert.equal(call.options.env.ARGV0, undefined);
    assert.equal(call.options.env.HTTPS_PROXY, "http://credential.invalid");
    assert.equal(
      call.options.env.PATH,
      `${dirname(call.commandLauncherPath)}${delimiter}${providerPath}`,
    );
    assert.equal(
      typeof call.options.env.AGENT_RUNNER_CLAUDE_COMMAND_LAUNCHER_TOKEN,
      "string",
    );
    assert.notEqual(
      call.options.env.AGENT_RUNNER_CLAUDE_COMMAND_LAUNCHER_TOKEN,
      "inherited-launcher-token",
    );
    assert.equal(sandbox.bwrapPath, undefined);
    assert.deepEqual(managedSettings, {
      sandbox: { bwrapPath: call.commandLauncherPath },
    });
    assert.equal(parse(call.commandLauncherPath).base, "bwrap");
    assert.equal(call.commandLauncherDirectoryMode, 0o700);
    assert.equal(call.commandLauncherFileMode, 0o500);
    assert.equal(sandbox.enableWeakerNestedSandbox, true);
    assert.equal(sandbox.network.allowAllUnixSockets, true);
    assert.deepEqual(sandbox.network.deniedDomains, ["*"]);
    assert.deepEqual(
      sandbox.credentials.envVars.find(
        ({ name }) => name === "ANTHROPIC_API_KEY",
      ),
      { mode: "deny", name: "ANTHROPIC_API_KEY" },
    );
    assert.deepEqual(
      sandbox.credentials.envVars.find(({ name }) => name === "HTTPS_PROXY"),
      { mode: "deny", name: "HTTPS_PROXY" },
    );
    assert.equal(
      sandbox.credentials.envVars.some(
        ({ name }) => name === "AGENT_RUNNER_CLAUDE_COMMAND_LAUNCHER_TOKEN",
      ),
      false,
    );
    assert.equal(
      boundaryArguments.filter((argument) => argument === "--unshare-user")
        .length,
      1,
    );
    assert.ok(boundaryArguments.includes("--unshare-pid"));
    assert.ok(boundaryArguments.includes("--unshare-net"));
    assert.ok(includesSequence(boundaryArguments, ["--proc", "/proc"]));
    assert.ok(includesSequence(boundaryArguments, ["--seccomp", "3"]));
    assert.ok(includesSequence(boundaryArguments, ["--tmpfs", "/tmp"]));
    assert.ok(includesSequence(boundaryArguments, ["--dir", "/tmp/claude"]));
    assert.ok(includesSequence(boundaryArguments, ["--tmpfs", "/run"]));
    assert.ok(includesSequence(boundaryArguments, ["--ro-bind", "/", "/"]));
    assert.ok(
      includesSequence(boundaryArguments, [
        "--unsetenv",
        "AGENT_RUNNER_CLAUDE_COMMAND_LAUNCHER_TOKEN",
      ]),
    );
    assert.ok(includesSequence(boundaryArguments, ["--unsetenv", "ARGV0"]));
    assert.ok(
      includesSequence(boundaryArguments, ["--unsetenv", "ANTHROPIC_API_KEY"]),
    );
    assert.ok(
      includesSequence(boundaryArguments, ["--unsetenv", "HTTPS_PROXY"]),
    );
    assert.ok(
      includesSequence(boundaryArguments, [
        index === 1 ? "--bind" : "--ro-bind",
        projectPath,
        projectPath,
      ]),
    );
    assert.ok(
      includesSequence(boundaryArguments, [
        "--ro-bind",
        `${projectPath}/.git`,
        `${projectPath}/.git`,
      ]),
    );
    assert.equal(
      includesSequence(boundaryArguments, [
        "--ro-bind",
        `${projectPath}/.git/config`,
        `${projectPath}/.git/config`,
      ]),
      false,
    );
    assert.equal(
      includesSequence(boundaryArguments, [
        "--ro-bind",
        "/dev/null",
        `${projectPath}/.mcp.json`,
      ]),
      false,
    );
    assert.equal(
      includesSequence(boundaryArguments, [
        "--ro-bind",
        `${projectPath}/package.json`,
        `${projectPath}/package.json`,
      ]),
      index === 1,
    );
    assert.equal(
      boundaryArguments.some((argument) =>
        parse(argument).base.startsWith("claude-empty-"),
      ),
      false,
    );
    assert.equal(
      includesSequence(boundaryArguments, [
        "--tmpfs",
        `${projectPath}/.claude`,
        "--remount-ro",
        `${projectPath}/.claude`,
      ]),
      index === 1,
    );
    assert.equal(
      includesSequence(boundaryArguments, [
        "--bind",
        CLAUDE_LOG_PATH,
        CLAUDE_LOG_PATH,
      ]),
      false,
    );
    // Only the existing owner-only temporary self-bind survives the private
    // tmpfs mounts; the remaining allocation stays hidden.
    const storage = dirname(dirname(call.commandLauncherPath));
    const temporaryPath = join(storage, "tmp", "claude-fixture");
    const retained = ["--bind-fd", "4", temporaryPath];
    assert.equal(includesSequence(boundaryArguments, retained), index === 0);
    if (index === 0) {
      const position = boundaryArguments.indexOf(temporaryPath) - 1;
      for (const root of ["/tmp", "/run"])
        assert.ok(
          boundaryArguments.findIndex(
            (argument, i) =>
              argument === "--tmpfs" && boundaryArguments[i + 1] === root,
          ) < position,
        );
      const home = join(storage, "launcher", "home");
      assert.ok(includesSequence(boundaryArguments, ["--ro-bind", home, home]));
      assert.ok(
        includesSequence(boundaryArguments, ["--tmpfs", join(home, "tmp")]),
      );
      assert.deepEqual(
        boundaryArguments.flatMap((argument, i) =>
          ["--bind", "--ro-bind"].includes(argument) &&
          boundaryArguments[i + 1].startsWith(storage + sep)
            ? [boundaryArguments.slice(i, i + 3)]
            : [],
        ),
        [["--ro-bind", home, home]],
      );
    }
    assert.deepEqual(boundaryArguments.slice(commandIndex + 1), [
      "/bin/sh",
      "-c",
      `model-command ${index}`,
    ]);
  }
  // Substituting the validated path cannot redirect the descriptor bind.
  const outsideIdentity = await stat(outsideDirectory);
  const [bound, ...extraBinds] = (
    await readFile(fakeBubblewrap.bindLogPath, "utf8")
  )
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.deepEqual(extraBinds, []);
  assert.deepEqual(bound, {
    dev: temporaryIdentity.dev,
    ino: temporaryIdentity.ino,
  });
  assert.notEqual(bound.ino, outsideIdentity.ino);
  const settings = JSON.parse(option(turn.argumentsList, "--settings"));
  assert.equal(settings.sandbox.enableWeakerNestedSandbox, true);
  assert.equal(settings.sandbox.failIfUnavailable, true);
  assert.equal(settings.sandbox.network.allowAllUnixSockets, true);
  assert.deepEqual(settings.sandbox.network.deniedDomains, ["*"]);
  assert.ok(
    turns.every(
      ({ argumentsList }) =>
        option(argumentsList, "--permission-mode") === "auto",
    ),
  );
  const filters = (await readFile(fakeBubblewrap.filterLogPath, "utf8"))
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(filters.length, 6);
  for (const filter of filters) {
    assert.equal(filter.descriptor, "3");
    assert.equal(filter.mode, 0o400);
    assert.equal(filter.nlink, 0);
    assert.equal(filter.writeError, "EBADF");
  }
  await assert.rejects(readFile(fakeBubblewrap.helperLogPath), {
    code: "ENOENT",
  });
});

test("serializes every supported fallback seccomp instruction", async (t) => {
  const fakeBubblewrap = await createFakeBubblewrap(t);
  for (const architecture of ["x64", "arm64"]) {
    const fixture = createFixture({
      architecture,
      env: {
        ...process.env,
        AGENT_RUNNER_FAKE_BWRAP_LOG: fakeBubblewrap.logPath,
        PATH: `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`,
      },
      executeFallbackLauncher: true,
      nativeSandbox: "nested-denied",
    });
    const capabilities = await fixture.adapter.probe();
    assert.equal(
      capabilities.policyReceipt.fingerprint,
      policyFingerprint(
        "claude-command-boundary-v13",
        {
          "read-only": "runner-boundary",
          "workspace-write": "runner-boundary",
          "local-commit": "runner-boundary",
        },
        capabilities.version,
        architecture,
      ),
    );
  }
  const filters = (await readFile(fakeBubblewrap.filterLogPath, "utf8"))
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(filters.length, 6);
  for (const [index, filter] of filters.entries()) {
    const architecture = index < 3 ? "x64" : "arm64";
    assert.deepEqual(
      Buffer.from(filter.base64, "base64"),
      expectedSeccompFilter(architecture),
    );
  }
});

test("fails closed before bubblewrap when the direct filter is tampered", async (t) => {
  const fakeBubblewrap = await createFakeBubblewrap(t);
  const fixture = createFixture({
    architecture: "x64",
    env: {
      ...process.env,
      AGENT_RUNNER_FAKE_BWRAP_LOG: fakeBubblewrap.logPath,
      PATH: `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`,
    },
    handle: async ({ call }) => {
      if (!isRunnerBoundaryProbe(call)) return;
      const launcherDirectory = parse(call.file).dir;
      await chmod(launcherDirectory, 0o700);
      await chmod(call.file, 0o700);
      const source = await readFile(call.file, "utf8");
      const changed = source.replace(
        "    fsyncSync(writeDescriptor);\n",
        "    writeSync(writeDescriptor, Buffer.from([expectedFilter[0] ^ 0xff]), 0, 1, 0);\n" +
          "    fsyncSync(writeDescriptor);\n",
      );
      assert.notEqual(changed, source);
      await writeFile(call.file, changed);
      await chmod(call.file, 0o500);
      await chmod(launcherDirectory, 0o500);
      return executeFile(call.file, call.argumentsList, {
        ...call.options,
        env: { ...call.options.env, PATH: "" },
      });
    },
    nativeSandbox: "nested-denied",
  });

  const capabilities = await fixture.adapter.probe();
  assert.deepEqual(capabilities.policyReceipt.supportedAccess, []);
  await assert.rejects(readFile(fakeBubblewrap.logPath), { code: "ENOENT" });
});

test("fails closed when bubblewrap rejects direct seccomp setup", async (t) => {
  const fakeBubblewrap = await createFakeBubblewrap(t);
  const fixture = createFixture({
    architecture: "x64",
    env: {
      ...process.env,
      AGENT_RUNNER_FAKE_BWRAP_LOG: fakeBubblewrap.logPath,
      AGENT_RUNNER_FAKE_BWRAP_REJECT_SECCOMP: "1",
      PATH: `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`,
    },
    executeFallbackLauncher: true,
    nativeSandbox: "nested-denied",
  });

  const capabilities = await fixture.adapter.probe();
  assert.deepEqual(capabilities.policyReceipt.supportedAccess, []);
  const invocations = (await readFile(fakeBubblewrap.logPath, "utf8"))
    .trim()
    .split("\n");
  assert.equal(invocations.length, 3);
});

test("rejects unauthenticated and invalid fallback arguments before execution", async (t) => {
  // Keep the enclosing mask distinct from permitted system mounts such as /tmp.
  const projectRoot = await mkdtemp(join(tmpdir(), "claude-fallback-root-"));
  t.after(() => rm(projectRoot, { force: true, recursive: true }));
  const projectPath = await createFallbackProject(t, projectRoot);
  const fakeBubblewrap = await createFakeBubblewrap(t);
  // Owner-only and empty, but outside every turn's private TMPDIR.
  const ambientMaskPath = await mkdtemp(join(tmpdir(), "claude-empty-"));
  await chmod(ambientMaskPath, 0o700);
  const markerDirectory = await mkdtemp(
    join(tmpdir(), "agent-runner-claude-rejected-command-"),
  );
  const outsideDirectory = await mkdtemp(
    join(tmpdir(), "agent-runner-claude-outside-"),
  );
  t.after(() => rm(ambientMaskPath, { force: true, recursive: true }));
  t.after(() => rm(markerDirectory, { force: true, recursive: true }));
  t.after(() => rm(outsideDirectory, { force: true, recursive: true }));
  // Claude self-binds its temporary directory after the read-only root.
  const temporaryBind = (argumentsList, path) =>
    argumentsList.splice(
      argumentsList.indexOf("--ro-bind") + 3,
      0,
      "--bind",
      path,
      path,
    );
  const cases = [
    {
      name: "unauthenticated",
      transform({ environment }) {
        delete environment[COMMAND_LAUNCHER_TOKEN];
      },
    },
    {
      access: "workspace-write",
      name: "relative-optional-mask",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/dev/null",
          ".mcp.json",
        );
      },
    },
    {
      access: "workspace-write",
      name: "unknown-absent-mask",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/dev/null",
          `${PROJECT_PATH}/unknown-optional-mask`,
        );
      },
    },
    {
      name: "writable-root",
      transform({ argumentsList }) {
        argumentsList[argumentsList.indexOf("--ro-bind")] = "--bind";
      },
    },
    {
      name: "conflicting-environment",
      transform({ argumentsList }) {
        argumentsList.splice(4, 0, "--unsetenv", "ANTHROPIC_API_KEY");
      },
    },
    {
      name: "protected-environment-assignment",
      transform({ argumentsList }) {
        argumentsList[2] = "--setenv";
        argumentsList.splice(4, 0, "restored-provider-token");
      },
    },
    {
      name: "native-seccomp-dispatch",
      transform({ argumentsList }) {
        argumentsList.splice(2, 0, "--setenv", "ARGV0", "apply-seccomp");
      },
    },
    {
      name: "unsupported-option",
      transform({ argumentsList }) {
        argumentsList[argumentsList.indexOf("--unshare-net")] = "--share-net";
      },
    },
    {
      name: "missing-user-namespace",
      transform({ argumentsList }) {
        argumentsList.splice(argumentsList.indexOf("--unshare-user"), 1);
      },
    },
    {
      name: "malformed-user-namespace",
      transform({ argumentsList }) {
        argumentsList[argumentsList.indexOf("--unshare-user")] =
          "--unshare-uts";
      },
    },
    {
      name: "duplicate-user-namespace",
      transform({ argumentsList }) {
        const index = argumentsList.indexOf("--unshare-user");
        argumentsList.splice(index, 0, "--unshare-user");
      },
    },
    {
      access: "workspace-write",
      name: "conflicting-workspace-access",
      transform({ argumentsList }) {
        const workspaceParent = parse(projectPath).dir;
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          workspaceParent,
          workspaceParent,
        );
      },
    },
    {
      access: "workspace-write",
      name: "unexpected-outside-write",
      transform({ argumentsList }) {
        const workspaceParent = parse(projectPath).dir;
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--bind",
          workspaceParent,
          workspaceParent,
        );
      },
    },
    {
      access: "workspace-write",
      name: "weakened-workspace-mask",
      transform({ argumentsList }) {
        const maskedPath = `${projectPath}/package.json`;
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--bind",
          maskedPath,
          maskedPath,
        );
      },
    },
    {
      access: "workspace-write",
      name: "reexposed-private-mask",
      transform({ argumentsList }) {
        const maskedPath = `${projectPath}/.claude`;
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/dev/null",
          maskedPath,
        );
      },
    },
    {
      access: "workspace-write",
      name: "reexposed-file-mask",
      transform({ argumentsList }) {
        const maskedPath = `${projectPath}/README.md`;
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/dev/null",
          maskedPath,
          "--ro-bind",
          maskedPath,
          maskedPath,
        );
      },
    },
    {
      access: "workspace-write",
      name: "directory-mask-on-file",
      transform({ argumentsList, emptyMaskPath }) {
        const sourceIndex = argumentsList.indexOf(emptyMaskPath);
        argumentsList[sourceIndex + 1] = `${projectPath}/package.json`;
      },
    },
    {
      access: "workspace-write",
      name: "ambient-empty-mask",
      transform({ argumentsList, emptyMaskPath }) {
        argumentsList[argumentsList.indexOf(emptyMaskPath)] = ambientMaskPath;
      },
    },
    {
      name: "private-runtime-rebind",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/run",
          "/run",
        );
      },
    },
    {
      name: "private-process-rebind",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/proc/self",
          "/proc/self",
        );
      },
    },
    {
      name: "relocated-read-only-bind",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--ro-bind",
          "/etc",
          projectPath,
        );
      },
    },
    {
      name: "workspace-enclosing-tmpfs",
      transform({ argumentsList }) {
        argumentsList.splice(
          argumentsList.indexOf("--dev"),
          0,
          "--tmpfs",
          parse(projectPath).dir,
        );
      },
    },
    {
      name: "extra-payload-argument",
      transform({ argumentsList }) {
        argumentsList.push("unsupported");
      },
    },
    {
      name: "substituted-temporary-bind",
      async transform({ argumentsList, environment }) {
        const path = join(environment.TMPDIR, "claude-substituted");
        await symlink(outsideDirectory, path);
        temporaryBind(argumentsList, path);
      },
    },
    {
      name: "non-directory-temporary-bind",
      async transform({ argumentsList, environment }) {
        const path = join(environment.TMPDIR, "claude-file");
        await writeFile(path, "", { mode: 0o600 });
        temporaryBind(argumentsList, path);
      },
    },
  ];
  let caseIndex = 0;
  const fixture = createFixture({
    env: {
      ...process.env,
      AGENT_RUNNER_FAKE_BWRAP_LOG: fakeBubblewrap.logPath,
      ANTHROPIC_API_KEY: "provider-token",
      PATH: `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`,
    },
    executeFallbackLauncher: true,
    handle: async ({ call }) => {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      const current = cases[caseIndex];
      caseIndex += 1;
      const markerPath = join(markerDirectory, current.name);
      const managedSettings = JSON.parse(
        option(call.argumentsList, "--managed-settings"),
      );
      const emptyMaskPath = await mkdtemp(
        join(call.options.env.TMPDIR, "claude-empty-"),
      );
      await chmod(emptyMaskPath, 0o700);
      const argumentsList = claudeBubblewrapArguments({
        projectPath,
        access: current.access ?? "read-only",
        emptyMaskPath,
        payload: `printf executed > '${markerPath}'`,
      });
      const environment = {
        ...call.options.env,
        AGENT_RUNNER_FAKE_BWRAP_EXECUTE_PAYLOAD: "1",
      };
      await current.transform({ argumentsList, environment, emptyMaskPath });
      await executeFile(managedSettings.sandbox.bwrapPath, argumentsList, {
        encoding: "utf8",
        env: environment,
        timeout: 10_000,
      });
    },
    nativeSandbox: "nested-denied",
  });

  assert.equal((await fixture.adapter.probe()).readOnly, true);
  for (const current of cases) {
    await assert.rejects(
      fixture.adapter.run(
        request({ cwd: projectPath, access: current.access ?? "read-only" }),
      ),
      hasCode("ERR_CLAUDE_PROCESS_INTERRUPTED"),
    );
    await assert.rejects(readFile(join(markerDirectory, current.name)), {
      code: "ENOENT",
    });
  }
  const bubblewrapInvocations = (await readFile(fakeBubblewrap.logPath, "utf8"))
    .trim()
    .split("\n");
  assert.equal(bubblewrapInvocations.length, 3);
});

test("rejects unsupported fallback seccomp architectures", async (t) => {
  const fakeBubblewrap = await createFakeBubblewrap(t);
  const fixture = createFixture({
    architecture: "riscv64",
    env: {
      ...process.env,
      AGENT_RUNNER_FAKE_BWRAP_LOG: fakeBubblewrap.logPath,
      PATH: `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`,
    },
    nativeSandbox: "nested-denied",
  });
  const capabilities = await fixture.adapter.probe();
  assert.deepEqual(capabilities.policyReceipt.supportedAccess, []);
  assert.equal(capabilities.readOnly, false);
  assert.equal(capabilities.workspaceWrite, false);
  assert.equal(capabilities.localCommit, false);
  assert.equal(
    fixture.calls.filter(
      (call) => isIsolationProbe(call) && !isNativeSandboxProbe(call),
    ).length,
    0,
  );
});

test("fails closed when the restricted-host fallback cannot be proved", async (t) => {
  const fakeBubblewrap = await createFakeBubblewrap(t);
  const fixture = createFixture({
    env: {
      ...process.env,
      PATH: `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`,
    },
    nativeSandbox: "nested-denied",
    fallbackSandbox: false,
  });

  const capabilities = await fixture.adapter.probe();
  assert.deepEqual(capabilities.policyReceipt.supportedAccess, []);
  assert.equal(capabilities.readOnly, false);
  assert.equal(capabilities.workspaceWrite, false);
  assert.equal(capabilities.localCommit, false);
  await assert.rejects(fixture.adapter.run(request()), (error) => {
    assert.ok(hasCode("ERR_UNSUPPORTED_CLAUDE_CAPABILITY")(error));
    assert.doesNotMatch(error.message, /setgroups|CAP_SYS_ADMIN|host-secret/u);
    return true;
  });
  assert.equal(turnCalls(fixture).length, 0);
});

test("advertises restricted-host access modes only after their own proof", async (t) => {
  const fakeBubblewrap = await createFakeBubblewrap(t);
  const fixture = createFixture({
    env: {
      ...process.env,
      PATH: `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`,
    },
    nativeSandbox: "nested-denied",
    fallbackSandbox: ["read-only", "local-commit"],
  });

  const capabilities = await fixture.adapter.probe();
  assert.deepEqual(capabilities.policyReceipt.supportedAccess, [
    "read-only",
    "local-commit",
  ]);
  assert.equal(capabilities.readOnly, true);
  assert.equal(capabilities.workspaceWrite, false);
  assert.equal(capabilities.localCommit, true);
  await assert.rejects(
    fixture.adapter.run(request({ access: "workspace-write" })),
    hasCode("ERR_UNSUPPORTED_CLAUDE_CAPABILITY"),
  );
  assert.equal(turnCalls(fixture).length, 0);
});

test("does not clear resource ownership when allocation intent is rejected", async () => {
  const fixture = createFixture();
  const records = [];
  await assert.rejects(
    fixture.adapter.run(
      request({
        onResource: async (value) => {
          records.push(value?.phase ?? "cleaned");
          throw new Error("another resource is retained");
        },
      }),
    ),
    { code: "ERR_AGENT_ENVIRONMENT_PREPARATION" },
  );
  assert.deepEqual(records, ["allocating"]);
  assert.equal(turnCalls(fixture).length, 0);
});

test("preserves resource ownership when cleanup acknowledgement fails", async () => {
  let resource;
  const fixture = createFixture();
  const onResource = async (value) => {
    if (value === null) throw new Error("private journal diagnostic");
    resource = value;
  };
  await assert.rejects(
    fixture.adapter.run(request({ access: "workspace-write", onResource })),
    (error) => {
      assert.equal(error.code, "ERR_EXECUTION_RESOURCE_UNVERIFIABLE");
      assert.equal(error.failure.failureClass, "environment_cleanup");
      assert.equal(error.failure.retry, "transient");
      assert.equal(error.cause, undefined);
      return true;
    },
  );
  assert.equal(resource.phase, "allocated");
  await recoverClaudeStorage({
    resource,
    storageForbiddenPaths: [PROJECT_PATH],
    onResource: async (value) => {
      resource = value;
    },
  });
  assert.equal(resource, null);
});

test("forces foreground lifecycle controls across Claude policies and access modes", async () => {
  for (const nativeSandbox of [true, "nested-denied"]) {
    const env = {
      ...process.env,
      CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR: "0",
      CLAUDE_CODE_DISABLE_BACKGROUND_TASKS: "0",
    };
    const fixture = createFixture({ env, nativeSandbox });
    await fixture.adapter.probe();
    const probes = [...fixture.calls];
    assert.ok(probes.some(isIsolationProbe));
    for (const { options } of probes) {
      assert.equal(options.env.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS, "1");
      assert.equal(options.env.CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR, "1");
      assert.equal(options.timeout, 10_000);
    }
    for (const access of ["read-only", "workspace-write", "local-commit"]) {
      await fixture.adapter.run(
        request({
          access,
          ...(access === "local-commit"
            ? {
                authorizationId: "foreground-commit",
                commit: {
                  expectedHead: EXPECTED_HEAD,
                  message: "fix(test): retain foreground lifecycle",
                },
              }
            : {}),
        }),
      );
    }
    const turns = turnCalls(fixture);
    assert.equal(turns.length, 3);
    for (const { argumentsList, options } of turns) {
      const settings = JSON.parse(option(argumentsList, "--settings"));
      for (const name of [
        "CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR",
        "CLAUDE_CODE_DISABLE_BACKGROUND_TASKS",
      ]) {
        assert.equal(options.env[name], "1");
        assert.equal(settings.env[name], "1");
        assert.equal(env[name], "0");
      }
      assert.equal(options.timeout, undefined);
      assert.equal(option(argumentsList, "--add-dir"), PROJECT_PATH);
      assert.notEqual(options.cwd, PROJECT_PATH);
      assert.equal(settings.sandbox.enabled, true);
      assert.equal(settings.sandbox.allowUnsandboxedCommands, false);
      assert.equal(
        settings.sandbox.enableWeakerNestedSandbox,
        nativeSandbox !== true,
      );
    }
  }
});

test("runs autonomous read-only turns with isolated tools and an explicit model", async () => {
  const fixture = createFixture({
    env: {
      ...process.env,
      ANTHROPIC_API_KEY: "provider-token",
      CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR: "0",
      CLAUDE_CODE_SKIP_PROMPT_HISTORY: "1",
      CLAUDE_ENV_FILE: "/tmp/agent-env.sh",
      DISABLE_AUTO_COMPACT: "1",
      NODE_OPTIONS: "--require=/tmp/agent.cjs",
      OTEL_LOG_USER_PROMPTS: "1",
      EMAIL: "override@example.invalid",
      GIT_DIR: "/tmp/redirected.git",
    },
  });

  const response = await fixture.adapter.run(
    request({ model: "claude-test", schema: STRICT_SCHEMA }),
  );

  assert.deepEqual(response, {
    output: "done",
    structured: { ok: true },
    sessionId: FRESH_SESSION,
  });
  assert.ok(Object.isFrozen(response));
  assert.ok(Object.isFrozen(response.structured));
  const turn = turnCalls(fixture)[0];
  assert.equal(turn.file, "claude");
  assert.equal(turn.argumentsList[0], "-p");
  assert.equal(turn.options.input, "Inspect the repository.");
  assert.ok(!turn.argumentsList.includes("Inspect the repository."));
  assert.equal(option(turn.argumentsList, "--permission-mode"), "auto");
  assert.equal(option(turn.argumentsList, "--tools"), "Bash,Read,Glob,Grep");
  assert.equal(option(turn.argumentsList, "--model"), "claude-test");
  assert.equal(option(turn.argumentsList, "--prompt-suggestions"), "false");
  assert.deepEqual(
    JSON.parse(option(turn.argumentsList, "--json-schema")),
    STRICT_SCHEMA,
  );
  assert.equal(option(turn.argumentsList, "--autocompact"), undefined);
  for (const required of [
    "--no-chrome",
    "--safe-mode",
    "--strict-mcp-config",
  ]) {
    assert.ok(turn.argumentsList.includes(required));
  }
  assert.ok(!turn.argumentsList.includes("--dangerously-skip-permissions"));
  assert.ok(!turn.argumentsList.includes("--fallback-model"));
  const settings = JSON.parse(option(turn.argumentsList, "--settings"));
  assert.equal(settings.disableBypassPermissionsMode, "disable");
  assert.equal(settings.env.CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR, "1");
  assert.deepEqual(settings.fallbackModel, []);
  assert.deepEqual(settings.attribution, {
    commit: "",
    pr: "",
    sessionUrl: false,
  });
  assert.equal(settings.sandbox.enabled, true);
  assert.equal(settings.sandbox.bwrapPath, undefined);
  assert.equal(
    JSON.parse(option(turn.argumentsList, "--managed-settings")).sandbox
      .bwrapPath,
    turn.commandLauncherPath,
  );
  assert.equal(settings.sandbox.failIfUnavailable, true);
  assert.equal(settings.sandbox.autoAllowBashIfSandboxed, true);
  assert.equal(settings.sandbox.allowUnsandboxedCommands, false);
  assert.equal(settings.sandbox.enableWeakerNestedSandbox, false);
  assert.equal(settings.sandbox.filesystem.disabled, false);
  assert.deepEqual(
    settings.sandbox.credentials.envVars.find(
      ({ name }) => name === "ANTHROPIC_API_KEY",
    ),
    { mode: "deny", name: "ANTHROPIC_API_KEY" },
  );
  assert.deepEqual(settings.permissions.deny, [
    ...COMMON_DENY_POLICY,
    ...PROJECT_EDIT_DENIALS,
  ]);
  assert.ok(
    settings.permissions.deny.every((entry) => !entry.startsWith("Bash(")),
  );
  assert.deepEqual(settings.sandbox.network.deniedDomains, ["*"]);
  assert.equal(settings.sandbox.network.strictAllowlist, true);
  assert.ok(settings.sandbox.filesystem.denyWrite.includes(PROJECT_PATH));
  assert.ok(
    settings.sandbox.filesystem.denyWrite.includes(`${PROJECT_PATH}/.git`),
  );
  assert.equal(turn.options.env.ANTHROPIC_API_KEY, "provider-token");
  assert.equal(turn.options.env.CLAUDE_CODE_SKIP_PROMPT_HISTORY, undefined);
  assert.equal(turn.options.env.DISABLE_AUTO_COMPACT, undefined);
  assert.equal(turn.options.env.CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS, "1");
  assert.equal(turn.options.env.CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR, "1");
  assert.equal(turn.options.env.CLAUDE_CODE_AUTO_CONNECT_IDE, "false");
  assert.equal(turn.options.env.CLAUDE_CODE_SUBPROCESS_ENV_SCRUB, "0");
  assert.equal(turn.options.env.CLAUDE_ENV_FILE, undefined);
  assert.equal(turn.options.env.EMAIL, undefined);
  assert.equal(turn.options.env.GIT_DIR, undefined);
  assert.equal(turn.options.env.NODE_OPTIONS, undefined);
  assert.equal(turn.options.env.OTEL_LOG_USER_PROMPTS, undefined);
});

test("applies isolated profile and context selections to Claude", async () => {
  const fixture = createFixture({
    env: {
      ...process.env,
      CLAUDE_CONFIG_DIR: "/profiles/current",
    },
  });
  const execution = {
    profile: "/profiles/work",
    model: "claude-test",
    contextSize: "200000",
  };

  const capabilities = await fixture.adapter.probe(execution);
  await fixture.adapter.run(request(execution));

  assert.strictEqual(await fixture.adapter.probe(execution), capabilities);
  const claudeCalls = fixture.calls.filter(({ file }) => file === "claude");
  assert.equal(claudeCalls.length, 4);
  for (const call of claudeCalls.slice(0, 2)) {
    assert.equal(call.options.env.CLAUDE_CONFIG_DIR, "/profiles/current");
  }
  const turn = turnCalls(fixture)[0];
  assert.equal(turn.options.env.CLAUDE_CONFIG_DIR, "/profiles/work");
  assert.equal(option(turn.argumentsList, "--model"), "claude-test");
  assert.equal(option(turn.argumentsList, "--autocompact"), "200000");
});

test("omits current Claude execution overrides", async () => {
  const fixture = createFixture({
    env: {
      ...process.env,
      CLAUDE_CONFIG_DIR: "/profiles/process-default",
    },
  });

  await fixture.adapter.run(
    request({
      profile: "current",
      model: "current",
      contextSize: "current",
      effort: "current",
    }),
  );

  const turn = turnCalls(fixture)[0];
  assert.equal(option(turn.argumentsList, "--model"), undefined);
  assert.equal(option(turn.argumentsList, "--autocompact"), undefined);
  assert.equal(option(turn.argumentsList, "--effort"), undefined);
  assert.equal(turn.options.env.CLAUDE_CONFIG_DIR, "/profiles/process-default");
});

test("rejects invalid Claude profiles and context sizes", async () => {
  const fixture = createFixture();

  for (const execution of [
    { profile: "relative-profile" },
    { profile: "/" },
    { profile: "/profiles/../work" },
    { contextSize: "99999" },
    { contextSize: "1000001" },
    { contextSize: "0200000" },
    { contextSize: "200k" },
    { model: "--model" },
  ]) {
    assert.throws(
      () => fixture.adapter.probe(execution),
      hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
    );
    await assert.rejects(
      fixture.adapter.run(request(execution)),
      hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
    );
  }
  assert.throws(
    () =>
      fixture.adapter.probe({
        env: { CLAUDE_CONFIG_DIR: "/profiles/work" },
      }),
    hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
  );
  assert.equal(fixture.calls.length, 0);
});

test("authorizes workspace-write Bash only through the enforced sandbox", async () => {
  const fixture = createFixture();

  await fixture.adapter.run(request({ access: "workspace-write" }));

  const turn = turnCalls(fixture)[0];
  assert.equal(option(turn.argumentsList, "--permission-mode"), "auto");
  assert.equal(
    option(turn.argumentsList, "--tools"),
    "Bash,Read,Edit,Write,Glob,Grep",
  );
  assert.ok(
    turn.argumentsList.every(
      (argument) =>
        !argument.startsWith("--") || !argument.includes("dangerously"),
    ),
  );
  const settings = JSON.parse(option(turn.argumentsList, "--settings"));
  assert.equal(settings.disableBypassPermissionsMode, "disable");
  assert.deepEqual(settings.autoMode, { classifyAllShell: true });
  assert.equal(settings.sandbox.autoAllowBashIfSandboxed, true);
  assert.equal(settings.sandbox.allowUnsandboxedCommands, false);
  assert.equal(settings.sandbox.failIfUnavailable, true);
  assert.deepEqual(settings.sandbox.excludedCommands, []);
  assert.deepEqual(settings.sandbox.network.deniedDomains, ["*"]);
  assert.equal(settings.sandbox.network.strictAllowlist, true);
  assert.ok(settings.sandbox.filesystem.denyWrite.includes(PROJECT_PATH));
  assert.ok(
    settings.sandbox.filesystem.denyWrite.includes(`${PROJECT_PATH}/.git`),
  );
  assert.equal(
    JSON.parse(option(turn.argumentsList, "--managed-settings")).sandbox
      .bwrapPath,
    turn.commandLauncherPath,
  );
  // Root-relative rules would bind the native startup directory instead.
  assert.deepEqual(settings.permissions.deny, [
    ...COMMON_DENY_POLICY,
    ...PROJECT_EDIT_DENIALS,
  ]);
});

test("keeps Git-subcommand denials for directory workspace-write turns", async (t) => {
  const directory = await directoryWorkspace(t);
  const fixture = createFixture();

  await fixture.adapter.run(
    request({
      cwd: directory.cwd,
      access: "workspace-write",
      workspacePolicy: directory.workspacePolicy,
    }),
  );

  const turn = turnCalls(fixture)[0];
  const settings = JSON.parse(option(turn.argumentsList, "--settings"));
  const protectedPaths = settings.sandbox.filesystem.denyWrite.filter(
    (path) => path !== directory.cwd && path !== turn.options.cwd,
  );
  assert.ok(protectedPaths.includes(directory.input));
  assert.deepEqual(settings.permissions.deny, [
    ...DIRECTORY_DENY_POLICY,
    ...protectedPaths.flatMap((path) => [
      `Edit(/${path})`,
      `Edit(/${path}/**)`,
    ]),
  ]);
});

test("rejects a protected Git path that would broaden its file-tool rule", async (t) => {
  const root = await realpath(
    await mkdtemp(join(tmpdir(), "agent-runner-claude-rule-")),
  );
  t.after(() => rm(root, { force: true, recursive: true }));
  const common = join(root, "common(1)");
  await mkdir(common);
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "git" && call.argumentsList.includes("rev-parse"))
        return { stdout: `${PROJECT_PATH}/.git\n${common}\n`, stderr: "" };
    },
  });

  await assert.rejects(
    fixture.adapter.run(request({ access: "workspace-write" })),
    hasDiagnostic("ERR_CLAUDE_ISOLATION", "isolation_workspace_policy"),
  );
  assert.equal(turnCalls(fixture).length, 0);
});

test("passes option-like prompts through stdin", async () => {
  const fixture = createFixture();

  await fixture.adapter.run(request({ prompt: "--inspect-the-repository" }));

  const turn = turnCalls(fixture)[0];
  assert.equal(turn.options.input, "--inspect-the-repository");
  assert.ok(!turn.argumentsList.includes("--inspect-the-repository"));
});

test("validates requests, strict schemas, and structured results", async () => {
  const fixture = createFixture();
  await assert.rejects(
    fixture.adapter.run(request({ extra: true })),
    hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
  );
  await assert.rejects(
    fixture.adapter.run(request({ cwd: parse(PROJECT_PATH).root })),
    hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
  );
  await assert.rejects(
    fixture.adapter.run(
      request({ session: { id: "--continue", mode: "continue" } }),
    ),
    hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
  );
  await assert.rejects(
    fixture.adapter.run(request({ model: "--model" })),
    hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
  );
  await assert.rejects(
    fixture.adapter.run(
      request({
        schema: {
          type: "object",
          properties: {
            value: { type: "string", description: "x".repeat(128 * 1024) },
          },
          required: ["value"],
          additionalProperties: false,
        },
      }),
    ),
    hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
  );
  await assert.rejects(
    fixture.adapter.run(
      request({
        schema: {
          type: "object",
          properties: { ok: { type: "boolean" } },
          required: [],
        },
      }),
    ),
    hasCode("ERR_INVALID_CLAUDE_SCHEMA"),
  );
  const invalidOutput = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        return {
          stdout: JSON.stringify(result({ structured: [true] })),
          stderr: "",
        };
      }
      return undefined;
    },
  });
  await assert.rejects(
    invalidOutput.adapter.run(request({ schema: STRICT_SCHEMA })),
    hasFailureClass(
      "ERR_CLAUDE_STRUCTURED_OUTPUT",
      STRUCTURED_OUTPUT_FAILURE_CLASS,
    ),
  );

  for (const payload of [
    result({ subtype: "error_during_execution" }),
    result({ permission_denials: "invalid" }),
    result({ sessionId: "invalid-session" }),
  ]) {
    const invalidProtocol = createFixture({
      handle({ call }) {
        if (call.file === "claude" && call.argumentsList.includes("-p")) {
          return { stdout: JSON.stringify(payload), stderr: "" };
        }
        return undefined;
      },
    });
    await assert.rejects(
      invalidProtocol.adapter.run(request()),
      hasCode("ERR_CLAUDE_TURN_FAILED"),
    );
  }

  const nullableOutput = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        return {
          stdout: JSON.stringify(
            result({
              output: null,
              permission_denials: null,
              structured: { ok: true },
            }),
          ),
          stderr: "",
        };
      }
      return undefined;
    },
  });
  assert.equal(
    (await nullableOutput.adapter.run(request({ schema: STRICT_SCHEMA })))
      .output,
    '{"ok":true}',
  );
});

test("classifies Claude permission denials only by facts established at the guard", async (t) => {
  const unknownBash = {
    tool_name: "Bash",
    tool_input: {
      command: "touch generated.txt",
      description: "PRIVATE_DENIAL",
    },
  };
  const safeBash = {
    tool_name: "Bash",
    tool_input: { command: "git status --short" },
  };
  const unexposed = {
    tool_name: "WebFetch",
    tool_input: { url: "https://private-denial.invalid" },
  };
  const exposed = {
    tool_name: "Edit",
    tool_input: { file_path: "generated.txt" },
  };
  const bash = (command) => ({ tool_name: "Bash", tool_input: { command } });
  const headCheck = bash("git diff --check HEAD");
  const nearMatches = [
    "git status\n--short",
    "git diff --check HEAD~1",
    "git diff --check HEAD -- docs",
    "git diff --check HEAD --output=out.txt",
    "git diff --check 'HEAD'",
    "git diff --check  HEAD",
    "git diff --check\tHEAD",
    "git diff --check HEAD ",
    "git diff --check HEAD; true",
    "git diff --check HEAD && true",
    "git diff --check HEAD\ntrue",
  ];
  const requiredCommand = "npm run synthetic-docs-check";
  const requiredCheck = bash(requiredCommand);
  const inventory = [requiredCommand, "git status --short"];
  const requiredNearMatches = [
    "npm run  synthetic-docs-check",
    " npm run synthetic-docs-check",
    "npm run synthetic-docs-check ",
    "npm run 'synthetic-docs-check'",
    "env npm run synthetic-docs-check",
    "npm run synthetic-docs-check && true",
    "npm run synthetic-docs-check\ntrue",
  ];
  for (const [name, denials, diagnosticClass, access, requiredChecks] of [
    ["HEAD-relative content check", [headCheck], "permission_capability"],
    ...nearMatches.map((command) => [
      `near match ${JSON.stringify(command)}`,
      [bash(command)],
      "permission_bash_unclassified",
    ]),
    [
      "HEAD-relative content check and unknown Bash",
      [headCheck, unknownBash],
      "permission_bash_unclassified",
    ],
    ["ordinary write", [unknownBash], "permission_bash_unclassified"],
    ["unexposed tool", [unexposed], "permission_tool_unexposed"],
    [
      "safe inspection and unknown Bash",
      [safeBash, unknownBash],
      "permission_bash_unclassified",
    ],
    [
      "unknown Bash then unexposed tool",
      [unknownBash, unexposed],
      "permission_tool_unexposed",
    ],
    [
      "unexposed tool then unknown Bash",
      [unexposed, unknownBash],
      "permission_tool_unexposed",
    ],
    [
      "exposed tool and malformed entry",
      [exposed, "PRIVATE_DENIAL"],
      "permission_unclassified",
    ],
    [
      "exposed tool and missing command",
      [exposed, { tool_name: "Bash", tool_input: { note: "PRIVATE_DENIAL" } }],
      "permission_unclassified",
    ],
    [
      "local-commit readiness",
      [unknownBash],
      "permission_bash_unclassified",
      "local-commit",
    ],
    [
      "exact required check",
      [requiredCheck],
      "permission_bash_required_check",
      undefined,
      inventory,
    ],
    [
      "required check without inventory",
      [requiredCheck],
      "permission_bash_unclassified",
    ],
    ...requiredNearMatches.map((command) => [
      `required-check near match ${JSON.stringify(command)}`,
      [bash(command)],
      "permission_bash_unclassified",
      undefined,
      inventory,
    ]),
    [
      "required check then unknown Bash",
      [requiredCheck, unknownBash],
      "permission_bash_unclassified",
      undefined,
      inventory,
    ],
    [
      "unknown Bash then required check",
      [unknownBash, requiredCheck],
      "permission_bash_unclassified",
      undefined,
      inventory,
    ],
    [
      "required check and unexposed tool",
      [requiredCheck, unexposed],
      "permission_tool_unexposed",
      undefined,
      inventory,
    ],
    [
      "required check and malformed entry",
      [requiredCheck, "PRIVATE_DENIAL"],
      "permission_unclassified",
      undefined,
      inventory,
    ],
    [
      "required check and safe inspection",
      [safeBash, requiredCheck],
      "permission_bash_required_check",
      undefined,
      inventory,
    ],
    [
      "inventory-equal safe inspection",
      [safeBash],
      "permission_capability",
      undefined,
      inventory,
    ],
    [
      "local-commit readiness with required check",
      [requiredCheck],
      "permission_bash_required_check",
      "local-commit",
      inventory,
    ],
  ])
    for (const failed of [false, true])
      await t.test(`${name} (${failed ? "failed" : "completed"})`, async () => {
        let commitExecutions = 0;
        const payload = result({ error: failed, permission_denials: denials });
        const fixture = createFixture({
          handle({ call }) {
            if (call.file !== "claude" || !call.argumentsList.includes("-p"))
              return;
            if (failed) throw processFailure(payload);
            return { stdout: JSON.stringify(payload), stderr: "" };
          },
        });
        const commit = access === "local-commit";
        await assert.rejects(
          fixture.adapter.run(
            request({
              access: access ?? "workspace-write",
              ...(requiredChecks === undefined
                ? {}
                : { requiredCheckCommands: requiredChecks }),
              ...(commit
                ? {
                    authorizationId: "authorization-1",
                    commit: {
                      expectedHead: EXPECTED_HEAD,
                      message: "feat(test): create commit",
                    },
                    onCommitExecution() {
                      commitExecutions += 1;
                    },
                  }
                : {}),
            }),
          ),
          (error) => {
            assert.ok(
              hasDiagnostic(
                "ERR_CLAUDE_PERMISSION_DENIED",
                diagnosticClass,
              )(error),
            );
            const recoverable = diagnosticClass === "permission_capability";
            assert.equal(error.recoverable, recoverable);
            assert.deepEqual(error.failure, {
              failureClass: diagnosticClass,
              checkpoint: commit ? "commit" : "turn",
              outcome: "rejected",
              effect: commit ? "none" : "possible",
              retry: recoverable ? "transient" : "terminal",
              ...(commit ? { commitExecutor: "not_started" } : {}),
            });
            const normalized = normalizeAdapterFailure("claude", error);
            assert.equal(normalized.diagnosticClass, diagnosticClass);
            assert.equal(normalized.recoverable, recoverable);
            assert.doesNotMatch(
              `${error.message}${JSON.stringify(normalized)}`,
              /touch|generated|PRIVATE_DENIAL|private-denial|WebFetch|\bgit\b|out\.txt|npm|synthetic/u,
            );
            return true;
          },
        );
        assert.doesNotMatch(
          JSON.stringify(fixture.calls),
          /synthetic-docs-check/u,
        );
        assert.equal(turnCalls(fixture).length, 1);
        assert.equal(commitExecutions, 0);
        assert.ok(fixture.calls.every((call) => call.file !== "touch"));
      });
});

test("accepts a bounded required-check inventory unchanged", async () => {
  const inventory = Array.from(
    { length: 512 },
    (_, index) => `${String(index).padStart(3, "0")}${"x".repeat(3_997)}`,
  );
  const fixture = createFixture({
    handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      const denial = {
        tool_name: "Bash",
        tool_input: { command: inventory.at(-1) },
      };
      return {
        stdout: JSON.stringify(result({ permission_denials: [denial] })),
        stderr: "",
      };
    },
  });
  for (const requiredCheckCommands of [
    [...inventory, "extra"],
    "npm test",
    [""],
    ["a\0b"],
    ["x".repeat(4_001)],
    [1],
    [, "npm test"],
  ])
    await assert.rejects(
      fixture.adapter.run(request({ requiredCheckCommands })),
      hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
    );
  assert.equal(turnCalls(fixture).length, 0);
  await assert.rejects(
    fixture.adapter.run(request({ requiredCheckCommands: inventory })),
    hasDiagnostic(
      "ERR_CLAUDE_PERMISSION_DENIED",
      "permission_bash_required_check",
    ),
  );
  assert.equal(turnCalls(fixture).length, 1);
});

test("classifies Claude permission denials by uniquely matched native reasons", async (t) => {
  const bash = (command, id) => ({
    tool_name: "Bash",
    tool_use_id: id,
    tool_input: { command },
  });
  const unknown = bash("touch generated.txt", "call-1");
  const other = bash("touch other.txt", "call-2");
  const requiredCommand = "npm run synthetic-docs-check";
  const required = bash(requiredCommand, "call-3");
  const reason = (fields = {}) => ({
    type: "system",
    subtype: "permission_denied",
    session_id: FRESH_SESSION,
    tool_name: "Bash",
    tool_use_id: "call-1",
    decision_reason_type: "classifier",
    decision_reason_code: "memory_paused",
    decision_reason: "PRIVATE_REASON",
    message: "PRIVATE_MESSAGE",
    uuid: "private-uuid",
    ...fields,
  });
  const init = (sessionId = FRESH_SESSION) => ({
    type: "system",
    subtype: "init",
    session_id: sessionId,
  });
  const fallback = "permission_bash_unclassified";
  for (const [name, records, denials, diagnosticClass, options = {}] of [
    ...CLAUDE_REASON_CODES.map((code) => [
      `matched ${code}`,
      [reason({ decision_reason_code: code })],
      [unknown],
      `permission_reason_${code}`,
    ]),
    ["missing event", [], [unknown], fallback],
    ["mismatched id", [reason({ tool_use_id: "call-9" })], [unknown], fallback],
    ["mismatched tool", [reason({ tool_name: "Read" })], [unknown], fallback],
    [
      "another session",
      [reason({ session_id: CHILD_SESSION })],
      [unknown],
      fallback,
    ],
    ["after result", [], [unknown], fallback, { after: [reason()] }],
    ["subagent event", [reason({ agent_id: "agent-1" })], [unknown], fallback],
    ["duplicate event", [reason(), reason()], [unknown], fallback],
    [
      "conflicting events",
      [reason(), reason({ decision_reason_code: "outside_reads_blocked" })],
      [unknown],
      fallback,
    ],
    [
      "absent code",
      [reason({ decision_reason_code: undefined })],
      [unknown],
      fallback,
    ],
    [
      "unrecognized code",
      [reason({ decision_reason_code: "synthetic_code" })],
      [unknown],
      fallback,
    ],
    [
      "non-string code",
      [reason({ decision_reason_code: 1 })],
      [unknown],
      fallback,
    ],
    [
      "mixed codes",
      [
        reason(),
        reason({
          tool_use_id: "call-2",
          decision_reason_code: "outside_reads_blocked",
        }),
      ],
      [unknown, other],
      fallback,
    ],
    [
      "uniform codes",
      [reason(), reason({ tool_use_id: "call-2" })],
      [unknown, other],
      "permission_reason_memory_paused",
    ],
    [
      "overflow",
      [
        reason(),
        ...Array.from({ length: 16_384 }, (_, index) =>
          reason({ tool_use_id: `overflow-${index}` }),
        ),
      ],
      [unknown],
      fallback,
    ],
    [
      "later result-session mismatch",
      [reason()],
      [unknown],
      fallback,
      { resultSession: CHILD_SESSION },
    ],
    [
      "conflicting initialization",
      [reason(), init(CHILD_SESSION)],
      [unknown],
      fallback,
    ],
    ["protocol corruption", [reason(), "bad-json"], [unknown], fallback],
    [
      "mismatched continuation",
      [reason()],
      [unknown],
      fallback,
      { session: { id: SOURCE_SESSION, mode: "continue" } },
    ],
    [
      "mismatched fork lineage",
      [reason()],
      [unknown],
      fallback,
      { session: { id: FRESH_SESSION, mode: "fork" } },
    ],
    [
      "shared id, first command matched",
      [reason()],
      [unknown, bash("touch other.txt", "call-1")],
      fallback,
    ],
    [
      "shared id, second command matched",
      [reason()],
      [bash("touch other.txt", "call-1"), unknown],
      fallback,
    ],
    [
      "id shared with another tool",
      [reason()],
      [unknown, { tool_name: "Edit", tool_use_id: "call-1", tool_input: {} }],
      fallback,
    ],
    [
      "missing id",
      [reason()],
      [unknown, { tool_name: "Edit", tool_input: {} }],
      fallback,
    ],
    [
      "invalid id",
      [reason()],
      [unknown, { tool_name: "Edit", tool_use_id: "", tool_input: {} }],
      fallback,
    ],
    [
      "unexposed tool",
      [reason()],
      [
        unknown,
        { tool_name: "WebFetch", tool_use_id: "call-2", tool_input: {} },
      ],
      "permission_tool_unexposed",
    ],
    [
      "malformed entry",
      [reason()],
      [unknown, { tool_use_id: "call-2" }],
      "permission_unclassified",
    ],
    [
      "required check with the same reason",
      [reason(), reason({ tool_use_id: "call-3" })],
      [unknown, required],
      "permission_reason_memory_paused",
      { requiredCheckCommands: [requiredCommand] },
    ],
    [
      "required check without a reason",
      [reason({ tool_use_id: "call-3", decision_reason_code: undefined })],
      [required],
      "permission_bash_required_check",
      { requiredCheckCommands: [requiredCommand] },
    ],
    [
      "safe inspection beside a reason",
      [reason()],
      [bash("git status --short", "call-2"), unknown],
      "permission_reason_memory_paused",
    ],
  ])
    for (const failed of [false, true])
      await t.test(`${name} (${failed ? "failed" : "completed"})`, async () => {
        const events = [];
        const payload = result({
          error: failed,
          permission_denials: denials,
          ...(options.resultSession === undefined
            ? {}
            : { sessionId: options.resultSession }),
        });
        const stdout = [init(), ...records, payload, ...(options.after ?? [])]
          .map((record) =>
            typeof record === "string" ? record : JSON.stringify(record),
          )
          .join("\n");
        const fixture = createFixture({
          handle({ call }) {
            if (call.file !== "claude" || !call.argumentsList.includes("-p"))
              return;
            if (failed)
              throw Object.assign(new Error("process failed"), {
                stdout,
                stderr: "",
              });
            return { stdout, stderr: "" };
          },
        });
        await assert.rejects(
          fixture.adapter.run(
            request({
              access: "workspace-write",
              onProgress: (event) => events.push(event),
              onObservation: (event) => events.push(event),
              ...(options.session === undefined
                ? {}
                : { session: options.session }),
              ...(options.requiredCheckCommands === undefined
                ? {}
                : { requiredCheckCommands: options.requiredCheckCommands }),
            }),
          ),
          (error) => {
            assert.ok(
              hasDiagnostic(
                "ERR_CLAUDE_PERMISSION_DENIED",
                diagnosticClass,
              )(error),
            );
            assert.equal(error.recoverable, false);
            assert.deepEqual(error.failure, {
              failureClass: diagnosticClass,
              checkpoint: "turn",
              outcome: "rejected",
              effect: "possible",
              retry: "terminal",
            });
            const normalized = normalizeAdapterFailure("claude", error);
            assert.equal(normalized.diagnosticClass, diagnosticClass);
            assert.equal(normalized.recoverable, false);
            assert.doesNotMatch(
              `${error.message}${JSON.stringify(normalized)}${JSON.stringify(events)}`,
              /PRIVATE_|private-uuid|touch|generated|synthetic|call-|agent-1/u,
            );
            return true;
          },
        );
        assert.equal(turnCalls(fixture).length, 1);
      });
});

test("binds a cached Claude permission reason only to the finished stream", () => {
  const stream = createClaudeStream(
    undefined,
    () => new Error("protocol"),
    undefined,
    undefined,
  );
  stream.write(
    [
      { type: "system", subtype: "init", session_id: FRESH_SESSION },
      {
        type: "system",
        subtype: "permission_denied",
        session_id: FRESH_SESSION,
        tool_name: "Bash",
        tool_use_id: "call-1",
        decision_reason_code: "memory_paused",
      },
      result({ permission_denials: [] }),
    ]
      .map((record) => `${JSON.stringify(record)}\n`)
      .join(""),
  );
  assert.ok(Object.isFrozen(stream));
  assert.equal(
    stream.permissionReason(FRESH_SESSION, "call-1", "Bash"),
    undefined,
  );
  stream.finish();
  assert.equal(
    stream.permissionReason(FRESH_SESSION, "call-1", "Bash"),
    "memory_paused",
  );
  for (const [sessionId, id, tool] of [
    [CHILD_SESSION, "call-1", "Bash"],
    [FRESH_SESSION, "call-2", "Bash"],
    [FRESH_SESSION, "call-1", "Read"],
    [FRESH_SESSION, "call-1", undefined],
  ])
    assert.equal(stream.permissionReason(sessionId, id, tool), undefined);
});

test("rejects permission fallback and explicit model rerouting", async (t) => {
  const denied = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        return {
          stdout: JSON.stringify(
            result({
              permission_denials: [
                {
                  tool_input: { file_path: "source.js" },
                  tool_name: "Edit",
                },
              ],
            }),
          ),
          stderr: "",
        };
      }
      return undefined;
    },
  });
  await assert.rejects(
    denied.adapter.run(request({ access: "workspace-write" })),
    (error) =>
      hasDiagnostic(
        "ERR_CLAUDE_PERMISSION_DENIED",
        "permission_capability",
      )(error) && error.recoverable === true,
  );

  const safeInspection = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        return {
          stdout: JSON.stringify(
            result({
              permission_denials: [
                {
                  tool_input: { command: "git status --short" },
                  tool_name: "Bash",
                },
              ],
            }),
          ),
          stderr: "",
        };
      }
      return undefined;
    },
  });
  await assert.rejects(
    safeInspection.adapter.run(request()),
    (error) =>
      hasDiagnostic(
        "ERR_CLAUDE_PERMISSION_DENIED",
        "permission_capability",
      )(error) && error.recoverable === true,
  );

  for (const forbiddenCommand of [
    "git branch release",
    "git clean -fd",
    "git tag release",
    "git add source.js",
    "git restore source.js",
    "command git commit -m provider-secret-value",
    "env git push origin HEAD",
    "sh -c 'git remote set-url origin forbidden'",
    "/usr/bin/git -C . tag release",
    "curl https://provider-secret-value.invalid",
  ]) {
    await t.test(`fails closed for ${forbiddenCommand}`, async () => {
      const forbidden = createFixture({
        handle({ call }) {
          if (call.file === "claude" && call.argumentsList.includes("-p")) {
            return {
              stdout: JSON.stringify(
                result({
                  permission_denials: [
                    {
                      tool_input: { command: forbiddenCommand },
                      tool_name: "Bash",
                    },
                  ],
                }),
              ),
              stderr: "",
            };
          }
          return undefined;
        },
      });
      await assert.rejects(forbidden.adapter.run(request()), (error) => {
        assert.ok(
          hasDiagnostic(
            "ERR_CLAUDE_PERMISSION_DENIED",
            "permission_bash_unclassified",
          )(error),
        );
        assert.equal(error.recoverable, false);
        assert.doesNotMatch(error.message, /provider-secret-value/u);
        assert.equal(error.cause, undefined);
        return true;
      });
    });
  }

  const rerouted = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        return {
          stdout: JSON.stringify(
            result({ modelUsage: { "claude-other": {} } }),
          ),
          stderr: "",
        };
      }
      return undefined;
    },
  });
  await assert.rejects(
    rerouted.adapter.run(request({ model: "claude-exact" })),
    hasCode("ERR_CLAUDE_MODEL_REROUTED"),
  );

  const fallback = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        return {
          stdout: JSON.stringify(
            result({
              modelUsage: {
                "claude-exact": {},
                "claude-fallback": {},
              },
            }),
          ),
          stderr: "",
        };
      }
      return undefined;
    },
  });
  await assert.rejects(
    fallback.adapter.run(request({ model: "claude-exact" })),
    hasCode("ERR_CLAUDE_MODEL_REROUTED"),
  );

  const unavailableAuto = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        throw processFailure(
          result({ error: true, output: "Auto mode is unavailable." }),
        );
      }
      return undefined;
    },
  });
  await assert.rejects(
    unavailableAuto.adapter.run(request({ access: "workspace-write" })),
    (error) =>
      hasDiagnostic(
        "ERR_UNSUPPORTED_CLAUDE_CAPABILITY",
        "capability_unavailable",
      )(error) && error.recoverable === true,
  );
  assert.equal(turnCalls(unavailableAuto).length, 1);

  const manualFallback = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        return {
          stdout: JSON.stringify(result()),
          stderr: "Permission mode forced to default.",
        };
      }
      return undefined;
    },
  });
  await assert.rejects(
    manualFallback.adapter.run(request({ access: "workspace-write" })),
    (error) =>
      hasDiagnostic(
        "ERR_UNSUPPORTED_CLAUDE_CAPABILITY",
        "capability_unavailable",
      )(error) && error.recoverable === true,
  );
});

test("classifies explicit usage limits without retrying the rejected turn", async (t) => {
  for (const [message, exitsSuccessfully] of [
    ["Rate limit exceeded.", true],
    ["Your organization quota has been exhausted.", false],
    ["You have exceeded your quota.", false],
    ["Insufficient credits to complete this request.", false],
    ["Credits exhausted.", false],
    ["Monthly spend limit reached.", false],
    ["You've hit your limit · resets 3pm", false],
  ]) {
    await t.test(message, async () => {
      const fixture = createFixture({
        handle({ call }) {
          if (call.file === "claude" && call.argumentsList.includes("-p")) {
            const payload = result({
              error: true,
              output: message,
              sessionId: SOURCE_SESSION,
            });
            if (exitsSuccessfully) {
              return { stdout: JSON.stringify(payload), stderr: "" };
            }
            throw processFailure(payload);
          }
          return undefined;
        },
      });

      await assert.rejects(
        fixture.adapter.run(
          request({
            prompt: "Continue from the current session.",
            recoveryPrompt: "Inspect the complete durable request.",
            session: { id: SOURCE_SESSION, mode: "continue" },
          }),
        ),
        (error) =>
          hasCode("ERR_CLAUDE_USAGE_LIMIT")(error) &&
          error.recoverable === true &&
          error.ambiguous === false,
      );
      assert.equal(turnCalls(fixture).length, 1);
    });
  }
});

test("normalizes Claude availability while preserving rejection precedence and commit proof", async () => {
  let payload;
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        return { stdout: JSON.stringify(payload), stderr: "" };
      }
    },
  });
  for (const [message, fields, expected, expectedCode] of [
    ...[
      "network is offline",
      "EAI_AGAIN",
      "ENOTFOUND",
      "connection refused",
      "ECONNRESET",
      "request timed out",
    ].map((text) => [text, {}, "transport_unavailable"]),
    ["overloaded_error", {}, "temporarily_overloaded"],
    ["model is busy", {}, "model_busy"],
    ...[
      [408, "transport_unavailable"],
      [425, "server_unavailable"],
      [500, "server_unavailable"],
      [502, "server_unavailable"],
      [503, "server_unavailable"],
      [504, "transport_unavailable"],
      [529, "temporarily_overloaded"],
    ].map(([api_error_status, reason]) => [
      "native error",
      { api_error_status },
      reason,
    ]),
    ...[400, 401, 403, 429, 501, "503"].map((api_error_status) => [
      "ECONNRESET",
      { api_error_status },
      undefined,
    ]),
    ...[
      [503, "ERR_CLAUDE_USAGE_LIMIT"],
      [401, "ERR_CLAUDE_AUTHENTICATION_UNAVAILABLE"],
      [403, "ERR_CLAUDE_AUTHENTICATION_UNAVAILABLE"],
      [400, "ERR_CLAUDE_REQUEST_REJECTED"],
    ].map(([api_error_status, code]) => [
      "ENOTFOUND",
      { api_error_status, terminal_reason: "budget_exhausted" },
      undefined,
      code,
    ]),
    [
      "ENOTFOUND",
      {
        subtype: "error_max_structured_output_retries",
        terminal_reason: "budget_exhausted",
      },
      undefined,
      "ERR_CLAUDE_STRUCTURED_OUTPUT",
    ],
    ["ENOTFOUND", { terminal_reason: "api_error" }, undefined],
    ["model is busy; quota exhausted", {}, undefined],
    ["permission denied; connection reset", {}, undefined],
    ["refresh token expired; ECONNRESET", {}, undefined],
    ["refresh token expired", { api_error_status: 503 }, undefined],
    ...["not authenticated", "please log in"].map((message) => [
      `${message}; ECONNRESET`,
      { api_error_status: 503 },
      undefined,
    ]),
    ["rate_limit_error; ECONNRESET", { api_error_status: 503 }, undefined],
    ["ENOTFOUND" + "x".repeat(4_096), {}, undefined],
    ["unclassified failure", {}, undefined],
    [
      "model is busy",
      {
        permission_denials: [
          { tool_name: "Agent", tool_input: "DO_NOT_RETAIN" },
        ],
      },
      undefined,
    ],
  ]) {
    payload = result({
      error: true,
      output: `${message}: DO_NOT_RETAIN`,
      ...fields,
    });
    await assert.rejects(
      fixture.adapter.run(
        request({
          access: "local-commit",
          authorizationId: "availability-authorization",
          commit: {
            expectedHead: EXPECTED_HEAD,
            message: "fix(test): preserve readiness",
          },
        }),
      ),
      (error) => {
        const normalized = normalizeAdapterFailure("claude", error);
        assert.equal(normalized.failure.availabilityReason, expected, message);
        if (expectedCode !== undefined)
          assert.equal(normalized.code, expectedCode);
        assert.equal(normalized.effectStarted, false);
        assert.equal(normalized.failure.commitExecutor, "not_started");
        if (expected !== undefined) assert.equal(normalized.recoverable, true);
        assert.doesNotMatch(JSON.stringify(error), /DO_NOT_RETAIN/u);
        assert.doesNotMatch(JSON.stringify(normalized), /DO_NOT_RETAIN/u);
        return true;
      },
    );
  }
  assert.equal(
    fixture.calls.filter(
      ({ file, argumentsList }) =>
        file === "bwrap" && argumentsList.includes("git"),
    ).length,
    0,
  );
});

test("Claude availability diagnostics cannot hide interrupted effects", async () => {
  let payload;
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        throw Object.assign(
          processFailure(payload, "ECONNRESET DO_NOT_RETAIN"),
          { signal: "SIGKILL" },
        );
      }
    },
  });
  for (payload of [undefined, result({ error: true, output: "ECONNRESET" })]) {
    await assert.rejects(
      fixture.adapter.run(request({ access: "workspace-write" })),
      (error) => {
        const normalized = normalizeAdapterFailure("claude", error);
        assert.equal(normalized.ambiguous, true);
        assert.equal(normalized.recoverable, false);
        assert.equal(normalized.failure.availabilityReason, undefined);
        assert.doesNotMatch(JSON.stringify(normalized), /DO_NOT_RETAIN/u);
        return true;
      },
    );
  }
});

test("prefers structured Claude failure fields over native text", async (t) => {
  for (const { code, diagnosticClass, payload, recoverable } of [
    {
      code: "ERR_CLAUDE_USAGE_LIMIT",
      diagnosticClass: "usage_limit",
      payload: result({
        api_error_status: 429,
        error: true,
        output: "Authentication required: provider-secret-value.",
      }),
      recoverable: true,
    },
    {
      code: "ERR_CLAUDE_PROVIDER_UNAVAILABLE",
      diagnosticClass: "provider_unavailable",
      payload: result({
        api_error_status: 503,
        error: true,
        output: "provider-secret-value",
        terminal_reason: "api_error",
      }),
      recoverable: true,
    },
    {
      code: "ERR_CLAUDE_AUTHENTICATION_UNAVAILABLE",
      diagnosticClass: "authentication_unavailable",
      payload: result({
        api_error_status: 401,
        error: true,
        output: "provider-secret-value",
        terminal_reason: "api_error",
      }),
      recoverable: false,
    },
    {
      code: "ERR_CLAUDE_BACKEND_UNAVAILABLE",
      diagnosticClass: "backend_unavailable",
      payload: result({
        error: true,
        output: "provider-secret-value",
        terminal_reason: "turn_setup_failed",
      }),
      recoverable: true,
    },
  ]) {
    await t.test(code, async () => {
      const fixture = createFixture({
        handle({ call }) {
          if (call.file === "claude" && call.argumentsList.includes("-p")) {
            return { stdout: JSON.stringify(payload), stderr: "" };
          }
          return undefined;
        },
      });

      await assert.rejects(fixture.adapter.run(request()), (error) => {
        assert.ok(hasDiagnostic(code, diagnosticClass)(error));
        assert.equal(error.recoverable, recoverable);
        assert.doesNotMatch(error.message, /provider-secret-value/u);
        assert.equal(error.cause, undefined);
        return true;
      });
    });
  }
});

test("fails closed for non-transient structured Claude API errors", async (t) => {
  for (const status of [400, 404, 422, undefined]) {
    await t.test(
      status === undefined ? "missing status" : String(status),
      async () => {
        const payload = result({
          error: true,
          output: "Provider unavailable: provider-secret-value.",
          terminal_reason: "api_error",
          ...(status === undefined ? {} : { api_error_status: status }),
        });
        const fixture = createFixture({
          handle({ call }) {
            if (call.file === "claude" && call.argumentsList.includes("-p")) {
              return { stdout: JSON.stringify(payload), stderr: "" };
            }
            return undefined;
          },
        });

        await assert.rejects(fixture.adapter.run(request()), (error) => {
          assert.ok(hasCode("ERR_CLAUDE_REQUEST_REJECTED")(error));
          assert.equal(error.diagnosticClass, undefined);
          assert.equal(error.recoverable, false);
          assert.doesNotMatch(error.message, /provider-secret-value/u);
          assert.equal(error.cause, undefined);
          return true;
        });
      },
    );
  }
});

test("classifies bounded native error arrays without retaining them", async () => {
  const payload = result({ error: true });
  delete payload.result;
  payload.errors = ["API rate_limit_error provider-secret-value"];
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        throw processFailure(payload, "raw standard error secret");
      }
      return undefined;
    },
  });

  await assert.rejects(fixture.adapter.run(request()), (error) => {
    assert.ok(hasDiagnostic("ERR_CLAUDE_USAGE_LIMIT", "usage_limit")(error));
    assert.equal(error.recoverable, true);
    assert.doesNotMatch(error.message, /secret/u);
    assert.equal(error.cause, undefined);
    return true;
  });
});

test("maps native structured-output exhaustion to the shared failure class", async () => {
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        return {
          stdout: JSON.stringify(
            result({
              error: true,
              output: "provider-native structured output text",
              subtype: "error_max_structured_output_retries",
              terminal_reason: "structured_output_retry_exhausted",
            }),
          ),
          stderr: "",
        };
      }
      return undefined;
    },
  });

  await assert.rejects(
    fixture.adapter.run(request({ schema: STRICT_SCHEMA })),
    hasFailureClass(
      "ERR_CLAUDE_STRUCTURED_OUTPUT",
      STRUCTURED_OUTPUT_FAILURE_CLASS,
    ),
  );
});

test("retries only harmless unclassified read-only process failures", async () => {
  const diagnostic = createOwnershipDiagnostic("launcher-setup");
  for (const [access, recoverable, diagnosticClass] of [
    ["read-only", true, "read_only_process_failed"],
    ["workspace-write", false, "writable_process_ambiguous"],
  ]) {
    for (const [ownershipDiagnostic, signal] of [
      [undefined, undefined],
      [diagnostic, undefined],
      [diagnostic, "SIGTERM"],
      [{ ...diagnostic, private: "discarded" }, undefined],
    ]) {
      const fixture = createFixture({
        handle({ call }) {
          if (call.file === "claude" && call.argumentsList.includes("-p")) {
            throw Object.assign(
              processFailure(undefined, "provider-native secret text"),
              { code: "EAGAIN", ownershipDiagnostic, signal },
            );
          }
          return undefined;
        },
      });

      await assert.rejects(
        fixture.adapter.run(request({ access })),
        (error) => {
          assert.ok(hasCode("ERR_CLAUDE_PROCESS_INTERRUPTED")(error));
          assert.equal(error.diagnosticClass, diagnosticClass);
          assert.equal(error.recoverable, recoverable);
          assert.equal(error.ambiguous, access === "workspace-write");
          assert.doesNotMatch(error.message, /provider-native/u);
          assert.equal(error.cause, undefined);
          const normalized = normalizeAdapterFailure("claude", error);
          assert.deepEqual(
            normalized.ownershipDiagnostic,
            ownershipDiagnostic === diagnostic ? diagnostic : null,
          );
          const baseline = normalizeAdapterFailure(
            "claude",
            new ClaudeAdapterError(error.message, {
              code: "ERR_CLAUDE_PROCESS_INTERRUPTED",
              diagnosticClass,
              recoverable,
              ambiguous: access === "workspace-write",
            }),
          );
          assert.deepEqual(normalized.failure, baseline.failure);
          assert.equal(normalized.effectStarted, baseline.effectStarted);
          assert.doesNotMatch(
            JSON.stringify(normalized),
            /provider-native|private|discarded/u,
          );
          return true;
        },
      );
    }
  }
});

test("makes only unclassified read-only result failures resumable", async () => {
  for (const [access, code, recoverable, diagnosticClass] of [
    [
      "read-only",
      "ERR_CLAUDE_READ_ONLY_TURN_FAILED",
      true,
      "read_only_execution_failed",
    ],
    ["workspace-write", "ERR_CLAUDE_TURN_FAILED", false, undefined],
  ]) {
    const fixture = createFixture({
      handle({ call }) {
        if (call.file === "claude" && call.argumentsList.includes("-p")) {
          return {
            stdout: JSON.stringify(
              result({
                error: true,
                output: "unclassified provider-native secret text",
              }),
            ),
            stderr: "",
          };
        }
        return undefined;
      },
    });

    await assert.rejects(fixture.adapter.run(request({ access })), (error) => {
      assert.ok(hasCode(code)(error));
      assert.equal(error.recoverable, recoverable);
      assert.equal(error.diagnosticClass, diagnosticClass);
      assert.doesNotMatch(error.message, /provider-native/u);
      return true;
    });
  }
});

test("keeps a usage-rejected local commit unambiguous", async () => {
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        throw processFailure(
          result({ error: true, output: "API rate_limit_error" }),
        );
      }
      return undefined;
    },
  });

  await assert.rejects(
    fixture.adapter.run(
      request({
        access: "local-commit",
        authorizationId: "authorization-1",
        commit: {
          expectedHead: EXPECTED_HEAD,
          message: "test(scope): verify usage limit",
        },
      }),
    ),
    (error) =>
      hasCode("ERR_CLAUDE_USAGE_LIMIT")(error) &&
      error.recoverable === true &&
      error.ambiguous === false &&
      error.effectStarted === false,
  );
  assert.equal(turnCalls(fixture).length, 1);
  assert.equal(localCommitSandboxCalls(fixture).length, 1);
});

test("classifies fresh-turn profile, authentication, and provider failures", async (t) => {
  for (const {
    code,
    diagnosticClass,
    message,
    options = {},
    recoverable = true,
  } of [
    {
      code: "ERR_CLAUDE_PROFILE_UNAVAILABLE",
      diagnosticClass: "configuration_unavailable",
      message: "Session unavailable for the selected configuration.",
      options: { profile: "/profiles/work" },
    },
    {
      code: "ERR_CLAUDE_AUTHENTICATION_UNAVAILABLE",
      diagnosticClass: "authentication_unavailable",
      message: "Authentication required: API key secret-value is invalid.",
      recoverable: false,
    },
    {
      code: "ERR_CLAUDE_PROVIDER_UNAVAILABLE",
      diagnosticClass: "provider_unavailable",
      message: "Provider service unavailable.",
    },
    {
      code: "ERR_CLAUDE_PROVIDER_UNAVAILABLE",
      diagnosticClass: "provider_unavailable",
      message: "Session unavailable.",
    },
  ]) {
    await t.test(code, async () => {
      const fixture = createFixture({
        handle({ call }) {
          if (call.file === "claude" && call.argumentsList.includes("-p")) {
            throw processFailure(result({ error: true, output: message }));
          }
          return undefined;
        },
      });

      await assert.rejects(fixture.adapter.run(request(options)), (error) => {
        assert.ok(hasCode(code)(error));
        assert.equal(error.diagnosticClass, diagnosticClass);
        assert.equal(error.recoverable, recoverable);
        assert.doesNotMatch(error.message, /secret-value/u);
        assert.equal(error.cause, undefined);
        return true;
      });
      assert.equal(turnCalls(fixture).length, 1);

      const localCommitFixture = createFixture({
        handle({ call }) {
          if (call.file === "claude" && call.argumentsList.includes("-p")) {
            throw processFailure(result({ error: true, output: message }));
          }
          return undefined;
        },
      });
      await assert.rejects(
        localCommitFixture.adapter.run(
          request({
            ...options,
            access: "local-commit",
            authorizationId: "authorization-1",
            commit: {
              expectedHead: EXPECTED_HEAD,
              message: "test(scope): preserve classified failure",
            },
          }),
        ),
        (error) => {
          assert.ok(hasCode(code)(error));
          assert.equal(error.diagnosticClass, diagnosticClass);
          assert.equal(error.recoverable, recoverable);
          assert.equal(error.effectStarted, false);
          assert.doesNotMatch(error.message, /secret-value/u);
          return true;
        },
      );
      assert.equal(turnCalls(localCommitFixture).length, 1);
      assert.equal(localCommitSandboxCalls(localCommitFixture).length, 1);
    });
  }
});

test("continues sessions and reconstructs when continuation is unavailable", async () => {
  let attempts = 0;
  const fixture = createFixture({
    handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) {
        return undefined;
      }
      attempts += 1;
      if (attempts === 1) {
        throw processFailure(
          undefined,
          `No conversation found with session ID: ${SOURCE_SESSION}`,
        );
      }
      return {
        stdout: JSON.stringify(result({ sessionId: FRESH_SESSION })),
        stderr: "",
      };
    },
  });

  const response = await fixture.adapter.run(
    request({
      prompt: "Continue from the current session.",
      recoveryPrompt: "Inspect the complete durable request.",
      session: { id: SOURCE_SESSION, mode: "continue" },
    }),
  );

  assert.equal(response.sessionId, FRESH_SESSION);
  const turns = turnCalls(fixture);
  assert.equal(option(turns[0].argumentsList, "--resume"), SOURCE_SESSION);
  assert.equal(turns[0].options.input, "Continue from the current session.");
  assert.equal(option(turns[1].argumentsList, "--resume"), undefined);
  assert.match(turns[1].options.input, /could not continue/u);
  assert.match(turns[1].options.input, /complete durable request/u);
  assert.doesNotMatch(turns[1].options.input, /current session/u);
});

test("forks a supplied source directly and preserves child lineage", async () => {
  const fixture = createFixture();

  const response = await fixture.adapter.run(
    request({ session: { id: SOURCE_SESSION, mode: "fork" } }),
  );

  assert.equal(response.sessionId, CHILD_SESSION);
  const turn = turnCalls(fixture)[0];
  assert.equal(option(turn.argumentsList, "--resume"), SOURCE_SESSION);
  assert.ok(turn.argumentsList.includes("--fork-session"));

  const invalid = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        return {
          stdout: JSON.stringify(result({ sessionId: SOURCE_SESSION })),
          stderr: "",
        };
      }
      return undefined;
    },
  });
  await assert.rejects(
    invalid.adapter.run(
      request({ session: { id: SOURCE_SESSION, mode: "fork" } }),
    ),
    hasDiagnostic("ERR_CLAUDE_PROTOCOL", "protocol_fork_lineage_invalid"),
  );
});

test("fails instead of replacing an unavailable fork source", async () => {
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        throw processFailure(
          undefined,
          `No conversation found with session ID: ${SOURCE_SESSION}`,
        );
      }
      return undefined;
    },
  });

  await assert.rejects(
    fixture.adapter.run(
      request({ session: { id: SOURCE_SESSION, mode: "fork" } }),
    ),
    (error) => {
      assert.ok(hasCode("ERR_CLAUDE_SOURCE_SESSION_UNAVAILABLE")(error));
      assert.equal(error.recoverable, false);
      assert.equal(error.cause, undefined);
      assert.ok(!error.message.includes(SOURCE_SESSION));
      return true;
    },
  );
  assert.equal(turnCalls(fixture).length, 1);
});

test("rejects Claude observations outside the selected session lineage", async () => {
  for (const mode of ["continue", "fork"]) {
    const observations = [];
    const sessionId = mode === "continue" ? FRESH_SESSION : SOURCE_SESSION;
    const fixture = createFixture({
      handle({ call }) {
        if (call.file !== "claude" || !call.argumentsList.includes("-p"))
          return;
        return {
          stdout: [
            { type: "system", subtype: "init", session_id: sessionId },
            {
              type: "system",
              subtype: "compact_boundary",
              uuid: "compaction",
              session_id: sessionId,
              compact_metadata: { trigger: "auto", pre_tokens: 100 },
            },
            result({
              sessionId,
              usage: { input_tokens: 10, output_tokens: 5 },
            }),
          ]
            .map((record) => JSON.stringify(record))
            .join("\n"),
          stderr: "",
        };
      },
    });
    await assert.rejects(
      fixture.adapter.run(
        request({
          session: { id: SOURCE_SESSION, mode },
          onObservation: (value) => observations.push(value),
        }),
      ),
      hasDiagnostic(
        "ERR_CLAUDE_PROTOCOL",
        mode === "continue"
          ? "protocol_continuation_mismatch"
          : "protocol_fork_lineage_invalid",
      ),
    );
    assert.equal(observations.length, 1);
    assert.equal(observations[0].accounting, "missing");
    assert.equal(observations[0].cumulative, null);
    assert.equal(observations[0].compactions, 0);
  }
});

test("retries a compacted context and then reconstructs fresh", async () => {
  let attempts = 0;
  const fixture = createFixture({
    handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) {
        return undefined;
      }
      attempts += 1;
      if (attempts < 3) {
        throw processFailure(
          result({
            error: true,
            output: "Context window exceeded.",
            sessionId: SOURCE_SESSION,
          }),
        );
      }
      return {
        stdout: JSON.stringify(result({ sessionId: FRESH_SESSION })),
        stderr: "",
      };
    },
  });

  const response = await fixture.adapter.run(
    request({
      prompt: "Continue from the current session.",
      recoveryPrompt: "Inspect the complete durable request.",
      session: { id: SOURCE_SESSION, mode: "continue" },
    }),
  );

  assert.equal(response.sessionId, FRESH_SESSION);
  const turns = turnCalls(fixture);
  assert.equal(option(turns[1].argumentsList, "--resume"), SOURCE_SESSION);
  assert.match(turns[1].options.input, /^Compact the existing/u);
  assert.match(turns[1].options.input, /complete durable request/u);
  assert.doesNotMatch(turns[1].options.input, /current session/u);
  assert.equal(option(turns[2].argumentsList, "--resume"), undefined);
  assert.match(turns[2].options.input, /^The previous Claude/u);
  assert.match(turns[2].options.input, /complete durable request/u);
  assert.doesNotMatch(turns[2].options.input, /current session/u);
});

test("never resumes an invalid session ID reported on failure", async () => {
  let attempts = 0;
  const fixture = createFixture({
    handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) {
        return undefined;
      }
      attempts += 1;
      if (attempts === 1) {
        throw processFailure(
          result({
            error: true,
            output: "Context window exceeded.",
            sessionId: "--invalid-session",
          }),
        );
      }
      return {
        stdout: JSON.stringify(result({ sessionId: FRESH_SESSION })),
        stderr: "",
      };
    },
  });

  await fixture.adapter.run(request());

  const turns = turnCalls(fixture);
  assert.equal(turns.length, 2);
  assert.equal(option(turns[1].argumentsList, "--resume"), undefined);
});

test("never loses fork lineage while recovering a full context", async () => {
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        throw processFailure(
          result({
            error: true,
            output: "Context window exceeded.",
            sessionId: CHILD_SESSION,
          }),
        );
      }
      return undefined;
    },
  });

  await assert.rejects(
    fixture.adapter.run(
      request({ session: { id: SOURCE_SESSION, mode: "fork" } }),
    ),
    hasCode("ERR_CLAUDE_CONTEXT_EXHAUSTED"),
  );
  const turns = turnCalls(fixture);
  assert.equal(turns.length, 2);
  assert.equal(option(turns[0].argumentsList, "--resume"), SOURCE_SESSION);
  assert.ok(turns[0].argumentsList.includes("--fork-session"));
  assert.equal(option(turns[1].argumentsList, "--resume"), CHILD_SESSION);
  assert.ok(!turns[1].argumentsList.includes("--fork-session"));
});

test("never continues a fork source after context exhaustion", async () => {
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        throw processFailure(
          result({
            error: true,
            output: "Context window exceeded.",
            sessionId: SOURCE_SESSION,
          }),
        );
      }
      return undefined;
    },
  });

  await assert.rejects(
    fixture.adapter.run(
      request({ session: { id: SOURCE_SESSION, mode: "fork" } }),
    ),
    (error) => {
      assert.ok(
        hasDiagnostic(
          "ERR_CLAUDE_PROTOCOL",
          "protocol_fork_lineage_unavailable",
        )(error),
      );
      assert.equal(error.failure.retry, "terminal");
      return true;
    },
  );
  assert.equal(turnCalls(fixture).length, 1);
});

test("creates one exact authorized commit in a networkless sandbox", async () => {
  const fixture = createFixture({
    env: {
      ...process.env,
      ...AMBIENT_GIT_IDENTITY,
      ANTHROPIC_API_KEY: "provider-token",
      HTTP_PROXY: "http://proxy.invalid",
      LD_PRELOAD: "/tmp/agent.so",
      NODE_OPTIONS: "--require=/tmp/agent.cjs",
      SSH_AUTH_SOCK: "/tmp/agent.sock",
    },
  });
  const message = "feat(test): create commit";

  await fixture.adapter.run(
    request({
      access: "local-commit",
      authorizationId: "authorization-1",
      commit: { expectedHead: EXPECTED_HEAD, message },
    }),
  );

  const metadata = fixture.calls.find(
    ({ file, argumentsList }) =>
      file === "git" && argumentsList.includes("--absolute-git-dir"),
  );
  const commitSandbox = localCommitSandboxCalls(fixture).find(
    ({ options }) => options.ownershipMode === "native-sandbox-provider",
  );
  assert.equal(metadata.options.ownershipMode, undefined);
  assert.ok(commitSandbox);

  const readinessTurn = turnCalls(fixture)[0];
  assert.equal(
    option(readinessTurn.argumentsList, "--permission-mode"),
    "auto",
  );
  assert.equal(
    option(readinessTurn.argumentsList, "--tools"),
    "Bash,Read,Glob,Grep",
  );
  assert.deepEqual(
    JSON.parse(option(readinessTurn.argumentsList, "--settings")).permissions
      .deny,
    [...COMMON_DENY_POLICY, ...PROJECT_EDIT_DENIALS],
  );
  const bubblewrapCalls = localCommitSandboxCalls(fixture);
  assert.equal(bubblewrapCalls.length, 2);
  const commitCall = bubblewrapCalls[1];
  assert.ok(commitCall.argumentsList.includes("--unshare-net"));
  assert.ok(commitCall.argumentsList.includes(EXPECTED_HEAD));
  assert.ok(commitCall.argumentsList.includes(message));
  const commitScript =
    commitCall.argumentsList[commitCall.argumentsList.indexOf("-e") + 1];
  assert.match(commitScript, /runGit\(\["diff", "--quiet"\]\)/u);
  assert.match(commitScript, /runGit\(\["diff", "--cached", "--check"\]\)/u);
  assert.match(commitScript, /"diff", "--cached", "--quiet"/u);
  assert.ok(
    commitScript.indexOf('["add", "-A"]') <
      commitScript.lastIndexOf("assertStagedDiff()"),
  );
  assert.ok(
    commitScript.lastIndexOf("assertStagedDiff()") <
      commitScript.indexOf('["commit", "--message", message]'),
  );
  assert.equal(commitCall.options.env.ANTHROPIC_API_KEY, undefined);
  assert.equal(commitCall.options.env.HTTP_PROXY, undefined);
  assert.equal(commitCall.options.env.LD_PRELOAD, undefined);
  assert.equal(commitCall.options.env.NODE_OPTIONS, undefined);
  assert.equal(commitCall.options.env.SSH_AUTH_SOCK, undefined);
  assertIsolatedGitIdentity(metadata.options.env);
  assertIsolatedGitIdentity(commitCall.options.env);
});

test("classifies readiness refusals before admitting local commit effects", async () => {
  for (const [structured, diagnosticClass, constraint] of [
    [{ ready: false }, "commit_readiness_declined", /reason is unknown/u],
    [undefined, "commit_readiness_not_object", /must be an object/u],
    [[{ ready: true }], "commit_readiness_not_object", /must be an object/u],
    [{}, "commit_readiness_not_boolean", /requires a boolean ready field/u],
    [
      { ready: "PRIVATE_READINESS_VALUE" },
      "commit_readiness_not_boolean",
      /requires a boolean ready field/u,
    ],
    [
      { ready: true, PRIVATE_READINESS_FIELD: "PRIVATE_READINESS_VALUE" },
      "commit_readiness_extra_fields",
      /permits only the ready field/u,
    ],
    [
      { ready: false, PRIVATE_READINESS_FIELD: true },
      "commit_readiness_extra_fields",
      /permits only the ready field/u,
    ],
  ]) {
    let commitExecutions = 0;
    const fixture = createFixture({
      handle({ call }) {
        if (call.file === "claude" && call.argumentsList.includes("-p")) {
          return {
            stdout: JSON.stringify(
              result({
                structured,
              }),
            ),
            stderr: "",
          };
        }
        return undefined;
      },
    });

    await assert.rejects(
      fixture.adapter.run(
        request({
          access: "local-commit",
          onCommitExecution() {
            commitExecutions += 1;
          },
          authorizationId: "authorization-1",
          commit: {
            expectedHead: EXPECTED_HEAD,
            message: "feat(test): create commit",
          },
        }),
      ),
      (error) => {
        assert.ok(hasCode("ERR_CLAUDE_LOCAL_COMMIT_POLICY")(error));
        assert.equal(error.effectStarted, false);
        assert.equal(error.diagnosticClass, diagnosticClass);
        assert.match(error.message, constraint);
        assert.equal(error.failure.effect, "none");
        assert.equal(error.failure.commitExecutor, "not_started");
        assert.equal(error.failure.retry, "terminal");
        const normalized = normalizeAdapterFailure("claude", error);
        assert.equal(normalized.diagnosticClass, diagnosticClass);
        assert.equal(normalized.effectStarted, false);
        assert.equal(normalized.failure.commitExecutor, "not_started");
        assert.equal(normalized.failureClass, undefined);
        assert.equal(normalized.cause, undefined);
        assert.doesNotMatch(JSON.stringify(normalized), /PRIVATE_READINESS/u);
        assert.doesNotMatch(error.message, /PRIVATE_READINESS/u);
        return true;
      },
    );
    assert.equal(localCommitSandboxCalls(fixture).length, 1);
    assert.equal(turnCalls(fixture).length, 1);
    assert.equal(commitExecutions, 0);
  }
});

test("retains readiness refusal through a cleanup abort and reconstructed verification", async (t) => {
  const controller = new AbortController();
  let resource;
  let commitExecutions = 0;
  let rejection;
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        return {
          stdout: JSON.stringify(
            result({
              output: "PRIVATE_READINESS_OUTPUT",
              structured: { ready: false },
            }),
          ),
          stderr: "",
        };
      }
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        access: "local-commit",
        signal: controller.signal,
        authorizationId: "authorization-1",
        commit: {
          expectedHead: EXPECTED_HEAD,
          message: "feat(test): create commit",
        },
        onCommitExecution() {
          commitExecutions += 1;
        },
        onResource(value) {
          resource = value;
          // Retirement follows result validation, so the refusal already exists.
          if (value === null)
            controller.abort(new Error("PRIVATE_ABORT_REASON"));
        },
      }),
    ),
    (error) => {
      assert.equal(controller.signal.aborted, true);
      assert.equal(error.code, "ERR_CLAUDE_LOCAL_COMMIT_POLICY");
      rejection = normalizeAdapterFailure("claude", error);
      assert.equal(rejection.diagnosticClass, "commit_readiness_declined");
      assert.equal(rejection.recoverable, false);
      assert.equal(rejection.effectStarted, false);
      assert.equal(rejection.failure.commitExecutor, "not_started");
      assert.equal(rejection.cause, undefined);
      assert.doesNotMatch(JSON.stringify(rejection), /PRIVATE_/u);
      return true;
    },
  );
  assert.equal(resource, null);
  assert.equal(commitExecutions, 0);
  assert.equal(turnCalls(fixture).length, 1);
  assert.equal(localCommitSandboxCalls(fixture).length, 1);

  let interruptVerification = true;
  const execution = await createExecutionFixture(t, {
    onRoleRun(_role, turn) {
      if (turn.access === "local-commit") throw rejection;
    },
    onCommitVerify() {
      if (interruptVerification) {
        interruptVerification = false;
        throw Object.assign(new Error("Verification interrupted."), {
          code: "ERR_TEST_COMMIT_VERIFICATION",
        });
      }
    },
  });
  const interrupted = await execution.run();
  const saved = structuredClone(interrupted.pipelineState);
  assert.equal(saved.pendingCommit.status, "consumed");
  assert.deepEqual(saved.pendingCommit.preEffectRejection, {
    code: "ERR_CLAUDE_LOCAL_COMMIT_POLICY",
    recoverable: false,
    diagnosticClass: "commit_readiness_declined",
  });
  execution.persistPipelineState(saved);
  const retired = await execution.run();
  assert.equal(retired.pipelineState.pendingCommit, null);
  assert.equal(retired.pause.diagnosticClass, "commit_readiness_declined");
  assert.throws(
    () => planExecutionPipeline.validateResumeAction(retired, null),
    /separately authorized follow-up/u,
  );
  assert.deepEqual(
    planExecutionPipeline.projections.pause(retired).nextActions,
    [{ type: "start-new-run", requirement: "resolved-commit-readiness" }],
  );
  const calls = execution.calls.worker.length;
  await execution.run();
  assert.equal(execution.calls.worker.length, calls);
  assert.equal(
    execution.calls.worker.filter(({ access }) => access === "local-commit")
      .length,
    1,
  );
  assert.doesNotMatch(JSON.stringify(execution.transitions), /PRIVATE_/u);
});

test("preserves unclassified abort reasons before local commit execution", async () => {
  for (const reason of [
    Object.freeze(new Error("Operator pause")),
    "Operator cancel",
    Object.freeze({
      diagnosticClass: "commit_readiness_declined",
      nativeDetail: "PRIVATE_ABORT_REASON",
    }),
  ]) {
    const fixture = createFixture();
    await assert.rejects(
      fixture.adapter.run(
        request({
          access: "local-commit",
          authorizationId: "authorization-1",
          commit: {
            expectedHead: EXPECTED_HEAD,
            message: "feat(test): create commit",
          },
          signal: AbortSignal.abort(reason),
        }),
      ),
      (error) => {
        assert.ok(error instanceof ClaudeAdapterError);
        assert.equal(error.effectStarted, false);
        assert.equal(error.cause, reason);
        const normalized = normalizeAdapterFailure("claude", error);
        assert.equal(normalized.diagnosticClass, undefined);
        assert.equal(normalized.cause, undefined);
        assert.doesNotMatch(JSON.stringify(normalized), /PRIVATE_/u);
        return true;
      },
    );
    assert.equal(turnCalls(fixture).length, 0);
    assert.equal(
      fixture.calls.filter(
        (call) => call.file === "git" && !isProbeRepositorySetup(call),
      ).length,
      0,
    );
  }
});

test("never replays an interrupted local-commit turn", async () => {
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p")) {
        throw processFailure(undefined, "terminated");
      }
      return undefined;
    },
  });

  await assert.rejects(
    fixture.adapter.run(
      request({
        access: "local-commit",
        authorizationId: "authorization-1",
        commit: {
          expectedHead: EXPECTED_HEAD,
          message: "feat(test): create commit",
        },
      }),
    ),
    (error) => {
      assert.ok(hasCode("ERR_CLAUDE_PROCESS_INTERRUPTED")(error));
      assert.equal(error.ambiguous, true);
      assert.equal(error.recoverable, false);
      assert.equal(error.diagnosticClass, "writable_process_ambiguous");
      assert.equal(error.effectStarted, false);
      assert.equal(error.failure.outcome, "ambiguous");
      assert.equal(error.failure.effect, "possible");
      assert.equal(error.failure.commitExecutor, "not_started");
      const normalized = normalizeAdapterFailure("claude", error);
      assert.equal(normalized.ambiguous, true);
      assert.equal(normalized.effectStarted, false);
      assert.equal(normalized.failure.commitExecutor, "not_started");
      assert.equal(normalized.diagnosticClass, "writable_process_ambiguous");
      return true;
    },
  );
  assert.equal(turnCalls(fixture).length, 1);
  assert.equal(localCommitSandboxCalls(fixture).length, 1);
});

test("keeps commit-executor failures ambiguous", async () => {
  let bubblewrapCalls = 0;
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "bwrap" && !isNativeSandboxProbe(call)) {
        bubblewrapCalls += 1;
        if (bubblewrapCalls === 2) {
          throw new Error("commit executor failed");
        }
      }
      return undefined;
    },
  });

  await assert.rejects(
    fixture.adapter.run(
      request({
        access: "local-commit",
        authorizationId: "authorization-1",
        commit: {
          expectedHead: EXPECTED_HEAD,
          message: "feat(test): create commit",
        },
      }),
    ),
    (error) => {
      assert.ok(hasCode("ERR_CLAUDE_LOCAL_COMMIT_INTERRUPTED")(error));
      assert.equal(error.ambiguous, true);
      assert.notEqual(error.effectStarted, false);
      return true;
    },
  );
  assert.equal(bubblewrapCalls, 2);
});

test(
  "runs read-only inspection and denies mutations through direct bubblewrap seccomp",
  { skip: process.platform !== "linux" },
  async (t) => {
    const bubblewrapBinary = await directSeccompBubblewrap();
    if (bubblewrapBinary === undefined) {
      t.skip("Bubblewrap with direct seccomp support is required.");
      return;
    }

    let fallbackProbeCount = 0;
    let realProbeCount = 0;
    const execute = async (file, argumentsList, options) => {
      const call = { file, argumentsList, options };
      if (isCommandShell(file)) {
        return executeFile(file, argumentsList, options);
      }
      if (file === process.execPath && argumentsList.at(-1) === "--version") {
        return { stdout: "2.1.233 (Claude Code)\n", stderr: "" };
      }
      if (file === process.execPath && argumentsList[0] === "--help") {
        return { stdout: HELP, stderr: "" };
      }
      if (file === "socat") {
        return { stdout: "socat version 1.8", stderr: "" };
      }
      if (file === "git") {
        return executeFile(file, argumentsList, options);
      }
      if (isNativeSandboxProbe(call)) {
        const error = new Error("Claude isolation probe failed.");
        error.stderr =
          "apply-seccomp: write /proc/self/setgroups (nested userns is " +
          "capability-restricted; caller must provide CAP_SYS_ADMIN) " +
          "Permission denied";
        throw error;
      }
      if (isRunnerBoundaryProbe(call)) {
        fallbackProbeCount += 1;
        // Real syscalls confirm compound Git inspection and Git mutation
        // denial under both accesses, read-only denial, and writable source
        // changes beside a pinned nested control.
        if (realProbeCount < 2) {
          realProbeCount += 1;
          return executeFile(file, argumentsList, options);
        }
        return { stdout: "agent-runner-claude-isolation-ok", stderr: "" };
      }
      if (file === "bwrap") {
        return { stdout: "agent-runner-claude-commit-ok", stderr: "" };
      }
      throw new Error(`Unexpected command: ${file} ${argumentsList.join(" ")}`);
    };
    const adapter = createClaudeAdapter({
      claudeBinary: process.execPath,
      env: {
        ...process.env,
        PATH: `${dirname(bubblewrapBinary)}${delimiter}${process.env.PATH ?? ""}`,
      },
      execute,
      platform: "linux",
    });

    const capabilities = await adapter.probe();
    assert.equal(capabilities.readOnly, true);
    assert.equal(capabilities.workspaceWrite, true);
    assert.equal(fallbackProbeCount, 3);
    assert.equal(realProbeCount, 2);
  },
);

test(
  "keeps Claude's literal temporary directory and cwd receipt under both policies",
  { skip: process.platform !== "linux" },
  async (t) => {
    const bubblewrapBinary = await directSeccompBubblewrap();
    if (bubblewrapBinary === undefined) {
      t.skip("Bubblewrap with direct seccomp support is required.");
      return;
    }
    const projectPath = await realpath(
      await mkdtemp(join(tmpdir(), "agent-runner-claude-receipt-project-")),
    );
    t.after(() => rm(projectPath, { force: true, recursive: true }));
    await mkdir(join(projectPath, ".git"));
    await writeFile(join(projectPath, "content.txt"), "Unchanged.\n");
    for (const isolationPolicy of ["native", "runner-boundary"]) {
      const directory = await realpath(
        await mkdtemp(join(tmpdir(), "agent-runner-claude-receipt-")),
      );
      t.after(() => rm(directory, { force: true, recursive: true }));
      const providerCwd = join(directory, "native");
      const temporaryPath = join(directory, "tmp", "claude-fixture");
      const receiptPath = join(temporaryPath, "cwd-fixture");
      await mkdir(temporaryPath, { mode: 0o700, recursive: true });
      await mkdir(providerCwd, { mode: 0o700 });
      const launcher = await createClaudeCommandLauncher({
        access: "read-only",
        bubblewrapBinary,
        cwd: projectPath,
        providerCwd,
        directory,
        environment: process.env,
        gitDirectories: [join(projectPath, ".git")],
        isolationPolicy,
        unsetEnvironmentNames: [],
      });
      // Claude's shell exports its selected path and writes the cwd receipt
      // there, rather than using the injected environment TMPDIR.
      const hiddenLauncher =
        isolationPolicy === "runner-boundary"
          ? `test ! -e ${shellArgument(launcher.path)} || exit 24; `
          : "";
      const payload =
        `export TMPDIR=${shellArgument(temporaryPath)}; ` +
        `test -d "$TMPDIR" || exit 23; ${hiddenLauncher}` +
        `pwd -P >| ${shellArgument(receiptPath)}`;
      const gitDirectory = join(projectPath, ".git");
      const outcome = spawnSync(
        launcher.path,
        [
          "--new-session",
          "--die-with-parent",
          "--unshare-net",
          "--ro-bind",
          "/",
          "/",
          "--tmpfs",
          "/tmp",
          "--bind",
          temporaryPath,
          temporaryPath,
          "--ro-bind",
          projectPath,
          projectPath,
          "--ro-bind",
          gitDirectory,
          gitDirectory,
          "--dev",
          "/dev",
          "--unshare-pid",
          "--unshare-user",
          "--bind",
          "/proc",
          "/proc",
          "--",
          launcher.shell,
          "-c",
          payload,
        ],
        {
          encoding: "utf8",
          env: launcher.environment({
            ...process.env,
            TMPDIR: join(directory, "tmp"),
            PWD: providerCwd,
          }),
          timeout: 10_000,
        },
      );
      try {
        assert.equal(outcome.error, undefined);
        assert.equal(outcome.status, 0, isolationPolicy);
        assert.equal(await readFile(receiptPath, "utf8"), `${projectPath}\n`);
        assert.equal(
          await readFile(join(projectPath, "content.txt"), "utf8"),
          "Unchanged.\n",
        );
      } finally {
        await launcher.remove();
      }
    }
  },
);

// Linux sets this process flag irrevocably before an exiting process closes
// its descriptors, and keeps it while the process remains a zombie.
const PROCESS_EXITING = 0x4;

// Reads a process's start time and whether it is exiting, or nothing once it
// has been reaped.
function processStatus(pid) {
  let stat;
  try {
    stat = readFileSync(`/proc/${pid}/stat`, "utf8");
  } catch (cause) {
    if (cause?.code === "ENOENT" || cause?.code === "ESRCH") return undefined;
    throw cause;
  }
  const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
  return {
    exiting: (Number(fields[6]) & PROCESS_EXITING) !== 0,
    start: fields[19],
  };
}

async function sandboxDeadline(promise, description) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((resolve, reject) => {
        timer = setTimeout(() => reject(new Error(description)), 10_000);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function retireSandboxProcesses(owned) {
  // Kill every verified owner before awaiting shared stderr: a leaked socket
  // must not prevent retirement of another process that still holds it.
  for (const { pid, start } of owned) {
    if (start !== undefined && processStatus(pid)?.start === start) {
      try {
        process.kill(pid, "SIGKILL");
      } catch (cause) {
        if (cause?.code !== "ESRCH") throw cause;
      }
    }
  }
  for (const owner of owned) {
    await sandboxDeadline(owner.errorEnd, "Sandbox stderr did not close.");
    const current = processStatus(owner.pid);
    assert.ok(
      current === undefined ||
        (owner.start !== undefined && current.start !== owner.start) ||
        current.exiting,
    );
    owned.delete(owner);
  }
}

// Runs in a separate authenticated producer, so the supervising test's live
// control channel cannot acquire producer provenance by sharing its ancestry.
function sandboxProducer(path, argumentsList, { info, extra, hold, relay }) {
  const child = spawn(path, argumentsList, {
    env: process.env,
    stdio: [
      "ignore",
      "ignore",
      2,
      "ignore",
      "ignore",
      relay ? 5 : "pipe",
      relay ? 3 : (info ?? "pipe"),
      ...extra,
    ],
  });
  process.send({
    type: "launcher",
    pid: child.pid,
    start: processStatus(child.pid)?.start,
  });
  const streamEnd = (stream) =>
    stream === null
      ? Promise.resolve()
      : new Promise((done) => {
          stream.once("end", done);
          stream.resume();
        });
  for (const stream of child.stdio.slice(7)) stream?.resume();
  let record = "";
  let childPid;
  child.stdio[6]?.on("data", (chunk) => {
    const known = childPid !== undefined;
    record += chunk;
    childPid = Number(/"child-pid":\s*(\d+)\D/u.exec(record)?.[1]);
    if (Number.isNaN(childPid)) childPid = undefined;
    else if (hold && !known) {
      // Registration precedes the kill; stderr is shared with bubblewrap and
      // the supervisor awaits its end after retiring this recorded identity.
      process.send(
        { type: "held", pid: childPid, start: processStatus(childPid)?.start },
        () => child.kill("SIGKILL"),
      );
    }
  });
  const exit = new Promise((done, reject) => {
    child.once("error", reject);
    child.once("exit", (status, signal) => done({ status, signal }));
  });
  Promise.all([
    streamEnd(child.stdio[5]).then(() => {
      if (childPid === undefined) return false;
      const current = processStatus(childPid);
      return current !== undefined && !current.exiting;
    }),
    streamEnd(child.stdio[6]),
    exit,
  ])
    .then(([bubblewrapOutlivedEnd, , result]) => {
      process.send(
        { type: "result", ...result, bubblewrapOutlivedEnd, childPid, record },
        () => process.disconnect(),
      );
    })
    .catch(() => process.exit(1));
}

function sandboxProducerSource() {
  return `
      const { spawn } = require("node:child_process");
      const { readFileSync } = require("node:fs");
      const PROCESS_EXITING = ${PROCESS_EXITING};
      ${processStatus.toString()}
      (${sandboxProducer.toString()})(...JSON.parse(process.argv.at(-1)));
    `;
}

async function runSandboxProducer(
  path,
  argumentsList,
  {
    env,
    info,
    extra = [],
    onHeld,
    relay = false,
    script,
    evalArgument,
    binary = process.execPath,
    owned,
  },
) {
  const processes = [];
  try {
    return await sandboxDeadline(
      new Promise((resolve, reject) => {
        const child = spawn(
          binary,
          [
            ...(script !== undefined
              ? [script]
              : evalArgument !== undefined
                ? [`--eval=${sandboxProducerSource()}`, evalArgument]
                : ["-e", sandboxProducerSource()]),
            JSON.stringify([
              path,
              argumentsList,
              {
                info: typeof info === "number" ? 7 : info,
                extra,
                hold: onHeld !== undefined,
                relay,
              },
            ]),
          ],
          {
            env,
            stdio: [
              "ignore",
              "ignore",
              "pipe",
              "ipc",
              "ignore",
              relay ? "pipe" : "ignore",
              "ignore",
              typeof info === "number" ? info : "ignore",
            ],
          },
        );
        child.once("error", reject);
        const errorEnd = new Promise((done) => {
          child.stderr.once("end", done);
          child.stderr.resume();
        });
        const track = (record) => {
          const owner = { ...record, errorEnd };
          processes.push(owner);
          owned.add(owner);
        };
        track({ pid: child.pid, start: processStatus(child.pid)?.start });
        child.stdio[5]?.resume();
        let result;
        let controlRecord = "";
        child.on("message", (message) => {
          if (message.type === "launcher") track(message);
          else if (message.type === "held") onHeld({ ...message, errorEnd });
          else if (message.type === "result") result = message;
          else controlRecord += JSON.stringify(message);
        });
        // Exit can precede the final IPC delivery. Await that channel's closure,
        // but not stderr: a deliberately held bubblewrap still owns stderr until
        // the supervisor receives this result and retires it.
        Promise.all([
          new Promise((done) =>
            child.once("exit", (status, signal) => done({ status, signal })),
          ),
          new Promise((done) => child.once("disconnect", done)),
        ]).then(([exit]) => {
          if (
            exit.status !== 0 ||
            exit.signal !== null ||
            result === undefined
          ) {
            reject(new Error("Sandbox producer did not retire normally."));
          } else {
            resolve({ ...result, record: result.record + controlRecord });
          }
        }, reject);
      }),
      "Sandbox producer did not complete before its deadline.",
    );
  } finally {
    for (const owner of processes) {
      const current = processStatus(owner.pid);
      if (
        current === undefined ||
        (owner.start !== undefined && current.start !== owner.start) ||
        current.exiting
      ) {
        owned.delete(owner);
      }
    }
  }
}

test("bounds stalled sandbox producer and cleanup waits without releasing live owners", async () => {
  const child = new EventEmitter();
  child.pid = 101;
  child.stderr = new EventEmitter();
  child.stderr.resume = () => {};
  child.stdio = [];
  const states = new Map(
    [101, 102, 103].map((pid) => [pid, { start: String(pid), exiting: false }]),
  );
  const timers = new Set();
  const signaled = [];
  const owned = new Set();
  const helpers = runInNewContext(
    `
        ${sandboxDeadline.toString()}
        ${retireSandboxProcesses.toString()}
        ${runSandboxProducer.toString()}
        ({ runSandboxProducer, retireSandboxProcesses });
      `,
    {
      assert,
      process: {
        execPath: process.execPath,
        kill(pid, signal) {
          assert.equal(signal, "SIGKILL");
          signaled.push(pid);
          states.get(pid).exiting = true;
          if ([...states.values()].every(({ exiting }) => exiting)) {
            child.stderr.emit("end");
          }
        },
      },
      processStatus: (pid) => states.get(pid),
      sandboxProducerSource: () => "",
      spawn: () => child,
      setTimeout(callback) {
        timers.add(callback);
        return callback;
      },
      clearTimeout: (callback) => timers.delete(callback),
    },
  );
  const pending = helpers.runSandboxProducer("launcher", [], {
    env: {},
    owned,
    onHeld: (owner) => owned.add(owner),
  });
  child.emit("message", { type: "launcher", pid: 102, start: "102" });
  child.emit("message", { type: "held", pid: 103, start: "103" });
  assert.equal(owned.size, 3);
  states.get(102).exiting = true;
  // A leaked sync socket prevents the producer result after launcher exit.
  assert.equal(timers.size, 1);
  [...timers][0]();
  await assert.rejects(pending, /Sandbox producer did not complete/u);
  assert.equal(owned.size, 2);
  const retirement = helpers.retireSandboxProcesses(owned);
  assert.deepEqual(signaled, [101, 103]);
  await retirement;
  assert.equal(owned.size, 0);
  assert.equal(timers.size, 0);

  // Unproven EOF is also bounded, and retains the owner/fixture guard.
  owned.add({ pid: 103, start: "103", errorEnd: new Promise(() => {}) });
  const uncertain = helpers.retireSandboxProcesses(owned);
  assert.equal(timers.size, 1);
  [...timers][0]();
  await assert.rejects(uncertain, /Sandbox stderr did not close/u);
  assert.equal(owned.size, 1);
  assert.equal(timers.size, 0);
});

test(
  "passes only Claude's sandbox info descriptor to bubblewrap under both policies",
  { skip: process.platform !== "linux" },
  async (t) => {
    // Track the producer and launcher as well as a held bubblewrap. A deadline
    // can interrupt any of their waits; fixtures require verified retirement.
    const held = new Set();
    const retireHeld = () => retireSandboxProcesses(held);
    const runProducer = (path, argumentsList, options) =>
      runSandboxProducer(path, argumentsList, { ...options, owned: held });
    const assertRetired = () =>
      assert.equal(
        held.size,
        0,
        "Unverified retirement; IPC fixtures retained.",
      );
    // An unrelated live control channel, which a producer could relay as its
    // info descriptor while the launcher itself has no control channel.
    const control = spawn(
      process.execPath,
      ["-e", "setInterval(() => {}, 1000)"],
      {
        stdio: ["ignore", "ignore", "ignore", "ipc"],
      },
    );
    const controlEnd = new Promise((done) => {
      control.once("exit", done);
      control.once("error", done);
    });
    t.after(async () => {
      try {
        await retireHeld();
      } finally {
        control.kill("SIGKILL");
        await sandboxDeadline(controlEnd, "Control process did not retire.");
      }
    });
    const fake = await createFakeBubblewrap(t, assertRetired);
    const foreignInterpreter = join(fake.directory, "foreign-node");
    await copyFile(
      process.execPath,
      foreignInterpreter,
      constants.COPYFILE_FICLONE,
    );
    await chmod(foreignInterpreter, 0o700);
    const descriptorLog = join(fake.directory, "descriptors.jsonl");
    const projectPath = await realpath(
      await mkdtemp(join(tmpdir(), "agent-runner-claude-ipc-project-")),
    );
    t.after(async () => {
      assertRetired();
      await rm(projectPath, { force: true, recursive: true });
    });
    const gitDirectory = join(projectPath, ".git");
    await mkdir(gitDirectory);
    const file = openSync(join(fake.directory, "package.json"), "r");
    t.after(() => closeSync(file));
    const records = async (path) =>
      (await readFile(path, "utf8").catch(() => ""))
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line));
    const ipc = ["--sync-fd", "5", "--info-fd", "6"];
    for (const isolationPolicy of ["native", "runner-boundary"]) {
      const directory = await realpath(
        await mkdtemp(join(tmpdir(), "agent-runner-claude-ipc-")),
      );
      t.after(async () => {
        assertRetired();
        await rm(directory, { force: true, recursive: true });
      });
      const providerCwd = join(directory, "native");
      const temporaryPath = join(directory, "tmp", "claude-fixture");
      await mkdir(temporaryPath, { mode: 0o700, recursive: true });
      await mkdir(providerCwd, { mode: 0o700 });
      const launcherOptions = {
        access: "read-only",
        bubblewrapBinary: join(fake.directory, "bwrap"),
        cwd: projectPath,
        providerCwd,
        directory,
        environment: process.env,
        producerBinary: process.execPath,
        gitDirectories: [gitDirectory],
        isolationPolicy,
        unsetEnvironmentNames: [],
      };
      const launcher = await createClaudeCommandLauncher(launcherOptions);
      try {
        const env = launcher.environment({
          PATH: process.env.PATH,
          AGENT_RUNNER_FAKE_BWRAP_DESCRIPTORS: descriptorLog,
          AGENT_RUNNER_FAKE_BWRAP_LOG: fake.logPath,
          ...(isolationPolicy === "native"
            ? { AGENT_RUNNER_FAKE_BWRAP_NATIVE: "1" }
            : {}),
        });
        // Claude's producer order puts both descriptors after the session flags.
        const program = (descriptors) => [
          "--new-session",
          "--die-with-parent",
          ...descriptors,
          "--unshare-net",
          "--ro-bind",
          "/",
          "/",
          "--tmpfs",
          "/tmp",
          "--bind",
          temporaryPath,
          temporaryPath,
          "--ro-bind",
          projectPath,
          projectPath,
          "--ro-bind",
          gitDirectory,
          gitDirectory,
          "--dev",
          "/dev",
          "--unshare-pid",
          "--unshare-user",
          "--bind",
          "/proc",
          "/proc",
          "--",
          launcher.shell,
          "-c",
          "true",
        ];

        // The info descriptor follows the filter and the retained bind
        // descriptor; the end descriptor stays open until bubblewrap has exited.
        const transferred = isolationPolicy === "native" ? "3" : "5";
        const accepted = await runProducer(launcher.path, program(ipc), {
          env,
        });
        assert.deepEqual(
          [accepted.status, accepted.signal],
          [0, null],
          isolationPolicy,
        );
        assert.equal(
          accepted.record,
          `{\n    "child-pid": ${accepted.childPid}\n}\n`,
        );
        assert.equal(accepted.bubblewrapOutlivedEnd, false);
        assert.deepEqual((await records(descriptorLog)).at(-1), {
          info: transferred,
          sockets: [transferred],
        });
        const args = (await records(fake.logPath)).at(-1);
        assert.equal(args.includes("--sync-fd"), false);
        assert.ok(includesSequence(args, ["--info-fd", transferred]));
        if (isolationPolicy === "runner-boundary") {
          assert.ok(includesSequence(args, ["--seccomp", "3"]));
          assert.ok(includesSequence(args, ["--bind-fd", "4", temporaryPath]));
        }

        // Aborting the launcher releases the end descriptor even while
        // bubblewrap still runs, since bubblewrap never received it.
        const interrupted = await runProducer(launcher.path, program(ipc), {
          env: { ...env, AGENT_RUNNER_FAKE_BWRAP_HOLD: "1" },
          onHeld: (bubblewrap) => held.add(bubblewrap),
        });
        assert.equal(held.size, 1);
        assert.equal(interrupted.signal, "SIGKILL");
        assert.equal(interrupted.bubblewrapOutlivedEnd, true);
        await retireHeld();
        assert.deepEqual((await records(descriptorLog)).at(-1), {
          info: transferred,
          sockets: [transferred],
        });

        // Older producers omit both options; no descriptor is then forwarded.
        const legacy = await runProducer(launcher.path, program([]), {
          env,
        });
        assert.deepEqual([legacy.status, legacy.record], [0, ""]);
        assert.deepEqual((await records(descriptorLog)).at(-1), {
          info: null,
          sockets: [],
        });

        // Forged, standard, malformed, shared, repeated, unpaired, unsupported
        // and file descriptors are refused before bubblewrap starts, as is a
        // pair beside a control channel or another inherited socket, or one
        // naming the launcher's or a relayed unrelated control channel, whose
        // peer the producer does not hold; the producer still sees its
        // descriptors end.
        const started = (await records(descriptorLog)).length;
        for (const [descriptors, info, extra = []] of [
          [["--info-fd", "900"]],
          [["--info-fd", "2"]],
          [["--info-fd", "06"]],
          [["--sync-fd", "5", "--info-fd", "5"]],
          [["--sync-fd", "6", "--info-fd", "5"]],
          [["--info-fd", "6", "--info-fd", "6"]],
          [["--sync-fd", "5"], "ignore"],
          [["--json-status-fd", "6"]],
          [["--info-fd", "6"], file],
          [ipc, "ipc"],
          [ipc, control.channel.fd],
          [ipc, undefined, ["ipc"]],
          [ipc, undefined, ["pipe"]],
        ]) {
          const refused = await runProducer(
            launcher.path,
            program(descriptors),
            { env, info, extra },
          );
          assert.deepEqual(
            [refused.status, refused.record],
            [125, ""],
            [...descriptors, info, ...extra].join(" "),
          );
        }
        // Both peers belong to the enclosing supervisor, whose IPC control
        // endpoint is relayed beside its sync socket through the authenticated
        // producer. Shape, census and a common ancestor alone accept this.
        const relayed = await runProducer(launcher.path, program(ipc), {
          env,
          relay: true,
        });
        assert.deepEqual([relayed.status, relayed.record], [125, ""]);
        // A process with the right private proof still cannot impersonate the
        // configured CLI (including a configured shebang script).
        const otherDirectory = await mkdtemp(
          join(tmpdir(), "agent-runner-claude-producer-"),
        );
        t.after(async () => {
          assertRetired();
          await rm(otherDirectory, { force: true, recursive: true });
        });
        const otherTemporary = join(otherDirectory, "tmp", "claude-fixture");
        await mkdir(otherTemporary, { recursive: true, mode: 0o700 });
        const producerScript = join(otherDirectory, "producer.cjs");
        const interpreter =
          isolationPolicy === "native"
            ? process.execPath
            : `/usr/bin/env ${process.execPath}`;
        await writeFile(
          producerScript,
          `#!${interpreter}\n${sandboxProducerSource()}`,
          { mode: 0o700 },
        );
        const other = await createClaudeCommandLauncher({
          ...launcherOptions,
          directory: otherDirectory,
          producerBinary: producerScript,
        });
        try {
          const otherProgram = program(ipc).map((value) =>
            value === temporaryPath
              ? otherTemporary
              : value === launcher.shell
                ? other.shell
                : value,
          );
          const otherEnvironment = other.environment(env);
          for (const evalArgument of [undefined, producerScript]) {
            const refused = await runProducer(other.path, otherProgram, {
              env: otherEnvironment,
              evalArgument,
            });
            assert.deepEqual([refused.status, refused.record], [125, ""]);
          }
          // The correct script in argv[1] cannot authenticate a different
          // executable, even when it runs that script and holds both peers.
          const impersonated = await runProducer(other.path, otherProgram, {
            env: otherEnvironment,
            script: producerScript,
            binary: foreignInterpreter,
          });
          assert.deepEqual(
            [impersonated.status, impersonated.record],
            [125, ""],
          );
          assert.equal((await records(descriptorLog)).length, started);
          // The same pinned script is accepted when it actually runs as the
          // interpreter's script, rather than appearing as an eval argument.
          const scripted = await runProducer(other.path, otherProgram, {
            env: otherEnvironment,
            script: producerScript,
          });
          assert.deepEqual([scripted.status, scripted.signal], [0, null]);
          assert.equal(
            scripted.record,
            `{\n    "child-pid": ${scripted.childPid}\n}\n`,
          );
        } finally {
          await retireHeld();
          await other.remove();
        }
      } finally {
        await retireHeld();
        await launcher.remove();
      }
    }
  },
);

test(
  "runs an opt-in real Claude read-only inspection smoke turn",
  { skip: process.env.AGENT_RUNNER_LIVE_CLAUDE !== "1" },
  async () => {
    const adapter = createClaudeAdapter();
    const created = [],
      diagnoses = [];
    const response = await adapter.run(
      request({
        sessionNaming: SESSION_NAMING,
        onSessionCreated: async (id) => created.push(id),
        onSessionNaming: async (value) => diagnoses.push(value),
        prompt:
          "Use Bash to run `git status --short` in the current repository. " +
          "Return ok=true only when the command completes successfully.",
        schema: STRICT_SCHEMA,
      }),
    );
    assert.equal(typeof response.sessionId, "string");
    assert.equal(response.structured.ok, true);
    assert.deepEqual(created, [response.sessionId]);
    assert.deepEqual(diagnoses, [{ status: "named" }]);
  },
);

test("expanded pipeline inventory schemas preserve strict Claude preflight and sandboxing", async (t) => {
  for (const [name, schema, access] of [
    ["execution bootstrap", EXECUTION_BOOTSTRAP_SCHEMA, "read-only"],
    [
      "execution finalization",
      EXECUTION_FINALIZATION_SCHEMA,
      "workspace-write",
    ],
    ["polishing bootstrap", POLISHING_BOOTSTRAP_SCHEMA, "read-only"],
    [
      "polishing finalization",
      POLISHING_FINALIZATION_SCHEMA,
      "workspace-write",
    ],
  ]) {
    await t.test(name, async () => {
      const baseline = createFixture();
      await baseline.adapter.run(request({ access, schema: STRICT_SCHEMA }));
      const fixture = createFixture();
      await fixture.adapter.run(request({ access, schema }));
      const turn = turnCalls(fixture)[0];
      assert.deepEqual(
        JSON.parse(option(turn.argumentsList, "--json-schema")),
        schema,
      );
      const settings = JSON.parse(option(turn.argumentsList, "--settings"));
      const baselineTurn = turnCalls(baseline)[0];
      const baselineSettings = JSON.parse(
        option(baselineTurn.argumentsList, "--settings"),
      );
      for (const [candidate, policy] of [
        [turn, settings],
        [baselineTurn, baselineSettings],
      ]) {
        assert.equal(
          candidate.options.cwd,
          join(dirname(dirname(candidate.commandLauncherPath)), "native"),
        );
        assert.equal(
          policy.sandbox.filesystem.denyWrite.filter(
            (path) => path === candidate.options.cwd,
          ).length,
          1,
        );
      }
      // Each launch owns a different startup cwd. Compare the full policy
      // after binding that one verified reservation to the current launch.
      baselineSettings.sandbox.filesystem.denyWrite =
        baselineSettings.sandbox.filesystem.denyWrite.map((path) =>
          path === baselineTurn.options.cwd ? turn.options.cwd : path,
        );
      assert.deepEqual(settings, baselineSettings);
      assert.equal(settings.sandbox.enabled, true);
      assert.equal(settings.sandbox.failIfUnavailable, true);
      assert.equal(settings.sandbox.allowUnsandboxedCommands, false);
      assert.equal(settings.sandbox.enableWeakerNestedSandbox, false);
      assert.notEqual(settings.sandbox.network.allowAllUnixSockets, true);
      assert.deepEqual(settings.sandbox.network.deniedDomains, ["*"]);
      assert.deepEqual(settings.permissions.deny, [
        ...COMMON_DENY_POLICY,
        ...PROJECT_EDIT_DENIALS,
      ]);
      assert.ok(
        settings.sandbox.filesystem.denyWrite.includes(`${PROJECT_PATH}/.git`),
      );
      if (access === "read-only")
        assert.ok(settings.sandbox.filesystem.denyWrite.includes(PROJECT_PATH));
      const unsupported = createFixture({ nativeSandbox: false });
      await assert.rejects(
        unsupported.adapter.run(request({ access, schema })),
        hasCode("ERR_UNSUPPORTED_CLAUDE_CAPABILITY"),
      );
      assert.equal(turnCalls(unsupported).length, 0);
    });
  }
});

test("keeps missing HOME/config scaffolding outside every project view", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "claude-projection-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const project = join(directory, "project");
  const providerHome = join(directory, "provider-home");
  await mkdir(project);
  await mkdir(providerHome);
  await executeFile("git", ["init", project]);
  await executeFile("git", [
    "-C",
    project,
    "-c",
    "user.name=Fixture",
    "-c",
    "user.email=fixture@example.invalid",
    "commit",
    "--allow-empty",
    "-m",
    "fixture",
  ]);
  await writeFile(join(project, "content.txt"), "project content\n");
  await writeFile(join(project, "package.json"), "{}\n");
  const git = createGitService();
  const fingerprint = () => git.contentFingerprint({ projectPath: project });
  const baseline = await fingerprint();
  const listing = await readdir(project);
  const status = async () =>
    (
      await executeFile("git", [
        "-C",
        project,
        "status",
        "--porcelain=v1",
        "--untracked-files=all",
      ])
    ).stdout;
  const initialStatus = await status();
  const bwrap = await createFakeBubblewrap(t);
  // Reproduce the recorded host-visible mount-point side effect without a model.
  await executeFile(
    join(bwrap.directory, "bwrap"),
    ["--ro-bind", "/dev/null", join(project, ".bashrc"), "--", "/bin/true"],
    {
      env: {
        AGENT_RUNNER_FAKE_BWRAP_LOG: bwrap.logPath,
        AGENT_RUNNER_FAKE_BWRAP_MATERIALIZE: project,
        AGENT_RUNNER_FAKE_BWRAP_NATIVE: "1",
      },
    },
  );
  assert.notEqual(await fingerprint(), baseline);
  assert.match(await status(), /\.bashrc/u);
  await rm(join(project, ".bashrc"));
  assert.equal(await fingerprint(), baseline);
  for (const policy of ["native", "runner-boundary"]) {
    for (const accessMode of ["read-only", "workspace-write"]) {
      let resource;
      let resourcePath;
      const records = [];
      const fixture = createFixture({
        nativeSandbox: policy === "native" ? true : "nested-denied",
        env: {
          ...process.env,
          HOME: providerHome,
          CLAUDE_CONFIG_DIR: join(providerHome, "missing-config"),
          ANTHROPIC_API_KEY: "provider-only",
          PATH: `${bwrap.directory}${delimiter}${process.env.PATH}`,
        },
        async handle({ call }) {
          if (call.file === "git" && call.argumentsList.includes("rev-parse")) {
            return { stdout: `${project}/.git\n.git\n`, stderr: "" };
          }
          if (call.file !== "claude" || !call.argumentsList.includes("-p"))
            return;
          assert.equal(resource.phase, "allocated");
          assert.equal(resource.commandIdentity, CLAUDE_STORAGE_IDENTITY);
          // A nested ambient TMPDIR must not lengthen the provider TMPDIR.
          assert.equal(
            resource.root.path,
            join(
              await realpath("/tmp"),
              `agent-runner-claude-${process.getuid()}`,
            ),
          );
          resourcePath = join(resource.root.path, resource.id);
          assert.ok(!resourcePath.startsWith(directory + "/"));
          assert.equal(call.options.env.HOME, providerHome);
          assert.equal(
            call.options.env.CLAUDE_CONFIG_DIR,
            join(providerHome, "missing-config"),
          );
          assert.equal(call.options.env.ANTHROPIC_API_KEY, "provider-only");
          assert.equal(call.options.env.TMPDIR, join(resourcePath, "tmp"));
          const args = claudeBubblewrapArguments({
            access: accessMode,
            payload: "inspect",
          }).map((value) =>
            value
              .replaceAll(PROJECT_PATH, project)
              .replaceAll(CLAUDE_LOG_PATH, join(providerHome, ".npm/_logs")),
          );
          const settings = JSON.parse(option(call.argumentsList, "--settings"));
          // The recorded CLI version omits absent deny targets when an
          // existing read-only directory already covers them. Without that
          // preparation reservation it registers these targets for cleanup.
          if (!settings.sandbox.filesystem.denyWrite.includes(project)) {
            args.splice(
              args.indexOf("--dev"),
              0,
              ...[
                ".bashrc",
                ".gitconfig",
                ".idea",
                ".vscode",
                ".claude/commands",
                ".claude/agents",
              ].flatMap((name) => [
                "--ro-bind",
                "/dev/null",
                join(project, name),
              ]),
            );
          }
          assert.ok(settings.sandbox.filesystem.denyWrite.includes(project));
          // Reproduce bubblewrap's host-visible creation of absent mask targets.
          // Both views must stay unchanged while the provider is still running.
          await executeFile(call.commandLauncherPath, args, {
            env: {
              ...call.options.env,
              AGENT_RUNNER_FAKE_BWRAP_LOG: bwrap.logPath,
              AGENT_RUNNER_FAKE_BWRAP_MATERIALIZE: project,
              AGENT_RUNNER_FAKE_BWRAP_NATIVE: policy === "native" ? "1" : "0",
            },
          });
          assert.deepEqual(await readdir(project), listing);
          assert.equal(await status(), initialStatus);
          assert.equal(await fingerprint(), baseline);
          const mounts = JSON.parse(
            (await readFile(bwrap.logPath, "utf8")).trim().split("\n").at(-1),
          );
          const homeIndex = mounts.findIndex(
            (value, index) =>
              value === "--setenv" && mounts[index + 1] === "HOME",
          );
          const home = mounts[homeIndex + 2];
          assert.ok(home.startsWith(resourcePath + "/"));
          assert.equal(await readFile(join(home, ".bashrc"), "utf8"), "");
          assert.ok(includesSequence(mounts, ["--ro-bind", home, home]));
          assert.ok(
            includesSequence(mounts, [
              "--ro-bind",
              `${project}/.git`,
              `${project}/.git`,
            ]),
          );
        },
      });
      await fixture.adapter.run(
        request({
          cwd: project,
          access: accessMode,
          storageForbiddenPaths: [directory],
          onResource: async (value) => {
            resource = value;
            records.push(value?.phase ?? "cleaned");
          },
        }),
      );
      assert.deepEqual(records, ["allocating", "allocated", "cleaned"]);
      assert.equal(resource, null);
      await assert.rejects(access(resourcePath), { code: "ENOENT" });
      // This is also the unfiltered tree presented to subsequent trusted checks.
      assert.equal(await fingerprint(), baseline);
      assert.equal(await status(), initialStatus);
    }
  }
});

test("rejects absent native project targets before any mount can create them", async (t) => {
  const bwrap = await createFakeBubblewrap(t);
  const project = join(bwrap.directory, "project");
  await mkdir(join(project, ".git"), { recursive: true });
  await writeFile(join(project, ".git", "config"), "");
  await writeFile(join(project, "package.json"), "{}");
  const fixture = createFixture({
    env: {
      ...process.env,
      AGENT_RUNNER_FAKE_BWRAP_LOG: bwrap.logPath,
      AGENT_RUNNER_FAKE_BWRAP_NATIVE: "1",
      PATH: `${bwrap.directory}${delimiter}${process.env.PATH}`,
    },
    async handle({ call }) {
      if (call.file === "git" && call.argumentsList.includes("rev-parse"))
        return { stdout: `${project}/.git\n.git\n`, stderr: "" };
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      for (const operation of ["--dir", "--tmpfs", "--dev", "--proc"]) {
        const args = claudeBubblewrapArguments({
          access: "workspace-write",
          payload: "inspect",
        }).map((value) => value.replaceAll(PROJECT_PATH, project));
        args.splice(
          args.indexOf("--"),
          0,
          operation,
          join(project, "absent-mount-target"),
        );
        await assert.rejects(
          executeFile(call.commandLauncherPath, args, {
            env: call.options.env,
          }),
          { code: 125 },
          operation,
        );
      }
      await assert.rejects(access(bwrap.logPath), { code: "ENOENT" });
    },
  });
  await fixture.adapter.run(
    request({ access: "workspace-write", cwd: project }),
  );
});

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
function effectiveMountTree(argumentsList) {
  let mounts = [];
  for (
    let index = 0;
    argumentsList[index] !== "--";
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

test("normalizes Git workspace-write mounts so every protection stays effective", async (t) => {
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
    writeFile(control, "{}\n"),
    writeFile(selected, "Run checks.\n"),
    writeFile(notes, "Notes.\n"),
    writeFile(source, "export {};\n"),
  ]);
  // The rejected compositions show that the model catches both failures: an
  // earlier nested restriction hidden by the grant left its ancestor movable,
  // and a later ancestor pin made the selected file writable again.
  const rejectedHidden = effectiveMountTree([
    ...["--ro-bind", "/", "/", "--ro-bind", nested, nested],
    ...["--bind", project, project, "--ro-bind", control, control, "--"],
  ]);
  assert.equal(rejectedHidden.replaceable(control, project), true);
  const rejectedOrder = effectiveMountTree([
    ...["--ro-bind", "/", "/", "--bind", project, project],
    ...["--ro-bind", selected, selected, "--bind", nested, nested, "--"],
  ]);
  assert.equal(rejectedOrder.hostWritable(selected), true);

  for (const policy of ["native", "runner-boundary"]) {
    const bwrap = await createFakeBubblewrap(t);
    const logged = async () =>
      (await readFile(bwrap.logPath, "utf8").catch(() => ""))
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line));
    // Claude's producer order for the read-only preparation settings: its
    // default workspace write, then the reservation that omits covered masks.
    const producer = ({ before = [], after = [] } = {}) => [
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
      ...(policy === "native"
        ? ["--proc", "/proc"]
        : ["--bind", "/proc", "/proc"]),
      "--unsetenv",
      "SRT_ALLOW_NESTED_USERNS",
      "--",
      "/bin/sh",
      "-c",
      "edit",
    ];
    let access;
    const fixture = createFixture({
      nativeSandbox: policy === "native" ? true : "nested-denied",
      env: {
        ...process.env,
        ANTHROPIC_API_KEY: "provider-token",
        AGENT_RUNNER_FAKE_BWRAP_LOG: bwrap.logPath,
        AGENT_RUNNER_FAKE_BWRAP_NATIVE: policy === "native" ? "1" : "0",
        PATH: `${bwrap.directory}${delimiter}${process.env.PATH ?? ""}`,
      },
      async handle({ call }) {
        if (call.file === "git" && call.argumentsList.includes("rev-parse"))
          return { stdout: `${project}/.git\n.git\n`, stderr: "" };
        if (call.file !== "claude" || !call.argumentsList.includes("-p"))
          return;
        // Claude's PATH lookup reaches the managed, authenticated launcher.
        assert.equal(
          await resolveTestExecutable("bwrap", call.options.env.PATH),
          call.commandLauncherPath,
        );
        const launch = async (argumentsList) => {
          await executeFile(call.commandLauncherPath, argumentsList, {
            env: call.options.env,
          });
          return effectiveMountTree((await logged()).at(-1));
        };
        const ordinary = await launch(producer());
        if (access === "read-only") {
          assert.equal(ordinary.hostWritable(source), false);
          assert.equal(ordinary.movable(source), false);
          return;
        }
        const hidden = await launch(
          producer({ before: ["--ro-bind", nested, nested] }),
        );
        // A later read-only ancestor no longer hides an earlier file mask.
        const masked = await launch(
          producer({
            before: ["--ro-bind", "/dev/null", notes],
            after: ["--ro-bind", nested, nested],
          }),
        );
        assert.equal(masked.covering(notes).source, "/dev/null");
        assert.equal(masked.hostWritable(notes), false);
        for (const tree of [ordinary, hidden, masked]) {
          // Ordinary source files can be created, renamed and unlinked.
          for (const path of [source, join(project, "src", "created.js")])
            assert.equal(tree.movable(path), true);
          for (const path of [
            selected,
            control,
            join(project, ".git", "config"),
            join(project, ".claude", "settings.json"),
            join(outside, "external.md"),
          ]) {
            assert.equal(tree.hostWritable(path), false, path);
            if (isWithin(path, project))
              assert.equal(tree.replaceable(path, project), false, path);
          }
          assert.equal(tree.movable(nested), false);
          // The final view of the selected input is its own host file.
          const view = tree.covering(selected);
          assert.equal(
            join(view.source, relative(view.destination, selected)),
            selected,
          );
        }
        // The pinned ancestor stays writable beside its protected entries,
        // while the reapplied earlier restriction keeps its own semantics.
        assert.equal(ordinary.movable(notes), true);
        assert.deepEqual(hidden.covering(notes), {
          destination: nested,
          source: nested,
          writable: false,
        });
        // Unsupported compositions fail before bubblewrap starts.
        const accepted = (await logged()).length;
        const rejected = (argumentsList) =>
          assert.rejects(
            executeFile(call.commandLauncherPath, argumentsList, {
              env: call.options.env,
            }),
            { code: 125 },
          );
        const link = join(project, "src", ".bashrc");
        await symlink("module.js", link);
        try {
          await rejected(producer());
        } finally {
          await rm(link);
        }
        await rejected(producer({ after: ["--ro-bind", root, root] }));
        await rejected(producer({ before: ["--tmpfs", join(project, "src")] }));
        // A later tmpfs would hide the protections beneath the pinned ancestor.
        await rejected(producer({ after: ["--tmpfs", nested] }));
        // A later bind at the same destination would remove an earlier mask.
        await rejected(
          producer({
            before: ["--ro-bind", "/dev/null", notes],
            after: ["--ro-bind", notes, notes],
          }),
        );
        await rejected(
          producer({
            after: [
              ...["--ro-bind", "/dev/null", source],
              ...["--bind", join(project, "src"), join(project, "src")],
            ],
          }),
        );
        assert.equal((await logged()).length, accepted);
      },
    });
    for (access of ["read-only", "workspace-write"]) {
      await fixture.adapter.run(
        request({ cwd: project, access, readPaths: [selected] }),
      );
    }
    assert.equal((await logged()).length, 4);
  }
});

test("refuses commands that another selected bubblewrap starts", async (t) => {
  const projectPath = await createFallbackProject(t);
  const fake = await createFakeBubblewrap(t);
  const proof = "AGENT_RUNNER_CLAUDE_COMMAND_SHELL_PROOF";
  let checked = false;
  const fixture = createFixture({
    nativeSandbox: "nested-denied",
    env: {
      ...process.env,
      ANTHROPIC_API_KEY: "provider-token",
      AGENT_RUNNER_FAKE_BWRAP_LOG: fake.logPath,
      PATH: `${fake.directory}${delimiter}${process.env.PATH ?? ""}`,
    },
    async handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      const shell = call.options.env.CLAUDE_CODE_SHELL;
      const settings = JSON.parse(option(call.argumentsList, "--settings"));
      assert.deepEqual(
        settings.sandbox.credentials.envVars.find(({ name }) => name === proof),
        { mode: "deny", name: proof },
      );
      const marker = join(fake.directory, "command-ran");
      const payload = `printf ran > '${marker}'`;
      // A higher policy tier, such as server-managed settings, may name
      // another bubblewrap; Claude still removes the proof inside it.
      const { [proof]: _proof, ...bypassed } = call.options.env;
      await assert.rejects(
        executeFile(shell, ["-c", payload], { env: bypassed }),
        { code: 125 },
      );
      await assert.rejects(access(marker), { code: "ENOENT" });
      // Claude's unsandboxed shell use keeps the proof.
      await executeFile(shell, ["-c", "exit 0"], { env: call.options.env });
      // The authenticated launcher restores it after Claude's removal.
      const argumentsList = claudeBubblewrapArguments({
        access: "workspace-write",
        payload,
        projectPath,
      }).map((value) => (value === "/bin/sh" ? shell : value));
      argumentsList.splice(2, 0, "--unsetenv", proof);
      await executeFile(call.commandLauncherPath, argumentsList, {
        env: {
          ...call.options.env,
          AGENT_RUNNER_FAKE_BWRAP_EXECUTE_PAYLOAD: "1",
        },
      });
      assert.equal(await readFile(marker, "utf8"), "ran");
      checked = true;
    },
  });
  await fixture.adapter.run(
    request({ cwd: projectPath, access: "workspace-write" }),
  );
  assert.equal(checked, true);
});

test("fails closed when administrator managed settings may select another bubblewrap", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "claude-managed-settings-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const dropIns = join(directory, "managed-settings.d");
  assert.equal(await claudeManagedBubblewrapOverride(directory), false);
  await mkdir(dropIns);
  await writeFile(
    join(directory, "managed-settings.json"),
    JSON.stringify({ sandbox: { enabled: true } }),
  );
  // Claude also skips hidden and non-JSON drop-ins.
  await writeFile(join(dropIns, ".disabled.json"), "{");
  await writeFile(join(dropIns, "notes.txt"), "{");
  assert.equal(await claudeManagedBubblewrapOverride(directory), false);
  for (const [name, content] of [
    ["managed-settings.json", { sandbox: { bwrapPath: "/opt/bwrap" } }],
    [join("managed-settings.d", "helper.json"), { policyHelper: {} }],
    [join("managed-settings.d", "invalid.json"), "{"],
  ]) {
    const path = join(directory, name);
    const original = await readFile(path, "utf8").catch(() => undefined);
    await writeFile(
      path,
      typeof content === "string" ? content : JSON.stringify(content),
    );
    assert.equal(await claudeManagedBubblewrapOverride(directory), true, name);
    if (original === undefined) await rm(path);
    else await writeFile(path, original);
  }
  // A managed bwrapPath outranks both launcher selections, so no proof starts.
  await writeFile(
    join(directory, "managed-settings.json"),
    JSON.stringify({ sandbox: { bwrapPath: "/opt/bwrap" } }),
  );
  assert.deepEqual(
    await probeClaudeIsolationPolicies({
      managedSettingsDirectory: directory,
      execute: () => assert.fail("An isolation proof started."),
    }),
    {
      "read-only": "unavailable",
      "workspace-write": "unavailable",
      "local-commit": "unavailable",
    },
  );
});

test("retires storage after provider failure and interruption without hiding the failure", async () => {
  for (const interrupted of [false, true]) {
    const controller = new AbortController();
    let resource;
    let directory;
    const fixture = createFixture({
      handle({ call }) {
        if (call.file !== "claude" || !call.argumentsList.includes("-p"))
          return;
        directory = join(resource.root.path, resource.id);
        if (interrupted) controller.abort();
        throw processFailure(
          result({ error: true, output: "authentication failed" }),
        );
      },
    });
    await assert.rejects(
      fixture.adapter.run(
        request({
          signal: controller.signal,
          onResource: async (value) => {
            resource = value;
          },
        }),
      ),
      interrupted
        ? { name: "AbortError" }
        : hasCode("ERR_CLAUDE_AUTHENTICATION_UNAVAILABLE"),
    );
    assert.equal(resource, null);
    await assert.rejects(access(directory), { code: "ENOENT" });
  }
});

test("retains storage until process retirement and rejects replacement during owner recovery", async (t) => {
  let resource;
  const fixture = createFixture({
    async handle({ call }) {
      if (call.file !== "claude" || !call.argumentsList.includes("-p")) return;
      await call.options.onProcess(4242, {});
      throw Object.assign(new Error("unverifiable retirement"), {
        code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
      });
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        onProcess: async () => {},
        onResource: async (value) => {
          resource = value;
        },
      }),
    ),
    { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
  );
  assert.equal(resource.phase, "allocated");
  const directory = join(resource.root.path, resource.id);
  const moved = `${directory}-moved`;
  t.after(async () => {
    await rm(directory, { recursive: true, force: true });
    await rm(moved, { recursive: true, force: true });
  });
  // The runner calls recovery only after independently retiring the process.
  await rename(directory, moved);
  await mkdir(directory, { mode: 0o700 });
  await writeFile(join(directory, "unowned"), "preserve");
  await assert.rejects(
    recoverClaudeStorage({
      resource,
      storageForbiddenPaths: [PROJECT_PATH],
      onResource: async () => assert.fail("must retain ownership"),
    }),
    { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
  );
  assert.equal(await readFile(join(directory, "unowned"), "utf8"), "preserve");
  await rm(directory, { recursive: true });
  await rename(moved, directory);
  await recoverClaudeStorage({
    resource,
    storageForbiddenPaths: [PROJECT_PATH],
    onResource: async (value) => {
      resource = value;
    },
  });
  assert.equal(resource, null);
  await assert.rejects(access(directory), { code: "ENOENT" });
});

test("reports setup failure before launch with bounded not-started evidence", async () => {
  const fixture = createFixture();
  await assert.rejects(
    fixture.adapter.run(request({ storageForbiddenPaths: ["/tmp"] })),
    (cause) => {
      const failure = normalizeAdapterFailure("claude", cause);
      assert.equal(failure.code, "ERR_AGENT_ENVIRONMENT_PREPARATION");
      assert.equal(failure.failure.failureClass, "environment_preparation");
      assert.equal(failure.failure.effect, "none");
      assert.deepEqual(failure.launchRecovery, {
        failureClass: "environment_preparation",
        checkpoint: "initialize",
      });
      assert.equal(failure.recoverable, true);
      assert.equal(cause.cause, undefined);
      return true;
    },
  );
  assert.equal(turnCalls(fixture).length, 0);
});

test("cleanup failure does not replace an ambiguous writable outcome", async () => {
  let resource;
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p"))
        throw processFailure();
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        access: "workspace-write",
        onResource: async (value) => {
          if (value === null)
            throw new Error("cleanup acknowledgement unavailable");
          resource = value;
        },
      }),
    ),
    hasDiagnostic(
      "ERR_CLAUDE_PROCESS_INTERRUPTED",
      "writable_process_ambiguous",
    ),
  );
  await recoverClaudeStorage({
    resource,
    storageForbiddenPaths: [PROJECT_PATH],
    onResource: async (value) => {
      resource = value;
    },
  });
  assert.equal(resource, null);
});

test("runner can deny an already consumed fresh reconstruction allowance", async () => {
  const fixture = createFixture({
    handle({ call }) {
      if (call.file === "claude" && call.argumentsList.includes("-p"))
        throw processFailure(
          undefined,
          `No conversation found with session ID: ${SOURCE_SESSION}`,
        );
      return undefined;
    },
  });
  let reserved = 0;
  await assert.rejects(
    fixture.adapter.run(
      request({
        session: { mode: "continue", id: SOURCE_SESSION },
        onFreshSession: async () => {
          reserved++;
          return false;
        },
      }),
    ),
  );
  assert.equal(reserved, 1);
  assert.equal(turnCalls(fixture).length, 1);
});

test("commit readiness awaits the runner boundary before any constrained effect", async () => {
  const fixture = createFixture();
  const entered = Promise.withResolvers(),
    release = Promise.withResolvers();
  const controller = new AbortController();
  const attempt = fixture.adapter.run(
    request({
      access: "local-commit",
      authorizationId: "authorization-1",
      commit: {
        expectedHead: EXPECTED_HEAD,
        message: "test(scope): verify readiness",
      },
      signal: controller.signal,
      onCommitExecution: async () => {
        entered.resolve();
        await release.promise;
      },
    }),
  );
  await entered.promise;
  assert.equal(
    localCommitSandboxCalls(fixture).some(
      ({ options }) => options.ownershipMode === "native-sandbox-provider",
    ),
    false,
  );
  controller.abort(new Error("expired"));
  release.resolve();
  await assert.rejects(attempt, (cause) => cause.effectStarted === false);
  assert.equal(
    localCommitSandboxCalls(fixture).some(
      ({ options }) => options.ownershipMode === "native-sandbox-provider",
    ),
    false,
  );
});

const MAX_SETTINGS_BYTES = 128 * 1024 - 1;

function isTurnLaunch({ argumentsList }) {
  return argumentsList.includes("-p");
}

function assertPathFreeCapacityError(error, bytes, limit, lowerBound) {
  assert.ok(
    hasDiagnostic(
      "ERR_CLAUDE_SETTINGS_CAPACITY",
      "operation_settings_capacity",
    )(error),
  );
  assert.equal(
    error.message,
    `Claude inline settings launch requires ${lowerBound ? "at least " : ""}${bytes} bytes; the argument capacity is ${limit} bytes.`,
  );
  assert.doesNotMatch(error.message, /\//u);
  assert.equal(error.recoverable, false);
  return true;
}

// Distinct sibling roots supply bulk; a credential-shaped name tunes bytes.
// Long shared parents keep the root count, and inspection time, small.
async function settingsCapacityWorkspace(t) {
  const directory = await directoryWorkspace(t);
  const roots = { inputPaths: [], sourcePaths: [] };
  const parent = (kind) =>
    join(directory.root, kind, ...Array(3).fill("d".repeat(250)));
  for (const kind of ["inputs", "sources"])
    await mkdir(parent(kind), { recursive: true });
  const policy = async (count) => {
    for (const [field, kind] of [
      ["inputPaths", "inputs"],
      ["sourcePaths", "sources"],
    ])
      while (roots[field].length < count) {
        const path = join(
          parent(kind),
          `${String(roots[field].length).padStart(3, "0")}-${"r".repeat(200)}.md`,
        );
        await writeFile(path, "Sample.\n");
        roots[field].push(path);
      }
    return {
      ...directory.workspacePolicy,
      inputPaths: roots.inputPaths.slice(0, count),
      sourcePaths: roots.sourcePaths.slice(0, count),
    };
  };
  const launch = (workspacePolicy, padding) => {
    const fixture = createFixture({
      env: {
        PATH: process.env.PATH,
        HOME: directory.root,
        [`SAMPLE_${"A".repeat(padding)}_TOKEN`]: "sample",
      },
    });
    const records = [];
    const run = fixture.adapter.run(
      request({
        cwd: directory.cwd,
        workspacePolicy,
        onResource: async (value) => {
          records.push(value);
        },
      }),
    );
    return { fixture, records, run };
  };
  const measure = async (workspacePolicy, padding) => {
    const { fixture, run } = launch(workspacePolicy, padding);
    await run;
    const [call] = turnCalls(fixture);
    return { call, settings: option(call.argumentsList, "--settings") };
  };
  const bytes = async (count) =>
    Buffer.byteLength((await measure(await policy(count), 0)).settings);
  // Equal-length roots add equal bytes; callers assert the launched payload.
  const base = await bytes(1);
  const perRoot = (await bytes(2)) - base;
  const count = 1 + Math.floor((MAX_SETTINGS_BYTES - base) / perRoot);
  assert.ok(count > 1 && count <= 256);
  return {
    launch,
    measure,
    padding: MAX_SETTINGS_BYTES - base - (count - 1) * perRoot,
    workspacePolicy: await policy(count),
  };
}

test("Claude settings capacity is exact on the unowned argument route", async (t) => {
  const workspace = await settingsCapacityWorkspace(t);
  const { call, settings } = await workspace.measure(
    workspace.workspacePolicy,
    workspace.padding,
  );
  assert.equal(Buffer.byteLength(settings), MAX_SETTINGS_BYTES);
  const parsed = JSON.parse(settings);
  const roots = [
    ...workspace.workspacePolicy.inputPaths,
    ...workspace.workspacePolicy.sourcePaths,
  ];
  assert.equal(new Set(roots).size, roots.length);
  for (const root of roots) {
    for (const rule of PROTECTED_DIRECTORY_EDIT_DENIALS)
      assert.ok(
        parsed.permissions.deny.includes(
          rule.replace("/<protected-directory>", root),
        ),
      );
    assert.ok(parsed.sandbox.filesystem.denyWrite.includes(root));
  }
  assert.ok(parsed.sandbox.filesystem.denyWrite.includes(call.options.cwd));

  // One byte over: the lower bound fits, so storage is allocated and settled.
  const over = workspace.launch(
    workspace.workspacePolicy,
    workspace.padding + 1,
  );
  await assert.rejects(over.run, (error) => {
    assertPathFreeCapacityError(
      error,
      MAX_SETTINGS_BYTES + 1,
      MAX_SETTINGS_BYTES,
      false,
    );
    assert.deepEqual(error.failure, {
      failureClass: "operation_settings_capacity",
      checkpoint: "turn",
      outcome: "rejected",
      effect: "possible",
      retry: "terminal",
    });
    return true;
  });
  assert.equal(turnCalls(over.fixture).length, 0);
  assert.deepEqual(
    over.records.map((value) => value?.phase ?? null),
    ["allocating", "allocated", null],
  );
  const [allocation] = over.records;
  await assert.rejects(access(join(allocation.root.path, allocation.id)), {
    code: "ENOENT",
  });

  // The serialized storage entry and its separator are absent before allocation.
  const storageEntryBytes =
    Buffer.byteLength(JSON.stringify(call.options.cwd)) + 1;
  const early = workspace.launch(
    workspace.workspacePolicy,
    workspace.padding + storageEntryBytes + 1,
  );
  await assert.rejects(early.run, (error) =>
    assertPathFreeCapacityError(
      error,
      MAX_SETTINGS_BYTES + 1,
      MAX_SETTINGS_BYTES,
      true,
    ),
  );
  assert.deepEqual(early.records, []);
  assert.equal(turnCalls(early.fixture).length, 0);
});

const OWNED_SCHEMA_FILLER = (length) =>
  Object.freeze({
    type: "object",
    properties: {
      ok: { type: "boolean", description: "x".repeat(length) },
    },
    required: ["ok"],
    additionalProperties: false,
  });

function monitoredRequest(overrides = {}) {
  return request({ onProcess: async () => {}, ...overrides });
}

async function ownedTurnVector(overrides = {}) {
  const fixture = createFixture({ ownedCapacity: null });
  await fixture.adapter.run(monitoredRequest(overrides));
  return fixture.ownedCalls.find(isTurnLaunch).argumentsList;
}

test("owned Claude launches reject only settings-caused vector overflow", async () => {
  const vector = await ownedTurnVector();
  const bytes = ownedArgumentVectorBytes(vector);
  const exact = createFixture({ ownedCapacity: bytes });
  await exact.adapter.run(monitoredRequest());
  assert.deepEqual(
    exact.ownedCalls.map(({ file }) => file),
    ["git", "claude"],
  );
  assert.equal(
    ownedArgumentVectorBytes(exact.ownedCalls.find(isTurnLaunch).argumentsList),
    bytes,
  );

  const records = [];
  const over = createFixture({ ownedCapacity: bytes - 1 });
  await assert.rejects(
    over.adapter.run(
      monitoredRequest({
        onResource: async (value) => {
          records.push(value);
        },
      }),
    ),
    (error) => {
      assertPathFreeCapacityError(error, bytes, bytes - 1, false);
      assert.equal(error.failure.checkpoint, "turn");
      assert.equal(error.failure.retry, "terminal");
      return true;
    },
  );
  assert.deepEqual(
    over.ownedCalls.map(({ file }) => file),
    ["git"],
  );
  assert.equal(turnCalls(over).length, 0);
  assert.deepEqual(
    records.map((value) => value?.phase ?? null),
    ["allocating", "allocated", null],
  );
  await assert.rejects(access(join(records[0].root.path, records[0].id)), {
    code: "ENOENT",
  });

  // A vector that overflows even with minimal settings keeps the launch path.
  const schema = OWNED_SCHEMA_FILLER(4_096);
  const filled = await ownedTurnVector({ schema });
  const minimal = filled.with(filled.indexOf("--settings") + 1, "{}");
  const unrelated = createFixture({
    ownedCapacity: ownedArgumentVectorBytes(minimal) - 1,
  });
  await unrelated.adapter.run(monitoredRequest({ schema }));
  assert.equal(unrelated.ownedCalls.filter(isTurnLaunch).length, 1);
});

test("unknown owned capacity and unowned routes apply only the argument guard", async () => {
  const schema = OWNED_SCHEMA_FILLER(129_000);
  for (const [fixture, owned] of [
    [createFixture({ ownedCapacity: null }), true],
    // An injected executor without the owned option is never budgeted.
    [createFixture(), false],
  ]) {
    await fixture.adapter.run(monitoredRequest({ schema }));
    const [launched] = turnCalls(fixture);
    assert.ok(ownedArgumentVectorBytes(launched.argumentsList) > 131_071);
    assert.equal(fixture.ownedCalls.filter(isTurnLaunch).length, owned ? 1 : 0);
    await assert.rejects(
      fixture.adapter.run(
        monitoredRequest({ schema: OWNED_SCHEMA_FILLER(128 * 1024) }),
      ),
      (error) =>
        hasCode("ERR_INVALID_CLAUDE_OPTIONS")(error) &&
        error.diagnosticClass === undefined,
    );
    assert.equal(turnCalls(fixture).length, 1);
  }
});

test("Claude rejects invalid owned launch options at construction", () => {
  const execute = async () => ({ stdout: "", stderr: "" });
  for (const ownedLaunch of [
    null,
    [],
    "owned",
    { execute },
    { capacity: 1 },
    { execute, capacity: 1, extra: true },
    { execute: "execute", capacity: 1 },
    { execute, capacity: 0 },
    { execute, capacity: -1 },
    { execute, capacity: 1.5 },
    { execute, capacity: "1" },
    { execute, capacity: 2 ** 53 },
  ])
    assert.throws(
      () => createClaudeAdapter({ ownedLaunch }),
      hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
    );
  for (const capacity of [null, 1])
    assert.equal(
      createClaudeAdapter({ ownedLaunch: { execute, capacity } }).id,
      CLAUDE_BACKEND_ID,
    );
});

test("local-commit readiness over settings capacity never starts the executor", async () => {
  let commitExecutions = 0;
  const readiness = (extra = {}) =>
    monitoredRequest({
      access: "local-commit",
      authorizationId: "authorization-1",
      commit: {
        expectedHead: EXPECTED_HEAD,
        message: "feat(test): create commit",
      },
      onCommitExecution() {
        commitExecutions += 1;
      },
      ...extra,
    });
  let vector;
  const measuredStop = new ClaudeAdapterError("Readiness vector measured.");
  const measured = createFixture({
    ownedCapacity: null,
    handle({ call }) {
      if (call.file === "claude" && isTurnLaunch(call)) {
        vector = call.argumentsList;
        throw measuredStop;
      }
    },
  });
  await assert.rejects(measured.adapter.run(readiness()), (error) => {
    assert.equal(error, measuredStop);
    return true;
  });
  assert.equal(commitExecutions, 0);
  const capacity = ownedArgumentVectorBytes(vector) - 1;
  const fixture = createFixture({ ownedCapacity: capacity });
  await assert.rejects(fixture.adapter.run(readiness()), (error) => {
    assertPathFreeCapacityError(error, capacity + 1, capacity, false);
    assert.equal(error.effectStarted, false);
    assert.deepEqual(error.failure, {
      failureClass: "operation_settings_capacity",
      checkpoint: "commit",
      outcome: "rejected",
      effect: "none",
      retry: "terminal",
      commitExecutor: "not_started",
    });
    const normalized = normalizeAdapterFailure("claude", error);
    assert.equal(normalized.effectStarted, false);
    assert.equal(normalized.diagnosticClass, "operation_settings_capacity");
    return true;
  });
  assert.equal(turnCalls(fixture).length, 0);
  assert.equal(commitExecutions, 0);
  assert.equal(localCommitSandboxCalls(fixture).length, 1); // Capability probe only.
});
