import { execFile as executeFileCallback } from "node:child_process";
import {
  mkdir,
  mkdtemp,
  realpath,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, parse } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
  ClaudeAdapterError,
  createClaudeAdapter,
} from "../../src/agents/claude/index.js";
import { UNAVAILABLE_STORAGE_EVIDENCE } from "../support/claude-storage-evidence.js";

const CHECKOUT = fileURLToPath(new URL("../../", import.meta.url));

export const PROJECT_PATH = process.cwd();
export const EXPECTED_HEAD = "a".repeat(40);

export const SOURCE_SESSION = "11111111-1111-4111-8111-111111111111";
export const CHILD_SESSION = "22222222-2222-4222-8222-222222222222";
export const FRESH_SESSION = "33333333-3333-4333-8333-333333333333";

export const COMMAND_LAUNCHER_TOKEN =
  "AGENT_RUNNER_CLAUDE_COMMAND_LAUNCHER_TOKEN";
export const executeFile = promisify(executeFileCallback);
export const HELP = [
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

export const READ_ONLY_TOOLS = "Bash,Read,Glob,Grep";

export function hasCode(code) {
  return (error) => error instanceof ClaudeAdapterError && error.code === code;
}

export function result({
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

export function processFailure(payload, stderr = "") {
  return Object.assign(new Error("process failed"), {
    stdout: payload === undefined ? "" : JSON.stringify(payload),
    stderr,
  });
}

export function option(argumentsList, name) {
  const index = argumentsList.indexOf(name);
  return index === -1 ? undefined : argumentsList[index + 1];
}

export function isNativeSandboxProbe({ file, argumentsList }) {
  return (
    file === process.execPath &&
    argumentsList.includes("apply-seccomp") &&
    argumentsList.includes("--cap-drop")
  );
}

export function isRunnerBoundaryProbe({ file, argumentsList }) {
  return (
    parse(file).base === "bwrap" &&
    argumentsList.some(
      (argument) =>
        typeof argument === "string" &&
        argument.includes("agent-runner-claude-isolation-ok"),
    )
  );
}

export function isCommandShell(file) {
  return parse(dirname(file)).base === ".agent-runner-shell";
}

export function isIsolationProbe({ file, argumentsList }) {
  return (
    isNativeSandboxProbe({ file, argumentsList }) ||
    isRunnerBoundaryProbe({ file, argumentsList })
  );
}

export function isProbeRepositorySetup({ file, argumentsList }) {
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

export function refusal(stage) {
  return `agent-runner-claude-command: refused stage=${stage}\n`;
}

export function claudeArguments({ file, argumentsList }) {
  return file === "claude" ? argumentsList : null;
}

export function turnCalls(fixture) {
  return fixture.calls.filter(
    (call) => claudeArguments(call)?.includes("-p") === true,
  );
}

export function fallbackAccess(argumentsList) {
  return ["read-only", "workspace-write", "local-commit"].find((access) =>
    argumentsList.some(
      (argument) =>
        typeof argument === "string" && argument.includes(`'${access}'`),
    ),
  );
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

function refuseUnprovedCommand() {
  throw Object.assign(new Error("Command shell requires the launcher proof."), {
    code: 125,
  });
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

export function createFixture({
  architecture = "x64",
  claudeBinary,
  clientAttribution,
  createAdapter = createClaudeAdapter,
  env,
  handle,
  help = HELP,
  nativeSandbox = true,
  executeCommandShell = refuseUnprovedCommand,
  executeFallbackLauncher = false,
  fallbackSandbox = true,
  ownedCapacity,
  probeOutput = "agent-runner-claude-commit-ok",
  platform = "linux",
  storageEvidence = UNAVAILABLE_STORAGE_EVIDENCE,
  version = "2.1.233",
} = {}) {
  const calls = [];
  const ownedCalls = [];
  const socketServers = [];
  let turnIndex = 0;
  const execute = async (file, argumentsList, options) => {
    if (isCommandShell(file))
      return executeCommandShell(file, argumentsList, options);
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
  const adapter = createAdapter({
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
    storageEvidence,
  });
  return { adapter, calls, ownedCalls, socketServers };
}

export function request(overrides = {}) {
  return {
    access: "read-only",
    cwd: PROJECT_PATH,
    prompt: "Inspect the repository.",
    ...overrides,
  };
}

function within(root, path) {
  return path === root || path.startsWith(`${root}/`);
}

async function directoryFixtureRoot() {
  const checkout = await realpath(CHECKOUT);
  let parent = await realpath(tmpdir());
  // Production discovers enclosing checkout controls and scans their Git
  // metadata, so keep synthetic directory projects outside this checkout.
  if (within(checkout, parent)) {
    parent = await realpath("/tmp");
    if (within(checkout, parent)) {
      throw new Error(
        "No temporary directory outside the checkout for Claude directory fixtures.",
      );
    }
  }
  return mkdtemp(join(parent, "claude-directory-"));
}

export async function directoryWorkspace(t) {
  const root = await directoryFixtureRoot();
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

export async function scopedDirectoryWorkspace(t) {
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

// Claude prepares a declared directory read-only for every access: the
// workspace appears only as the exact reservation, never as a write grant.
export function directoryCommandArguments(directory, native) {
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
