import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import {
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough, Writable } from "node:stream";

import {
  CodexAdapterError,
  createCodexAdapter,
} from "../../src/agents/codex/index.js";
import { createWorkspaceService } from "../../src/workspace/index.js";

export const PROJECT_PATH = process.cwd();
export const HELP =
  "--disable\n--enable\n--listen\n--print-startup-config\n--strict-config\n";
export const CODEX_CORE_SHELL_ENVIRONMENT_NAMES = Object.freeze([
  "HOME",
  "LOGNAME",
  "PATH",
  "SHELL",
  "USER",
]);
export const OWNED_PROCESS_ENVIRONMENT_NAME = "AGENT_RUNNER_OWNED_PROCESS";

export function hasCode(code) {
  return (error) => error instanceof CodexAdapterError && error.code === code;
}

export function hasDiagnostic(code, diagnosticClass) {
  return (error) =>
    hasCode(code)(error) && error.diagnosticClass === diagnosticClass;
}

export function completedTurn(threadId, turnId, output = "done", items = []) {
  return {
    method: "turn/completed",
    params: {
      threadId,
      turn: {
        id: turnId,
        itemsView: "full",
        status: "completed",
        items: [...items, { type: "agentMessage", text: output }],
      },
    },
  };
}

export function isolatedConfiguration(shellEnvironment = {}) {
  return {
    features: {
      apps: false,
      artifact: false,
      browser_use: false,
      browser_use_external: false,
      browser_use_full_cdp_access: false,
      code_mode: false,
      code_mode_host: true,
      code_mode_only: false,
      computer_use: false,
      goals: false,
      guardian_approval: false,
      guardianv2: false,
      hooks: false,
      image_generation: false,
      in_app_browser: false,
      js_repl: false,
      memories: false,
      multi_agent: false,
      plugins: false,
      remote_plugin: false,
      shell_snapshot: false,
      skill_mcp_dependency_install: false,
    },
    memories: {
      generate_memories: false,
      use_memories: false,
    },
    mcp_servers: {
      "configured-server": { enabled: false },
    },
    notify: [],
    shell_environment_policy: {
      inherit: "all",
      ignore_default_excludes: false,
      exclude: [],
      set: shellEnvironment,
      include_only: [
        ...CODEX_CORE_SHELL_ENVIRONMENT_NAMES,
        OWNED_PROCESS_ENVIRONMENT_NAME,
        ...Object.keys(shellEnvironment),
      ],
      filters: null,
      experimental_use_profile: false,
    },
    web_search: "disabled",
  };
}

export function createFixture({
  clientAttribution,
  beforeOwnedCompletionFailure,
  closeError = false,
  closeOutput,
  closeStatus = [0, null],
  env,
  directoryPermissions,
  executeHandle,
  executeOwnedDiscovery,
  handle,
  help = HELP,
  ownedCompletionFailure,
  ownedOutcome,
  retainedOwnedContainment = false,
  sessionOperation,
  spawnError = false,
  spawnNative,
  storageCleanupError = false,
  storageCleanupResult,
  onStorageCleanup,
  allocateWorkspaceStorage,
  storagePreparationError = false,
  skipWorkspaceRetirementProof = false,
  unresponsiveFirstProcess = false,
  onClose,
  onSend,
  version = "0.147.0",
} = {}) {
  const executeCalls = [];
  const processes = [];
  const workspaceStorages = [];
  let pendingWorkspaceStorage;
  let nextTurn = 0;

  async function workspaceStorageFactory(options) {
    if (allocateWorkspaceStorage !== undefined) {
      pendingWorkspaceStorage = await allocateWorkspaceStorage(options);
      return pendingWorkspaceStorage;
    }
    if (storagePreparationError) {
      throw storagePreparationError instanceof Error
        ? storagePreparationError
        : new Error("test workspace storage preparation failure");
    }
    const index = workspaceStorages.length;
    const rootPath = `/tmp/agent-runner-codex-workspace-test-${index}`;
    const shellEnvironment = Object.freeze({
      TMPDIR: join(rootPath, "tmp"),
      XDG_CACHE_HOME: join(rootPath, "cache"),
      XDG_RUNTIME_DIR: join(rootPath, "runtime"),
    });
    const record = {
      abandonCalls: 0,
      cleanupCalls: 0,
      previousCleanupCalls: workspaceStorages.at(-1)?.cleanupCalls ?? null,
      rootPath,
      shellEnvironment,
    };
    const storage = Object.freeze({
      rootPath,
      shellEnvironment,
      async abandon() {
        record.abandonCalls += 1;
      },
      async cleanup() {
        record.cleanupCalls += 1;
        await onStorageCleanup?.();
        if (storageCleanupError) {
          throw storageCleanupError instanceof Error
            ? storageCleanupError
            : new Error("test workspace storage cleanup failure");
        }
        return storageCleanupResult;
      },
    });
    record.storage = storage;
    workspaceStorages.push(record);
    pendingWorkspaceStorage = record;
    return storage;
  }

  const execute = async (file, argumentsList, options) => {
    executeCalls.push({ file, argumentsList, options });
    const response = await executeHandle?.({ file, argumentsList, options });
    if (response !== undefined) {
      return response;
    }
    if (file === "git") {
      return { stdout: `${PROJECT_PATH}/.git\n.git\n`, stderr: "" };
    }
    if (argumentsList.includes("--version")) {
      return { stdout: `codex-cli ${version}\n`, stderr: "" };
    }
    if (argumentsList.includes("mcp")) {
      return {
        stdout: '[{"name":"configured-server","enabled":true}]',
        stderr: "",
      };
    }
    if (argumentsList[0] === "sandbox") {
      return { stdout: "agent-runner-local-commit-ok", stderr: "" };
    }
    return { stdout: help, stderr: "" };
  };

  const spawnProcess = (file, argumentsList, options) => {
    const processIndex = processes.length;
    const unresponsive = unresponsiveFirstProcess && processIndex === 0;
    const workspaceStorage = pendingWorkspaceStorage;
    pendingWorkspaceStorage = undefined;
    if (spawnError) {
      throw new Error("test app-server spawn failure");
    }
    const child = new EventEmitter();
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const messages = [];
    const outcome =
      ownedOutcome ??
      (workspaceStorage !== undefined &&
      !skipWorkspaceRetirementProof &&
      ownedCompletionFailure === undefined
        ? { type: "close", exitCode: closeStatus[0], signal: closeStatus[1] }
        : undefined);
    const ownedExit =
      outcome === undefined ? undefined : Promise.withResolvers();
    const { promise: retirement, resolve: retire } = Promise.withResolvers();
    let closed = false;

    function close() {
      if (closed) {
        return retirement;
      }
      closed = true;
      stdout.once("close", () => {
        if (outcome !== undefined && killCalls === 0)
          child.ownedOutcomeBeforeTermination = outcome;
        child.emit("close", ...closeStatus);
        ownedExit?.resolve({ outcome });
        retire();
      });
      if (closeOutput === "error") {
        stdout.destroy(new Error("test close output failure"));
      } else if (closeOutput === "truncated") {
        stdout.destroy();
      } else {
        stdout.end();
        stdout.resume();
      }
      stderr.end();
      return retirement;
    }

    function send(message) {
      const line = `${JSON.stringify(message)}\n`;
      stdout.write(line);
      onSend?.(line);
    }

    function defaultResponse(message) {
      const directorySelection =
        directoryPermissions === undefined
          ? {}
          : {
              activePermissionProfile: {
                id: "agent_runner_directory",
                extends: null,
              },
              cwd: options.cwd,
            };
      switch (message.method) {
        case "initialize":
          return { result: {} };
        case "model/list":
          return { result: { data: [{ id: "gpt-test" }], nextCursor: null } };
        case "config/read": {
          const config = isolatedConfiguration(
            workspaceStorage?.shellEnvironment,
          );
          Object.assign(config, directoryPermissions?.(workspaceStorage));
          return {
            result: {
              config,
            },
          };
        }
        case "thread/start":
          return {
            result: {
              ...directorySelection,
              thread: { id: `thread-${processIndex}` },
            },
          };
        case "thread/resume":
          return {
            result: {
              ...directorySelection,
              thread: { id: message.params.threadId },
            },
          };
        case "thread/fork":
          return {
            result: {
              ...directorySelection,
              thread: {
                id: `child-${processIndex}`,
                forkedFromId: message.params.threadId,
              },
            },
          };
        case "thread/compact/start":
          return {
            result: {},
            notification: completedTurn(
              message.params.threadId,
              `compact-${processIndex}`,
              "Compacted.",
              [{ type: "contextCompaction" }],
            ),
          };
        case "thread/name/set":
          return { result: {} };
        case "turn/start": {
          const turnId = `turn-${(nextTurn += 1)}`;
          return {
            result: { turn: { id: turnId } },
            notification: completedTurn(message.params.threadId, turnId),
          };
        }
        default:
          return undefined;
      }
    }

    async function receive(message) {
      messages.push(message);
      if (message.id === undefined) {
        return;
      }
      const response =
        (await handle?.({
          message,
          messages,
          processIndex,
        })) ?? defaultResponse(message);
      if (response?.pending === true) {
        return;
      }
      if (response?.stdoutError === true) {
        setImmediate(() => {
          stdout.emit("error", new Error("test stdout failure"));
        });
        return;
      }
      if (response?.stdinError === true) {
        setImmediate(() =>
          child.stdin.emit("error", new Error("test stdin fault")),
        );
        return;
      }
      if (response?.close === true) {
        close();
        return;
      }
      if (Buffer.isBuffer(response)) {
        stdout.write(response);
        return;
      }
      if (response?.envelope !== undefined) {
        send({ id: message.id, ...response.envelope });
        return;
      }
      if (response?.error !== undefined) {
        send({ id: message.id, error: response.error });
        return;
      }
      if (response?.result !== undefined) {
        send({ id: message.id, result: response.result });
        if (response.closeAfterResult === true) setImmediate(close);
        if (response.notification !== undefined) {
          const notifications = Array.isArray(response.notification)
            ? response.notification
            : [response.notification];
          for (const notification of notifications) {
            send(notification);
          }
        }
        return;
      }
      send({
        id: message.id,
        error: { code: -32601, message: "unsupported test request" },
      });
    }

    let input = "";
    let killCalls = 0;
    child.stdin = new Writable({
      write(chunk, _encoding, callback) {
        input += chunk.toString("utf8");
        const lines = input.split("\n");
        input = lines.pop();
        Promise.all(
          lines.filter(Boolean).map((line) => receive(JSON.parse(line))),
        ).then(() => callback(), callback);
      },
      final(callback) {
        onClose?.(send, (source) => stdout.write(source));
        callback();
        if (
          !retainedOwnedContainment &&
          !unresponsive &&
          closeOutput !== "on-kill"
        )
          close();
      },
    });
    if (closeError) {
      child.stdin.end = () => {
        throw new Error("test cleanup failure");
      };
    }
    child.stdout = stdout;
    child.stderr = stderr;
    child.kill = () => {
      killCalls += 1;
      if (!unresponsive) close();
      return !unresponsive;
    };
    if (ownedExit !== undefined) {
      child.ownedCompletion = Promise.resolve()
        .then(() => options.onProcess(987_654))
        .then(() => ownedExit.promise)
        .then(async (completion) => {
          await options.onProcess(null);
          return completion;
        });
    } else if (ownedCompletionFailure !== undefined) {
      const completionState = {
        observed: false,
        observedBeforeRejection: false,
      };
      child.ownedCompletion = Promise.resolve()
        .then(() => options.onProcess(987_654))
        .then(async () => {
          if (beforeOwnedCompletionFailure !== undefined)
            await beforeOwnedCompletionFailure();
          child.ownedContainmentRetained = retainedOwnedContainment;
          if (!retainedOwnedContainment) await options.onProcess(null);
          completionState.observedBeforeRejection = completionState.observed;
          throw ownedCompletionFailure;
        });
      child.ownedCompletion.catch = function observe(...argumentsList) {
        completionState.observed = true;
        return Promise.prototype.catch.apply(this, argumentsList);
      };
      child.ownedCompletionState = completionState;
    }
    processes.push({
      close,
      send,
      file,
      argumentsList,
      messages,
      killCalls: () => killCalls,
      ownedCompletionState: child.ownedCompletionState,
      options,
      workspaceStorage,
    });
    return child;
  };

  return {
    adapter: createCodexAdapter({
      ...(clientAttribution === undefined ? {} : { clientAttribution }),
      env,
      execute,
      ...(executeOwnedDiscovery === undefined ? {} : { executeOwnedDiscovery }),
      sessionOperation,
      spawnProcess: spawnNative ?? spawnProcess,
      workspaceStorageFactory,
    }),
    executeCalls,
    processes,
    workspaceStorages,
  };
}

export function request(overrides = {}) {
  return {
    access: "read-only",
    cwd: PROJECT_PATH,
    prompt: "Inspect the repository.",
    ...overrides,
  };
}

export async function directoryWorkspace(
  t,
  { outputName = "results", sourceName = "reference.md" } = {},
) {
  const root = await realpath(
    await mkdtemp(join(tmpdir(), "agent-runner-directory-")),
  );
  t.after(() => rm(root, { force: true, recursive: true }));
  const cwd = join(root, "workspace");
  const output = join(cwd, outputName);
  const source = join(root, sourceName);
  const input = join(cwd, "input.md");
  const configuration = join(root, "configuration.json");
  const control = join(cwd, ".codex");
  await mkdir(output, { recursive: true });
  await mkdir(control);
  await writeFile(source, "Reference\n");
  await writeFile(input, "Input\n");
  await writeFile(configuration, "{}\n");
  const workspacePolicy = {
    kind: "directory",
    workspacePath: cwd,
    stateRoot: join(root, "state"),
    inputPaths: [input],
    sourcePaths: [source],
    outputPaths: [output],
    configurationPaths: [configuration],
    taskPath: join(root, "task"),
    artifactPaths: [join(root, "artifacts")],
    infrastructurePaths: [join(root, "infrastructure")],
  };
  await mkdir(workspacePolicy.taskPath);
  const { kind: _kind, ...declarations } = workspacePolicy;
  const inspection = await createWorkspaceService().inspect(declarations);
  function permissions(access, storage) {
    return {
      default_permissions: "agent_runner_directory",
      permissions: {
        agent_runner_directory: {
          filesystem: {
            ":root": "read",
            ":workspace_roots": { ".": "read" },
            ...(access === "workspace-write" ? { [output]: "write" } : {}),
            ...(storage ? { [storage.rootPath]: "write" } : {}),
            ...Object.fromEntries(
              inspection.protectedPaths.map((path) => [path, "read"]),
            ),
          },
          network: { enabled: false },
        },
      },
    };
  }
  return {
    cwd,
    output,
    input,
    source,
    configuration,
    control,
    workspacePolicy,
    permissions,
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

export function withDirectoryDefaults(configuration) {
  const effective = structuredClone(configuration);
  const profile = effective.permissions.agent_runner_directory;
  Object.assign(profile, {
    description: null,
    extends: null,
    workspace_roots: null,
  });
  profile.filesystem.glob_scan_max_depth = null;
  Object.assign(profile.network, {
    proxy_url: null,
    enable_socks5: null,
    socks_url: null,
    enable_socks5_udp: null,
    allow_upstream_proxy: null,
    dangerously_allow_non_loopback_proxy: null,
    dangerously_allow_all_unix_sockets: null,
    mode: null,
    domains: null,
    unix_sockets: null,
    allow_local_binding: null,
    mitm: null,
    transparent_tcp: null,
  });
  return effective;
}

export async function assertDirectoryMutationRejected(t, target) {
  const directory = await scopedDirectoryWorkspace(t);
  const access =
    target === "read-only-output" ? "read-only" : "workspace-write";
  const fixture = createFixture({
    version: "0.167.0",
    directoryPermissions: (storage) =>
      withDirectoryDefaults(directory.permissions(access, storage)),
    async handle({ message }) {
      if (message.method !== "turn/start") return;
      const path =
        target === "control"
          ? join(directory.control, "changed")
          : target === "read-only-output"
            ? join(directory.output, "changed")
            : directory[target];
      if (target === "selectedFile") {
        const replacement = join(directory.output, "replacement.md");
        await writeFile(replacement, await readFile(path));
        await rename(replacement, path);
      } else if (target !== "reported-move")
        await writeFile(path, "Unauthorized change\n");
      return {
        result: { turn: { id: "mutation" } },
        notification: completedTurn(
          message.params.threadId,
          "mutation",
          "done",
          target === "reported-move"
            ? [
                {
                  type: "fileChange",
                  status: "completed",
                  changes: [
                    {
                      path: "results/report.md",
                      kind: { type: "update", move_path: directory.source },
                      diff: "",
                    },
                  ],
                },
              ]
            : [],
        ),
      };
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        cwd: directory.cwd,
        workspacePolicy: directory.workspacePolicy,
        access,
      }),
    ),
    hasDiagnostic("ERR_CODEX_ISOLATION", "isolation_workspace_policy"),
  );
  assert.equal(fixture.processes.length, 1);
  if (access === "workspace-write")
    assert.equal(fixture.workspaceStorages[0].cleanupCalls, 1);
  else assert.equal(fixture.workspaceStorages.length, 0);
}
