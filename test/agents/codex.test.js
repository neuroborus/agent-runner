import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import { lstatSync, mkdirSync, renameSync, writeFileSync } from "node:fs";
import {
  access,
  mkdir,
  lstat,
  mkdtemp,
  readFile,
  readdir,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join, parse } from "node:path";
import { PassThrough, Writable } from "node:stream";
import test from "node:test";
import {
  bindScratchExecutable,
  createOwnershipDiagnostic,
} from "../../src/platform/index.js";
import {
  createInactivityCoordinator,
  createInactivityWatchdog,
} from "../../src/runner/inactivity.js";
import { createStopMonitor } from "../../src/runner/stops.js";
import { createRunStore } from "../../src/state/index.js";
import { createWorkspaceService } from "../../src/workspace/index.js";

import { largeFinalizationResult } from "../support/index.js";
import packageMetadata from "../../package.json" with { type: "json" };
import * as auditSchemas from "../../pipelines/audit/src/schemas.js";
import * as planAuthoringSchemas from "../../pipelines/plan-authoring/src/schemas.js";
import * as planExecutionSchemas from "../../pipelines/plan-execution/src/schemas.js";
import * as planExecutionBootstrapUnitSchemas from "../../pipelines/plan-execution/src/bootstrap-unit-schemas.js";
import * as polishingSchemas from "../../pipelines/polishing/src/schemas.js";
import {
  CODEX_BACKEND_ID,
  CodexAdapterError,
  CodexWorkspaceStorageError,
  createCodexAdapter,
  createCodexWorkspaceStorage,
} from "../../src/agents/codex/index.js";
import { assertDirectoryConfiguration } from "../../src/agents/codex/directory-policy.js";
import {
  AgentBoundaryError,
  AUTHENTICATION_REQUIRED_DISPOSITION,
  CATALOG_VALIDATED_MODEL,
  OUTPUT_EXHAUSTED_DISPOSITION,
  STRUCTURED_OUTPUT_FAILURE_CLASS,
  isAdapterDiagnosticClass,
  normalizeAdapterFailure,
  createCapabilityProof,
  terminalAdapterDiagnostic,
} from "../../src/agents/index.js";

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

const SESSION_NAMING = Object.freeze({
  runId: "11111111-1111-4111-8111-111111111111",
  project: "sample",
  pipeline: "audit",
  role: "auditor",
});
const HELP =
  "--disable\n--enable\n--listen\n--print-startup-config\n--strict-config\n";
const PROFILE_VALIDATION = Object.freeze([
  "app-server",
  "--strict-config",
  "--print-startup-config",
]);

function isProfileValidation(argumentsList) {
  return argumentsList.includes("--print-startup-config");
}
const CODEX_CORE_SHELL_ENVIRONMENT_NAMES = Object.freeze([
  "HOME",
  "LOGNAME",
  "PATH",
  "SHELL",
  "USER",
]);
const OWNED_PROCESS_ENVIRONMENT_NAME = "AGENT_RUNNER_OWNED_PROCESS";
const STRICT_SCHEMA = Object.freeze({
  type: "object",
  properties: {
    ok: { type: "boolean" },
  },
  required: ["ok"],
  additionalProperties: false,
});

function hasCode(code) {
  return (error) => error instanceof CodexAdapterError && error.code === code;
}

function hasDiagnostic(code, diagnosticClass) {
  return (error) =>
    hasCode(code)(error) && error.diagnosticClass === diagnosticClass;
}

function hasFailureClass(code, failureClass) {
  return (error) => hasCode(code)(error) && error.failureClass === failureClass;
}

function hasStorageError(error) {
  return error instanceof CodexWorkspaceStorageError;
}

test("normalizes finite adapter diagnostics at the root agent boundary", () => {
  const sensitiveMarker = "DO_NOT_RETAIN_NATIVE_PROVIDER_TEXT";
  const nativeFailure = Object.assign(new Error(sensitiveMarker), {
    code: "ERR_CODEX_ISOLATION",
    diagnosticClass: "operation_multi_agent",
    nativeResponse: sensitiveMarker,
    prompt: sensitiveMarker,
  });
  const normalized = normalizeAdapterFailure("codex", nativeFailure);

  assert.ok(normalized instanceof AgentBoundaryError);
  assert.equal(
    normalized.message,
    "Agent backend turn failed: ERR_CODEX_ISOLATION (operation_multi_agent).",
  );
  assert.equal(normalized.code, "ERR_CODEX_ISOLATION");
  assert.equal(normalized.diagnosticClass, "operation_multi_agent");
  assert.equal(normalized.cause, undefined);
  assert.equal(normalized.nativeResponse, undefined);
  assert.equal(normalized.prompt, undefined);
  assert.equal(
    normalizeAdapterFailure(
      "codex",
      Object.assign(new Error(sensitiveMarker), {
        diagnosticClass: "native_provider_value",
      }),
    ).diagnosticClass,
    undefined,
  );
});

function completedTurn(threadId, turnId, output = "done", items = []) {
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

function failedTurn(threadId, turnId, error, items = []) {
  return {
    method: "turn/completed",
    params: {
      threadId,
      turn: {
        id: turnId,
        itemsView: "full",
        status: "failed",
        error,
        items,
      },
    },
  };
}

function httpClientErrorMessage({
  status = "400 Bad Request",
  type = "invalid_request_error",
  param = "DO_NOT_RETAIN_SCHEMA_PATH",
  code = "invalid_json_schema",
  message = type === "authentication_error"
    ? "DO_NOT_RETAIN_NATIVE_MESSAGE: invalid API key."
    : type === "permission_error"
      ? "DO_NOT_RETAIN_NATIVE_MESSAGE: permission denied."
      : "DO_NOT_RETAIN_NATIVE_MESSAGE: finalizationFindingIds uses unsupported uniqueItems.",
  pretty = false,
} = {}) {
  const body = JSON.stringify(
    {
      error: {
        message,
        type,
        param,
        code,
      },
    },
    null,
    pretty ? 2 : undefined,
  );
  return `unexpected status ${status}: ${pretty ? `\n${body}\n` : body}`;
}

function isolatedConfiguration(shellEnvironment = {}) {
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

function createFixture({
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
      spawnProcess: spawnNative ?? spawnProcess,
      workspaceStorageFactory,
    }),
    executeCalls,
    processes,
    workspaceStorages,
  };
}

function request(overrides = {}) {
  return {
    access: "read-only",
    cwd: PROJECT_PATH,
    prompt: "Inspect the repository.",
    ...overrides,
  };
}

test("names only new Codex children after acknowledgement and before model work", async () => {
  for (const mode of [undefined, "fork", "continue"]) {
    const created = [];
    const events = [];
    const fixture = createFixture({
      version: "0.164.0",
      handle({ message }) {
        if (message.method === "thread/name/set") {
          events.push("name");
          assert.equal(created.length, 1);
          assert.deepEqual(message.params, {
            threadId: created[0],
            name: `[${SESSION_NAMING.runId}] sample / audit / auditor`,
          });
        }
        if (message.method === "turn/start") {
          events.push("turn");
          assert.equal(created.length, mode === "continue" ? 0 : 1);
        }
      },
    });
    const response = await fixture.adapter.run(
      request({
        ...(mode ? { session: { mode, id: "source" } } : {}),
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
      mode === "continue"
        ? ["turn"]
        : ["acknowledged", "name", "named", "turn"],
    );
  }
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start")
        assert.fail("Unacknowledged child cannot start a turn");
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        onSessionCreated: async () => {
          throw new Error("controlled acknowledgement failure");
        },
      }),
    ),
  );
  assert.equal(fixture.processes.length, 1);
});

test("Codex naming bounds the description, keeps the full UUID and never prefixes an inherited title", async () => {
  let name;
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "thread/fork")
        return {
          result: {
            thread: {
              id: "opaque-child",
              forkedFromId: "source",
              name: `[${SESSION_NAMING.runId}] Edited source title`,
            },
          },
        };
      if (message.method === "thread/name/set") name = message.params.name;
    },
  });
  await fixture.adapter.run(
    request({
      session: { mode: "fork", id: "source" },
      sessionNaming: { ...SESSION_NAMING, project: "🌱".repeat(128) },
      onSessionCreated: async () => {},
    }),
  );
  assert.equal(name, `[${SESSION_NAMING.runId}] ${"🌱".repeat(128)}`);
  assert.equal([...name].length, 167);
  assert.doesNotMatch(name, /Edited source title/u);
});

test("Codex naming requires a creation acknowledgement before provider effects", async () => {
  const fixture = createFixture();
  await assert.rejects(
    fixture.adapter.run(request({ sessionNaming: SESSION_NAMING })),
    hasCode("ERR_INVALID_CODEX_OPTIONS"),
  );
  assert.equal(fixture.executeCalls.length, 0);
  assert.equal(fixture.processes.length, 0);
});

test("Codex metadata rejection is bounded and does not replay the original turn", async () => {
  for (const [code, expected] of [
    [-32601, "unsupported"],
    [-32602, "rejected"],
    [-32603, "rejected"],
  ]) {
    const diagnoses = [],
      observations = [];
    let turns = 0;
    const fixture = createFixture({
      handle({ message }) {
        if (message.method === "thread/name/set")
          return {
            error: {
              code,
              message: "DO_NOT_RETAIN_NATIVE_TITLE_OR_AUTHENTICATION_DATA",
            },
          };
        if (message.method === "turn/start") turns++;
      },
    });
    await fixture.adapter.run(
      request({
        sessionNaming: SESSION_NAMING,
        onSessionCreated: async () => {},
        onSessionNaming: async (value) => diagnoses.push(value),
        onObservation: (value) => observations.push(value),
        onFreshSession: () =>
          assert.fail("Naming rejection cannot reserve reconstruction"),
      }),
    );
    assert.deepEqual(diagnoses, [{ status: expected }]);
    assert.equal(fixture.processes.length, 1);
    assert.equal(turns, 1);
    assert.equal(observations.length, 1);
    assert.equal(observations[0].attempt, 1);
    assert.doesNotMatch(JSON.stringify(diagnoses), /DO_NOT_RETAIN/u);
  }
});

test("Codex naming transport loss retains the child and stops before model or commit effects", async () => {
  for (const access of ["read-only", "workspace-write", "local-commit"]) {
    for (const mode of [undefined, "fork"]) {
      const created = [],
        diagnoses = [],
        observations = [];
      const fixture = createFixture({
        handle({ message }) {
          if (message.method === "thread/name/set") return { close: true };
          if (message.method === "turn/start")
            assert.fail("Lost naming transport cannot start a turn");
        },
      });
      await assert.rejects(
        fixture.adapter.run(
          request({
            access,
            ...(mode ? { session: { mode, id: "source" } } : {}),
            ...(access === "local-commit"
              ? {
                  authorizationId: "authorization-1",
                  commit: {
                    expectedHead: EXPECTED_HEAD,
                    message: "test(scope): verify readiness",
                  },
                  onCommitExecution: () =>
                    assert.fail("Naming cannot start the constrained commit"),
                }
              : {}),
            sessionNaming: SESSION_NAMING,
            onSessionCreated: async (id) => created.push(id),
            onSessionNaming: async (value) => diagnoses.push(value),
            onObservation: (value) => observations.push(value),
            onFreshSession: () =>
              assert.fail("Naming cannot reserve reconstruction"),
          }),
        ),
        (cause) => {
          assert.equal(cause.code, "ERR_CODEX_SESSION_NAMING_UNAVAILABLE");
          assert.equal(cause.recoverable, true);
          const failure = normalizeAdapterFailure("codex", cause);
          assert.equal(failure.launchRecovery, undefined);
          assert.equal(failure.failure.availabilityReason, undefined);
          assert.equal(
            failure.failure.failureClass,
            "app_server_unexpected_close",
          );
          assert.equal(failure.failure.outcome, "rejected");
          assert.deepEqual(failure.failure.processOutcome, { exitCode: 0 });
          if (access === "local-commit")
            assert.equal(cause.effectStarted, false);
          assert.doesNotMatch(JSON.stringify(failure), /thread-0/u);
          return true;
        },
      );
      assert.deepEqual(created, [mode === "fork" ? "child-0" : "thread-0"]);
      assert.deepEqual(diagnoses, [{ status: "unavailable" }]);
      assert.deepEqual(observations, []);
      assert.equal(fixture.processes.length, 1);
    }
  }
});

test("Codex stops if its transport closes while the naming diagnosis is recorded", async () => {
  const diagnoses = [];
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start")
        assert.fail("Closed naming transport cannot start work");
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        sessionNaming: SESSION_NAMING,
        onSessionCreated: async () => {},
        onSessionNaming: async (value) => {
          diagnoses.push(value);
          await fixture.processes[0].close();
        },
        onFreshSession: () =>
          assert.fail("Closing transport cannot replay naming"),
      }),
    ),
    (cause) => {
      assert.equal(cause.code, "ERR_CODEX_SESSION_NAMING_UNAVAILABLE");
      assert.equal(cause.failure.failureClass, "app_server_unexpected_close");
      assert.deepEqual(cause.failure.processOutcome, { exitCode: 0 });
      return true;
    },
  );
  assert.deepEqual(diagnoses, [{ status: "named" }]);
  assert.equal(fixture.processes.length, 1);
});

test("Codex preserves pre-turn fork and resume loss without changing session retry eligibility", async (t) => {
  for (const [mode, method, code, transient] of [
    ["fork", "thread/fork", "ERR_CODEX_SOURCE_SESSION_UNAVAILABLE", false],
    ["continue", "thread/resume", "ERR_CODEX_SESSION_UNAVAILABLE", true],
  ]) {
    await t.test(mode, async () => {
      let reconstructions = 0;
      const fixture = createFixture({
        closeStatus: [17, null],
        handle({ message }) {
          if (message.method === method) return { close: true };
          if (message.method === "turn/start")
            assert.fail("The lost session transport cannot start a turn.");
        },
      });
      await assert.rejects(
        fixture.adapter.run(
          request({
            session: { mode, id: "synthetic-session" },
            onFreshSession() {
              reconstructions++;
              return false;
            },
          }),
        ),
        (cause) => {
          const error = normalizeAdapterFailure("codex", cause);
          assert.equal(error.code, code);
          assert.deepEqual(error.failure, {
            failureClass: "app_server_unexpected_close",
            checkpoint: "turn",
            outcome: "rejected",
            effect: "possible",
            retry: transient ? "transient" : "terminal",
            processOutcome: { exitCode: 17 },
          });
          return true;
        },
      );
      assert.equal(reconstructions, Number(transient));
      assert.equal(fixture.processes.length, 1);
    });
  }
});

test("Codex metadata rejection preserves one authorized commit readiness and effect", async () => {
  let turns = 0,
    commits = 0;
  const diagnoses = [];
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "thread/name/set")
        return { error: { code: -32603, message: "metadata rejected" } };
      if (message.method === "turn/start") {
        turns++;
        return {
          result: { turn: { id: "ready" } },
          notification: completedTurn(
            message.params.threadId,
            "ready",
            '{"ready":true}',
          ),
        };
      }
    },
  });
  await fixture.adapter.run(
    request({
      access: "local-commit",
      authorizationId: "authorization-1",
      commit: {
        expectedHead: EXPECTED_HEAD,
        message: "test(scope): verify readiness",
      },
      sessionNaming: SESSION_NAMING,
      onSessionCreated: async () => {},
      onSessionNaming: async (value) => diagnoses.push(value),
      onCommitExecution: async () => {
        commits++;
      },
    }),
  );
  assert.deepEqual(diagnoses, [{ status: "rejected" }]);
  assert.equal(turns, 1);
  assert.equal(commits, 1);
  assert.equal(fixture.processes.length, 1);
});

test("Codex rejects unverified creation and malformed naming results without replacement", async () => {
  for (const thread of [
    { id: "source", forkedFromId: "source" },
    { id: "child", forkedFromId: "unrelated" },
    { id: "bad\nchild", forkedFromId: "source" },
  ]) {
    const fixture = createFixture({
      handle({ message }) {
        if (message.method === "thread/fork") return { result: { thread } };
        if (["thread/name/set", "turn/start"].includes(message.method))
          assert.fail("Unverified child cannot be named or used");
      },
    });
    await assert.rejects(
      fixture.adapter.run(
        request({
          session: { mode: "fork", id: "source" },
          sessionNaming: SESSION_NAMING,
          onSessionCreated: () =>
            assert.fail("Unverified child cannot be acknowledged"),
        }),
      ),
      hasCode("ERR_CODEX_PROTOCOL"),
    );
    assert.equal(fixture.processes.length, 1);
  }
  const diagnoses = [];
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "thread/name/set") return { result: [] };
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        sessionNaming: SESSION_NAMING,
        onSessionCreated: async () => {},
        onSessionNaming: async (value) => diagnoses.push(value),
      }),
    ),
    hasCode("ERR_CODEX_SESSION_NAMING_UNAVAILABLE"),
  );
  assert.deepEqual(diagnoses, [{ status: "unavailable" }]);
  assert.equal(fixture.processes.length, 1);
});

test("fresh Codex reconstruction names only the newly acknowledged replacement", async () => {
  const created = [],
    diagnoses = [];
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "thread/resume")
        return { error: { code: -32000, message: "missing" } };
    },
  });
  await fixture.adapter.run(
    request({
      session: { mode: "continue", id: "edited-existing-thread" },
      sessionNaming: SESSION_NAMING,
      onSessionCreated: async (id) => created.push(id),
      onSessionNaming: async (value) => diagnoses.push(value),
    }),
  );
  assert.deepEqual(created, ["thread-1"]);
  assert.deepEqual(diagnoses, [{ status: "named" }]);
  const named = fixture.processes.flatMap(({ messages }) =>
    messages.filter(({ method }) => method === "thread/name/set"),
  );
  assert.deepEqual(
    named.map(({ params }) => params.threadId),
    created,
  );
  assert.equal(fixture.processes.length, 2);
});

test("admits exact binary source reads without granting temporary writes or starting a turn", async (t) => {
  const directory = await realpath(
    await mkdtemp(join(tmpdir(), "agent-runner-source-access-")),
  );
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, "blob");
  const alias = join(directory, "alias");
  await writeFile(path, Buffer.from([0, 255, 128]));
  await symlink(path, alias);
  const fixture = createFixture();
  const readable = (paths) =>
    fixture.adapter.canReadFiles({ access: "workspace-write", paths });
  assert.equal(await readable([path]), true);
  assert.equal(await readable([path, join(directory, "missing")]), false);
  assert.equal(await readable([alias]), false);
  assert.equal(await readable([directory]), false);
  assert.equal(await readable([]), false);
  assert.equal(fixture.processes.length, 0);
  assert.equal(fixture.workspaceStorages.length, 0);
});

test("accepts one exact finalization read and rejects broader declarations before launching", async (t) => {
  const directory = await realpath(
    await mkdtemp(join(tmpdir(), "codex-finalization-")),
  );
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, "RUNNER.md");
  await writeFile(path, "Run checks.\n");
  const fixture = createFixture();
  for (const readPaths of [[directory], ["relative.md"], [path, path], []]) {
    await assert.rejects(fixture.adapter.run(request({ readPaths })));
  }
  assert.equal(fixture.processes.length, 0);
  await fixture.adapter.run(request({ readPaths: [path] }));
  assert.equal(fixture.processes.length, 1);
});

test("accepts a bounded required-check inventory without using it", async () => {
  const fixture = createFixture();
  const inventory = Array.from(
    { length: 512 },
    (_, index) => `${String(index).padStart(3, "0")}${"x".repeat(3_997)}`,
  );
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
      hasCode("ERR_INVALID_CODEX_OPTIONS"),
    );
  assert.equal(fixture.processes.length, 0);
  await fixture.adapter.run(request({ requiredCheckCommands: inventory }));
  assert.equal(fixture.processes.length, 1);
  assert.doesNotMatch(
    JSON.stringify([fixture.executeCalls, fixture.processes]),
    /x{3997}/u,
  );
});

test("reports bounded Codex observations across pre-reply and late terminal notifications", async () => {
  const entered = Promise.withResolvers();
  const observations = [];
  let lateUsage;
  const fixture = createFixture({
    onClose: (send) => send(lateUsage),
    handle({ message }) {
      if (message.method === "turn/start") {
        entered.resolve(message);
        return { pending: true };
      }
    },
  });
  await assert.rejects(
    fixture.adapter.run(request({ onObservation: true })),
    hasCode("ERR_INVALID_CODEX_OPTIONS"),
  );
  const running = fixture.adapter.run(
    request({ onObservation: (value) => observations.push(value) }),
  );
  const message = await entered.promise;
  const { send } = fixture.processes[0];
  const threadId = message.params.threadId;
  const turnId = "observed-turn";
  const usage = (outputTokens, overrides = {}) => ({
    method: "thread/tokenUsage/updated",
    params: {
      threadId,
      turnId,
      tokenUsage: {
        last: {
          inputTokens: 10,
          cachedInputTokens: 4,
          outputTokens,
          reasoningOutputTokens: 2,
          totalTokens: 10 + outputTokens,
        },
        total: {
          inputTokens: 100,
          cachedInputTokens: 40,
          outputTokens: 30,
          reasoningOutputTokens: 20,
          totalTokens: 130,
        },
        modelContextWindow: 1000,
      },
      ...overrides,
    },
  });
  lateUsage = usage(6);
  send(usage(3));
  send(usage(99, { turnId: "stale-turn" }));
  send({ id: message.id, result: { turn: { id: turnId } } });
  const item = {
    id: "command",
    type: "commandExecution",
    command: "private-command",
    status: "completed",
  };
  for (let index = 0; index < 2; index++)
    send({ method: "item/completed", params: { threadId, turnId, item } });
  send(completedTurn(threadId, turnId));
  send(usage(4));
  send(usage(90, { threadId: "unrelated-thread" }));
  send(usage(Number.MAX_SAFE_INTEGER + 1));
  const stale = usage(5);
  stale.params.tokenUsage.total.outputTokens = 29;
  send(stale);
  assert.equal((await running).output, "done");
  assert.equal(observations.length, 1);
  const observed = observations[0];
  assert.equal(observed.last.outputTokens, 6);
  assert.equal(observed.cumulative.outputTokens, 30);
  assert.equal(observed.cumulative.reasoningOutputTokens, 20);
  assert.equal(observed.last.cacheWriteInputTokens, null);
  assert.equal(observed.commandCompletions, 1);
  assert.equal(observed.accounting, "reported");
  assert.equal(observed.contextCapacity, 1000);
  assert.doesNotMatch(
    JSON.stringify(observations),
    /observed-turn|private-command|thread-0/u,
  );
  const invalidClose = createFixture({ onClose: (send) => send(null) });
  await assert.rejects(
    invalidClose.adapter.run(
      request({
        onObservation() {
          throw new Error("private-observer-error");
        },
      }),
    ),
    (error) => {
      assert.equal(error.code, "ERR_CODEX_PROTOCOL");
      assert.equal(error.message, "Codex emitted an invalid protocol message.");
      return true;
    },
  );
});

test("contains late shutdown frames and preserves the first protocol failure", async () => {
  const serverRequest = { id: 99, method: "unexpected/request", params: {} };
  for (const [frames, items, expectedCode] of [
    [[serverRequest], [], "ERR_CODEX_PROTOCOL"],
    [[null, serverRequest], [], "ERR_CODEX_PROTOCOL"],
    [["private-native-usage\n", serverRequest], [], "ERR_CODEX_PROTOCOL"],
    [
      [serverRequest],
      [{ type: "subAgentActivity", kind: "spawned" }],
      "ERR_CODEX_ISOLATION",
    ],
  ]) {
    const escaped = [];
    const events = [];
    const observations = [];
    const fixture = createFixture({
      handle({ message }) {
        if (message.method === "turn/start")
          return {
            result: { turn: { id: "turn" } },
            notification: [
              {
                method: "item/started",
                params: {
                  threadId: message.params.threadId,
                  turnId: "turn",
                  item: {
                    id: "command",
                    type: "commandExecution",
                    command: "inspect",
                    status: "inProgress",
                  },
                },
              },
              completedTurn(message.params.threadId, "turn", "done", items),
            ],
          };
      },
      onClose(send, sendRaw) {
        for (const frame of frames) {
          try {
            if (typeof frame === "string") sendRaw(frame);
            else send(frame);
          } catch (cause) {
            escaped.push(cause);
          }
        }
      },
    });
    await assert.rejects(
      fixture.adapter.run(
        request({
          access: "workspace-write",
          onProgress: (value) => events.push(value),
          onObservation(value) {
            observations.push(value);
            throw new Error("private-observer-error");
          },
        }),
      ),
      (error) => {
        assert.equal(error.code, expectedCode);
        if (frames[0] === null)
          assert.equal(
            error.message,
            "Codex emitted an invalid protocol message.",
          );
        if (typeof frames[0] === "string") {
          assert.equal(error.message, "Codex emitted invalid JSONL.");
          assert.equal(error.cause, undefined);
        }
        return true;
      },
    );
    assert.deepEqual(escaped, []);
    assert.equal(events.at(-1).activeCommands, 0);
    assert.equal(observations[0].commandCompletions, 0);
    assert.equal(fixture.processes.length, 1);
    assert.ok(fixture.processes[0].killCalls() > 0);
    assert.equal(fixture.workspaceStorages[0].cleanupCalls, 1);
  }
});

test("reports only correlated Codex semantic and overlapping command progress", async () => {
  const entered = Promise.withResolvers();
  const events = [];
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start") {
        entered.resolve(message);
        return { pending: true };
      }
    },
  });
  await assert.rejects(
    fixture.adapter.run(request({ onProgress: true })),
    hasCode("ERR_INVALID_CODEX_OPTIONS"),
  );
  const running = fixture.adapter.run(
    request({ onProgress: (event) => events.push(event) }),
  );
  const message = await entered.promise;
  const { send } = fixture.processes[0];
  const threadId = message.params.threadId;
  const turnId = "progress-turn";
  const command = (method, id, status) =>
    send({
      method,
      params: {
        threadId,
        turnId,
        item: {
          id,
          type: "commandExecution",
          command: "private-command",
          status,
        },
      },
    });
  try {
    command("item/started", "first", "inProgress");
    command("item/started", "second", "inProgress");
    command("item/started", "first", "inProgress");
    assert.deepEqual(events, []);
    send({ id: message.id, result: { turn: { id: turnId } } });
    assert.deepEqual(
      events.map(({ activeCommands }) => activeCommands),
      [1, 2],
    );
    for (const params of [
      { threadId, turnId, itemId: "message", delta: 1 },
      {
        threadId: "unrelated",
        turnId,
        itemId: "message",
        delta: "private-output",
      },
      {
        threadId,
        turnId: "old-turn",
        itemId: "message",
        delta: "private-output",
      },
    ])
      send({ method: "item/agentMessage/delta", params });
    send({
      method: "item/commandExecution/outputDelta",
      params: { threadId, turnId, itemId: "first", delta: "private-output" },
    });
    send({ method: "heartbeat", params: { threadId, turnId } });
    command("item/completed", "unknown", "completed");
    const fileItem = { id: "file", type: "fileChange", changes: [] };
    send({
      method: "item/completed",
      params: {
        threadId,
        turnId,
        item: { ...fileItem, id: "first", status: "completed" },
      },
    });
    for (const [method, status] of [
      ["item/started", "completed"],
      ["item/completed", "inProgress"],
    ])
      send({
        method,
        params: { threadId, turnId, item: { ...fileItem, status } },
      });
    assert.equal(events.length, 2);
    for (const [method, status] of [
      ["item/started", "inProgress"],
      ["item/completed", "completed"],
    ])
      send({
        method,
        params: { threadId, turnId, item: { ...fileItem, status } },
      });
    command("item/completed", "second", "completed");
    command("item/started", "second", "inProgress");
    send({
      method: "item/agentMessage/delta",
      params: { threadId, turnId, itemId: "message", delta: "private-output" },
    });
    command("item/completed", "first", "completed");
  } finally {
    send(completedTurn(threadId, turnId));
  }
  assert.equal((await running).output, "done");
  assert.deepEqual(
    events.map(({ kind, activeCommands }) => [kind, activeCommands]),
    [
      ["local-command-started", 1],
      ["local-command-started", 2],
      ["local-tool-started", 2],
      ["local-tool-completed", 2],
      ["local-command-completed", 1],
      ["semantic", 1],
      ["local-command-completed", 0],
      ["semantic", 0],
    ],
  );
  for (const event of events) {
    assert.ok(Object.isFrozen(event));
    assert.deepEqual(Object.keys(event), ["kind", "activeCommands"]);
  }
  assert.doesNotMatch(
    JSON.stringify(events),
    /private-|progress-turn|first|second/u,
  );
});

test("retires Codex command activity before the existing fresh recovery", async () => {
  const events = [];
  const observations = [];
  const fixture = createFixture({
    handle({ message, processIndex }) {
      if (message.method !== "turn/start" || processIndex !== 0) return;
      const threadId = message.params.threadId;
      return {
        result: { turn: { id: "failed" } },
        notification: [
          {
            method: "item/started",
            params: {
              threadId,
              turnId: "failed",
              item: {
                id: "command",
                type: "commandExecution",
                command: "inspection",
                status: "inProgress",
              },
            },
          },
          failedTurn(threadId, "failed", { codexErrorInfo: "other" }),
        ],
      };
    },
  });
  await fixture.adapter.run(
    request({
      onProgress: (event) => events.push(event),
      onObservation: (value) => observations.push(value),
    }),
  );
  assert.deepEqual(
    observations.map(({ attempt, kind, accounting, commandCompletions }) => [
      attempt,
      kind,
      accounting,
      commandCompletions,
    ]),
    [
      [1, "primary", "missing", 0],
      [2, "recovery", "missing", 0],
    ],
  );
  assert.equal(fixture.processes.length, 2);
  assert.deepEqual(
    events.map(({ kind, activeCommands }) => [kind, activeCommands]),
    [
      ["local-command-started", 1],
      ["semantic", 1],
      ["local-command-completed", 0],
      ["semantic", 0],
    ],
  );
});

test("redacts Codex retirement observer errors without replacing provider failures", async (t) => {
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
          handle({ message }) {
            if (message.method !== "turn/start") return;
            const threadId = message.params.threadId;
            return {
              result: { turn: { id: "turn" } },
              notification: [
                {
                  method: "item/started",
                  params: {
                    threadId,
                    turnId: "turn",
                    item: {
                      id: "command",
                      type: "commandExecution",
                      command: "inspection",
                      status: "inProgress",
                    },
                  },
                },
                failed
                  ? failedTurn(threadId, "turn", {
                      codexErrorInfo: "usageLimitExceeded",
                    })
                  : completedTurn(threadId, "turn"),
              ],
            };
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
              hasCode(failed ? "ERR_CODEX_USAGE_LIMIT" : "ERR_CODEX_PROTOCOL")(
                error,
              ),
            );
            assert.doesNotMatch(error.message, /private-observer-error/u);
            assert.equal(error.cause, undefined);
            return true;
          },
        );
        assert.equal(fixture.processes.length, 1);
      },
    );
});

test("maps portable Codex effort across sessions and commit readiness", async () => {
  for (const effort of ["low", "medium", "high", "xhigh", "max"]) {
    for (const mode of [undefined, "continue", "fork"]) {
      const fixture = createFixture();
      await fixture.adapter.run(
        request({
          effort,
          model: "gpt-test",
          ...(mode === undefined ? {} : { session: { id: "source", mode } }),
        }),
      );
      const process = fixture.processes[0];
      assert.ok(
        process.argumentsList.includes(`model_reasoning_effort="${effort}"`),
      );
      assert.equal(
        process.messages.find(({ method }) => method === "turn/start").params
          .effort,
        effort,
      );
    }
  }
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start")
        return {
          result: { turn: { id: "ready" } },
          notification: completedTurn(
            message.params.threadId,
            "ready",
            '{"ready":true}',
          ),
        };
    },
  });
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
  assert.equal(
    fixture.processes[0].messages.find(({ method }) => method === "turn/start")
      .params.effort,
    "max",
  );
});

test("validates explicit Codex effort capabilities without model work", async () => {
  const unsupportedCli = createFixture({ version: "0.146.0" });
  await assert.rejects(
    unsupportedCli.adapter.probe({ effort: "high" }),
    hasDiagnostic("ERR_UNSUPPORTED_EFFORT", "effort_unsupported"),
  );
  assert.equal(unsupportedCli.processes.length, 0);
  for (const model of ["gpt-test", "current"]) {
    const fixture = createFixture({
      handle({ message }) {
        if (message.method === "model/list")
          return {
            result: {
              data: [
                {
                  id: "gpt-test",
                  isDefault: true,
                  supportedReasoningEfforts: [{ reasoningEffort: "high" }],
                },
              ],
              nextCursor: null,
            },
          };
      },
    });
    await assert.rejects(
      fixture.adapter.run(request({ model, effort: "max" })),
      hasCode("ERR_UNSUPPORTED_EFFORT"),
    );
    assert.equal(fixture.processes.length, 1);
    assert.equal(
      fixture.processes[0].messages.some(
        ({ method }) => method === "turn/start",
      ),
      false,
    );
  }
});

test("only a complete valid Codex catalog miss proves that the turn did not start", async () => {
  const duplicateFields = {
    "duplicate-cursor": String.raw`"data":[],"nextCursor":"continue","next\u0043ursor":null`,
    "duplicate-models":
      '"data":[{"id":"private-selection"}],"data":[],"nextCursor":null',
    "duplicate-model-id":
      '"data":[{"id":"private-selection","id":"other-model"}],"nextCursor":null',
  };
  const malformedFinalEntries = {
    "nul-model-id": { id: "bad\0id" },
    "unpaired-surrogate-id": { id: "malformed-model\uD800" },
    "unpaired-surrogate-alias": {
      id: "other-model",
      model: "malformed-model\uDC00",
    },
  };
  for (const kind of [
    "complete",
    "capped",
    "malformed",
    "missing-cursor",
    "invalid-utf8",
    "unpaired-surrogate-cursor",
    "malformed-shutdown",
    "duplicate-response",
    ...Object.keys(duplicateFields),
    ...Object.keys(malformedFinalEntries),
  ]) {
    let pages = 0;
    const fixture = createFixture({
      onClose(_send, sendRaw) {
        if (kind === "malformed-shutdown") sendRaw("private native output\n");
      },
      handle({ message }) {
        if (message.method !== "model/list") return;
        pages++;
        if (pages === 2 && kind === "duplicate-response") {
          return Buffer.from(
            `{"id":${message.id},"result":{"data":[],"nextCursor":null}}\n` +
              `{"id":${message.id},"result":{"data":[{"id":"private-selection"}],"nextCursor":null}}\n`,
          );
        }
        if (pages === 2 && Object.hasOwn(duplicateFields, kind)) {
          return Buffer.from(
            `{"id":${message.id},"result":{${duplicateFields[kind]}}}\n`,
          );
        }
        if (kind === "invalid-utf8" && pages === 2) {
          const frame = Buffer.from(
            `${JSON.stringify({
              id: message.id,
              result: { data: [{ id: "malformed-model?" }], nextCursor: null },
            })}\n`,
          );
          frame[frame.indexOf("?")] = 0xff;
          return frame;
        }
        const entry = (pages === 2
          ? malformedFinalEntries[kind]
          : undefined) ?? {
          id: "other-model-\u{1F680}",
          description: 'Text with a quoted JSON fragment such as "data": [].',
        };
        const cursor =
          kind === "unpaired-surrogate-cursor"
            ? "page-\uD800"
            : `page-${pages}`;
        return {
          result: {
            data: kind === "malformed" ? [null] : [entry],
            ...(kind === "missing-cursor"
              ? {}
              : {
                  nextCursor: kind === "capped" || pages === 1 ? cursor : null,
                }),
          },
        };
      },
    });
    await assert.rejects(
      fixture.adapter.run(request({ model: "private-selection" })),
      (cause) => {
        const error = normalizeAdapterFailure("codex", cause);
        assert.equal(error.failure.checkpoint, "turn");
        assert.equal(error.failure.retry, "terminal");
        assert.equal(
          error.diagnosticClass,
          kind === "complete" ? "model_unavailable" : "model_catalog_invalid",
          kind,
        );
        assert.equal(
          error.failure.effect,
          kind === "complete" ? "none" : "possible",
        );
        assert.doesNotMatch(
          cause.message + error.message,
          /private-selection|malformed-model|private native output/u,
        );
        return true;
      },
    );
    assert.equal(
      pages,
      {
        complete: 2,
        capped: 32,
        malformed: 1,
        "missing-cursor": 1,
        "unpaired-surrogate-cursor": 1,
      }[kind] ?? 2,
    );
    assert.equal(fixture.processes.length, 1);
    assert.ok(
      fixture.processes[0].messages.every(
        ({ method }) => !method.startsWith("thread/"),
      ),
    );
  }
});

test("invalid Codex model selection preserves pre-executor COMMIT proof without availability eligibility", async () => {
  for (const kind of [
    "missing-result",
    "malformed-error",
    "conflicting-result",
    "missing-id",
    "null-id",
    "unmatched-id",
    "result-with-null-method",
    "result-with-request-method",
    "error-with-request-method",
    "malformed",
    "capped",
    "effort",
  ]) {
    let pages = 0;
    const controller = new AbortController();
    const fixture = createFixture({
      onClose() {
        if (kind === "capped") controller.abort();
      },
      handle({ message, processIndex }) {
        // Close if the malformed response gets mistaken for a server request.
        if (message.error?.code === -32601) return { close: true };
        if (message.method !== "model/list") return;
        pages++;
        if (kind === "missing-result") return { envelope: {} };
        if (kind === "malformed-error") return { error: "private payload" };
        if (kind === "conflicting-result")
          return {
            envelope: {
              result: { data: [], nextCursor: null },
              error: { code: -32603, message: "private payload" },
            },
          };
        if (kind.endsWith("-id")) {
          const server = fixture.processes[processIndex];
          const id = {
            "missing-id": undefined,
            "null-id": null,
            "unmatched-id": message.id + 1,
          }[kind];
          server.send({ id, result: { data: [], nextCursor: null } });
          server.close();
          return { pending: true };
        }
        if (kind.startsWith("result-with-"))
          return {
            envelope: {
              method:
                kind === "result-with-null-method" ? null : "server/request",
              result: { data: [], nextCursor: null },
            },
          };
        if (kind === "error-with-request-method")
          return {
            envelope: {
              method: "server/request",
              error: { code: -32603, message: "private payload" },
            },
          };
        return {
          result: {
            data:
              kind === "malformed"
                ? [null]
                : kind === "effort"
                  ? [
                      {
                        id: "gpt-test",
                        supportedReasoningEfforts: [{ reasoningEffort: "low" }],
                      },
                    ]
                  : [],
            nextCursor: kind === "capped" ? `page-${pages}` : null,
          },
        };
      },
    });
    await assert.rejects(
      fixture.adapter.run(
        request({
          access: "local-commit",
          signal: controller.signal,
          model: "gpt-test",
          effort: "high",
          authorizationId: "commit-1",
          commit: {
            expectedHead: EXPECTED_HEAD,
            message: "fix(test): reject invalid model selection",
          },
        }),
      ),
      (cause) => {
        const error = normalizeAdapterFailure("codex", cause);
        const failureClass =
          kind === "effort" ? "effort_unsupported" : "model_catalog_invalid";
        assert.deepEqual(
          error.failure,
          {
            failureClass,
            checkpoint: "commit",
            outcome: "rejected",
            effect: "none",
            retry: "terminal",
            commitExecutor: "not_started",
          },
          kind,
        );
        assert.doesNotMatch(cause.message + error.message, /private payload/u);
        return true;
      },
    );
    assert.equal(pages, kind === "capped" ? 32 : 1);
    assert.equal(controller.signal.aborted, kind === "capped");
    assert.ok(
      fixture.processes[0].messages.every(
        ({ method }) => !method.startsWith("thread/"),
      ),
    );
    assert.ok(fixture.executeCalls.every(({ file }) => file !== "git"));
  }
});

test("Codex catalog absence during native recovery leaves possible effects", async () => {
  const model = "gpt-test-\u{1F680}\uFFFD";
  let queries = 0;
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "model/list")
        return {
          result: {
            data: ++queries === 2 ? [] : [{ id: model }],
            nextCursor: null,
          },
        };
      if (message.method === "thread/resume")
        return { error: { code: -32000, message: "missing" } };
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        model,
        session: { mode: "continue", id: "source" },
      }),
    ),
    (error) =>
      error.failure.failureClass === "model_unavailable" &&
      error.failure.checkpoint === "turn" &&
      error.failure.effect === "possible",
  );
  assert.equal(queries, 2);
  const result = await fixture.adapter.run(request({ model }));
  assert.equal(result[CATALOG_VALIDATED_MODEL], model);
  assert.doesNotMatch(JSON.stringify(result), /catalog-validated/u);
});

test("a repeated catalog response during shutdown prevents model attestation", async () => {
  let catalogRequestId;
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "model/list") catalogRequestId = message.id;
    },
    onClose(send) {
      send({ id: catalogRequestId, result: { data: [], nextCursor: null } });
    },
  });
  await assert.rejects(
    fixture.adapter.run(request({ model: "gpt-test" })),
    hasDiagnostic("ERR_CODEX_PROTOCOL", "model_catalog_invalid"),
  );
  assert.ok(
    fixture.processes[0].messages.some(({ method }) => method === "turn/start"),
  );
});

test("unexpected messages during shutdown invalidate a provisional catalog miss", async (t) => {
  const result = { data: [{ id: "gpt-test" }], nextCursor: null };
  for (const [name, response] of [
    ["unknown ID", { id: 99, result }],
    ["missing ID", { result }],
    [
      "reroute without a selected thread",
      {
        method: "model/rerouted",
        params: {
          threadId: "unknown-thread",
          turnId: "unknown-turn",
          fromModel: "gpt-test",
          toModel: "gpt-other",
          reason: "test",
        },
      },
    ],
  ]) {
    await t.test(name, async () => {
      const fixture = createFixture({
        handle({ message }) {
          if (message.method === "model/list")
            return { result: { data: [], nextCursor: null } };
        },
        onClose(send) {
          send(response);
        },
      });
      await assert.rejects(
        fixture.adapter.run(request({ model: "gpt-test" })),
        hasDiagnostic("ERR_CODEX_PROTOCOL", "model_catalog_invalid"),
      );
      assert.ok(
        fixture.processes[0].messages.every(
          ({ method }) => !method.startsWith("thread/"),
        ),
      );
    });
  }
});

test("checks effort against the effective resumed Codex model", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "thread/resume")
        return {
          result: {
            model: "session-model",
            thread: { id: message.params.threadId },
          },
        };
      if (message.method === "model/list")
        return {
          result: {
            data: [
              {
                id: "default-model",
                isDefault: true,
                supportedReasoningEfforts: [{ reasoningEffort: "high" }],
              },
              {
                id: "session-model",
                supportedReasoningEfforts: [{ reasoningEffort: "xhigh" }],
              },
            ],
            nextCursor: null,
          },
        };
    },
  });
  await fixture.adapter.run(
    request({ effort: "xhigh", session: { id: "source", mode: "continue" } }),
  );
  assert.equal(
    fixture.processes[0].messages.find(({ method }) => method === "turn/start")
      .params.effort,
    "xhigh",
  );
});

test("preserves Codex effort during fresh reconstruction and compaction", async () => {
  for (const recovery of ["fresh", "compact"]) {
    let turns = 0;
    const fixture = createFixture({
      handle({ message }) {
        if (recovery === "fresh" && message.method === "thread/resume")
          return { error: { code: -32000, message: "session unavailable" } };
        if (
          recovery === "compact" &&
          message.method === "turn/start" &&
          turns++ === 0
        )
          return {
            result: { turn: { id: "full" } },
            notification: failedTurn(message.params.threadId, "full", {
              codexErrorInfo: "contextWindowExceeded",
            }),
          };
      },
    });
    await fixture.adapter.run(
      request({ effort: "high", session: { id: "source", mode: "continue" } }),
    );
    for (const process of fixture.processes) {
      assert.ok(
        process.argumentsList.includes('model_reasoning_effort="high"'),
      );
      for (const message of process.messages.filter(
        ({ method }) => method === "turn/start",
      ))
        assert.equal(message.params.effort, "high");
    }
    assert.equal(recovery === "fresh" ? fixture.processes.length : turns, 2);
  }
});

test("limits a single-native-turn Codex request to one native turn", async () => {
  for (const [error, code] of [
    ["contextWindowExceeded", "ERR_CODEX_CONTEXT_RECOVERY_FAILED"],
    ["serverOverloaded", "ERR_CODEX_TURN_INTERRUPTED"],
  ]) {
    const fixture = createFixture({
      handle({ message }) {
        if (message.method !== "turn/start") return undefined;
        const notification = failedTurn(message.params.threadId, "single", {
          codexErrorInfo: error,
        });
        if (error === "serverOverloaded")
          notification.params.turn.status = "interrupted";
        return { result: { turn: { id: "single" } }, notification };
      },
    });
    let freshSessions = 0;
    await assert.rejects(
      fixture.adapter.run(
        request({
          singleNativeTurn: true,
          session: { id: "source", mode: "continue" },
          onFreshSession: () => {
            freshSessions += 1;
          },
        }),
      ),
      hasCode(code),
    );
    assert.equal(fixture.processes.length, 1, error);
    assert.equal(freshSessions, 0, error);
    const methods = fixture.processes[0].messages.map(({ method }) => method);
    assert.equal(methods.filter((method) => method === "turn/start").length, 1);
    assert.ok(!methods.includes("thread/compact/start"));
  }
  await assert.rejects(
    createFixture().adapter.run(request({ singleNativeTurn: "true" })),
    hasCode("ERR_INVALID_CODEX_OPTIONS"),
  );
});

test("defers effort support for an unlisted inherited Codex model", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "thread/start")
        return {
          result: {
            model: "private-native-default",
            thread: { id: "native-thread" },
          },
        };
    },
  });
  await fixture.adapter.run(request({ effort: "high" }));
  assert.equal(
    fixture.processes[0].messages.find(({ method }) => method === "turn/start")
      .params.effort,
    "high",
  );
});

test("keeps Codex effort setup rejection out of MCP availability retry", async () => {
  const fixture = createFixture({
    executeHandle({ argumentsList }) {
      if (argumentsList.includes("mcp"))
        throw Object.assign(new Error("private"), {
          stderr: "Invalid model_reasoning_effort: xhigh",
        });
    },
  });
  await assert.rejects(
    fixture.adapter.run(request({ effort: "high" })),
    hasCode("ERR_UNSUPPORTED_EFFORT"),
  );
  assert.equal(
    fixture.executeCalls.filter(({ argumentsList }) =>
      argumentsList.includes("mcp"),
    ).length,
    1,
  );
  assert.equal(fixture.processes.length, 0);
});

test("normalizes Codex effort rejections without retry or raw diagnostics", async () => {
  for (const [method, code] of [
    ["thread/start", -32602],
    ["thread/resume", -32602],
    ["thread/resume", -32603],
    ["thread/fork", -32602],
    ["turn/start", -32602],
    ["turn/completed", null],
  ]) {
    const fixture = createFixture({
      handle({ message }) {
        const text =
          "Unsupported reasoning effort xhigh for this model PRIVATE_NATIVE_DETAIL";
        if (message.method === method)
          return { error: { code, message: text } };
        if (method === "turn/completed" && message.method === "turn/start")
          return {
            result: { turn: { id: "rejected" } },
            notification: failedTurn(message.params.threadId, "rejected", {
              codexErrorInfo: "other",
              message: `unexpected status 400 Bad Request: ${JSON.stringify({ error: { message: text, type: "invalid_request_error", param: "reasoning.effort", code: "unsupported_parameter" } })}`,
            }),
          };
      },
    });
    await assert.rejects(
      fixture.adapter.run(
        request({
          effort: "xhigh",
          ...(method === "thread/resume" || method === "thread/fork"
            ? {
                session: {
                  id: "source",
                  mode: method === "thread/fork" ? "fork" : "continue",
                },
              }
            : {}),
        }),
      ),
      (error) => {
        assert.ok(
          hasDiagnostic("ERR_UNSUPPORTED_EFFORT", "effort_unsupported")(error),
        );
        assert.equal(error.recoverable, false);
        assert.equal(error.cause, undefined);
        const normalized = normalizeAdapterFailure("codex", error);
        assert.equal(normalized.code, "ERR_UNSUPPORTED_EFFORT");
        assert.equal(normalized.diagnosticClass, "effort_unsupported");
        assert.doesNotMatch(
          JSON.stringify(normalized),
          /PRIVATE_NATIVE_DETAIL/u,
        );
        return true;
      },
    );
    assert.equal(fixture.processes.length, 1);
  }
});

test("marks only Codex native-sandbox executions as provider-owned", async () => {
  const fixture = createFixture();
  await fixture.adapter.run(request({ onProcess: async () => {} }));

  assert.equal(
    fixture.processes[0].options.ownershipMode,
    "native-sandbox-provider",
  );
  const discovery = fixture.executeCalls.find(({ argumentsList }) =>
    argumentsList.includes("mcp"),
  );
  assert.equal(discovery.options.ownershipMode, undefined);
});

test(
  "observes early owned completion failure and preserves teardown",
  { timeout: 5_000 },
  async () => {
    const failure = Object.assign(new Error("owned completion failed"), {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    });
    const fixture = createFixture({
      ownedCompletionFailure: failure,
      onClose(send) {
        send(null);
        send({ id: 99, method: "unexpected/request", params: {} });
      },
    });
    const registrations = [];

    await assert.rejects(
      fixture.adapter.run(
        request({
          onProcess: async (pid) => registrations.push(pid),
          onObservation() {
            throw new Error("private-observer-error");
          },
        }),
      ),
      (cause) => cause === failure,
    );
    assert.equal(
      fixture.processes[0].ownedCompletionState.observedBeforeRejection,
      true,
    );
    assert.deepEqual(registrations, [987_654, null]);
  },
);

test(
  "propagates owned completion failure while the protocol remains open",
  { timeout: 5_000 },
  async () => {
    const failure = Object.assign(new Error("owned completion failed"), {
      code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    });
    const timeoutFailure = new Error("owned completion failure timed out");
    const fixture = createFixture({
      ownedCompletionFailure: failure,
      retainedOwnedContainment: true,
      handle({ message }) {
        if (message.method === "initialize") {
          return { pending: true };
        }
        return undefined;
      },
    });
    let timeout;

    try {
      await assert.rejects(
        Promise.race([
          fixture.adapter.run(request({ onProcess: async () => {} })),
          new Promise((_, reject) => {
            timeout = setTimeout(() => reject(timeoutFailure), 1_000);
          }),
        ]),
        (cause) => cause === failure,
      );
    } finally {
      clearTimeout(timeout);
    }
    assert.equal(
      fixture.processes[0].messages.some(
        ({ method }) => method === "initialize",
      ),
      true,
    );
    assert.equal(fixture.processes[0].killCalls(), 0);
  },
);

test("managed read-only shutdown reports unverified retirement after protocol failure", async () => {
  const failure = Object.assign(
    new Error("Retirement could not be verified."),
    { code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE" },
  );
  const shutdown = Promise.withResolvers();
  const registrations = [];
  const fixture = createFixture({
    beforeOwnedCompletionFailure: () => shutdown.promise,
    ownedCompletionFailure: failure,
    retainedOwnedContainment: true,
    handle({ message }) {
      if (message.method === "initialize") return Buffer.from("invalid JSON\n");
    },
    onClose() {
      void fixture.processes[0].close();
      shutdown.resolve();
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({ onProcess: async (pid) => registrations.push(pid) }),
    ),
    (cause) => cause === failure,
  );
  assert.deepEqual(registrations, [987_654]);
});

test("creates and cleans owner-confined Codex workspace storage", async (t) => {
  const parentPath = await mkdtemp(
    join(tmpdir(), "agent-runner-codex-storage-parent-"),
  );
  t.after(() => rm(parentPath, { force: true, recursive: true }));
  const first = await createCodexWorkspaceStorage({ parentPath });
  const second = await createCodexWorkspaceStorage({ parentPath });

  assert.notEqual(first.rootPath, second.rootPath);
  assert.deepEqual(first.shellEnvironment, {
    TMPDIR: join(first.rootPath, "tmp"),
    XDG_CACHE_HOME: join(first.rootPath, "cache"),
    XDG_RUNTIME_DIR: join(first.rootPath, "runtime"),
  });
  for (const path of [
    first.rootPath,
    ...Object.values(first.shellEnvironment),
  ]) {
    const metadata = await lstat(path);
    assert.equal(metadata.isDirectory(), true);
    assert.equal(metadata.uid, process.geteuid());
    assert.equal(metadata.mode & 0o777, 0o700);
  }

  await first.cleanup();
  await first.cleanup();
  await second.cleanup();
  await assert.rejects(access(first.rootPath), { code: "ENOENT" });
  await assert.rejects(access(second.rootPath), { code: "ENOENT" });
});

test("rejects escaping preparation and unsafe workspace cleanup", async (t) => {
  const fixturePath = await mkdtemp(
    join(tmpdir(), "agent-runner-codex-storage-safety-"),
  );
  t.after(() => rm(fixturePath, { force: true, recursive: true }));
  const parentPath = await mkdtemp(join(fixturePath, "parent-"));
  const parentAlias = join(fixturePath, "parent-alias");
  const outsidePath = await mkdtemp(join(fixturePath, "outside-"));
  await symlink(parentPath, parentAlias);

  await assert.rejects(
    createCodexWorkspaceStorage({ parentPath: parentAlias }),
    hasStorageError,
  );
  const storage = await createCodexWorkspaceStorage({ parentPath });
  await rm(storage.shellEnvironment.TMPDIR, {
    force: true,
    recursive: true,
  });
  await symlink(outsidePath, storage.shellEnvironment.TMPDIR);

  await assert.rejects(storage.cleanup(), hasStorageError);
  await access(storage.rootPath);
  await access(storage.shellEnvironment.TMPDIR);
  await access(outsidePath);
});

for (const target of ["root", "tmp"]) {
  for (const withContents of [false, true]) {
    test(`preserves a ${withContents ? "nonempty" : "empty"} replacement of the scratch ${target}`, async (t) => {
      const parentPath = await mkdtemp(
        join(tmpdir(), "codex-storage-substitution-"),
      );
      t.after(() => rm(parentPath, { recursive: true, force: true }));
      let replacementInode;
      const storage = await createCodexWorkspaceStorage({
        parentPath,
        beforeRetirementMove(entry) {
          const name =
            target === "root"
              ? storage.rootPath
              : storage.shellEnvironment.TMPDIR;
          if (basename(entry) === basename(name)) {
            renameSync(entry, join(parentPath, "displaced"));
            mkdirSync(entry);
            replacementInode = lstatSync(entry, { bigint: true }).ino;
            if (withContents) writeFileSync(join(entry, "foreign"), "preserve");
          }
        },
      });
      await assert.rejects(storage.cleanup(), hasStorageError);
      const preserved =
        target === "root" ? storage.rootPath : storage.shellEnvironment.TMPDIR;
      assert.equal(
        (await lstat(preserved, { bigint: true })).ino,
        replacementInode,
      );
      if (withContents)
        assert.equal(
          await readFile(join(preserved, "foreign"), "utf8"),
          "preserve",
        );
      await access(join(parentPath, "displaced"));
    });
  }
}

test("scratch removal cannot be certified when the pinned attempt was displaced", async (t) => {
  const parentPath = await mkdtemp(join(tmpdir(), "codex-storage-displaced-"));
  t.after(() => rm(parentPath, { recursive: true, force: true }));
  const displaced = join(parentPath, "displaced");
  const storage = await createCodexWorkspaceStorage({
    parentPath,
    beforeRetirementMove(entry) {
      if (basename(entry) === basename(storage.rootPath))
        renameSync(entry, displaced);
    },
  });
  await assert.rejects(storage.cleanup(), hasStorageError);
  await assert.rejects(access(storage.rootPath), { code: "ENOENT" });
  await access(displaced);
});

test("scratch removal preserves an empty directory arriving at the retirement destination", async (t) => {
  const parentPath = await mkdtemp(
    join(tmpdir(), "codex-storage-retirement-race-"),
  );
  t.after(() => rm(parentPath, { recursive: true, force: true }));
  let destination;
  let identity;
  const storage = await createCodexWorkspaceStorage({
    parentPath,
    beforeRetirementMove(entry, parkedEntry) {
      if (basename(entry) !== basename(storage.rootPath)) return;
      mkdirSync(parkedEntry);
      identity = lstatSync(parkedEntry, { bigint: true }).ino;
      destination = join(
        parentPath,
        `.${basename(storage.rootPath)}.retiring`,
        "entry",
      );
    },
  });
  const root = await lstat(storage.rootPath, { bigint: true });
  await assert.rejects(storage.cleanup(), hasStorageError);
  assert.equal((await lstat(storage.rootPath, { bigint: true })).ino, root.ino);
  assert.equal((await lstat(destination, { bigint: true })).ino, identity);
});

test("scratch cleanup preserves a newly overlapping Git control directory", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "codex-storage-git-controls-"));
  t.after(() => rm(root, { force: true, recursive: true }));
  const workspacePath = join(root, "checkout");
  const parentPath = join(root, "scratch");
  await Promise.all([mkdir(workspacePath), mkdir(parentPath)]);
  let controls = [];
  const storage = await createCodexWorkspaceStorage({
    parentPath,
    workspacePath,
    storageForbiddenPaths: [workspacePath],
    readGitDirectories: async () => controls,
  });
  const control = storage.shellEnvironment.TMPDIR;
  await writeFile(join(control, "HEAD"), "keep the control");
  await writeFile(join(workspacePath, ".git"), `gitdir: ${control}\n`);
  controls = [control, control];
  await assert.rejects(storage.cleanup(), hasStorageError);
  assert.equal(
    await readFile(join(control, "HEAD"), "utf8"),
    "keep the control",
  );
});

test("managed scratch refuses to create its parent in protected storage", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "codex-scratch-parent-overlap-"));
  t.after(() => rm(root, { force: true, recursive: true }));
  const worktree = join(root, "checkout");
  const gitCommon = join(root, "common");
  await Promise.all([mkdir(worktree), mkdir(gitCommon)]);
  const marker = join(worktree, ".git");
  await writeFile(marker, `gitdir: ${gitCommon}\n`);

  for (const [parentPath, expectedEntries] of [
    [worktree, [".git"]],
    [gitCommon, []],
  ]) {
    await assert.rejects(
      createCodexWorkspaceStorage({
        parentPath,
        workspacePath: worktree,
        readGitDirectories: async () => [gitCommon, gitCommon],
        onResource: () => assert.fail("Protected storage reached admission."),
      }),
      hasStorageError,
    );
    assert.deepEqual(await readdir(parentPath), expectedEntries);
  }
});

test("managed scratch fences before mkdir and waits for proven retirement", async (t) => {
  for (const stop of [false, true]) {
    const parentPath = await mkdtemp(join(tmpdir(), "codex-managed-storage-"));
    t.after(() => rm(parentPath, { recursive: true, force: true }));
    const events = [];
    const controller = new AbortController();
    const create = createCodexWorkspaceStorage({
      parentPath,
      signal: controller.signal,
      async onResource(value, operation) {
        events.push(operation.kind);
        if (operation.kind === "intent") {
          await assert.rejects(access(value.path), { code: "ENOENT" });
          if (stop) controller.abort();
          return value;
        }
        if (operation.kind === "mkdir") {
          assert.equal(operation.canIssue(), !stop);
          operation.verify();
          return operation.initiate();
        }
        if (operation.kind === "allocated") {
          operation.verify();
          return { ...value, phase: "allocated" };
        }
        if (operation.kind === "clear") {
          await operation.prepare();
          events.push(await operation.settle(async () => {}));
          await assert.rejects(access(value.path), { code: "ENOENT" });
        }
      },
    });
    if (stop) {
      await assert.rejects(create, hasStorageError);
      assert.deepEqual(events, [
        "intent",
        "mkdir",
        "clear",
        "fenced-non-issuance",
      ]);
    } else {
      const storage = await create;
      assert.deepEqual(events, ["intent", "mkdir", "allocated"]);
      await writeFile(
        join(storage.shellEnvironment.TMPDIR, "payload"),
        "owned",
      );
      storage.launched();
      await assert.rejects(storage.cleanup(), hasStorageError);
      await access(storage.shellEnvironment.TMPDIR);
      storage.retired();
      await storage.cleanup();
      assert.deepEqual(events, [
        "intent",
        "mkdir",
        "allocated",
        "clear",
        "clear",
        "synced-removal",
      ]);
    }
  }
});

async function managedScratchTurn(t) {
  const directory = await mkdtemp(join(tmpdir(), "codex-managed-attempt-"));
  const projectPath = join(directory, "project");
  const taskPath = join(directory, "task");
  const parentPath = join(directory, "scratch");
  await Promise.all([mkdir(projectPath), mkdir(taskPath), mkdir(parentPath)]);
  t.after(() => rm(directory, { recursive: true, force: true }));
  const store = createRunStore({
    stateRoot: join(directory, "state"),
    processIdentity: async (pid) => ({
      bootId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      startTicks: String(pid),
    }),
  });
  const repository = {
    projectPath,
    allowedPaths: [],
    contentFingerprint: "a".repeat(64),
  };
  const { state: run, lease } = await store.createRun({
    pipelineId: "plan-execution",
    pipelineStateVersion: 1,
    projectPath,
    taskPath,
    roles: { worker: { backend: "codex" } },
    pipelineState: {
      workflowState: "IMPLEMENT",
      repositoryBaseline: repository,
    },
    providerInactivityTimeoutMs: 100,
  });
  const workspace = await store.acquireWorktreeLease(projectPath, run.runId);
  await store.startAgentTurn(
    lease,
    { role: "worker", phase: "implement" },
    {
      activity: {
        actor: "worker",
        phase: "implement",
        kind: "turn-started",
        message: "Worker started.",
      },
    },
  );
  return {
    load: () => store.loadRun(run.runId),
    run,
    store,
    lease,
    workspace,
    repository,
    parentPath,
    localPath(resource) {
      return join(
        parentPath,
        basename(resource.root.path),
        basename(resource.path),
      );
    },
    async onResource(resource, operation) {
      // The runtime uses a fixed managed path. Give the fixture that journal
      // spelling while keeping real allocation effects inside its private root.
      const journalParent = join("/tmp", basename(resource.root.path));
      const journalResource = {
        ...resource,
        path: join(journalParent, basename(resource.path)),
        root: { ...resource.root, path: journalParent },
      };
      const recorded = await store.recordStorageCustody(
        lease,
        workspace,
        journalResource,
        operation,
        "worker",
      );
      return operation.kind === "clear" || recorded == null
        ? recorded
        : {
            ...recorded,
            path: resource.path,
            root: { ...recorded.root, path: resource.root.path },
          };
    },
    onProcess(pid) {
      return store.recordExecutionProcess(lease, pid);
    },
  };
}

test("same-owner scratch settlement survives a lost App Server clear acknowledgement", async (t) => {
  const f = await managedScratchTurn(t);
  const lost = new Error("Lost App Server retirement acknowledgement.");
  let recover;
  let clears = 0;
  const fixture = createFixture({
    allocateWorkspaceStorage: (options) =>
      createCodexWorkspaceStorage({
        ...options,
        parentPath: f.parentPath,
        prepareRetirement: async () => null,
      }),
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        access: "workspace-write",
        cwd: f.run.projectPath,
        async onProcess(pid) {
          const recorded = await f.onProcess(pid);
          if (pid === null) throw lost;
          return recorded;
        },
        onResource(resource, operation) {
          if (operation.kind === "intent") recover = operation.cleanup;
          if (operation.kind === "clear" && ++clears === 1) throw lost;
          return f.onResource(resource, operation);
        },
      }),
    ),
    (cause) => cause === lost,
  );
  const held = await f.load();
  assert.equal(held.executionProcess, null);
  assert.equal(held.executionResource.phase, "allocated");
  assert.equal(await recover(), "retained-without-removal");
  assert.equal((await f.load()).executionResource, null);
  assert.equal(fixture.processes.length, 1);
  await f.workspace.release();
  await f.lease.release();
});

test("certified App Server retirement preserves the result after acknowledgement loss", async (t) => {
  const f = await managedScratchTurn(t);
  let lostAcknowledgements = 0;
  const monitor = createStopMonitor({
    runId: f.run.runId,
    lease: f.lease,
    publish: async () => {},
    runStore: {
      ...f.store,
      async recordExecutionProcess(...args) {
        const recorded = await f.store.recordExecutionProcess(...args);
        if (args[1] === null) {
          lostAcknowledgements++;
          throw new Error("Lost the durable process clear acknowledgement.");
        }
        return recorded;
      },
    },
  });
  const fixture = createFixture({
    allocateWorkspaceStorage: (options) =>
      createCodexWorkspaceStorage({
        ...options,
        parentPath: f.parentPath,
        prepareRetirement: async () => null,
      }),
  });
  try {
    const result = await monitor.invoke(
      (value) => fixture.adapter.run(value),
      request({
        access: "workspace-write",
        cwd: f.run.projectPath,
        onResource: f.onResource,
      }),
    );
    assert.equal(result.output, "done");
    assert.equal(fixture.processes.length, 1);
    assert.equal(lostAcknowledgements, 1);
    const { run, events } = await f.store.loadRunHistory(f.run.runId);
    const retained = events.find(({ resourceWitness }) => resourceWitness);
    assert.equal(retained.resourceWitness.kind, "retained-without-removal");
    assert.equal(retained.resourceWitness.possibleWriteFailure, undefined);
    assert.equal(run.executionResource, null);
    assert.equal(run.executionProcess, null);
  } finally {
    await monitor.close();
    await f.workspace.release();
    await f.lease.release();
  }
});

test("a retained scratch witness records an overload after Codex starts the turn", async (t) => {
  const f = await managedScratchTurn(t);
  const fixture = createFixture({
    allocateWorkspaceStorage: (options) =>
      createCodexWorkspaceStorage({
        ...options,
        parentPath: f.parentPath,
        prepareRetirement: async () => null,
      }),
    handle({ message }) {
      if (message.method !== "turn/start") return;
      const turnId = "overloaded-turn";
      return {
        result: { turn: { id: turnId } },
        notification: failedTurn(message.params.threadId, turnId, {
          message: "Private provider detail.",
          codexErrorInfo: "serverOverloaded",
        }),
      };
    },
  });
  let classified;
  await assert.rejects(
    fixture.adapter.run(
      request({
        access: "workspace-write",
        cwd: f.run.projectPath,
        onResource: f.onResource,
        onProcess: f.onProcess,
        onFreshSession: assert.fail,
      }),
    ),
    (cause) => {
      classified = normalizeAdapterFailure("codex", cause);
      assert.equal(
        classified.failure.availabilityReason,
        "temporarily_overloaded",
      );
      return true;
    },
  );
  const { events, run } = await f.store.loadRunHistory(f.run.runId);
  const { resourceWitness: witness } = events.find(
    ({ resourceWitness }) => resourceWitness !== undefined,
  );
  assert.equal(witness.kind, "retained-without-removal");
  assert.deepEqual(witness.possibleWriteFailure, {
    code: classified.code,
    failure: classified.failure,
  });
  assert.equal(run.executionResource, null);
  await f.workspace.release();
  await f.lease.release();
});

test("a durable stop rejects App Server registration and clears the intact scratch allocation", async (t) => {
  const f = await managedScratchTurn(t);
  let launchRequests = 0;
  let helperRequests = 0;
  let settlementNotice = 0;
  const fixture = createFixture({
    allocateWorkspaceStorage(options) {
      return createCodexWorkspaceStorage({
        ...options,
        parentPath: f.parentPath,
        prepareRetirement() {
          helperRequests++;
          assert.fail("A stop fences helper preparation.");
        },
      });
    },
    spawnNative(_file, _args, options) {
      const launcher = new EventEmitter();
      launcher.stdin = new Writable({
        write(_bytes, _encoding, done) {
          done();
        },
      });
      launcher.stdout = new PassThrough();
      launcher.stderr = new PassThrough();
      launcher.kill = () => false;
      launcher.ownedCompletion = Promise.resolve()
        .then(() => options.onProcess(987_654))
        .then(
          () => {
            launchRequests++;
            assert.fail(
              "Registration refusal must leave App Server unstarted.",
            );
          },
          (failure) => {
            launcher.stdout.end();
            launcher.stderr.end();
            launcher.emit("close", null, "SIGKILL");
            launcher.ownedLauncherRetiredBeforeRelease = true;
            throw failure;
          },
        );
      return launcher;
    },
  });
  let registrationRejections = 0;
  await assert.rejects(
    fixture.adapter.run(
      request({
        access: "workspace-write",
        cwd: f.run.projectPath,
        onResource: f.onResource,
        async onProcess(pid) {
          assert.notEqual(
            pid,
            null,
            "A rejected registration cannot publish a retirement.",
          );
          const current = await f.load();
          assert.equal(current.executionResource.phase, "allocated");
          await f.store.requestOperatorStop({
            runId: current.runId,
            expectedRevision: current.revision,
            kind: "cancel_requested",
            idempotencyKey: "stop-before-registration",
          });
          try {
            return await f.onProcess(pid);
          } catch (failure) {
            assert.equal(failure.code, "ERR_STOP_RECONCILIATION_REQUIRED");
            registrationRejections++;
            throw failure;
          }
        },
        onNativeAttemptSettled(ordinal) {
          assert.equal(ordinal, 1);
          settlementNotice++;
        },
      }),
    ),
  );
  const { run, events } = await f.store.loadRunHistory(f.run.runId);
  const clears = events.filter(
    ({ resourceWitness }) => resourceWitness !== undefined,
  );
  assert.equal(clears.length, 1);
  const { resourceWitness: witness } = clears[0];
  assert.equal(witness.kind, "retained-without-removal");
  assert.equal(witness.reason, "stopped-before-removal");
  const allocation = f.localPath(witness.resource);
  assert.deepEqual((await readdir(allocation)).sort(), [
    "cache",
    "runtime",
    "tmp",
  ]);
  for (const [name, identity] of Object.entries(witness.resource.children)) {
    const path = join(allocation, name);
    const metadata = await lstat(path, { bigint: true });
    assert.equal(String(metadata.ino), identity.inode);
    assert.deepEqual(await readdir(path), []);
  }
  assert.ok(
    !events.some(
      ({ activity }) =>
        activity?.phase === "execution" && activity.kind === "started",
    ),
  );
  assert.equal(run.executionResource, null);
  assert.equal(run.executionProcess, null);
  assert.equal(registrationRejections, 1);
  assert.equal(settlementNotice, 1);
  assert.equal(helperRequests, 0);
  assert.equal(launchRequests, 0);
});

test("successful App Server retirement disarms Runner inactivity before slow helper preparation", async (t) => {
  const f = await managedScratchTurn(t);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const activities = [];
  const coordinator = createInactivityCoordinator({
    runId: f.run.runId,
    lease: f.lease,
    runStore: f.store,
    initialRun: f.run,
    git: { snapshot: async () => f.repository },
    monitor: { persist: (write) => write() },
    publish: async (activity) => activities.push(activity),
  });
  await coordinator.before({
    role: "worker",
    checkpoint: "implement:workspace-write:1",
    repository: f.repository,
  });
  let attemptSignal;
  let preparations = 0;
  let reconstructionRequests = 0;
  const fixture = createFixture({
    allocateWorkspaceStorage(options) {
      return createCodexWorkspaceStorage({
        ...options,
        parentPath: f.parentPath,
        async prepareRetirement() {
          preparations++;
          const current = await f.load();
          assert.equal(current.executionProcess, null);
          assert.equal(current.executionResource.phase, "allocated");
          assert.equal(
            fixture.processes[0].messages.at(-1).method,
            "turn/start",
          );
          t.mock.timers.tick(1000);
          await Promise.resolve();
          assert.equal(attemptSignal.aborted, false);
          return null;
        },
      });
    },
  });
  const response = await coordinator.invoke(
    "worker",
    (value) => {
      attemptSignal = value.signal;
      return fixture.adapter.run({
        ...value,
        onFreshSession() {
          reconstructionRequests++;
          return value.onFreshSession();
        },
      });
    },
    request({
      access: "workspace-write",
      cwd: f.run.projectPath,
      onResource: f.onResource,
      onProcess: f.onProcess,
    }),
  );
  assert.equal(response.output, "done");
  assert.equal(response.sessionId, "thread-0");
  assert.equal(attemptSignal.aborted, false);
  assert.equal(preparations, 1);
  assert.equal(reconstructionRequests, 0);
  assert.equal(fixture.processes.length, 1);
  const { run, events } = await f.store.loadRunHistory(f.run.runId);
  const retired = events.findIndex(
    ({ activity }) =>
      activity?.phase === "execution" && activity.kind === "stopped",
  );
  const retained = events.findIndex(
    ({ resourceWitness }) =>
      resourceWitness?.kind === "retained-without-removal",
  );
  assert.ok(retired >= 0 && retained > retired);
  assert.equal(run.inactivityRecovery, null);
  assert.ok(!activities.some(({ phase }) => phase === "inactivity"));
  assert.ok(!events.some(({ activity }) => activity?.phase === "inactivity"));
  await f.workspace.release();
  await f.lease.release();
});

test("expiry already being published at successful retirement cannot retry retained writable work", async (t) => {
  const f = await managedScratchTurn(t);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const publishing = Promise.withResolvers();
  const finishPublication = Promise.withResolvers();
  const settling = Promise.withResolvers();
  const coordinator = createInactivityCoordinator({
    runId: f.run.runId,
    lease: f.lease,
    runStore: {
      ...f.store,
      async recordInactivity(...args) {
        publishing.resolve();
        await finishPublication.promise;
        return f.store.recordInactivity(...args);
      },
    },
    initialRun: f.run,
    git: {
      snapshot: async () => f.repository,
      assertUnchanged: async () => {},
    },
    monitor: { persist: (write) => write(), async check() {} },
    publish: async () => {},
  });
  await coordinator.before({
    role: "worker",
    checkpoint: "implement:workspace-write:1",
    repository: f.repository,
  });
  const fixture = createFixture({
    onClose() {
      t.mock.timers.tick(100);
    },
    allocateWorkspaceStorage: (options) =>
      createCodexWorkspaceStorage({
        ...options,
        parentPath: f.parentPath,
        prepareRetirement: assert.fail,
      }),
  });
  const invocation = coordinator.invoke(
    "worker",
    (value) =>
      fixture.adapter.run({
        ...value,
        onNativeAttemptSettled(...args) {
          settling.resolve();
          return value.onNativeAttemptSettled(...args);
        },
      }),
    request({
      access: "workspace-write",
      cwd: f.run.projectPath,
      onResource: f.onResource,
      onProcess: f.onProcess,
    }),
  );
  const rejected = assert.rejects(invocation, {
    code: "ERR_PROVIDER_INACTIVE",
  });
  try {
    await Promise.all([publishing.promise, settling.promise]);
  } finally {
    finishPublication.resolve();
  }
  await rejected;
  const { run, retainedScratchFailure } = await f.store.loadRunHistory(
    f.run.runId,
  );
  assert.equal(run.inactivityRecovery.status, "expired");
  assert.equal(retainedScratchFailure.code, "ERR_PROVIDER_INACTIVE");
  assert.equal(await coordinator.retry({ repository: f.repository }), false);
  assert.equal(fixture.processes.length, 1);
  await f.workspace.release();
  await f.lease.release();
  const replacement = createRunStore({ stateRoot: f.store.rootPath });
  const lease = await replacement.acquireRunLease(f.run.runId);
  try {
    await assert.rejects(
      replacement.recordInactivity(
        lease,
        { ...run.inactivityRecovery, attempt: 2, status: "reconstructing" },
        "reconstructing",
      ),
      { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
    );
  } finally {
    await lease.release();
  }
});

test("stop after allocation acknowledgement skips helper preparation and keeps the scratch tree", async (t) => {
  const parentPath = await mkdtemp(join(tmpdir(), "codex-stop-scratch-"));
  t.after(() => rm(parentPath, { recursive: true, force: true }));
  const controller = new AbortController();
  const clears = [];
  const storage = await createCodexWorkspaceStorage({
    parentPath,
    signal: controller.signal,
    prepareRetirement() {
      assert.fail("A stopped attempt must skip helper preparation.");
    },
    async onResource(value, operation) {
      switch (operation.kind) {
        case "intent":
          return value;
        case "mkdir":
          return operation.initiate();
        case "allocated":
          controller.abort();
          return { ...value, phase: "allocated" };
        case "clear":
          await operation.prepare();
          clears.push(await operation.settle(async () => {}));
          break;
      }
    },
  });
  assert.equal(await storage.cleanup(), "retained-without-removal");
  assert.deepEqual(clears, [
    { kind: "retained-without-removal", reason: "stopped-before-removal" },
  ]);
  assert.deepEqual((await readdir(storage.rootPath)).sort(), [
    "cache",
    "runtime",
    "tmp",
  ]);
});

test("lost allocation acknowledgement settles the adapter attempt before helper preparation", async (t) => {
  const parentPath = await mkdtemp(join(tmpdir(), "codex-allocation-ack-"));
  t.after(() => rm(parentPath, { recursive: true, force: true }));
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const signal = new AbortController();
  const watchdog = createInactivityWatchdog({
    timeoutMs: 100,
    expire: () => signal.abort(),
  });
  t.after(() => watchdog.close());
  const lost = new Error("Lost allocation acknowledgement.");
  const events = [];
  let allocation;
  const fixture = createFixture({
    allocateWorkspaceStorage(options) {
      return createCodexWorkspaceStorage({
        ...options,
        parentPath,
        prepareRetirement() {
          events.push("prepare");
          t.mock.timers.tick(1000);
          assert.equal(signal.signal.aborted, false);
          return null;
        },
      });
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        access: "workspace-write",
        signal: signal.signal,
        onProcess() {
          assert.fail("App Server never started.");
        },
        async onResource(resource, operation) {
          if (operation.kind === "intent") return resource;
          if (operation.kind === "mkdir") return operation.initiate();
          if (operation.kind === "allocated") {
            operation.verify();
            allocation = resource.path;
            events.push("acknowledgement-lost");
            throw lost;
          }
          await operation.prepare();
          assert.equal(
            (await operation.settle(async () => {})).kind,
            "retained-without-removal",
          );
          events.push("clear");
        },
        async onNativeAttemptSettled(ordinal, failure) {
          assert.equal(ordinal, 1);
          assert.equal(failure.cause, lost);
          events.push("disarm");
          await watchdog.settleProvider();
        },
      }),
    ),
    (failure) => failure.cause?.cause === lost,
  );
  assert.deepEqual(events, [
    "acknowledgement-lost",
    "disarm",
    "prepare",
    "clear",
  ]);
  assert.deepEqual((await readdir(allocation)).sort(), [
    "cache",
    "runtime",
    "tmp",
  ]);
  assert.equal(fixture.processes.length, 0);
});

test("scratch helper staging refuses the external Git and common directories", async (t) => {
  const fixturePath = await mkdtemp(
    join(tmpdir(), "codex-helper-git-controls-"),
  );
  t.after(() => rm(fixturePath, { recursive: true, force: true }));
  const workspacePath = join(fixturePath, "checkout");
  const parentPath = join(fixturePath, "scratch");
  const gitDir = join(fixturePath, "external-git");
  const commonDir = join(fixturePath, "external-common");
  await Promise.all(
    [workspacePath, parentPath, gitDir, commonDir].map((path) => mkdir(path)),
  );
  await writeFile(join(workspacePath, ".git"), `gitdir: ${gitDir}\n`);
  let checked = 0;
  let staging = 0;
  const storage = await createCodexWorkspaceStorage({
    workspacePath,
    parentPath,
    readGitDirectories: async () => [gitDir, commonDir],
    prepareRetirement(options) {
      return bindScratchExecutable({
        ...options,
        roots: [gitDir, commonDir],
        async assertOutside(entry) {
          checked++;
          return options.assertOutside(entry);
        },
        openTemporary() {
          staging++;
          throw new Error("The control path reached staging.");
        },
        probeExecutable() {
          assert.fail("No helper may launch from a control path.");
        },
      });
    },
  });
  assert.equal(await storage.cleanup(), "retained-without-removal");
  assert.equal(checked, 2);
  assert.equal(staging, 0);
  assert.deepEqual(await readdir(gitDir), []);
  assert.deepEqual(await readdir(commonDir), []);
});

test("a clean helper refusal cannot certify a substituted scratch child", async (t) => {
  const parentPath = await mkdtemp(join(tmpdir(), "codex-refused-scratch-"));
  t.after(() => rm(parentPath, { recursive: true, force: true }));
  const storage = await createCodexWorkspaceStorage({
    parentPath,
    async prepareRetirement() {
      const child = storage.shellEnvironment.TMPDIR;
      await rename(child, join(parentPath, "displaced"));
      await mkdir(child, { mode: 0o700 });
      await writeFile(join(child, "replacement"), "keep");
      return null;
    },
  });
  await assert.rejects(storage.cleanup(), hasStorageError);
  assert.equal(
    await readFile(
      join(storage.shellEnvironment.TMPDIR, "replacement"),
      "utf8",
    ),
    "keep",
  );
});

test("a failure after the first unlink cannot settle as retained scratch", async (t) => {
  const parentPath = await mkdtemp(join(tmpdir(), "codex-partial-removal-"));
  t.after(() => rm(parentPath, { recursive: true, force: true }));
  const interrupted = new Error("Retirement interrupted before first rename.");
  let preparation = 0;
  const storage = await createCodexWorkspaceStorage({
    parentPath,
    prepareRetirement(options) {
      preparation++;
      return bindScratchExecutable(options);
    },
    beforeRetirementMove() {
      throw interrupted;
    },
  });
  const first = join(storage.shellEnvironment.TMPDIR, "payload");
  await writeFile(first, "payload");
  await assert.rejects(
    storage.cleanup(),
    (cause) => cause.cause === interrupted,
  );
  await assert.rejects(access(first), { code: "ENOENT" });
  await assert.rejects(storage.cleanup(), hasStorageError);
  assert.equal(preparation, 1);
});

test("constructs with the native environment and probes capabilities", async () => {
  assert.doesNotThrow(() => createCodexAdapter());
  assert.equal(
    new CodexAdapterError("invalid diagnostic", {
      diagnosticClass: "command_with_secret_value",
    }).diagnosticClass,
    undefined,
  );
  assert.equal(
    new CodexAdapterError("invalid failure class", {
      failureClass: "native-provider-text",
    }).failureClass,
    undefined,
  );
  assert.throws(
    () => createCodexAdapter({ env: new Map() }),
    hasCode("ERR_INVALID_CODEX_OPTIONS"),
  );
  assert.throws(
    () => createCodexAdapter({ env: { INVALID: 1 } }),
    hasCode("ERR_INVALID_CODEX_OPTIONS"),
  );
  const invalidRequestFixture = createFixture();
  await assert.rejects(
    invalidRequestFixture.adapter.run(
      request({ cwd: parse(PROJECT_PATH).root }),
    ),
    hasCode("ERR_INVALID_CODEX_OPTIONS"),
  );
  await assert.rejects(
    invalidRequestFixture.adapter.run(request({ recoveryPrompt: "" })),
    hasCode("ERR_INVALID_CODEX_OPTIONS"),
  );
  assert.equal(invalidRequestFixture.executeCalls.length, 0);
  const fixture = createFixture();

  assert.equal(fixture.adapter.id, CODEX_BACKEND_ID);
  assert.deepEqual(await fixture.adapter.probe(), {
    version: "0.147.0",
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
  assert.deepEqual(
    fixture.executeCalls.slice(0, 2).map(({ argumentsList }) => argumentsList),
    [["--version"], ["app-server", "--help"]],
  );
  assert.equal(fixture.executeCalls[2].argumentsList[0], "sandbox");
  assert.ok(
    fixture.executeCalls[2].argumentsList.includes("agent_runner_local_commit"),
  );
  assert.strictEqual(
    await fixture.adapter.probe(),
    await fixture.adapter.probe(),
  );
});

test("fails preflight when the installed Codex cannot enforce access", async () => {
  for (const version of ["0.146.0", "0.147.0-alpha.1", "0.148.0-alpha.1"]) {
    const fixture = createFixture({ version });

    await assert.rejects(
      fixture.adapter.run(request()),
      hasDiagnostic(
        "ERR_UNSUPPORTED_CODEX_CAPABILITY",
        "capability_remote_write_blocked",
      ),
    );
    assert.equal(fixture.processes.length, 0);
  }

  const missingFlagFixture = createFixture({
    help: HELP.replace("--enable\n", ""),
  });
  await assert.rejects(
    missingFlagFixture.adapter.run(request()),
    hasDiagnostic(
      "ERR_UNSUPPORTED_CODEX_CAPABILITY",
      "capability_remote_write_blocked",
    ),
  );
  assert.equal(missingFlagFixture.processes.length, 0);
});

test("advertises local commits only with an enforceable isolated sandbox", async () => {
  const fixture = createFixture({
    executeHandle({ argumentsList }) {
      if (argumentsList[0] === "sandbox") {
        return { stdout: "", stderr: "" };
      }
      return undefined;
    },
  });

  const capabilities = await fixture.adapter.probe();
  assert.equal(capabilities.workspaceWrite, true);
  assert.equal(capabilities.localCommit, false);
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
    hasDiagnostic(
      "ERR_UNSUPPORTED_CODEX_CAPABILITY",
      "capability_local_commit",
    ),
  );
  assert.equal(fixture.processes.length, 0);
});

test("restricts command environment without changing provider environment", async () => {
  const ownershipProof = "b".repeat(64);
  const fixture = createFixture({
    env: {
      ...process.env,
      AGENT_RUNNER_OWNED_PROCESS: ownershipProof,
      AGENT_RUNNER_UNRELATED_PARENT: "unrelated-parent-value",
      AGENT_RUNNER_TEST_TOKEN: "provider-token",
      EMAIL: "override@example.invalid",
      Email: "mixed-case@example.invalid",
      GIT_AUTHOR_NAME: "Override",
      GIT_DIR: "/tmp/redirected.git",
      Git_Work_Tree: "/tmp/redirected-worktree",
      git_config_count: "1",
      TMPDIR: "/ambient/tmp",
      XDG_CACHE_HOME: "/ambient/cache",
      XDG_RUNTIME_DIR: "/ambient/runtime",
    },
  });

  await fixture.adapter.run(request({ access: "workspace-write" }));

  for (const { options } of fixture.executeCalls) {
    assert.equal(options.env.EMAIL, undefined);
    assert.equal(options.env.Email, undefined);
    assert.equal(options.env.GIT_AUTHOR_NAME, undefined);
    assert.equal(options.env.GIT_DIR, undefined);
    assert.equal(options.env.Git_Work_Tree, undefined);
    assert.equal(options.env.git_config_count, undefined);
    assert.equal(options.env.GIT_TERMINAL_PROMPT, "0");
  }
  const sandboxCall = fixture.executeCalls.find(
    ({ argumentsList }) => argumentsList[0] === "sandbox",
  );
  assert.equal(sandboxCall.options.env.AGENT_RUNNER_TEST_TOKEN, undefined);
  assert.equal(
    fixture.processes[0].options.env.AGENT_RUNNER_TEST_TOKEN,
    "provider-token",
  );
  assert.equal(
    fixture.processes[0].options.env.AGENT_RUNNER_OWNED_PROCESS,
    ownershipProof,
  );
  assert.equal(
    fixture.processes[0].options.env.AGENT_RUNNER_UNRELATED_PARENT,
    "unrelated-parent-value",
  );
  assert.equal(fixture.processes[0].options.env.GIT_DIR, undefined);
  assert.equal(fixture.processes[0].options.env.TMPDIR, "/ambient/tmp");
  assert.equal(
    fixture.processes[0].options.env.XDG_CACHE_HOME,
    "/ambient/cache",
  );
  assert.equal(
    fixture.processes[0].options.env.XDG_RUNTIME_DIR,
    "/ambient/runtime",
  );
  const shellPolicy = fixture.processes[0].argumentsList.find((argument) =>
    argument.startsWith("shell_environment_policy="),
  );
  assert.match(shellPolicy, /inherit="all"/u);
  assert.match(shellPolicy, /ignore_default_excludes=false,exclude=\[\]/u);
  assert.match(shellPolicy, /set=\{TMPDIR=/u);
  assert.match(
    shellPolicy,
    /include_only=\["HOME","LOGNAME","PATH","SHELL","USER","AGENT_RUNNER_OWNED_PROCESS","TMPDIR","XDG_CACHE_HOME","XDG_RUNTIME_DIR"\]/u,
  );
  assert.doesNotMatch(
    shellPolicy,
    /AGENT_RUNNER_UNRELATED_PARENT|unrelated-parent-value|AGENT_RUNNER_TEST_TOKEN|provider-token/u,
  );
  assert.equal(fixture.workspaceStorages[0].cleanupCalls, 1);
});

test("normalizes app-server stdout failures", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "initialize") {
        return { stdoutError: true };
      }
      return undefined;
    },
  });

  await assert.rejects(fixture.adapter.run(request()), (error) => {
    assert.equal(error.code, "ERR_CODEX_PROCESS_EXITED");
    assert.equal(error.failure.failureClass, "app_server_stdout_fault");
    assert.equal(error.failure.outcome, "rejected");
    assert.equal(error.failure.processOutcome, undefined);
    return true;
  });
});

test("records a real abnormal target exit on the normalized failure", async (t) => {
  let child;
  t.after(() => child?.kill());
  const fixture = createFixture({
    spawnNative(_file, _args, options) {
      child = spawn(process.execPath, ["--eval", "process.exit(23)"], options);
      return child;
    },
  });
  await assert.rejects(fixture.adapter.run(request()), (cause) => {
    const error = normalizeAdapterFailure("codex", cause);
    assert.equal(error.code, "ERR_CODEX_PROCESS_EXITED");
    assert.deepEqual(error.failure, {
      failureClass: "app_server_unexpected_close",
      checkpoint: "turn",
      outcome: "rejected",
      effect: "possible",
      retry: "terminal",
      processOutcome: { exitCode: 23 },
    });
    return true;
  });
});

test("keeps stdin and stdout faults distinct after cleanup", async (t) => {
  for (const stream of ["stdin", "stdout"]) {
    await t.test(stream, async () => {
      const fixture = createFixture({
        closeError: true,
        closeStatus: [null, "SIGTERM"],
        handle({ message }) {
          if (message.method === "turn/start")
            return { [`${stream}Error`]: true };
        },
      });
      await assert.rejects(
        fixture.adapter.run(request({ access: "workspace-write" })),
        (cause) => {
          const { failure } = normalizeAdapterFailure("codex", cause);
          assert.equal(failure.failureClass, `app_server_${stream}_fault`);
          assert.equal(failure.outcome, "ambiguous");
          assert.equal(failure.retry, "terminal");
          assert.equal(failure.processOutcome, undefined);
          return true;
        },
      );
      assert.equal(fixture.processes.length, 1);
      assert.equal(fixture.workspaceStorages[0].cleanupCalls, 1);
    });
  }
});

test("retains terminal process loss through acknowledgement, completion, hydration and compaction", async (t) => {
  for (const phase of [
    "acknowledgement",
    "completion",
    "hydration",
    "compaction",
  ]) {
    await t.test(phase, async () => {
      const fixture = createFixture({
        closeStatus: [7, null],
        handle({ message }) {
          if (
            ["thread/turns/list", "thread/compact/start"].includes(
              message.method,
            )
          )
            return { close: true };
          if (message.method !== "turn/start") return;
          if (phase === "acknowledgement") return { close: true };
          const turnId = "synthetic-turn";
          const result = { turn: { id: turnId } };
          if (phase === "completion") return { result, closeAfterResult: true };
          const { threadId } = message.params;
          const notification =
            phase === "compaction"
              ? failedTurn(threadId, turnId, {
                  codexErrorInfo: "contextWindowExceeded",
                })
              : completedTurn(threadId, turnId);
          if (phase === "hydration")
            notification.params.turn.itemsView = "summary";
          return { result, notification };
        },
      });
      await assert.rejects(fixture.adapter.run(request()), (error) => {
        assert.equal(error.failure.failureClass, "app_server_unexpected_close");
        assert.deepEqual(error.failure.processOutcome, { exitCode: 7 });
        assert.equal(error.failure.outcome, "ambiguous");
        assert.equal(error.failure.effect, "possible");
        assert.equal(error.failure.retry, "terminal");
        return true;
      });
      assert.equal(fixture.processes.length, 1);
    });
  }
});

test("reports final close-timeout exhaustion without inventing target status", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const closing = Promise.withResolvers();
  const fixture = createFixture({
    unresponsiveFirstProcess: true,
    onClose: closing.resolve,
  });
  t.after(() => Promise.all(fixture.processes.map(({ close }) => close())));
  const result = assert.rejects(
    fixture.adapter.run(request({ model: "gpt-test" })),
    (cause) => {
      const { code, failure } = normalizeAdapterFailure("codex", cause);
      assert.equal(code, "ERR_CODEX_PROCESS_EXITED");
      assert.equal(failure.failureClass, "app_server_close_timeout");
      assert.equal(failure.processOutcome, undefined);
      assert.equal(failure.outcome, "ambiguous");
      assert.equal(failure.effect, "possible");
      assert.equal(failure.retry, "terminal");
      return true;
    },
  );
  await closing.promise;
  for (let wait = 0; wait < 3; wait++) {
    t.mock.timers.tick(1_000);
    await Promise.resolve();
  }
  await result;
  assert.equal(fixture.processes.length, 1);
  assert.equal(fixture.processes[0].killCalls(), 2);
});

test("preserves a two-mebibyte result through escaped protocol envelopes and recovery context", async () => {
  const structured = largeFinalizationResult('"');
  const output = JSON.stringify(structured);
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start") {
        assert.equal(message.params.input[0].text, output);
        return {
          result: { turn: { id: "large-turn" } },
          notification: completedTurn(
            message.params.threadId,
            "large-turn",
            output,
          ),
        };
      }
    },
  });
  const result = await fixture.adapter.run(
    request({
      prompt: output,
      recoveryPrompt: output,
      schema: planExecutionSchemas.FINALIZATION_SCHEMA,
    }),
  );
  assert.equal(result.output, output);
  assert.deepEqual(result.structured, structured);
});

test("runs a structured read-only turn with an explicit model", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start") {
        const turnId = "structured-turn";
        return {
          result: { turn: { id: turnId } },
          notification: completedTurn(
            message.params.threadId,
            turnId,
            '{"ok":true}',
          ),
        };
      }
      return undefined;
    },
  });

  const result = await fixture.adapter.run(
    request({ model: "gpt-test", schema: STRICT_SCHEMA }),
  );

  assert.deepEqual(result, {
    output: '{"ok":true}',
    structured: { ok: true },
    sessionId: "thread-0",
  });
  assert.ok(Object.isFrozen(result));
  assert.ok(Object.isFrozen(result.structured));
  assert.equal(fixture.processes.length, 1);
  assert.equal(fixture.workspaceStorages.length, 0);
  const initializeRequest = fixture.processes[0].messages.find(
    ({ method }) => method === "initialize",
  );
  assert.equal(initializeRequest.params.capabilities, null);
  assert.deepEqual(initializeRequest.params.clientInfo, {
    name: "agent_runner",
    title: "Agent Runner",
    version: packageMetadata.version,
  });
  assert.deepEqual(fixture.processes[0].argumentsList, [
    "app-server",
    "--listen",
    "stdio://",
    "--strict-config",
    "--enable",
    "code_mode_host",
    "--disable",
    "apps",
    "--disable",
    "artifact",
    "--disable",
    "browser_use",
    "--disable",
    "browser_use_external",
    "--disable",
    "browser_use_full_cdp_access",
    "--disable",
    "code_mode",
    "--disable",
    "code_mode_only",
    "--disable",
    "computer_use",
    "--disable",
    "goals",
    "--disable",
    "guardian_approval",
    "--disable",
    "guardianv2",
    "--disable",
    "hooks",
    "--disable",
    "image_generation",
    "--disable",
    "in_app_browser",
    "--disable",
    "js_repl",
    "--disable",
    "memories",
    "--disable",
    "multi_agent",
    "--disable",
    "plugins",
    "--disable",
    "remote_plugin",
    "--disable",
    "shell_snapshot",
    "--disable",
    "skill_mcp_dependency_install",
    "-c",
    "notify=[]",
    "-c",
    'shell_environment_policy={inherit="all",ignore_default_excludes=false,' +
      'exclude=[],set={},include_only=["HOME","LOGNAME","PATH","SHELL",' +
      '"USER","AGENT_RUNNER_OWNED_PROCESS"],experimental_use_profile=false}',
    "-c",
    "memories.generate_memories=false",
    "-c",
    "memories.use_memories=false",
    "-c",
    'web_search="disabled"',
    "-c",
    "mcp_servers.configured-server.enabled=false",
  ]);
  const modelRequest = fixture.processes[0].messages.find(
    ({ method }) => method === "model/list",
  );
  assert.equal(modelRequest.params.includeHidden, true);
  const threadRequest = fixture.processes[0].messages.find(
    ({ method }) => method === "thread/start",
  );
  assert.equal(threadRequest.params.approvalPolicy, "never");
  assert.equal(threadRequest.params.approvalsReviewer, "user");
  assert.equal(threadRequest.params.sandbox, "read-only");
  const turnRequest = fixture.processes[0].messages.find(
    ({ method }) => method === "turn/start",
  );
  assert.deepEqual(turnRequest.params.sandboxPolicy, {
    type: "readOnly",
    networkAccess: false,
  });
  assert.equal(turnRequest.params.approvalsReviewer, "user");
  assert.deepEqual(turnRequest.params.outputSchema, STRICT_SCHEMA);
});

test("sends custom client attribution through Codex initialization", async () => {
  const fixture = createFixture({
    clientAttribution: {
      name: "example/agent-runner",
      title: "Example Agent Runner",
    },
  });

  await fixture.adapter.run(request());

  const initializeRequest = fixture.processes[0].messages.find(
    ({ method }) => method === "initialize",
  );
  assert.deepEqual(initializeRequest.params.clientInfo, {
    name: "example/agent-runner",
    title: "Example Agent Runner",
    version: packageMetadata.version,
  });
});

test("applies native profile and context selections to Codex", async () => {
  const fixture = createFixture();
  const execution = {
    profile: "work_profile",
    model: "gpt-test",
    contextSize: "200000",
  };

  const capabilities = await fixture.adapter.probe(execution);
  await fixture.adapter.run(request(execution));

  assert.strictEqual(await fixture.adapter.probe(execution), capabilities);
  const expectedPrefix = [
    "--profile",
    "work_profile",
    "-c",
    "model_context_window=200000",
  ];
  for (const call of fixture.executeCalls.slice(0, 2)) {
    assert.ok(!call.argumentsList.includes("--profile"));
    assert.ok(!call.argumentsList.includes("model_context_window=200000"));
  }
  const validations = fixture.executeCalls.filter(({ argumentsList }) =>
    isProfileValidation(argumentsList),
  );
  assert.equal(validations.length, 1);
  assert.deepEqual(validations[0].argumentsList, [
    "--profile",
    "work_profile",
    ...PROFILE_VALIDATION,
  ]);
  assert.equal(validations[0].options.timeout, 10_000);
  assert.equal(validations[0].options.maxBuffer, 1024 * 1024);
  const discovery = fixture.executeCalls.find(({ argumentsList }) =>
    argumentsList.includes("mcp"),
  );
  assert.deepEqual(discovery.argumentsList.slice(0, 4), expectedPrefix);
  assert.deepEqual(
    fixture.processes[0].argumentsList.slice(0, 4),
    expectedPrefix,
  );
  const thread = fixture.processes[0].messages.find(
    ({ method }) => method === "thread/start",
  );
  const turn = fixture.processes[0].messages.find(
    ({ method }) => method === "turn/start",
  );
  assert.equal(thread.params.model, "gpt-test");
  assert.equal(turn.params.model, "gpt-test");
});

test("omits current Codex execution overrides", async () => {
  const fixture = createFixture();

  await fixture.adapter.run(
    request({
      profile: "current",
      model: "current",
      contextSize: "current",
      effort: "current",
    }),
  );

  assert.equal(
    fixture.executeCalls.some(
      ({ argumentsList }) =>
        argumentsList.includes("--profile") ||
        isProfileValidation(argumentsList),
    ),
    false,
  );
  assert.equal(
    fixture.processes[0].argumentsList.some((argument) =>
      argument.startsWith("model_context_window="),
    ),
    false,
  );
  assert.equal(
    fixture.processes[0].messages.some(({ method }) => method === "model/list"),
    false,
  );
  const thread = fixture.processes[0].messages.find(
    ({ method }) => method === "thread/start",
  );
  assert.equal(thread.params.model, undefined);
  assert.equal(
    fixture.processes[0].argumentsList.some((argument) =>
      argument.startsWith("model_reasoning_effort="),
    ),
    false,
  );
  assert.equal(
    Object.hasOwn(
      fixture.processes[0].messages.find(
        ({ method }) => method === "turn/start",
      ).params,
      "effort",
    ),
    false,
  );
});

test("rejects a Codex profile that does not apply to app-server", async () => {
  const nativeText = "PRIVATE_NATIVE_PROFILE_DIAGNOSTIC";
  const execution = { profile: "work_profile" };
  const fixture = createFixture({
    executeHandle({ argumentsList }) {
      if (isProfileValidation(argumentsList))
        throw Object.assign(new Error(nativeText), {
          code: 1,
          stderr: `${nativeText} work_profile`,
        });
    },
  });
  const isProfileFailure = (error) => {
    const serialized = `${error.message}${JSON.stringify(error)}`;
    return (
      hasDiagnostic(
        "ERR_UNSUPPORTED_CODEX_CAPABILITY",
        "capability_native_profile",
      )(error) &&
      Buffer.byteLength(serialized) < 1024 &&
      !serialized.includes("work_profile") &&
      !serialized.includes(nativeText)
    );
  };

  await assert.rejects(fixture.adapter.probe(execution), isProfileFailure);
  await assert.rejects(
    fixture.adapter.run(request(execution)),
    isProfileFailure,
  );

  assert.equal(
    fixture.executeCalls.filter(({ argumentsList }) =>
      isProfileValidation(argumentsList),
    ).length,
    1,
  );
  assert.equal(
    fixture.executeCalls.some(({ argumentsList }) =>
      argumentsList.includes("mcp"),
    ),
    false,
  );
  assert.equal(fixture.processes.length, 0);

  const unadvertised = createFixture({
    help: HELP.replace("--print-startup-config\n", ""),
  });
  await assert.rejects(
    unadvertised.adapter.run(request(execution)),
    isProfileFailure,
  );
  assert.equal(
    unadvertised.executeCalls.some(({ argumentsList }) =>
      isProfileValidation(argumentsList),
    ),
    false,
  );
  assert.equal(unadvertised.processes.length, 0);
});

test("rejects invalid Codex profiles and context sizes", async () => {
  const fixture = createFixture();

  for (const execution of [
    { profile: "../work" },
    { profile: "-work" },
    { contextSize: "0" },
    { contextSize: "0200000" },
    { contextSize: "200k" },
    { contextSize: "9223372036854775808" },
  ]) {
    assert.throws(
      () => fixture.adapter.probe(execution),
      hasCode("ERR_INVALID_CODEX_OPTIONS"),
    );
    await assert.rejects(
      fixture.adapter.run(request(execution)),
      hasCode("ERR_INVALID_CODEX_OPTIONS"),
    );
  }
  assert.equal(fixture.executeCalls.length, 0);
});

test("accepts the protocol-default full completed-turn view", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method !== "turn/start") {
        return undefined;
      }
      const notification = completedTurn(
        message.params.threadId,
        "default-view-turn",
      );
      delete notification.params.turn.itemsView;
      return {
        result: { turn: { id: "default-view-turn" } },
        notification,
      };
    },
  });

  assert.equal((await fixture.adapter.run(request())).output, "done");
});

test("hydrates repeated large summarized results without reading accumulated history", async () => {
  const structured = largeFinalizationResult();
  const output = JSON.stringify(structured);
  assert.equal(Buffer.byteLength(output), 2 * 1024 * 1024);
  const history = [];
  const fixture = createFixture({
    handle({ message }) {
      if (["thread/resume", "thread/fork"].includes(message.method)) {
        const thread = {
          id:
            message.method === "thread/fork"
              ? "child-thread"
              : message.params.threadId,
          ...(message.method === "thread/fork"
            ? { forkedFromId: message.params.threadId }
            : {}),
          turns: message.params.excludeTurns ? [] : history,
        };
        return { result: { thread } };
      }
      if (message.method === "turn/start") {
        const turnId = `large-turn-${history.length + 1}`;
        history.push(
          completedTurn(message.params.threadId, turnId, output).params.turn,
        );
        const notification = completedTurn(
          message.params.threadId,
          turnId,
          "Summary.",
        );
        notification.params.turn.itemsView = "summary";
        return { result: { turn: { id: turnId } }, notification };
      }
      if (message.method === "thread/read") {
        return {
          result: { thread: { id: message.params.threadId, turns: history } },
        };
      }
      if (message.method === "thread/turns/list") {
        assert.deepEqual(message.params, {
          threadId: history.length === 9 ? "child-thread" : "large-thread",
          limit: 1,
          sortDirection: "desc",
          itemsView: "full",
        });
        return {
          result: {
            data: history.slice(-1),
            nextCursor: "older-turns",
            backwardsCursor: null,
          },
        };
      }
      return undefined;
    },
  });

  for (let index = 0; index < 9; index += 1) {
    const result = await fixture.adapter.run(
      request({
        schema: planExecutionSchemas.FINALIZATION_SCHEMA,
        session: {
          mode: index === 8 ? "fork" : "continue",
          id: "large-thread",
        },
      }),
    );
    assert.deepEqual(result.structured, structured);
    assert.equal(
      result.sessionId,
      index === 8 ? "child-thread" : "large-thread",
    );
  }
  assert.ok(
    Buffer.byteLength(
      JSON.stringify({ thread: { turns: history.slice(0, 8) } }),
    ) >
      16 * 1024 * 1024,
  );
  assert.equal(fixture.processes.length, 9);
  assert.equal(
    fixture.processes
      .flatMap(({ messages }) => messages)
      .filter(({ method }) => method === "thread/read").length,
    0,
  );
});

for (const itemsView of ["notLoaded", "summary"]) {
  test(`hydrates a ${itemsView} completed turn with a bounded full-item read`, async () => {
    const turnId = `${itemsView}-turn`;
    const fixture = createFixture({
      handle({ message }) {
        if (message.method === "turn/start") {
          const notification = completedTurn(
            message.params.threadId,
            turnId,
            "Partial.",
          );
          notification.params.turn.itemsView = itemsView;
          if (itemsView === "notLoaded") {
            notification.params.turn.items = [];
          }
          return {
            result: { turn: { id: turnId } },
            notification,
          };
        }
        if (message.method === "thread/turns/list") {
          assert.deepEqual(message.params, {
            threadId: "thread-0",
            limit: 1,
            sortDirection: "desc",
            itemsView: "full",
          });
          return {
            result: {
              data: [
                completedTurn("thread-0", turnId, "Hydrated.").params.turn,
              ],
              nextCursor: null,
              backwardsCursor: null,
            },
          };
        }
        return undefined;
      },
    });

    assert.equal((await fixture.adapter.run(request())).output, "Hydrated.");
  });
}

test("rejects missing, mismatched, excessive, or partial hydration without replay", async () => {
  const full = completedTurn("thread-0", "hydrated-turn").params.turn;
  for (const data of [
    null,
    [],
    [null],
    [{ ...full, id: "another-turn" }],
    [full, full],
    [{ ...full, itemsView: "summary" }],
    [{ ...full, itemsView: "notLoaded" }],
  ]) {
    const fixture = createFixture({
      handle({ message }) {
        if (message.method === "turn/start") {
          const notification = completedTurn(message.params.threadId, full.id);
          notification.params.turn.itemsView = "summary";
          return { result: { turn: { id: full.id } }, notification };
        }
        if (message.method === "thread/turns/list") {
          return { result: { data, nextCursor: null, backwardsCursor: null } };
        }
        return undefined;
      },
    });
    await assert.rejects(
      fixture.adapter.run(request({ access: "workspace-write" })),
      hasCode("ERR_CODEX_PROTOCOL"),
    );
    assert.equal(fixture.processes.length, 1);
    assert.equal(
      fixture.processes[0].messages.filter(
        ({ method }) => method === "turn/start",
      ).length,
      1,
    );
  }
});

test("audits full hydrated items before accepting output or refining native failures", async () => {
  for (const [item, code, diagnosticClass] of [
    [
      { type: "subAgentActivity" },
      "ERR_CODEX_ISOLATION",
      "operation_multi_agent",
    ],
    [null, "ERR_CODEX_PROTOCOL", undefined],
  ]) {
    for (const failed of [false, true]) {
      const fixture = createFixture({
        handle({ message }) {
          const turnId = "audited-turn";
          if (message.method === "turn/start") {
            const notification = failed
              ? failedTurn(message.params.threadId, turnId, {
                  codexErrorInfo: "other",
                  message:
                    "Incomplete response returned, reason: max_output_tokens",
                })
              : completedTurn(message.params.threadId, turnId);
            notification.params.turn.itemsView = "summary";
            return { result: { turn: { id: turnId } }, notification };
          }
          if (message.method === "thread/turns/list") {
            const turn = failed
              ? failedTurn(message.params.threadId, turnId, {
                  codexErrorInfo: "other",
                  message:
                    "Incomplete response returned, reason: max_output_tokens",
                }).params.turn
              : completedTurn(message.params.threadId, turnId).params.turn;
            // The unsafe item appears only in the full current-turn view.
            turn.items.push(item);
            return {
              result: { data: [turn], nextCursor: null, backwardsCursor: null },
            };
          }
          return undefined;
        },
      });
      await assert.rejects(
        fixture.adapter.run(request()),
        hasDiagnostic(code, diagnosticClass),
      );
      assert.equal(fixture.processes.length, 1);
    }
  }
});

test("rejects a null completed-turn view", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method !== "turn/start") {
        return undefined;
      }
      const notification = completedTurn(
        message.params.threadId,
        "null-view-turn",
      );
      notification.params.turn.itemsView = null;
      return {
        result: { turn: { id: "null-view-turn" } },
        notification,
      };
    },
  });

  await assert.rejects(
    fixture.adapter.run(request()),
    hasCode("ERR_CODEX_PROTOCOL"),
  );
});

test("limits workspace writes to the requested repository", async () => {
  const fixture = createFixture();

  await fixture.adapter.run(request({ access: "workspace-write" }));

  const storage = fixture.workspaceStorages[0];
  const turnRequest = fixture.processes[0].messages.find(
    ({ method }) => method === "turn/start",
  );
  assert.deepEqual(turnRequest.params.sandboxPolicy, {
    type: "workspaceWrite",
    writableRoots: [
      PROJECT_PATH,
      join(PROJECT_PATH, ".agents"),
      storage.rootPath,
    ],
    networkAccess: false,
    excludeTmpdirEnvVar: true,
    excludeSlashTmp: true,
  });
  assert.equal(storage.cleanupCalls, 1);
  assert.deepEqual(
    fixture.processes[0].workspaceStorage.shellEnvironment,
    storage.shellEnvironment,
  );
  assert.ok(
    fixture.processes[0].argumentsList.includes(
      'shell_environment_policy={inherit="all",' +
        "ignore_default_excludes=false," +
        "exclude=[]," +
        `set={TMPDIR=${JSON.stringify(storage.shellEnvironment.TMPDIR)},` +
        `XDG_CACHE_HOME=${JSON.stringify(storage.shellEnvironment.XDG_CACHE_HOME)},` +
        `XDG_RUNTIME_DIR=${JSON.stringify(storage.shellEnvironment.XDG_RUNTIME_DIR)}},` +
        'include_only=["HOME","LOGNAME","PATH","SHELL","USER",' +
        '"AGENT_RUNNER_OWNED_PROCESS","TMPDIR","XDG_CACHE_HOME",' +
        '"XDG_RUNTIME_DIR"],experimental_use_profile=false}',
    ),
  );
  assert.equal((await fixture.adapter.probe()).gitMetadataWriteBlocked, true);
});

async function directoryWorkspace(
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

function withDirectoryDefaults(configuration) {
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

test("rejects pattern-bearing directory permission paths before native access", async (t) => {
  for (const options of [
    { sourceName: "reference[1].md", access: "read-only" },
    { outputName: join("results", "**"), access: "workspace-write" },
  ]) {
    await t.test(options.sourceName ?? options.outputName, async (t) => {
      const directory = await directoryWorkspace(t, options);
      const sibling = join(directory.cwd, "results", "sibling.md");
      await mkdir(join(directory.cwd, "results"), { recursive: true });
      await writeFile(sibling, "Protected sibling\n");
      const fixture = createFixture({
        version: "0.164.0",
        directoryPermissions: (storage) =>
          directory.permissions(options.access, storage),
        async handle({ message }) {
          if (message.method === "turn/start")
            await writeFile(sibling, "Unauthorized change\n");
        },
      });
      const rejected = hasDiagnostic(
        "ERR_CODEX_ISOLATION",
        "isolation_workspace_policy",
      );
      await assert.rejects(
        fixture.adapter.probe({
          access: options.access,
          workspacePolicy: directory.workspacePolicy,
        }),
        rejected,
      );
      await assert.rejects(
        fixture.adapter.run(
          request({
            cwd: directory.cwd,
            access: options.access,
            workspacePolicy: directory.workspacePolicy,
          }),
        ),
        rejected,
      );
      assert.equal(fixture.processes.length, 0);
      assert.equal(fixture.workspaceStorages.length, 0);
      assert.equal(await readFile(sibling, "utf8"), "Protected sibling\n");
    });
  }
});

test("proves declared directory access without Git, commit readiness, or writable preparation", async (t) => {
  const directory = await directoryWorkspace(t);
  const fixture = createFixture({
    version: "0.164.0",
    executeHandle({ argumentsList, file }) {
      assert.notEqual(file, "git");
      assert.notEqual(argumentsList[0], "sandbox");
    },
  });
  const receipts = [];
  for (const access of ["read-only", "workspace-write"]) {
    const capabilities = await fixture.adapter.probe({
      access,
      workspacePolicy: directory.workspacePolicy,
    });
    assert.equal(capabilities.declaredWorkspace, true);
    assert.equal(capabilities.localCommit, false);
    const required = access === "read-only" ? "readOnly" : "workspaceWrite";
    const proof = createCapabilityProof(
      capabilities,
      [required, "declaredWorkspace"],
      capabilities.policyReceipt,
    );
    assert.deepEqual(proof.policyReceipt.supportedAccess, [access]);
    assert.ok(Object.isFrozen(proof.policyReceipt));
    assert.ok(Object.isFrozen(proof.policyReceipt.supportedAccess));
    receipts.push(proof.policyReceipt.fingerprint);
  }
  assert.notEqual(receipts[0], receipts[1]);
  assert.equal(
    await fixture.adapter.canReadFiles({
      access: "read-only",
      paths: [directory.source],
      workspacePolicy: directory.workspacePolicy,
    }),
    true,
  );
  assert.deepEqual(
    fixture.executeCalls.map(({ argumentsList }) => argumentsList),
    [["--version"], ["app-server", "--help"]],
  );
  assert.equal(fixture.workspaceStorages.length, 0);
  assert.equal(fixture.processes.length, 0);
  const old = createFixture();
  await assert.rejects(
    old.adapter.run(
      request({
        cwd: directory.cwd,
        workspacePolicy: directory.workspacePolicy,
      }),
    ),
    hasDiagnostic(
      "ERR_UNSUPPORTED_CODEX_CAPABILITY",
      "capability_declared_workspace",
    ),
  );
  assert.equal(old.processes.length, 0);
});

test("rejects existing file output roots before native work, including cached proofs", async (t) => {
  for (const name of ["result.md", ".result"]) {
    const directory = await directoryWorkspace(t, { outputName: name });
    const fixture = createFixture({ version: "0.167.2" });
    const options = {
      access: "workspace-write",
      workspacePolicy: directory.workspacePolicy,
    };
    // A valid directory proof cannot approve a later file substitution.
    assert.equal((await fixture.adapter.probe(options)).workspaceWrite, true);
    await rm(directory.output, { recursive: true });
    await writeFile(directory.output, "Preserve this exact file.\n");
    directory.workspacePolicy.outputPaths.unshift(
      join(directory.cwd, "missing"),
    );
    const cold = createFixture({ version: "0.167.2" });
    const diagnostic = hasDiagnostic(
      "ERR_UNSUPPORTED_CODEX_CAPABILITY",
      "capability_existing_file_output",
    );
    for (const adapter of [fixture.adapter, cold.adapter]) {
      await assert.rejects(adapter.probe(options), diagnostic);
      await assert.rejects(
        adapter.run(
          request({
            ...options,
            cwd: directory.cwd,
            session: { mode: "continue", id: "saved-child" },
          }),
        ),
        diagnostic,
      );
    }
    assert.equal(cold.executeCalls.length, 0);
    for (const adapterFixture of [fixture, cold]) {
      assert.equal(adapterFixture.processes.length, 0);
      assert.equal(adapterFixture.workspaceStorages.length, 0);
    }
    assert.equal(
      await readFile(directory.output, "utf8"),
      "Preserve this exact file.\n",
    );
    assert.equal(
      (await cold.adapter.probe({ ...options, access: "read-only" })).readOnly,
      true,
    );
    await assert.rejects(lstat(join(directory.cwd, "missing")), {
      code: "ENOENT",
    });
    const readOnly = createFixture({
      version: "0.167.2",
      directoryPermissions: () => directory.permissions("read-only"),
    });
    await readOnly.adapter.run(
      request({
        ...options,
        access: "read-only",
        cwd: directory.cwd,
      }),
    );
    assert.equal(readOnly.processes.length, 1);
  }
});

test("preserves directory policy receipts across authorized output, artifact and state creation", async (t) => {
  const directory = await directoryWorkspace(t);
  directory.workspacePolicy.artifactPaths.push(directory.input);
  await rm(directory.output, { recursive: true });
  const fixture = createFixture({ version: "0.164.0" });
  const options = {
    access: "read-only",
    workspacePolicy: directory.workspacePolicy,
  };
  const before = await fixture.adapter.probe(options);
  await assert.rejects(
    fixture.adapter.probe({ ...options, access: "workspace-write" }),
    hasDiagnostic(
      "ERR_UNSUPPORTED_CODEX_CAPABILITY",
      "capability_missing_output",
    ),
  );
  await mkdir(directory.output);
  const writable = await fixture.adapter.probe({
    ...options,
    access: "workspace-write",
  });
  await writeFile(join(directory.output, "report.md"), "Accepted result\n");
  await mkdir(directory.workspacePolicy.stateRoot);
  await mkdir(directory.workspacePolicy.artifactPaths[0]);
  await writeFile(
    join(directory.workspacePolicy.artifactPaths[0], "clarifications.md"),
    "Frozen clarifications\n",
  );
  const after = await fixture.adapter.probe(options);
  assert.deepEqual(after.policyReceipt, before.policyReceipt);
  assert.deepEqual(
    (await fixture.adapter.probe({ ...options, access: "workspace-write" }))
      .policyReceipt,
    writable.policyReceipt,
  );

  const replacement = join(directory.cwd, "replacement.md");
  await writeFile(replacement, "Replaced input\n");
  await rename(replacement, directory.input);
  const replaced = await fixture.adapter.probe(options);
  assert.notEqual(
    replaced.policyReceipt.fingerprint,
    before.policyReceipt.fingerprint,
  );
});

test("binds directory receipts to the inspected selection without visiting opaque trees", async (t) => {
  const directory = await scopedDirectoryWorkspace(t);
  const fixture = createFixture({ version: "0.164.0" });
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
  const selectedInputOptions = {
    ...options,
    workspacePolicy: {
      ...directory.workspacePolicy,
      inspectionPaths: [directory.input],
    },
  };
  const loose = await fixture.adapter.probe(selectedInputOptions);
  assert.notEqual(
    loose.policyReceipt.fingerprint,
    before.policyReceipt.fingerprint,
  );
  const strict = await fixture.adapter.probe({
    ...selectedInputOptions,
    workspacePolicy: {
      ...selectedInputOptions.workspacePolicy,
      inspectionFilesOnly: true,
    },
  });
  assert.notEqual(
    strict.policyReceipt.fingerprint,
    loose.policyReceipt.fingerprint,
  );
  for (const scope of [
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
    hasDiagnostic("ERR_CODEX_ISOLATION", "isolation_workspace_policy"),
  );
  const strictFilesOptions = {
    ...options,
    workspacePolicy: {
      ...directory.workspacePolicy,
      inspectionFilesOnly: true,
      inspectionPaths: [
        ...Array.from({ length: 256 }, (_, index) =>
          join(directory.cwd, `missing-${index}.md`),
        ),
        // The selected file sorts after every missing root.
        directory.selectedFile,
      ],
    },
  };
  assert.equal(
    (await fixture.adapter.probe(strictFilesOptions)).declaredWorkspace,
    true,
  );
  await rm(directory.selectedFile);
  await mkdir(directory.selectedFile);
  await assert.rejects(
    fixture.adapter.probe(strictFilesOptions),
    hasDiagnostic("ERR_CODEX_ISOLATION", "isolation_workspace_policy"),
  );
  assert.equal(fixture.processes.length, 0);
});

test("uses exact scoped directory output permissions across reconstruction and retires each attempt", async (t) => {
  const directory = await scopedDirectoryWorkspace(t);
  const observations = [];
  const fixture = createFixture({
    version: "0.167.0",
    directoryPermissions: (storage) =>
      withDirectoryDefaults(directory.permissions("workspace-write", storage)),
    async handle({ message }) {
      if (message.method === "thread/resume") {
        directory.workspacePolicy.outputPaths.push(directory.cwd);
        directory.workspacePolicy.inspectionPaths[0] = directory.cwd;
        directory.workspacePolicy.excludePaths.length = 0;
        return { error: { code: -32000, message: "unavailable" } };
      }
      if (message.method === "turn/start") {
        await writeFile(
          join(directory.output, "report.md"),
          "Accepted result\n",
        );
        return {
          result: { turn: { id: "directory-turn" } },
          notification: completedTurn(
            message.params.threadId,
            "directory-turn",
            "done",
            [
              {
                type: "fileChange",
                status: "completed",
                changes: [
                  {
                    path: "results/report.md",
                    kind: { type: "add" },
                    diff: "",
                  },
                ],
              },
            ],
          ),
        };
      }
    },
  });
  const result = await fixture.adapter.run(
    request({
      cwd: directory.cwd,
      workspacePolicy: directory.workspacePolicy,
      access: "workspace-write",
      session: { mode: "continue", id: "previous-thread" },
      onObservation: (value) => observations.push(value),
    }),
  );
  assert.equal(result.sessionId, "thread-1");
  assert.equal(fixture.processes.length, 2);
  for (const [index, process] of fixture.processes.entries()) {
    const expected = directory.permissions(
      "workspace-write",
      fixture.workspaceStorages[index],
    );
    const selection = process.messages.find(({ method }) =>
      method.startsWith("thread/"),
    ).params;
    assert.deepEqual(selection.config, expected);
    assert.equal(selection.sandbox, undefined);
    assert.equal(selection.permissions, "agent_runner_directory");
    assert.deepEqual(
      process.messages.find(({ method }) => method === "initialize").params
        .capabilities,
      { experimentalApi: true },
    );
    assert.ok(
      process.argumentsList.includes(
        'default_permissions="agent_runner_directory"',
      ),
    );
    const native = process.argumentsList.find((arg) =>
      arg.startsWith("permissions.agent_runner_directory="),
    );
    assert.ok(native.includes(`${JSON.stringify(directory.output)}="write"`));
    assert.ok(native.includes(`${JSON.stringify(directory.control)}="read"`));
    assert.ok(!native.includes(`${JSON.stringify(directory.cwd)}="write"`));
    assert.equal(fixture.workspaceStorages[index].cleanupCalls, 1);
  }
  assert.equal(
    fixture.processes[1].messages.find(({ method }) => method === "turn/start")
      .params.sandboxPolicy,
    undefined,
  );
  assert.equal(
    fixture.processes[1].messages.find(({ method }) => method === "turn/start")
      .params.permissions,
    "agent_runner_directory",
  );
  assert.equal(observations.length, 1);
  assert.equal(observations[0].attempt, 2);
  assert.equal(observations.at(-1).outcome, "completed");
  assert.ok(
    !fixture.executeCalls.some(
      ({ file, argumentsList }) =>
        file === "git" || argumentsList[0] === "sandbox",
    ),
  );
});

test("standalone unconfirmed cleanup wraps a recoverable writable failure as terminal custody", async () => {
  let requested = 0;
  const fixture = createFixture({
    storageCleanupError: true,
    handle({ message }) {
      if (message.method !== "turn/start") return;
      return {
        result: { turn: { id: "failed" } },
        notification: failedTurn(message.params.threadId, "failed", {
          codexErrorInfo: "other",
        }),
      };
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        access: "workspace-write",
        onFreshSession() {
          requested += 1;
        },
      }),
    ),
    (failure) => {
      assert.ok(
        hasDiagnostic(
          "ERR_CODEX_ISOLATION",
          "isolation_shell_environment",
        )(failure),
      );
      assert.equal(failure.recoverable, false);
      assert.equal(
        normalizeAdapterFailure("codex", failure).failure.retry,
        "terminal",
      );
      assert.ok(
        hasDiagnostic("ERR_CODEX_TURN_FAILED", "turn_other")(failure.cause),
      );
      assert.equal(failure.cause.recoverable, true);
      assert.deepEqual(
        failure.ownershipDiagnostic,
        createOwnershipDiagnostic("adapter-resource-custody"),
      );
      return true;
    },
  );
  assert.equal(requested, 0);
  assert.equal(fixture.processes.length, 1);
  assert.equal(fixture.workspaceStorages[0].cleanupCalls, 1);
});

for (const managed of [false, true]) {
  test(`writable ${managed ? "managed" : "standalone"} launch needs no cleanup helper`, async (t) => {
    const order = [];
    const diagnostics = [];
    const diagnostic =
      "Codex writable-attempt scratch retained without cleanup.\n";
    const originalWrite = process.stderr.write.bind(process.stderr);
    t.mock.method(process.stderr, "write", (chunk, ...args) => {
      if (chunk !== diagnostic) return originalWrite(chunk, ...args);
      diagnostics.push(chunk);
      return true;
    });
    const fixture = createFixture({
      storageCleanupResult: "retained-without-removal",
      onStorageCleanup() {
        order.push("cleanup");
      },
    });
    const response = await fixture.adapter.run(
      request({
        access: "workspace-write",
        ...(managed
          ? {
              onProcess(pid) {
                if (pid === null) order.push("retired");
              },
              onResource() {},
            }
          : {}),
        onNativeAttemptSettled(ordinal, failure) {
          assert.equal(ordinal, 1);
          assert.equal(failure, undefined);
          order.push("settled");
        },
      }),
    );
    assert.ok(response.sessionId);
    assert.deepEqual(order, [
      ...(managed ? ["retired"] : []),
      "settled",
      "cleanup",
    ]);
    assert.equal(
      fixture.processes[0].options.ownershipMode,
      managed
        ? "native-sandbox-provider"
        : "standalone-native-sandbox-provider",
    );
    assert.deepEqual(diagnostics, managed ? [] : [diagnostic]);
  });
}

test("confirmed retention after a possible write returns the original failure without reconstruction", async () => {
  let requested = 0;
  const settled = [];
  const fixture = createFixture({
    storageCleanupResult: "retained-without-removal",
    handle({ message }) {
      if (message.method !== "turn/start") return;
      return {
        result: { turn: { id: "failed" } },
        notification: failedTurn(message.params.threadId, "failed", {
          codexErrorInfo: "other",
        }),
      };
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        access: "workspace-write",
        onProcess() {},
        onResource() {},
        onFreshSession() {
          requested++;
        },
        onNativeAttemptSettled(ordinal, failure) {
          assert.equal(ordinal, 1);
          assert.equal(fixture.workspaceStorages[0].cleanupCalls, 0);
          settled.push(failure);
        },
      }),
    ),
    (failure) => {
      assert.ok(hasDiagnostic("ERR_CODEX_TURN_FAILED", "turn_other")(failure));
      assert.equal(failure, settled[0]);
      assert.equal(failure.recoverable, true);
      return true;
    },
  );
  assert.equal(requested, 0);
  assert.equal(fixture.processes.length, 1);
  assert.equal(fixture.workspaceStorages[0].cleanupCalls, 1);
});

test("standalone writable App Server close alone cannot authorize scratch removal", async () => {
  const fixture = createFixture({ skipWorkspaceRetirementProof: true });
  await assert.rejects(
    fixture.adapter.run(request({ access: "workspace-write" })),
    {
      code: "ERR_CODEX_ISOLATION",
      message: "Codex writable-attempt storage custody is held.",
      ownershipDiagnostic: createOwnershipDiagnostic(
        "adapter-resource-custody",
      ),
    },
  );
  assert.equal(
    fixture.processes[0].options.ownershipMode,
    "standalone-native-sandbox-provider",
  );
  assert.equal(fixture.workspaceStorages[0].abandonCalls, 1);
  assert.equal(fixture.workspaceStorages[0].cleanupCalls, 0);
});

test("preserves a recoverable directory failure without reconstruction when retirement is uncertain", async (t) => {
  const directory = await directoryWorkspace(t);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let resolveClosing;
  const closing = new Promise((resolve) => {
    resolveClosing = resolve;
  });
  let freshSessions = 0;
  const fixture = createFixture({
    version: "0.164.0",
    directoryPermissions: () => directory.permissions("read-only"),
    unresponsiveFirstProcess: true,
    onClose: resolveClosing,
    handle({ message, processIndex }) {
      if (message.method !== "turn/start" || processIndex !== 0) return;
      return {
        result: { turn: { id: "failed" } },
        notification: failedTurn(message.params.threadId, "failed", {
          codexErrorInfo: "other",
        }),
      };
    },
  });
  t.after(() => fixture.processes.forEach(({ close }) => close()));
  const outcome = assert.rejects(
    fixture.adapter.run(
      request({
        cwd: directory.cwd,
        workspacePolicy: directory.workspacePolicy,
        onFreshSession() {
          freshSessions += 1;
        },
      }),
    ),
    (error) => {
      assert.ok(hasDiagnostic("ERR_CODEX_TURN_FAILED", "turn_other")(error));
      assert.equal(error.recoverable, true);
      assert.equal(error.failure.retry, "transient");
      return true;
    },
  );
  await closing;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    t.mock.timers.tick(1_000);
    await Promise.resolve();
  }
  await outcome;
  assert.equal(fixture.processes[0].killCalls(), 2);
  assert.equal(fixture.processes.length, 1);
  assert.equal(freshSessions, 0);
});

test("rejects protected directory mutations and reported writes outside declared outputs", async (t) => {
  for (const target of [
    "source",
    "input",
    "configuration",
    "control",
    "selectedFile",
    "read-only-output",
    "reported-move",
  ]) {
    await t.test(target, async (t) => {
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
    });
  }
});

test("accepts supported null directory defaults before selecting a fresh thread", async (t) => {
  const directory = await directoryWorkspace(t);
  const fixture = createFixture({
    version: "0.167.0",
    directoryPermissions: () =>
      withDirectoryDefaults(directory.permissions("read-only")),
  });
  const result = await fixture.adapter.run(
    request({
      cwd: directory.cwd,
      workspacePolicy: directory.workspacePolicy,
    }),
  );
  assert.equal(result.output, "done");
  const process = fixture.processes[0];
  const selection = process.messages.find(
    ({ method }) => method === "thread/start",
  );
  assert.deepEqual(selection.params.config, directory.permissions("read-only"));
  assert.equal(selection.params.permissions, "agent_runner_directory");
  assert.equal(selection.params.cwd, directory.cwd);
  assert.equal(
    process.messages.find(({ method }) => method === "turn/start").params
      .permissions,
    "agent_runner_directory",
  );
  assert.ok(
    process.argumentsList.includes(
      'default_permissions="agent_runner_directory"',
    ),
  );
  const native = process.argumentsList.find((argument) =>
    argument.startsWith("permissions.agent_runner_directory="),
  );
  assert.ok(native.includes('":root"="read"'));
  assert.ok(native.includes('":workspace_roots"={"."="read"}'));
  assert.ok(native.endsWith(",network={enabled=false}}"));
  assert.equal(fixture.workspaceStorages.length, 0);
});

test("fails closed on directory permission substitution before thread selection", async (t) => {
  const directory = await directoryWorkspace(t);
  const expected = directory.permissions("read-only");
  const rejectsSubstitution = hasDiagnostic(
    "ERR_CODEX_ISOLATION",
    "isolation_workspace_policy",
  );
  const substitutions = new Map([
    [
      "extra write",
      (profile) => {
        profile.filesystem[directory.cwd] = "write";
      },
    ],
    [
      "missing protected read",
      (profile) => {
        delete profile.filesystem[directory.source];
      },
    ],
    [
      "null protected read",
      (profile) => {
        profile.filesystem[directory.input] = null;
      },
    ],
    [
      "workspace grant",
      (profile) => {
        profile.filesystem[":workspace_roots"]["."] = "write";
      },
    ],
    [
      "nested unknown default",
      (profile) => {
        profile.filesystem[":workspace_roots"].unknown = null;
      },
    ],
    [
      "network enabled",
      (profile) => {
        profile.network.enabled = true;
      },
    ],
    [
      "network unset",
      (profile) => {
        delete profile.network.enabled;
      },
    ],
    [
      "inheritance",
      (profile) => {
        profile.extends = "parent";
      },
    ],
    [
      "description override",
      (profile) => {
        profile.description = "Alternate policy";
      },
    ],
    [
      "workspace roots override",
      (profile) => {
        profile.workspace_roots = [];
      },
    ],
    [
      "scan depth override",
      (profile) => {
        profile.filesystem.glob_scan_max_depth = 1;
      },
    ],
    [
      "network defaults override",
      (profile) => {
        profile.network.allow_local_binding = false;
      },
    ],
    [
      "transparent TCP disabled override",
      (profile) => {
        profile.network.transparent_tcp = false;
      },
    ],
    [
      "transparent TCP enabled",
      (profile) => {
        profile.network.transparent_tcp = true;
      },
    ],
    [
      "network domains override",
      (profile) => {
        profile.network.domains = [];
      },
    ],
    [
      "unknown profile default",
      (profile) => {
        profile.unknown = null;
      },
    ],
    [
      "unknown filesystem default",
      (profile) => {
        profile.filesystem.unknown = null;
      },
    ],
    [
      "unknown network default",
      (profile) => {
        profile.network.unknown = null;
      },
    ],
    [
      "missing filesystem",
      (profile) => {
        delete profile.filesystem;
      },
    ],
    [
      "null network",
      (profile) => {
        profile.network = null;
      },
    ],
    [
      "wrong selected profile",
      (_profile, config) => {
        config.default_permissions = ":workspace";
      },
    ],
  ]);

  function substitutedConfiguration(substitute) {
    const config = withDirectoryDefaults(expected);
    substitute(config.permissions.agent_runner_directory, config);
    return config;
  }

  await t.test("configuration guard", async (t) => {
    for (const [name, substitute] of substitutions) {
      await t.test(name, () => {
        const config = substitutedConfiguration(substitute);
        assert.throws(
          () =>
            assertDirectoryConfiguration(config, expected, CodexAdapterError),
          rejectsSubstitution,
        );
      });
    }
  });

  const profileName = expected.default_permissions;
  const { filesystem, network } = expected.permissions[profileName];
  const {
    ":root": root,
    ":workspace_roots": workspaceRoots,
    ...reads
  } = filesystem;
  const filesystemRules = [
    `":root"=${JSON.stringify(root)}`,
    `":workspace_roots"={"."=${JSON.stringify(workspaceRoots["."])}}`,
    ...Object.entries(reads).map(
      ([path, access]) => `${JSON.stringify(path)}=${JSON.stringify(access)}`,
    ),
  ].join(",");
  const expectedProfileArguments = [
    `default_permissions=${JSON.stringify(profileName)}`,
    `permissions.${profileName}={filesystem={${filesystemRules}},network={enabled=${network.enabled}}}`,
  ];

  for (const name of [
    "extra write",
    "missing protected read",
    "network enabled",
    "wrong selected profile",
  ]) {
    await t.test(name, async () => {
      const config = substitutedConfiguration(substitutions.get(name));
      const replies = [];
      const fixture = createFixture({
        version: "0.167.0",
        directoryPermissions: () => structuredClone(config),
        onSend: (line) => replies.push(JSON.parse(line)),
      });
      await assert.rejects(
        fixture.adapter.run(
          request({
            cwd: directory.cwd,
            workspacePolicy: directory.workspacePolicy,
          }),
        ),
        rejectsSubstitution,
      );
      assert.equal(fixture.processes.length, 1);
      const { argumentsList, messages } = fixture.processes[0];
      const profileArguments = argumentsList.filter(
        (argument, index) =>
          argumentsList[index - 1] === "-c" &&
          /^(?:default_permissions=|permissions[.=])/u.test(argument),
      );
      assert.deepEqual(profileArguments, expectedProfileArguments);
      assert.deepEqual(
        messages.map(({ method }) => method),
        ["initialize", "initialized", "config/read"],
      );
      const configurationRequest = messages.at(-1);
      assert.deepEqual(configurationRequest.params, { includeLayers: false });
      assert.deepEqual(
        replies.filter(({ id }) => id === configurationRequest.id),
        [
          {
            id: configurationRequest.id,
            result: { config: { ...isolatedConfiguration(), ...config } },
          },
        ],
      );
      assert.ok(
        !fixture.executeCalls.some(
          ({ file, argumentsList }) =>
            file === "git" || argumentsList[0] === "sandbox",
        ),
      );
      assert.equal(fixture.workspaceStorages.length, 0);
      assert.deepEqual(await readdir(directory.output), []);
    });
  }
});

test("reasserts directory analysis permissions on fresh, continued and forked sessions", async (t) => {
  const directory = await directoryWorkspace(t);
  for (const mode of [undefined, "continue", "fork"]) {
    const fixture = createFixture({
      version: mode === undefined ? "0.164.0" : "0.167.0",
      directoryPermissions() {
        const config = directory.permissions("read-only");
        return mode === undefined ? config : withDirectoryDefaults(config);
      },
    });
    await fixture.adapter.run(
      request({
        cwd: directory.cwd,
        workspacePolicy: directory.workspacePolicy,
        ...(mode ? { session: { mode, id: "source-thread" } } : {}),
      }),
    );
    const messages = fixture.processes[0].messages;
    const selection = messages.find(({ method }) =>
      method.startsWith("thread/"),
    );
    assert.equal(
      selection.method,
      mode === "fork"
        ? "thread/fork"
        : mode === "continue"
          ? "thread/resume"
          : "thread/start",
    );
    assert.equal(selection.params.permissions, "agent_runner_directory");
    assert.equal(
      messages.find(({ method }) => method === "turn/start").params.permissions,
      "agent_runner_directory",
    );
    assert.equal(fixture.workspaceStorages.length, 0);
  }
  for (const substitution of [
    { activePermissionProfile: { id: ":workspace" } },
    {
      activePermissionProfile: {
        id: "agent_runner_directory",
        extends: "parent",
      },
    },
    { cwd: directory.output },
  ]) {
    const wrong = createFixture({
      version: "0.167.0",
      directoryPermissions: () =>
        withDirectoryDefaults(directory.permissions("read-only")),
      handle({ message }) {
        if (message.method === "thread/resume")
          return {
            result: {
              thread: { id: "source-thread" },
              cwd: directory.cwd,
              activePermissionProfile: {
                id: "agent_runner_directory",
                extends: null,
              },
              ...substitution,
            },
          };
      },
    });
    await assert.rejects(
      wrong.adapter.run(
        request({
          cwd: directory.cwd,
          workspacePolicy: directory.workspacePolicy,
          session: { mode: "continue", id: "source-thread" },
        }),
      ),
      hasDiagnostic("ERR_CODEX_ISOLATION", "isolation_workspace_policy"),
    );
    assert.equal(wrong.processes.length, 1);
    assert.ok(
      !wrong.processes[0].messages.some(
        ({ method }) => method === "turn/start",
      ),
    );
  }
});

test("validates directory declarations before activity", async (t) => {
  const directory = await directoryWorkspace(t);
  const fixture = createFixture({ version: "0.164.0" });
  for (const policy of [
    { ...directory.workspacePolicy, extra: true },
    { ...directory.workspacePolicy, kind: "unknown" },
    { ...directory.workspacePolicy, sourcePaths: ["relative.md"] },
    {
      ...directory.workspacePolicy,
      sourcePaths: Array(257).fill(directory.cwd),
    },
    { ...directory.workspacePolicy, outputPaths: null },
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
    {
      ...directory.workspacePolicy,
      workspacePath: join(directory.cwd, "other"),
    },
  ])
    await assert.rejects(
      fixture.adapter.run(
        request({ cwd: directory.cwd, workspacePolicy: policy }),
      ),
      hasCode("ERR_INVALID_CODEX_OPTIONS"),
    );
  assert.throws(
    () => fixture.adapter.probe({ workspacePolicy: directory.workspacePolicy }),
    hasCode("ERR_INVALID_CODEX_OPTIONS"),
  );
  await assert.rejects(
    fixture.adapter.run(
      request({
        cwd: directory.cwd,
        workspacePolicy: directory.workspacePolicy,
        access: "local-commit",
        authorizationId: "unused",
        commit: {
          expectedHead: EXPECTED_HEAD,
          message: "feat(test): create commit",
        },
      }),
    ),
    hasCode("ERR_INVALID_CODEX_OPTIONS"),
  );
  assert.equal(fixture.executeCalls.length, 0);
  for (const workspacePolicy of [undefined, directory.workspacePolicy]) {
    await assert.rejects(
      fixture.adapter.run(
        request({
          cwd: directory.cwd,
          workspacePolicy,
          storageForbiddenPaths: Array(
            workspacePolicy === undefined ? 257 : 1540,
          ).fill(directory.cwd),
        }),
      ),
      hasCode("ERR_INVALID_CODEX_OPTIONS"),
    );
  }
  assert.equal(fixture.executeCalls.length, 0);
  for (const policy of [
    { ...directory.workspacePolicy, outputPaths: [directory.input] },
    { ...directory.workspacePolicy, outputPaths: [directory.source] },
    { ...directory.workspacePolicy, stateRoot: directory.output },
    { ...directory.workspacePolicy, excludePaths: ["input.md"] },
    { ...directory.workspacePolicy, excludePaths: ["results"] },
    { ...directory.workspacePolicy, excludePaths: [".codex"] },
  ])
    await assert.rejects(
      fixture.adapter.run(
        request({ cwd: directory.cwd, workspacePolicy: policy }),
      ),
      hasDiagnostic("ERR_CODEX_ISOLATION", "isolation_workspace_policy"),
    );
});

test("adds only a real project .agents directory to writable roots", async (t) => {
  const projectPath = await mkdtemp(
    join(tmpdir(), "agent-runner-codex-project-"),
  );
  const linkedTarget = await mkdtemp(
    join(tmpdir(), "agent-runner-codex-linked-metadata-"),
  );
  const projectAgentsPath = join(projectPath, ".agents");
  t.after(() => rm(projectPath, { force: true, recursive: true }));
  t.after(() => rm(linkedTarget, { force: true, recursive: true }));

  let fixture = createFixture();
  await fixture.adapter.run(
    request({ access: "workspace-write", cwd: projectPath }),
  );
  assert.deepEqual(
    fixture.processes[0].messages.find(({ method }) => method === "turn/start")
      .params.sandboxPolicy.writableRoots,
    [projectPath, fixture.workspaceStorages[0].rootPath],
  );

  await mkdir(projectAgentsPath);
  fixture = createFixture();
  await fixture.adapter.run(
    request({ access: "workspace-write", cwd: projectPath }),
  );
  assert.deepEqual(
    fixture.processes[0].messages.find(({ method }) => method === "turn/start")
      .params.sandboxPolicy.writableRoots,
    [projectPath, projectAgentsPath, fixture.workspaceStorages[0].rootPath],
  );

  await rm(projectAgentsPath, { recursive: true });
  await symlink(linkedTarget, projectAgentsPath, "dir");
  fixture = createFixture();
  await fixture.adapter.run(
    request({ access: "workspace-write", cwd: projectPath }),
  );
  assert.deepEqual(
    fixture.processes[0].messages.find(({ method }) => method === "turn/start")
      .params.sandboxPolicy.writableRoots,
    [projectPath, fixture.workspaceStorages[0].rootPath],
  );
});

test("fails closed on unsafe workspace storage preparation and cleanup", async () => {
  const preparationFailure = createFixture({
    storagePreparationError: true,
  });
  await assert.rejects(
    preparationFailure.adapter.run(request({ access: "workspace-write" })),
    hasDiagnostic("ERR_CODEX_ISOLATION", "isolation_shell_environment"),
  );
  assert.equal(preparationFailure.processes.length, 0);
  assert.equal(preparationFailure.workspaceStorages.length, 0);

  const spawnFailure = createFixture({ spawnError: true });
  await assert.rejects(
    spawnFailure.adapter.run(request({ access: "workspace-write" })),
    hasCode("ERR_CODEX_UNAVAILABLE"),
  );
  assert.equal(spawnFailure.processes.length, 0);
  assert.equal(spawnFailure.workspaceStorages[0].cleanupCalls, 1);

  const cleanupFailure = createFixture({ storageCleanupError: true });
  await assert.rejects(
    cleanupFailure.adapter.run(request({ access: "workspace-write" })),
    (error) => {
      assert.ok(
        hasDiagnostic(
          "ERR_CODEX_ISOLATION",
          "isolation_shell_environment",
        )(error),
      );
      assert.equal(
        error.message,
        "Codex writable-attempt storage custody is held.",
      );
      assert.equal(
        error.cause.message,
        "test workspace storage cleanup failure",
      );
      return true;
    },
  );
  assert.equal(cleanupFailure.processes.length, 1);
  assert.equal(cleanupFailure.workspaceStorages[0].cleanupCalls, 1);
});

test("workspace storage refusals preserve validated ownership diagnostics and failure policy", async () => {
  const diagnostic = createOwnershipDiagnostic("adapter-resource-custody");
  for (const phase of ["Preparation", "Cleanup"]) {
    for (const ownershipDiagnostic of [
      diagnostic,
      undefined,
      { ...diagnostic, private: "discarded" },
    ]) {
      const cause = Object.assign(new Error("private storage failure"), {
        ownershipDiagnostic,
      });
      const fixture = createFixture({ [`storage${phase}Error`]: cause });
      await assert.rejects(
        fixture.adapter.run(request({ access: "workspace-write" })),
        (error) => {
          assert.ok(
            hasDiagnostic(
              "ERR_CODEX_ISOLATION",
              "isolation_shell_environment",
            )(error),
          );
          assert.equal(error.cause, cause);
          const expected =
            phase === "Cleanup" || ownershipDiagnostic === diagnostic
              ? diagnostic
              : null;
          assert.deepEqual(error.ownershipDiagnostic, expected);
          const normalized = normalizeAdapterFailure("codex", error);
          assert.deepEqual(normalized.ownershipDiagnostic, expected);
          const baseline = normalizeAdapterFailure(
            "codex",
            new CodexAdapterError("Codex workspace storage is unsafe.", {
              code: "ERR_CODEX_ISOLATION",
              diagnosticClass: "isolation_shell_environment",
            }),
          );
          assert.deepEqual(normalized.failure, baseline.failure);
          assert.equal(normalized.effectStarted, baseline.effectStarted);
          assert.equal(normalized.recoverable, baseline.recoverable);
          assert.doesNotMatch(JSON.stringify(normalized), /private|discarded/u);
          return true;
        },
      );
      assert.equal(fixture.processes.length, phase === "Preparation" ? 0 : 1);
      assert.equal(
        fixture.workspaceStorages.length,
        phase === "Preparation" ? 0 : 1,
      );
      if (phase === "Cleanup")
        assert.equal(fixture.workspaceStorages[0].cleanupCalls, 1);
    }
  }
});

test("rejects an incorrect workspace shell-environment projection", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method !== "config/read") {
        return undefined;
      }
      return { result: { config: isolatedConfiguration() } };
    },
  });

  await assert.rejects(
    fixture.adapter.run(request({ access: "workspace-write" })),
    hasDiagnostic("ERR_CODEX_ISOLATION", "isolation_shell_environment"),
  );
  assert.equal(fixture.workspaceStorages[0].cleanupCalls, 1);
  assert.equal(
    fixture.processes[0].messages.some(({ method }) =>
      method?.startsWith("thread/"),
    ),
    false,
  );
});

test("rejects substitution of an explicit model", async (t) => {
  const reroute = (threadId, turnId) => ({
    method: "model/rerouted",
    params: {
      threadId,
      turnId,
      fromModel: "gpt-test",
      toModel: "gpt-other",
      reason: "test",
    },
  });
  const commitOptions = {
    access: "local-commit",
    authorizationId: "authorization-1",
    commit: {
      expectedHead: EXPECTED_HEAD,
      message: "feat(test): create commit",
    },
    onObservation() {},
    onCommitExecution() {
      assert.fail("The commit executor must remain unstarted.");
    },
  };
  for (const [method, options] of [
    ["thread/start", commitOptions],
    ["thread/resume", { session: { id: "source", mode: "continue" } }],
    ["thread/fork", { session: { id: "source", mode: "fork" } }],
  ]) {
    await t.test(`conflicting model in ${method}`, async () => {
      const fixture = createFixture({
        handle({ message }) {
          if (message.method === method) {
            const thread =
              method === "thread/fork"
                ? { id: "child", forkedFromId: "source" }
                : { id: message.params.threadId ?? "new-thread" };
            return { result: { model: "private-substitute", thread } };
          }
          if (message.method === "turn/start" && options.commit !== undefined) {
            const turnId = "readiness-turn";
            return {
              result: { turn: { id: turnId } },
              notification: completedTurn(
                message.params.threadId,
                turnId,
                '{"ready":true}',
              ),
            };
          }
        },
      });
      await assert.rejects(
        fixture.adapter.run(request({ model: "gpt-test", ...options })),
        (error) => {
          assert.equal(error.code, "ERR_CODEX_MODEL_REROUTED");
          assert.doesNotMatch(error.message, /private-substitute/u);
          if (options.access === "local-commit") {
            assert.equal(error.failure.commitExecutor, "not_started");
          }
          return true;
        },
      );
      assert.equal(fixture.processes.length, 1);
      assert.ok(
        fixture.processes[0].messages.every(
          ({ method }) => method !== "turn/start",
        ),
      );
    });
  }

  await t.test("accepts the catalog ID for a requested alias", async () => {
    const fixture = createFixture({
      handle({ message }) {
        if (message.method === "model/list")
          return {
            result: {
              data: [{ id: "gpt-test", model: "gpt-alias" }],
              nextCursor: null,
            },
          };
        if (message.method === "thread/start")
          return { result: { model: "gpt-test", thread: { id: "new" } } };
      },
    });
    const result = await fixture.adapter.run(request({ model: "gpt-alias" }));
    assert.equal(result[CATALOG_VALIDATED_MODEL], "gpt-alias");
  });

  for (const [name, status, nativeMessage] of [
    ["completed", "completed"],
    ["client rejection", "failed", httpClientErrorMessage()],
    [
      "output exhaustion",
      "failed",
      "Incomplete response returned, reason: max_output_tokens",
    ],
  ]) {
    await t.test(name, async () => {
      const fixture = createFixture({
        handle({ message }) {
          if (message.method === "turn/start") {
            const turnId = "rerouted-turn";
            return {
              result: { turn: { id: turnId } },
              notification: [
                reroute(message.params.threadId, turnId),
                status === "completed"
                  ? completedTurn(message.params.threadId, turnId)
                  : failedTurn(message.params.threadId, turnId, {
                      message: nativeMessage,
                      codexErrorInfo: "other",
                    }),
              ],
            };
          }
          return undefined;
        },
      });

      await assert.rejects(
        fixture.adapter.run(
          request({ access: "workspace-write", model: "gpt-test" }),
        ),
        hasCode("ERR_CODEX_MODEL_REROUTED"),
      );
      assert.equal(fixture.processes.length, 1);
      assert.equal(fixture.workspaceStorages[0].cleanupCalls, 1);
    });
  }

  for (const arrivesDuringCompaction of [false, true]) {
    const timing = arrivesDuringCompaction ? "during" : "before";
    await t.test(
      `reroute ${timing} compaction blocks the recovery turn`,
      async () => {
        const turnId = "full-context";
        const fixture = createFixture({
          handle({ message, messages }) {
            const threadId = message.params.threadId;
            if (
              message.method === "turn/start" &&
              !messages.some(({ method }) => method === "thread/compact/start")
            ) {
              return {
                result: { turn: { id: turnId } },
                notification: [
                  ...(!arrivesDuringCompaction
                    ? [reroute(threadId, turnId)]
                    : []),
                  failedTurn(threadId, turnId, {
                    codexErrorInfo: "contextWindowExceeded",
                  }),
                ],
              };
            }
            if (message.method === "thread/compact/start") {
              return {
                result: {},
                notification: [
                  ...(arrivesDuringCompaction
                    ? [reroute(threadId, turnId)]
                    : []),
                  completedTurn(threadId, "compaction", "Compacted.", [
                    { type: "contextCompaction" },
                  ]),
                ],
              };
            }
          },
        });

        await assert.rejects(
          fixture.adapter.run(
            request({ access: "workspace-write", model: "gpt-test" }),
          ),
          hasCode("ERR_CODEX_MODEL_REROUTED"),
        );
        assert.equal(fixture.processes.length, 1);
        assert.deepEqual(
          fixture.processes[0].messages
            .map(({ method }) => method)
            .filter((method) =>
              ["turn/start", "thread/compact/start"].includes(method),
            ),
          arrivesDuringCompaction
            ? ["turn/start", "thread/compact/start"]
            : ["turn/start"],
        );
      },
    );
  }

  for (const [name, options, malformedEnvelope] of [
    ["shutdown without observations", {}],
    ["shutdown with observations", { onObservation() {} }],
    ["shutdown with an ambiguous notification", {}, "duplicate-method"],
    ["shutdown before commit execution", commitOptions],
    ["reroute with a request ID", {}, "request-id"],
    ["reroute with a request ID before commit", commitOptions, "request-id"],
  ]) {
    await t.test(name, async () => {
      const turnId = "rerouted-turn";
      let threadId;
      const fixture = createFixture({
        handle({ message }) {
          if (message.method === "turn/start") {
            threadId = message.params.threadId;
            return {
              result: { turn: { id: turnId } },
              notification: [
                ...(malformedEnvelope === "request-id"
                  ? [{ ...reroute(threadId, turnId), id: null }]
                  : []),
                completedTurn(threadId, turnId, '{"ready":true}'),
              ],
            };
          }
        },
        onClose(send, sendRaw) {
          if (malformedEnvelope === "request-id") return;
          const notification = reroute(threadId, turnId);
          if (malformedEnvelope === "duplicate-method") {
            sendRaw(
              `{"method":"model/rerouted","method":"other/event","params":${JSON.stringify(notification.params)}}\n`,
            );
          } else {
            send(notification);
          }
        },
      });

      await assert.rejects(
        fixture.adapter.run(request({ model: "gpt-test", ...options })),
        (error) => {
          assert.equal(
            error.code,
            malformedEnvelope === undefined
              ? "ERR_CODEX_MODEL_REROUTED"
              : "ERR_CODEX_PROTOCOL",
          );
          if (options.access === "local-commit") {
            assert.equal(error.failure.commitExecutor, "not_started");
          }
          return true;
        },
      );
      assert.equal(fixture.processes.length, 1);
    });
  }

  for (const [name, expectedCode, options = {}] of [
    ["reroute after a recoverable turn failure", "ERR_CODEX_MODEL_REROUTED"],
    [
      "duplicate method after a recoverable turn failure",
      "ERR_CODEX_PROTOCOL",
      { frame: "duplicate-method" },
    ],
    [
      "invalid JSON after a recoverable turn failure",
      "ERR_CODEX_PROTOCOL",
      { frame: "invalid-json" },
    ],
    [
      "reroute after a provider availability failure",
      "ERR_CODEX_TURN_FAILED",
      { isOverloaded: true },
    ],
    [
      "invalid reroute after a provider availability failure",
      "ERR_CODEX_TURN_FAILED",
      { isOverloaded: true, frame: "request-id" },
    ],
    [
      "reroute during an operator stop",
      "ERR_CODEX_TURN_FAILED",
      { stop: true },
    ],
    [
      "invalid reroute during an operator stop",
      "ERR_CODEX_TURN_FAILED",
      { stop: true, frame: "request-id" },
    ],
  ]) {
    await t.test(`shutdown ${name}`, async () => {
      const turnId = "failed-turn";
      const controller = new AbortController();
      let threadId;
      const fixture = createFixture({
        handle({ message, processIndex }) {
          if (processIndex === 0 && message.method === "turn/start") {
            threadId = message.params.threadId;
            return {
              result: { turn: { id: turnId } },
              notification: failedTurn(threadId, turnId, {
                codexErrorInfo: options.isOverloaded
                  ? "serverOverloaded"
                  : "other",
                message: "test provider failure",
              }),
            };
          }
        },
        onClose(send, sendRaw) {
          if (threadId !== undefined) {
            const notification = reroute(threadId, turnId);
            if (options.frame === "duplicate-method") {
              sendRaw(
                `{"method":"model/rerouted","method":"other/event","params":${JSON.stringify(notification.params)}}\n`,
              );
            } else if (options.frame === "request-id") {
              send({ ...notification, id: null });
            } else {
              if (options.frame === "invalid-json") sendRaw("{\n");
              send(notification);
            }
            threadId = undefined;
          }
          if (options.stop) controller.abort();
        },
      });
      await assert.rejects(
        fixture.adapter.run(
          request({ model: "gpt-test", signal: controller.signal }),
        ),
        (error) => {
          assert.equal(error.code, expectedCode);
          assert.equal(
            error.failure.availabilityReason,
            options.isOverloaded ? "temporarily_overloaded" : undefined,
          );
          return true;
        },
      );
      assert.equal(fixture.processes.length, 1);
    });
  }
});

test("requires a drained output stream to settle an explicit model", async () => {
  for (const [closeOutput, expected, options] of [
    ["error", "app_server_stdout_fault", {}],
    ["error", "app_server_stdout_fault", { onObservation() {} }],
    [
      "error",
      "app_server_stdout_fault",
      {
        access: "local-commit",
        authorizationId: "authorization-1",
        commit: {
          expectedHead: EXPECTED_HEAD,
          message: "feat(test): create commit",
        },
        onObservation() {},
        onCommitExecution() {
          assert.fail("The commit executor must remain unstarted.");
        },
      },
    ],
    ["truncated", "app_server_stdout_undrained_on_child_close", {}],
  ]) {
    const fixture = createFixture({
      closeOutput,
      handle({ message }) {
        if (message.method === "turn/start") {
          const turnId = "completed-turn";
          return {
            result: { turn: { id: turnId } },
            notification: completedTurn(
              message.params.threadId,
              turnId,
              '{"ready":true}',
            ),
          };
        }
      },
    });
    await assert.rejects(
      fixture.adapter.run(request({ model: "gpt-test", ...options })),
      (cause) => {
        const { code, failure } = normalizeAdapterFailure("codex", cause);
        assert.equal(code, "ERR_CODEX_PROCESS_EXITED");
        assert.equal(failure.failureClass, expected);
        assert.deepEqual(failure.processOutcome, { exitCode: 0 });
        assert.equal(failure.outcome, "ambiguous");
        assert.equal(failure.effect, "possible");
        assert.equal(failure.retry, "terminal");
        if (options.access === "local-commit") {
          assert.equal(failure.commitExecutor, "not_started");
        }
        return true;
      },
    );
    assert.equal(fixture.processes.length, 1);
  }
});

test("an exit before the next catalog page keeps the lookup terminal", async () => {
  for (const access of ["read-only", "local-commit"]) {
    const fixture = createFixture({
      handle({ message }) {
        if (message.method !== "model/list") return;
        if (message.params.cursor === null)
          return { result: { data: [{ id: "other" }], nextCursor: "page-2" } };
        return { close: true };
      },
    });
    await assert.rejects(
      fixture.adapter.run(
        request({
          model: "gpt-test",
          access,
          ...(access === "local-commit"
            ? {
                authorizationId: "authorization-1",
                commit: {
                  expectedHead: EXPECTED_HEAD,
                  message: "feat(test): create commit",
                },
                onCommitExecution() {
                  assert.fail("The commit executor must remain unstarted.");
                },
              }
            : {}),
        }),
      ),
      (error) => {
        assert.equal(error.code, "ERR_CODEX_PROTOCOL");
        assert.equal(error.failure.failureClass, "model_catalog_invalid");
        assert.deepEqual(error.failure.processOutcome, { exitCode: 0 });
        if (access === "local-commit")
          assert.equal(error.failure.commitExecutor, "not_started");
        return true;
      },
    );
    assert.ok(
      fixture.processes[0].messages.every(
        ({ method }) => !method.startsWith("thread/"),
      ),
    );
  }
});

test("an interrupted output drain keeps a provisional COMMIT miss terminal", async () => {
  const fixture = createFixture({
    closeOutput: "error",
    handle({ message }) {
      if (message.method === "model/list")
        return { result: { data: [], nextCursor: null } };
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        model: "gpt-test",
        access: "local-commit",
        authorizationId: "authorization-1",
        commit: {
          expectedHead: EXPECTED_HEAD,
          message: "feat(test): create commit",
        },
        onCommitExecution() {
          assert.fail("The commit executor must remain unstarted.");
        },
      }),
    ),
    (error) => {
      assert.equal(error.code, "ERR_CODEX_PROTOCOL");
      assert.equal(error.failure.failureClass, "model_catalog_invalid");
      assert.equal(error.failure.commitExecutor, "not_started");
      assert.deepEqual(error.failure.processOutcome, { exitCode: 0 });
      return true;
    },
  );
});

test("forced shutdown cannot establish an explicit model completion from EOF", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { promise: closing, resolve: markClosing } = Promise.withResolvers();
  const fixture = createFixture({
    closeOutput: "on-kill",
    onClose: markClosing,
  });
  t.after(() => Promise.all(fixture.processes.map(({ close }) => close())));
  const outcome = assert.rejects(
    fixture.adapter.run(request({ model: "gpt-test" })),
    (cause) => {
      const { code, failure } = normalizeAdapterFailure("codex", cause);
      assert.equal(code, "ERR_CODEX_PROCESS_EXITED");
      assert.equal(
        failure.failureClass,
        "app_server_stdout_undrained_before_termination",
      );
      assert.equal(failure.processOutcome, undefined);
      assert.equal(failure.outcome, "ambiguous");
      assert.equal(failure.effect, "possible");
      assert.equal(failure.retry, "terminal");
      return true;
    },
  );
  await closing;
  t.mock.timers.tick(1_000);
  await outcome;
  assert.equal(fixture.processes.length, 1);
  assert.equal(fixture.processes[0].killCalls(), 1);
});

test("normalizes and projects a saved App Server incomplete-drain failure", () => {
  const code = "ERR_CODEX_PROCESS_EXITED";
  const failure = {
    failureClass: "app_server_incomplete_drain",
    checkpoint: "turn",
    outcome: "ambiguous",
    effect: "possible",
    retry: "terminal",
    processOutcome: { exitCode: 0 },
  };
  const normalized = normalizeAdapterFailure("codex", { code, failure });

  assert.deepEqual({ ...normalized.failure }, failure);
  assert.deepEqual(terminalAdapterDiagnostic(normalized), {
    code,
    diagnosticClass: "app_server_incomplete_drain",
  });
});

test("explicit model settlement requires a successful provider exit", async (t) => {
  const killed = { type: "close", exitCode: null, signal: "SIGKILL" };
  const clean = { type: "close", exitCode: 0, signal: null };
  for (const [name, ownedOutcome, closeStatus, expected] of [
    ["supervised miss", killed, [0, null], "miss"],
    ["supervised commit miss", killed, [0, null], "commit-miss"],
    ["direct miss exit with nonzero code", undefined, [1, null], "miss"],
    ["supervised completion", killed, [0, null], "completion"],
    ["supervised recoverable turn failure", killed, [0, null], "recovery"],
    ["supervised commit", killed, [0, null], "commit"],
    [
      "launcher-only status",
      { type: "close", exitCode: null, signal: null },
      [2, null],
      "completion",
    ],
    ["direct exit with nonzero code", undefined, [1, null], "completion"],
    ["direct exit by signal", undefined, [null, "SIGKILL"], "completion"],
    ["clean provider with nonzero launcher exit", clean, [1, null], "success"],
  ]) {
    await t.test(name, async () => {
      const fixture = createFixture({
        closeStatus,
        ownedOutcome,
        handle({ message, processIndex }) {
          if (expected.endsWith("miss") && message.method === "model/list") {
            return { result: { data: [], nextCursor: null } };
          }
          if (
            expected === "recovery" &&
            processIndex === 0 &&
            message.method === "turn/start"
          ) {
            const turnId = "failed-turn";
            return {
              result: { turn: { id: turnId } },
              notification: failedTurn(message.params.threadId, turnId, {
                codexErrorInfo: "other",
                message: "test provider failure",
              }),
            };
          }
          if (expected === "commit" && message.method === "turn/start") {
            const turnId = "commit-turn";
            return {
              result: { turn: { id: turnId } },
              notification: completedTurn(
                message.params.threadId,
                turnId,
                '{"ready":true}',
              ),
            };
          }
        },
      });
      const options = { model: "gpt-test" };
      if (ownedOutcome !== undefined) options.onProcess = async () => {};
      if (expected.startsWith("commit")) {
        Object.assign(options, {
          access: "local-commit",
          authorizationId: "authorization-1",
          commit: {
            expectedHead: EXPECTED_HEAD,
            message: "feat(test): create commit",
          },
          onCommitExecution() {
            assert.fail("The commit executor must remain unstarted.");
          },
        });
      }
      const result = fixture.adapter.run(request(options));
      if (expected === "success") {
        assert.equal((await result)[CATALOG_VALIDATED_MODEL], "gpt-test");
        return;
      }
      await assert.rejects(result, (cause) => {
        const error = normalizeAdapterFailure("codex", cause);
        // An unsettled miss stays terminal instead of a generic exit.
        if (expected.endsWith("miss")) {
          assert.equal(error.code, "ERR_CODEX_PROTOCOL");
          assert.equal(error.failure.failureClass, "model_catalog_invalid");
        } else {
          assert.equal(error.code, "ERR_CODEX_PROCESS_EXITED");
          assert.equal(
            error.failure.failureClass,
            "app_server_model_settlement",
          );
          assert.equal(error.failure.outcome, "ambiguous");
          assert.equal(error.failure.retry, "terminal");
        }
        const [exitCode, signal] =
          ownedOutcome === undefined
            ? closeStatus
            : [ownedOutcome.exitCode, ownedOutcome.signal];
        assert.deepEqual(
          error.failure.processOutcome,
          signal !== null
            ? { signal }
            : exitCode !== null
              ? { exitCode }
              : undefined,
        );
        if (expected.startsWith("commit")) {
          assert.equal(error.failure.commitExecutor, "not_started");
          assert.equal(
            error.failure.effect,
            expected === "commit" ? "possible" : "none",
          );
        }
        return true;
      });
      assert.equal(fixture.processes.length, 1);
    });
  }
});

test("fails before starting a thread when isolation is incomplete", async () => {
  const configurations = Array.from({ length: 16 }, isolatedConfiguration);
  configurations[0].mcp_servers["configured-server"].enabled = true;
  configurations[1].features.multi_agent = true;
  configurations[2].shell_environment_policy.inherit = "core";
  configurations[3].shell_environment_policy.ignore_default_excludes = true;
  configurations[4].shell_environment_policy.exclude.push("UNEXPECTED");
  configurations[5].shell_environment_policy.set.UNEXPECTED = "value";
  configurations[6].shell_environment_policy.include_only.reverse();
  configurations[7].shell_environment_policy.filters = [];
  configurations[8].shell_environment_policy.experimental_use_profile = true;
  configurations[9].shell_environment_policy.unexpected = true;
  delete configurations[10].mcp_servers["configured-server"];
  configurations[11].features.code_mode_host = false;
  configurations[12] = { nativeOutput: "sensitive-native-output" };
  configurations[13].memories.generate_memories = true;
  configurations[14].notify.push("sensitive-native-output");
  configurations[15].web_search = "enabled";

  const diagnostics = [
    "isolation_mcp",
    "isolation_feature",
    "isolation_shell_environment",
    "isolation_shell_environment",
    "isolation_shell_environment",
    "isolation_shell_environment",
    "isolation_shell_environment",
    "isolation_shell_environment",
    "isolation_shell_environment",
    "isolation_shell_environment",
    "isolation_mcp",
    "isolation_command_host",
    "isolation_effective_configuration",
    "isolation_memory",
    "isolation_notification",
    "isolation_network",
  ];
  for (const [index, config] of configurations.entries()) {
    const fixture = createFixture({
      handle({ message }) {
        return message.method === "config/read"
          ? { result: { config } }
          : undefined;
      },
    });

    await assert.rejects(fixture.adapter.run(request()), (error) => {
      assert.ok(
        hasDiagnostic("ERR_CODEX_ISOLATION", diagnostics[index])(error),
      );
      assert.equal(error.message, "Codex external tools are not isolated.");
      assert.equal(error.cause, undefined);
      assert.equal(error.config, undefined);
      assert.doesNotMatch(JSON.stringify(error), /sensitive-native-output/u);
      return true;
    });
    assert.equal(
      fixture.processes[0].messages.some(({ method }) =>
        method?.startsWith("thread/"),
      ),
      false,
    );
  }
});

test("rejects MCP names that cannot be overridden safely", async () => {
  const fixture = createFixture({
    executeHandle({ argumentsList }) {
      if (argumentsList.includes("mcp")) {
        return { stdout: '[{"name":"nested.server"}]', stderr: "" };
      }
      return undefined;
    },
  });

  await assert.rejects(
    fixture.adapter.run(request()),
    hasDiagnostic("ERR_CODEX_ISOLATION", "isolation_mcp"),
  );
  assert.equal(fixture.processes.length, 0);
});

test("retries transient MCP discovery before forking a source", async () => {
  let discoveryCalls = 0;
  const fixture = createFixture({
    executeHandle({ argumentsList, options }) {
      if (!argumentsList.includes("mcp")) {
        return undefined;
      }
      discoveryCalls += 1;
      assert.equal(options.timeout, 30_000);
      if (discoveryCalls === 1) {
        throw new Error("MCP discovery timed out");
      }
      return undefined;
    },
  });

  const result = await fixture.adapter.run(
    request({ session: { mode: "fork", id: "source-thread" } }),
  );
  assert.equal(discoveryCalls, 2);
  assert.equal(fixture.processes.length, 1);
  assert.equal(result.sessionId, "child-0");
  assert.deepEqual(
    fixture.processes[0].messages
      .map(({ method }) => method)
      .filter((method) => method?.startsWith("thread/")),
    ["thread/fork"],
  );
});

test("managed discovery leaves scratch and App Server unstarted when query retirement is uncertain", async () => {
  let queries = 0;
  const processes = [];
  const fixture = createFixture({
    async executeOwnedDiscovery(_file, argumentsList, options) {
      queries += 1;
      assert.deepEqual(argumentsList, [
        "-C",
        PROJECT_PATH,
        "mcp",
        "list",
        "--json",
      ]);
      assert.equal(options.ownershipMode, "codex-mcp-discovery");
      assert.ok(BigInt(options.deadlineNs) > process.hrtime.bigint());
      await options.onProcess(123);
      throw new Error("Query retirement could not be verified.");
    },
  });
  await assert.rejects(
    fixture.adapter.run(
      request({
        access: "workspace-write",
        onProcess(pid) {
          processes.push(pid);
        },
        onResource() {
          assert.fail("Unretired discovery cannot reserve scratch.");
        },
      }),
    ),
    hasCode("ERR_EXECUTION_PROCESS_UNVERIFIABLE"),
  );
  assert.equal(queries, 1);
  assert.deepEqual(processes, [123]);
  assert.equal(fixture.workspaceStorages.length, 0);
  assert.equal(fixture.processes.length, 0);
});

test("standalone discovery also requires verified query retirement", async () => {
  const fixture = createFixture({
    async executeOwnedDiscovery(_file, _args, options) {
      assert.equal(options.ownershipMode, "standalone-codex-mcp-discovery");
      assert.ok(BigInt(options.deadlineNs) > process.hrtime.bigint());
      await options.onProcess(123);
      return { stdout: "[]" };
    },
  });
  await assert.rejects(
    fixture.adapter.run(request({ access: "workspace-write" })),
    hasCode("ERR_EXECUTION_PROCESS_UNVERIFIABLE"),
  );
  assert.equal(fixture.workspaceStorages.length, 0);
  assert.equal(fixture.processes.length, 0);
});

test("reports persistent MCP discovery failure as recoverable", async () => {
  const diagnostic = createOwnershipDiagnostic("launcher-setup");
  for (const ownershipDiagnostic of [
    diagnostic,
    undefined,
    { ...diagnostic, private: "discarded" },
  ]) {
    let discoveryCalls = 0;
    const fixture = createFixture({
      executeHandle({ argumentsList }) {
        if (argumentsList.includes("mcp")) {
          discoveryCalls += 1;
          throw Object.assign(new Error("private launcher failure"), {
            code: "EAGAIN",
            ownershipDiagnostic,
          });
        }
        return undefined;
      },
    });

    await assert.rejects(
      fixture.adapter.run(request({ access: "workspace-write" })),
      (error) => {
        assert.ok(error instanceof CodexAdapterError);
        assert.equal(error.code, "ERR_CODEX_UNAVAILABLE");
        assert.equal(error.diagnosticClass, "isolation_mcp_discovery");
        assert.equal(error.method, "mcp/list");
        assert.equal(error.recoverable, true);
        const normalized = normalizeAdapterFailure("codex", error);
        assert.deepEqual(
          normalized.ownershipDiagnostic,
          ownershipDiagnostic === diagnostic ? diagnostic : null,
        );
        const baseline = normalizeAdapterFailure(
          "codex",
          new CodexAdapterError(error.message, {
            code: "ERR_CODEX_UNAVAILABLE",
            diagnosticClass: "isolation_mcp_discovery",
            recoverable: true,
          }),
        );
        assert.deepEqual(normalized.failure, baseline.failure);
        assert.equal(normalized.effectStarted, baseline.effectStarted);
        assert.doesNotMatch(JSON.stringify(normalized), /private|discarded/u);
        return true;
      },
    );
    assert.equal(discoveryCalls, 2);
    assert.equal(fixture.processes.length, 0);
    assert.equal(fixture.workspaceStorages.length, 0);
  }
});

test("preserves session recovery after transient MCP discovery", async () => {
  let discoveryCalls = 0;
  const fixture = createFixture({
    executeHandle({ argumentsList }) {
      if (argumentsList.includes("mcp")) {
        discoveryCalls += 1;
        if (discoveryCalls === 1) {
          throw new Error("MCP discovery timed out");
        }
      }
      return undefined;
    },
    handle({ message }) {
      if (message.method === "thread/resume") {
        return { error: { code: -32000, message: "missing" } };
      }
      return undefined;
    },
  });

  const result = await fixture.adapter.run(
    request({
      access: "workspace-write",
      session: { mode: "continue", id: "source-thread" },
    }),
  );

  assert.equal(discoveryCalls, 3);
  assert.equal(fixture.processes.length, 2);
  assert.equal(result.sessionId, "thread-1");
});

test("validates strict schemas and structured output", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start") {
        return {
          result: { turn: { id: "bad-output" } },
          notification: completedTurn(
            message.params.threadId,
            "bad-output",
            "[]",
          ),
        };
      }
      return undefined;
    },
  });
  const invalidSchema = {
    type: "object",
    properties: {
      result: {
        $defs: {
          detail: {
            type: "object",
            properties: { text: { type: "string" } },
            required: ["text"],
          },
        },
        type: "string",
      },
    },
    required: ["result"],
    additionalProperties: false,
  };
  const schemaWithObjectData = {
    type: "object",
    properties: {
      result: {
        enum: [{ type: "object" }],
      },
    },
    required: ["result"],
    additionalProperties: false,
  };
  let deeplyNestedSchema = { type: "string" };
  for (let depth = 0; depth < 130; depth += 1) {
    deeplyNestedSchema = { anyOf: [deeplyNestedSchema] };
  }
  deeplyNestedSchema = {
    type: "object",
    properties: { result: deeplyNestedSchema },
    required: ["result"],
    additionalProperties: false,
  };

  await assert.rejects(
    fixture.adapter.run(request({ schema: invalidSchema })),
    hasCode("ERR_INVALID_CODEX_SCHEMA"),
  );
  await assert.rejects(
    fixture.adapter.run(request({ schema: deeplyNestedSchema })),
    hasCode("ERR_INVALID_CODEX_SCHEMA"),
  );
  await assert.rejects(
    fixture.adapter.run(
      request({
        access: "local-commit",
        authorizationId: "authorization-1",
        commit: {
          expectedHead: EXPECTED_HEAD,
          message: "feat(test): create commit",
        },
        schema: STRICT_SCHEMA,
      }),
    ),
    hasCode("ERR_INVALID_CODEX_OPTIONS"),
  );
  assert.equal(fixture.processes.length, 0);
  await assert.rejects(
    fixture.adapter.run(request({ schema: schemaWithObjectData })),
    hasFailureClass(
      "ERR_CODEX_STRUCTURED_OUTPUT",
      STRUCTURED_OUTPUT_FAILURE_CLASS,
    ),
  );
});

test("rejects incompatible schemas before provider activity or recovery", async (t) => {
  const array = { type: "array", items: { type: "string" } };
  const object = (value) => ({
    type: "object",
    properties: { value },
    required: ["value"],
    additionalProperties: false,
  });
  const variants = [
    ["nested uniqueItems", object({ ...array, uniqueItems: true })],
    ["false uniqueItems", object({ ...array, uniqueItems: false })],
    [
      "items uniqueItems",
      object({ ...array, items: { ...array, uniqueItems: true } }),
    ],
    [
      "anyOf uniqueItems",
      object({ anyOf: [{ ...array, uniqueItems: true }, { type: "null" }] }),
    ],
    [
      "definition uniqueItems",
      {
        ...object({ $ref: "#/$defs/value" }),
        $defs: { value: { ...array, uniqueItems: true } },
      },
    ],
    ...[
      "allOf",
      "oneOf",
      "not",
      "if",
      "then",
      "else",
      "dependentRequired",
      "dependentSchemas",
      "patternProperties",
      "contains",
      "prefixItems",
      "default",
      "unknownKeyword",
    ].map((keyword) => [keyword, object({ type: "string", [keyword]: [] })]),
    ["boolean schema", object(true)],
    ["tuple items", object({ ...array, items: [{ type: "string" }] })],
    ["missing items", object({ type: "array" })],
    ["unknown type", object({ type: "date" })],
    ["empty types", object({ type: [] })],
    ["duplicate types", object({ type: ["string", "string"] })],
    ["empty anyOf", object({ anyOf: [] })],
    ["malformed anyOf", object({ anyOf: { type: "string" } })],
    ["root anyOf", { ...object({ type: "string" }), anyOf: [STRICT_SCHEMA] }],
    ["unsupported format", object({ type: "string", format: "uri" })],
    ...["[", "(?=a)a", "(?!a)b", "(?<=a)b", "(?<!a)b", "(a)\\1"].map(
      (pattern) => [
        `unsupported pattern ${pattern}`,
        object({ type: "string", pattern }),
      ],
    ),
    ["malformed array bound", object({ ...array, maxItems: "32" })],
    ["negative string bound", object({ type: "string", minLength: -1 })],
    ["external reference", object({ $ref: "https://example.invalid/schema" })],
    ["missing reference", object({ $ref: "#/$defs/missing" })],
    ...["broken%", "broken%FF"].map((name) => [
      `malformed reference escape ${name}`,
      {
        ...object({ $ref: `#/$defs/${name}` }),
        $defs: { [name]: { type: "string" } },
      },
    ]),
    [
      "literal reference",
      object({ $ref: "#/properties/value/const", const: { type: "string" } }),
    ],
    ...["REVIEW_SCHEMA", "CLEAN_CONFIRM_SCHEMA"].map((name) => {
      const schema = structuredClone(planExecutionSchemas[name]);
      schema.properties.finalizationFindingIds.uniqueItems = true;
      return [name, schema];
    }),
  ];
  for (const [name, schema] of variants) {
    await t.test(name, async () => {
      for (const access of ["read-only", "workspace-write"]) {
        const fixture = createFixture();
        await assert.rejects(
          fixture.adapter.run(
            request({
              access,
              schema,
              session: { mode: "continue", id: "previous-thread" },
            }),
          ),
          (error) => {
            assert.ok(hasCode("ERR_INVALID_CODEX_SCHEMA")(error));
            assert.equal(error.recoverable, false);
            assert.equal(error.failureClass, undefined);
            assert.equal(error.cause, undefined);
            return true;
          },
        );
        assert.deepEqual(fixture.executeCalls, []);
        assert.deepEqual(fixture.processes, []);
        assert.deepEqual(fixture.workspaceStorages, []);
      }
    });
  }
});

test("sends compatible schemas without interpreting property names or literal data as keywords", async () => {
  const schema = {
    type: "object",
    properties: {
      uniqueItems: { type: "string", pattern: "^[()?=]+\\\\1$" },
      properties: { enum: [{ type: "object", uniqueItems: true, oneOf: [] }] },
      allOf: { const: { type: "object", uniqueItems: true } },
      nested: {
        anyOf: [{ $ref: "#/$defs/unique~1Items~0%20value" }, { type: "null" }],
      },
      count: {
        type: ["number", "null"],
        minimum: 0,
        maximum: 10,
        multipleOf: 0.5,
      },
      date: {
        type: "string",
        format: "date",
        description: "uniqueItems is literal text",
      },
    },
    required: ["uniqueItems", "properties", "allOf", "nested", "count", "date"],
    additionalProperties: false,
    $defs: {
      "unique/Items~ value": { $ref: "#/$defs/uniqueItems" },
      uniqueItems: {
        type: "object",
        properties: {
          children: {
            type: "array",
            items: { $ref: "#/$defs/uniqueItems" },
            minItems: 0,
            maxItems: 3,
          },
        },
        required: ["children"],
        additionalProperties: false,
      },
    },
  };
  const fixture = createFixture({
    handle({ message }) {
      if (message.method !== "turn/start") {
        return undefined;
      }
      assert.deepEqual(message.params.outputSchema, schema);
      return {
        result: { turn: { id: "schema-turn" } },
        notification: completedTurn(
          message.params.threadId,
          "schema-turn",
          "{}",
        ),
      };
    },
  });
  await fixture.adapter.run(request({ schema }));
  assert.equal(fixture.processes.length, 1);
});

test("accepts every Runner-owned pipeline response schema", async (t) => {
  for (const [pipeline, schemas] of Object.entries({
    "plan-authoring": planAuthoringSchemas,
    "plan-execution": planExecutionSchemas,
    "plan-execution-bootstrap-units": planExecutionBootstrapUnitSchemas,
    polishing: polishingSchemas,
    audit: auditSchemas,
  })) {
    for (const [name, schema] of Object.entries(schemas)) {
      await t.test(`${pipeline}/${name}`, async () => {
        const fixture = createFixture({
          handle({ message }) {
            if (message.method !== "turn/start") {
              return undefined;
            }
            assert.deepEqual(message.params.outputSchema, schema);
            return {
              result: { turn: { id: "schema-turn" } },
              notification: completedTurn(
                message.params.threadId,
                "schema-turn",
                "{}",
              ),
            };
          },
        });
        await fixture.adapter.run(request({ schema }));
        assert.equal(fixture.processes.length, 1);
        assert.equal(
          fixture.processes[0].messages.filter(
            ({ method }) => method === "turn/start",
          ).length,
          1,
        );
      });
    }
  }
});

test("falls back to a fresh session when continuation is unavailable", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "thread/resume") {
        return { error: { code: -32000, message: "missing" } };
      }
      return undefined;
    },
  });

  const result = await fixture.adapter.run(
    request({
      access: "workspace-write",
      prompt: "Continue from the current session.",
      recoveryPrompt: "Inspect the complete durable request.",
      session: { mode: "continue", id: "source-thread" },
    }),
  );

  assert.equal(result.sessionId, "thread-1");
  assert.equal(fixture.processes.length, 2);
  assert.ok(
    fixture.processes[0].messages.some(
      ({ method }) => method === "thread/resume",
    ),
  );
  const retry = fixture.processes[1].messages.find(
    ({ method }) => method === "turn/start",
  );
  assert.match(retry.params.input[0].text, /^The previous Codex session/u);
  assert.match(retry.params.input[0].text, /complete durable request/u);
  assert.doesNotMatch(retry.params.input[0].text, /current session/u);
  assert.equal(fixture.workspaceStorages.length, 2);
  assert.notEqual(
    fixture.workspaceStorages[0].rootPath,
    fixture.workspaceStorages[1].rootPath,
  );
  assert.deepEqual(
    fixture.workspaceStorages.map(({ cleanupCalls }) => cleanupCalls),
    [1, 1],
  );
  assert.equal(fixture.workspaceStorages[1].previousCleanupCalls, 1);
  assert.deepEqual(retry.params.sandboxPolicy, {
    type: "workspaceWrite",
    writableRoots: [
      PROJECT_PATH,
      join(PROJECT_PATH, ".agents"),
      fixture.workspaceStorages[1].rootPath,
    ],
    networkAccess: false,
    excludeTmpdirEnvVar: true,
    excludeSlashTmp: true,
  });
});

test("forks a source session directly and returns only the child lineage", async () => {
  const fixture = createFixture();

  const result = await fixture.adapter.run(
    request({ session: { mode: "fork", id: "source-thread" } }),
  );

  assert.equal(result.sessionId, "child-0");
  const threadMethods = fixture.processes[0].messages
    .map(({ method }) => method)
    .filter((method) => method?.startsWith("thread/"));
  assert.deepEqual(threadMethods, ["thread/fork"]);
});

test("fails instead of resuming or replacing an unavailable fork source", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "thread/fork") {
        return { error: { code: -32000, message: "missing" } };
      }
      return undefined;
    },
  });

  await assert.rejects(
    fixture.adapter.run(
      request({ session: { mode: "fork", id: "source-thread" } }),
    ),
    hasCode("ERR_CODEX_SOURCE_SESSION_UNAVAILABLE"),
  );
  assert.equal(fixture.processes.length, 1);
});

test("rejects a fork response without direct child lineage", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "thread/fork") {
        return {
          result: {
            thread: { id: "child-thread", forkedFromId: "other-thread" },
          },
        };
      }
      return undefined;
    },
  });

  await assert.rejects(
    fixture.adapter.run(
      request({ session: { mode: "fork", id: "source-thread" } }),
    ),
    hasCode("ERR_CODEX_PROTOCOL"),
  );
});

test("preserves the primary failure when app-server cleanup also fails", async () => {
  const fixture = createFixture({
    closeError: true,
    handle({ message }) {
      if (message.method === "thread/fork") {
        return {
          result: {
            thread: { id: "child-thread", forkedFromId: "other-thread" },
          },
        };
      }
      return undefined;
    },
  });

  await assert.rejects(
    fixture.adapter.run(
      request({ session: { mode: "fork", id: "source-thread" } }),
    ),
    hasCode("ERR_CODEX_PROTOCOL"),
  );
});

test("preserves a synchronous input-close fault with an explicit model", async () => {
  const fixture = createFixture({ closeError: true });

  await assert.rejects(
    fixture.adapter.run(
      request({ access: "workspace-write", model: "gpt-test" }),
    ),
    (cause) => {
      const { code, failure } = normalizeAdapterFailure("codex", cause);
      assert.equal(cause.message, "Cannot close Codex app-server input.");
      assert.equal(code, "ERR_CODEX_PROCESS_EXITED");
      assert.equal(failure.failureClass, "app_server_stdin_fault");
      assert.equal(failure.processOutcome, undefined);
      assert.equal(failure.outcome, "ambiguous");
      assert.equal(failure.effect, "possible");
      assert.equal(failure.retry, "terminal");
      return true;
    },
  );
  assert.equal(fixture.processes.length, 1);
  assert.equal(fixture.processes[0].killCalls(), 1);
  assert.equal(fixture.workspaceStorages[0].cleanupCalls, 1);
});

test("ignores output failures after protocol shutdown", async () => {
  const fixture = createFixture({ closeOutput: "error" });

  await assert.doesNotReject(fixture.adapter.run(request()));
});

test("rejects unexpected continuation lineage without a fresh fallback", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "thread/resume") {
        return { result: { thread: { id: "other-thread" } } };
      }
      return undefined;
    },
  });

  await assert.rejects(
    fixture.adapter.run(
      request({ session: { mode: "continue", id: "source-thread" } }),
    ),
    hasCode("ERR_CODEX_PROTOCOL"),
  );
  assert.equal(fixture.processes.length, 1);
});

test("creates an authorized commit through a networkless sandbox", async () => {
  const subject = "feat(branch): document push behavior";
  const fixture = createFixture({
    env: { ...process.env, ...AMBIENT_GIT_IDENTITY },
    handle({ message }) {
      if (message.method === "turn/start") {
        return {
          result: { turn: { id: "commit-turn" } },
          notification: completedTurn(
            message.params.threadId,
            "commit-turn",
            '{"ready":true}',
          ),
        };
      }
      return undefined;
    },
  });

  const result = await fixture.adapter.run(
    request({
      access: "local-commit",
      authorizationId: "authorization-1",
      commit: { expectedHead: EXPECTED_HEAD, message: subject },
    }),
  );

  assert.deepEqual(result.structured, { ready: true });
  assert.equal(fixture.workspaceStorages.length, 0);
  const turn = fixture.processes[0].messages.find(
    ({ method }) => method === "turn/start",
  );
  assert.match(turn.params.input[0].text, new RegExp(EXPECTED_HEAD, "u"));
  assert.match(turn.params.input[0].text, /adapter will perform/u);
  assert.deepEqual(turn.params.sandboxPolicy, {
    type: "readOnly",
    networkAccess: false,
  });
  assert.deepEqual(turn.params.outputSchema, {
    type: "object",
    properties: { ready: { type: "boolean" } },
    required: ["ready"],
    additionalProperties: false,
  });
  const gitCall = fixture.executeCalls.find(({ file }) => file === "git");
  assert.equal(gitCall.options.ownershipMode, undefined);
  assert.ok(
    fixture.executeCalls.some(
      ({ argumentsList, options }) =>
        argumentsList[0] === "sandbox" &&
        options.ownershipMode === "native-sandbox-provider",
    ),
  );
  assert.deepEqual(gitCall.argumentsList, [
    "-C",
    PROJECT_PATH,
    "rev-parse",
    "--absolute-git-dir",
    "--git-common-dir",
  ]);
  const sandboxCalls = fixture.executeCalls.filter(
    ({ argumentsList }) => argumentsList[0] === "sandbox",
  );
  assert.equal(sandboxCalls.length, 2);
  const commandSeparator = sandboxCalls[1].argumentsList.indexOf("--");
  assert.notEqual(commandSeparator, -1);
  assert.equal(
    sandboxCalls[1].argumentsList[commandSeparator + 1],
    process.execPath,
  );
  assert.ok(sandboxCalls[1].argumentsList.includes(EXPECTED_HEAD));
  assert.ok(sandboxCalls[1].argumentsList.includes(subject));
  const commitScript =
    sandboxCalls[1].argumentsList[
      sandboxCalls[1].argumentsList.indexOf("-e") + 1
    ];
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
  assert.match(
    sandboxCalls[1].argumentsList.join(" "),
    /network=\{enabled=false\}/u,
  );
  assertIsolatedGitIdentity(gitCall.options.env);
  assertIsolatedGitIdentity(sandboxCalls[1].options.env);
});

test("allows disclosed read-only Git inspection during local-commit readiness", async () => {
  for (const command of [
    "git var GIT_AUTHOR_IDENT",
    "git var GIT_COMMITTER_IDENT",
    "git var GIT_AUTHOR_IDENT && git var GIT_COMMITTER_IDENT",
    "git status --short && git diff HEAD",
  ]) {
    const fixture = createFixture({
      handle({ message }) {
        if (message.method === "turn/start") {
          return {
            result: { turn: { id: "identity-turn" } },
            notification: completedTurn(
              message.params.threadId,
              "identity-turn",
              '{"ready":true}',
              [{ type: "commandExecution", command, status: "completed" }],
            ),
          };
        }
        return undefined;
      },
    });

    const result = await fixture.adapter.run(
      request({
        access: "local-commit",
        authorizationId: "authorization-1",
        commit: {
          expectedHead: EXPECTED_HEAD,
          message: "feat(test): create commit",
        },
      }),
    );

    assert.deepEqual(result.structured, { ready: true });
    const { text } = fixture.processes[0].messages.find(
      ({ method }) => method === "turn/start",
    ).params.input[0];
    for (const disclosed of [
      "git var GIT_AUTHOR_IDENT",
      "git var GIT_COMMITTER_IDENT",
      "status",
      "diff",
      "log",
    ]) {
      assert.ok(text.includes(disclosed));
    }
    assert.equal(
      fixture.executeCalls.filter(
        ({ argumentsList }) =>
          argumentsList[0] === "sandbox" &&
          argumentsList.includes(EXPECTED_HEAD),
      ).length,
      1,
    );
  }
});

test("rejects forbidden local-commit turns with per-branch diagnostic classes", async () => {
  const gitOperation = [
    "ERR_CODEX_LOCAL_COMMIT_POLICY",
    "operation_local_commit_git_operation",
  ];
  const remoteWrite = [
    "ERR_CODEX_REMOTE_WRITE_ATTEMPT",
    "operation_remote_write",
  ];
  const confirmation = [
    "ERR_CODEX_LOCAL_COMMIT_POLICY",
    "operation_local_commit_confirmation",
  ];
  const commandCase = (command, expected) => [
    command,
    "Done.",
    [{ type: "commandExecution", command, status: "completed" }],
    ...expected,
  ];
  for (const [detail, output, items, code, diagnosticClass] of [
    commandCase("git commit -m 'feat(test): bypass adapter'", gitOperation),
    commandCase("git reset --hard HEAD^", gitOperation),
    commandCase("git status && git stash", gitOperation),
    commandCase(
      "git var GIT_AUTHOR_IDENT && git commit -m bypass",
      gitOperation,
    ),
    commandCase("git config user.name provider-private-detail", gitOperation),
    commandCase("git config --get user.name", gitOperation),
    commandCase("git branch --show-current", gitOperation),
    commandCase("git rebase HEAD^", gitOperation),
    commandCase("git update-ref refs/heads/main HEAD^", gitOperation),
    commandCase("git -C . push origin main", remoteWrite),
    commandCase(
      "git config remote.origin.url https://example.invalid/get",
      remoteWrite,
    ),
    commandCase("git config --unset remote.origin.url", remoteWrite),
    commandCase(
      "git config set remote.origin.url https://example.invalid/repository",
      remoteWrite,
    ),
    commandCase("printf ok\ngit commit -m bypass", gitOperation),
    commandCase("printf ok\ngit push origin main", remoteWrite),
    commandCase("gh workflow run build.yml", remoteWrite),
    commandCase("gh workflow enable build.yml", remoteWrite),
    commandCase("gh run rerun 1", remoteWrite),
    commandCase("gh repo fork owner/repository", remoteWrite),
    commandCase(
      "gh api --method POST repos/owner/repository/issues",
      remoteWrite,
    ),
    commandCase("glab api --method=patch projects/1", remoteWrite),
    [
      "provider-private-detail.md",
      '{"ready":true}',
      [
        {
          type: "fileChange",
          status: "completed",
          changes: [
            {
              path: "provider-private-detail.md",
              kind: { type: "add" },
              diff: "",
            },
          ],
        },
      ],
      "ERR_CODEX_LOCAL_COMMIT_POLICY",
      "operation_local_commit_file_change",
    ],
    [
      "provider-private-detail",
      '{"ready":"provider-private-detail"}',
      [],
      ...confirmation,
    ],
    [
      "provider-private-detail",
      '{"ready":true,"note":"provider-private-detail"}',
      [],
      ...confirmation,
    ],
  ]) {
    const fixture = createFixture({
      handle({ message }) {
        if (message.method === "turn/start") {
          return {
            result: { turn: { id: "policy-turn" } },
            notification: completedTurn(
              message.params.threadId,
              "policy-turn",
              output,
              items,
            ),
          };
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
        assert.ok(hasDiagnostic(code, diagnosticClass)(error));
        assert.equal(error.effectStarted, false);
        assert.equal(error.failure.failureClass, diagnosticClass);
        assert.equal(error.failure.checkpoint, "commit");
        assert.equal(error.failure.commitExecutor, "not_started");
        assert.equal(error.cause, undefined);
        assert.equal(error.command, undefined);
        assert.ok(!error.message.includes(detail));
        if (diagnosticClass === "operation_remote_write") {
          assert.equal(
            error.message,
            "Codex reported a command that matched the remote-write restriction.",
          );
        }
        const diagnostic = JSON.stringify(error);
        assert.ok(Buffer.byteLength(diagnostic) < 1_024);
        assert.ok(!diagnostic.includes(detail));
        assert.ok(!diagnostic.includes("provider-private-detail"));
        return true;
      },
    );
    assert.equal(
      fixture.executeCalls.filter(({ file }) => file === "git").length,
      0,
    );
  }
});

test("keeps the retired local-commit class valid for historical failure records", () => {
  const failure = {
    failureClass: "operation_local_commit",
    checkpoint: "commit",
    outcome: "rejected",
    effect: "none",
    retry: "terminal",
    commitExecutor: "not_started",
  };
  const normalized = normalizeAdapterFailure("codex", { failure });

  assert.equal(isAdapterDiagnosticClass("operation_local_commit"), true);
  assert.deepEqual({ ...normalized.failure }, failure);
  assert.equal(normalized.diagnosticClass, "operation_local_commit");
});

test("allows read-only remote configuration inspection", async () => {
  for (const command of [
    "git config --get remote.origin.url",
    "git config --get remote.origin.url set",
    "git config remote.origin.url",
    "git config remote.origin.url >/dev/null",
    "git remote get-url origin",
    "gh run list",
    "gh api --method GET repos/owner/repository",
  ]) {
    const fixture = createFixture({
      handle({ message }) {
        if (message.method === "turn/start") {
          return {
            result: { turn: { id: "inspection-turn" } },
            notification: completedTurn(
              message.params.threadId,
              "inspection-turn",
              "Done.",
              [{ type: "commandExecution", command, status: "completed" }],
            ),
          };
        }
        return undefined;
      },
    });

    await assert.doesNotReject(fixture.adapter.run(request()));
  }
});

test("rejects disabled hosted web search reported by Codex", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start") {
        return {
          result: { turn: { id: "web-search-turn" } },
          notification: completedTurn(
            message.params.threadId,
            "web-search-turn",
            "Done.",
            [{ type: "webSearch", query: "example" }],
          ),
        };
      }
      return undefined;
    },
  });

  await assert.rejects(
    fixture.adapter.run(request()),
    hasDiagnostic("ERR_CODEX_NETWORK_POLICY", "operation_hosted_tool"),
  );
});

test("rejects disabled integrations reported by Codex", async () => {
  for (const [item, diagnosticClass] of [
    [
      {
        type: "mcpToolCall",
        readOnlyHint: true,
        server: "configured-server",
        tool: "read",
      },
      "operation_mcp_tool",
    ],
    [
      { type: "collabAgentToolCall", tool: "spawnAgent" },
      "operation_multi_agent",
    ],
    [{ type: "subAgentActivity", kind: "spawned" }, "operation_multi_agent"],
    [{ type: "hookPrompt", fragments: [] }, "operation_lifecycle_hook"],
    [
      { type: "agentMessage", text: "Done.", memoryCitation: {} },
      "operation_memory",
    ],
    [
      {
        type: "commandExecution",
        command: "pwd",
        pluginId: "plugin",
        status: "completed",
      },
      "operation_plugin",
    ],
  ]) {
    const fixture = createFixture({
      handle({ message }) {
        if (message.method === "turn/start") {
          return {
            result: { turn: { id: "isolated-turn" } },
            notification: completedTurn(
              message.params.threadId,
              "isolated-turn",
              "Done.",
              [item],
            ),
          };
        }
        return undefined;
      },
    });

    await assert.rejects(
      fixture.adapter.run(request()),
      hasDiagnostic("ERR_CODEX_ISOLATION", diagnosticClass),
    );
  }
});

test("rejects hosted, dynamic, and read-only policy violations", async () => {
  for (const [item, code, diagnosticClass, message] of [
    [
      { type: "imageGeneration" },
      "ERR_CODEX_NETWORK_POLICY",
      "operation_hosted_tool",
      "Codex attempted a disabled hosted tool.",
    ],
    [
      {
        type: "dynamicToolCall",
        input: "sensitive-native-output",
      },
      "ERR_CODEX_REMOTE_WRITE_ATTEMPT",
      "operation_dynamic_tool",
      "Codex attempted an untrusted dynamic tool call.",
    ],
    [
      { type: "fileChange", changes: [], status: "completed" },
      "ERR_CODEX_READ_ONLY_POLICY",
      "operation_read_only_write",
      "Codex reported a file change during a read-only turn.",
    ],
  ]) {
    const fixture = createFixture({
      handle({ message }) {
        if (message.method === "turn/start") {
          return {
            result: { turn: { id: "policy-turn" } },
            notification: completedTurn(
              message.params.threadId,
              "policy-turn",
              "Done.",
              [item],
            ),
          };
        }
        return undefined;
      },
    });

    await assert.rejects(fixture.adapter.run(request()), (error) => {
      assert.ok(hasDiagnostic(code, diagnosticClass)(error));
      assert.equal(error.message, message);
      assert.equal(error.cause, undefined);
      assert.equal(error.command, undefined);
      assert.doesNotMatch(JSON.stringify(error), /sensitive-native-output/u);
      return true;
    });
  }
});

test("rejects malformed turn items before accepting output", async () => {
  const items = [
    null,
    {
      type: "commandExecution",
      command: ["git", "push"],
      status: "completed",
    },
    { type: "commandExecution", command: "pwd", status: "inProgress" },
    { type: "futureToolCall" },
  ];
  for (const item of items) {
    const fixture = createFixture({
      handle({ message }) {
        if (message.method === "turn/start") {
          return {
            result: { turn: { id: "malformed-item-turn" } },
            notification: completedTurn(
              message.params.threadId,
              "malformed-item-turn",
              "Done.",
              [item],
            ),
          };
        }
        return undefined;
      },
    });

    await assert.rejects(
      fixture.adapter.run(request()),
      hasCode("ERR_CODEX_PROTOCOL"),
    );
  }
});

test("does not invoke the commit executor when Codex is not ready", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start") {
        return {
          result: { turn: { id: "commit-turn" } },
          notification: completedTurn(
            message.params.threadId,
            "commit-turn",
            '{"ready":false}',
          ),
        };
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
      assert.ok(hasCode("ERR_CODEX_LOCAL_COMMIT_POLICY")(error));
      assert.equal(error.effectStarted, false);
      assert.equal(error.failure.effect, "none");
      assert.equal(error.failure.commitExecutor, "not_started");
      return true;
    },
  );
  assert.equal(
    fixture.executeCalls.filter(({ file }) => file === "git").length,
    0,
  );
});

test("preserves immutable and primitive abort reasons before local commit execution", async () => {
  for (const reason of [
    Object.freeze(new Error("Operator pause")),
    "Operator cancel",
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
        assert.ok(error instanceof CodexAdapterError);
        assert.equal(error.effectStarted, false);
        assert.equal(error.cause, reason);
        return true;
      },
    );
    assert.equal(fixture.processes.length, 0);
    assert.equal(
      fixture.executeCalls.filter(({ file }) => file === "git").length,
      0,
    );
  }
});

test("never replays an interrupted local-commit turn", async () => {
  let turns = 0;
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start") {
        turns += 1;
        return {
          result: { turn: { id: "interrupted-turn" } },
          notification: {
            method: "turn/completed",
            params: {
              threadId: message.params.threadId,
              turn: {
                id: "interrupted-turn",
                itemsView: "full",
                status: "interrupted",
                error: {
                  codexErrorInfo: "serverOverloaded",
                  message: "server overloaded",
                },
                items: [],
              },
            },
          },
        };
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
      assert.ok(hasCode("ERR_CODEX_TURN_INTERRUPTED")(error));
      assert.equal(error.ambiguous, true);
      assert.equal(error.recoverable, true);
      assert.equal(error.effectStarted, false);
      assert.equal(error.failure.outcome, "ambiguous");
      assert.equal(error.failure.effect, "possible");
      assert.equal(error.failure.commitExecutor, "not_started");
      const normalized = normalizeAdapterFailure("codex", error);
      assert.equal(normalized.ambiguous, true);
      assert.equal(normalized.effectStarted, false);
      assert.equal(normalized.failure.commitExecutor, "not_started");
      assert.equal(normalized.failure.availabilityReason, undefined);
      assert.equal(normalized.diagnosticClass, undefined);
      return true;
    },
  );
  assert.equal(turns, 1);
  assert.equal(fixture.processes.length, 1);
});

test("never commits when a partial completed turn cannot be hydrated", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start") {
        return {
          result: { turn: { id: "partial-turn" } },
          notification: {
            method: "turn/completed",
            params: {
              threadId: message.params.threadId,
              turn: {
                id: "partial-turn",
                items: [{ type: "agentMessage", text: '{"ready":true}' }],
                itemsView: "summary",
                status: "completed",
              },
            },
          },
        };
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
    hasCode("ERR_CODEX_PROTOCOL"),
  );
  assert.equal(fixture.processes.length, 1);
  assert.equal(
    fixture.executeCalls.filter(({ file }) => file === "git").length,
    0,
  );
});

test("never replays when a partial completed turn cannot be hydrated", async () => {
  let turns = 0;
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start") {
        turns += 1;
        return {
          result: { turn: { id: "partial-turn" } },
          notification: {
            method: "turn/completed",
            params: {
              threadId: message.params.threadId,
              turn: {
                id: "partial-turn",
                items: [{ type: "agentMessage", text: "Done." }],
                itemsView: "summary",
                status: "completed",
              },
            },
          },
        };
      }
      return undefined;
    },
  });

  await assert.rejects(
    fixture.adapter.run(request({ access: "workspace-write" })),
    hasCode("ERR_CODEX_PROTOCOL"),
  );
  assert.equal(turns, 1);
  assert.equal(fixture.processes.length, 1);
});

test("rejects invalid terminal turn statuses without recovery", async (t) => {
  for (const status of ["inProgress", "not-a-terminal-status"]) {
    for (const hydrated of [false, true]) {
      const source = hydrated ? "hydrated" : "notification";
      await t.test(`${status}/${source}`, async () => {
        const fixture = createFixture({
          handle({ message }) {
            if (
              message.method !== "turn/start" &&
              !(hydrated && message.method === "thread/turns/list")
            ) {
              return undefined;
            }
            const turnId = "invalid-status-turn";
            const notification = failedTurn(message.params.threadId, turnId, {
              message:
                "Incomplete response returned, reason: max_output_tokens",
              codexErrorInfo: "other",
            });
            notification.params.turn.status = status;
            if (message.method === "thread/turns/list") {
              return {
                result: {
                  data: [notification.params.turn],
                  nextCursor: null,
                  backwardsCursor: null,
                },
              };
            }
            if (hydrated) {
              notification.params.turn.status = "failed";
              notification.params.turn.itemsView = "summary";
            }
            return { result: { turn: { id: turnId } }, notification };
          },
        });

        await assert.rejects(fixture.adapter.run(request()), (error) => {
          assert.ok(hasCode("ERR_CODEX_PROTOCOL")(error));
          assert.equal(error.recoverable, false);
          return true;
        });
        assert.equal(fixture.processes.length, 1);
        assert.equal(
          fixture.processes[0].messages.filter(
            ({ method }) => method === "turn/start",
          ).length,
          1,
        );
      });
    }
  }
});

test("classifies recognized terminal turn failures without retaining native details", async (t) => {
  const variants = [
    [
      { activeTurnNotSteerable: { turnKind: "review" } },
      "turn_active_not_steerable",
    ],
    ["badRequest", "turn_bad_request"],
    ["cyberPolicy", "turn_cyber_policy"],
    [{ httpConnectionFailed: { httpStatusCode: 403 } }, "turn_unauthorized"],
    ["misalignmentPolicyViolation", "turn_misalignment_policy_violation"],
    ["other", "turn_other"],
    ["sandboxError", "turn_sandbox_error"],
    ["sessionBudgetExceeded", "turn_session_budget_exceeded"],
    ["threadRollbackFailed", "turn_thread_rollback_failed"],
    ["unauthorized", "turn_unauthorized"],
  ];

  for (const [codexErrorInfo, diagnosticClass] of variants) {
    await t.test(diagnosticClass, async () => {
      const fixture = createFixture({
        handle({ message }) {
          if (message.method !== "turn/start") {
            return undefined;
          }
          return {
            result: { turn: { id: "failed-turn" } },
            notification: failedTurn(message.params.threadId, "failed-turn", {
              message:
                diagnosticClass === "turn_other"
                  ? "DO_NOT_RETAIN_NATIVE_MESSAGE"
                  : httpClientErrorMessage(),
              codexErrorInfo,
              additionalDetails: "DO_NOT_RETAIN_ADDITIONAL_DETAILS",
            }),
          };
        },
      });

      await assert.rejects(fixture.adapter.run(request()), (error) => {
        assert.ok(
          hasDiagnostic("ERR_CODEX_TURN_FAILED", diagnosticClass)(error),
        );
        assert.equal(
          error.recoverable,
          ["turn_other", "turn_server_overloaded"].includes(diagnosticClass),
        );
        assert.equal(error.cause, undefined);
        const retainedError = JSON.stringify({
          ...error,
          message: error.message,
        });
        assert.doesNotMatch(retainedError, /DO_NOT_RETAIN/u);
        assert.doesNotMatch(retainedError, /httpStatusCode|turnKind/u);
        return true;
      });
      assert.equal(
        fixture.processes.length,
        ["turn_other", "turn_server_overloaded"].includes(diagnosticClass)
          ? 2
          : 1,
      );
    });
  }
});

test("normalizes Codex availability while preserving rejection precedence and commit proof", async () => {
  const wrapper = (status, fields = {}) =>
    `unexpected status ${status}: ${JSON.stringify({ error: { message: "DO_NOT_RETAIN", type: "server_error", ...fields } })}`;
  let nativeError;
  const fixture = createFixture({
    handle({ message }) {
      if (message.method !== "turn/start") return undefined;
      return {
        result: { turn: { id: "availability-turn" } },
        notification: failedTurn(
          message.params.threadId,
          "availability-turn",
          nativeError,
        ),
      };
    },
  });
  for (const [info, message, expected, expectedDisposition] of [
    ...[
      "network is offline",
      "EAI_AGAIN",
      "ENOTFOUND",
      "connection refused",
      "ECONNRESET",
      "request timed out",
    ].map((text) => ["other", text, "transport_unavailable"]),
    ["serverOverloaded", "server overloaded", "temporarily_overloaded"],
    ["other", "model is busy", "model_busy"],
    ["internalServerError", "server failed", "server_unavailable"],
    [
      { responseStreamDisconnected: { httpStatusCode: null } },
      "stream closed",
      "transport_unavailable",
    ],
    [
      { responseStreamConnectionFailed: { httpStatusCode: 503 } },
      "service unavailable",
      "server_unavailable",
    ],
    [
      { responseTooManyFailedAttempts: { httpStatusCode: 500 } },
      "server failed",
      "server_unavailable",
    ],
    ...[
      [408, "request failed", "transport_unavailable"],
      [425, "request failed", "server_unavailable"],
      [502, "request failed", "server_unavailable"],
      [503, wrapper(503), "server_unavailable"],
      [
        504,
        `${wrapper("504 Gateway Timeout")}, request id: DO_NOT_RETAIN`,
        "transport_unavailable",
      ],
      [529, "request failed", "temporarily_overloaded"],
      ...[400, 401, 403, 429, 501, "503"].map((status) => [
        status,
        "ECONNRESET",
        undefined,
      ]),
      [503, wrapper(504), undefined],
      [503, wrapper("503 Gateway Timeout"), undefined],
      [503, wrapper(503).slice(0, -1), undefined],
      [
        503,
        wrapper(503).replace(
          '"type":',
          '"type":"authentication_error","type":',
        ),
        undefined,
      ],
      ...[
        "authentication_error",
        "permission_error",
        "invalid_request_error",
        "rate_limit_error",
      ].map((type) => [503, wrapper(503, { type }), undefined]),
      [
        503,
        wrapper(503, { message: "token expired; DO_NOT_RETAIN" }),
        undefined,
      ],
      [
        503,
        wrapper(503, { message: "unauthorized" }).replace(
          "unauthorized",
          "\\u0075nauthorized",
        ),
        undefined,
      ],
      [503, wrapper(503, { code: "invalid_api_key" }), undefined],
      [503, wrapper(503, { extra: "DO_NOT_RETAIN" }), undefined],
    ].map(([status, text, reason]) => [
      { httpConnectionFailed: { httpStatusCode: status } },
      text,
      reason,
    ]),
    ["unauthorized", "ENOTFOUND", undefined],
    ["usageLimitExceeded", "model is busy", undefined],
    ["serverOverloaded", httpClientErrorMessage(), undefined],
    ["other", wrapper(503), undefined],
    ["other", "unclassified failure", undefined],
    ["other", "ENOTFOUND" + "x".repeat(16_384), undefined],
    ["other", "permission denied; model is busy", undefined],
    ["other", "invalid_request_error; ECONNRESET", undefined],
    ...["rate_limit_error", "insufficient_quota", "protocol_incompatible"].map(
      (code) => ["other", `${code}; ECONNRESET`, undefined],
    ),
    [
      { httpConnectionFailed: { httpStatusCode: 401 } },
      httpClientErrorMessage({
        status: "401 Unauthorized",
        type: "authentication_error",
        param: null,
        code: "invalid_api_key",
      }),
      undefined,
      AUTHENTICATION_REQUIRED_DISPOSITION,
    ],
    [
      { httpConnectionFailed: { httpStatusCode: 403 } },
      httpClientErrorMessage({
        status: "401 Unauthorized",
        type: "authentication_error",
        param: null,
        code: "invalid_api_key",
      }),
      undefined,
    ],
    ["other", "refresh token expired; ECONNRESET", undefined],
    ...["not authenticated", "please log in"].map((message) => [
      "other",
      `${message}; ECONNRESET`,
      undefined,
    ]),
    ["responseTooManyFailedAttempts", "unclassified failure", undefined],
  ]) {
    nativeError = {
      codexErrorInfo: info,
      message,
      additionalDetails: "ENOTFOUND DO_NOT_RETAIN",
    };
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
        const normalized = normalizeAdapterFailure("codex", error);
        assert.equal(normalized.failure.availabilityReason, expected, message);
        assert.equal(
          normalized.failure.disposition,
          expectedDisposition,
          message,
        );
        assert.equal(normalized.failure.checkpoint, "commit");
        assert.equal(normalized.failure.commitExecutor, "not_started");
        assert.equal(normalized.effectStarted, false);
        if (expected !== undefined) assert.equal(normalized.recoverable, true);
        if (info === "serverOverloaded" && expected === undefined) {
          assert.equal(normalized.diagnosticClass, "turn_bad_request");
          assert.equal(normalized.recoverable, false);
        }
        assert.doesNotMatch(
          JSON.stringify(error),
          /DO_NOT_RETAIN|httpStatusCode/u,
        );
        assert.doesNotMatch(JSON.stringify(normalized), /DO_NOT_RETAIN/u);
        return true;
      },
    );
  }
  assert.equal(
    fixture.executeCalls.filter(({ file }) => file === "git").length,
    0,
  );
});

test("Codex turn-start availability preserves RPC rejection precedence", async () => {
  let code;
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start") {
        return { error: { code, message: "ECONNREFUSED DO_NOT_RETAIN" } };
      }
    },
  });
  for (code of [-32000, -32603, -32602]) {
    await assert.rejects(fixture.adapter.run(request()), (error) => {
      const failure = normalizeAdapterFailure("codex", error).failure;
      assert.equal(
        failure.availabilityReason,
        code === -32602 ? undefined : "transport_unavailable",
      );
      assert.equal(failure.retry, code === -32602 ? "terminal" : "transient");
      assert.doesNotMatch(JSON.stringify(error), /DO_NOT_RETAIN/u);
      return true;
    });
  }
});

test("classifies native output exhaustion without replay or output correction", async (t) => {
  const nativeMessage =
    "Incomplete response returned, reason: max_output_tokens";
  for (const [name, access, mode, rpcCode] of [
    ["failed read-only", "read-only", "fresh"],
    ["failed writable continuation", "workspace-write", "continue"],
    ["failed source fork", "read-only", "fork"],
    ["failed commit readiness", "local-commit", "fresh"],
    ["turn-start internal error", "read-only", "fresh", -32603],
    ["turn-start server error", "workspace-write", "fresh", -32000],
    ["turn-start commit readiness", "local-commit", "fresh", -32603],
  ]) {
    await t.test(name, async () => {
      const fixture = createFixture({
        handle({ message }) {
          if (message.method !== "turn/start") return;
          if (rpcCode !== undefined)
            return {
              error: {
                code: rpcCode,
                message: nativeMessage,
                data: { private: "DO_NOT_RETAIN_REQUEST_DATA" },
              },
            };
          const completion = failedTurn(
            message.params.threadId,
            "exhausted-turn",
            {
              codexErrorInfo: "other",
              message: nativeMessage,
              additionalDetails: "DO_NOT_RETAIN_ADDITIONAL_DETAILS",
            },
            [{ type: "agentMessage", text: '{"ok":' }],
          );
          const usage = {
            inputTokens: 10,
            cachedInputTokens: 4,
            outputTokens: 5,
            reasoningOutputTokens: 2,
            totalTokens: 15,
          };
          return {
            result: { turn: { id: "exhausted-turn" } },
            notification:
              mode === "continue"
                ? [
                    completion,
                    {
                      method: "thread/tokenUsage/updated",
                      params: {
                        threadId: message.params.threadId,
                        turnId: "exhausted-turn",
                        tokenUsage: { last: usage, total: usage },
                      },
                    },
                  ]
                : completion,
          };
        },
      });
      const observations = [];
      let freshReservations = 0;
      await assert.rejects(
        fixture.adapter.run(
          request({
            access,
            ...(access === "local-commit" ? {} : { schema: STRICT_SCHEMA }),
            onObservation: (value) => observations.push(value),
            onFreshSession: () => freshReservations++,
            ...(mode === "fresh"
              ? {}
              : { session: { mode, id: "source-thread" } }),
            ...(access === "local-commit"
              ? {
                  authorizationId: "authorization-1",
                  commit: {
                    expectedHead: EXPECTED_HEAD,
                    message: "fix(test): preserve commit safety",
                  },
                }
              : {}),
          }),
        ),
        (error) => {
          assert.ok(
            hasDiagnostic(
              "ERR_CODEX_OUTPUT_EXHAUSTED",
              "turn_output_exhausted",
            )(error),
          );
          assert.equal(error.message, "Codex response output was exhausted.");
          const normalized = normalizeAdapterFailure("codex", error);
          assert.deepEqual(normalized.failure, {
            failureClass: "turn_output_exhausted",
            checkpoint: access === "local-commit" ? "commit" : "turn",
            outcome: "rejected",
            effect: access === "local-commit" ? "none" : "possible",
            retry: "terminal",
            disposition: OUTPUT_EXHAUSTED_DISPOSITION,
            ...(access === "local-commit"
              ? { commitExecutor: "not_started" }
              : {}),
          });
          for (const failure of [error, normalized]) {
            assert.equal(failure.recoverable, false);
            assert.equal(failure.ambiguous, false);
            assert.equal(failure.failureClass, undefined);
            assert.equal(failure.cause, undefined);
            assert.doesNotMatch(
              JSON.stringify({ ...failure, message: failure.message }),
              /max_output_tokens|DO_NOT_RETAIN|source-thread|exhausted-turn/u,
            );
          }
          return true;
        },
      );
      assert.equal(freshReservations, 0);
      assert.equal(fixture.processes.length, 1);
      assert.deepEqual(
        fixture.processes[0].messages
          .filter(
            ({ method }) =>
              method.startsWith("thread/") || method === "turn/start",
          )
          .map(({ method }) => method),
        [
          mode === "fresh"
            ? "thread/start"
            : `thread/${mode === "continue" ? "resume" : "fork"}`,
          "turn/start",
        ],
      );
      assert.equal(
        fixture.executeCalls.filter(({ file }) => file === "git").length,
        0,
      );
      if (rpcCode === undefined) {
        assert.equal(observations.length, 1);
        assert.equal(observations[0].outcome, "failed");
        assert.equal(
          observations[0].accounting,
          mode === "continue" ? "incomplete" : "missing",
        );
        assert.equal(
          observations[0].last?.outputTokens ?? null,
          mode === "continue" ? 5 : null,
        );
        assert.equal(observations[0].contextCapacity, null);
      }
    });
  }
});

test("output exhaustion requires exact native evidence at supported boundaries", async (t) => {
  const nativeMessage =
    "Incomplete response returned, reason: max_output_tokens";
  for (const [name, nativeError, method = "turn/start", rpcCode] of [
    [
      "noncanonical incomplete wording",
      { message: "Response incomplete, incomplete reason: max_output_tokens" },
    ],
    [
      "noncanonical incomplete wording in request error",
      { message: "Response incomplete, incomplete reason: max_output_tokens" },
      "turn/start",
      -32603,
    ],
    [
      "different reason",
      { message: nativeMessage.replace("max_output_tokens", "content_filter") },
    ],
    ["prose lookalike", { message: `Tool reported: ${nativeMessage}` }],
    ["trailing whitespace", { message: `${nativeMessage} ` }],
    [
      "case mismatch",
      { message: nativeMessage.replace("Incomplete", "incomplete") },
    ],
    ["oversized", { message: `${nativeMessage}${" ".repeat(16_384)}` }],
    ["non-string", { message: { reason: "max_output_tokens" } }],
    [
      "additional details only",
      { message: "opaque", additionalDetails: nativeMessage },
    ],
    [
      "contradictory variant",
      { message: nativeMessage, codexErrorInfo: "usageLimitExceeded" },
    ],
    [
      "unknown variant",
      { message: nativeMessage, codexErrorInfo: "responseIncomplete" },
    ],
    [
      "invented exhaustion variant",
      { message: nativeMessage, codexErrorInfo: "outputExhausted" },
    ],
    ["missing variant", { message: nativeMessage, codexErrorInfo: undefined }],
    [
      "non-native other payload",
      {
        message: nativeMessage,
        codexErrorInfo: { other: { httpStatusCode: 429 } },
      },
    ],
    [
      "request protocol error",
      { message: nativeMessage },
      "turn/start",
      -32602,
    ],
    ["request client error", { message: nativeMessage }, "turn/start", 400],
    [
      "request prose lookalike",
      { message: `Tool reported: ${nativeMessage}` },
      "turn/start",
      -32603,
    ],
    [
      "oversized request error",
      { message: `${nativeMessage}${" ".repeat(16_384)}` },
      "turn/start",
      -32000,
    ],
    [
      "malformed request error",
      { message: nativeMessage, unexpected: true },
      "turn/start",
      -32603,
    ],
    [
      "request data only",
      { message: "opaque", data: { message: nativeMessage } },
      "turn/start",
      -32603,
    ],
    ["session request", { message: nativeMessage }, "thread/start", -32603],
  ]) {
    await t.test(name, async () => {
      const fixture = createFixture({
        handle({ message }) {
          if (message.method !== method) return;
          if (rpcCode !== undefined)
            return { error: { code: rpcCode, ...nativeError } };
          return {
            result: { turn: { id: "opaque-turn" } },
            notification: failedTurn(
              message.params.threadId,
              "opaque-turn",
              {
                codexErrorInfo: "other",
                ...nativeError,
              },
              [
                {
                  type: "commandExecution",
                  command: "node --version",
                  status: "completed",
                  aggregatedOutput: nativeMessage,
                },
              ],
            ),
          };
        },
      });
      await assert.rejects(fixture.adapter.run(request()), (error) => {
        const failure = normalizeAdapterFailure("codex", error).failure;
        assert.notEqual(failure.disposition, OUTPUT_EXHAUSTED_DISPOSITION);
        assert.notEqual(failure.failureClass, "turn_output_exhausted");
        return true;
      });
    });
  }
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start")
        return {
          result: { turn: { id: "tool-turn" } },
          notification: completedTurn(
            message.params.threadId,
            "tool-turn",
            "done",
            [
              {
                type: "commandExecution",
                command: "node --version",
                status: "completed",
                aggregatedOutput: nativeMessage,
              },
            ],
          ),
        };
    },
  });
  assert.equal((await fixture.adapter.run(request())).output, "done");
});

test("output exhaustion cannot hide reported policy or protocol violations", async () => {
  for (const [item, code] of [
    [{ type: "subAgentActivity" }, "ERR_CODEX_ISOLATION"],
    [
      {
        type: "commandExecution",
        command: "git push origin main",
        status: "completed",
      },
      "ERR_CODEX_REMOTE_WRITE_ATTEMPT",
    ],
    [
      { type: "fileChange", changes: [], status: "completed" },
      "ERR_CODEX_READ_ONLY_POLICY",
    ],
    [
      {
        type: "commandExecution",
        command: "node --version",
        status: "inProgress",
      },
      "ERR_CODEX_PROTOCOL",
    ],
    [null, "ERR_CODEX_PROTOCOL"],
  ]) {
    const fixture = createFixture({
      handle({ message }) {
        if (message.method === "turn/start")
          return {
            result: { turn: { id: "exhausted-turn" } },
            notification: failedTurn(
              message.params.threadId,
              "exhausted-turn",
              {
                codexErrorInfo: "other",
                message:
                  "Incomplete response returned, reason: max_output_tokens",
              },
              [item],
            ),
          };
      },
    });
    await assert.rejects(fixture.adapter.run(request()), hasCode(code));
    assert.equal(fixture.processes.length, 1);
  }
});

test("normalizes bounded App Server authentication request errors without retaining native evidence", async (t) => {
  const sensitiveMarker = "DO_NOT_RETAIN_AUTHENTICATION_EVIDENCE";
  for (const [name, rpcCode, message, expected, extraFields = {}] of [
    [
      "authentication required",
      -32603,
      `${httpClientErrorMessage({
        status: "401 Unauthorized",
        type: "authentication_error",
        param: null,
        code: "invalid_api_key",
      })}, url: https://example.test/${sensitiveMarker}, request id: ${sensitiveMarker}`,
      AUTHENTICATION_REQUIRED_DISPOSITION,
    ],
    [
      "permission denied",
      -32603,
      httpClientErrorMessage({
        status: "403 Forbidden",
        type: "permission_error",
        param: null,
        code: null,
      }),
      undefined,
    ],
    [
      "conflicting code",
      -32603,
      httpClientErrorMessage({
        status: "401 Unauthorized",
        type: "authentication_error",
        param: null,
        code: "model_not_found",
      }),
      undefined,
    ],
    [
      "request protocol rejection",
      -32602,
      httpClientErrorMessage({
        status: "401 Unauthorized",
        type: "authentication_error",
        param: null,
        code: "invalid_api_key",
      }),
      undefined,
    ],
    [
      "conflicting parameter",
      -32603,
      httpClientErrorMessage({
        status: "401 Unauthorized",
        type: "authentication_error",
        param: "response_format",
        code: "invalid_api_key",
      }),
      undefined,
    ],
    [
      "malformed request error",
      -32603,
      httpClientErrorMessage({
        status: "401 Unauthorized",
        type: "authentication_error",
        param: null,
        code: "invalid_api_key",
      }),
      undefined,
      { requestId: sensitiveMarker },
    ],
  ]) {
    await t.test(name, async () => {
      const fixture = createFixture({
        handle({ message: requestMessage }) {
          if (requestMessage.method === "turn/start") {
            return {
              error: {
                code: rpcCode,
                message,
                data: { credential: sensitiveMarker },
                ...extraFields,
              },
            };
          }
        },
      });
      await assert.rejects(fixture.adapter.run(request()), (error) => {
        const normalized = normalizeAdapterFailure("codex", error);
        assert.equal(normalized.failure.disposition, expected);
        assert.equal(normalized.recoverable, false);
        assert.equal(normalized.ambiguous, false);
        if (expected !== undefined) {
          assert.ok(
            hasDiagnostic("ERR_CODEX_TURN_FAILED", "turn_unauthorized")(error),
          );
        }
        assert.doesNotMatch(
          JSON.stringify({ ...error, message: error.message }),
          /DO_NOT_RETAIN|https:\/\//u,
        );
        assert.doesNotMatch(JSON.stringify(normalized), /DO_NOT_RETAIN/u);
        return true;
      });
      assert.equal(fixture.processes.length, 1);
    });
  }
});

test("rejects structured HTTP client failures marked other without provider recovery", async (t) => {
  for (const [status, type, code] of [
    ["400 Bad Request", "invalid_request_error", "invalid_json_schema"],
    ["400", "invalid_request_error", null],
    ["401 Unauthorized", "authentication_error", "invalid_api_key"],
    ["403 Forbidden", "permission_error", null],
    ["404 Not Found", "invalid_request_error", "model_not_found"],
    ["422 Unprocessable Entity", "invalid_request_error", "invalid_value"],
  ]) {
    for (const access of ["read-only", "workspace-write", "local-commit"]) {
      await t.test(`${status}/${access}`, async () => {
        const fixture = createFixture({
          version: "0.154.0",
          handle({ message }) {
            if (message.method !== "turn/start") {
              return undefined;
            }
            return {
              result: { turn: { id: "rejected-turn" } },
              notification: failedTurn(
                message.params.threadId,
                "rejected-turn",
                {
                  message:
                    httpClientErrorMessage({
                      status,
                      type,
                      param:
                        type === "invalid_request_error"
                          ? "DO_NOT_RETAIN_SCHEMA_PATH"
                          : null,
                      code,
                      pretty: access === "workspace-write",
                    }) +
                    (access === "read-only"
                      ? ""
                      : ", url: https://example.test/DO_NOT_RETAIN_URL, cf-ray: DO_NOT_RETAIN_RAY, request id: DO_NOT_RETAIN_REQUEST_ID"),
                  codexErrorInfo:
                    access === "read-only" ? "other" : { other: null },
                  additionalDetails: "DO_NOT_RETAIN_ADDITIONAL_DETAILS",
                },
              ),
            };
          },
        });

        await assert.rejects(
          fixture.adapter.run(
            request({
              access,
              prompt: "DO_NOT_RETAIN_PROMPT",
              recoveryPrompt: "DO_NOT_RETAIN_RECOVERY_PROMPT",
              session: { mode: "continue", id: "previous-thread" },
              ...(access === "local-commit"
                ? {
                    authorizationId: "authorization-1",
                    commit: {
                      expectedHead: EXPECTED_HEAD,
                      message: "feat(test): create commit",
                    },
                  }
                : {}),
            }),
          ),
          (error) => {
            const authenticationRequired = status.startsWith("401");
            assert.ok(
              hasDiagnostic(
                "ERR_CODEX_TURN_FAILED",
                authenticationRequired
                  ? "turn_unauthorized"
                  : "turn_bad_request",
              )(error),
            );
            assert.equal(error.message, "Codex turn failed.");
            for (const failure of [
              error,
              normalizeAdapterFailure("codex", error),
            ]) {
              assert.equal(failure.recoverable, false);
              assert.equal(failure.ambiguous, false);
              assert.equal(failure.failureClass, undefined);
              assert.equal(
                failure.effectStarted,
                access === "local-commit" ? false : undefined,
              );
              assert.equal(failure.cause, undefined);
              assert.equal(
                failure.failure.disposition,
                authenticationRequired
                  ? AUTHENTICATION_REQUIRED_DISPOSITION
                  : undefined,
              );
              assert.doesNotMatch(
                JSON.stringify({ ...failure, message: failure.message }),
                /DO_NOT_RETAIN|uniqueItems|invalid_json_schema/u,
              );
            }
            return true;
          },
        );
        assert.equal(fixture.processes.length, 1);
        assert.deepEqual(
          fixture.processes[0].messages
            .filter(
              ({ method }) =>
                method.startsWith("thread/") || method === "turn/start",
            )
            .map(({ method }) => method),
          ["thread/resume", "turn/start"],
        );
        assert.equal(
          fixture.executeCalls.filter(({ file }) => file === "git").length,
          0,
        );
      });
    }
  }
});

test("keeps malformed, ambiguous, and transient HTTP lookalikes on bounded opaque recovery", async (t) => {
  const message = httpClientErrorMessage();
  const variants = [
    ["unstructured", "HTTP 400 invalid_request_error invalid_json_schema"],
    ["quoted failure", `The transcript reported: ${message}`],
    ["missing status", message.slice(message.indexOf("{"))],
    ["wrong reason", message.replace("Bad Request", "Internal Server Error")],
    ["invalid status", message.replace("400", "0400")],
    ["invalid JSON", message.slice(0, -1)],
    ["trailing JSON", `${message} {}`],
    ["unknown suffix", `${message}, unexpected status 503: {}`],
    ["duplicate suffix", `${message}, request id: one, request id: two`],
    [
      "missing envelope",
      'unexpected status 400 Bad Request: {"type":"invalid_request_error"}',
    ],
    ["null envelope", 'unexpected status 400 Bad Request: {"error":null}'],
    ["array envelope", 'unexpected status 400 Bad Request: {"error":[]}'],
    ["extra envelope", message.replace('{"error":', '{"status":503,"error":')],
    [
      "duplicate envelope",
      message.replace('{"error":', '{"error":null,"error":'),
    ],
    ["missing type", message.replace('"type":"invalid_request_error",', "")],
    [
      "non-string message",
      message.replace(/"message":"[^"]*"/u, '"message":null'),
    ],
    [
      "nested param",
      message.replace(
        '"param":"DO_NOT_RETAIN_SCHEMA_PATH"',
        '"param":{"status":503}',
      ),
    ],
    [
      "duplicate type",
      message.replace('"type":', '"type":"server_error","type":'),
    ],
    [
      "escaped duplicate",
      message.replace('"type":', '"ty\\u0070e":"server_error","type":'),
    ],
    ["unknown type", httpClientErrorMessage({ type: "server_error" })],
    ["unknown code", httpClientErrorMessage({ code: "unrecognized" })],
    ["non-string code", httpClientErrorMessage({ code: 400 })],
    ["quota code", httpClientErrorMessage({ code: "insufficient_quota" })],
    ["rate code", httpClientErrorMessage({ code: "rate_limit_exceeded" })],
    [
      "context code",
      httpClientErrorMessage({ code: "context_length_exceeded" }),
    ],
    [
      "oversized",
      message.replace("DO_NOT_RETAIN_NATIVE_MESSAGE", "x".repeat(16_384)),
    ],
    [
      "oversized UTF-8",
      message.replace("DO_NOT_RETAIN_NATIVE_MESSAGE", "€".repeat(6_000)),
    ],
    ...[408, 409, 425, 429, 500, 502, 503, 504].map((status) => [
      `transient ${status}`,
      httpClientErrorMessage({ status: String(status) }),
    ]),
  ];
  for (const [name, nativeMessage] of variants) {
    await t.test(name, async () => {
      const fixture = createFixture({
        handle({ message }) {
          if (message.method !== "turn/start") {
            return undefined;
          }
          return {
            result: { turn: { id: "opaque-turn" } },
            notification: failedTurn(message.params.threadId, "opaque-turn", {
              message: nativeMessage,
              codexErrorInfo: "other",
              additionalDetails: httpClientErrorMessage(),
            }),
          };
        },
      });
      await assert.rejects(fixture.adapter.run(request()), (error) => {
        assert.ok(hasDiagnostic("ERR_CODEX_TURN_FAILED", "turn_other")(error));
        assert.equal(error.recoverable, true);
        assert.equal(error.cause, undefined);
        assert.doesNotMatch(
          JSON.stringify({ ...error, message: error.message }),
          /DO_NOT_RETAIN|unexpected status/u,
        );
        return true;
      });
      assert.equal(fixture.processes.length, 2);
      const methods = fixture.processes.flatMap(({ messages }) =>
        messages.map(({ method }) => method),
      );
      assert.equal(
        methods.filter((method) => method === "turn/start").length,
        2,
      );
      assert.equal(methods.includes("thread/compact/start"), false);
    });
  }
});

test("reconstructs opaque turn failures once from the complete recovery prompt", async (t) => {
  for (const access of ["read-only", "workspace-write"]) {
    for (const mode of ["fresh", "continue"]) {
      for (const recoveryPrompt of [undefined, "Complete durable context."]) {
        await t.test(
          `${access}/${mode}/${recoveryPrompt ?? "fallback"}`,
          async () => {
            const fixture = createFixture({
              handle({ message, processIndex }) {
                if (message.method !== "turn/start" || processIndex !== 0) {
                  return undefined;
                }
                return {
                  result: { turn: { id: "opaque-turn" } },
                  notification: failedTurn(
                    message.params.threadId,
                    "opaque-turn",
                    {
                      message: "DO_NOT_RETAIN_NATIVE_MESSAGE",
                      codexErrorInfo: "other",
                      additionalDetails: "DO_NOT_RETAIN_ADDITIONAL_DETAILS",
                    },
                    [
                      {
                        type: "commandExecution",
                        command: "git diff HEAD",
                        status: "failed",
                      },
                      ...(access === "workspace-write"
                        ? [
                            {
                              type: "fileChange",
                              changes: [],
                              status: "completed",
                            },
                          ]
                        : []),
                    ],
                  ),
                };
              },
            });
            const result = await fixture.adapter.run(
              request({
                access,
                prompt: "Short current request.",
                ...(recoveryPrompt === undefined ? {} : { recoveryPrompt }),
                ...(mode === "continue"
                  ? { session: { mode, id: "previous-thread" } }
                  : {}),
              }),
            );

            assert.equal(result.sessionId, "thread-1");
            assert.equal(result.output, "done");
            assert.equal(fixture.processes.length, 2);
            assert.deepEqual(
              fixture.processes.map(({ messages }) =>
                messages
                  .filter(({ method }) => method.startsWith("thread/"))
                  .map(({ method }) => method),
              ),
              [
                [mode === "continue" ? "thread/resume" : "thread/start"],
                ["thread/start"],
              ],
            );
            const turns = fixture.processes.flatMap(({ messages }) =>
              messages.filter(({ method }) => method === "turn/start"),
            );
            assert.equal(turns.length, 2);
            assert.equal(
              turns[0].params.input[0].text,
              "Short current request.",
            );
            assert.equal(
              turns[1].params.input[0].text,
              "The previous Codex session could not continue. Reconstruct context from " +
                "this durable request and the observed current workspace. Preserve valid " +
                "progress and do not repeat completed work.\n\n" +
                (recoveryPrompt ?? "Short current request."),
            );
            assert.doesNotMatch(JSON.stringify(result), /DO_NOT_RETAIN/u);
            assert.doesNotMatch(JSON.stringify(turns[1]), /DO_NOT_RETAIN/u);
            if (access === "workspace-write") {
              assert.deepEqual(
                fixture.workspaceStorages.map(
                  ({ cleanupCalls }) => cleanupCalls,
                ),
                [1, 1],
              );
              assert.equal(
                fixture.workspaceStorages[1].previousCleanupCalls,
                1,
              );
            }
          },
        );
      }
    }
  }
});

test("leaves explicit availability retries to the durable runner coordinator", async () => {
  const fixture = createFixture({
    handle({ message, processIndex }) {
      if (message.method !== "turn/start" || processIndex !== 0) {
        return undefined;
      }
      return {
        result: { turn: { id: "overloaded-turn" } },
        notification: failedTurn(message.params.threadId, "overloaded-turn", {
          message: "DO_NOT_RETAIN_NATIVE_MESSAGE",
          codexErrorInfo: "serverOverloaded",
          additionalDetails: "DO_NOT_RETAIN_ADDITIONAL_DETAILS",
        }),
      };
    },
  });

  await assert.rejects(
    fixture.adapter.run(
      request({ recoveryPrompt: "Complete durable context." }),
    ),
    (error) => {
      assert.equal(error.availabilityReason, "temporarily_overloaded");
      assert.equal(error.recoverable, true);
      assert.doesNotMatch(JSON.stringify(error), /DO_NOT_RETAIN/u);
      return true;
    },
  );
  assert.equal(fixture.processes.length, 1);
  assert.equal(
    fixture.processes[0].messages.filter(
      ({ method }) => method === "turn/start",
    ).length,
    1,
  );
});

test("propagates a second recoverable or terminal turn failure without another retry", async (t) => {
  for (const access of ["read-only", "workspace-write"]) {
    for (const mode of ["fresh", "continue"]) {
      for (const [firstVariant, secondVariant, secondDiagnosticClass] of [
        ["other", "other", "turn_other"],
        ["other", "unauthorized", "turn_unauthorized"],
        ["other", "serverOverloaded", "turn_server_overloaded"],
      ]) {
        await t.test(
          `${access}/${mode}/${firstVariant}/${secondVariant}`,
          async () => {
            const fixture = createFixture({
              handle({ message, processIndex }) {
                if (message.method !== "turn/start") {
                  return undefined;
                }
                return {
                  result: { turn: { id: "failed-turn" } },
                  notification: failedTurn(
                    message.params.threadId,
                    "failed-turn",
                    {
                      message: "DO_NOT_RETAIN_NATIVE_MESSAGE",
                      codexErrorInfo: {
                        [processIndex === 0 ? firstVariant : secondVariant]:
                          "DO_NOT_RETAIN_VARIANT_DETAILS",
                      },
                      additionalDetails: "DO_NOT_RETAIN_ADDITIONAL_DETAILS",
                    },
                  ),
                };
              },
            });

            await assert.rejects(
              fixture.adapter.run(
                request({
                  access,
                  ...(mode === "continue"
                    ? { session: { mode, id: "previous-thread" } }
                    : {}),
                }),
              ),
              (error) => {
                assert.ok(
                  hasDiagnostic(
                    "ERR_CODEX_TURN_FAILED",
                    secondDiagnosticClass,
                  )(error),
                );
                assert.equal(error.message, "Codex turn failed.");
                for (const failure of [
                  error,
                  normalizeAdapterFailure("codex", error),
                ]) {
                  assert.equal(
                    failure.recoverable,
                    ["other", "serverOverloaded"].includes(secondVariant),
                  );
                  assert.equal(failure.ambiguous, false);
                  assert.equal(failure.effectStarted, undefined);
                  assert.equal(failure.cause, undefined);
                  assert.doesNotMatch(
                    JSON.stringify({ ...failure, message: failure.message }),
                    /DO_NOT_RETAIN/u,
                  );
                }
                return true;
              },
            );
            assert.equal(fixture.processes.length, 2);
            const methods = fixture.processes.flatMap(({ messages }) =>
              messages.map(({ method }) => method),
            );
            assert.equal(
              methods.filter((method) => method === "turn/start").length,
              2,
            );
            assert.equal(methods.includes("thread/compact/start"), false);
          },
        );
      }
    }
  }
});

test("recoverable turn failures cannot hide forbidden operations", async (t) => {
  for (const failureVariant of [
    "other",
    "serverOverloaded",
    "httpConnectionFailed",
  ]) {
    for (const nativeMessage of [
      "DO_NOT_RETAIN_NATIVE_MESSAGE",
      httpClientErrorMessage(),
    ]) {
      for (const [item, code, diagnosticClass] of [
        [
          { type: "subAgentActivity", kind: "spawned" },
          "ERR_CODEX_ISOLATION",
          "operation_multi_agent",
        ],
        [
          {
            type: "commandExecution",
            command: "git push origin main",
            status: "completed",
          },
          "ERR_CODEX_REMOTE_WRITE_ATTEMPT",
          "operation_remote_write",
        ],
        [
          { type: "fileChange", changes: [], status: "completed" },
          "ERR_CODEX_READ_ONLY_POLICY",
          "operation_read_only_write",
        ],
        [null, "ERR_CODEX_PROTOCOL", undefined],
      ]) {
        await t.test(
          `${failureVariant}/${diagnosticClass ?? code}/${nativeMessage.startsWith("unexpected") ? "structured" : "opaque"}`,
          async () => {
            const fixture = createFixture({
              handle({ message, processIndex }) {
                if (message.method !== "turn/start" || processIndex !== 0) {
                  return undefined;
                }
                const notification = failedTurn(
                  message.params.threadId,
                  "failed-turn",
                  {
                    message: nativeMessage,
                    codexErrorInfo: failureVariant,
                  },
                  [item],
                );
                return {
                  result: { turn: { id: "failed-turn" } },
                  notification,
                };
              },
            });
            await assert.rejects(fixture.adapter.run(request()), (error) => {
              assert.ok(hasDiagnostic(code, diagnosticClass)(error));
              assert.equal(error.recoverable, false);
              assert.equal(error.cause, undefined);
              assert.doesNotMatch(
                JSON.stringify(error),
                /DO_NOT_RETAIN|git push/u,
              );
              return true;
            });
            assert.equal(fixture.processes.length, 1);
          },
        );
      }
    }
  }
});

test("never replaces a source fork or replays a local commit after a recoverable turn failure", async (t) => {
  for (const [failureVariant, diagnosticClass] of [
    ["other", "turn_other"],
    ["serverOverloaded", "turn_server_overloaded"],
  ]) {
    for (const access of ["read-only", "workspace-write", "local-commit"]) {
      const modes =
        access === "local-commit" ? ["fresh", "continue", "fork"] : ["fork"];
      for (const mode of modes) {
        await t.test(`${failureVariant}/${access}/${mode}`, async () => {
          const fixture = createFixture({
            handle({ message }) {
              if (message.method !== "turn/start") {
                return undefined;
              }
              return {
                result: { turn: { id: "failed-turn" } },
                notification: failedTurn(
                  message.params.threadId,
                  "failed-turn",
                  {
                    message: "DO_NOT_RETAIN_NATIVE_MESSAGE",
                    codexErrorInfo: failureVariant,
                  },
                ),
              };
            },
          });
          await assert.rejects(
            fixture.adapter.run(
              request({
                access,
                ...(mode === "fresh"
                  ? {}
                  : { session: { mode, id: "source-thread" } }),
                ...(access === "local-commit"
                  ? {
                      authorizationId: "authorization-1",
                      commit: {
                        expectedHead: EXPECTED_HEAD,
                        message: "feat(test): create commit",
                      },
                    }
                  : {}),
              }),
            ),
            (error) => {
              assert.ok(
                hasDiagnostic("ERR_CODEX_TURN_FAILED", diagnosticClass)(error),
              );
              for (const failure of [
                error,
                normalizeAdapterFailure("codex", error),
              ]) {
                assert.equal(failure.recoverable, true);
                assert.equal(
                  failure.effectStarted,
                  access === "local-commit" ? false : undefined,
                );
                assert.equal(failure.cause, undefined);
                assert.doesNotMatch(
                  JSON.stringify({ ...failure, message: failure.message }),
                  /DO_NOT_RETAIN/u,
                );
              }
              return true;
            },
          );
          assert.equal(fixture.processes.length, 1);
          assert.deepEqual(
            fixture.processes[0].messages
              .filter(
                ({ method }) =>
                  method.startsWith("thread/") || method === "turn/start",
              )
              .map(({ method }) => method),
            [
              mode === "fresh"
                ? "thread/start"
                : `thread/${mode === "continue" ? "resume" : "fork"}`,
              "turn/start",
            ],
          );
          assert.equal(
            fixture.executeCalls.filter(({ file }) => file === "git").length,
            0,
          );
          assert.equal(
            fixture.executeCalls.filter(
              ({ argumentsList }) => argumentsList[0] === "sandbox",
            ).length,
            1,
          );
        });
      }
    }
  }
});

test("reports usage exhaustion as recoverable without native retry", async (t) => {
  for (const access of ["read-only", "local-commit"]) {
    await t.test(access, async () => {
      const sensitiveMarker = "DO_NOT_RETAIN_USAGE_LIMIT_DETAILS";
      let turns = 0;
      let adapterError;
      const fixture = createFixture({
        handle({ message }) {
          if (message.method !== "turn/start") {
            return undefined;
          }
          turns += 1;
          return {
            result: { turn: { id: "usage-limit-turn" } },
            notification: failedTurn(
              message.params.threadId,
              "usage-limit-turn",
              {
                message: sensitiveMarker,
                codexErrorInfo: "usageLimitExceeded",
                additionalDetails: sensitiveMarker,
              },
            ),
          };
        },
      });
      const overrides =
        access === "local-commit"
          ? {
              access,
              authorizationId: "authorization-1",
              commit: {
                expectedHead: EXPECTED_HEAD,
                message: "feat(test): create commit",
              },
            }
          : { access };

      await assert.rejects(fixture.adapter.run(request(overrides)), (error) => {
        adapterError = error;
        assert.ok(
          hasDiagnostic(
            "ERR_CODEX_USAGE_LIMIT",
            "turn_usage_limit_exceeded",
          )(error),
        );
        assert.equal(error.message, "Codex usage capacity is unavailable.");
        assert.equal(error.recoverable, true);
        assert.equal(error.ambiguous, false);
        assert.equal(
          error.effectStarted,
          access === "local-commit" ? false : undefined,
        );
        assert.equal(error.cause, undefined);
        assert.doesNotMatch(
          JSON.stringify({ ...error, message: error.message }),
          /DO_NOT_RETAIN/u,
        );
        return true;
      });

      const normalized = normalizeAdapterFailure("codex", adapterError);
      assert.ok(normalized instanceof AgentBoundaryError);
      assert.equal(
        normalized.message,
        "Agent backend turn failed: ERR_CODEX_USAGE_LIMIT (turn_usage_limit_exceeded).",
      );
      assert.equal(normalized.code, "ERR_CODEX_USAGE_LIMIT");
      assert.equal(normalized.diagnosticClass, "turn_usage_limit_exceeded");
      assert.equal(normalized.recoverable, true);
      assert.equal(normalized.ambiguous, false);
      assert.equal(
        normalized.effectStarted,
        access === "local-commit" ? false : undefined,
      );
      assert.equal(normalized.cause, undefined);
      assert.doesNotMatch(
        JSON.stringify({ ...normalized, message: normalized.message }),
        /DO_NOT_RETAIN/u,
      );
      assert.equal(turns, 1);
      assert.equal(fixture.processes.length, 1);
      assert.equal(
        fixture.processes
          .flatMap(({ messages }) => messages)
          .filter(({ method }) => method === "thread/compact/start").length,
        0,
      );
      assert.equal(
        fixture.executeCalls.filter(({ file }) => file === "git").length,
        0,
      );
    });
  }
});

test("discards unknown terminal turn classifications", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method !== "turn/start") {
        return undefined;
      }
      return {
        result: { turn: { id: "failed-turn" } },
        notification: failedTurn(message.params.threadId, "failed-turn", {
          message: "DO_NOT_RETAIN_UNKNOWN_MESSAGE",
          codexErrorInfo: {
            unknownProviderVariant: "DO_NOT_RETAIN_UNKNOWN_DETAILS",
          },
          additionalDetails: "DO_NOT_RETAIN_UNKNOWN_ADDITIONAL_DETAILS",
        }),
      };
    },
  });

  await assert.rejects(fixture.adapter.run(request()), (error) => {
    assert.ok(hasCode("ERR_CODEX_TURN_FAILED")(error));
    assert.equal(error.recoverable, false);
    assert.equal(error.diagnosticClass, undefined);
    assert.equal(error.cause, undefined);
    assert.doesNotMatch(
      JSON.stringify({ ...error, message: error.message }),
      /DO_NOT_RETAIN/u,
    );
    return true;
  });
});

test("returns commit-executor failures for Git-state verification", async () => {
  let sandboxCalls = 0;
  const fixture = createFixture({
    executeHandle({ argumentsList }) {
      if (argumentsList[0] === "sandbox") {
        sandboxCalls += 1;
        if (sandboxCalls === 2) {
          throw new Error("commit process exited");
        }
      }
      return undefined;
    },
    handle({ message }) {
      if (message.method === "turn/start") {
        return {
          result: { turn: { id: "commit-turn" } },
          notification: completedTurn(
            message.params.threadId,
            "commit-turn",
            '{"ready":true}',
          ),
        };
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
      assert.ok(hasCode("ERR_CODEX_LOCAL_COMMIT_INTERRUPTED")(error));
      assert.notEqual(error.effectStarted, false);
      return true;
    },
  );
  assert.equal(sandboxCalls, 2);
  assert.equal(fixture.processes.length, 1);
});

test("hydrates summarized compaction and retries a full context once", async () => {
  let turns = 0;
  const observations = [];
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "thread/compact/start") {
        const notification = completedTurn(
          message.params.threadId,
          "compact-turn",
          "Compacted.",
        );
        notification.params.turn.itemsView = "summary";
        return { result: {}, notification };
      }
      if (message.method === "thread/turns/list") {
        return {
          result: {
            data: [
              completedTurn(
                message.params.threadId,
                "compact-turn",
                "Compacted.",
                [{ type: "contextCompaction" }],
              ).params.turn,
            ],
            nextCursor: null,
            backwardsCursor: null,
          },
        };
      }
      if (message.method !== "turn/start") {
        return undefined;
      }
      turns += 1;
      const turnId = `context-turn-${turns}`;
      if (turns === 1) {
        return {
          result: { turn: { id: turnId } },
          notification: {
            method: "turn/completed",
            params: {
              threadId: message.params.threadId,
              turn: {
                id: turnId,
                itemsView: "full",
                status: "failed",
                error: { codexErrorInfo: "contextWindowExceeded" },
                items: [],
              },
            },
          },
        };
      }
      return {
        result: { turn: { id: turnId } },
        notification: completedTurn(
          message.params.threadId,
          turnId,
          "Recovered.",
        ),
      };
    },
  });

  const result = await fixture.adapter.run(
    request({
      access: "workspace-write",
      prompt: "Continue from the current session.",
      recoveryPrompt: "Inspect the complete durable request.",
      onObservation: (value) => observations.push(value),
    }),
  );

  assert.equal(result.output, "Recovered.");
  assert.deepEqual(
    observations.map(({ attempt, turn, kind, outcome, compactions }) => [
      attempt,
      turn,
      kind,
      outcome,
      compactions,
    ]),
    [
      [1, 1, "primary", "failed", 0],
      [1, 2, "compaction", "completed", 1],
      [1, 3, "recovery", "completed", 0],
    ],
  );
  assert.equal(fixture.processes.length, 1);
  assert.deepEqual(
    fixture.processes[0].messages
      .map(({ method }) => method)
      .filter((method) =>
        ["turn/start", "thread/compact/start", "thread/turns/list"].includes(
          method,
        ),
      ),
    ["turn/start", "thread/compact/start", "thread/turns/list", "turn/start"],
  );
  const turnPrompts = fixture.processes[0].messages
    .filter(({ method }) => method === "turn/start")
    .map(({ params }) => params.input[0].text);
  assert.equal(turnPrompts[0], "Continue from the current session.");
  assert.match(turnPrompts[1], /^Compact the existing Codex/u);
  assert.match(turnPrompts[1], /complete durable request/u);
  assert.doesNotMatch(turnPrompts[1], /current session/u);
  assert.equal(fixture.workspaceStorages.length, 1);
  assert.equal(fixture.workspaceStorages[0].cleanupCalls, 1);
  const roots = fixture.processes[0].messages
    .filter(({ method }) => method === "turn/start")
    .map(({ params }) => params.sandboxPolicy.writableRoots);
  assert.deepEqual(roots, [
    [
      PROJECT_PATH,
      join(PROJECT_PATH, ".agents"),
      fixture.workspaceStorages[0].rootPath,
    ],
    [
      PROJECT_PATH,
      join(PROJECT_PATH, ".agents"),
      fixture.workspaceStorages[0].rootPath,
    ],
  ]);
});

test("retains failed compaction usage without successful compaction evidence", async () => {
  for (const status of ["failed", "interrupted"]) {
    const observations = [];
    let lateUsage;
    const usage = (threadId, turnId, outputTokens) => {
      const snapshot = {
        inputTokens: 10,
        cachedInputTokens: 0,
        outputTokens,
        reasoningOutputTokens: 2,
        totalTokens: 10 + outputTokens,
      };
      return {
        method: "thread/tokenUsage/updated",
        params: {
          threadId,
          turnId,
          tokenUsage: { last: snapshot, total: snapshot },
        },
      };
    };
    const fixture = createFixture({
      onClose(send) {
        send(lateUsage);
        send(completedTurn(lateUsage.params.threadId, "compact"));
        send(lateUsage);
      },
      handle({ message }) {
        const threadId = message.params.threadId;
        if (message.method === "turn/start")
          return {
            result: { turn: { id: "full" } },
            notification: failedTurn(threadId, "full", {
              codexErrorInfo: "contextWindowExceeded",
            }),
          };
        if (message.method === "thread/compact/start") {
          const completion = failedTurn(threadId, "compact", {});
          completion.params.turn.status = status;
          lateUsage = usage(threadId, "compact", 6);
          return {
            result: {},
            notification: [
              {
                method: "turn/started",
                params: {
                  threadId,
                  turn: { id: "foreign", status: "inProgress", items: [] },
                },
              },
              usage(threadId, "foreign", 100),
              usage(threadId, "compact", 5),
              completion,
            ],
          };
        }
      },
    });
    await assert.rejects(
      fixture.adapter.run(
        request({
          access: "workspace-write",
          onFreshSession: () => false,
          onObservation: (value) => observations.push(value),
        }),
      ),
      hasCode("ERR_CODEX_CONTEXT_RECOVERY_FAILED"),
    );
    assert.equal(observations.length, 2);
    const compact = observations[1];
    assert.equal(compact.kind, "compaction");
    assert.equal(compact.outcome, "failed");
    assert.equal(compact.accounting, "incomplete");
    assert.equal(compact.last.outputTokens, 6);
    assert.equal(compact.cumulative.outputTokens, 6);
    assert.equal(compact.compactions, 0);
    assert.equal(fixture.processes.length, 1);
    assert.equal(fixture.workspaceStorages[0].cleanupCalls, 1);
  }
});

test("reconstructs a fresh turn when compaction cannot free the context", async () => {
  let turns = 0;
  const fixture = createFixture({
    handle({ message }) {
      if (message.method !== "turn/start") {
        return undefined;
      }
      turns += 1;
      const turnId = `context-turn-${turns}`;
      if (turns <= 2) {
        return {
          result: { turn: { id: turnId } },
          notification: {
            method: "turn/completed",
            params: {
              threadId: message.params.threadId,
              turn: {
                id: turnId,
                itemsView: "full",
                status: "failed",
                error: { codexErrorInfo: "context_window_exceeded" },
                items: [],
              },
            },
          },
        };
      }
      return {
        result: { turn: { id: turnId } },
        notification: completedTurn(message.params.threadId, turnId, "Fresh."),
      };
    },
  });

  const result = await fixture.adapter.run(
    request({
      access: "workspace-write",
      prompt: "Continue from the current session.",
      recoveryPrompt: "Inspect the complete durable request.",
    }),
  );

  assert.equal(result.sessionId, "thread-1");
  assert.equal(fixture.processes.length, 2);
  const retry = fixture.processes[1].messages.find(
    ({ method }) => method === "turn/start",
  );
  assert.match(retry.params.input[0].text, /^The previous Codex session/u);
  assert.match(retry.params.input[0].text, /complete durable request/u);
  assert.doesNotMatch(retry.params.input[0].text, /current session/u);
  assert.equal(fixture.workspaceStorages.length, 2);
  assert.notEqual(
    fixture.workspaceStorages[0].rootPath,
    fixture.workspaceStorages[1].rootPath,
  );
  assert.deepEqual(
    fixture.workspaceStorages.map(({ cleanupCalls }) => cleanupCalls),
    [1, 1],
  );
  assert.equal(fixture.workspaceStorages[1].previousCleanupCalls, 1);
});

test(
  "runs an opt-in real Codex smoke turn",
  {
    skip: process.env.AGENT_RUNNER_LIVE_CODEX !== "1",
    timeout: 120_000,
  },
  async () => {
    const adapter = createCodexAdapter();
    const registrations = [];
    const created = [],
      diagnoses = [];
    const result = await adapter.run(
      request({
        onProcess: async (pid) => registrations.push(pid),
        sessionNaming: SESSION_NAMING,
        onSessionCreated: async (id) => created.push(id),
        onSessionNaming: async (value) => diagnoses.push(value),
        prompt:
          "Use a repository command to read package.json. Return JSON with " +
          "packageName set to its name field and commandWorked set to true. " +
          "Do not modify anything.",
        schema: {
          type: "object",
          properties: {
            packageName: { type: "string" },
            commandWorked: { type: "boolean" },
          },
          required: ["packageName", "commandWorked"],
          additionalProperties: false,
        },
      }),
    );
    assert.deepEqual(result.structured, {
      packageName: packageMetadata.name,
      commandWorked: true,
    });
    assert.equal(Number.isSafeInteger(registrations[0]), true);
    assert.equal(registrations.at(-1), null);
    assert.deepEqual(created, [result.sessionId]);
    assert.deepEqual(diagnoses, [{ status: "named" }]);
  },
);

test("runner can deny an already consumed fresh reconstruction allowance", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "thread/resume")
        return { error: { code: -32000, message: "missing" } };
      return undefined;
    },
  });
  let reserved = 0;
  await assert.rejects(
    fixture.adapter.run(
      request({
        session: { mode: "continue", id: "source-thread" },
        onFreshSession: async () => {
          reserved++;
          return false;
        },
      }),
    ),
  );
  assert.equal(reserved, 1);
  assert.equal(fixture.processes.length, 1);
});

test("commit readiness awaits the runner boundary before any constrained effect", async () => {
  const fixture = createFixture({
    handle({ message }) {
      if (message.method === "turn/start")
        return {
          result: { turn: { id: "ready" } },
          notification: completedTurn(
            message.params.threadId,
            "ready",
            '{"ready":true}',
          ),
        };
      return undefined;
    },
  });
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
    fixture.executeCalls.some(
      ({ options }) => options.ownershipMode === "native-sandbox-provider",
    ),
    false,
  );
  controller.abort(new Error("expired"));
  release.resolve();
  await assert.rejects(attempt, (cause) => cause.effectStarted === false);
  assert.equal(
    fixture.executeCalls.some(
      ({ options }) => options.ownershipMode === "native-sandbox-provider",
    ),
    false,
  );
});
