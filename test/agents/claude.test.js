import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { EventEmitter, once } from "node:events";
import {
  access,
  chmod,
  link,
  mkdir,
  mkdtemp,
  readdir,
  rename,
  readFile,
  realpath,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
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
import { runInNewContext } from "node:vm";
import { createGitService } from "../../src/git/index.js";
import {
  createOwnershipDiagnostic,
  ownedArgumentVectorBytes,
} from "../../src/platform/index.js";
import { UNAVAILABLE_STORAGE_EVIDENCE } from "../support/claude-storage-evidence.js";
import { largeFinalizationResult } from "../support/index.js";

import {
  CLAUDE_BACKEND_ID,
  ClaudeAdapterError,
  createClaudeAdapter,
  recoverClaudeStorage,
  CLAUDE_STORAGE_IDENTITY,
} from "../../src/agents/claude/index.js";
import { claudeAvailabilityReason } from "../../src/agents/claude/availability.js";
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
  ADAPTER_FAILURE_CLASS,
  STRUCTURED_OUTPUT_FAILURE_CLASS,
  normalizeAdapterFailure,
} from "../../src/agents/index.js";
import { COMMAND_REFUSAL_STAGES } from "../../src/agents/observations.js";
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

import {
  retireSandboxProcesses,
  runSandboxProducer,
  sandboxDeadline,
} from "./claude-descriptor-fixture.js";
import {
  CHILD_SESSION,
  COMMAND_LAUNCHER_TOKEN,
  EXPECTED_HEAD,
  FRESH_SESSION,
  HELP,
  PROJECT_PATH,
  READ_ONLY_TOOLS,
  SOURCE_SESSION,
  claudeArguments,
  createFixture,
  directoryCommandArguments,
  directoryWorkspace,
  executeFile,
  fallbackAccess,
  hasCode,
  isIsolationProbe,
  isNativeSandboxProbe,
  option,
  processFailure,
  request,
  result,
  scopedDirectoryWorkspace,
  turnCalls,
} from "./claude-fixture.js";
import {
  CLAUDE_LOG_PATH,
  COMMON_DENY_POLICY,
  PROTECTED_DIRECTORY_EDIT_DENIALS,
  claudeBubblewrapArguments,
  createFakeBubblewrap,
  createFallbackProject,
  includesSequence,
  policyFingerprint,
  resolveTestExecutable,
  shellArgument,
} from "./claude-launcher-fixture.js";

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
  runId: "44444444-4444-4444-8444-444444444444",
  project: "sample",
  pipeline: "audit",
  role: "auditor",
});
const STRICT_SCHEMA = Object.freeze({
  type: "object",
  properties: { ok: { type: "boolean" } },
  required: ["ok"],
  additionalProperties: false,
});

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
function hasFailureClass(code, failureClass) {
  return (error) => hasCode(code)(error) && error.failureClass === failureClass;
}

function hasDiagnostic(code, diagnosticClass) {
  return (error) =>
    hasCode(code)(error) && error.diagnosticClass === diagnosticClass;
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

function capabilitiesWithoutReceipt(capabilities) {
  const { policyReceipt, ...rest } = capabilities;
  assert.equal(policyReceipt.schemaVersion, 1);
  assert.match(policyReceipt.fingerprint, /^[a-f0-9]{64}$/u);
  return rest;
}

function createSerialTurnFixture() {
  let respondToTurn;
  const { adapter, calls } = createFixture({
    handle({ call }) {
      if (claudeArguments(call)?.includes("-p")) return respondToTurn(call);
    },
  });
  return {
    calls,
    probe: adapter.probe,
    async run(turnRequest, respond) {
      assert.equal(respondToTurn, undefined);
      calls.length = 0;
      respondToTurn = respond;
      try {
        return await adapter.run(turnRequest);
      } finally {
        respondToTurn = undefined;
      }
    },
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
  for (const [access, mode, streamed] of [
    ["read-only", undefined, false],
    ["local-commit", "fork", true],
  ]) {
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
            output: "Failed to set session name. DO_NOT_RETAIN_NATIVE_METADATA",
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
                onCommitExecution: () => assert.fail("Naming cannot commit"),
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
        if (access === "local-commit") assert.equal(cause.effectStarted, false);
        assert.doesNotMatch(JSON.stringify(failure), /DO_NOT_RETAIN|22222222/u);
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

async function assertDirectoryReceipts(fixture, directory) {
  const artifactPath = join(directory.root, "artifacts");
  const workspacePolicy = {
    ...directory.workspacePolicy,
    artifactPaths: [artifactPath],
  };
  const receipts = [];
  for (const access of ["read-only", "workspace-write"]) {
    await rm(artifactPath, { recursive: true, force: true });
    const options = { access, workspacePolicy };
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
}

test("proves directory access without Git or commit preparation and binds each receipt", async (t) => {
  const directory = await directoryWorkspace(t);
  const fake = await createFakeBubblewrap(t);
  const fixture = createFixture({
    nativeSandbox: true,
    executeFallbackLauncher: true,
    env: {
      ...process.env,
      AGENT_RUNNER_FAKE_BWRAP_LOG: fake.logPath,
      PATH: `${fake.directory}${delimiter}${process.env.PATH ?? ""}`,
    },
  });
  await assertDirectoryReceipts(fixture, directory);
  // A later repository probe must still perform its independent Git proof.
  assert.equal((await fixture.adapter.probe()).localCommit, true);
  assert.ok(fixture.calls.some(isProbeRepositorySetup));
});

test("binds Claude directory receipts to the declared workspace policy", async (t) => {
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
  const selected = await fixture.adapter.probe({
    ...options,
    workspacePolicy: {
      ...directory.workspacePolicy,
      inspectionPaths: [directory.input],
    },
  });
  assert.notEqual(
    selected.policyReceipt.fingerprint,
    before.policyReceipt.fingerprint,
  );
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
  await assertDirectoryReceipts(fixture, directory);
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
  // A later repository probe must still perform its independent Git proof.
  assert.equal((await fixture.adapter.probe()).localCommit, true);
  assert.ok(fixture.calls.some(isProbeRepositorySetup));
});

test("rejects unsafe directory outputs during storage allocation and launcher admission", async (t) => {
  // No nested-denied allocation row: it refuses before launcher policy use.
  for (const [nativeSandbox, stage] of [
    [true, "allocation"],
    [true, "admission"],
    ["nested-denied", "admission"],
  ]) {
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
});

function refusal(stage) {
  return `agent-runner-claude-command: refused stage=${stage}\n`;
}

async function processOutcome(file, argumentsList, env) {
  try {
    const { stdout, stderr } = await executeFile(file, argumentsList, {
      env,
      encoding: "utf8",
      timeout: 10_000,
    });
    return { code: 0, stdout, stderr };
  } catch ({ code, stdout, stderr }) {
    return { code, stdout, stderr };
  }
}

// A gate shell holds the target until the reader of its standard error has
// closed, so the target's refusal write always meets a broken pipe.
async function closedReaderStatus(file, argumentsList, env) {
  const child = spawn(
    "/bin/sh",
    ["-c", 'read -r _ && exec "$@"', "sh", file, ...argumentsList],
    { env, stdio: ["pipe", "ignore", "pipe"] },
  );
  child.stderr.destroy();
  await once(child.stderr, "close");
  child.stdin.end("\n");
  const [code] = await once(child, "exit");
  return code;
}

const REFUSE_CALL = /\brefuse\((.*)$/gmu;
const QUOTED = /"([^"\n]*)"/gu;
const MOUNT_STAGE_CALL =
  /\b(?:fail\((?:failureStage \?\? )?|take\("[^"\n]*", )"([^"\n]*)"/gu;
const STAGE_ASSIGNMENT = /\b(?:section|stage) = "([^"\n]*)"/gu;
const SHELL_STAGE = /stage=([^'"\n]*)'/gu;

// Collect literal stages from calls, stage assignments and shell markers.
function refusalStageLiterals(source) {
  const stages = [];
  for (const [, call] of source.matchAll(REFUSE_CALL))
    for (const [, stage] of call.matchAll(QUOTED)) stages.push(stage);
  for (const pattern of [MOUNT_STAGE_CALL, STAGE_ASSIGNMENT, SHELL_STAGE])
    for (const [, stage] of source.matchAll(pattern)) stages.push(stage);
  return stages;
}

test("names fixed command refusal stages without changing exits or output", async (t) => {
  const proof = "AGENT_RUNNER_CLAUDE_COMMAND_SHELL_PROOF";
  // Accepted for historical observations but no longer emitted.
  const historicalStages = ["mount_tmpfs_type", "mount_tmpfs_missing"];
  const stages = new Set();
  for (const nativeSandbox of [true, "nested-denied"]) {
    const native = nativeSandbox === true;
    const directory = await directoryWorkspace(t);
    const fake = await createFakeBubblewrap(t);
    let checked = false;
    const fixture = createFixture({
      nativeSandbox,
      env: {
        HOME: directory.root,
        CLAUDE_CODE_SHELL: "/bin/bash",
        AGENT_RUNNER_FAKE_BWRAP_NATIVE: native ? "1" : "0",
        AGENT_RUNNER_FAKE_BWRAP_LOG: fake.logPath,
        PATH: `${fake.directory}${delimiter}${process.env.PATH ?? ""}`,
      },
      async handle({ call }) {
        if (call.file !== "claude" || !call.argumentsList.includes("-p"))
          return;
        const env = call.options.env;
        const launcher = call.commandLauncherPath;
        const launch = (argumentsList, environment) =>
          processOutcome(launcher, argumentsList, environment);
        const args = directoryCommandArguments(directory, native);
        const unauthenticated = { ...env };
        delete unauthenticated[COMMAND_LAUNCHER_TOKEN];
        // Exact lines name no launcher path, cwd, token, proof or argument.
        assert.deepEqual(await launch(args, unauthenticated), {
          code: 125,
          stdout: "",
          stderr: refusal("token_absent"),
        });
        if (native) {
          await assert.rejects(access(fake.logPath), { code: "ENOENT" });
          for (const status of [125, 0]) {
            const reported = {
              ...env,
              AGENT_RUNNER_FAKE_BWRAP_STATUS: String(status),
            };
            assert.deepEqual(await launch(args, reported), {
              code: status,
              stdout: "agent-runner-claude-isolation-ok",
              stderr: status === 125 ? refusal("child_status_125") : "",
            });
          }
        } else {
          const wrongToken = {
            ...env,
            [COMMAND_LAUNCHER_TOKEN]: "wrong-token",
          };
          assert.deepEqual(await launch(args, wrongToken), {
            code: 125,
            stdout: "",
            stderr: refusal("token_mismatch"),
          });
          assert.deepEqual(await launch(args.with(-2, "-x"), env), {
            code: 125,
            stdout: "",
            stderr: refusal("grammar_command"),
          });
          assert.equal(
            await closedReaderStatus(launcher, args, unauthenticated),
            125,
          );
          await assert.rejects(access(fake.logPath), { code: "ENOENT" });
          const executing = {
            ...env,
            AGENT_RUNNER_FAKE_BWRAP_EXECUTE_PAYLOAD: "1",
          };
          const failing = args.with(-1, "exit 125");
          assert.deepEqual(await launch(failing, executing), {
            code: 125,
            stdout: "",
            stderr: refusal("child_status_125"),
          });
          assert.deepEqual(await launch(args.with(-1, "exit 0"), executing), {
            code: 0,
            stdout: "",
            stderr: "",
          });
        }
        const shell = env.CLAUDE_CODE_SHELL;
        const command = ["-c", "printf ran"];
        const runShell = (environment) =>
          processOutcome(shell, command, environment);
        const unproved = { ...env };
        delete unproved[proof];
        assert.deepEqual(await runShell(unproved), {
          code: 125,
          stdout: "",
          stderr: refusal("shell_proof_absent"),
        });
        const wrongProof = {
          ...unproved,
          [proof]: "wrong-proof",
        };
        assert.deepEqual(await runShell(wrongProof), {
          code: 125,
          stdout: "",
          stderr: refusal("shell_proof_mismatch"),
        });
        assert.equal(await closedReaderStatus(shell, command, unproved), 125);
        assert.deepEqual(await runShell(env), {
          code: 0,
          stdout: "ran",
          stderr: "",
        });
        for (const path of [launcher, shell]) {
          const source = await readFile(path, "utf8");
          for (const stage of refusalStageLiterals(source)) {
            assert.ok(COMMAND_REFUSAL_STAGES.includes(stage), stage);
            assert.ok(!historicalStages.includes(stage), stage);
            stages.add(stage);
          }
        }
        checked = true;
      },
    });
    await fixture.adapter.run(
      request({
        cwd: directory.cwd,
        workspacePolicy: directory.workspacePolicy,
      }),
    );
    assert.equal(checked, true);
  }
  // Both generated launchers and the shell guard use only the shared stages,
  // and together they reach every current one.
  assert.deepEqual(
    [...stages, ...historicalStages].sort(),
    [...COMMAND_REFUSAL_STAGES].sort(),
  );
});

function missingDirectoryExclusions(directory) {
  const artifact = join(directory.cwd, "generated", "artifacts");
  const stateRoot = join(directory.root, "private", "state", "runs");
  return {
    workspacePolicy: {
      ...directory.workspacePolicy,
      artifactPaths: [artifact],
      stateRoot,
    },
    async assertAbsent() {
      for (const missing of [dirname(artifact), dirname(dirname(stateRoot))])
        await assert.rejects(stat(missing), { code: "ENOENT" });
    },
  };
}

test("accepts missing nested directory exclusions during workspace-write without creating them", async (t) => {
  const directory = await directoryWorkspace(t);
  const { workspacePolicy, assertAbsent } =
    missingDirectoryExclusions(directory);
  const fixture = createFixture();
  const options = { access: "workspace-write", workspacePolicy };
  assert.equal((await fixture.adapter.probe(options)).declaredWorkspace, true);
  await fixture.adapter.run(request({ cwd: directory.cwd, ...options }));
  await assertAbsent();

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
  assert.equal(turnCalls(fixture).length, 1);
});

test("directory policy verification rejects protected input, source and control mutations", async (t) => {
  for (const target of ["input", "source", "control"]) {
    const directory = await scopedDirectoryWorkspace(t);
    const boundary = await prepareDirectoryPolicy(
      { access: "workspace-write", workspacePolicy: directory.workspacePolicy },
      ClaudeAdapterError,
    );
    const path =
      target === "control"
        ? join(directory.control, "settings.json")
        : directory[target];
    await writeFile(path, "Unexpected change.\n");
    await assert.rejects(
      () => boundary.verify(),
      hasDiagnostic("ERR_CLAUDE_ISOLATION", "isolation_workspace_policy"),
      target,
    );
  }
});

test("rejects directory drift after failed attempts before reconstruction", async (t) => {
  for (const access of ["workspace-write", "read-only"]) {
    const directory = await scopedDirectoryWorkspace(t);
    let fresh = 0;
    const observations = [];
    const fixture = createFixture({
      async handle({ call }) {
        if (call.file !== "claude" || !call.argumentsList.includes("-p"))
          return;
        if (access === "workspace-write") {
          const replacement = join(directory.output, "replacement.md");
          await writeFile(replacement, await readFile(directory.selectedFile));
          await rename(replacement, directory.selectedFile);
        } else
          await writeFile(
            join(directory.output, "result.md"),
            "Unexpected change.\n",
          );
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
          access,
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

test("retains directory storage and forbids reconstruction without process retirement", async (t) => {
  let resource;
  let directory;
  // The process is entirely injected; retire its storage before the workspace.
  t.after(async () => {
    if (resource)
      await recoverClaudeStorage(
        {
          resource,
          storageForbiddenPaths: [directory.cwd],
        },
        UNAVAILABLE_STORAGE_EVIDENCE,
      );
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
      await recoverClaudeStorage(
        {
          resource: retainedResource,
          storageForbiddenPaths: [directory.cwd],
        },
        UNAVAILABLE_STORAGE_EVIDENCE,
      );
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
  const fixture = createSerialTurnFixture();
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
      await assert.rejects(
        fixture.run(request(), (call) => {
          if (typeof stdout === "function") stdout(call.options.onStdout);
          else call.options.onStdout(stdout);
          if (failed) throw processFailure();
          return { stdout: "", stderr: "" };
        }),
        (error) => {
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
        },
      );
      assert.equal(turnCalls(fixture).length, 1);
    });
  for (const [name, trailing, diagnosticClass] of [
    ["duplicate", final, "protocol_result_duplicate"],
    ["post-result", postResult("assistant"), "protocol_assistant_after_result"],
  ])
    await t.test(`local-commit readiness ${name}`, async () => {
      let commitExecutions = 0;
      // Separate capability probes from the readiness turn's sandbox calls.
      await fixture.probe();
      await assert.rejects(
        fixture.run(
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
          (call) => {
            call.options.onStdout(
              `${JSON.stringify(result({ structured: { ready: true } }))}\n${trailing}\n`,
            );
            return { stdout: "", stderr: "" };
          },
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
      assert.equal(localCommitSandboxCalls(fixture).length, 0);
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

const INIT = Object.freeze({ type: "system", subtype: "init" });
const INCONCLUSIVE_RECEIPT = receipt("inconclusive");

function receipt(outcome, stages = [], otherOutput = false) {
  return { result: outcome, stages, otherOutput };
}

function bashUse(id, input = { command: "true" }, message = {}) {
  return {
    type: "assistant",
    message: {
      id: `message-${id}`,
      role: "assistant",
      content: [{ type: "tool_use", id, name: "Bash", input }],
      ...message,
    },
  };
}

function toolResult(id, fields = {}, message = {}) {
  return {
    type: "user",
    message: {
      role: "user",
      content: [
        { type: "tool_result", tool_use_id: id, content: "", ...fields },
      ],
      ...message,
    },
  };
}

function backgroundTask(sessionId = FRESH_SESSION) {
  return {
    type: "system",
    subtype: "task_started",
    session_id: sessionId,
    task_type: "local_bash",
    task_id: "background",
    tool_use_id: "command",
  };
}

// String records are written as complete raw lines.
function receiptLines(records, sessionId = FRESH_SESSION) {
  return records
    .map((record) =>
      typeof record === "string"
        ? `${record}\n`
        : `${JSON.stringify({ session_id: sessionId, ...record })}\n`,
    )
    .join("");
}

function streamReceipt(records) {
  const progress = [];
  const stream = createClaudeStream(
    (event) => progress.push(event),
    (diagnosticClass) =>
      new ClaudeAdapterError("Invalid stream.", {
        code: "ERR_CLAUDE_PROTOCOL",
        diagnosticClass,
      }),
  );
  stream.write(receiptLines(records));
  const payload = stream.finish();
  return {
    stream,
    progress,
    payload,
    receipt: stream.trueCommandReceipt(FRESH_SESSION),
  };
}

test("Claude binds the true-command receipt to the correlated foreground Bash result", () => {
  const marked = `Exit code 125\n${refusal("token_absent")}${refusal("cleanup")}`;
  const failed = (content) => ({ is_error: true, content });
  const text = (...values) =>
    values.map((value) => ({ type: "text", text: value }));
  const use = bashUse("command");
  const other = bashUse("other", { command: "private-command" });
  const changed = { command: "true", timeout: 1000 };
  const misplacedResult = { ...toolResult("command"), type: "assistant" };
  const misplacedUse = { ...use, type: "user" };
  const replay = (block) => ({
    type: "assistant",
    message: {
      id: "replay",
      role: "assistant",
      content: [{ type: "tool_use", id: "command", ...block }],
    },
  });
  for (const [name, records, expected] of [
    ["success", [use, toolResult("command")], receipt("succeeded")],
    [
      "historical mount refusal",
      [
        use,
        toolResult(
          "command",
          failed(`Exit code 125\n${refusal("grammar_mounts")}`),
        ),
      ],
      receipt("exit_125", ["grammar_mounts"]),
    ],
    [
      "tmpfs host-kind refusals",
      [
        use,
        toolResult(
          "command",
          failed(
            `Exit code 125\n${refusal("mount_tmpfs_missing")}${refusal("mount_tmpfs_not_directory")}`,
          ),
        ),
      ],
      receipt("exit_125", ["mount_tmpfs_missing", "mount_tmpfs_not_directory"]),
    ],
    [
      "historical tmpfs type refusal",
      [
        use,
        toolResult(
          "command",
          failed(`Exit code 125\n${refusal("mount_tmpfs_type")}`),
        ),
      ],
      receipt("exit_125", ["mount_tmpfs_type"]),
    ],
    [
      "block exit 125",
      [
        use,
        toolResult(
          "command",
          failed(
            text(
              "",
              "Exit code 125",
              refusal("token_absent"),
              "",
              refusal("cleanup"),
            ),
          ),
        ),
      ],
      receipt("exit_125", ["token_absent", "cleanup"]),
    ],
    [
      "bare exit 125",
      [use, toolResult("command", failed("Exit code 125"))],
      receipt("exit_125"),
    ],
    [
      "other exit",
      [use, toolResult("command", failed("Exit code 1\n"))],
      receipt("failed_other"),
    ],
    [
      "other exit with marker",
      [
        use,
        toolResult("command", failed(`Exit code 1\n${refusal("cleanup")}`)),
      ],
      receipt("failed_other", [], true),
    ],
    [
      "exit 125 with a known mount stage and an unknown marker",
      [
        use,
        toolResult(
          "command",
          failed(
            `Exit code 125\n${refusal("unknown_stage")}${refusal("mount_tmp_open")}`,
          ),
        ),
      ],
      receipt("exit_125", ["mount_tmp_open"], true),
    ],
    [
      "marker in another command result",
      [other, use, toolResult("other", failed(marked)), toolResult("command")],
      receipt("succeeded"),
    ],
    [
      "marker in a success result",
      [use, toolResult("command", { content: marked })],
      receipt("succeeded"),
    ],
    [
      "identical replay after the result",
      [use, toolResult("command", failed(marked)), use],
      receipt("exit_125", ["token_absent", "cleanup"]),
    ],
    ["missing result", [use], receipt("missing")],
    ["no true command", [other, toolResult("other")], null],
    [
      "duplicate result",
      [use, toolResult("command"), toolResult("command")],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "result in an assistant record",
      [use, misplacedResult],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "result in an assistant record after a valid result",
      [use, toolResult("command"), misplacedResult],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "true use in a user record",
      [misplacedUse, toolResult("command")],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "misplaced replay after a valid result",
      [use, toolResult("command"), misplacedUse],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "misplaced use reserves the ID before a valid use",
      [
        { ...bashUse("command", { command: "other" }), type: "user" },
        use,
        toolResult("command"),
      ],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "second true use",
      [use, bashUse("second"), toolResult("command"), toolResult("second")],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "another tool use with the same ID",
      [
        replay({ name: "Read", input: { file_path: "private-path" } }),
        use,
        toolResult("command"),
      ],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "result before the use",
      [toolResult("command"), use, toolResult("command")],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "replay with changed input",
      [
        bashUse("command", changed),
        toolResult("command"),
        bashUse("command", { ...changed, timeout: 2000 }),
      ],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "replay with non-record input",
      [use, toolResult("command"), replay({ name: "Bash", input: "true" })],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "replay with non-string name",
      [
        use,
        toolResult("command"),
        replay({ name: 7, input: { command: "true" } }),
      ],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "wrong-role assistant message",
      [bashUse("command", undefined, { role: "user" }), toolResult("command")],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "assistant message without ID",
      [bashUse("command", undefined, { id: undefined }), toolResult("command")],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "wrong-role result message",
      [use, toolResult("command", {}, { role: "assistant" })],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "non-text error block",
      [
        use,
        toolResult(
          "command",
          failed([...text("Exit code 125"), { type: "image" }]),
        ),
      ],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "oversize error text",
      [
        use,
        toolResult("command", failed(`Exit code 125\n${"x".repeat(4096)}`)),
      ],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "too many refusal markers",
      [
        use,
        toolResult(
          "command",
          failed(`Exit code 125\n${refusal("cleanup").repeat(5)}`),
        ),
      ],
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "background command",
      [
        bashUse("command", { command: "true", run_in_background: true }),
        toolResult("command"),
      ],
      INCONCLUSIVE_RECEIPT,
    ],
  ]) {
    const {
      stream,
      payload,
      receipt: actual,
    } = streamReceipt([INIT, ...records, result()]);
    assert.doesNotThrow(stream.assertValid, name);
    assert.deepEqual(payload, result(), name);
    assert.deepEqual(actual, expected, name);
    assert.equal(stream.trueCommandObserved, expected !== null, name);
  }
});

test("Claude true-command receipts treat same-session background lifetime as inconclusive", () => {
  const use = bashUse("command");
  const acknowledged = streamReceipt([
    INIT,
    use,
    backgroundTask(),
    toolResult("command", { content: "private-acknowledgement" }),
    result(),
  ]);
  assert.equal(
    acknowledged.progress
      .filter(({ kind }) => kind.startsWith("local-command-"))
      .at(-1).activeCommands,
    1,
  );
  assert.deepEqual(acknowledged.receipt, INCONCLUSIVE_RECEIPT);
  for (const records of [
    [INIT, backgroundTask(), use, toolResult("command"), result()],
    [INIT, use, toolResult("command"), result(), backgroundTask()],
  ]) {
    const { stream, receipt: actual } = streamReceipt(records);
    assert.doesNotThrow(stream.assertValid);
    assert.deepEqual(actual, INCONCLUSIVE_RECEIPT);
  }
  // Foreign and pre-init records are never receipt evidence.
  const foreign = streamReceipt([
    backgroundTask(CHILD_SESSION),
    INIT,
    use,
    toolResult("command"),
    result(),
  ]);
  assert.deepEqual(foreign.receipt, receipt("succeeded"));
});

test("Claude true-command fingerprints stay bounded without changing stream handling", () => {
  const deep = `{"command":"true","nested":${"[".repeat(100_000)}${"]".repeat(100_000)}}`;
  assert.throws(() => JSON.stringify(JSON.parse(deep)), RangeError);
  const deepUse = JSON.stringify({
    session_id: FRESH_SESSION,
    ...bashUse("command", "DEEP_INPUT"),
  }).replace('"DEEP_INPUT"', deep);
  const plain = streamReceipt([
    INIT,
    bashUse("command"),
    toolResult("command"),
    result(),
  ]);
  assert.deepEqual(plain.receipt, receipt("succeeded"));
  for (const use of [
    deepUse,
    bashUse("command", { command: "true", description: "x".repeat(4097) }),
  ]) {
    const bounded = streamReceipt([INIT, use, toolResult("command"), result()]);
    assert.doesNotThrow(bounded.stream.assertValid);
    assert.deepEqual(bounded.payload, result());
    assert.deepEqual(bounded.receipt, INCONCLUSIVE_RECEIPT);
    assert.deepEqual(bounded.progress, plain.progress);
  }
});

test("Claude true-command receipts stay inconclusive without a terminal payload", () => {
  const {
    stream,
    payload,
    receipt: actual,
  } = streamReceipt([INIT, bashUse("command"), toolResult("command")]);
  assert.equal(payload, null);
  assert.throws(
    stream.assertValid,
    hasDiagnostic("ERR_CLAUDE_PROTOCOL", "protocol_result_missing"),
  );
  assert.deepEqual(actual, INCONCLUSIVE_RECEIPT);
});

test("classifies Claude results that contradict a failed process exit", async (t) => {
  const fixture = createSerialTurnFixture();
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
      await assert.rejects(
        fixture.run(request(), () => {
          throw processFailure(payload);
        }),
        (error) => {
          assert.ok(
            hasDiagnostic("ERR_CLAUDE_PROTOCOL", diagnosticClass)(error),
          );
          assert.equal(error.failure.retry, "terminal");
          assert.equal(error.recoverable, false);
          return true;
        },
      );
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

async function receiptTurn(
  fixture,
  records,
  { session, sessionId = FRESH_SESSION, failure } = {},
) {
  const observed = [];
  const created = [];
  let error;
  try {
    await fixture.run(
      request({
        ...(session === undefined ? {} : { session }),
        onSessionCreated: async (id) => created.push(id),
        onObservation: (...values) => observed.push(values),
      }),
      (call) => {
        const stdout = receiptLines(records, sessionId);
        if (failure !== undefined)
          throw Object.assign(new Error("process failed"), {
            stdout,
            stderr: "",
            ...failure,
          });
        call.options.onStdout(stdout);
        return { stdout: "", stderr: "" };
      },
    );
  } catch (cause) {
    error = cause;
  }
  if (observed.length === 0 && error !== undefined) throw error;
  assert.equal(observed.length, 1);
  const [record, sidecar] = observed[0];
  assert.equal(Object.hasOwn(record, "trueCommandReceipt"), false);
  assert.deepEqual(Object.keys(sidecar), ["trueCommandReceipt"]);
  return {
    failure: error && {
      code: error.code,
      diagnosticClass: error.diagnosticClass,
    },
    created,
    receipt: sidecar.trueCommandReceipt,
    observation: JSON.stringify(observed),
  };
}

test("Claude accepts a true-command receipt only from a validated normal-exit terminal", async (t) => {
  const fixture = createSerialTurnFixture();
  const refused = receipt("exit_125", ["grammar_mounts"]);
  const candidate = [
    bashUse("command"),
    toolResult("command", {
      is_error: true,
      content: `Exit code 125\n${refusal("grammar_mounts")}`,
    }),
  ];
  const errorResult = result({ error: true });
  const source = { id: SOURCE_SESSION };
  for (const [name, terminal, options, expected] of [
    [
      "malformed terminal",
      { type: "result", subtype: "success", is_error: false },
      {},
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "continuation mismatch",
      result(),
      { session: { ...source, mode: "continue" } },
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "fork reusing its source",
      result({ sessionId: SOURCE_SESSION }),
      { session: { ...source, mode: "fork" }, sessionId: SOURCE_SESSION },
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "permission denial",
      result({ error: true, permission_denials: [{ tool_name: "Read" }] }),
      {},
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "truncated output",
      errorResult,
      {
        failure: {
          code: "ERR_CHILD_PROCESS_STDIO_MAXBUFFER",
          signal: null,
          killed: false,
        },
      },
      INCONCLUSIVE_RECEIPT,
    ],
    [
      "normal nonzero exit",
      errorResult,
      { failure: { code: 1, signal: null, killed: false } },
      refused,
    ],
    ["error result after process success", errorResult, {}, refused],
    ["missing terminal", undefined, {}, INCONCLUSIVE_RECEIPT],
  ])
    await t.test(name, async () => {
      const tail = terminal === undefined ? [] : [terminal];
      const baseline = await receiptTurn(fixture, [INIT, ...tail], options);
      const actual = await receiptTurn(
        fixture,
        [INIT, ...candidate, ...tail],
        options,
      );
      assert.notEqual(actual.failure, undefined);
      if (terminal === undefined)
        assert.deepEqual(actual.failure, {
          code: "ERR_CLAUDE_PROTOCOL",
          diagnosticClass: "protocol_result_missing",
        });
      assert.deepEqual(actual.failure, baseline.failure);
      assert.deepEqual(actual.created, baseline.created);
      assert.equal(baseline.receipt, null);
      assert.deepEqual(actual.receipt, expected);
    });
});

test("Claude reports true-command provenance only beside the native observation", async () => {
  const fixture = createSerialTurnFixture();
  const background = [
    INIT,
    bashUse("command", { command: "true", run_in_background: true }),
    toolResult("command"),
  ];
  const accepted = await receiptTurn(fixture, [...background, result()]);
  assert.equal(accepted.failure, undefined);
  assert.deepEqual(accepted.receipt, INCONCLUSIVE_RECEIPT);
  const fallback = await receiptTurn(fixture, [
    ...background,
    { type: "result", subtype: "success", is_error: false },
  ]);
  assert.notEqual(fallback.failure, undefined);
  assert.deepEqual(fallback.receipt, INCONCLUSIVE_RECEIPT);
  const reported = await receiptTurn(fixture, [
    INIT,
    bashUse("command"),
    toolResult("command", {
      is_error: true,
      content: `Exit code 125\nprivate-output\n${refusal("cleanup")}`,
    }),
    result(),
  ]);
  assert.equal(reported.failure, undefined);
  assert.deepEqual(reported.receipt, receipt("exit_125", ["cleanup"], true));
  assert.doesNotMatch(
    reported.observation,
    /private-output|Exit code|agent-runner-claude-command/u,
  );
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
  const fixture = createSerialTurnFixture();
  for (const [observer, failed] of [
    ["onProgress", false],
    ["onProgress", true],
    ["onObservation", false],
    ["onObservation", true],
  ])
    await t.test(
      `${observer}: ${failed ? "provider failure" : "successful result"}`,
      async () => {
        const respond = (call) => {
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
        };
        await assert.rejects(
          fixture.run(
            request({
              [observer]({ kind }) {
                if (
                  observer === "onObservation" ||
                  kind === "local-command-completed"
                )
                  throw new Error("private-observer-error");
              },
            }),
            respond,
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

const EFFORT_HELP = `${HELP}\n--effort <level> Effort level (low, medium, high, max)`;

test("maps portable Claude effort across sessions and commit readiness", async () => {
  for (const [effort, mode] of [
    ["low", undefined],
    ["medium", "continue"],
    ["high", "fork"],
    ["xhigh", undefined],
    ["max", "continue"],
  ]) {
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
  for (const [status, access] of [
    [undefined, "read-only"],
    [400, "workspace-write"],
    [422, "local-commit"],
  ]) {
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
          hasDiagnostic("ERR_UNSUPPORTED_EFFORT", "effort_unsupported")(error),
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
      "claude-command-boundary-v15",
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

test("admits a proved access only when the unproved shell exits 125", async (t) => {
  const fakeBubblewrap = await createFakeBubblewrap(t);
  const proof = "AGENT_RUNNER_CLAUDE_COMMAND_SHELL_PROOF";
  for (const exitCode of [125, 0, 1]) {
    const shellCalls = [];
    const fixture = createFixture({
      env: {
        ...process.env,
        [proof]: "ambient-proof",
        PATH: `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`,
      },
      executeCommandShell(_file, argumentsList, options) {
        shellCalls.push({ argumentsList, options });
        if (exitCode === 0) return { stdout: "", stderr: "" };
        throw Object.assign(new Error("Command shell failed."), {
          code: exitCode,
        });
      },
    });

    const capabilities = await fixture.adapter.probe();
    const admitted = exitCode === 125;
    assert.deepEqual(
      capabilities.policyReceipt.supportedAccess,
      admitted ? ["read-only", "workspace-write", "local-commit"] : [],
      `shell exit ${exitCode}`,
    );
    assert.equal(shellCalls.length, 3);
    for (const { argumentsList, options } of shellCalls) {
      assert.deepEqual(argumentsList, ["-c", "exit 0"]);
      assert.equal(Object.hasOwn(options.env, proof), false);
    }
    assert.equal(
      fixture.calls.filter(isIsolationProbe).length,
      admitted ? 3 : 0,
    );
    if (!admitted) {
      await assert.rejects(
        fixture.adapter.run(request()),
        hasCode("ERR_UNSUPPORTED_CLAUDE_CAPABILITY"),
      );
    }
    assert.equal(turnCalls(fixture).length, 0);
  }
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

test("redacts a fallback launcher refusal without starting another turn", async (t) => {
  const fakeBubblewrap = await createFakeBubblewrap(t);
  for (const [access, diagnosticClass] of [
    ["read-only", "read_only_process_failed"],
    ["workspace-write", "writable_process_ambiguous"],
  ]) {
    const fixture = createFixture({
      env: {
        ...process.env,
        PATH: `${fakeBubblewrap.directory}${delimiter}${process.env.PATH ?? ""}`,
      },
      handle({ call }) {
        if (call.file === "claude" && call.argumentsList.includes("-p")) {
          throw Object.assign(
            processFailure(undefined, "private-launcher-stderr"),
            { code: 125 },
          );
        }
      },
      nativeSandbox: "nested-denied",
    });

    await assert.rejects(fixture.adapter.run(request({ access })), (error) => {
      assert.equal(error.code, "ERR_CLAUDE_PROCESS_INTERRUPTED");
      assert.equal(error.diagnosticClass, diagnosticClass);
      assert.doesNotMatch(error.message, /private-launcher-stderr/u);
      assert.doesNotMatch(JSON.stringify(error), /private-launcher-stderr/u);
      assert.equal(error.cause, undefined);
      return true;
    });
    assert.equal(turnCalls(fixture).length, 1);
  }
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
  await recoverClaudeStorage(
    {
      resource,
      storageForbiddenPaths: [PROJECT_PATH],
      onResource: async (value) => {
        resource = value;
      },
    },
    UNAVAILABLE_STORAGE_EVIDENCE,
  );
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
  const results = createSerialTurnFixture();
  await assert.rejects(
    results.run(request({ schema: STRICT_SCHEMA }), () => ({
      stdout: JSON.stringify(result({ structured: [true] })),
      stderr: "",
    })),
    hasFailureClass(
      "ERR_CLAUDE_STRUCTURED_OUTPUT",
      STRUCTURED_OUTPUT_FAILURE_CLASS,
    ),
  );

  for (const payload of [
    result({ subtype: "error_during_execution" }),
    result({ permission_denials: "invalid" }),
    result({ sessionId: "invalid-session" }),
  ])
    await assert.rejects(
      results.run(request(), () => ({
        stdout: JSON.stringify(payload),
        stderr: "",
      })),
      hasCode("ERR_CLAUDE_TURN_FAILED"),
    );

  const nullableOutput = await results.run(
    request({ schema: STRICT_SCHEMA }),
    () => ({
      stdout: JSON.stringify(
        result({
          output: null,
          permission_denials: null,
          structured: { ok: true },
        }),
      ),
      stderr: "",
    }),
  );
  assert.equal(nullableOutput.output, '{"ok":true}');
});

test("classifies Claude permission denials only by facts established at the guard", async (t) => {
  const fixture = createSerialTurnFixture();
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
    "git diff --check 'HEAD'",
    "git diff --check  HEAD",
    "git diff --check HEAD ",
    "git diff --check HEAD; true",
  ];
  const requiredCommand = "npm run synthetic-docs-check";
  const requiredCheck = bash(requiredCommand);
  const inventory = [requiredCommand, "git status --short"];
  const requiredNearMatches = [
    "npm run synthetic-docs-check ",
    "env npm run synthetic-docs-check",
  ];
  await fixture.probe();
  const sandboxCalls = localCommitSandboxCalls(fixture);
  assert.equal(sandboxCalls.length, 1);
  assert.match(
    option(sandboxCalls[0].argumentsList, "-e"),
    /agent-runner-claude-commit-ok/u,
  );
  // Both process envelopes converge on one denial classification, so
  // representative rows also cross the failed envelope.
  const crossEnvelope = new Set([
    "HEAD-relative content check",
    "ordinary write",
    "local-commit readiness with required check",
  ]);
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
    for (const failed of crossEnvelope.has(name) ? [false, true] : [false])
      await t.test(`${name} (${failed ? "failed" : "completed"})`, async () => {
        let commitExecutions = 0;
        const payload = result({ error: failed, permission_denials: denials });
        const commit = access === "local-commit";
        await assert.rejects(
          fixture.run(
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
            () => {
              if (failed) throw processFailure(payload);
              return { stdout: JSON.stringify(payload), stderr: "" };
            },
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
            if (commit) assert.equal(normalized.effectStarted, false);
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
        if (commit) assert.equal(localCommitSandboxCalls(fixture).length, 0);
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
  const fixture = createSerialTurnFixture();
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
  // Both process envelopes bind reasons through the same session evidence, so
  // representative rows also cross the failed envelope.
  const crossEnvelope = new Set([
    "matched memory_paused",
    "later result-session mismatch",
  ]);
  for (const [name, records, denials, diagnosticClass, options = {}] of [
    ...CLAUDE_REASON_CODES.map((code) => [
      `matched ${code}`,
      [reason({ decision_reason_code: code })],
      [unknown],
      `permission_reason_${code}`,
    ]),
    ["subagent event", [reason({ agent_id: "agent-1" })], [unknown], fallback],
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
    for (const failed of crossEnvelope.has(name) ? [false, true] : [false])
      await t.test(`${name} (${failed ? "failed" : "completed"})`, async () => {
        const progress = [];
        const observations = [];
        const payload = result({
          error: failed,
          permission_denials: denials,
          ...(options.resultSession === undefined
            ? {}
            : { sessionId: options.resultSession }),
        });
        const stdout = [init(), ...records, payload]
          .map((record) =>
            typeof record === "string" ? record : JSON.stringify(record),
          )
          .join("\n");
        await assert.rejects(
          fixture.run(
            request({
              access: "workspace-write",
              onProgress: (event) => progress.push(event),
              onObservation: (...args) => observations.push(args),
              ...(options.session === undefined
                ? {}
                : { session: options.session }),
              ...(options.requiredCheckCommands === undefined
                ? {}
                : { requiredCheckCommands: options.requiredCheckCommands }),
            }),
            () => {
              if (failed)
                throw Object.assign(new Error("process failed"), {
                  stdout,
                  stderr: "",
                });
              return { stdout, stderr: "" };
            },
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
            const privateText =
              /PRIVATE_|private-uuid|touch|generated|synthetic|call-|agent-1/u;
            assert.doesNotMatch(error.message, privateText);
            assert.doesNotMatch(normalized.message, privateText);
            assert.doesNotMatch(
              JSON.stringify({ normalized, progress, observations }),
              privateText,
            );
            return true;
          },
        );
        assert.equal(turnCalls(fixture).length, 1);
        if (name === "matched memory_paused" || name === "subagent event") {
          assert.ok(progress.length > 0);
          assert.ok(observations.length > 0);
        }
      });
});

test("binds a cached Claude permission reason only to the finished stream", () => {
  const init = { type: "system", subtype: "init", session_id: FRESH_SESSION };
  const reason = (id, fields = {}) => ({
    type: "system",
    subtype: "permission_denied",
    session_id: FRESH_SESSION,
    tool_name: "Bash",
    tool_use_id: id,
    decision_reason_code: "memory_paused",
    ...fields,
  });
  const createStream = () =>
    createClaudeStream(undefined, () => new Error("protocol"));
  const writeRecords = (stream, records) =>
    stream.write(
      records.map((record) => `${JSON.stringify(record)}\n`).join(""),
    );

  const stream = createStream();
  writeRecords(stream, [
    init,
    reason("matched"),
    reason("another-session", { session_id: CHILD_SESSION }),
    reason("wrong-tool", { tool_name: "Read" }),
    reason("absent-code", { decision_reason_code: undefined }),
    reason("unrecognized-code", { decision_reason_code: "synthetic_code" }),
    reason("non-string-code", { decision_reason_code: 1 }),
    reason("duplicate"),
    reason("duplicate"),
    reason("conflict"),
    reason("conflict", { decision_reason_code: "outside_reads_blocked" }),
    result(),
    reason("late"),
  ]);
  assert.ok(Object.isFrozen(stream));
  assert.equal(
    stream.permissionReason(FRESH_SESSION, "matched", "Bash"),
    undefined,
  );
  stream.finish();
  assert.equal(
    stream.permissionReason(FRESH_SESSION, "matched", "Bash"),
    "memory_paused",
  );
  for (const [sessionId, id, tool] of [
    [CHILD_SESSION, "matched", "Bash"],
    [FRESH_SESSION, "unmatched-id", "Bash"],
    [FRESH_SESSION, "matched", "Read"],
    [FRESH_SESSION, "matched", undefined],
    [FRESH_SESSION, "another-session", "Bash"],
    [FRESH_SESSION, "wrong-tool", "Bash"],
    [FRESH_SESSION, "absent-code", "Bash"],
    [FRESH_SESSION, "unrecognized-code", "Bash"],
    [FRESH_SESSION, "non-string-code", "Bash"],
    [FRESH_SESSION, "duplicate", "Bash"],
    [FRESH_SESSION, "conflict", "Bash"],
    [FRESH_SESSION, "late", "Bash"],
  ])
    assert.equal(stream.permissionReason(sessionId, id, tool), undefined, id);

  const overflow = createStream();
  writeRecords(overflow, [
    init,
    reason("matched"),
    ...Array.from({ length: 16_384 }, (_, index) =>
      reason(`overflow-${index}`),
    ),
    result(),
  ]);
  overflow.finish();
  assert.equal(overflow.sessionId, FRESH_SESSION);
  assert.equal(
    overflow.permissionReason(FRESH_SESSION, "matched", "Bash"),
    undefined,
  );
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

  const forbidden = createSerialTurnFixture();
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
      await assert.rejects(
        forbidden.run(request(), () => ({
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
        })),
        (error) => {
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
        },
      );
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

test("maps Claude availability aliases and statuses without adapter setup", () => {
  for (const [message, status, expected] of [
    ...[
      "network is offline",
      "EAI_AGAIN",
      "ENOTFOUND",
      "connection refused",
      "ECONNRESET",
      "request timed out",
    ].map((text) => [text, undefined, "transport_unavailable"]),
    ["overloaded_error", undefined, "temporarily_overloaded"],
    ["model is busy", undefined, "model_busy"],
    ...[
      [408, "transport_unavailable"],
      [425, "server_unavailable"],
      [500, "server_unavailable"],
      [502, "server_unavailable"],
      [503, "server_unavailable"],
      [504, "transport_unavailable"],
      [529, "temporarily_overloaded"],
    ].map(([status, reason]) => ["native error", status, reason]),
    ...[400, 401, 403, 429, 501, "503"].map((status) => [
      "ECONNRESET",
      status,
      undefined,
    ]),
    ["model is busy; quota exhausted", undefined, undefined],
    ["permission denied; connection reset", undefined, undefined],
    ["refresh token expired; ECONNRESET", undefined, undefined],
    ...[
      "refresh token expired",
      "not authenticated; ECONNRESET",
      "please log in; ECONNRESET",
      "rate_limit_error; ECONNRESET",
    ].map((text) => [text, 503, undefined]),
    ["ENOTFOUND " + "x".repeat(4_096), undefined, undefined],
    ["unclassified failure", undefined, undefined],
  ])
    assert.equal(
      claudeAvailabilityReason(message, status),
      expected,
      String(status ?? message.slice(0, 40)),
    );
});

test("normalizes Claude availability while preserving rejection precedence and commit proof", async (t) => {
  const fixture = createSerialTurnFixture();
  await fixture.probe();
  const sandboxCalls = localCommitSandboxCalls(fixture);
  assert.equal(sandboxCalls.length, 1);
  assert.match(
    option(sandboxCalls[0].argumentsList, "-e"),
    /agent-runner-claude-commit-ok/u,
  );

  const provider = [
    "ERR_CLAUDE_PROVIDER_UNAVAILABLE",
    "provider_unavailable",
    true,
  ];
  const usage = ["ERR_CLAUDE_USAGE_LIMIT", "usage_limit", true];
  const auth = [
    "ERR_CLAUDE_AUTHENTICATION_UNAVAILABLE",
    "authentication_unavailable",
    false,
  ];
  const rejected = ["ERR_CLAUDE_REQUEST_REJECTED", undefined, false];
  const unclassified = ["ERR_CLAUDE_TURN_FAILED", undefined, false];
  for (const [
    name,
    output,
    fields,
    classification,
    availabilityReason,
    failed,
  ] of [
    ["text transport", "ECONNRESET", {}, provider, "transport_unavailable"],
    [
      "status transport",
      "native error",
      { api_error_status: 408 },
      provider,
      "transport_unavailable",
    ],
    ["overload", "overloaded_error", {}, provider, "temporarily_overloaded"],
    ["model busy", "model is busy", {}, provider, "model_busy"],
    [
      "server unavailable",
      "native error",
      { api_error_status: 503 },
      provider,
      "server_unavailable",
    ],
    [
      "unmapped transient status",
      "ECONNRESET",
      { api_error_status: 501 },
      provider,
    ],
    ["string status", "ECONNRESET", { api_error_status: "503" }, rejected],
    [
      "budget before transient status",
      "ENOTFOUND",
      { api_error_status: 503, terminal_reason: "budget_exhausted" },
      usage,
    ],
    [
      "authentication status before budget",
      "ENOTFOUND",
      { api_error_status: 401, terminal_reason: "budget_exhausted" },
      auth,
    ],
    [
      "request rejection before budget",
      "ENOTFOUND",
      { api_error_status: 400, terminal_reason: "budget_exhausted" },
      rejected,
    ],
    [
      "structured output before budget",
      "ENOTFOUND",
      {
        subtype: "error_max_structured_output_retries",
        terminal_reason: "budget_exhausted",
      },
      ["ERR_CLAUDE_STRUCTURED_OUTPUT", undefined, false],
    ],
    [
      "API error before transport",
      "ENOTFOUND",
      { terminal_reason: "api_error" },
      rejected,
    ],
    ["quota before model busy", "model is busy; quota exhausted", {}, usage],
    [
      "permission text masks transport",
      "permission denied; connection reset",
      {},
      unclassified,
    ],
    [
      "expired token before text transport",
      "refresh token expired; ECONNRESET",
      {},
      auth,
    ],
    [
      "transient status with expired token",
      "refresh token expired",
      { api_error_status: 503 },
      provider,
    ],
    [
      "transient status with rate limit text",
      "rate_limit_error; ECONNRESET",
      { api_error_status: 503 },
      provider,
    ],
    ["bounded diagnostics", "ENOTFOUND " + "x".repeat(4_096), {}, unclassified],
    [
      "permission denial before model busy",
      "model is busy",
      {
        permission_denials: [
          { tool_name: "Agent", tool_input: "DO_NOT_RETAIN" },
        ],
      },
      ["ERR_CLAUDE_PERMISSION_DENIED", "permission_tool_unexposed", false],
    ],
    [
      "failed exit with usage limit",
      "API rate_limit_error",
      {},
      usage,
      undefined,
      true,
    ],
  ]) {
    await t.test(name, async () => {
      const [code, diagnosticClass, recoverable] = classification;
      const payload = result({
        error: true,
        output: `DO_NOT_RETAIN: ${output}`,
        ...fields,
      });
      let commitExecutions = 0;
      await assert.rejects(
        fixture.run(
          request({
            access: "local-commit",
            authorizationId: "availability-authorization",
            commit: {
              expectedHead: EXPECTED_HEAD,
              message: "fix(test): preserve readiness",
            },
            onCommitExecution() {
              commitExecutions += 1;
            },
          }),
          () => {
            if (failed) throw processFailure(payload);
            return { stdout: JSON.stringify(payload), stderr: "" };
          },
        ),
        (error) => {
          const normalized = normalizeAdapterFailure("claude", error);
          assert.equal(normalized.code, code);
          assert.equal(normalized.diagnosticClass, diagnosticClass);
          assert.equal(normalized.recoverable, recoverable);
          assert.equal(normalized.ambiguous, false);
          assert.equal(normalized.effectStarted, false);
          assert.deepEqual(normalized.failure, {
            failureClass: diagnosticClass ?? ADAPTER_FAILURE_CLASS,
            checkpoint: "commit",
            outcome: "rejected",
            effect: "none",
            retry: recoverable ? "transient" : "terminal",
            commitExecutor: "not_started",
            ...(availabilityReason === undefined ? {} : { availabilityReason }),
          });
          assert.doesNotMatch(
            `${error.message}${JSON.stringify(error)}${normalized.message}${JSON.stringify(normalized)}`,
            /DO_NOT_RETAIN/u,
          );
          return true;
        },
      );
      assert.equal(commitExecutions, 0);
      assert.equal(turnCalls(fixture).length, 1);
      assert.equal(localCommitSandboxCalls(fixture).length, 0);
    });
  }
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
  const fixture = createSerialTurnFixture();
  for (const mode of ["continue", "fork"]) {
    const observations = [];
    const sessionId = mode === "continue" ? FRESH_SESSION : SOURCE_SESSION;
    await assert.rejects(
      fixture.run(
        request({
          session: { id: SOURCE_SESSION, mode },
          onObservation: (value) => observations.push(value),
        }),
        () => ({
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
  const baselineTurns = new Map();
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
      if (!baselineTurns.has(access)) {
        const baseline = createFixture();
        await baseline.adapter.run(request({ access, schema: STRICT_SCHEMA }));
        baselineTurns.set(access, turnCalls(baseline)[0]);
        const unsupported = createFixture({ nativeSandbox: false });
        await assert.rejects(
          unsupported.adapter.run(request({ access, schema })),
          hasCode("ERR_UNSUPPORTED_CLAUDE_CAPABILITY"),
        );
        assert.equal(turnCalls(unsupported).length, 0);
      }
      const fixture = createFixture();
      await fixture.adapter.run(request({ access, schema }));
      const turn = turnCalls(fixture)[0];
      assert.deepEqual(
        JSON.parse(option(turn.argumentsList, "--json-schema")),
        schema,
      );
      const settings = JSON.parse(option(turn.argumentsList, "--settings"));
      const baselineTurn = baselineTurns.get(access);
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
  await recoverClaudeStorage(
    {
      resource,
      storageForbiddenPaths: [PROJECT_PATH],
      onResource: async (value) => {
        resource = value;
      },
    },
    UNAVAILABLE_STORAGE_EVIDENCE,
  );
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

test("Claude settings capacity is exact on the unowned argument route", async (t) => {
  const directory = await directoryWorkspace(t);
  const exclusions = missingDirectoryExclusions(directory);
  const extraInput = join(directory.cwd, "extra-input.md");
  const extraSource = join(directory.root, "extra-source.md");
  await writeFile(extraInput, "Sample input.\n");
  await writeFile(extraSource, "Sample source.\n");
  const workspacePolicy = {
    ...exclusions.workspacePolicy,
    inputPaths: [directory.input, extraInput],
    sourcePaths: [directory.source, extraSource],
  };
  const options = { access: "read-only", workspacePolicy };
  const launch = (padding) => {
    const firstPadding = Math.floor(padding / 2);
    const fixture = createFixture({
      env: {
        PATH: process.env.PATH,
        HOME: directory.root,
        [`SAMPLE_FIRST_${"A".repeat(firstPadding)}_TOKEN`]: "sample",
        [`SAMPLE_SECOND_${"A".repeat(padding - firstPadding)}_TOKEN`]: "sample",
      },
    });
    const records = [];
    const run = () =>
      fixture.adapter.run(
        request({
          cwd: directory.cwd,
          ...options,
          onResource: async (value) => {
            records.push(value);
          },
        }),
      );
    return { fixture, records, run };
  };
  const launchedTurn = async ({ fixture, run }) => {
    await run();
    const calls = turnCalls(fixture);
    assert.equal(calls.length, 1);
    return calls[0];
  };

  // Calibrate with the existing read-only witness for absent nested exclusions.
  const unpadded = launch(0);
  assert.equal(
    (await unpadded.fixture.adapter.probe(options)).declaredWorkspace,
    true,
  );
  const baseline = await launchedTurn(unpadded);
  await exclusions.assertAbsent();
  // Each added ASCII character in a credential name adds one serialized byte.
  const padding =
    MAX_SETTINGS_BYTES -
    Buffer.byteLength(option(baseline.argumentsList, "--settings"));
  const call = await launchedTurn(launch(padding));
  const settings = option(call.argumentsList, "--settings");
  assert.equal(Buffer.byteLength(settings), MAX_SETTINGS_BYTES);
  const parsed = JSON.parse(settings);
  const protectedRoots = [
    ...workspacePolicy.inputPaths,
    ...workspacePolicy.sourcePaths,
    directory.control,
  ];
  assert.equal(new Set(protectedRoots).size, protectedRoots.length);
  for (const root of protectedRoots) {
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
  const over = launch(padding + 1);
  await assert.rejects(over.run(), (error) => {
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
  const early = launch(padding + storageEntryBytes + 1);
  await assert.rejects(early.run(), (error) =>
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

test("Claude rejects invalid storage evidence options at construction", () => {
  const readTopology = () => "";
  for (const storageEvidence of [
    null,
    [],
    "evidence",
    { readTopology, extra: readTopology },
    { readTopology: "table" },
    { readDescriptorInfo: 1 },
    // Non-enumerable fields cannot bypass validation.
    Object.defineProperty({ readTopology }, "temporaryParent", {
      value: "/elsewhere",
    }),
    Object.defineProperty({}, "readTopology", { value: "table" }),
  ])
    assert.throws(
      () => createClaudeAdapter({ storageEvidence }),
      hasCode("ERR_INVALID_CLAUDE_OPTIONS"),
    );
  for (const storageEvidence of [
    {},
    { readTopology },
    { readTopology, readDescriptorInfo: readTopology },
  ])
    assert.equal(
      createClaudeAdapter({ storageEvidence }).id,
      CLAUDE_BACKEND_ID,
    );
});

test("adapter cleanup retains storage on contradictory injected mount evidence", async () => {
  let reads = 0;
  let resource;
  const fixture = createFixture({
    storageEvidence: {
      readTopology() {
        reads += 1;
        return "malformed\n";
      },
    },
  });
  const onResource = async (value) => {
    resource = value;
  };
  await assert.rejects(
    fixture.adapter.run(request({ access: "workspace-write", onResource })),
    { code: "ERR_EXECUTION_RESOURCE_UNVERIFIABLE" },
  );
  assert.ok(reads >= 1);
  assert.equal(resource.phase, "allocated");
  const allocation = join(resource.root.path, resource.id);
  assert.ok((await stat(allocation)).isDirectory());
  await recoverClaudeStorage(
    { resource, storageForbiddenPaths: [PROJECT_PATH], onResource },
    UNAVAILABLE_STORAGE_EVIDENCE,
  );
  assert.equal(resource, null);
  await assert.rejects(stat(allocation), { code: "ENOENT" });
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
