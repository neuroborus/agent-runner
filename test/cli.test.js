import assert from "node:assert/strict";
import test from "node:test";

import { createOwnershipDiagnostic } from "../src/platform/index.js";
import { assertOwnedLaunchAvailable } from "../src/platform/windows/index.js";
import { createAuditState } from "@agent-runner/audit";
import { createPlanExecutionState } from "@agent-runner/plan-execution";
import packageMetadata from "../package.json" with { type: "json" };
import {
  ClaudeAdapterError,
  CodexAdapterError,
  normalizeAdapterFailure,
} from "../src/agents/index.js";
import {
  createDetachedRuntimeCompatibilityToken,
  createRunner,
  DETACHED_RUNTIME_COMPATIBILITY_ENV,
  DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
  DETACHED_STOP_CHECKPOINT_ENV,
  main,
  listPipelines,
  resolvePipelineConfiguration,
  parseSourceSession,
  RUNTIME_VERSION_SKEW_EXIT_CODE,
  RunnerError,
} from "../src/index.js";

const RUN_ID = "11111111-1111-4111-8111-111111111111";

function createSink() {
  let value = "";

  return {
    stream: {
      write(chunk) {
        value += chunk;
      },
    },
    read() {
      return value;
    },
  };
}

test("config migration dispatches before creating or resolving a runner", async () => {
  const environment = { XDG_CONFIG_HOME: "/settings" };
  for (const migrated of [true, false]) {
    const stdout = createSink();
    const stderr = createSink();
    let calls = 0;
    assert.equal(
      await main(["config", "migrate", "--from", "legacy.json"], {
        environment,
        stdout: stdout.stream,
        stderr: stderr.stream,
        createCommandRunner() {
          assert.fail(
            "Migration must not resolve configuration or start a runner.",
          );
        },
        async migrateConfiguration(input) {
          calls += 1;
          assert.deepEqual(input, { from: "legacy.json", env: environment });
          return { path: "/settings/agent-runner/config.json", migrated };
        },
      }),
      0,
    );
    assert.equal(calls, 1);
    assert.equal(stderr.read(), "");
    assert.equal(
      stdout.read(),
      migrated
        ? "User configuration migrated.\n"
        : "User configuration unchanged.\n",
    );
  }
});

test("config migration rejects malformed commands without effects and reports conflicts", async () => {
  for (const args of [
    ["config"],
    ["config", "other", "--from", "legacy.json"],
    ["config", "migrate"],
    ["config", "migrate", "--from", "a", "--from", "b"],
    ["config", "migrate", "--from", "a", "--project", "/project"],
  ]) {
    const stderr = createSink();
    assert.equal(
      await main(args, {
        stdout: createSink().stream,
        stderr: stderr.stream,
        migrateConfiguration() {
          assert.fail("Invalid command must not migrate.");
        },
      }),
      1,
    );
    assert.notEqual(stderr.read(), "");
  }
  const stderr = createSink();
  assert.equal(
    await main(["config", "migrate", "--from", "legacy.json"], {
      stdout: createSink().stream,
      stderr: stderr.stream,
      migrateConfiguration() {
        throw new Error(
          "User configuration conflicts with the migration source.",
        );
      },
    }),
    1,
  );
  assert.match(stderr.read(), /configuration conflicts/u);
});

function commandResult({ pipelineId = "plan-execution", state = "DONE" } = {}) {
  return {
    directoryPath: `/state/runs/${RUN_ID}`,
    run: {
      runId: RUN_ID,
      revision: 7,
      pipelineId,
      taskPath: "/task",
      pause:
        state === "WAITING_FOR_USER"
          ? { reason: "fix_limit_reached", resumeState: "IMPLEMENT" }
          : null,
      pipelineState: {
        ...(pipelineId === "plan-execution" ? createPlanExecutionState() : {}),
        workflowState: state,
        pendingEdit: null,
        preflightComplete: state === "WAITING_FOR_USER",
        clarificationPath:
          pipelineId === "plan-execution" ? "/project/clarifications.md" : null,
        currentStep: state === "DONE" ? null : 2,
        additionalFixRounds: 0,
        settings: { maxFixRoundsPerStep: 5, mode: "independent" },
        finalizationResult:
          state === "WAITING_FOR_USER" ? { status: "PASS" } : null,
        findings:
          state === "WAITING_FOR_USER"
            ? [
                {
                  id: "R1",
                  file: "example.js",
                  problem: "Review is incomplete.",
                  reason: "The error path is missing.",
                  suggestedAction: "Review the error path.",
                },
              ]
            : [],
        findingOverrides: [],
        finalizedFingerprint: "a".repeat(64),
        reviewedFingerprint: "a".repeat(64),
        completedCommits: ["b".repeat(40)],
        ...(pipelineId === "audit"
          ? { ...createAuditState(), workflowState: state }
          : {}),
      },
    },
  };
}

function fakeRunner(overrides = {}) {
  return {
    async run() {
      return commandResult();
    },
    async resume() {
      return commandResult();
    },
    async status() {
      return commandResult();
    },
    async requestOperatorStop(input) {
      return {
        runId: input.runId,
        requestId: "a".repeat(64),
        kind: input.kind,
        expectedRevision: input.expectedRevision,
        revision: input.expectedRevision + 1,
      };
    },
    ...overrides,
  };
}

test("audit CLI maps source scope and repeated literal exclusions through descriptor settings", async () => {
  let request;
  const stderr = createSink();
  const runner = fakeRunner({
    async run(input) {
      request = input;
      return commandResult({ pipelineId: "audit" });
    },
  });
  assert.equal(
    await main(
      [
        "run",
        "audit",
        "--project",
        "/workspace",
        "--task",
        "/task",
        "--source-scope",
        "directory",
        "--exclude-path",
        "generated",
        "--exclude-path",
        "cache",
      ],
      { runner, stdout: createSink().stream, stderr: stderr.stream },
    ),
    0,
    stderr.read(),
  );
  assert.deepEqual(request.settingOverrides, {
    sourceScope: "directory",
    excludePaths: ["generated", "cache"],
  });
  for (const options of [
    ["--source-scope", "other"],
    ["--exclude-path", "../outside"],
  ]) {
    request = null;
    assert.equal(
      await main(
        [
          "run",
          "audit",
          "--project",
          "/workspace",
          "--task",
          "/task",
          ...options,
        ],
        { runner, stdout: createSink().stream, stderr: stderr.stream },
      ),
      1,
    );
    assert.equal(request, null);
  }
});

test("status renders the derived refinement artifact, thresholds and verified original/replacement progress", async () => {
  const result = commandResult();
  Object.assign(result.run.pipelineState, {
    canonicalPlan:
      "## Commit 1: feat(core): add behavior\n\nImplement behavior.",
    settings: {
      mode: "combined",
      preferredCommitLineLimit: 900,
      commitSizeAssessmentMultiplier: 3,
    },
  });
  const stdout = createSink();
  const stderr = createSink();
  assert.equal(
    await main(["status", "--run", RUN_ID], {
      stdout: stdout.stream,
      stderr: stderr.stream,
      runner: fakeRunner({
        async status() {
          return result;
        },
      }),
    }),
    0,
  );
  assert.match(stdout.read(), /Plan progress: \/task\/plan\.progress\.md/u);
  assert.match(
    stdout.read(),
    /Effective revision: 0; advisory planning target: 900; execution assessment threshold: >2700/u,
  );
  assert.match(
    stdout.read(),
    /Original step 1: feat\(core\): add behavior; completed/u,
  );
  assert.match(
    stdout.read(),
    new RegExp(
      `Original step 1: feat\\(core\\): add behavior; completed; verified SHA: ${"b".repeat(40)}`,
    ),
  );
  assert.equal(stderr.read(), "");
});

test("guidance prints the complete shared rendering without constructing a pipeline runner", async () => {
  const stdout = createSink();
  const stderr = createSink();
  const environment = { VISUAL: "preferred" };
  const content =
    "# Common\n\nComplete guide.\n\n# Local\n\nComplete additions.\n";
  const exitCode = await main(
    [
      "guidance",
      "--project",
      "/project",
      "--project-config",
      "LOCAL_ARTIFACTS/custom.json",
    ],
    {
      stdout: stdout.stream,
      stderr: stderr.stream,
      environment,
      createCommandRunner: () => assert.fail("must not construct a runner"),
      createCommandGuidance(options) {
        assert.equal(options.env, environment);
        assert.equal(typeof options.runStore.withGuidanceLease, "function");
        return {
          async read(input) {
            assert.deepEqual(input, {
              projectPath: "/project",
              projectConfigurationPath: "LOCAL_ARTIFACTS/custom.json",
            });
            return { combinedContent: content };
          },
        };
      },
    },
  );
  assert.equal(exitCode, 0);
  assert.equal(stdout.read(), content);
  assert.equal(stderr.read(), "");
});

test("guidance edit reports whole-document updates and unchanged closes", async () => {
  const args = ["guidance", "--project=/project", "--", "edit"];
  for (const updated of [true, false]) {
    const stdout = createSink();
    const stderr = createSink();
    const exitCode = await main(args, {
      stdout: stdout.stream,
      stderr: stderr.stream,
      createCommandRunner: () => assert.fail("must not construct a runner"),
      guidance: {
        async edit(input) {
          assert.deepEqual(input, { projectPath: "/project" });
          return { updated };
        },
      },
    });
    assert.equal(exitCode, 0);
    assert.equal(
      stdout.read(),
      updated ? "Local guidance updated.\n" : "Local guidance unchanged.\n",
    );
    assert.equal(stderr.read(), "");
  }
});

test("guidance rejects unsupported actions, extra arguments, duplicate selectors, and run options", async () => {
  for (const args of [
    ["guidance"],
    ["guidance", "edit"],
    ["guidance", "add", "--project", "/project"],
    ["guidance", "edit", "extra", "--project", "/project"],
    ["guidance", "--project", "/project", "--project", "/other"],
    [
      "guidance",
      "--project",
      "/project",
      "--project-config",
      "a",
      "--project-config",
      "b",
    ],
    ["guidance", "--project", "/project", "--mode", "lazy"],
    ["guidance", "--project", "/project", "--run", RUN_ID],
    ["guidance", "--project", "/project", "--task", "/task"],
  ]) {
    const stdout = createSink();
    const stderr = createSink();
    assert.equal(
      await main(args, {
        stdout: stdout.stream,
        stderr: stderr.stream,
        createCommandRunner: () => assert.fail("must not construct a runner"),
        createCommandGuidance: () =>
          assert.fail("must not dispatch invalid input"),
      }),
      1,
    );
    assert.equal(stdout.read(), "");
    assert.notEqual(stderr.read(), "");
  }
});

test("issues rejects malformed management commands before dispatch", async () => {
  const ISSUE = "11111111-1111-4111-8111-111111111111";
  const update = [
    "issues",
    "update",
    "--issue",
    ISSUE,
    "--expected-revision",
    "1",
    "--expected-hash",
    "a".repeat(64),
  ];
  for (const args of [
    ["issues"],
    ["issues", "create"],
    ["issues", "list", "extra"],
    ["issues", "list", "--project", "/project"],
    ["issues", "list", "--limit", "0"],
    ["issues", "list", "--cursor", "a", "--cursor", "b"],
    ["issues", "read"],
    ["issues", "read", "--issue", ISSUE, "--status", "open"],
    ["issues", "update", "--issue", ISSUE, "--expected-hash", "a".repeat(64)],
    [...update.slice(0, -2)],
    [...update, "--expected-revision", "2"],
    [...update, "--status", "open", "--status", "resolved"],
    [...update, "--note", "Repaired.", "--clear-note"],
    [...update, "--plan-reference", "plan.md", "--clear-plan-references"],
    [...update, "--commit-reference", "abc", "--clear-commit-references"],
  ]) {
    const stdout = createSink();
    const stderr = createSink();
    assert.equal(
      await main(args, {
        stdout: stdout.stream,
        stderr: stderr.stream,
        createCommandRunner: () => assert.fail("must not construct a runner"),
        createCommandIssues: () =>
          assert.fail("must not dispatch invalid input"),
      }),
      1,
      args.join(" "),
    );
    assert.equal(stdout.read(), "");
    assert.notEqual(stderr.read(), "");
  }
});

test("every command rejects a repeated single-valued option before admission", async () => {
  for (const [args, option] of [
    [
      [
        "run",
        "polishing",
        "--project",
        "/project",
        "--project=/other",
        "--task",
        "/task",
      ],
      "project",
    ],
    ...["resume", "pause", "cancel", "status"].map((command) => [
      [command, "--run", RUN_ID, "--run", RUN_ID],
      "run",
    ]),
    [["guidance", "--project=/project", "--project=/other"], "project"],
    [["config", "migrate", "--from", "a", "--from", "b"], "from"],
    [["update", "--check", "--check"], "check"],
    [["issues", "list", "--limit", "1", "--limit", "2"], "limit"],
    [["pipelines", "-h", "--help"], "help"],
    [["mcp", "--version", "-v"], "version"],
    [["--help", "--run", RUN_ID, "--run", RUN_ID], "run"],
  ]) {
    const stdout = createSink();
    const stderr = createSink();
    assert.equal(
      await main(args, {
        stdout: stdout.stream,
        stderr: stderr.stream,
        get runtimeAdmission() {
          return assert.fail("must not read runtime admission");
        },
        get runner() {
          return assert.fail("must not enter command dispatch");
        },
      }),
      1,
      args.join(" "),
    );
    assert.equal(stdout.read(), "");
    assert.equal(
      stderr.read(),
      `Option '--${option}' may be supplied only once.\n`,
    );
  }
});

test("issues pass repeatable options through in order", async () => {
  const ISSUE = "11111111-1111-4111-8111-111111111111";
  const calls = [];
  const issues = {
    async list(input) {
      calls.push(["list", input]);
      return { issues: [] };
    },
    async update(input) {
      calls.push(["update", input]);
      return { issueId: input.issueId };
    },
  };
  const runtimeAdmission = {
    withAdmission: (_kind, operation) => operation(),
  };
  for (const args of [
    ["issues", "list", "--status=open", "--status", "resolved"],
    [
      "issues",
      "update",
      "--issue",
      ISSUE,
      "--expected-revision",
      "1",
      "--expected-hash",
      "a".repeat(64),
      "--idempotency-key",
      "key",
      "--status",
      "resolved",
      "--plan-reference",
      "first.md",
      "--plan-reference",
      "second.md",
      "--commit-reference",
      "abc",
      "--commit-reference",
      "def",
    ],
  ]) {
    assert.equal(
      await main(args, {
        stdout: createSink().stream,
        stderr: createSink().stream,
        runtimeAdmission,
        issues,
      }),
      0,
      args.join(" "),
    );
  }
  assert.deepEqual(calls, [
    ["list", { statuses: ["open", "resolved"] }],
    [
      "update",
      {
        idempotencyKey: "key",
        issueId: ISSUE,
        expectedRevision: 1,
        expectedHash: "a".repeat(64),
        status: "resolved",
        planReferences: ["first.md", "second.md"],
        commitReferences: ["abc", "def"],
      },
    ],
  ]);
});

test("help describes the required commands", async () => {
  const stdout = createSink();
  const stderr = createSink();

  const exitCode = await main(["--help"], {
    stdout: stdout.stream,
    stderr: stderr.stream,
  });

  assert.equal(exitCode, 0);
  assert.match(stdout.read(), /--effort/u);
  assert.match(stdout.read(), /--<role>-effort/u);
  assert.match(stdout.read(), /current\|low\|medium\|high\|xhigh\|max/u);
  assert.match(stdout.read(), /agent-run run <pipeline> --project/);
  assert.match(stdout.read(), /agent-run resume --run/);
  assert.match(stdout.read(), /agent-run pause --run/);
  assert.match(stdout.read(), /agent-run cancel --run/);
  assert.match(stdout.read(), /agent-run status --run/);
  assert.match(stdout.read(), /agent-run mcp/);
  assert.match(stdout.read(), /agent-run guidance --project/);
  assert.match(stdout.read(), /agent-run guidance edit --project/);
  assert.match(stdout.read(), /agent-run issues list/);
  assert.match(stdout.read(), /agent-run issues read --issue/);
  assert.match(stdout.read(), /agent-run issues update --issue/);
  assert.match(stdout.read(), /plan-authoring/);
  assert.match(stdout.read(), /plan-execution/);
  assert.match(stdout.read(), /polishing/);
  assert.match(stdout.read(), /--clarify/);
  assert.match(stdout.read(), /--mode/);
  assert.match(stdout.read(), /independent is default and recommended/u);
  assert.match(stdout.read(), /more context and tokens/u);
  assert.match(stdout.read(), /lazy is opt-in/u);
  assert.match(stdout.read(), /no independent review/u);
  assert.match(
    stdout.read(),
    /independent and combined fork primary and review roles separately/u,
  );
  assert.match(stdout.read(), /lazy forks once into the primary role/u);
  assert.doesNotMatch(stdout.read(), /unexpected_issue_report|issue report/iu);
  assert.equal(stderr.read(), "");
});

test("pause and cancel capture one revision and idempotency key for CLI shorthand", async () => {
  for (const command of ["pause", "cancel"]) {
    const stdout = createSink();
    const stderr = createSink();
    const calls = [];
    let statusCalls = 0;
    let keyCalls = 0;
    const exitCode = await main([command, "--run", RUN_ID], {
      stdout: stdout.stream,
      stderr: stderr.stream,
      idempotencyKeyFactory() {
        keyCalls += 1;
        return `${command}-key`;
      },
      runner: fakeRunner({
        async status() {
          statusCalls += 1;
          return commandResult();
        },
        async requestOperatorStop(input) {
          calls.push(input);
          return {
            runId: RUN_ID,
            requestId: "a".repeat(64),
            kind: input.kind,
            expectedRevision: input.expectedRevision,
            revision: 8,
          };
        },
      }),
    });
    assert.equal(exitCode, 0);
    assert.equal(statusCalls, 1);
    assert.equal(keyCalls, 1);
    assert.deepEqual(calls, [
      {
        runId: RUN_ID,
        kind: command === "pause" ? "pause_requested" : "cancel_requested",
        expectedRevision: 7,
        idempotencyKey: `${command}-key`,
      },
    ]);
    assert.match(stdout.read(), /requested.*revision 8/iu);
    assert.equal(stderr.read(), "");
  }
});

test("pause and cancel preserve explicit automation identities without refreshing stale requests", async () => {
  let statusCalls = 0;
  let request;
  const stderr = createSink();
  const runner = fakeRunner({
    async status() {
      statusCalls += 1;
      return commandResult();
    },
    async requestOperatorStop(input) {
      request = input;
      throw new Error("Operator stop revision is stale.");
    },
  });
  assert.equal(
    await main(
      [
        "cancel",
        "--run",
        RUN_ID,
        "--expected-revision",
        "4",
        "--idempotency-key",
        "repeatable-cancel",
      ],
      { stdout: createSink().stream, stderr: stderr.stream, runner },
    ),
    1,
  );
  assert.equal(statusCalls, 0);
  assert.deepEqual(request, {
    runId: RUN_ID,
    kind: "cancel_requested",
    expectedRevision: 4,
    idempotencyKey: "repeatable-cancel",
  });
  assert.match(stderr.read(), /stale/u);
});

test("CLI stop timing is validated before inspection and preserves explicit arguments", async () => {
  for (const command of ["pause", "cancel"]) {
    for (const timing of ["immediate", "after-current-commit", "later", ""]) {
      const calls = [];
      const stderr = createSink();
      const stdout = createSink();
      const result = await main(
        [
          command,
          "--run",
          RUN_ID,
          "--timing",
          timing,
          "--expected-revision",
          "4",
          "--idempotency-key",
          "timed-stop",
        ],
        {
          stdout: stdout.stream,
          stderr: stderr.stream,
          runner: fakeRunner({
            status: () =>
              assert.fail("Explicit requests must not refresh status."),
            async requestOperatorStop(input) {
              calls.push(input);
              return {
                ...input,
                revision: 5,
                effectiveTiming: "immediate",
                targetBoundary: null,
              };
            },
          }),
        },
      );
      if (["immediate", "after-current-commit"].includes(timing)) {
        assert.equal(result, 0, stderr.read());
        assert.deepEqual(calls, [
          {
            runId: RUN_ID,
            kind: command === "pause" ? "pause_requested" : "cancel_requested",
            expectedRevision: 4,
            idempotencyKey: "timed-stop",
            timing,
          },
        ]);
        assert.match(stdout.read(), /Effective stop timing: immediate/u);
      } else {
        assert.equal(result, 1);
        assert.equal(calls.length, 0);
        assert.match(stderr.read(), /timing/u);
      }
    }
  }
});

test("pause and cancel require a complete valid explicit identity", async () => {
  for (const args of [
    ["pause", "--run", RUN_ID, "--expected-revision", "4"],
    ["pause", "--run", RUN_ID, "--idempotency-key", "key"],
    [
      "cancel",
      "--run",
      RUN_ID,
      "--expected-revision",
      "0",
      "--idempotency-key",
      "key",
    ],
  ]) {
    const stderr = createSink();
    assert.equal(
      await main(args, {
        stdout: createSink().stream,
        stderr: stderr.stream,
        runner: fakeRunner({
          requestOperatorStop: () => assert.fail("must not dispatch"),
        }),
      }),
      1,
    );
    assert.notEqual(stderr.read(), "");
  }
});

test("mcp dispatches the STDIO server without constructing a runner", async () => {
  const stdout = createSink();
  const stderr = createSink();
  const calls = [];

  const exitCode = await main(["mcp"], {
    stdout: stdout.stream,
    stderr: stderr.stream,
    startMcp(options) {
      calls.push(options);
    },
  });

  assert.equal(exitCode, 0);
  assert.equal(stdout.read(), "");
  assert.equal(stderr.read(), "");
  assert.deepEqual(calls, [{ stderr: stderr.stream }]);
});

test("mcp reports a bounded startup failure on stderr", async () => {
  const stdout = createSink();
  const stderr = createSink();

  const exitCode = await main(["mcp"], {
    stdout: stdout.stream,
    stderr: stderr.stream,
    async startMcp() {
      throw new Error("sensitive startup detail");
    },
  });

  assert.equal(exitCode, 1);
  assert.equal(stdout.read(), "");
  assert.equal(stderr.read(), "Agent Runner MCP failed to start.\n");
});

test("unknown commands fail with usage", async () => {
  const stdout = createSink();
  const stderr = createSink();

  const exitCode = await main(["launch"], {
    stdout: stdout.stream,
    stderr: stderr.stream,
  });

  assert.equal(exitCode, 1);
  assert.equal(stdout.read(), "");
  assert.match(stderr.read(), /Unknown command: launch/);
});

for (const [args, extra] of [
  [["status", "extra"], "extra"],
  [["run", "plan-authoring", "extra"], "extra"],
  [["status", `--run=${RUN_ID}`, "--", "--run"], "--run"],
]) {
  test(`unexpected positional argument fails: ${args.join(" ")}`, async () => {
    const stdout = createSink();
    const stderr = createSink();

    const exitCode = await main(args, {
      stdout: stdout.stream,
      stderr: stderr.stream,
    });

    assert.equal(exitCode, 1);
    assert.equal(stdout.read(), "");
    assert.ok(stderr.read().startsWith(`Unexpected argument: ${extra}\n`));
  });
}

test("version comes from package metadata", async () => {
  const stdout = createSink();
  const stderr = createSink();

  const exitCode = await main(["--version"], {
    stdout: stdout.stream,
    stderr: stderr.stream,
  });

  assert.equal(exitCode, 0);
  assert.equal(stdout.read(), `${packageMetadata.version}\n`);
  assert.equal(stderr.read(), "");
});

for (const [args, diagnostic] of [
  [["--bogus"], /^Unknown option '--bogus'/u],
  [["status", "--bogus"], /^Unknown option '--bogus'/u],
  [
    ["status", `--run=${RUN_ID}`, "--run"],
    /^Option '--run <value>' argument missing\n/u,
  ],
]) {
  test(`option syntax error fails: ${args.join(" ")}`, async () => {
    const stdout = createSink();
    const stderr = createSink();

    const exitCode = await main(args, {
      stdout: stdout.stream,
      stderr: stderr.stream,
    });

    assert.equal(exitCode, 1);
    assert.equal(stdout.read(), "");
    assert.match(stderr.read(), diagnostic);
  });
}

for (const args of [
  ["--project", "/tmp/project"],
  ["--task", "/tmp/task"],
  ["--run", "run-id"],
  ["--worker", "codex"],
  ["--clarify"],
]) {
  test(`command option without a command fails: ${args.join(" ")}`, async () => {
    const stdout = createSink();
    const stderr = createSink();

    const exitCode = await main(args, {
      stdout: stdout.stream,
      stderr: stderr.stream,
    });

    assert.equal(exitCode, 1);
    assert.equal(stdout.read(), "");
    assert.match(stderr.read(), /Missing command/);
  });
}

for (const args of [
  ["status", "--project", "/tmp/project"],
  ["resume", "--reviewer", "claude"],
  ["run", "plan-execution", "--extra-fix-rounds", "1"],
  ["run", "plan-authoring", "--worker", "codex"],
  ["run", "plan-execution", "--planner", "codex"],
  ["status", "--run", "run-id", "--clarify"],
  ["resume", "--run", "run-id", "--fork-from", "codex:source"],
]) {
  test(`command rejects an unrelated option: ${args.join(" ")}`, async () => {
    const stdout = createSink();
    const stderr = createSink();

    const exitCode = await main(args, {
      stdout: stdout.stream,
      stderr: stderr.stream,
    });

    assert.equal(exitCode, 1);
    assert.equal(stdout.read(), "");
    assert.match(stderr.read(), /is not valid for/);
  });
}

test("CLI status retains bounded settlement and normalizes legacy stop timing", async () => {
  for (const settlement of [
    null,
    { kind: "quiescent", commit: null },
    { kind: "commit", commit: "c".repeat(40) },
  ]) {
    const result = commandResult();
    result.run.stopRequest = {
      kind: "pause_requested",
      acceptedRevision: 3,
      reconciledRevision: 5,
      requestId: "private-request",
      checkpoint: { private: "secret" },
      ...(settlement === null
        ? {}
        : {
            timing: "after-current-commit",
            effectiveTiming: "after-current-commit",
            targetBoundary: { step: 1 },
            settlement,
          }),
    };
    const stdout = createSink();
    assert.equal(
      await main(["status", "--run", RUN_ID], {
        stdout: stdout.stream,
        stderr: createSink().stream,
        runner: fakeRunner({ status: async () => result }),
      }),
      0,
    );
    assert.match(stdout.read(), /Stop state: settled/u);
    if (settlement === null) {
      assert.match(stdout.read(), /Stop timing: immediate/u);
      assert.doesNotMatch(stdout.read(), /Stop settlement:/u);
    } else {
      assert.match(stdout.read(), /Stop target step: 1/u);
      assert.ok(stdout.read().includes(`Stop settlement: ${settlement.kind}`));
    }
    assert.doesNotMatch(stdout.read(), /private-request|secret/u);
  }
});

test("status dispatches and renders concise persisted state", async () => {
  const stdout = createSink();
  const stderr = createSink();
  let requestedRunId;

  const exitCode = await main(["status", "--run", RUN_ID], {
    stdout: stdout.stream,
    stderr: stderr.stream,
    runner: fakeRunner({
      async status(runId) {
        requestedRunId = runId;
        const result = commandResult({ state: "WAITING_FOR_USER" });
        result.run.stopRequest = {
          kind: "pause_requested",
          reconciledRevision: null,
        };
        return result;
      },
    }),
  });

  assert.equal(exitCode, 0);
  assert.equal(requestedRunId, RUN_ID);
  assert.match(stdout.read(), new RegExp(`Run: ${RUN_ID}`, "u"));
  assert.match(stdout.read(), /Mode: independent/u);
  assert.match(stdout.read(), /State: WAITING_FOR_USER/u);
  assert.match(stdout.read(), /Stop pending: pause/u);
  assert.match(stdout.read(), /Pause: fix_limit_reached/u);
  assert.match(stdout.read(), /Explanation: The current step reached/u);
  assert.match(stdout.read(), /--extra-fix-rounds 1/u);
  assert.match(stdout.read(), /--override-finding R1/u);
  assert.match(stdout.read(), /R1: Review is incomplete\./u);
  assert.match(stdout.read(), /Finalized fingerprint: a{12}/u);
  assert.match(stdout.read(), /Commits: b{12}/u);
  assert.match(stdout.read(), /State directory:/u);
  assert.equal(stderr.read(), "");
});

test("status separates byte measurements from token evidence and excludes private state", async () => {
  const diagnostic = createOwnershipDiagnostic("parent-session-signal", {
    startRequested: true,
    terminationRequested: true,
    ownershipHandedOff: false,
  });
  const result = commandResult();
  result.run.observations = {
    schemaVersion: 2,
    omittedAttempts: 5,
    attempts: [
      {
        id: 6,
        role: "worker",
        checkpoint: "implement:workspace-write:1",
        status: "failed",
        ownershipDiagnostic: diagnostic,
        accounting: "incomplete",
        incomplete: false,
        observations: [
          {
            attempt: 1,
            turn: 2,
            kind: "compaction",
            outcome: "failed",
            accounting: "incomplete",
            last: null,
            cumulative: {
              inputTokens: 100,
              cachedInputTokens: 40,
              cacheWriteInputTokens: null,
              outputTokens: 30,
              reasoningOutputTokens: 10,
              totalTokens: null,
            },
            cumulativeScope: "thread",
            inputIncludesCached: true,
            outputIncludesReasoning: true,
            contextCapacity: 1000,
            commandCompletions: 2,
            compactions: 0,
            factsIncomplete: true,
          },
        ],
        measurements: {
          promptBytes: 120,
          recoveryPromptBytes: 300,
          schemaBytes: 50,
          resultBytes: null,
          structuredResultBytes: null,
          referencedFileCount: null,
          referencedFileBytes: null,
        },
        nativeSessionId: "private-native-id",
        prompt: "private prompt",
        error: "private arbitrary error",
      },
    ],
  };
  const stdout = createSink();
  const stderr = createSink();
  assert.equal(
    await main(["status", "--run", RUN_ID], {
      stdout: stdout.stream,
      stderr: stderr.stream,
      runner: fakeRunner({ status: async () => result }),
    }),
    0,
  );
  assert.match(
    stdout.read(),
    /attempt 6; worker implement:workspace-write:1; failed; accounting incomplete; omitted attempts 5/u,
  );
  assert.match(
    stdout.read(),
    /Supplied context bytes: prompt 120; reconstruction prompt 300; schema 50/u,
  );
  assert.match(
    stdout.read(),
    /Result bytes: output unknown; structured JSON unknown; referenced file bytes\/count unknown/u,
  );
  assert.match(
    stdout.read(),
    /Native attempt 1 turn 2 \(compaction\): failed; accounting incomplete; commands 2; compactions 0; facts incomplete true/u,
  );
  assert.match(
    stdout.read(),
    /Tokens \(last request \/ cumulative thread\): input unknown\/100; output unknown\/30; context capacity 1000/u,
  );
  assert.doesNotMatch(
    stdout.read(),
    /private|nativeSessionId|arbitrary error/u,
  );
  assert.ok(
    stdout
      .read()
      .includes(`Ownership diagnostic: ${JSON.stringify(diagnostic)}`),
  );
  assert.equal(stderr.read(), "");
});

test("renders bounded finalization correction activity without rejected content", async () => {
  const stdout = createSink();
  const stderr = createSink();
  const activity = {
    actor: "worker",
    phase: "finalization",
    kind: "finalization-correction",
    message:
      "worker must correct finalization field requiredChecks[2].command (staging-independent-validation-command).",
  };

  const exitCode = await main(
    [
      "run",
      "plan-execution",
      "--project",
      "/tmp/project",
      "--task",
      "/tmp/task",
    ],
    {
      stdout: stdout.stream,
      stderr: stderr.stream,
      createCommandRunner({ onActivity }) {
        return fakeRunner({
          async run() {
            await onActivity(activity);
            return commandResult();
          },
        });
      },
    },
  );

  assert.equal(exitCode, 0);
  assert.match(
    stdout.read(),
    /^\[worker\/finalization\] worker must correct finalization field requiredChecks\[2\]\.command \(staging-independent-validation-command\)\./u,
  );
  assert.doesNotMatch(
    stdout.read(),
    /git status|DO_NOT_PERSIST|provider|transcript/u,
  );
  assert.equal(stderr.read(), "");
});

test("run reports a classified agent failure with only its bounded diagnosis", async () => {
  const marker = "PRIVATE_NATIVE_FRAME";
  for (const [code, diagnosticClass, backend = "claude"] of [
    ["ERR_CLAUDE_PROTOCOL", "protocol_assistant_after_result"],
    ["ERR_CLAUDE_PROTOCOL", "protocol_user_after_result"],
    ["ERR_CLAUDE_PROTOCOL", "protocol_stream_event_after_result"],
    ["ERR_CLAUDE_PROTOCOL", "protocol_record_after_result"],
    ["ERR_CLAUDE_PERMISSION_DENIED", "permission_bash_unclassified"],
    ["ERR_CLAUDE_PERMISSION_DENIED", "permission_bash_required_check"],
    [
      "ERR_CLAUDE_PERMISSION_DENIED",
      "permission_reason_auto_mode_stop_no_verdict",
    ],
    ["ERR_CODEX_TURN_INTERRUPTED", "app_server_stdin_fault", "codex"],
  ]) {
    const stdout = createSink();
    const stderr = createSink();

    const exitCode = await main(
      ["run", "polishing", "--project", "/tmp/project", "--task", "/tmp/task"],
      {
        stdout: stdout.stream,
        stderr: stderr.stream,
        runner: fakeRunner({
          async run() {
            const AdapterError =
              backend === "codex" ? CodexAdapterError : ClaudeAdapterError;
            throw normalizeAdapterFailure(
              backend,
              new AdapterError(marker, {
                cause: new Error(marker),
                code,
                diagnosticClass,
                ambiguous: backend === "codex",
              }),
            );
          },
        }),
      },
    );

    assert.equal(exitCode, 1);
    assert.equal(
      stderr.read(),
      `Agent backend turn failed: ${code} (${diagnosticClass}).\n`,
    );
    assert.doesNotMatch(
      `${stdout.read()}${stderr.read()}`,
      new RegExp(marker, "u"),
    );
  }
});

for (const pipeline of ["plan-authoring", "plan-execution", "polishing"]) {
  test(`run ${pipeline} dispatches --clarify`, async () => {
    const stdout = createSink();
    const stderr = createSink();
    let request;

    const exitCode = await main(
      [
        "run",
        pipeline,
        "--project",
        "/tmp/project",
        "--task",
        "/tmp/task",
        "--clarify",
      ],
      {
        stdout: stdout.stream,
        stderr: stderr.stream,
        runner: fakeRunner({
          async run(input) {
            request = input;
            return commandResult({ pipelineId: pipeline });
          },
        }),
      },
    );

    assert.equal(exitCode, 0);
    assert.equal(request.pipelineId, pipeline);
    assert.equal(request.proactiveClarification, true);
    assert.match(stdout.read(), /State: DONE/u);
    assert.equal(stderr.read(), "");
  });
}

test("run derives execution, role, and opaque source-session inputs", async () => {
  const stdout = createSink();
  const stderr = createSink();
  let request;

  const exitCode = await main(
    [
      "run",
      "plan-execution",
      "--project",
      "/tmp/project",
      "--task",
      "/tmp/task",
      "--worker",
      "claude",
      "--worker-model",
      "sonnet",
      "--worker-profile",
      "claude-primary",
      "--worker-effort",
      "current",
      "--worker-context-size",
      "300000",
      "--reviewer",
      "claude",
      "--reviewer-profile",
      "claude-primary",
      "--arbiter",
      "codex",
      "--profile",
      "claude-primary",
      "--model",
      "run-model",
      "--effort",
      "xhigh",
      "--context-size",
      "200000",
      "--mode",
      "lazy",
      "--project-config",
      "/tmp/project/ignored/runner.json",
      "--fork-from",
      "claude:source:opaque",
      "--fork-profile",
      "claude-primary",
    ],
    {
      stdout: stdout.stream,
      stderr: stderr.stream,
      runner: fakeRunner({
        async run(input) {
          request = input;
          return commandResult();
        },
      }),
    },
  );

  assert.equal(exitCode, 0);
  assert.deepEqual(request.roleOverrides, {
    worker: {
      backend: "claude",
      profile: "claude-primary",
      model: "sonnet",
      contextSize: "300000",
      effort: "current",
    },
    reviewer: { backend: "claude", profile: "claude-primary" },
    arbiter: { backend: "codex" },
  });
  assert.deepEqual(request.executionOverrides, {
    profile: "claude-primary",
    model: "run-model",
    contextSize: "200000",
    effort: "xhigh",
  });
  assert.deepEqual(request.settingOverrides, { mode: "lazy" });
  assert.equal(
    request.projectConfigurationPath,
    "/tmp/project/ignored/runner.json",
  );
  assert.deepEqual(request.sourceSession, {
    backend: "claude",
    id: "source:opaque",
    profile: "claude-primary",
  });
  assert.equal(stderr.read(), "");
});

test("run rejects an invalid pipeline mode", async () => {
  const stderr = createSink();
  let invoked = false;

  const exitCode = await main(
    [
      "run",
      "plan-authoring",
      "--project",
      "/tmp/project",
      "--task",
      "/tmp/task",
      "--mode",
      "automatic",
    ],
    {
      stdout: createSink().stream,
      stderr: stderr.stream,
      runner: fakeRunner({
        async run() {
          invoked = true;
          return commandResult({ pipelineId: "plan-authoring" });
        },
      }),
    },
  );

  assert.equal(exitCode, 1);
  assert.equal(invoked, false);
  assert.match(stderr.read(), /--mode must be independent, lazy, or combined/u);
});

test("CLI combined selection follows the selected pipeline descriptor", async () => {
  for (const pipelineId of ["plan-authoring", "plan-execution", "polishing"]) {
    let request;
    const stderr = createSink();
    const exitCode = await main(
      [
        "run",
        pipelineId,
        "--project",
        "/tmp/project",
        "--task",
        "/tmp/task",
        "--mode",
        "combined",
      ],
      {
        stdout: createSink().stream,
        stderr: stderr.stream,
        runner: fakeRunner({
          async run(input) {
            request = input;
            return commandResult({ pipelineId });
          },
        }),
      },
    );
    assert.equal(exitCode, 0);
    assert.deepEqual(request.settingOverrides, { mode: "combined" });
  }
});

test("fork profile requires a source session", async () => {
  const stderr = createSink();

  assert.equal(
    await main(
      [
        "run",
        "plan-authoring",
        "--project",
        "/tmp/project",
        "--task",
        "/tmp/task",
        "--fork-profile",
        "codex-work",
      ],
      {
        stdout: createSink().stream,
        stderr: stderr.stream,
        runner: fakeRunner(),
      },
    ),
    1,
  );
  assert.match(stderr.read(), /--fork-profile requires --fork-from/u);
});

test("resume dispatches one validated action and preserves pause exit", async () => {
  const stdout = createSink();
  const stderr = createSink();
  let request;

  const exitCode = await main(
    ["resume", "--run", RUN_ID, "--extra-fix-rounds", "3"],
    {
      stdout: stdout.stream,
      stderr: stderr.stream,
      runner: fakeRunner({
        async resume(input) {
          request = input;
          return commandResult({ state: "WAITING_FOR_USER" });
        },
      }),
    },
  );

  assert.equal(exitCode, 2);
  assert.deepEqual(request, {
    runId: RUN_ID,
    action: { type: "extra-fix-rounds", amount: 3 },
  });
  assert.match(stdout.read(), /Pause: fix_limit_reached/u);
  assert.equal(stderr.read(), "");
});

test("resume treats a canceled run as terminal success", async () => {
  const stdout = createSink();
  const stderr = createSink();
  let request;

  const exitCode = await main(["resume", "--run", RUN_ID], {
    stdout: stdout.stream,
    stderr: stderr.stream,
    runner: fakeRunner({
      async resume(input) {
        request = input;
        return commandResult({ state: "CANCELED" });
      },
    }),
  });

  assert.equal(exitCode, 0);
  assert.deepEqual(request, { runId: RUN_ID, action: null });
  assert.match(stdout.read(), /State: CANCELED/u);
  assert.equal(stderr.read(), "");
});

test("CLI action-free resume preserves an explicit revision and rejects invalid revisions", async () => {
  const requests = [];
  const runner = fakeRunner({
    async resume(input) {
      requests.push(input);
      return commandResult({ state: "WAITING_FOR_USER" });
    },
  });
  const stdout = createSink();
  const stderr = createSink();
  assert.equal(
    await main(["resume", "--run", RUN_ID, "--expected-revision", "17"], {
      runner,
      stdout: stdout.stream,
      stderr: stderr.stream,
    }),
    2,
  );
  assert.deepEqual(requests, [
    { runId: RUN_ID, action: null, expectedRevision: 17 },
  ]);
  for (const revision of ["0", "1.5", "1e2", "9007199254740992"]) {
    assert.equal(
      await main(["resume", "--run", RUN_ID, "--expected-revision", revision], {
        runner,
        stdout: stdout.stream,
        stderr: stderr.stream,
      }),
      1,
    );
  }
  assert.equal(requests.length, 1);
});

test("status renders bounded pause details without private provider data", async () => {
  const stdout = createSink();
  const result = commandResult({ state: "WAITING_FOR_USER" });
  result.run.pause = {
    reason: "environment_blocked",
    code: "ERR_LOOPBACK_UNAVAILABLE",
    explanation: "Check C2 cannot bind a loopback listener.",
    evidence: ["C2: listener creation was denied."],
    resumeState: "IMPLEMENT",
    prompt: "private prompt",
    transcript: "private transcript",
    rawStderr: "private stderr",
  };
  result.run.pipelineState.findings = [];

  assert.equal(
    await main(["status", "--run", RUN_ID], {
      stdout: stdout.stream,
      stderr: createSink().stream,
      runner: fakeRunner({
        async status() {
          return result;
        },
      }),
    }),
    0,
  );

  assert.match(stdout.read(), /Pause: environment_blocked/u);
  assert.match(stdout.read(), /Pause code: ERR_LOOPBACK_UNAVAILABLE/u);
  assert.match(stdout.read(), /Check C2 cannot bind a loopback listener/u);
  assert.match(stdout.read(), /C2: listener creation was denied/u);
  assert.match(stdout.read(), /Resume state: IMPLEMENT/u);
  assert.match(stdout.read(), /agent-run resume --run/u);
  assert.doesNotMatch(
    stdout.read(),
    /private prompt|private transcript|private stderr/u,
  );
});

test("status explains terminal adapter diagnoses without provider details", async (t) => {
  for (const [code, diagnosticClass] of [
    ["ERR_CODEX_ISOLATION", "operation_multi_agent"],
    ["ERR_NATIVE_WRITABLE_TURN_LOST", "app_server_unexpected_close"],
  ]) {
    await t.test(diagnosticClass, async () => {
      const stdout = createSink();
      const result = commandResult({ state: "FAILED" });
      result.run.pause = { reason: "internal_failure", code, diagnosticClass };

      assert.equal(
        await main(["status", "--run", RUN_ID], {
          stdout: stdout.stream,
          stderr: createSink().stream,
          runner: fakeRunner({
            async status() {
              return result;
            },
          }),
        }),
        0,
      );
      assert.ok(stdout.read().includes(`Pause code: ${code}`));
      assert.ok(
        stdout
          .read()
          .includes(
            `Plan execution failed. Adapter diagnostic: ${diagnosticClass}.`,
          ),
      );
      assert.doesNotMatch(stdout.read(), /agent-run resume|processOutcome/u);
    });
  }
});

test("status renders input and fresh-run pause actions", async () => {
  for (const {
    pipelineId,
    pause,
    state,
    expected,
    expectedExplanation,
    alsoExpected,
    notExpected,
  } of [
    {
      pause: {
        reason: "clarification_answers_required",
        inputRequest: { id: "edit-1" },
      },
      state: { pendingEdit: { id: "edit-1" } },
      expected: /Respond to pending input edit-1 through MCP/u,
    },
    {
      pause: {
        reason: "plan_revision_required",
        explanation: "The accepted clarification conflicts with Commit 2.",
        evidence: ["The plan requires the opposite behavior."],
      },
      state: {},
      expected: /Revise the plan and start a fresh plan-execution run/u,
    },
    {
      pause: {
        reason: "read_only_agent_mutated_repository",
        code: "ERR_READ_ONLY_REPOSITORY_CHANGED",
        snapshotChanges: ["head", "untracked-content"],
      },
      state: {},
      expected:
        /^Next actions:\n  Abandon this run and start a fresh run from an uncontaminated worktree\.$/mu,
      expectedExplanation:
        /^Explanation: A read-only check detected repository changes since the saved snapshot\. A fresh run from an uncontaminated worktree is required\.$/mu,
      alsoExpected: /Changed snapshot domains: head, untracked-content\./u,
    },
    {
      pause: {
        reason: "finalization_skill_invalid",
        code: "ERR_FINALIZATION_GUIDANCE_CHANGED",
        explanation:
          "The frozen finalization guidance changed. Start a new run.",
        evidence: ["The selected repository skill no longer matches."],
      },
      state: {},
      expected:
        /Repair the reported finalization guidance and start a fresh plan-execution run\./u,
      alsoExpected: /The frozen finalization guidance changed/u,
    },
    {
      pipelineId: "polishing",
      pause: {
        reason: "finalization_skill_invalid",
        code: "ERR_FINALIZATION_GUIDANCE_CHANGED",
        explanation:
          "The frozen finalization guidance changed. Start a new run.",
        evidence: ["The selected repository skill no longer matches."],
      },
      state: {},
      expected:
        /Repair the reported finalization guidance and start a fresh polishing run\./u,
      notExpected: /plan-execution run/u,
    },
    {
      pause: {
        reason: "no_progress",
        resumeState: "RESOLVE_FINDINGS",
        evidence: ["PRIVATE_PAUSE_EVIDENCE"],
      },
      state: {
        settings: { maxFixRoundsPerStep: 5, mode: "lazy" },
        finalizationResult: {
          status: "FAIL",
          issues: [
            {
              id: "F4",
              command: "PRIVATE_FINALIZATION_COMMAND",
              problem: "PRIVATE_FINALIZATION_PROBLEM",
              evidence: ["PRIVATE_FINALIZATION_EVIDENCE"],
            },
          ],
        },
        findings: [],
        reviewedFingerprint: null,
        validationMigrationPending: false,
      },
      expected:
        /Resolve the reported finalization blockers, restore a clean baseline, prepare a plan for the remaining work, and start a fresh plan-execution run\./u,
      alsoExpected: /Finalization blocker F4 remains unresolved\./u,
      notExpected:
        /PRIVATE_PAUSE_EVIDENCE|PRIVATE_FINALIZATION_COMMAND|PRIVATE_FINALIZATION_PROBLEM|PRIVATE_FINALIZATION_EVIDENCE/u,
    },
  ]) {
    const stdout = createSink();
    const result = commandResult({ pipelineId, state: "WAITING_FOR_USER" });
    result.run.pause = pause;
    Object.assign(result.run.pipelineState, state);
    assert.equal(
      await main(["status", "--run", RUN_ID], {
        stdout: stdout.stream,
        stderr: createSink().stream,
        runner: fakeRunner({
          async status() {
            return result;
          },
        }),
      }),
      0,
    );
    assert.match(stdout.read(), expected);
    if (expectedExplanation !== undefined) {
      assert.match(stdout.read(), expectedExplanation);
    }
    if (alsoExpected !== undefined) {
      assert.match(stdout.read(), alsoExpected);
    }
    if (notExpected !== undefined) {
      assert.doesNotMatch(stdout.read(), notExpected);
    }
  }
});

test("resume dispatches one finding override", async () => {
  let request;
  const exitCode = await main(
    ["resume", "--run", RUN_ID, "--override-finding", "R7"],
    {
      stdout: createSink().stream,
      stderr: createSink().stream,
      runner: fakeRunner({
        async resume(input) {
          request = input;
          return commandResult();
        },
      }),
    },
  );

  assert.equal(exitCode, 0);
  assert.deepEqual(request.action, {
    type: "override-finding",
    findingId: "R7",
  });
});

test("detached resume rejects runtime skew with a distinct exit code", async () => {
  let request;
  const stderr = createSink();
  const exitCode = await main(["resume", "--run", RUN_ID], {
    environment: {
      [DETACHED_RUNTIME_COMPATIBILITY_ENV]: `${DETACHED_RUNTIME_COMPATIBILITY_TOKEN}-old`,
    },
    stdout: createSink().stream,
    stderr: stderr.stream,
    runner: fakeRunner({
      async resume(input) {
        request = input;
        const error = new Error("Runtime mismatch.");
        error.code = "ERR_RUNTIME_VERSION_SKEW";
        throw error;
      },
    }),
  });

  assert.equal(exitCode, RUNTIME_VERSION_SKEW_EXIT_CODE);
  assert.equal(
    request.expectedRuntimeCompatibility,
    `${DETACHED_RUNTIME_COMPATIBILITY_TOKEN}-old`,
  );
  assert.match(stderr.read(), /The recovery runtime is incompatible/u);
  assert.match(
    stderr.read(),
    /Restart the Agent Runner MCP server and retry the same idempotency key\./u,
  );
  assert.doesNotMatch(stderr.read(), /Runtime mismatch/u);
});

test("resume reports the failed recovery boundary without native error content", async () => {
  for (const boundary of ["execution-lease", "initial-read", "recovery-read"]) {
    const stage = boundary === "execution-lease" ? boundary : "state-recovery";
    const stdout = createSink();
    const stderr = createSink();
    const failure = Object.assign(new Error("private stderr and transcript"), {
      code:
        stage === "execution-lease"
          ? "ERR_RUN_LEASED"
          : "ERR_INVALID_EVENT_LOG",
    });
    const runner = createRunner({
      runStore: {
        async acquireRunLease() {
          if (stage === "execution-lease") throw failure;
          return { async release() {} };
        },
        async loadRun() {
          if (boundary === "recovery-read")
            return {
              ...commandResult({ state: "IMPLEMENT" }).run,
              activeTurn: null,
              get projectConfigurationProtection() {
                throw failure;
              },
            };
          throw failure;
        },
      },
    });
    assert.equal(
      await main(["resume", "--run", RUN_ID], {
        runner,
        stdout: stdout.stream,
        stderr: stderr.stream,
        createCommandRunStore() {
          assert.fail("Foreground failure has no dispatch to publish.");
        },
      }),
      1,
    );
    assert.match(stderr.read(), new RegExp(`Recovery failed at ${stage}`));
    assert.match(stderr.read(), new RegExp(failure.code));
    assert.doesNotMatch(stderr.read(), /private|stderr|transcript/u);
    assert.equal(stdout.read(), "");
  }
});

test("detached version-18 dispatch rejects before accessing run state", async () => {
  const parentToken = createDetachedRuntimeCompatibilityToken({
    runtimeCompatibility: { runnerVersion: 1, runStateVersion: 18 },
  });
  let accessed = false;
  const exitCode = await main(["resume", "--run", RUN_ID], {
    environment: { [DETACHED_RUNTIME_COMPATIBILITY_ENV]: parentToken },
    stdout: createSink().stream,
    stderr: createSink().stream,
    runner: createRunner({
      runStore: {
        async acquireRunLease() {
          accessed = true;
          throw new Error("Incompatible dispatch accessed run state.");
        },
      },
    }),
  });
  assert.equal(exitCode, RUNTIME_VERSION_SKEW_EXIT_CODE);
  assert.equal(accessed, false);
});

test("detached resume consumes its bindings before constructing the runner", async () => {
  const environment = {
    [DETACHED_RUNTIME_COMPATIBILITY_ENV]: DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
    [DETACHED_STOP_CHECKPOINT_ENV]: "7",
  };
  let request;
  const exitCode = await main(["resume", "--run", RUN_ID], {
    environment,
    stdout: createSink().stream,
    stderr: createSink().stream,
    createCommandRunner() {
      assert.equal(DETACHED_RUNTIME_COMPATIBILITY_ENV in environment, false);
      assert.equal(DETACHED_STOP_CHECKPOINT_ENV in environment, false);
      return fakeRunner({
        async resume(input) {
          request = input;
          return commandResult();
        },
      });
    },
  });

  assert.equal(exitCode, 0);
  assert.deepEqual(request, {
    runId: RUN_ID,
    action: null,
    stopCheckpointRevision: 7,
    expectedRuntimeCompatibility: DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
  });
});

test("detached resume forwards an empty compatibility binding to the skew gate", async () => {
  const environment = { [DETACHED_RUNTIME_COMPATIBILITY_ENV]: "" };
  let request;
  const exitCode = await main(["resume", "--run", RUN_ID], {
    environment,
    stdout: createSink().stream,
    stderr: createSink().stream,
    runner: fakeRunner({
      async resume(input) {
        request = input;
        return commandResult();
      },
    }),
  });

  assert.equal(exitCode, 0);
  assert.equal(request.expectedRuntimeCompatibility, "");
  assert.deepEqual(environment, {});
});

test("detached resume rejects invalid stop checkpoints before recovery", async () => {
  for (const binding of [
    { compatibility: DETACHED_RUNTIME_COMPATIBILITY_TOKEN, checkpoint: "7a" },
    { compatibility: DETACHED_RUNTIME_COMPATIBILITY_TOKEN, checkpoint: "0" },
    {
      compatibility: DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
      checkpoint: "9007199254740993",
    },
    { checkpoint: "7" },
  ]) {
    const environment = {
      ...(binding.compatibility === undefined
        ? {}
        : { [DETACHED_RUNTIME_COMPATIBILITY_ENV]: binding.compatibility }),
      [DETACHED_STOP_CHECKPOINT_ENV]: binding.checkpoint,
    };
    const stderr = createSink();
    const exitCode = await main(["resume", "--run", RUN_ID], {
      environment,
      stdout: createSink().stream,
      stderr: stderr.stream,
      runner: fakeRunner({
        async resume() {
          assert.fail("Invalid checkpoint reached recovery.");
        },
      }),
    });

    assert.equal(exitCode, 1);
    assert.equal(stderr.read(), "Detached stop checkpoint is invalid.\n");
    assert.deepEqual(environment, {});
  }
});

test("resume with only a compatibility binding reports unavailable recovery codes", async () => {
  const stderr = createSink();
  const exitCode = await main(["resume", "--run", RUN_ID], {
    environment: {
      [DETACHED_RUNTIME_COMPATIBILITY_ENV]:
        DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
    },
    stdout: createSink().stream,
    stderr: stderr.stream,
    runner: fakeRunner({
      async resume() {
        throw Object.assign(new Error("private native detail"), {
          code: "ERR_SYNTHETIC_UNRECOGNIZED",
        });
      },
    }),
    createCommandRunStore() {
      assert.fail("Non-IPC failure has no dispatch to publish.");
    },
  });

  assert.equal(exitCode, 1);
  assert.match(stderr.read(), /Recovery failed at \S+ \(unavailable\)/u);
  assert.doesNotMatch(stderr.read(), /private native detail/u);
});

test("non-resume commands leave detached bindings untouched", async () => {
  const environment = {
    [DETACHED_RUNTIME_COMPATIBILITY_ENV]: DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
    [DETACHED_STOP_CHECKPOINT_ENV]: "7",
  };
  const exitCode = await main(["status", "--run", RUN_ID], {
    environment,
    stdout: createSink().stream,
    stderr: createSink().stream,
    runner: fakeRunner(),
  });

  assert.equal(exitCode, 0);
  assert.deepEqual(environment, {
    [DETACHED_RUNTIME_COMPATIBILITY_ENV]: DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
    [DETACHED_STOP_CHECKPOINT_ENV]: "7",
  });
});

test("resume rejects conflicting or invalid fix actions", async () => {
  for (const args of [
    ["resume", "--run", RUN_ID, "--extra-fix-rounds", "0"],
    [
      "resume",
      "--run",
      RUN_ID,
      "--extra-fix-rounds",
      "1",
      "--override-finding",
      "R1",
    ],
  ]) {
    const stderr = createSink();
    assert.equal(
      await main(args, {
        stdout: createSink().stream,
        stderr: stderr.stream,
        runner: fakeRunner(),
      }),
      1,
    );
    assert.notEqual(stderr.read(), "");
  }
});

test("source-session parsing keeps the ID opaque", () => {
  assert.deepEqual(parseSourceSession("codex:thread:with:colons"), {
    backend: "codex",
    id: "thread:with:colons",
  });
  for (const value of ["", "codex:", "other:source", "source"]) {
    assert.throws(
      () => parseSourceSession(value),
      (error) =>
        error instanceof RunnerError &&
        error.code === "ERR_INVALID_SOURCE_SESSION",
    );
  }
});

test("run requires a known pipeline", async () => {
  const stdout = createSink();
  const stderr = createSink();

  assert.equal(
    await main(["run"], { stdout: stdout.stream, stderr: stderr.stream }),
    1,
  );
  assert.match(stderr.read(), /Missing pipeline/);

  const unknownStderr = createSink();
  assert.equal(
    await main(["run", "unknown"], {
      stdout: stdout.stream,
      stderr: unknownStderr.stream,
    }),
    1,
  );
  assert.match(unknownStderr.read(), /Unknown pipeline: unknown/);
});

for (const { args, missingOption } of [
  {
    args: ["run", "plan-authoring", "--task", "/tmp/task"],
    missingOption: "project",
  },
  {
    args: ["run", "plan-execution", "--project", "/tmp/project"],
    missingOption: "task",
  },
  { args: ["resume"], missingOption: "run" },
  { args: ["status"], missingOption: "run" },
]) {
  test(`${args[0]} requires --${missingOption}`, async () => {
    const stdout = createSink();
    const stderr = createSink();

    const exitCode = await main(args, {
      stdout: stdout.stream,
      stderr: stderr.stream,
    });

    assert.equal(exitCode, 1);
    assert.equal(stdout.read(), "");
    assert.match(
      stderr.read(),
      new RegExp(`Missing required option '--${missingOption}'`, "u"),
    );
  });
}

test("pipelines lists the statically registered pipelines", async () => {
  const stdout = createSink();
  const stderr = createSink();

  const exitCode = await main(["pipelines"], {
    stdout: stdout.stream,
    stderr: stderr.stream,
  });

  assert.equal(exitCode, 0);
  assert.match(stdout.read(), /^plan-authoring\t/mu);
  assert.match(stdout.read(), /^plan-execution\t/mu);
  assert.match(stdout.read(), /^polishing\t/mu);
  assert.match(
    stdout.read(),
    /Settings \(defaults\):.*preferredCommitLineLimit=900/u,
  );
  assert.equal(stderr.read(), "");
});

test("CLI effort flags follow pipeline roles and shared precedence", async () => {
  for (const pipeline of listPipelines()) {
    for (const effort of ["current", "low", "medium", "high", "xhigh", "max"]) {
      const stdout = createSink();
      let request;
      const code = await main(
        [
          "run",
          pipeline.id,
          "--project",
          "/project",
          "--task",
          "/task",
          "--effort",
          "high",
          ...pipeline.roles.flatMap((role) => [`--${role}-effort`, effort]),
        ],
        {
          stdout: stdout.stream,
          stderr: createSink().stream,
          runner: fakeRunner({
            async run(input) {
              request = input;
              const result = commandResult({ pipelineId: pipeline.id });
              result.run.roles = resolvePipelineConfiguration(
                pipeline.id,
                {
                  schemaVersion: 1,
                  defaultBackend: "codex",
                  defaultEffort: "low",
                },
                input.roleOverrides,
                input.executionOverrides,
                null,
                { schemaVersion: 1, defaultEffort: "medium" },
              ).roles;
              assert.ok(
                Object.values(result.run.roles).every(
                  (role) => role.effort === effort,
                ),
              );
              return result;
            },
          }),
        },
      );
      assert.equal(code, 0);
      assert.equal(request.executionOverrides.effort, "high");
      assert.deepEqual(Object.keys(request.roleOverrides), pipeline.roles);
      assert.doesNotMatch(stdout.read(), /effort|xhigh/u);
    }
  }
});

test("CLI rejects invalid effort before dispatch, including inactive roles", async () => {
  for (const option of [
    "--effort",
    "--worker-effort",
    "--reviewer-effort",
    "--arbiter-effort",
  ]) {
    for (const effort of ["", "ultra", "HIGH", " high", "gpt-5.6-sol xhigh"]) {
      const stderr = createSink();
      const code = await main(
        [
          "run",
          "plan-execution",
          "--project",
          "/project",
          "--task",
          "/task",
          "--mode",
          "lazy",
          option,
          effort,
        ],
        {
          stdout: createSink().stream,
          stderr: stderr.stream,
          runner: fakeRunner({
            async run() {
              assert.fail("Invalid effort reached the runner.");
            },
          }),
        },
      );
      assert.equal(code, 1);
      assert.match(
        stderr.read(),
        /must be current, low, medium, high, xhigh, or max/u,
      );
    }
  }
});

test("authoring maps explicit kind and repeated declarations to descriptor settings", async () => {
  const stdout = createSink();
  const stderr = createSink();
  let input;
  const exit = await main(
    [
      "run",
      "plan-authoring",
      "--project",
      "/workspace",
      "--task",
      "/task",
      "--plan-kind",
      "custom",
      "--criteria",
      "criteria.md",
      "--source",
      "sources/a.md",
      "--source",
      "https://example.invalid/b",
      "--output",
      "reports/a.md",
      "--output",
      "reports/b.md",
    ],
    {
      stdout: stdout.stream,
      stderr: stderr.stream,
      runner: fakeRunner({
        async run(value) {
          input = value;
          return commandResult({ pipelineId: "plan-authoring" });
        },
      }),
    },
  );
  assert.equal(exit, 0, stderr.read());
  assert.deepEqual(input.settingOverrides, {
    planKind: "custom",
    criteriaPath: "criteria.md",
    sourceReferences: ["sources/a.md", "https://example.invalid/b"],
    outputPaths: ["reports/a.md", "reports/b.md"],
  });
  assert.equal(
    await main(
      [
        "run",
        "plan-execution",
        "--project",
        "/workspace",
        "--task",
        "/task",
        "--plan-kind",
        "custom",
      ],
      {
        stdout: stdout.stream,
        stderr: stderr.stream,
        runner: fakeRunner({
          async run(value) {
            input = value;
            return commandResult({ pipelineId: "plan-execution" });
          },
        }),
      },
    ),
    0,
    stderr.read(),
  );
  assert.deepEqual(input.settingOverrides, { planKind: "custom" });
});

test("CLI prints fixed guidance when native owned launch refuses a new run", async () => {
  const stderr = createSink();
  const diagnostic = createOwnershipDiagnostic("launcher-setup");
  assert.equal(
    await main(
      ["run", "plan-authoring", "--project", "/workspace", "--task", "/task"],
      {
        stdout: createSink().stream,
        stderr: stderr.stream,
        runner: createRunner({
          launchCapabilityCheck: assertOwnedLaunchAvailable,
        }),
      },
    ),
    1,
  );
  assert.equal(
    stderr.read(),
    "Native owned process launch is unavailable on this host (ERR_OWNED_LAUNCH_UNAVAILABLE); this request was refused before creating a run.\n" +
      `Ownership diagnostic: ${JSON.stringify(diagnostic)}\n`,
  );
});

test("CLI direct and recovery failures print the same validated ownership diagnostic", async () => {
  const diagnostic = createOwnershipDiagnostic("recovery-namespace");
  const failure = Object.assign(new Error("discarded private error"), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
    ownershipDiagnostic: diagnostic,
  });
  for (const command of ["status", "resume"]) {
    const stderr = createSink();
    assert.equal(
      await main([command, "--run", RUN_ID], {
        stdout: createSink().stream,
        stderr: stderr.stream,
        runner: fakeRunner({
          status: async () => {
            throw failure;
          },
          resume: async (_input, callbacks) => {
            callbacks.onRecoveryStage("process-recovery");
            throw failure;
          },
        }),
      }),
      1,
    );
    assert.ok(
      stderr
        .read()
        .includes(`Ownership diagnostic: ${JSON.stringify(diagnostic)}`),
    );
    assert.doesNotMatch(stderr.read(), /discarded|private error/u);
    if (command === "resume")
      assert.match(
        stderr.read(),
        /Recovery failed at process-recovery \(ERR_EXECUTION_PROCESS_UNVERIFIABLE\)/u,
      );
    else
      assert.equal(
        stderr.read(),
        "Execution ownership could not be verified (ERR_EXECUTION_PROCESS_UNVERIFIABLE). Use status and supported recovery before retrying.\n" +
          `Ownership diagnostic: ${JSON.stringify(diagnostic)}\n`,
      );
  }
});
