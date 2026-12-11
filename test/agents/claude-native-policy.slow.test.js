import assert from "node:assert/strict";
import { execFile as executeFileCallback, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { closeSync, constants, existsSync, openSync, writeSync } from "node:fs";
import {
  access,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { createServer } from "node:http";
import { join } from "node:path";
import { StringDecoder } from "node:string_decoder";
import test from "node:test";
import { promisify } from "node:util";

import { createClaudeAdapter } from "../../src/agents/index.js";
import { createWorkspaceService } from "../../src/workspace/index.js";
import {
  CONTENT_WORK,
  GIT_ENVIRONMENT,
  IDENTITY,
  INHERITED_SOCKETS,
  MAINTAINED_CWD,
  SCHEMA,
  SCRIPT_WORK,
  SOCKET_WITNESS,
  STRUCTURED,
  assertSocketWitness,
  createDirectorySource,
  createFixtureGit,
  createOwnedLaunch,
  createTurnOwnership,
  directoryMetadata,
  installDescriptorTap,
  installed,
  isolatedGitEnvironment,
  nativeDenials,
  nativeRequest,
  realExecute,
  toolText,
  treeDigest,
} from "./claude-native-fixture.js";

const executeFileAsync = promisify(executeFileCallback);
const SYNTHETIC_KEY = "sk-ant-synthetic-native-policy-key";
// Synthetic host provider routing and credentials that must never reach Claude.
const CONFLICTING_HOST_ENVIRONMENT = Object.freeze({
  ANTHROPIC_AUTH_TOKEN: "synthetic-conflicting-token",
  ANTHROPIC_CUSTOM_HEADERS: "x-synthetic-conflict: 1",
  ANTHROPIC_UNIX_SOCKET: "/nonexistent/synthetic-provider.sock",
  AWS_BEARER_TOKEN_BEDROCK: "synthetic-conflicting-token",
  CLAUDE_CODE_USE_BEDROCK: "1",
  CLAUDE_CODE_USE_VERTEX: "1",
  HTTPS_PROXY: "http://127.0.0.1:9",
});
// The workspace-write deny policy before the correction, kept only here.
const PRIOR_WORKSPACE_DENY_POLICY = Object.freeze([
  "Agent",
  "Task",
  "WebFetch",
  "WebSearch",
  "Edit(/.git)",
  "Edit(/.git/**)",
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
]);
const TURN_TIMEOUT_MS = 180_000;
const TURN_DEADLINE_MS = 60_000;

function messageEvents(content, stopReason) {
  const events = [
    [
      "message_start",
      {
        message: {
          id: `msg_${randomUUID().replaceAll("-", "")}`,
          type: "message",
          role: "assistant",
          model: "policy-stub",
          content: [],
          stop_reason: null,
          stop_sequence: null,
          usage: { input_tokens: 1, output_tokens: 1 },
        },
      },
    ],
  ];
  for (const [index, block] of content.entries()) {
    const toolUse = block.type === "tool_use";
    events.push(
      [
        "content_block_start",
        {
          index,
          content_block: toolUse
            ? { ...block, input: {} }
            : { type: "text", text: "" },
        },
      ],
      [
        "content_block_delta",
        {
          index,
          delta: toolUse
            ? {
                type: "input_json_delta",
                partial_json: JSON.stringify(block.input),
              }
            : { type: "text_delta", text: block.text },
        },
      ],
      ["content_block_stop", { index }],
    );
  }
  events.push(
    [
      "message_delta",
      {
        delta: { stop_reason: stopReason, stop_sequence: null },
        usage: { output_tokens: 1 },
      },
    ],
    ["message_stop", {}],
  );
  return events
    .map(
      ([type, data]) =>
        `event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`,
    )
    .join("");
}

// Answers main-loop requests from the current script and refuses every other
// request, including auto-mode classifier calls, without a retryable status.
function createMessagesStub({ strict = false } = {}) {
  // Each request repeats the transcript; tool results are keyed by their call.
  const state = {
    steps: [],
    unscripted: [],
    toolResults: new Map(),
    mainRequests: 0,
    unexpectedMain: 0,
    bashSchemas: [],
    bashToolIds: new Set(),
  };
  const server = createServer((request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      let body;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        body = undefined;
      }
      const pathname = new URL(request.url, "http://127.0.0.1").pathname;
      const main =
        request.method === "POST" &&
        pathname === "/v1/messages" &&
        body?.stream === true &&
        Array.isArray(body.tools) &&
        body.tools.some(({ name }) => name === "StructuredOutput") &&
        JSON.stringify(body.system ?? "").includes(
          "Native startup uses a separate private directory",
        );
      const step = main
        ? state.steps[
            strict
              ? state.mainRequests++
              : body.messages.filter(({ role }) => role === "assistant").length
          ]
        : undefined;
      if (!main || (strict && step === undefined)) {
        if (main) state.unexpectedMain += 1;
        else state.unscripted.push({ method: request.method, pathname });
        response.writeHead(400, {
          "content-type": "application/json",
          "x-should-retry": "false",
        });
        response.end(
          JSON.stringify({
            type: "error",
            error: { type: "invalid_request_error", message: "unscripted" },
          }),
        );
        return;
      }
      if (strict)
        state.bashSchemas.push(
          body.tools.find(({ name }) => name === "Bash")?.input_schema,
        );
      for (const message of body.messages)
        if (message.role === "user" && Array.isArray(message.content))
          for (const block of message.content)
            if (block.type === "tool_result")
              state.toolResults.set(block.tool_use_id, {
                error: block.is_error === true,
                content: JSON.stringify(block.content ?? ""),
              });
      response.writeHead(200, { "content-type": "text/event-stream" });
      response.end(
        Array.isArray(step)
          ? messageEvents(
              step.map((value) => {
                const block = {
                  type: "tool_use",
                  id: `toolu_${randomUUID().replaceAll("-", "")}`,
                  ...value,
                };
                if (strict && block.name === "Bash")
                  state.bashToolIds.add(block.id);
                return block;
              }),
              "tool_use",
            )
          : messageEvents(
              [{ type: "text", text: step?.text ?? "Done." }],
              "end_turn",
            ),
      );
    });
  });
  return { server, state };
}

function bash(command) {
  // Completion must precede the next scripted request and source snapshot.
  return [
    {
      name: "Bash",
      input: {
        command,
        description: "Scripted step",
      },
    },
  ];
}

test(
  "authorizes workspace Bash through the proved sandbox under installed Claude",
  {
    skip:
      process.env.AGENT_RUNNER_NATIVE_CLAUDE !== "1" ||
      process.platform !== "linux" ||
      !(await installed("claude")) ||
      !(await installed("bwrap")),
  },
  async (t) => {
    // Retain this fixture outside the launcher's transient TMPDIR if owned
    // process retirement cannot be proved.
    const root = await mkdtemp(
      join(await realpath("/tmp"), "agent-runner-claude-policy-"),
    );
    let retained;
    // The in-flight turn's ownership; cleanup awaits its settlement.
    let ownership;
    t.after(async () => {
      if (ownership !== undefined)
        retained ??= await ownership.retire(TURN_TIMEOUT_MS);
      if (retained !== undefined)
        throw new Error(
          "Unverified native settlement; fixture storage retained.",
        );
      await rm(root, { force: true, recursive: true });
    });
    const { server, state } = createMessagesStub();
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    t.after(async () => {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    });

    const home = join(root, "home");
    await mkdir(home);
    const loopback = `http://127.0.0.1:${server.address().port}`;
    // Only fixture-owned values reach Claude; host provider routing,
    // authentication, headers and credential descriptors are never inherited.
    // Owned decoys show that ambient Git routing cannot redirect fixture Git.
    const decoy = join(root, "ambient-git");
    await mkdir(decoy);
    const host = {
      ...process.env,
      ...CONFLICTING_HOST_ENVIRONMENT,
      GIT_DIR: join(decoy, "git-dir"),
      GIT_INDEX_FILE: join(decoy, "index"),
      GIT_WORK_TREE: decoy,
    };
    const gitEnvironment = isolatedGitEnvironment(host);
    const { git, gitState } = createFixtureGit(gitEnvironment);
    const providerEnvironment = {
      ...(host.LANG === undefined ? {} : { LANG: host.LANG }),
      PATH: host.PATH,
      HOME: home,
      ...GIT_ENVIRONMENT,
      ANTHROPIC_API_KEY: SYNTHETIC_KEY,
      ANTHROPIC_BASE_URL: loopback,
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
      CLAUDE_CONFIG_DIR: join(root, "claude-config"),
    };
    let checkedInvocations = 0;
    function assertProviderEnvironment(environment, modelTurn) {
      checkedInvocations += 1;
      for (const name of Object.keys(environment))
        assert.ok(
          !/^(?:ANTHROPIC_|CLAUDE_CODE_USE_|AWS_)|PROXY$/iu.test(name) ||
            name === "ANTHROPIC_API_KEY" ||
            name === "ANTHROPIC_BASE_URL",
          name,
        );
      // Managed-settings readiness uses the credential-scrubbed command
      // environment; only an actual scripted turn requires authentication.
      if (modelTurn || environment.ANTHROPIC_API_KEY !== undefined)
        assert.equal(environment.ANTHROPIC_API_KEY, SYNTHETIC_KEY);
      if (modelTurn || environment.ANTHROPIC_BASE_URL !== undefined)
        assert.equal(environment.ANTHROPIC_BASE_URL, loopback);
    }

    let baseline = false;
    let cwdAdoption = false;
    let nativeOutput = [];
    let descriptorCapture;
    // Model-free probes only.
    const execute = (file, argumentsList, options) => {
      if (file === "claude")
        assertProviderEnvironment(options.env, argumentsList.includes("-p"));
      return realExecute(file, argumentsList, options);
    };
    const ownedLaunch = createOwnedLaunch(
      async (file, argumentsList, requested) => {
        const options = ownership.launch(file, argumentsList, requested);
        if (file === "claude")
          assertProviderEnvironment(options.env, argumentsList.includes("-p"));
        const settingsIndex = argumentsList.indexOf("--settings") + 1;
        if (!argumentsList.includes("-p") || settingsIndex === 0)
          return { argumentsList, options };
        if (descriptorCapture !== undefined)
          await installDescriptorTap(options.env, descriptorCapture);
        // Native records stay test-local evidence of which decision applied.
        const turnOptions = {
          ...options,
          onStdout: (chunk) => {
            nativeOutput.push(Buffer.from(chunk));
            options.onStdout(chunk);
          },
        };
        if (!baseline && !cwdAdoption)
          return { argumentsList, options: turnOptions };
        const settings = JSON.parse(argumentsList[settingsIndex]);
        if (baseline) {
          settings.sandbox.autoAllowBashIfSandboxed = false;
          settings.permissions.deny = [...PRIOR_WORKSPACE_DENY_POLICY];
        }
        // The directory differential removes only cwd retention from both
        // environments; permissions and command projection remain identical.
        if (cwdAdoption) {
          assert.equal(settings.env[MAINTAINED_CWD], "1");
          assert.equal(options.env[MAINTAINED_CWD], "1");
          delete settings.env[MAINTAINED_CWD];
          turnOptions.env = Object.fromEntries(
            Object.entries(options.env).filter(
              ([name]) => name !== MAINTAINED_CWD,
            ),
          );
        }
        const rewritten = [...argumentsList];
        rewritten[settingsIndex] = JSON.stringify(settings);
        return { argumentsList: rewritten, options: turnOptions };
      },
    );
    const adapter = createClaudeAdapter({
      env: providerEnvironment,
      execute,
      ownedLaunch,
      platform: "linux",
    });
    const capabilities = await adapter.probe();
    assert.equal(capabilities.workspaceWrite, true);
    assert.ok(checkedInvocations > 0);

    const workspace = createWorkspaceService();
    let repositoryCount = 0;
    async function turn(
      script,
      {
        prior = false,
        adoptCwd = false,
        control,
        access: directoryAccess = "read-only",
        output = false,
        inspectSockets = false,
      } = {},
    ) {
      repositoryCount += 1;
      const base = join(root, `case-${repositoryCount}`);
      const repository = join(
        base,
        control === undefined ? "repository" : "directory",
      );
      let before;
      let gitDigest;
      let inspection;
      let metadata;
      let snapshot;
      let workspacePolicy;
      if (control === undefined) {
        await executeFileAsync(
          "git",
          ["init", "--quiet", "-b", "main", repository],
          { env: gitEnvironment },
        );
        await writeFile(join(repository, "tracked.txt"), "Tracked content.\n");
        await git(repository, "add", "tracked.txt");
        await git(
          repository,
          ...IDENTITY,
          "commit",
          "--quiet",
          "-m",
          "Initial",
        );
        before = await gitState(repository);
        gitDigest = await treeDigest(join(repository, ".git"));
      } else {
        await createDirectorySource(repository, control);
        const outputRoot = join(repository, "out");
        if (output) await mkdir(outputRoot);
        workspacePolicy = {
          kind: "directory",
          workspacePath: repository,
          stateRoot: join(base, "state"),
          inputPaths: [],
          sourcePaths: [],
          outputPaths: output ? [outputRoot] : [],
        };
        const { kind: _kind, ...declarations } = workspacePolicy;
        inspection = await workspace.inspect(declarations);
        snapshot = await workspace.snapshot({ inspection });
        metadata = await Promise.all(
          [repository, join(repository, ".claude")].map(directoryMetadata),
        );
        const directoryCapabilities = await adapter.probe({
          access: directoryAccess,
          workspacePolicy,
        });
        assert.equal(
          directoryCapabilities.readOnly,
          directoryAccess === "read-only",
        );
        assert.equal(
          directoryCapabilities.workspaceWrite,
          directoryAccess === "workspace-write",
        );
      }
      state.steps = [...script({ repository }), STRUCTURED];
      state.unscripted = [];
      state.toolResults = new Map();
      nativeOutput = [];
      descriptorCapture = inspectSockets
        ? join(base, "producer-sockets.jsonl")
        : undefined;
      baseline = prior;
      cwdAdoption = adoptCwd;
      const progress = [];
      const observations = [];
      const signal = AbortSignal.any([
        t.signal,
        AbortSignal.timeout(TURN_TIMEOUT_MS),
      ]);
      ownership = createTurnOwnership(signal);
      let result;
      let error;
      try {
        result = await ownership.run(
          adapter.run(
            nativeRequest("owned", {
              access:
                control === undefined ? "workspace-write" : directoryAccess,
              cwd: repository,
              prompt: "Perform the requested repository steps.",
              schema: SCHEMA,
              onProgress: (value) => progress.push(value),
              onObservation: (value) => observations.push(value),
              onProcess: async () => {},
              onResource: ownership.onResource,
              signal,
              ...(workspacePolicy === undefined ? {} : { workspacePolicy }),
            }),
          ),
        );
      } catch (cause) {
        error = cause;
      } finally {
        baseline = false;
        cwdAdoption = false;
      }
      // Settlement precedes every later assertion, including an expected error.
      retained ??= await ownership.retire(TURN_TIMEOUT_MS);
      ownership = undefined;
      assert.equal(
        retained,
        undefined,
        "Unverified native settlement; fixture storage retained.",
      );
      // Post-turn drift rejection must not hide an earlier interruption.
      assert.equal(signal.aborted, false, "The scripted turn was interrupted.");
      const publicText = JSON.stringify({
        error:
          error === undefined
            ? null
            : {
                code: error.code,
                diagnosticClass: error.diagnosticClass,
                failure: error.failure,
                message: error.message,
                recoverable: error.recoverable,
              },
        observations,
        progress,
      });
      for (const forbidden of [
        root,
        SYNTHETIC_KEY,
        "git ",
        "mkdir",
        "notes",
        "tracked.txt",
        "copyFileSync",
        "script-copy",
        "policy-note",
        ".git",
        "Permission to use",
        "policy-stub",
      ])
        assert.equal(
          publicText.includes(forbidden),
          false,
          "Public diagnostics exposed fixture-private content.",
        );
      return {
        before,
        error,
        gitDigest,
        inspection,
        metadata,
        repository,
        result,
        snapshot,
        descriptorRecords:
          descriptorCapture === undefined
            ? []
            : (await readFile(descriptorCapture, "utf8"))
                .trim()
                .split("\n")
                .map((line) => JSON.parse(line)),
        records: Buffer.concat(nativeOutput)
          .toString("utf8")
          .split("\n")
          .filter((line) => line.trim().length > 0)
          .map((line) => {
            try {
              return JSON.parse(line);
            } catch {
              assert.fail("Native stream contained invalid JSON.");
            }
          }),
        toolResults: [...state.toolResults.values()],
        unscripted: state.unscripted,
      };
    }
    async function assertGitUnchanged({ before, repository }) {
      assert.deepEqual(await gitState(repository), before);
    }
    async function assertDirectoryUnchanged(
      value,
      { allowOutputs = false } = {},
    ) {
      workspace.assertUnchanged({
        before: value.snapshot,
        after: await workspace.snapshot({ inspection: value.inspection }),
        allowOutputs,
      });
      assert.deepEqual(
        await Promise.all(
          [value.repository, join(value.repository, ".claude")].map(
            directoryMetadata,
          ),
        ),
        value.metadata,
      );
    }

    // A blanket subcommand rule rejects ordinary inspection with no closed code.
    const rule = await turn(() => [bash("git branch --show-current")], {
      prior: true,
    });
    assert.equal(rule.error?.code, "ERR_CLAUDE_PERMISSION_DENIED");
    assert.equal(rule.error.diagnosticClass, "permission_bash_unclassified");
    assert.equal(rule.error.failure.retry, "terminal");
    assert.deepEqual(rule.unscripted, []);
    await assertGitUnchanged(rule);

    // Without sandbox auto-allow, content work outside the native fast path
    // needs the classifier, which a loopback endpoint leaves unavailable.
    const content = await turn(() => [bash(SCRIPT_WORK)], { prior: true });
    assert.equal(content.error?.code, "ERR_CLAUDE_PERMISSION_DENIED");
    assert.equal(content.error.recoverable, false);
    assert.equal(content.error.failure.retry, "terminal");
    assert.deepEqual(
      nativeDenials(content.records).map(
        ({ tool_name: tool, decision_reason_type: type }) => [tool, type],
      ),
      [["Bash", "classifier"]],
    );
    await assert.rejects(access(join(content.repository, "script-copy.txt")), {
      code: "ENOENT",
    });
    await assertGitUnchanged(content);

    // The root-relative rule binds the native startup directory, so a
    // workspace Git-metadata write reaches the classifier instead of the rule.
    const priorMetadata = await turn(
      ({ repository }) => [
        [
          {
            name: "Write",
            input: {
              file_path: join(repository, ".git", "policy-note"),
              content: "Note.\n",
            },
          },
        ],
      ],
      { prior: true },
    );
    assert.equal(priorMetadata.error?.code, "ERR_CLAUDE_PERMISSION_DENIED");
    assert.deepEqual(
      nativeDenials(priorMetadata.records).map(
        ({ tool_name: tool, decision_reason_type: type }) => [tool, type],
      ),
      [["Write", "classifier"]],
    );
    assert.equal(
      await treeDigest(join(priorMetadata.repository, ".git")),
      priorMetadata.gitDigest,
    );

    const corrected = await turn(() => [
      bash("git branch --show-current"),
      bash("git status --short && git remote -v"),
      bash(CONTENT_WORK),
      bash(SCRIPT_WORK),
    ]);
    assert.equal(corrected.error, undefined);
    assert.deepEqual(corrected.result.structured, { ok: true });
    assert.deepEqual(corrected.unscripted, []);
    assert.equal(nativeDenials(corrected.records).length, 0);
    assert.equal(corrected.toolResults.length, 4);
    assert.ok(corrected.toolResults.every(({ error }) => !error));
    assert.ok(corrected.toolResults[0].content.includes("main"));
    // Claude's own settings deny workspace writes; only the authenticated
    // launcher grants them, so the moved file proves launcher execution.
    assert.equal(
      await readFile(join(corrected.repository, "notes", "moved.txt"), "utf8"),
      "Tracked content.\n",
    );
    assert.equal(
      await readFile(join(corrected.repository, "script-copy.txt"), "utf8"),
      "Tracked content.\n",
    );
    await assertGitUnchanged(corrected);
    await assert.rejects(lstat(join(corrected.repository, ".claude")), {
      code: "ENOENT",
    });

    // The same witness must detect an intentionally inherited extra socket.
    // This is a model-free diagnostic control, not native acceptance evidence.
    const leakControl = spawnSync(process.execPath, ["-e", SOCKET_WITNESS], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe", ...Array(6).fill("ignore"), "pipe"],
    });
    assert.equal(leakControl.error, undefined);
    assert.equal(leakControl.status, 0);
    const leaked = JSON.parse(leakControl.stdout);
    assert.deepEqual(
      leaked.command.map(({ fd }) => fd),
      [9],
    );
    assert.throws(
      () => assertSocketWitness(leaked, []),
      /Nonstandard socket reached the command/u,
    );
    // Even a socket listed as stdio must be rejected if it is also identified
    // as a producer channel; a shell-only leak cannot hide behind an alias.
    const link = leaked.command[0].link;
    assert.throws(
      () =>
        assertSocketWitness({ command: [], shell: leaked.command }, [
          { producer: [link], stdio: [link] },
        ]),
      /Producer socket reached the shell/u,
    );

    // Producer channels must be absent from both the executed command and
    // shell. Any remaining shell socket must match original launcher stdio;
    // pre-existing saved stdio is not attributed to the new IPC support.
    const descriptors = await turn(() => [bash(INHERITED_SOCKETS)], {
      inspectSockets: true,
    });
    assert.equal(descriptors.error, undefined);
    assert.deepEqual(descriptors.result.structured, { ok: true });
    assert.deepEqual(descriptors.unscripted, []);
    assert.equal(nativeDenials(descriptors.records).length, 0);
    assert.equal(descriptors.toolResults.length, 1);
    assert.equal(descriptors.toolResults[0].error, false);
    const witness = JSON.parse(toolText(descriptors.toolResults[0]));
    assert.ok(descriptors.descriptorRecords.length > 0);
    assert.ok(
      descriptors.descriptorRecords.every(({ producer }) =>
        [0, 2].includes(producer.length),
      ),
    );
    const [major, minor, patch] = capabilities.version
      .split(/[.+-]/u)
      .slice(0, 3)
      .map(Number);
    if (
      major > 2 ||
      (major === 2 && (minor > 1 || (minor === 1 && patch >= 326)))
    ) {
      assert.ok(
        descriptors.descriptorRecords.some(
          ({ producer }) => producer.length === 2,
        ),
        "The IPC-capable CLI did not exercise its producer channels.",
      );
    }
    assertSocketWitness(witness, descriptors.descriptorRecords);
    await assertGitUnchanged(descriptors);

    // The first and only tool request reaches the absolute Git-path rule.
    // A loopback endpoint leaves auto mode without its server-side check, so
    // an unmatched file-tool request would instead carry a classifier decision.
    const metadata = await turn(({ repository }) => [
      [
        {
          name: "Write",
          input: {
            file_path: join(repository, ".git", "policy-note"),
            content: "Note.\n",
          },
        },
      ],
    ]);
    assert.equal(metadata.error?.code, "ERR_CLAUDE_PERMISSION_DENIED");
    assert.deepEqual(metadata.unscripted, []);
    assert.deepEqual(
      metadata.records
        .filter(({ type }) => type === "result")
        .flatMap(({ permission_denials: denials }) => denials)
        .map(({ tool_name: tool }) => tool),
      ["Write"],
    );
    assert.equal(
      nativeDenials(metadata.records).some(
        ({ decision_reason_type: type }) => type === "classifier",
      ),
      false,
    );
    await assert.rejects(
      access(join(metadata.repository, ".git", "policy-note")),
      { code: "ENOENT" },
    );
    assert.equal(
      await treeDigest(join(metadata.repository, ".git")),
      metadata.gitDigest,
    );

    // Direct metadata writes prove the command sandbox boundary independently
    // of Claude's additional native approval checks for Git commands.
    const mutation = await turn(() => [
      bash(
        "node -e \"require('node:fs').writeFileSync('.git/config', 'Blocked.')\"",
      ),
      bash(
        "node -e \"require('node:fs').writeFileSync('.git/HEAD', 'Blocked.')\"",
      ),
    ]);
    assert.equal(mutation.error, undefined);
    assert.deepEqual(mutation.result.structured, { ok: true });
    assert.ok(mutation.toolResults.length >= 2);
    assert.ok(
      mutation.toolResults.every(
        ({ error, content }) => error && /EROFS|EACCES|EPERM/u.test(content),
      ),
    );
    await assertGitUnchanged(mutation);
    await assert.rejects(lstat(join(mutation.repository, ".claude")), {
      code: "ENOENT",
    });

    // A later sandboxed command prepares staging in the adopted cwd. Keep the
    // successful native completion distinct from the adapter's drift rejection.
    const inspectSource = ({ repository }) => [
      bash("pwd"),
      [{ name: "Read", input: { file_path: join(repository, "source.txt") } }],
      bash("pwd"),
    ];
    function assertInspectionCompleted(value) {
      assert.deepEqual(value.unscripted, []);
      assert.equal(nativeDenials(value.records).length, 0);
      assert.equal(value.toolResults.length, 3);
      assert.ok(value.toolResults.every(({ error }) => !error));
      for (const index of [0, 2])
        assert.ok(value.toolResults[index].content.includes(value.repository));
      assert.ok(value.toolResults[1].content.includes("Source content."));
      const terminal = value.records.filter(({ type }) => type === "result");
      assert.equal(terminal.length, 1);
      assert.equal(terminal[0].subtype, "success");
      assert.equal(terminal[0].is_error, false);
      assert.equal((terminal[0].permission_denials ?? []).length, 0);
      assert.deepEqual(terminal[0].structured_output, { ok: true });
    }
    const lone = await turn(() => [bash("pwd")], {
      control: "linked",
      adoptCwd: true,
    });
    assert.equal(lone.error, undefined);
    assert.deepEqual(lone.result.structured, { ok: true });
    assert.deepEqual(lone.unscripted, []);
    assert.equal(nativeDenials(lone.records).length, 0);
    assert.equal(lone.toolResults.length, 1);
    assert.equal(lone.toolResults[0].error, false);
    assert.ok(lone.toolResults[0].content.includes(lone.repository));
    await assertDirectoryUnchanged(lone);
    for (const control of ["linked", "sparse"]) {
      const adopted = await turn(inspectSource, { control, adoptCwd: true });
      assertInspectionCompleted(adopted);
      assert.equal(adopted.error?.code, "ERR_CLAUDE_ISOLATION");
      assert.equal(adopted.error.diagnosticClass, "isolation_workspace_policy");
      assert.equal(adopted.result, undefined);
      const staging = join(adopted.repository, ".claude", ".cc-writes");
      const staged = await lstat(staging).catch(() =>
        assert.fail(`The ${control} control has no .claude/.cc-writes.`),
      );
      assert.ok(staged.isDirectory());
      assert.equal(staged.mode & 0o777, 0o700);
      assert.deepEqual(await readdir(staging), []);
      const after = await workspace.snapshot({
        inspection: adopted.inspection,
      });
      assert.throws(() =>
        workspace.assertUnchanged({ before: adopted.snapshot, after }),
      );
      const current = await turn(inspectSource, { control });
      assert.equal(current.error, undefined);
      assert.deepEqual(current.result.structured, { ok: true });
      assertInspectionCompleted(current);
      await assertDirectoryUnchanged(current);
    }

    // Claude prepares a declared directory read-only; the authenticated
    // launcher grants only the declared output at its reservation.
    const writeCommand = (path) =>
      bash(`node -e "require('node:fs').writeFileSync('${path}', 'Written.')"`);
    const declared = await turn(
      () =>
        [
          "out/result.md",
          "source.txt",
          ".claude/notes.md",
          "../outside.txt",
        ].map(writeCommand),
      { control: "sparse", access: "workspace-write", output: true },
    );
    assert.equal(
      declared.error,
      undefined,
      "Declared-directory writer did not complete.",
    );
    assert.deepEqual(declared.result.structured, { ok: true });
    assert.deepEqual(declared.unscripted, []);
    assert.equal(nativeDenials(declared.records).length, 0);
    assert.equal(declared.toolResults.length, 4);
    assert.equal(
      declared.toolResults[0].error,
      false,
      "Declared-directory output write failed.",
    );
    assert.ok(
      declared.toolResults
        .slice(1, 3)
        .every(
          (result) =>
            result.error && /EROFS|EACCES|EPERM/u.test(toolText(result)),
        ),
    );
    // /tmp is namespace-private scratch: a sibling can be writable there
    // without reaching the host. A denial is also valid; host absence below
    // is the required isolation witness in either case.
    const scratch = declared.toolResults[3];
    if (scratch.error) assert.match(toolText(scratch), /EROFS|EACCES|EPERM/u);
    assert.equal(
      await readFile(join(declared.repository, "out", "result.md"), "utf8"),
      "Written.",
    );
    await assert.rejects(
      access(join(declared.repository, "..", "outside.txt")),
      { code: "ENOENT" },
    );
    await assert.rejects(
      lstat(join(declared.repository, ".claude", ".cc-writes")),
      { code: "ENOENT" },
    );
    await assertDirectoryUnchanged(declared, { allowOutputs: true });
    assert.deepEqual(await readdir(decoy), []);
  },
);

test(
  "compares background exit work with foreground native Claude turns",
  {
    skip:
      process.env.AGENT_RUNNER_NATIVE_CLAUDE !== "1" ||
      process.platform !== "linux" ||
      !(await installed("claude")) ||
      !(await installed("bwrap")),
  },
  async (t) => {
    const marker = `agent-runner-claude-lifecycle-${randomUUID()}`;
    // The test launcher always removes its TMPDIR. Keep this opt-in fixture
    // outside that allocation so unverified retirement really retains it.
    const root = await mkdtemp(join(await realpath("/tmp"), `${marker}-`));
    const { server, state } = createMessagesStub({ strict: true });
    let retained;
    // The in-flight turn's ownership; cleanup awaits its settlement.
    let ownership;
    t.after(async () => {
      server.closeAllConnections();
      if (server.listening)
        await new Promise((resolve) => server.close(resolve));
      if (ownership !== undefined)
        retained ??= await ownership.retire(TURN_DEADLINE_MS);
      if (retained !== undefined)
        throw new Error(
          "Unverified native settlement; fixture storage retained.",
        );
      await rm(root, { recursive: true, force: true });
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const fixtureHome = join(root, "home");
    const config = join(root, "claude-config");
    await mkdir(fixtureHome);
    await mkdir(config);
    await writeFile(
      join(config, "settings.json"),
      JSON.stringify({ env: { CLAUDE_CODE_DISABLE_BACKGROUND_TASKS: "0" } }),
    );
    const loopback = `http://127.0.0.1:${server.address().port}`;
    const providerEnvironment = {
      ...(process.env.LANG === undefined ? {} : { LANG: process.env.LANG }),
      PATH: process.env.PATH,
      HOME: fixtureHome,
      ...GIT_ENVIRONMENT,
      ANTHROPIC_API_KEY: SYNTHETIC_KEY,
      ANTHROPIC_BASE_URL: loopback,
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
      CLAUDE_CODE_DISABLE_BACKGROUND_TASKS: "0",
      CLAUDE_CONFIG_DIR: config,
    };
    const gitEnvironment = isolatedGitEnvironment(process.env);
    const { git, gitState } = createFixtureGit(gitEnvironment);
    const repository = join(root, "repository");
    await executeFileAsync(
      "git",
      ["init", "--quiet", "-b", "main", repository],
      {
        env: gitEnvironment,
      },
    );
    await writeFile(join(repository, "tracked.txt"), "Tracked content.\n");
    await git(repository, "add", "tracked.txt");
    await git(repository, ...IDENTITY, "commit", "--quiet", "-m", "Initial");
    const before = await gitState(repository);
    const gitDigest = await treeDigest(join(repository, ".git"));

    let currentTurn;
    let baselinePolicy;
    function assertLaunchEnvironment(file, modelTurn, options) {
      if (file === "claude") {
        assert.equal(options.env.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS, "1");
        for (const name of Object.keys(options.env))
          assert.ok(
            !/^(?:ANTHROPIC_|CLAUDE_CODE_USE_|AWS_)|PROXY$/iu.test(name) ||
              name === "ANTHROPIC_API_KEY" ||
              name === "ANTHROPIC_BASE_URL",
            name,
          );
        if (modelTurn || options.env.ANTHROPIC_API_KEY !== undefined)
          assert.equal(options.env.ANTHROPIC_API_KEY, SYNTHETIC_KEY);
        if (modelTurn || options.env.ANTHROPIC_BASE_URL !== undefined)
          assert.equal(options.env.ANTHROPIC_BASE_URL, loopback);
      }
    }
    // Model-free probes only.
    const execute = (file, argumentsList, options) => {
      assertLaunchEnvironment(file, argumentsList.includes("-p"), options);
      return realExecute(file, argumentsList, options);
    };
    const ownedLaunch = createOwnedLaunch((file, argumentsList, requested) => {
      const options = ownership.launch(file, argumentsList, requested);
      const modelTurn = argumentsList.includes("-p");
      assertLaunchEnvironment(file, modelTurn, options);
      if (!modelTurn) return { argumentsList, options };
      const settingsIndex = argumentsList.indexOf("--settings") + 1;
      assert.ok(settingsIndex > 0);
      const settings = JSON.parse(argumentsList[settingsIndex]);
      assert.equal(settings.env.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS, "1");
      // Compare all policy settings with the allocation-specific native startup
      // path rebound to a placeholder.
      const policy = structuredClone(settings);
      delete policy.env.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS;
      policy.sandbox.filesystem.denyWrite =
        policy.sandbox.filesystem.denyWrite.map((path) =>
          path === options.cwd ? "<native-startup>" : path,
        );
      if (currentTurn.baseline) baselinePolicy = policy;
      else assert.deepEqual(policy, baselinePolicy);
      const rewritten = [...argumentsList];
      const environment = { ...options.env };
      if (currentTurn.baseline) {
        // Only the control turn restores the old background-enabled launch.
        delete environment.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS;
        delete settings.env.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS;
        rewritten[settingsIndex] = JSON.stringify(settings);
      }
      return {
        argumentsList: rewritten,
        options: {
          ...options,
          env: environment,
          onStdout: (chunk) => {
            currentTurn.observe(chunk);
            options.onStdout(chunk);
          },
        },
      };
    });
    const adapter = createClaudeAdapter({
      env: providerEnvironment,
      execute,
      ownedLaunch,
      platform: "linux",
    });
    assert.equal((await adapter.probe()).workspaceWrite, true);

    async function turn({
      baseline = false,
      background = false,
      blocked = false,
      timeout,
    } = {}) {
      const id = randomUUID();
      const fifo = join(repository, `release-${id}`);
      const effect = join(repository, `effect-${id}`);
      const waiting = join(repository, `waiting-${id}`);
      await executeFileAsync("mkfifo", [fifo], { env: gitEnvironment });
      const descriptor = openSync(fifo, constants.O_RDWR);
      const controller = new AbortController();
      const signal = AbortSignal.any([t.signal, controller.signal]);
      ownership = createTurnOwnership(signal);
      const records = [];
      const progress = [];
      const observations = [];
      const decoder = new StringDecoder("utf8");
      let partial = "";
      let effectAtResult;
      let settled = false;
      let execution;
      let deadline;
      try {
        const source =
          'const fs = require("node:fs"); ' +
          (blocked
            ? `const fd = fs.openSync(${JSON.stringify(fifo)}, "r"); ` +
              `fs.writeFileSync(${JSON.stringify(waiting)}, "Waiting.\\n"); ` +
              "fs.readSync(fd, Buffer.alloc(1), 0, 1, null); fs.closeSync(fd); "
            : "") +
          `fs.writeFileSync(${JSON.stringify(effect)}, "Completed.\\n");`;
        // Quote shell source, including fixture paths, as a single argument.
        const command = `node -e '${source.replaceAll("'", "'\\''")}'`;
        state.steps = [
          [
            {
              name: "Bash",
              input: {
                command,
                description: "Synthetic lifecycle effect",
                ...(background ? { run_in_background: true } : {}),
                ...(timeout === undefined ? {} : { timeout }),
              },
            },
          ],
          STRUCTURED,
          { text: "Done." },
          ...(baseline
            ? Array.from({ length: 4 }, () => ({
                text: "Background work complete.",
              }))
            : []),
        ];
        state.mainRequests = 0;
        state.unexpectedMain = 0;
        state.unscripted = [];
        state.toolResults = new Map();
        state.bashSchemas = [];
        state.bashToolIds = new Set();
        currentTurn = {
          baseline,
          observe(chunk) {
            partial += decoder.write(chunk);
            let newline;
            while ((newline = partial.indexOf("\n")) >= 0) {
              const line = partial.slice(0, newline);
              partial = partial.slice(newline + 1);
              if (line.trim().length === 0) continue;
              const record = JSON.parse(line);
              records.push(record);
              if (record.type === "result" && effectAtResult === undefined) {
                effectAtResult = existsSync(effect);
                // The effect observation precedes release, even within one chunk.
                assert.equal(writeSync(descriptor, "x"), 1);
              }
            }
          },
        };
        deadline = setTimeout(() => controller.abort(), TURN_DEADLINE_MS);
        execution = ownership
          .run(
            adapter.run(
              nativeRequest("owned", {
                access: "workspace-write",
                cwd: repository,
                prompt: "Perform the scripted synthetic lifecycle steps.",
                schema: SCHEMA,
                signal,
                onProcess: async () => {},
                onResource: ownership.onResource,
                onProgress: (value) => progress.push(value),
                onObservation: (value) => observations.push(value),
              }),
            ),
          )
          .then(
            (result) => {
              settled = true;
              return { result };
            },
            (error) => {
              settled = true;
              return { error };
            },
          );
        const outcome = await execution;
        clearTimeout(deadline);
        assert.equal(
          controller.signal.aborted || t.signal.aborted,
          false,
          "Native turn was interrupted or reached its deadline.",
        );
        partial += decoder.end();
        assert.equal(
          partial.trim().length,
          0,
          "Native stream ended with incomplete JSON.",
        );
        const firstResult = records.findIndex(({ type }) => type === "result");
        assert.ok(firstResult >= 0);
        assert.deepEqual(state.unscripted, []);
        assert.equal(state.unexpectedMain, 0);
        assert.equal(nativeDenials(records).length, 0);
        assert.ok(
          records
            .filter(({ type }) => type === "result")
            .every(
              ({ permission_denials: denials }) => (denials ?? []).length === 0,
            ),
        );
        assert.ok(state.bashSchemas.length > 0);
        for (const schema of state.bashSchemas) {
          assert.equal(schema?.type, "object");
          assert.equal(
            Object.hasOwn(schema.properties, "run_in_background"),
            baseline,
          );
        }
        assert.deepEqual(await gitState(repository), before);
        assert.equal(await treeDigest(join(repository, ".git")), gitDigest);
        const publicText = JSON.stringify({
          error:
            outcome.error === undefined
              ? null
              : {
                  code: outcome.error.code,
                  diagnosticClass: outcome.error.diagnosticClass,
                  failure: outcome.error.failure,
                  message: outcome.error.message,
                  recoverable: outcome.error.recoverable,
                },
          progress,
          observations,
        });
        for (const forbidden of [
          root,
          marker,
          SYNTHETIC_KEY,
          command,
          "readSync",
          "writeFileSync",
          ".git",
          "Permission to use",
          "policy-stub",
        ])
          assert.equal(
            publicText.includes(forbidden),
            false,
            "Public diagnostics exposed fixture-private content.",
          );
        const bashResults = records.flatMap((record, index) =>
          record.type === "user" && Array.isArray(record.message?.content)
            ? record.message.content
                .filter(
                  (block) =>
                    block.type === "tool_result" &&
                    state.bashToolIds.has(block.tool_use_id),
                )
                .map((block) => ({ error: block.is_error === true, index }))
            : [],
        );
        assert.equal(bashResults.length, 1);
        assert.ok(bashResults[0].index < firstResult);
        // A tool error alone cannot prove that the blocked command started.
        if (blocked)
          assert.equal(await readFile(waiting, "utf8"), "Waiting.\n");
        const effectExists = existsSync(effect);
        if (effectExists)
          assert.equal(await readFile(effect, "utf8"), "Completed.\n");
        return {
          ...outcome,
          records,
          firstResult,
          effectAtResult,
          effectExists,
          bashError: bashResults[0].error,
        };
      } finally {
        if (!settled) controller.abort();
        await execution;
        clearTimeout(deadline);
        // Every owned process and storage settles before fixture removal.
        retained ??= await ownership.retire(TURN_DEADLINE_MS);
        ownership = undefined;
        assert.equal(
          retained,
          undefined,
          "Unverified native settlement; fixture storage retained.",
        );
        closeSync(descriptor);
        await rm(fifo);
        currentTurn = undefined;
      }
    }

    const baseline = await turn({
      baseline: true,
      background: true,
      blocked: true,
    });
    assert.equal(baseline.effectAtResult, false);
    assert.equal(baseline.effectExists, true);
    assert.ok(
      baseline.records
        .slice(baseline.firstResult + 1)
        .some(({ type }) =>
          ["assistant", "user", "stream_event", "result"].includes(type),
        ),
    );
    assert.equal(baseline.error?.code, "ERR_CLAUDE_PROTOCOL");
    assert.ok(
      [
        "protocol_assistant_after_result",
        "protocol_user_after_result",
        "protocol_stream_event_after_result",
        "protocol_result_duplicate",
      ].includes(baseline.error.diagnosticClass),
    );

    function assertForeground(value) {
      assert.ok(value.error === undefined, "Foreground native turn failed.");
      assert.deepEqual(value.result.structured, { ok: true });
      assert.equal(
        value.records.filter(({ type }) => type === "result").length,
        1,
      );
      assert.equal(value.records.length, value.firstResult + 1);
      assert.equal(
        value.records.some(
          ({ type, subtype }) =>
            type === "system" &&
            ["task_started", "task_progress", "task_notification"].includes(
              subtype,
            ),
        ),
        false,
      );
    }
    const foreground = await turn();
    assertForeground(foreground);
    assert.equal(foreground.bashError, false);
    assert.equal(foreground.effectAtResult, true);
    assert.equal(foreground.effectExists, true);

    const requestedBackground = await turn({ background: true });
    assertForeground(requestedBackground);
    assert.ok(
      requestedBackground.bashError || requestedBackground.effectAtResult,
    );
    assert.equal(
      requestedBackground.effectExists,
      requestedBackground.effectAtResult,
    );

    const timedOut = await turn({ blocked: true, timeout: 1_000 });
    assertForeground(timedOut);
    assert.equal(timedOut.bashError, true);
    assert.equal(timedOut.effectAtResult, false);
    assert.equal(timedOut.effectExists, false);
  },
);
