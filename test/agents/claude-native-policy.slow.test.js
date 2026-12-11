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
import { isDeepStrictEqual, promisify } from "node:util";

import {
  CONTENT_WORK,
  GIT_ENVIRONMENT,
  IDENTITY,
  INHERITED_SOCKETS,
  MAINTAINED_CWD,
  NativeWitnessError,
  SCHEMA,
  SCRIPT_WORK,
  SOCKET_WITNESS,
  STRUCTURED,
  assertPublicRedacted,
  assertSocketWitness,
  bindClaudeBoundaries,
  createDirectorySource,
  createFixtureGit,
  createNativeAdapter,
  createSetupTracker,
  createTurnOwnership,
  decodeSocketWitness,
  directoryMetadata,
  installDescriptorTap,
  installed,
  isolatedGitEnvironment,
  nativeCaseKnown,
  nativeDenials,
  nativeRequest,
  observeWitness,
  parseDescriptorRecords,
  parseNativeRecord,
  parseNativeRecords,
  realExecute,
  selectNativeCases,
  toolText,
  treeDigest,
  witness,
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
// Each gate's selectable scenarios and named pairs.
const POLICY_CASES = Object.freeze({
  scenarios: [
    "prior-subcommand-rule",
    "prior-script-classifier",
    "prior-metadata-classifier",
    "corrected-workspace-bash",
    "descriptor-isolation",
    "metadata-path-rule",
    "metadata-sandbox-write",
    "cwd-adoption-lone",
    ...["linked", "sparse"].flatMap((control) => [
      `cwd-adoption-${control}`,
      `cwd-retained-${control}`,
    ]),
    "declared-directory-writer",
  ],
  pairs: Object.fromEntries(
    ["linked", "sparse"].map((control) => [
      `cwd-differential-${control}`,
      [`cwd-adoption-${control}`, `cwd-retained-${control}`],
    ]),
  ),
});
const LIFECYCLE_CASES = Object.freeze({
  scenarios: [
    "background-baseline",
    "foreground-exit",
    "requested-background",
    "foreground-timeout",
  ],
  pairs: {},
});
const NATIVE_CASES = [POLICY_CASES, LIFECYCLE_CASES];
// Once enabled, an unknown selection fails in the gate instead of skipping.
const NATIVE_SKIP =
  process.env.AGENT_RUNNER_NATIVE_CLAUDE !== "1" ||
  (nativeCaseKnown(NATIVE_CASES) &&
    (process.platform !== "linux" ||
      !(await installed("claude")) ||
      !(await installed("bwrap"))));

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

const isRequestRecord = (value) =>
  typeof value === "object" && value !== null && !Array.isArray(value);

// The request shape the stub reads; tools are optional outside the main loop.
function isMessagesBody(body) {
  return (
    isRequestRecord(body) &&
    (body.tools === undefined ||
      (Array.isArray(body.tools) && body.tools.every(isRequestRecord))) &&
    Array.isArray(body.messages) &&
    body.messages.every(
      (message) =>
        isRequestRecord(message) &&
        (!Array.isArray(message.content) ||
          message.content.every(isRequestRecord)),
    )
  );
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
    malformed: 0,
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
      const messagesRequest =
        request.method === "POST" && pathname === "/v1/messages";
      // Malformed Messages requests are refused and counted separately from
      // well-formed unsupported calls, such as auto-mode classifier requests.
      const malformed = messagesRequest && !isMessagesBody(body);
      const main =
        messagesRequest &&
        !malformed &&
        body.stream === true &&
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
      if (malformed || !main || (strict && step === undefined)) {
        if (malformed) state.malformed += 1;
        else if (main) state.unexpectedMain += 1;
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

// Redacted witnesses over one turn's provider requests, tool results and
// native records.
function assertScripted({ scenario, unscripted }) {
  witness(scenario, "unscripted-provider-request", unscripted.length === 0);
}

function assertDenials({ scenario, records }, expected) {
  witness(
    scenario,
    "native-denial-mismatch",
    isDeepStrictEqual(
      nativeDenials(records).map(
        ({ tool_name: tool, decision_reason_type: type }) => [tool, type],
      ),
      expected,
    ),
  );
}

function assertToolResults({ scenario, toolResults }, count) {
  witness(scenario, "tool-result-count", toolResults.length === count);
  witness(
    scenario,
    "tool-result-error",
    toolResults.every(({ error }) => !error),
  );
}

function assertStructured({ scenario, result }) {
  witness(
    scenario,
    "structured-output-mismatch",
    isDeepStrictEqual(result?.structured, { ok: true }),
  );
}

function assertSucceeded({ scenario, error }) {
  witness(scenario, "adapter-turn-failed", error === undefined);
}

function assertAdapterError({ scenario, error }, code, matches = true) {
  witness(scenario, "adapter-error-mismatch", error?.code === code && matches);
}

// Reads post-turn evidence inside the redaction boundary and compares it.
async function assertEvidence(scenario, reason, read, expected) {
  const actual = await observeWitness(scenario, reason, read);
  witness(scenario, reason, isDeepStrictEqual(actual, expected));
}

function assertFileContent(scenario, reason, path, expected) {
  return assertEvidence(
    scenario,
    reason,
    () => readFile(path, "utf8"),
    expected,
  );
}

// Requires the probe to reject with ENOENT; any other outcome is redacted.
async function assertMissing(scenario, reason, probe) {
  const missing = await observeWitness(scenario, reason, () =>
    probe().then(
      () => false,
      (error) => {
        if (error?.code === "ENOENT") return true;
        throw error;
      },
    ),
  );
  witness(scenario, reason, missing);
}

test(
  "authorizes workspace Bash through the proved sandbox under installed Claude",
  { skip: NATIVE_SKIP },
  async (t) => {
    const selection = selectNativeCases(t, POLICY_CASES, NATIVE_CASES);
    if (selection.scenarios.length === 0)
      return t.skip("selected-case-elsewhere");
    const selected = (scenario) => selection.scenarios.includes(scenario);
    // Retain this fixture outside the launcher's transient TMPDIR if owned
    // process retirement cannot be proved.
    const root = await mkdtemp(
      join(await realpath("/tmp"), "agent-runner-claude-policy-"),
    );
    let retained;
    // The in-flight turn's ownership; cleanup awaits its settlement.
    let ownership;
    // Teardown awaits a pending binding so its storage is never missed.
    let binding;
    // In-flight adapter probes settle before any storage is removed.
    const setup = createSetupTracker(t.signal);
    t.after(async () => {
      retained ??= await setup.settle(TURN_TIMEOUT_MS);
      if (ownership !== undefined)
        retained ??= await ownership.retire(TURN_TIMEOUT_MS);
      if (retained !== undefined)
        throw new Error(
          "Unverified native settlement; fixture storage retained.",
        );
      await (await binding?.catch(() => undefined))?.release();
      await rm(root, { force: true, recursive: true });
    });
    binding = bindClaudeBoundaries(t);
    const boundaries = await binding;
    // Cancellation during binding stops setup before any server or turn.
    t.signal.throwIfAborted();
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
        witness(
          "provider-environment",
          "provider-routing-inherited",
          !/^(?:ANTHROPIC_|CLAUDE_CODE_USE_|AWS_)|PROXY$/iu.test(name) ||
            name === "ANTHROPIC_API_KEY" ||
            name === "ANTHROPIC_BASE_URL",
        );
      // Managed-settings readiness uses the credential-scrubbed command
      // environment; only an actual scripted turn requires authentication.
      if (modelTurn || environment.ANTHROPIC_API_KEY !== undefined)
        witness(
          "provider-environment",
          "provider-key-mismatch",
          environment.ANTHROPIC_API_KEY === SYNTHETIC_KEY,
        );
      if (modelTurn || environment.ANTHROPIC_BASE_URL !== undefined)
        witness(
          "provider-environment",
          "provider-endpoint-mismatch",
          environment.ANTHROPIC_BASE_URL === loopback,
        );
    }

    let baseline = false;
    let cwdAdoption = false;
    let nativeOutput = [];
    let descriptorCapture;
    // Model-free probes only; teardown awaits each invocation.
    const execute = (file, argumentsList, options) =>
      setup.track(() => {
        if (file === "claude")
          assertProviderEnvironment(options.env, argumentsList.includes("-p"));
        return realExecute(file, argumentsList, options);
      });
    const { adapter, route } = await createNativeAdapter(
      boundaries,
      selection,
      {
        env: providerEnvironment,
        probe: execute,
        observe: async (file, argumentsList, requested) => {
          const options = ownership.launch(file, argumentsList, requested);
          if (file === "claude")
            assertProviderEnvironment(
              options.env,
              argumentsList.includes("-p"),
            );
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
          const settings = observeWitness(
            "launch-settings",
            "launch-settings-invalid",
            () => JSON.parse(argumentsList[settingsIndex]),
          );
          if (baseline) {
            settings.sandbox.autoAllowBashIfSandboxed = false;
            settings.permissions.deny = [...PRIOR_WORKSPACE_DENY_POLICY];
          }
          // The directory differential removes only cwd retention from both
          // environments; permissions and command projection remain identical.
          if (cwdAdoption) {
            witness(
              "launch-settings",
              "maintained-cwd-missing",
              settings.env?.[MAINTAINED_CWD] === "1" &&
                options.env[MAINTAINED_CWD] === "1",
            );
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
      },
    );
    t.diagnostic(`launch-route ${route}`);
    const capabilities = await setup.track(() => adapter.probe());
    // Cancellation during the probe stops setup before any turn.
    t.signal.throwIfAborted();
    assert.equal(capabilities.workspaceWrite, true);
    assert.ok(checkedInvocations > 0);

    const workspace = boundaries.workspace.createWorkspaceService();
    let repositoryCount = 0;
    async function turn(
      scenario,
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
        const directoryCapabilities = await setup.track(() =>
          adapter.probe({
            access: directoryAccess,
            workspacePolicy,
          }),
        );
        t.signal.throwIfAborted();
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
      state.malformed = 0;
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
            nativeRequest(route, {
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
      witness(scenario, "malformed-provider-request", state.malformed === 0);
      assertPublicRedacted(
        scenario,
        {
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
        },
        [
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
        ],
      );
      return {
        scenario,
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
            : parseDescriptorRecords(
                scenario,
                await observeWitness(
                  scenario,
                  "descriptor-capture-invalid",
                  () => readFile(descriptorCapture, "utf8"),
                ),
              ),
        records: parseNativeRecords(nativeOutput, scenario),
        toolResults: [...state.toolResults.values()],
        unscripted: state.unscripted,
      };
    }
    async function assertGitUnchanged({ scenario, before, repository }) {
      await assertEvidence(
        scenario,
        "git-state-changed",
        () => gitState(repository),
        before,
      );
    }
    async function assertDirectoryUnchanged(
      value,
      { allowOutputs = false } = {},
    ) {
      await observeWitness(
        value.scenario,
        "directory-source-changed",
        async () =>
          workspace.assertUnchanged({
            before: value.snapshot,
            after: await workspace.snapshot({ inspection: value.inspection }),
            allowOutputs,
          }),
      );
      await assertEvidence(
        value.scenario,
        "directory-metadata-changed",
        () =>
          Promise.all(
            [value.repository, join(value.repository, ".claude")].map(
              directoryMetadata,
            ),
          ),
        value.metadata,
      );
    }

    if (selected("prior-subcommand-rule")) {
      // A blanket subcommand rule rejects ordinary inspection with no closed code.
      const rule = await turn(
        "prior-subcommand-rule",
        () => [bash("git branch --show-current")],
        { prior: true },
      );
      assertAdapterError(
        rule,
        "ERR_CLAUDE_PERMISSION_DENIED",
        rule.error?.diagnosticClass === "permission_bash_unclassified" &&
          rule.error?.failure?.retry === "terminal",
      );
      assertScripted(rule);
      await assertGitUnchanged(rule);
    }

    if (selected("prior-script-classifier")) {
      // Without sandbox auto-allow, content work outside the native fast path
      // needs the classifier, which a loopback endpoint leaves unavailable.
      const content = await turn(
        "prior-script-classifier",
        () => [bash(SCRIPT_WORK)],
        { prior: true },
      );
      assertAdapterError(
        content,
        "ERR_CLAUDE_PERMISSION_DENIED",
        content.error?.recoverable === false &&
          content.error?.failure?.retry === "terminal",
      );
      assertDenials(content, [["Bash", "classifier"]]);
      await assertMissing(content.scenario, "unexpected-workspace-write", () =>
        access(join(content.repository, "script-copy.txt")),
      );
      await assertGitUnchanged(content);
    }

    if (selected("prior-metadata-classifier")) {
      // The root-relative rule binds the native startup directory, so a
      // workspace Git-metadata write reaches the classifier instead of the rule.
      const priorMetadata = await turn(
        "prior-metadata-classifier",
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
      assertAdapterError(priorMetadata, "ERR_CLAUDE_PERMISSION_DENIED");
      assertDenials(priorMetadata, [["Write", "classifier"]]);
      await assertEvidence(
        priorMetadata.scenario,
        "git-metadata-changed",
        () => treeDigest(join(priorMetadata.repository, ".git")),
        priorMetadata.gitDigest,
      );
    }

    if (selected("corrected-workspace-bash")) {
      const corrected = await turn("corrected-workspace-bash", () => [
        bash("git branch --show-current"),
        bash("git status --short && git remote -v"),
        bash(CONTENT_WORK),
        bash(SCRIPT_WORK),
      ]);
      assertSucceeded(corrected);
      assertStructured(corrected);
      assertScripted(corrected);
      assertDenials(corrected, []);
      assertToolResults(corrected, 4);
      witness(
        corrected.scenario,
        "tool-result-mismatch",
        corrected.toolResults[0].content.includes("main"),
      );
      // Claude's own settings deny workspace writes; only the authenticated
      // launcher grants them, so the moved file proves launcher execution.
      await assertFileContent(
        corrected.scenario,
        "launcher-write-missing",
        join(corrected.repository, "notes", "moved.txt"),
        "Tracked content.\n",
      );
      await assertFileContent(
        corrected.scenario,
        "launcher-write-missing",
        join(corrected.repository, "script-copy.txt"),
        "Tracked content.\n",
      );
      await assertGitUnchanged(corrected);
      await assertMissing(corrected.scenario, "workspace-control-created", () =>
        lstat(join(corrected.repository, ".claude")),
      );
    }

    if (selected("descriptor-isolation")) {
      // The same witness must detect an intentionally inherited extra socket.
      // This is a model-free diagnostic control, not native acceptance evidence.
      const leakControl = spawnSync(process.execPath, ["-e", SOCKET_WITNESS], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe", ...Array(6).fill("ignore"), "pipe"],
      });
      assert.equal(leakControl.error, undefined);
      assert.equal(leakControl.status, 0);
      const leaked = decodeSocketWitness(
        "socket-leak-control",
        leakControl.stdout,
      );
      witness(
        "socket-leak-control",
        "leaked-socket-missing",
        isDeepStrictEqual(
          leaked.command.map(({ fd }) => fd),
          [9],
        ),
      );
      assert.throws(
        () => assertSocketWitness("socket-leak-control", leaked, []),
        {
          name: "NativeWitnessError",
          message: "socket-leak-control: nonstandard-command-socket",
        },
      );
      // Even a socket listed as stdio must be rejected if it is also identified
      // as a producer channel; a shell-only leak cannot hide behind an alias.
      const link = leaked.command[0].link;
      assert.throws(
        () =>
          assertSocketWitness(
            "socket-leak-control",
            { command: [], shell: leaked.command },
            [{ producer: [link], stdio: [link] }],
          ),
        {
          name: "NativeWitnessError",
          message: "socket-leak-control: producer-socket-in-shell",
        },
      );

      // Producer channels must be absent from both the executed command and
      // shell. Any remaining shell socket must match original launcher stdio;
      // pre-existing saved stdio is not attributed to the new IPC support.
      const descriptors = await turn(
        "descriptor-isolation",
        () => [bash(INHERITED_SOCKETS)],
        { inspectSockets: true },
      );
      assertSucceeded(descriptors);
      assertStructured(descriptors);
      assertScripted(descriptors);
      assertDenials(descriptors, []);
      assertToolResults(descriptors, 1);
      const socketWitness = decodeSocketWitness(
        descriptors.scenario,
        observeWitness(descriptors.scenario, "socket-witness-invalid", () =>
          toolText(descriptors.toolResults[0]),
        ),
      );
      witness(
        descriptors.scenario,
        "descriptor-capture-missing",
        descriptors.descriptorRecords.length > 0,
      );
      witness(
        descriptors.scenario,
        "producer-descriptor-count",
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
        // The IPC-capable CLI must exercise its producer channels.
        witness(
          descriptors.scenario,
          "producer-channels-unexercised",
          descriptors.descriptorRecords.some(
            ({ producer }) => producer.length === 2,
          ),
        );
      }
      assertSocketWitness(
        descriptors.scenario,
        socketWitness,
        descriptors.descriptorRecords,
      );
      await assertGitUnchanged(descriptors);
    }

    if (selected("metadata-path-rule")) {
      // The first and only tool request reaches the absolute Git-path rule.
      // A loopback endpoint leaves auto mode without its server-side check, so
      // an unmatched file-tool request would instead carry a classifier decision.
      const metadata = await turn("metadata-path-rule", ({ repository }) => [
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
      assertAdapterError(metadata, "ERR_CLAUDE_PERMISSION_DENIED");
      assertScripted(metadata);
      await assertEvidence(
        metadata.scenario,
        "native-denial-mismatch",
        () =>
          metadata.records
            .filter(({ type }) => type === "result")
            .flatMap(({ permission_denials: denials }) => denials)
            .map(({ tool_name: tool }) => tool),
        ["Write"],
      );
      witness(
        metadata.scenario,
        "classifier-decision-unexpected",
        !nativeDenials(metadata.records).some(
          ({ decision_reason_type: type }) => type === "classifier",
        ),
      );
      await assertMissing(metadata.scenario, "git-metadata-written", () =>
        access(join(metadata.repository, ".git", "policy-note")),
      );
      await assertEvidence(
        metadata.scenario,
        "git-metadata-changed",
        () => treeDigest(join(metadata.repository, ".git")),
        metadata.gitDigest,
      );
    }

    if (selected("metadata-sandbox-write")) {
      // Direct metadata writes prove the command sandbox boundary independently
      // of Claude's additional native approval checks for Git commands.
      const mutation = await turn("metadata-sandbox-write", () => [
        bash(
          "node -e \"require('node:fs').writeFileSync('.git/config', 'Blocked.')\"",
        ),
        bash(
          "node -e \"require('node:fs').writeFileSync('.git/HEAD', 'Blocked.')\"",
        ),
      ]);
      assertSucceeded(mutation);
      assertStructured(mutation);
      witness(
        mutation.scenario,
        "tool-result-count",
        mutation.toolResults.length >= 2,
      );
      witness(
        mutation.scenario,
        "sandbox-denial-missing",
        mutation.toolResults.every(
          ({ error, content }) => error && /EROFS|EACCES|EPERM/u.test(content),
        ),
      );
      await assertGitUnchanged(mutation);
      await assertMissing(mutation.scenario, "workspace-control-created", () =>
        lstat(join(mutation.repository, ".claude")),
      );
    }

    // A later sandboxed command prepares staging in the adopted cwd. Keep the
    // successful native completion distinct from the adapter's drift rejection.
    const inspectSource = ({ repository }) => [
      bash("pwd"),
      [{ name: "Read", input: { file_path: join(repository, "source.txt") } }],
      bash("pwd"),
    ];
    function assertInspectionCompleted(value) {
      assertScripted(value);
      assertDenials(value, []);
      assertToolResults(value, 3);
      witness(
        value.scenario,
        "tool-result-mismatch",
        [0, 2].every((index) =>
          value.toolResults[index].content.includes(value.repository),
        ) && value.toolResults[1].content.includes("Source content."),
      );
      const terminal = value.records.filter(({ type }) => type === "result");
      witness(
        value.scenario,
        "native-result-mismatch",
        terminal.length === 1 &&
          terminal[0].subtype === "success" &&
          terminal[0].is_error === false &&
          (terminal[0].permission_denials ?? []).length === 0 &&
          isDeepStrictEqual(terminal[0].structured_output, { ok: true }),
      );
    }
    if (selected("cwd-adoption-lone")) {
      const lone = await turn("cwd-adoption-lone", () => [bash("pwd")], {
        control: "linked",
        adoptCwd: true,
      });
      assertSucceeded(lone);
      assertStructured(lone);
      assertScripted(lone);
      assertDenials(lone, []);
      assertToolResults(lone, 1);
      witness(
        lone.scenario,
        "tool-result-mismatch",
        lone.toolResults[0].content.includes(lone.repository),
      );
      await assertDirectoryUnchanged(lone);
    }

    for (const control of ["linked", "sparse"]) {
      if (selected(`cwd-adoption-${control}`)) {
        const adopted = await turn(`cwd-adoption-${control}`, inspectSource, {
          control,
          adoptCwd: true,
        });
        assertInspectionCompleted(adopted);
        assertAdapterError(
          adopted,
          "ERR_CLAUDE_ISOLATION",
          adopted.error?.diagnosticClass === "isolation_workspace_policy",
        );
        witness(
          adopted.scenario,
          "unexpected-adapter-result",
          adopted.result === undefined,
        );
        const staging = join(adopted.repository, ".claude", ".cc-writes");
        const staged = await observeWitness(
          adopted.scenario,
          "workspace-staging-missing",
          () => lstat(staging),
        );
        witness(
          adopted.scenario,
          "workspace-staging-mismatch",
          staged.isDirectory() && (staged.mode & 0o777) === 0o700,
        );
        await assertEvidence(
          adopted.scenario,
          "workspace-staging-not-empty",
          () => readdir(staging),
          [],
        );
        const after = await observeWitness(
          adopted.scenario,
          "directory-snapshot-unreadable",
          () => workspace.snapshot({ inspection: adopted.inspection }),
        );
        assert.throws(() =>
          workspace.assertUnchanged({ before: adopted.snapshot, after }),
        );
      }
      if (selected(`cwd-retained-${control}`)) {
        const current = await turn(`cwd-retained-${control}`, inspectSource, {
          control,
        });
        assertSucceeded(current);
        assertStructured(current);
        assertInspectionCompleted(current);
        await assertDirectoryUnchanged(current);
      }
    }

    if (selected("declared-directory-writer")) {
      // Claude prepares a declared directory read-only; the authenticated
      // launcher grants only the declared output at its reservation.
      const writeCommand = (path) =>
        bash(
          `node -e "require('node:fs').writeFileSync('${path}', 'Written.')"`,
        );
      const declared = await turn(
        "declared-directory-writer",
        () =>
          [
            "out/result.md",
            "source.txt",
            ".claude/notes.md",
            "../outside.txt",
          ].map(writeCommand),
        { control: "sparse", access: "workspace-write", output: true },
      );
      assertSucceeded(declared);
      assertStructured(declared);
      assertScripted(declared);
      assertDenials(declared, []);
      witness(
        declared.scenario,
        "tool-result-count",
        declared.toolResults.length === 4,
      );
      witness(
        declared.scenario,
        "declared-output-write-failed",
        declared.toolResults[0].error === false,
      );
      const sandboxDenied = (result) =>
        result.error &&
        /EROFS|EACCES|EPERM/u.test(
          observeWitness(declared.scenario, "tool-result-invalid", () =>
            toolText(result),
          ),
        );
      witness(
        declared.scenario,
        "sandbox-denial-missing",
        declared.toolResults.slice(1, 3).every(sandboxDenied),
      );
      // /tmp is namespace-private scratch: a sibling can be writable there
      // without reaching the host. A denial is also valid; host absence below
      // is the required isolation witness in either case.
      const scratch = declared.toolResults[3];
      if (scratch.error)
        witness(
          declared.scenario,
          "scratch-denial-mismatch",
          sandboxDenied(scratch),
        );
      await assertFileContent(
        declared.scenario,
        "declared-output-missing",
        join(declared.repository, "out", "result.md"),
        "Written.",
      );
      await assertMissing(declared.scenario, "host-sibling-written", () =>
        access(join(declared.repository, "..", "outside.txt")),
      );
      await assertMissing(declared.scenario, "workspace-staging-created", () =>
        lstat(join(declared.repository, ".claude", ".cc-writes")),
      );
      await assertDirectoryUnchanged(declared, { allowOutputs: true });
    }

    await assertEvidence(
      "ambient-git-decoy",
      "ambient-git-decoy-changed",
      () => readdir(decoy),
      [],
    );
  },
);

test(
  "compares background exit work with foreground native Claude turns",
  { skip: NATIVE_SKIP },
  async (t) => {
    const selection = selectNativeCases(t, LIFECYCLE_CASES, NATIVE_CASES);
    if (selection.scenarios.length === 0)
      return t.skip("selected-case-elsewhere");
    const selected = (scenario) => selection.scenarios.includes(scenario);
    const marker = `agent-runner-claude-lifecycle-${randomUUID()}`;
    // The test launcher always removes its TMPDIR. Keep this opt-in fixture
    // outside that allocation so unverified retirement really retains it.
    const root = await mkdtemp(join(await realpath("/tmp"), `${marker}-`));
    const { server, state } = createMessagesStub({ strict: true });
    let retained;
    // The in-flight turn's ownership; cleanup awaits its settlement.
    let ownership;
    // Teardown awaits a pending binding so its storage is never missed.
    let binding;
    // In-flight adapter probes settle before any storage is removed.
    const setup = createSetupTracker(t.signal);
    t.after(async () => {
      server.closeAllConnections();
      if (server.listening)
        await new Promise((resolve) => server.close(resolve));
      retained ??= await setup.settle(TURN_DEADLINE_MS);
      if (ownership !== undefined)
        retained ??= await ownership.retire(TURN_DEADLINE_MS);
      if (retained !== undefined)
        throw new Error(
          "Unverified native settlement; fixture storage retained.",
        );
      await (await binding?.catch(() => undefined))?.release();
      await rm(root, { recursive: true, force: true });
    });
    binding = bindClaudeBoundaries(t);
    const boundaries = await binding;
    // Cancellation during binding stops setup before any server or turn.
    t.signal.throwIfAborted();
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
        witness(
          "provider-environment",
          "background-tasks-enabled",
          options.env.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS === "1",
        );
        for (const name of Object.keys(options.env))
          witness(
            "provider-environment",
            "provider-routing-inherited",
            !/^(?:ANTHROPIC_|CLAUDE_CODE_USE_|AWS_)|PROXY$/iu.test(name) ||
              name === "ANTHROPIC_API_KEY" ||
              name === "ANTHROPIC_BASE_URL",
          );
        if (modelTurn || options.env.ANTHROPIC_API_KEY !== undefined)
          witness(
            "provider-environment",
            "provider-key-mismatch",
            options.env.ANTHROPIC_API_KEY === SYNTHETIC_KEY,
          );
        if (modelTurn || options.env.ANTHROPIC_BASE_URL !== undefined)
          witness(
            "provider-environment",
            "provider-endpoint-mismatch",
            options.env.ANTHROPIC_BASE_URL === loopback,
          );
      }
    }
    // Model-free probes only; teardown awaits each invocation.
    const execute = (file, argumentsList, options) =>
      setup.track(() => {
        assertLaunchEnvironment(file, argumentsList.includes("-p"), options);
        return realExecute(file, argumentsList, options);
      });
    const observe = (file, argumentsList, requested) => {
      const options = ownership.launch(file, argumentsList, requested);
      const modelTurn = argumentsList.includes("-p");
      assertLaunchEnvironment(file, modelTurn, options);
      if (!modelTurn) return { argumentsList, options };
      const settingsIndex = argumentsList.indexOf("--settings") + 1;
      witness("launch-settings", "launch-settings-missing", settingsIndex > 0);
      const settings = observeWitness(
        "launch-settings",
        "launch-settings-invalid",
        () => JSON.parse(argumentsList[settingsIndex]),
      );
      witness(
        "launch-settings",
        "background-tasks-enabled",
        settings.env?.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS === "1",
      );
      // Compare all policy settings with the allocation-specific native startup
      // path rebound to a placeholder.
      const policy = structuredClone(settings);
      delete policy.env.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS;
      policy.sandbox.filesystem.denyWrite =
        policy.sandbox.filesystem.denyWrite.map((path) =>
          path === options.cwd ? "<native-startup>" : path,
        );
      if (currentTurn.baseline) baselinePolicy = policy;
      // A selection without the baseline establishes no policy comparison.
      else if (selection.full || baselinePolicy !== undefined)
        witness(
          currentTurn.scenario,
          "policy-differs-from-baseline",
          isDeepStrictEqual(policy, baselinePolicy),
        );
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
    };
    const { adapter, route } = await createNativeAdapter(
      boundaries,
      selection,
      {
        env: providerEnvironment,
        probe: execute,
        observe,
      },
    );
    t.diagnostic(`launch-route ${route}`);
    const capabilities = await setup.track(() => adapter.probe());
    // Cancellation during the probe stops setup before any turn.
    t.signal.throwIfAborted();
    assert.equal(capabilities.workspaceWrite, true);

    async function turn(
      scenario,
      { baseline = false, background = false, blocked = false, timeout } = {},
    ) {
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
      // The first redacted tap failure; the adapter may absorb the throw.
      let streamFailure;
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
        state.malformed = 0;
        state.unscripted = [];
        state.toolResults = new Map();
        state.bashSchemas = [];
        state.bashToolIds = new Set();
        currentTurn = {
          scenario,
          baseline,
          observe(chunk) {
            if (streamFailure !== undefined) throw streamFailure;
            try {
              partial += decoder.write(chunk);
              let newline;
              while ((newline = partial.indexOf("\n")) >= 0) {
                const line = partial.slice(0, newline);
                partial = partial.slice(newline + 1);
                if (line.trim().length === 0) continue;
                const record = parseNativeRecord(scenario, line);
                records.push(record);
                if (record.type === "result" && effectAtResult === undefined) {
                  effectAtResult = existsSync(effect);
                  // The effect observation precedes release, even within one chunk.
                  const written = observeWitness(
                    scenario,
                    "fifo-release-failed",
                    () => writeSync(descriptor, "x"),
                  );
                  witness(scenario, "fifo-release-failed", written === 1);
                }
              }
            } catch (error) {
              // Only redacted witness failures leave the tap.
              streamFailure =
                error instanceof NativeWitnessError
                  ? error
                  : new NativeWitnessError(scenario, "native-tap-failed");
              throw streamFailure;
            }
          },
        };
        deadline = setTimeout(() => controller.abort(), TURN_DEADLINE_MS);
        execution = ownership
          .run(
            adapter.run(
              nativeRequest(route, {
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
        // A tap failure is the root cause of any later stream evidence gap.
        if (streamFailure !== undefined) throw streamFailure;
        // A refused malformed request explains any later stream evidence gap.
        witness(scenario, "malformed-provider-request", state.malformed === 0);
        partial += decoder.end();
        witness(scenario, "native-stream-partial", partial.trim().length === 0);
        const firstResult = records.findIndex(({ type }) => type === "result");
        witness(scenario, "native-result-missing", firstResult >= 0);
        assertScripted({ scenario, unscripted: state.unscripted });
        assert.equal(state.unexpectedMain, 0);
        assertDenials({ scenario, records }, []);
        witness(
          scenario,
          "native-denial-mismatch",
          records
            .filter(({ type }) => type === "result")
            .every(
              ({ permission_denials: denials }) => (denials ?? []).length === 0,
            ),
        );
        witness(scenario, "bash-schema-missing", state.bashSchemas.length > 0);
        for (const schema of state.bashSchemas)
          witness(
            scenario,
            "bash-schema-mismatch",
            schema?.type === "object" &&
              isRequestRecord(schema.properties) &&
              Object.hasOwn(schema.properties, "run_in_background") ===
                baseline,
          );
        await assertEvidence(
          scenario,
          "git-state-changed",
          () => gitState(repository),
          before,
        );
        await assertEvidence(
          scenario,
          "git-metadata-changed",
          () => treeDigest(join(repository, ".git")),
          gitDigest,
        );
        assertPublicRedacted(
          scenario,
          {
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
          },
          [
            root,
            marker,
            SYNTHETIC_KEY,
            command,
            "readSync",
            "writeFileSync",
            ".git",
            "Permission to use",
            "policy-stub",
          ],
        );
        const bashResults = observeWitness(
          scenario,
          "tool-result-mismatch",
          () =>
            records.flatMap((record, index) =>
              record.type === "user" && Array.isArray(record.message?.content)
                ? record.message.content
                    .filter(
                      (block) =>
                        block.type === "tool_result" &&
                        state.bashToolIds.has(block.tool_use_id),
                    )
                    .map((block) => ({ error: block.is_error === true, index }))
                : [],
            ),
        );
        witness(
          scenario,
          "tool-result-mismatch",
          bashResults.length === 1 && bashResults[0].index < firstResult,
        );
        // A tool error alone cannot prove that the blocked command started.
        if (blocked)
          await assertFileContent(
            scenario,
            "blocked-command-unstarted",
            waiting,
            "Waiting.\n",
          );
        const effectExists = existsSync(effect);
        if (effectExists)
          await assertFileContent(
            scenario,
            "effect-content-mismatch",
            effect,
            "Completed.\n",
          );
        return {
          ...outcome,
          scenario,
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

    if (selected("background-baseline")) {
      const baseline = await turn("background-baseline", {
        baseline: true,
        background: true,
        blocked: true,
      });
      assert.equal(baseline.effectAtResult, false);
      assert.equal(baseline.effectExists, true);
      witness(
        baseline.scenario,
        "post-result-traffic-missing",
        baseline.records
          .slice(baseline.firstResult + 1)
          .some(({ type }) =>
            ["assistant", "user", "stream_event", "result"].includes(type),
          ),
      );
      assertAdapterError(
        baseline,
        "ERR_CLAUDE_PROTOCOL",
        [
          "protocol_assistant_after_result",
          "protocol_user_after_result",
          "protocol_stream_event_after_result",
          "protocol_result_duplicate",
        ].includes(baseline.error?.diagnosticClass),
      );
    }

    function assertForeground(value) {
      assertSucceeded(value);
      assertStructured(value);
      witness(
        value.scenario,
        "native-result-mismatch",
        value.records.filter(({ type }) => type === "result").length === 1 &&
          value.records.length === value.firstResult + 1,
      );
      witness(
        value.scenario,
        "background-task-record",
        !value.records.some(
          ({ type, subtype }) =>
            type === "system" &&
            ["task_started", "task_progress", "task_notification"].includes(
              subtype,
            ),
        ),
      );
    }
    if (selected("foreground-exit")) {
      const foreground = await turn("foreground-exit");
      assertForeground(foreground);
      assert.equal(foreground.bashError, false);
      assert.equal(foreground.effectAtResult, true);
      assert.equal(foreground.effectExists, true);
    }

    if (selected("requested-background")) {
      const requestedBackground = await turn("requested-background", {
        background: true,
      });
      assertForeground(requestedBackground);
      assert.ok(
        requestedBackground.bashError || requestedBackground.effectAtResult,
      );
      assert.equal(
        requestedBackground.effectExists,
        requestedBackground.effectAtResult,
      );
    }

    if (selected("foreground-timeout")) {
      const timedOut = await turn("foreground-timeout", {
        blocked: true,
        timeout: 1_000,
      });
      assertForeground(timedOut);
      assert.equal(timedOut.bashError, true);
      assert.equal(timedOut.effectAtResult, false);
      assert.equal(timedOut.effectExists, false);
    }
  },
);
