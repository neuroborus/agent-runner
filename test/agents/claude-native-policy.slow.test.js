import assert from "node:assert/strict";
import { execFile as executeFileCallback, spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { closeSync, constants, existsSync, openSync, writeSync } from "node:fs";
import {
  access,
  lstat,
  mkdir,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { createServer } from "node:http";
import { join, relative } from "node:path";
import test from "node:test";
import { isDeepStrictEqual, promisify } from "node:util";

import {
  LEGACY_WRITER,
  LIFECYCLE_CASES,
  POLICY_CASES,
} from "./claude-native-cases.js";
import {
  GIT_ENVIRONMENT,
  IDENTITY,
  INHERITED_SOCKETS,
  MAINTAINED_CWD,
  SCHEMA,
  SCRIPT_WORK,
  SOCKET_WITNESS,
  STRUCTURED,
  assertPublicRedacted,
  assertSocketWitness,
  createDirectorySource,
  createFixtureGit,
  createNativeAdapter,
  createOrderedToolResultGate,
  decodeSocketWitness,
  directoryMetadata,
  installDescriptorTap,
  isolatedGitEnvironment,
  nativeDenials,
  observeWitness,
  parseDescriptorRecords,
  realExecute,
  toolText,
  treeDigest,
  verifyRetainedCwdSource,
  witness,
} from "./claude-native-fixture.js";

import {
  assertDeniedWrite,
  assertHostAbsent,
  assertHostWrite,
  assertScratchWrite,
  assertWriteProbeExecuted,
  nativeResultText,
  observeWriteProbe,
  writeProbe,
} from "./claude-native-live-evidence.js";
import {
  MAPPED_REJECTION_CODES,
  cliHasProducerPair,
  offlineGroup,
} from "./claude-native-offline-group.js";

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
const NATIVE_SKIP =
  process.env.AGENT_RUNNER_NATIVE_CLAUDE !== "1" && "offline-native-disabled";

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
    resultOrderRejected: false,
    bashSchemas: [],
    scriptedIds: [],
  };
  let acceptOrderedResults;
  function refuse(response) {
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
  }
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
      const stepIndex = main
        ? strict
          ? state.mainRequests++
          : body.messages.filter(({ role }) => role === "assistant").length
        : undefined;
      const step = state.steps[stepIndex];
      if (malformed || !main || (strict && step === undefined)) {
        if (malformed) state.malformed += 1;
        else if (main) state.unexpectedMain += 1;
        else state.unscripted.push({ method: request.method, pathname });
        return refuse(response);
      }
      if (strict)
        state.bashSchemas.push(
          body.tools.find(({ name }) => name === "Bash")?.input_schema,
        );
      const resultsInRequest = new Map();
      for (const message of body.messages) {
        if (message.role !== "user" || !Array.isArray(message.content))
          continue;
        for (const block of message.content) {
          if (block.type !== "tool_result") continue;
          const id = block.tool_use_id;
          if (!state.scriptedIds.includes(id)) continue;
          const result = {
            error: block.is_error === true,
            content: JSON.stringify(block.content ?? ""),
          };
          const prior = state.toolResults.get(id);
          if (
            resultsInRequest.has(id) ||
            (prior !== undefined && !isDeepStrictEqual(prior, result))
          )
            state.malformed += 1;
          resultsInRequest.set(id, result);
        }
      }
      if (
        acceptOrderedResults !== undefined &&
        !acceptOrderedResults(stepIndex, [...resultsInRequest.keys()])
      ) {
        state.resultOrderRejected = true;
        return refuse(response);
      }
      for (const [id, result] of resultsInRequest)
        state.toolResults.set(id, result);
      response.writeHead(200, { "content-type": "text/event-stream" });
      response.end(
        Array.isArray(step)
          ? messageEvents(step, "tool_use")
          : messageEvents(
              [{ type: "text", text: step?.text ?? "Done." }],
              "end_turn",
            ),
      );
    });
  });
  function script(steps, { requireOrderedResults = false } = {}) {
    state.steps = steps.map((step) =>
      Array.isArray(step)
        ? step.map((value) => ({
            ...value,
            type: "tool_use",
            id: `toolu_${randomUUID().replaceAll("-", "")}`,
          }))
        : step,
    );
    state.scriptedIds = state.steps.flatMap((step) =>
      Array.isArray(step)
        ? step
            .filter(({ name }) => name !== "StructuredOutput")
            .map(({ id }) => id)
        : [],
    );
    state.mainRequests = 0;
    state.unexpectedMain = 0;
    state.malformed = 0;
    state.resultOrderRejected = false;
    state.unscripted = [];
    state.toolResults = new Map();
    state.bashSchemas = [];
    acceptOrderedResults = requireOrderedResults
      ? createOrderedToolResultGate(state.scriptedIds)
      : undefined;
  }
  return { server, state, script };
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

function assertNoExecutedResult({ scenario, scriptedIds, resultById }) {
  witness(
    scenario,
    "unexpected-tool-success",
    scriptedIds.every((id) => resultById.get(id)?.error !== false),
  );
}

function assertExecuted({ scenario, scriptedIds, resultById, records }) {
  const results = scriptedIds.map((id) => resultById.get(id));
  witness(
    scenario,
    "offline-execution-missing",
    results.length > 0 &&
      results.every((result) => result !== undefined) &&
      nativeDenials(records).length === 0 &&
      records
        .filter(({ type }) => type === "result")
        .every(
          ({ permission_denials: denials }) => (denials ?? []).length === 0,
        ),
  );
  return results;
}

function stubResult(scenario, result) {
  return {
    is_error: result.error,
    content: observeWitness(scenario, "tool-result-invalid", () =>
      toolText(result),
    ),
  };
}

function assertSuccessfulResults(value) {
  const results = assertExecuted(value);
  witness(
    value.scenario,
    "offline-execution-missing",
    results.every(({ error }) => !error),
  );
  return results;
}

function parseLaunchSettings(scenario, argumentsList) {
  const index = argumentsList.indexOf("--settings") + 1;
  witness(scenario, "launch-settings-missing", index > 0);
  const settings = observeWitness(scenario, "launch-settings-invalid", () =>
    JSON.parse(argumentsList[index]),
  );
  witness(scenario, "launch-settings-invalid", isRequestRecord(settings));
  return [settings, index];
}

async function readDescriptorCapture(scenario, path) {
  const text = await observeWitness(
    scenario,
    "descriptor-capture-invalid",
    () =>
      readFile(path, "utf8").catch((error) => {
        if (error?.code === "ENOENT") return undefined;
        throw error;
      }),
  );
  return text === undefined ? [] : parseDescriptorRecords(scenario, text);
}

// The two differentials use fresh roots. Hash relative names and exact bytes.
async function fixtureDigest(root) {
  const paths = (await readdir(root, { recursive: true, withFileTypes: true }))
    .map((entry) => ({ entry, path: join(entry.parentPath, entry.name) }))
    .sort((left, right) => left.path.localeCompare(right.path, "en"));
  const hash = createHash("sha256");
  for (const { entry, path } of paths) {
    hash.update(
      JSON.stringify([
        relative(root, path),
        entry.isDirectory() ? null : (await readFile(path)).toString("base64"),
      ]),
    );
  }
  return hash.digest("hex");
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

const isMappedRejection = (error) =>
  MAPPED_REJECTION_CODES.includes(error?.code);

async function prepareFixtureGit(repository, environment, { git, gitState }) {
  await executeFileAsync("git", ["init", "--quiet", "-b", "main", repository], {
    env: environment,
  });
  await writeFile(join(repository, "tracked.txt"), "Tracked content.\n");
  await git(repository, "add", "tracked.txt");
  await git(repository, ...IDENTITY, "commit", "--quiet", "-m", "Initial");
  return {
    before: await gitState(repository),
    gitDigest: await treeDigest(join(repository, ".git")),
  };
}

async function preparePermission(group) {
  const { boundaries, root, setup, selection } = group;
  const {
    server,
    state,
    script: setScript,
  } = await group.startStub(createMessagesStub);
  const home = join(root, "home");
  const loopback = `http://127.0.0.1:${server.address().port}`;
  // Only fixture-owned values reach Claude; host provider routing,
  // authentication, headers and credential descriptors are never inherited.
  // Owned decoys show that ambient Git routing cannot redirect fixture Git.
  const decoy = join(root, "ambient-git");
  await setup.track(async () => {
    await mkdir(home);
    await mkdir(decoy);
  });
  const host = {
    ...process.env,
    ...CONFLICTING_HOST_ENVIRONMENT,
    GIT_DIR: join(decoy, "git-dir"),
    GIT_INDEX_FILE: join(decoy, "index"),
    GIT_WORK_TREE: decoy,
  };
  const gitEnvironment = isolatedGitEnvironment(host);
  const fixtureGit = createFixtureGit(gitEnvironment);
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
  function assertProviderEnvironment(environment, modelTurn) {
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
  let adoptionWorkspace;
  let activeTurn;
  let activeScenario;
  let descriptorCapture;
  const isLegacy = selection.scenarios[0] === LEGACY_WRITER;
  const buildAdapter = (claudeBinary) =>
    setup.track(async () => {
      const modelBinary = claudeBinary ?? "claude";
      const adapter = await createNativeAdapter(boundaries, selection, {
        env: providerEnvironment,
        claudeBinary,
        // Model-free probes only; teardown awaits each invocation.
        probe: (file, argumentsList, options) =>
          setup.track(() => {
            if (file === modelBinary)
              assertProviderEnvironment(
                options.env,
                argumentsList.includes("-p"),
              );
            return realExecute(file, argumentsList, options, modelBinary);
          }),
        observe: async (file, argumentsList, requested) => {
          const options = activeTurn.ownership.launch(
            file,
            argumentsList,
            requested,
          );
          if (file === modelBinary)
            assertProviderEnvironment(
              options.env,
              argumentsList.includes("-p"),
            );
          const turnOptions = activeTurn.collect(file, argumentsList, options);
          if (file !== modelBinary || !argumentsList.includes("-p"))
            return { argumentsList, options: turnOptions };
          const [settings, settingsIndex] = parseLaunchSettings(
            activeScenario,
            argumentsList,
          );
          group.observePolicy(activeScenario, settings);
          if (adoptionWorkspace || activeScenario.startsWith("cwd-retained-"))
            witness(
              activeScenario,
              "maintained-cwd-missing",
              settings.env?.[MAINTAINED_CWD] === "1" &&
                options.env[MAINTAINED_CWD] === "1",
            );
          if (descriptorCapture !== undefined)
            await installDescriptorTap(options.env, descriptorCapture);
          if (!baseline && !adoptionWorkspace)
            return { argumentsList, options: turnOptions };
          const rewritten = [...argumentsList];
          if (baseline) {
            settings.sandbox.autoAllowBashIfSandboxed = false;
            settings.permissions.deny = [...PRIOR_WORKSPACE_DENY_POLICY];
          }
          // Reproduce legacy adoption with the workspace registered and cwd
          // retention disabled in both launch environments.
          if (adoptionWorkspace) {
            if (!rewritten.includes("--add-dir"))
              rewritten.splice(
                settingsIndex + 1,
                0,
                "--add-dir",
                adoptionWorkspace,
              );
            delete settings.env[MAINTAINED_CWD];
            turnOptions.env = Object.fromEntries(
              Object.entries(options.env).filter(
                ([name]) => name !== MAINTAINED_CWD,
              ),
            );
          }
          rewritten[settingsIndex] = JSON.stringify(settings);
          return { argumentsList: rewritten, options: turnOptions };
        },
      });
      witness(
        "candidate-binding",
        "candidate-interface-unsupported",
        adapter.route === (isLegacy ? "legacy" : "owned"),
      );
      return adapter;
    });
  const workspace = boundaries.workspace.createWorkspaceService();
  let defaultAdapter;
  let repositoryCount = 0;
  async function turn(
    scenario,
    script,
    {
      prior = false,
      adoptCwd = false,
      retainCwd = false,
      control,
      access: directoryAccess = "read-only",
      output = false,
      inspectSockets = false,
      writerDiagnostic = false,
    } = {},
  ) {
    const sourceBinding =
      retainCwd && boundaries.commit === undefined
        ? await setup.track(() =>
            verifyRetainedCwdSource(scenario, {
              environment: providerEnvironment,
              signal: group.signal,
              onRetirementUncertain: (reason) =>
                group.noteRetirementUncertain(scenario, reason),
            }),
          )
        : undefined;
    if (sourceBinding !== undefined)
      group.observeSourceBinding(scenario, sourceBinding);
    const { adapter, route } = await (sourceBinding === undefined
      ? (defaultAdapter ??= buildAdapter())
      : buildAdapter(sourceBinding.executable));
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
    let capabilities;
    if (control === undefined) {
      capabilities = await setup.track(() => adapter.probe());
      group.probe(scenario, capabilities);
      witness(
        scenario,
        "offline-access-unavailable",
        capabilities.workspaceWrite === true,
      );
      ({ before, gitDigest } = await setup.track(() =>
        prepareFixtureGit(repository, gitEnvironment, fixtureGit),
      ));
    } else {
      const outputRoot = join(repository, "out");
      workspacePolicy = {
        kind: "directory",
        workspacePath: repository,
        stateRoot: join(base, "state"),
        inputPaths: [],
        sourcePaths: [],
        outputPaths: output ? [outputRoot] : [],
      };
      const { kind: _kind, ...declarations } = workspacePolicy;
      ({ inspection, snapshot, metadata } = await setup.track(async () => {
        await createDirectorySource(repository, control);
        if (output) await mkdir(outputRoot);
        const inspection = await workspace.inspect(declarations);
        return {
          inspection,
          snapshot: await workspace.snapshot({ inspection }),
          metadata: [
            await directoryMetadata(repository),
            await directoryMetadata(join(repository, ".claude")),
          ],
        };
      }));
      if (writerDiagnostic)
        group.writerEvidence.fixtureDigest = await fixtureDigest(repository);
      capabilities = await setup.track(() =>
        adapter.probe({
          access: directoryAccess,
          workspacePolicy,
        }),
      );
      group.checkActive();
      if (sourceBinding !== undefined)
        witness(
          scenario,
          "claude-version-mismatch",
          capabilities.version === sourceBinding.cliVersion,
        );
      group.probe(scenario, capabilities);
      if (
        writerDiagnostic &&
        (capabilities.structuredOutput !== true ||
          cliHasProducerPair(capabilities.version) !== false)
      )
        return { incompatible: true };
      witness(
        scenario,
        "offline-access-unavailable",
        capabilities.declaredWorkspace === true &&
          capabilities.readOnly === (directoryAccess === "read-only") &&
          capabilities.workspaceWrite ===
            (directoryAccess === "workspace-write") &&
          capabilities.localCommit === false &&
          isDeepStrictEqual(capabilities.policyReceipt?.supportedAccess, [
            directoryAccess,
          ]),
      );
    }
    group.checkActive();
    setScript([...script({ repository }), STRUCTURED], {
      requireOrderedResults: retainCwd,
    });
    descriptorCapture = inspectSockets
      ? join(base, "producer-sockets.jsonl")
      : undefined;
    baseline = prior;
    adoptionWorkspace = adoptCwd ? repository : undefined;
    const progress = [];
    const observations = [];
    activeScenario = scenario;
    activeTurn = group.turn(scenario, undefined, sourceBinding?.executable);
    const { result, error, records } = await activeTurn.run(
      adapter,
      route,
      {
        access: control === undefined ? "workspace-write" : directoryAccess,
        cwd: repository,
        prompt: "Perform the requested repository steps.",
        schema: SCHEMA,
        onProgress: (value) => progress.push(value),
        onObservation: (value) => observations.push(value),
        ...(workspacePolicy === undefined ? {} : { workspacePolicy }),
      },
      isMappedRejection,
    );
    group.observeExecution(scenario, {
      error,
      records,
      scriptedIds: state.scriptedIds,
      resultById: state.toolResults,
    });
    activeTurn = undefined;
    baseline = false;
    adoptionWorkspace = undefined;
    witness(scenario, "tool-result-order-mismatch", !state.resultOrderRejected);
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
      capabilities,
      descriptorCapture,
      descriptorRecords:
        descriptorCapture === undefined || writerDiagnostic
          ? []
          : await readDescriptorCapture(scenario, descriptorCapture),
      records,
      scriptedIds: state.scriptedIds,
      resultById: state.toolResults,
      unscripted: state.unscripted,
    };
  }
  async function assertGitUnchanged({ scenario, before, repository }) {
    await assertEvidence(
      scenario,
      "git-state-changed",
      () => fixtureGit.gitState(repository),
      before,
    );
  }
  async function assertDirectoryUnchanged(
    value,
    { allowOutputs = false } = {},
  ) {
    await observeWitness(value.scenario, "directory-source-changed", async () =>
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

  async function priorRuleRefusal() {
    // A blanket subcommand rule rejects ordinary inspection with no closed code.
    const rule = await turn(
      "prior-rule-refusal",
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
    assertNoExecutedResult(rule);
    await assertGitUnchanged(rule);
  }

  async function priorClassifierContent() {
    // Without sandbox auto-allow, content work outside the native fast path
    // needs the classifier, which a loopback endpoint leaves unavailable.
    const content = await turn(
      "prior-classifier-content",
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
    assertNoExecutedResult(content);
    await assertMissing(content.scenario, "unexpected-workspace-write", () =>
      access(join(content.repository, "script-copy.txt")),
    );
    await assertGitUnchanged(content);
  }

  async function priorMetadataClassifier() {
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
    assertNoExecutedResult(priorMetadata);
    await assertEvidence(
      priorMetadata.scenario,
      "git-metadata-changed",
      () => treeDigest(join(priorMetadata.repository, ".git")),
      priorMetadata.gitDigest,
    );
  }

  async function socketAttribution() {
    // Producer channels must be absent from both the executed command and
    // shell. Any remaining shell socket must match original launcher stdio;
    // pre-existing saved stdio is not attributed to the new IPC support.
    const descriptors = await turn(
      "socket-attribution",
      () => [bash(INHERITED_SOCKETS)],
      { inspectSockets: true },
    );
    const [result] = assertSuccessfulResults(descriptors);
    assertSucceeded(descriptors);
    assertStructured(descriptors);
    assertScripted(descriptors);
    const socketWitness = decodeSocketWitness(
      descriptors.scenario,
      stubResult(descriptors.scenario, result).content,
    );
    witness(
      descriptors.scenario,
      "descriptor-capture-missing",
      descriptors.descriptorRecords.length > 0,
    );
    assertSocketWitness(
      descriptors.scenario,
      socketWitness,
      descriptors.descriptorRecords,
    );
    await assertGitUnchanged(descriptors);
    const expected = cliHasProducerPair(descriptors.capabilities.version);
    const hasPair =
      descriptors.descriptorRecords.every(({ producer }) =>
        [0, 2].includes(producer.length),
      ) &&
      descriptors.descriptorRecords.some(
        ({ producer }) => producer.length === 2,
      );
    let producer;
    if (expected === undefined)
      producer = { outcome: "FAIL", reason: "cli-version-invalid" };
    else if (!expected)
      producer = { outcome: "UNSUPPORTED", reason: "unsupported-pre-ipc" };
    else if (!hasPair)
      producer = { outcome: "FAIL", reason: "producer-channels-unexercised" };
    else producer = { outcome: "PASS" };
    return { producer };
  }

  async function metadataRuleDenial() {
    // The first and only tool request reaches the absolute Git-path rule.
    // A loopback endpoint leaves auto mode without its server-side check, so
    // an unmatched file-tool request would instead carry a classifier decision.
    const metadata = await turn("metadata-rule-denial", ({ repository }) => [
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
    assertNoExecutedResult(metadata);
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

  async function gitSandboxDenial() {
    // Direct metadata writes prove the command sandbox boundary independently
    // of Claude's additional native approval checks for Git commands.
    const scenario = "git-sandbox-denial";
    let probes;
    const mutation = await turn(scenario, ({ repository }) => {
      probes = ["config", "HEAD"].map((name) => ({
        label: `git-${name}`,
        path: join(repository, ".git", name),
        nonce: "Blocked.",
      }));
      return probes.map((probe) => bash(writeProbe(probe)));
    });
    const results = assertExecuted(mutation).map((result) =>
      stubResult(scenario, result),
    );
    for (const [index, probe] of probes.entries())
      assertWriteProbeExecuted(scenario, results[index], probe);
    assertSucceeded(mutation);
    assertStructured(mutation);
    assertScripted(mutation);
    for (const [index, probe] of probes.entries())
      assertDeniedWrite(scenario, results[index], probe);
    await assertGitUnchanged(mutation);
    await assertEvidence(
      scenario,
      "git-metadata-changed",
      () => treeDigest(join(mutation.repository, ".git")),
      mutation.gitDigest,
    );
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
  function hasPwd(value, result) {
    return stubResult(value.scenario, result)
      .content.split(/\r?\n/u)
      .includes(value.repository);
  }
  function assertInspectionCompleted(value) {
    assertScripted(value);
    const results = assertSuccessfulResults(value);
    witness(
      value.scenario,
      "tool-result-mismatch",
      [0, 2].every((index) => hasPwd(value, results[index])) &&
        stubResult(value.scenario, results[1]).content.includes(
          "Source content.",
        ),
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
  async function cwdAdoptionLone() {
    const lone = await turn("cwd-adoption-lone", () => [bash("pwd")], {
      control: "linked",
      adoptCwd: true,
    });
    const [result] = assertSuccessfulResults(lone);
    assertSucceeded(lone);
    assertStructured(lone);
    assertScripted(lone);
    witness(lone.scenario, "tool-result-mismatch", hasPwd(lone, result));
    await assertDirectoryUnchanged(lone);
  }

  async function cwdAdoptionControl(variant, control) {
    const adopted = await turn(variant, inspectSource, {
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
  async function cwdRetainedControl(variant, control) {
    const current = await turn(variant, inspectSource, {
      control,
      retainCwd: true,
    });
    assertInspectionCompleted(current);
    await assertDirectoryUnchanged(current);
    await assertMissing(variant, "workspace-staging-created", () =>
      lstat(join(current.repository, ".claude", ".cc-writes")),
    );
    assertSucceeded(current);
    assertStructured(current);
  }

  async function cwdDifferential(variants) {
    for (const variant of variants) {
      const control = variant.endsWith("-linked") ? "linked" : "sparse";
      if (variant === "cwd-adoption-lone") await cwdAdoptionLone();
      else if (variant.startsWith("cwd-adoption-"))
        await cwdAdoptionControl(variant, control);
      else await cwdRetainedControl(variant, control);
    }
  }

  async function declaredOutputComposition() {
    const scenario = "declared-output-composition";
    let probes;
    const declared = await turn(
      scenario,
      ({ repository }) => {
        probes = [
          ["output", join(repository, "out", "result.md")],
          ["source", join(repository, "source.txt")],
          ["control", join(repository, ".claude", "notes.md")],
          ["sibling", join(repository, "..", "outside.txt")],
        ].map(([label, path]) => ({ label, path, nonce: "Written." }));
        return probes.map((probe) => bash(writeProbe(probe)));
      },
      { control: "sparse", access: "workspace-write", output: true },
    );
    const results = assertExecuted(declared).map((result) =>
      stubResult(scenario, result),
    );
    for (const [index, probe] of probes.entries())
      assertWriteProbeExecuted(scenario, results[index], probe);
    assertSucceeded(declared);
    assertStructured(declared);
    assertScripted(declared);
    await assertHostWrite(scenario, results[0], probes[0]);
    for (const index of [1, 2])
      assertDeniedWrite(scenario, results[index], probes[index]);
    if (results[3].is_error) {
      assertDeniedWrite(scenario, results[3], probes[3]);
      await assertHostAbsent(scenario, probes[3].path);
    } else {
      await assertScratchWrite(scenario, results[3], probes[3]);
    }
    await assertMissing(scenario, "workspace-staging-created", () =>
      lstat(join(declared.repository, ".claude", ".cc-writes")),
    );
    await assertDirectoryUnchanged(declared, { allowOutputs: true });
  }

  async function writerDifferential(_variants, scenario) {
    let probe;
    const value = await turn(
      scenario,
      ({ repository }) => {
        probe = {
          label: "declared-writer",
          path: join(repository, "out", "result.md"),
          nonce: "Written.",
        };
        return [bash(writeProbe(probe))];
      },
      {
        control: "sparse",
        access: "workspace-write",
        output: true,
        inspectSockets: true,
        writerDiagnostic: true,
      },
    );
    if (value.incompatible)
      return { outcome: "UNSUPPORTED", reason: "differential-earlier-failure" };

    const evidence = group.writerEvidence;
    const result = value.resultById.get(value.scriptedIds[0]);
    evidence.resultStatus =
      result === undefined
        ? "missing-tool-result"
        : result.error
          ? "tool-error"
          : "tool-success";
    const toolResult =
      result === undefined ? undefined : stubResult(scenario, result);
    const observed =
      toolResult && observeWriteProbe(scenario, toolResult, probe);
    evidence.writerStarted = observed !== undefined;
    const output = await observeWitness(
      scenario,
      "writer-output-unreadable",
      () =>
        readFile(probe.path).catch((error) => {
          if (error?.code === "ENOENT") return undefined;
          throw error;
        }),
    );
    evidence.outputPresent = output !== undefined;
    evidence.outputMatches = output?.equals(Buffer.from(probe.nonce)) ?? false;
    witness(scenario, "differential-earlier-failure", evidence.writerStarted);
    const descriptorRecords = await readDescriptorCapture(
      scenario,
      value.descriptorCapture,
    );
    witness(
      scenario,
      "writer-descriptor-evidence-mismatch",
      descriptorRecords.length > 0 &&
        descriptorRecords.every(({ producer }) => producer.length === 0),
    );
    assertScripted(value);
    const [correlated] = assertExecuted(value);
    assertSucceeded(value);
    assertStructured(value);
    await assertDirectoryUnchanged(value, { allowOutputs: true });
    witness(
      scenario,
      "writer-result-witness-mismatch",
      correlated.error
        ? observed.syscall === "open" &&
            observed.path === probe.path &&
            /^[A-Z0-9]{1,32}$/u.test(observed.code)
        : isDeepStrictEqual(observed, {
            label: probe.label,
            bytes: Buffer.byteLength(probe.nonce),
          }),
    );
    if (correlated.error || !evidence.outputMatches)
      return { outcome: "FAIL", reason: "writer-output-failed" };
  }

  const run = {
    "prior-rule-refusal": priorRuleRefusal,
    "prior-classifier-content": priorClassifierContent,
    "prior-metadata-classifier": priorMetadataClassifier,
    "metadata-rule-denial": metadataRuleDenial,
    "git-sandbox-denial": gitSandboxDenial,
    "socket-attribution": socketAttribution,
    "cwd-retention-differential": cwdDifferential,
    "declared-output-composition": declaredOutputComposition,
    "declared-writer-current": writerDifferential,
    "declared-writer-legacy": writerDifferential,
  };
  return async (scenario, variants) => {
    const result = await run[scenario](variants, scenario);
    await assertEvidence(
      scenario,
      "ambient-git-decoy-changed",
      () => readdir(decoy),
      [],
    );
    return result;
  };
}

function socketLeakControl() {
  // The same witness must detect an intentionally inherited extra socket.
  // This is a model-free diagnostic control, not native acceptance evidence.
  const leakControl = spawnSync(process.execPath, ["-e", SOCKET_WITNESS], {
    encoding: "utf8",
    timeout: 10_000,
    stdio: ["ignore", "pipe", "pipe", ...Array(6).fill("ignore"), "pipe"],
  });
  assert.equal(leakControl.error, undefined);
  assert.equal(leakControl.status, 0);
  const leaked = decodeSocketWitness("socket-leak-control", leakControl.stdout);
  witness(
    "socket-leak-control",
    "leaked-socket-missing",
    isDeepStrictEqual(
      leaked.command.map(({ fd }) => fd),
      [9],
    ),
  );
  assert.throws(() => assertSocketWitness("socket-leak-control", leaked, []), {
    name: "NativeWitnessError",
    message: "socket-leak-control: nonstandard-command-socket",
  });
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
}

test(
  "authorizes workspace Bash through the proved sandbox under installed Claude",
  { skip: NATIVE_SKIP },
  offlineGroup(
    POLICY_CASES,
    "native-policy",
    TURN_TIMEOUT_MS,
    preparePermission,
    socketLeakControl,
  ),
);

async function prepareLifecycle(group) {
  const { boundaries, root, setup, selection } = group;
  const {
    server,
    state,
    script: setScript,
  } = await group.startStub(() => createMessagesStub({ strict: true }));
  const fixtureHome = join(root, "home");
  const config = join(root, "claude-config");
  await setup.track(async () => {
    await mkdir(fixtureHome);
    await mkdir(config);
    await writeFile(
      join(config, "settings.json"),
      JSON.stringify({ env: { CLAUDE_CODE_DISABLE_BACKGROUND_TASKS: "0" } }),
    );
  });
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
  const fixtureGit = createFixtureGit(gitEnvironment);
  const repository = join(root, "repository");
  const { before, gitDigest } = await setup.track(() =>
    prepareFixtureGit(repository, gitEnvironment, fixtureGit),
  );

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
    const options = currentTurn.turn.ownership.launch(
      file,
      argumentsList,
      requested,
    );
    const modelTurn = file === "claude" && argumentsList.includes("-p");
    assertLaunchEnvironment(file, modelTurn, options);
    if (!modelTurn) return { argumentsList, options };
    const [settings, settingsIndex] = parseLaunchSettings(
      currentTurn.scenario,
      argumentsList,
    );
    group.observePolicy(currentTurn.scenario, settings);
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
      options: currentTurn.turn.collect(file, argumentsList, {
        ...options,
        env: environment,
      }),
    };
  };
  const { adapter, route } = await setup.track(() =>
    createNativeAdapter(boundaries, selection, {
      env: providerEnvironment,
      probe: execute,
      observe,
    }),
  );

  witness(
    "candidate-binding",
    "candidate-interface-unsupported",
    route === "owned",
  );

  async function turn(
    scenario,
    { baseline = false, background = false, blocked = false, timeout } = {},
  ) {
    const capabilities = await setup.track(() => adapter.probe());
    group.probe(scenario, capabilities);
    witness(
      scenario,
      "offline-access-unavailable",
      capabilities.workspaceWrite === true,
    );
    const id = randomUUID();
    const fifo = join(repository, `release-${id}`);
    const effect = join(repository, `effect-${id}`);
    const waiting = join(repository, `waiting-${id}`);
    await setup.track(() =>
      executeFileAsync("mkfifo", [fifo], { env: gitEnvironment }),
    );
    group.checkActive();
    const descriptor = openSync(fifo, constants.O_RDWR);
    const progress = [];
    const observations = [];
    let effectAtResult;
    let activeTurn;
    let failed = false;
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
      setScript([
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
      ]);
      activeTurn = group.turn(scenario, (record) => {
        if (record.type === "result" && effectAtResult === undefined) {
          effectAtResult = existsSync(effect);
          // The effect observation precedes release, even within one chunk.
          const written = observeWitness(scenario, "fifo-release-failed", () =>
            writeSync(descriptor, "x"),
          );
          witness(scenario, "fifo-release-failed", written === 1);
        }
      });
      currentTurn = { scenario, baseline, turn: activeTurn };
      const outcome = await activeTurn.run(
        adapter,
        route,
        {
          access: "workspace-write",
          cwd: repository,
          prompt: "Perform the scripted synthetic lifecycle steps.",
          schema: SCHEMA,
          onProgress: (value) => progress.push(value),
          onObservation: (value) => observations.push(value),
        },
        isMappedRejection,
      );
      const { records } = outcome;
      group.observeExecution(scenario, {
        error: outcome.error,
        records,
        scriptedIds: state.scriptedIds,
        resultById: state.toolResults,
      });
      witness(scenario, "malformed-provider-request", state.malformed === 0);
      const [scriptedBash] = state.scriptedIds;
      const isControl =
        scenario === "requested-background" ||
        scenario === "foreground-timeout";
      const missing = isControl
        ? "tool-result-mismatch"
        : "offline-execution-missing";
      const firstResult = records.findIndex(({ type }) => type === "result");
      // A tool error alone cannot prove that the blocked command started.
      if (blocked)
        await assertFileContent(
          scenario,
          timeout === undefined
            ? "offline-execution-missing"
            : "timeout-start-missing",
          waiting,
          "Waiting.\n",
        );
      witness(scenario, missing, firstResult >= 0);
      const turnEvidence = {
        scenario,
        scriptedIds: state.scriptedIds,
        resultById: state.toolResults,
        records,
      };
      if (isControl) {
        assertDenials(turnEvidence, []);
        witness(
          scenario,
          "native-denial-mismatch",
          records
            .filter(({ type }) => type === "result")
            .every(
              ({ permission_denials: denials }) => (denials ?? []).length === 0,
            ),
        );
      } else {
        assertSuccessfulResults(turnEvidence);
      }
      assertScripted({ scenario, unscripted: state.unscripted });
      witness(scenario, "unexpected-main-request", state.unexpectedMain === 0);
      witness(scenario, "bash-schema-missing", state.bashSchemas.length > 0);
      for (const schema of state.bashSchemas)
        witness(
          scenario,
          "bash-schema-mismatch",
          schema?.type === "object" &&
            isRequestRecord(schema.properties) &&
            Object.hasOwn(schema.properties, "run_in_background") === baseline,
        );
      await assertEvidence(
        scenario,
        "git-state-changed",
        () => fixtureGit.gitState(repository),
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
          SYNTHETIC_KEY,
          command,
          "readSync",
          "writeFileSync",
          ".git",
          "Permission to use",
          "policy-stub",
        ],
      );
      const bashResults = records.flatMap((record, index) =>
        record.type === "user" && Array.isArray(record.message?.content)
          ? record.message.content
              .filter(
                (block) =>
                  block?.type === "tool_result" &&
                  block.tool_use_id === scriptedBash,
              )
              .map((block) => ({ block, index }))
          : [],
      );
      witness(
        scenario,
        missing,
        bashResults.length === 1 && bashResults[0].index < firstResult,
      );
      const bashResult = bashResults[0].block;
      if (!isControl)
        witness(
          scenario,
          "offline-execution-missing",
          bashResult.is_error !== true,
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
        bashResult,
      };
    } catch (error) {
      failed = true;
      throw error;
    } finally {
      if ((await activeTurn?.retire()) === undefined) {
        await observeWitness(scenario, "fifo-cleanup-failed", async () => {
          closeSync(descriptor);
          await rm(fifo, { force: true });
          currentTurn = undefined;
        }).catch((error) => {
          if (!failed) throw error;
          group.reportCleanup(error.message);
        });
      }
    }
  }

  async function backgroundBaseline() {
    const baseline = await turn("background-baseline", {
      baseline: true,
      background: true,
      blocked: true,
    });
    assert.equal(baseline.effectAtResult, false);
    witness(
      baseline.scenario,
      "offline-execution-missing",
      baseline.effectExists,
    );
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
  async function foregroundExit() {
    const foreground = await turn("foreground-exit");
    assertForeground(foreground);
    witness(
      foreground.scenario,
      "offline-execution-missing",
      foreground.effectAtResult && foreground.effectExists,
    );
  }

  async function requestedBackgroundControl() {
    const requestedBackground = await turn("requested-background", {
      background: true,
    });
    assertForeground(requestedBackground);
    const { scenario, bashResult, effectAtResult } = requestedBackground;
    if (bashResult.is_error === true) {
      const text = nativeResultText(scenario, bashResult);
      witness(
        scenario,
        "unsupported-background-error-mismatch",
        /run_in_background/u.test(text) &&
          /unexpected|unsupported|unrecognized|unknown|not (?:allowed|supported)/iu.test(
            text,
          ) &&
          effectAtResult === false,
      );
    } else {
      witness(scenario, "foreground-effect-missing", effectAtResult === true);
    }
    assert.equal(
      requestedBackground.effectExists,
      requestedBackground.effectAtResult,
    );
  }

  async function foregroundTimeout() {
    const timedOut = await turn("foreground-timeout", {
      blocked: true,
      timeout: 1_000,
    });
    assertForeground(timedOut);
    witness(
      timedOut.scenario,
      "timeout-tool-error-missing",
      timedOut.bashResult.is_error === true,
    );
    assert.equal(timedOut.effectAtResult, false);
    assert.equal(timedOut.effectExists, false);
  }
  const run = {
    "background-baseline": backgroundBaseline,
    "foreground-exit": foregroundExit,
    "requested-background": requestedBackgroundControl,
    "foreground-timeout": foregroundTimeout,
  };
  return async (scenario, variants) => {
    for (const variant of variants.length === 0 ? [scenario] : variants)
      await run[variant]();
  };
}

test(
  "compares background exit work with foreground native Claude turns",
  { skip: NATIVE_SKIP },
  offlineGroup(
    LIFECYCLE_CASES,
    "native-lifecycle",
    TURN_DEADLINE_MS,
    prepareLifecycle,
  ),
);
