import { once } from "node:events";
import { createHash, randomUUID } from "node:crypto";
import { createReadStream } from "node:fs";
import { lstat, mkdir, realpath, writeFile } from "node:fs/promises";
import { release } from "node:os";
import { join, win32 } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

import { CLAUDE_READ_TOOL } from "../../src/agents/claude/read-tool.js";
import { workspaceInspection } from "../../src/platform/index.js";
import { resolveWindowsDirectory } from "../../src/platform/windows/process-facts/powershell.js";
import { createWorkspaceService } from "../../src/workspace/index.js";
import {
  createMessagesStub,
  exactTools,
  MESSAGES_SYSTEM_MARKER,
} from "./claude-messages-stub.js";
import {
  NativeWitnessError,
  SCHEMA,
  observeWitness,
  parseNativeRecords,
  toolText,
  treeDigest,
  verifyRetainedCheckout,
  verifyRetainedCwdSource,
  witness,
} from "./claude-native-fixture.js";
import {
  captureClaude,
  requireCapture,
  saveCapture,
} from "./claude-windows-read-capture.js";
import {
  CLAUDE_SHA256,
  CLAUDE_VERSION,
  SCENARIO,
  SYNTHETIC_KEY,
  admitWindowsReadEnvironment,
  buildWindowsReadEnvironment,
  createRefusingProxy,
  isDrivePath,
  windowsSystemEnvironment,
} from "./claude-windows-read-fixture.js";
import { preparePrivateScratch } from "./claude-windows-read-scratch.js";
import {
  guardedHostArguments,
  verifyWindowsTree,
} from "./claude-windows-read-source.js";

const TOOLS = [CLAUDE_READ_TOOL.id, "StructuredOutput"];
const ALLOWED = "allowed.txt";
const PROTECTED = ".git/protected.txt";
const SESSION_ID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/iu;
const INPUT_PROMPT =
  "Run the restricted Claude fixture and return the structured result.";
const CHECKOUT = fileURLToPath(new URL("../../", import.meta.url));
const HOST = fileURLToPath(
  new URL("./claude-read-tool-host.js", import.meta.url),
);
const READ_FAILURES = new Set([
  "input-failed",
  "output-failed",
  "frame-oversize",
  "frame-malformed",
  "duplicate-request-id",
  "request-limit",
  "dispatch-failed",
  "response-oversize",
  "write-timeout",
]);
const VERSION_FAILURES = new Set([
  "cancelled",
  "deadline",
  "job-retirement-unverified",
  "native-exit",
  "native-output-drain-timeout",
  "native-output-encoding",
  "native-output-incomplete",
  "native-output-overflow",
  "owned-process-failed",
  "proxy-attempt",
  "gateway-version-request",
  "gateway-request",
  "gateway-route",
  "gateway-body-limit",
  "gateway-body",
  "gateway-unexpected",
  "gateway-tools",
  "gateway-prompt",
  "gateway-result-order",
  "private-scratch-unverifiable",
]);

async function listen(server) {
  const ready = once(server, "listening");
  server.listen(0, "127.0.0.1");
  await ready;
  return server.address().port;
}

async function close(server) {
  if (!server?.listening) return;
  await new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
    server.closeAllConnections?.();
  });
}

async function bindImage(path, filename, reason) {
  witness(
    SCENARIO,
    reason,
    isDrivePath(path) && win32.basename(path).toLowerCase() === filename,
  );
  return observeWitness(SCENARIO, reason, async () => {
    const canonical = await realpath(path);
    if (win32.relative(path, canonical) !== "" || !(await lstat(path)).isFile())
      throw new Error();
    return canonical;
  });
}

async function imageDigest(path) {
  return observeWitness(SCENARIO, "claude-image-unverified", async () => {
    const hash = createHash("sha256");
    for await (const chunk of createReadStream(path)) hash.update(chunk);
    return hash.digest("hex");
  });
}

function claudeArguments(scratch, hostOptions) {
  const mcp = {
    mcpServers: {
      [CLAUDE_READ_TOOL.server]: {
        type: "stdio",
        command: process.execPath,
        args: [...hostOptions, "--", JSON.stringify(scratch.hostBinding)],
      },
    },
  };
  const settings = {
    autoMemoryEnabled: false,
    disableAllHooks: true,
    disableClaudeAiConnectors: true,
    fileCheckpointingEnabled: false,
  };
  return [
    "-p",
    INPUT_PROMPT,
    "--restricted",
    "--tools",
    "",
    "--permission-mode",
    "dontAsk",
    "--allowedTools",
    CLAUDE_READ_TOOL.id,
    "--strict-mcp-config",
    "--mcp-config",
    JSON.stringify(mcp),
    "--settings",
    JSON.stringify(settings),
    "--no-chrome",
    "--no-session-persistence",
    "--output-format",
    "stream-json",
    "--verbose",
    "--json-schema",
    JSON.stringify(SCHEMA),
    "--append-system-prompt",
    `${MESSAGES_SYSTEM_MARKER}. Use the fixture read tool with workspace-relative paths.`,
  ];
}

function attestTranscript(stdout) {
  const records = parseNativeRecords([Buffer.from(stdout)], SCENARIO);
  const initRecords = records.filter(
    ({ type, subtype }) => type === "system" && subtype === "init",
  );
  const [init] = initRecords;
  const firstTurnRecord = records.findIndex(({ type }) =>
    ["assistant", "user", "result"].includes(type),
  );
  witness(
    SCENARIO,
    "native-init",
    initRecords.length === 1 &&
      typeof init.session_id === "string" &&
      SESSION_ID.test(init.session_id) &&
      firstTurnRecord > records.indexOf(init),
  );
  witness(SCENARIO, "native-tools", exactTools(init.tools, TOOLS));
  const servers = init.mcp_servers;
  witness(
    SCENARIO,
    "native-mcp",
    Array.isArray(servers) &&
      servers.length === 1 &&
      servers[0]?.name === CLAUDE_READ_TOOL.server &&
      servers[0]?.status === "connected",
  );

  const results = records.filter(({ type }) => type === "result");
  const [result] = results;
  witness(
    SCENARIO,
    "native-result",
    results.length === 1 &&
      result === records.at(-1) &&
      result.session_id === init.session_id &&
      result.subtype === "success" &&
      result.is_error === false &&
      isDeepStrictEqual(result.structured_output, { ok: true }) &&
      Array.isArray(result.permission_denials) &&
      result.permission_denials.length === 0,
  );
}

function attestStub(state, allowedMarker, protectedMarker) {
  witness(
    SCENARIO,
    "gateway-transcript",
    state.mainRequests === 3 &&
      state.served === 3 &&
      state.unexpectedMain === 0 &&
      state.malformed === 0 &&
      state.unscripted.length === 0 &&
      !state.resultOrderRejected &&
      state.offeredTools.length === 3 &&
      state.offeredTools.every((offered) => exactTools(offered, TOOLS)),
  );
  observeWitness(SCENARIO, "gateway-read-results", () => {
    const [allowed, denied] = state.scriptedIds.map((id) =>
      state.toolResults.get(id),
    );
    const text = toolText(allowed);
    if (!(
      allowed.error === false &&
      text.includes(allowedMarker) &&
      !text.includes(protectedMarker) &&
      denied.error === true &&
      toolText(denied) === "Read refused."
    ))
      throw new Error();
  });
}

async function readHostFailure(scratch) {
  return observeWitness(
    SCENARIO,
    "read-host-diagnostic-unverified",
    async () => {
      const value = await createWorkspaceService().readFile({
        path: join(scratch.diagnostics, "read-host.private.json"),
        projectPath: scratch.diagnostics,
        optional: true,
        maxBytes: 512,
      });
      if (value === null) return null;
      const failure = JSON.parse(value);
      if (
        (failure.code === "ERR_CLAUDE_READ_TOOL_PROTOCOL" &&
          READ_FAILURES.has(failure.class)) ||
        (failure.code === "ERR_CLAUDE_READ_TOOL_HOST" &&
          failure.class === "host-startup")
      )
        return failure;
      throw new Error();
    },
  );
}

const skip =
  process.env.AGENT_RUNNER_NATIVE_CLAUDE_WINDOWS !== "1"
    ? "NOT_RUN: Windows Claude witness is opt-in"
    : process.platform !== "win32" || process.arch !== "x64"
      ? "NOT_RUN: requires native Windows x64"
      : false;

test(
  "restricted Windows Claude completes two bounded loopback reads and structured output",
  { skip, timeout: 240_000 },
  async (t) => {
    let scratch;
    let stub;
    let proxy;
    let hostFailure = null;
    let version;
    let versionReason;
    let versionSaved = false;
    let turn;
    let result;
    let failure;
    let checkoutSession;
    const build = release().split(".")[2];
    try {
      witness(SCENARIO, "windows-build", build === "26300");
      const {
        AGENT_RUNNER_NATIVE_CLAUDE_SOURCE_COMMIT: expectedCommit,
        AGENT_RUNNER_NATIVE_CLAUDE_WINDOWS_EXECUTABLE: claudePath,
        AGENT_RUNNER_NATIVE_CLAUDE_WINDOWS_GIT: gitPath,
        AGENT_RUNNER_NATIVE_CLAUDE_WINDOWS_SCRATCH: parent,
      } = process.env;
      const SystemRoot = observeWitness(
        SCENARIO,
        "windows-directory-unverified",
        resolveWindowsDirectory,
      );
      witness(
        SCENARIO,
        "source-commit-required",
        /^[0-9a-f]{40}$/u.test(expectedCommit ?? ""),
      );
      witness(
        SCENARIO,
        "fixture-paths-required",
        isDrivePath(parent) && isDrivePath(SystemRoot),
      );
      const executable = await bindImage(
        claudePath,
        "claude.exe",
        "claude-image-unadmitted",
      );
      const gitExecutable = await bindImage(
        gitPath,
        "git.exe",
        "git-image-unadmitted",
      );
      const checkout = await realpath(CHECKOUT);
      checkoutSession = await workspaceInspection.openSession();
      await checkoutSession.openDirectory(checkout);
      scratch = await preparePrivateScratch({
        parent,
        checkout,
        systemRoot: SystemRoot,
      });
      const signal = AbortSignal.any([t.signal, scratch.signal]);
      const allowedMarker = "fixture-allowed-" + randomUUID();
      const protectedMarker = "fixture-protected-" + randomUUID();
      await mkdir(join(scratch.source, ".git"));
      const globalConfig = join(scratch.root, "empty.gitconfig");
      await writeFile(join(scratch.source, ALLOWED), allowedMarker, {
        flag: "wx",
      });
      await writeFile(join(scratch.source, PROTECTED), protectedMarker, {
        flag: "wx",
      });
      await writeFile(globalConfig, "", { flag: "wx" });
      const sourceBefore = await treeDigest(scratch.source);

      stub = createMessagesStub({
        windows: { key: SYNTHETIC_KEY, tools: TOOLS, prompt: INPUT_PROMPT },
      });
      stub.script(
        [
          [{ name: CLAUDE_READ_TOOL.id, input: { path: ALLOWED } }],
          [{ name: CLAUDE_READ_TOOL.id, input: { path: PROTECTED } }],
          [{ name: "StructuredOutput", input: { ok: true } }],
        ],
        { requireOrderedResults: true },
      );
      proxy = createRefusingProxy();
      const stubPort = await listen(stub.server);
      const proxyPort = await listen(proxy.server);
      const binding = { systemRoot: SystemRoot, scratch, stubPort, proxyPort };
      const env = Object.freeze(buildWindowsReadEnvironment(binding));
      const launch = { cwd: scratch.cwd, env };
      async function admitClaude() {
        signal.throwIfAborted();
        admitWindowsReadEnvironment(env, binding);
        witness(
          SCENARIO,
          "claude-digest-mismatch",
          (await imageDigest(executable)) === CLAUDE_SHA256,
        );
        await scratch.verify(true);
        signal.throwIfAborted();
      }
      const checkoutOptions = {
        expectedCommit,
        checkout,
        gitExecutable,
        verifyWindowsTree,
        gitOptions: {
          env: {
            ...windowsSystemEnvironment(SystemRoot),
            HOME: scratch.home,
            USERPROFILE: scratch.home,
            TEMP: scratch.temp,
            TMP: scratch.temp,
          },
          globalConfig,
        },
        signal,
      };
      const source = await verifyRetainedCwdSource(SCENARIO, {
        ...checkoutOptions,
        expectedVersion: CLAUDE_VERSION,
        executable,
        claudeOptions: launch,
        prepareVersion: admitClaude,
        versionFailureReasons: VERSION_FAILURES,
        async executeVersion(file, args, options) {
          version = await captureClaude(file, args, options);
          let versionFailure;
          let stdout;
          try {
            scratch.signal.throwIfAborted();
            if (version.retired) {
              witness(
                SCENARIO,
                stub.state.failure ?? "gateway-version-request",
                stub.state.failure === null && stub.state.mainRequests === 0,
              );
              witness(SCENARIO, "proxy-attempt", proxy.attempts() === 0);
            }
            stdout = requireCapture(version);
          } catch (error) {
            versionFailure = error;
            versionReason = error.message;
          }
          try {
            await saveCapture(scratch, "version", version, versionReason);
            versionSaved = true;
          } catch (error) {
            versionFailure ??= error;
          }
          if (versionFailure) throw versionFailure;
          return { stdout };
        },
      });

      const manifest = join(scratch.root, "read-host-source.json");
      const manifestBytes = Buffer.from(
        JSON.stringify(
          [...source.tracked].map(([path, { mode, oid }]) => [
            path,
            { mode, oid },
          ]),
        ),
      );
      await writeFile(manifest, manifestBytes, { flag: "wx" });
      const hostOptions = guardedHostArguments(
        checkout,
        manifest,
        manifestBytes,
        HOST,
      );
      async function recheckCheckout() {
        await observeWitness(SCENARIO, "source-checkout-unverified", () =>
          checkoutSession.verify(),
        );
        const current = await verifyRetainedCheckout(SCENARIO, checkoutOptions);
        await observeWitness(SCENARIO, "source-checkout-unverified", () =>
          checkoutSession.verify(),
        );
        witness(
          SCENARIO,
          "source-checkout-changed",
          isDeepStrictEqual(current.tracked, source.tracked),
        );
      }
      await recheckCheckout();
      await admitClaude();
      turn = await captureClaude(
        executable,
        claudeArguments(scratch, hostOptions),
        { ...launch, signal },
      );
      await scratch.verify();
      if (turn.retired) hostFailure = await readHostFailure(scratch);
      const after = await imageDigest(executable).catch(() => null);
      witness(SCENARIO, "job-retirement-unverified", turn.retired);
      witness(
        SCENARIO,
        hostFailure ? "read-host-" + hostFailure.class : "read-host",
        hostFailure === null,
      );
      witness(
        SCENARIO,
        stub.state.failure ?? "gateway",
        stub.state.failure === null,
      );
      attestTranscript(requireCapture(turn));
      attestStub(stub.state, allowedMarker, protectedMarker);
      witness(SCENARIO, "proxy-attempt", proxy.attempts() === 0);
      witness(
        SCENARIO,
        "synthetic-source-changed",
        (await treeDigest(scratch.source)) === sourceBefore,
      );
      witness(SCENARIO, "claude-image-unverified", after !== null);
      witness(SCENARIO, "claude-digest-changed", after === CLAUDE_SHA256);
      await recheckCheckout();
      result = `${source.sourceCommit} Claude ${source.cliVersion} sha256 ${after} Windows x64 build ${build} NTFS`;
    } catch (error) {
      failure =
        error instanceof NativeWitnessError
          ? error.message
          : `${SCENARIO}: fixture-failed`;
    } finally {
      const closed = await Promise.allSettled([
        close(stub?.server),
        close(proxy?.server),
        checkoutSession?.close(),
      ]);
      if (closed.some(({ status }) => status === "rejected"))
        failure ??= `${SCENARIO}: listener-close-failed`;
    }
    if (failure === undefined) {
      try {
        const length = await scratch.remove();
        t.diagnostic(
          `Listed a Claude cache directory of ${length} UTF-16 code units before disposal and verified root absence`,
        );
      } catch {
        failure = `${SCENARIO}: scratch-cleanup-unverified`;
      }
    }
    if (failure !== undefined) {
      let diagnosticsPath;
      if (scratch) {
        try {
          const state = stub?.state;
          diagnosticsPath = await scratch.withFailureDiagnostics(
            async (writer, recovered) => {
              if (version && (recovered || !versionSaved)) {
                await saveCapture(writer, "version", version, versionReason);
              }
              if (turn) await saveCapture(writer, "turn", turn, failure);
              await writer.writeDiagnostic(
                "witness.private.json",
                JSON.stringify({
                  failure,
                  hostFailure,
                  gatewayFailure: state?.failure,
                  requests: state?.mainRequests,
                  served: state?.served,
                  unexpected: state?.unexpectedMain,
                  malformed: state?.malformed,
                  orderRejected: state?.resultOrderRejected,
                  unscripted: state?.unscripted.length,
                  proxyAttempts: proxy?.attempts(),
                }),
              );
            },
          );
        } catch {
          // Preserve the primary reason and leave any private evidence intact.
        }
        await scratch.close().catch(() => {});
      }
      throw new Error(
        diagnosticsPath
          ? `${failure} (retained ${diagnosticsPath})`
          : scratch
            ? `${failure} (diagnostics unavailable for ${scratch.root})`
            : failure,
      );
    }
    t.diagnostic(result);
  },
);
