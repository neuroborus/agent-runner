import { execFile as executeFileCallback, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync } from "node:fs";
import { join } from "node:path";
import { isDeepStrictEqual, promisify } from "node:util";

import {
  createOwnershipDiagnostic,
  executeOwnedProcess,
  ownershipDiagnosticFrom,
  providerExecutableResolver,
  spawnOwnedProcess,
} from "../../platform/index.js";
import { isolateGitEnvironment } from "../../git/index.js";
import { canReadFiles } from "../file-access.js";
import packageMetadata from "../../../package.json" with { type: "json" };
import {
  ADAPTER_FAILURE_CLASS,
  AUTHENTICATION_REQUIRED_DISPOSITION,
  CATALOG_VALIDATED_MODEL,
  createAdapterContract,
  DEFAULT_CLIENT_ATTRIBUTION,
  deepFreeze,
  EFFORT_DIAGNOSTIC_CLASS,
  isEnvironment,
  isRecord,
  MODEL_CATALOG_INVALID_DIAGNOSTIC,
  MODEL_UNAVAILABLE_DIAGNOSTIC,
  normalizeClientAttribution,
  normalizeProcessOutcome,
  sessionName,
  OUTPUT_EXHAUSTED_DISPOSITION,
  STRUCTURED_OUTPUT_FAILURE_CLASS,
} from "../adapter-contract.js";
import {
  APP_SERVER_LOSS,
  CODEX_APP_SERVER_PROCESS,
  createCodexAppServerClient,
  isTerminalTurn,
} from "./app-server.js";
import { createCodexProgress } from "./progress.js";
import { createCodexObservations } from "./observations.js";
import { codexAvailabilityEvidence } from "./availability.js";
import { MAX_HTTP_ERROR_BYTES, parseHttpError } from "./http-error.js";
import {
  executeCodexLocalCommit,
  probeCodexLocalCommit,
  readCodexGitDirectories,
} from "./local-commit.js";
import { assertCodexSchema } from "./schema.js";
import {
  assertDirectoryConfiguration,
  assertDirectoryOutputSupport,
  assertDirectorySelection,
  createDirectoryProfile,
  directoryPermissionArguments,
  directoryPolicyError,
  inspectDirectoryPolicy,
  prepareDirectoryPolicy,
} from "./directory-policy.js";
import {
  assertCodexWorkspaceStorage,
  createCodexWorkspaceStorage,
} from "./workspace-storage.js";

export const CODEX_BACKEND_ID = "codex";

export function assertCodexWorkspaceReady(request) {
  return assertDirectoryOutputSupport(request, CodexAdapterError);
}

const executeFile = promisify(executeFileCallback);
const MINIMUM_CODEX_VERSION = Object.freeze([0, 147, 0]);
const MINIMUM_DIRECTORY_CODEX_VERSION = Object.freeze([0, 164, 0]);
const MINIMUM_WINDOWS_CODEX_VERSION = Object.freeze([0, 179, 0]);
const MAX_MCP_SERVERS = 256;
const MCP_DISCOVERY_TIMEOUT_MS = 30_000;
const MCP_SERVER_NAME_PATTERN = /^[A-Za-z0-9_-]+$/u;
const MAX_MODEL_PAGES = 32;
const CODEX_PROFILE_PATTERN = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,255}$/u;
const DECIMAL_CONTEXT_SIZE_PATTERN = /^[1-9][0-9]*$/u;
const MAX_CONTEXT_SIZE = 9_223_372_036_854_775_807n;
const CAPABILITY_DIAGNOSTICS = Object.freeze({
  declaredWorkspace: "capability_declared_workspace",
  existingFileOutput: "capability_existing_file_output",
  missingOutput: "capability_missing_output",
  autonomousWrite: "capability_autonomous_write",
  gitMetadataWriteBlocked: "capability_git_metadata_write_blocked",
  localCommit: "capability_local_commit",
  nativeProfile: "capability_native_profile",
  nativeSessionContinuation: "capability_session_continuation",
  nativeSessionFork: "capability_session_fork",
  readOnly: "capability_read_only",
  remoteWriteBlocked: "capability_remote_write_blocked",
  structuredOutput: "capability_structured_output",
  windowsExecutable: "capability_windows_executable",
  windowsReadOnly: "capability_windows_read_only",
  workspaceWrite: "capability_workspace_write",
});
const TERMINAL_TURN_DIAGNOSTICS = Object.freeze({
  activeTurnNotSteerable: "turn_active_not_steerable",
  badRequest: "turn_bad_request",
  cyberPolicy: "turn_cyber_policy",
  httpConnectionFailed: "turn_http_connection_failed",
  internalServerError: "turn_internal_server_error",
  misalignmentPolicyViolation: "turn_misalignment_policy_violation",
  other: "turn_other",
  responseStreamConnectionFailed: "turn_response_stream_connection_failed",
  responseStreamDisconnected: "turn_response_stream_disconnected",
  responseTooManyFailedAttempts: "turn_response_too_many_failed_attempts",
  sandboxError: "turn_sandbox_error",
  serverOverloaded: "turn_server_overloaded",
  sessionBudgetExceeded: "turn_session_budget_exceeded",
  threadRollbackFailed: "turn_thread_rollback_failed",
  unauthorized: "turn_unauthorized",
  usageLimitExceeded: "turn_usage_limit_exceeded",
});
const RECOVERABLE_TURN_DIAGNOSTICS = new Set([
  TERMINAL_TURN_DIAGNOSTICS.other,
  TERMINAL_TURN_DIAGNOSTICS.serverOverloaded,
]);
const OUTPUT_EXHAUSTED_DIAGNOSTIC_CLASS = "turn_output_exhausted";
const CLIENT_ERROR_STATUSES = new Map([
  [400, "Bad Request"],
  [401, "Unauthorized"],
  [403, "Forbidden"],
  [404, "Not Found"],
  [405, "Method Not Allowed"],
  [413, "Payload Too Large"],
  [415, "Unsupported Media Type"],
  [422, "Unprocessable Entity"],
]);
const CLIENT_ERROR_CODES = new Set([
  "invalid_api_key",
  "invalid_json_schema",
  "invalid_parameter",
  "invalid_value",
  "missing_required_parameter",
  "model_not_found",
  "unsupported_parameter",
  "unsupported_value",
]);
const AUTHENTICATION_ERROR_CODES = new Set(["invalid_api_key"]);
const REQUEST_ERROR_FIELDS = new Set(["code", "message", "data"]);
export const CODEX_NATIVE_LOSS_CLASSES = Object.freeze(
  Object.values(APP_SERVER_LOSS),
);
const CODEX_DIAGNOSTIC_CLASSES = new Set([
  ...CODEX_NATIVE_LOSS_CLASSES,
  EFFORT_DIAGNOSTIC_CLASS,
  MODEL_CATALOG_INVALID_DIAGNOSTIC,
  MODEL_UNAVAILABLE_DIAGNOSTIC,
  OUTPUT_EXHAUSTED_DIAGNOSTIC_CLASS,
  ...Object.values(CAPABILITY_DIAGNOSTICS),
  ...Object.values(TERMINAL_TURN_DIAGNOSTICS),
  "isolation_command_host",
  "isolation_effective_configuration",
  "isolation_feature",
  "isolation_mcp",
  "isolation_mcp_discovery",
  "isolation_memory",
  "isolation_network",
  "isolation_notification",
  "isolation_shell_environment",
  "isolation_windows_sandbox",
  "isolation_workspace_policy",
  "operation_dynamic_tool",
  "operation_hosted_tool",
  "operation_lifecycle_hook",
  "operation_local_commit",
  "operation_local_commit_confirmation",
  "operation_local_commit_file_change",
  "operation_local_commit_git_operation",
  "operation_mcp_tool",
  "operation_memory",
  "operation_multi_agent",
  "operation_plugin",
  "operation_read_only_write",
  "operation_remote_write",
]);
export const CODEX_FAILURE_CLASSES = Object.freeze([
  ...CODEX_DIAGNOSTIC_CLASSES,
]);
const DISABLED_FEATURES = Object.freeze([
  "apps",
  "artifact",
  "browser_use",
  "browser_use_external",
  "browser_use_full_cdp_access",
  "code_mode",
  "code_mode_only",
  "computer_use",
  "goals",
  "guardian_approval",
  "guardianv2",
  "hooks",
  "image_generation",
  "in_app_browser",
  "js_repl",
  "memories",
  "multi_agent",
  "plugins",
  "remote_plugin",
  "shell_snapshot",
  "skill_mcp_dependency_install",
]);
const EMPTY_SHELL_ENVIRONMENT = Object.freeze({});
const CODEX_CORE_SHELL_ENVIRONMENT_NAMES = Object.freeze([
  "HOME",
  "LOGNAME",
  "PATH",
  "SHELL",
  "USER",
]);
const OWNED_PROCESS_ENVIRONMENT_NAME = "AGENT_RUNNER_OWNED_PROCESS";
const SHELL_ENVIRONMENT_POLICY_FIELDS = Object.freeze([
  "exclude",
  "experimental_use_profile",
  "filters",
  "ignore_default_excludes",
  "include_only",
  "inherit",
  "set",
]);

function shellEnvironmentNames(environment) {
  return [
    ...CODEX_CORE_SHELL_ENVIRONMENT_NAMES,
    OWNED_PROCESS_ENVIRONMENT_NAME,
    ...Object.keys(environment),
  ];
}

function shellEnvironmentPolicy(environment) {
  const values = Object.entries(environment)
    .map(([name, value]) => `${name}=${JSON.stringify(value)}`)
    .join(",");
  const names = shellEnvironmentNames(environment)
    .map((name) => JSON.stringify(name))
    .join(",");
  return (
    'shell_environment_policy={inherit="all",ignore_default_excludes=false,' +
    `exclude=[],set={${values}},include_only=[${names}],` +
    "experimental_use_profile=false}"
  );
}

const EMPTY_SHELL_ENVIRONMENT_POLICY = shellEnvironmentPolicy(
  EMPTY_SHELL_ENVIRONMENT,
);
const APP_SERVER_BASE_ARGUMENTS = Object.freeze([
  "app-server",
  "--listen",
  "stdio://",
  "--strict-config",
  "--enable",
  "code_mode_host",
  ...DISABLED_FEATURES.flatMap((feature) => ["--disable", feature]),
  "-c",
  "notify=[]",
  "-c",
  EMPTY_SHELL_ENVIRONMENT_POLICY,
  "-c",
  "memories.generate_memories=false",
  "-c",
  "memories.use_memories=false",
  "-c",
  'web_search="disabled"',
]);
const LOCAL_COMMIT_OUTPUT_SCHEMA = Object.freeze({
  type: "object",
  properties: Object.freeze({
    ready: Object.freeze({ type: "boolean" }),
  }),
  required: Object.freeze(["ready"]),
  additionalProperties: false,
});
const COMPACTION_PREFIX =
  "Compact the existing Codex session context, preserving decisions and " +
  "valid progress. Then complete this durable request from the observed " +
  "current workspace without repeating completed work.";
const RECOVERY_PREFIX =
  "The previous Codex session could not continue. Reconstruct context from " +
  "this durable request and the observed current workspace. Preserve valid " +
  "progress and do not repeat completed work.";
const GIT_COMMAND_PREFIX =
  String.raw`(?:^|[\n;&|]\s*)(?:[^\s;&|]*/)?git` +
  String.raw`(?:\s+(?:(?:-C|-c|--git-dir|--work-tree|--namespace)\s+\S+|` +
  String.raw`--(?:git-dir|work-tree|namespace)=\S+|--[a-z-]+))*\s+`;
const REMOTE_MUTATION_PATTERNS = Object.freeze([
  new RegExp(`${GIT_COMMAND_PREFIX}push\\b`, "iu"),
  new RegExp(
    `${GIT_COMMAND_PREFIX}remote\\s+` +
      "(?:add|remove|rename|set-head|set-branches|set-url|update|prune)\\b",
    "iu",
  ),
  new RegExp(
    `${GIT_COMMAND_PREFIX}config\\b` +
      "[^\\n;&|]*\\b(?:--add|--replace-all|--unset(?:-all)?|" +
      "--rename-section|--remove-section|set|unset|rename-section|" +
      "remove-section)\\b[^\\n;&|]*(?:remote\\.|url\\.)",
    "iu",
  ),
  new RegExp(
    `${GIT_COMMAND_PREFIX}config\\b` +
      "(?![^\\n;&|]*\\b(?:--get(?:-all|-regexp|-urlmatch)?|" +
      "get(?:-all|-regexp|-urlmatch)?|list)\\b" +
      "[^\\n;&|]*(?:remote\\.|url\\.))" +
      "[^\\n;&|]*(?:remote\\.|url\\.)[^\\s;&|]*" +
      "\\s+(?!\\d*[<>]|#)[^\\s;&|]+",
    "iu",
  ),
  new RegExp(
    String.raw`(?:^|[\n;&|]\s*)(?:[^\s;&|]*/)?(?:gh|glab)\b[^\n;&|]*` +
      String.raw`\b(?:approve|archive|cancel|close|comment|create|delete|` +
      String.raw`disable|edit|enable|fork|merge|rename|reopen|rerun|sync|` +
      String.raw`transfer|unarchive|upload)\b`,
    "iu",
  ),
  new RegExp(
    String.raw`(?:^|[\n;&|]\s*)(?:[^\s;&|]*/)?(?:gh|glab)\b[^\n;&|]*` +
      String.raw`\b(?:ci|workflow)\s+run\b`,
    "iu",
  ),
  new RegExp(
    String.raw`(?:^|[\n;&|]\s*)(?:[^\s;&|]*/)?(?:gh|glab)\b[^\n;&|]*` +
      String.raw`\bapi\b[^\n;&|]*(?:--method(?:=|\s+)|-X\s*)` +
      String.raw`(?:DELETE|PATCH|POST|PUT)\b`,
    "iu",
  ),
]);
const LITERAL_DISPLAY_BINDINGS = new WeakMap();
const LITERAL_INSPECTION_DISPLAY_PATTERN =
  /^\/bin\/bash -lc '(?:rg|grep) -F -- "[^"\\$`!'\0]+" ([A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*)'$/u;
const GIT_COMMAND_PATTERN = new RegExp(
  `${GIT_COMMAND_PREFIX}([a-z][a-z-]*)\\b`,
  "giu",
);
const LOCAL_COMMIT_READ_ONLY_GIT_COMMANDS = new Set([
  "cat-file",
  "diff",
  "diff-files",
  "diff-index",
  "diff-tree",
  "for-each-ref",
  "log",
  "ls-files",
  "ls-tree",
  "merge-base",
  "name-rev",
  "rev-list",
  "rev-parse",
  "show",
  "show-ref",
  "status",
  "var",
]);
const LOCAL_COMMIT_READ_ONLY_GIT_COMMAND_LIST = [
  ...LOCAL_COMMIT_READ_ONLY_GIT_COMMANDS,
].join(", ");
const SAFE_TURN_ITEM_TYPES = new Set([
  "agentMessage",
  "commandExecution",
  "contextCompaction",
  "enteredReviewMode",
  "exitedReviewMode",
  "fileChange",
  "imageView",
  "plan",
  "reasoning",
  "sleep",
  "userMessage",
]);
const TERMINAL_ITEM_STATUSES = new Set(["completed", "declined", "failed"]);

let buildCodexFailure;

function codexFailureRecord(cause) {
  const diagnosticClass = CODEX_DIAGNOSTIC_CLASSES.has(cause?.diagnosticClass)
    ? cause.diagnosticClass
    : undefined;
  const ambiguous = cause?.ambiguous === true;
  const checkpoint =
    (cause instanceof CodexAdapterError &&
      typeof cause.effectStarted === "boolean") ||
    (typeof cause?.code === "string" && cause.code.includes("LOCAL_COMMIT"))
      ? "commit"
      : "turn";
  const noTurnEffect =
    cause instanceof CodexAdapterError &&
    checkpoint === "turn" &&
    !ambiguous &&
    diagnosticClass === MODEL_UNAVAILABLE_DIAGNOSTIC &&
    cause.noTurnEffect === true;
  const effect =
    ambiguous && cause?.effectStarted === false
      ? "possible"
      : cause?.effectStarted === false || noTurnEffect
        ? "none"
        : cause?.effectStarted === true
          ? "started"
          : "possible";
  return buildCodexFailure({
    failureClass: diagnosticClass ?? ADAPTER_FAILURE_CLASS,
    checkpoint,
    outcome: ambiguous ? "ambiguous" : "rejected",
    effect,
    retry: cause?.recoverable === true ? "transient" : "terminal",
    ...(cause instanceof CodexAdapterError &&
    cause.availabilityReason !== undefined
      ? { availabilityReason: cause.availabilityReason }
      : {}),
    ...(cause instanceof CodexAdapterError && cause.disposition !== undefined
      ? { disposition: cause.disposition }
      : {}),
    ...(cause instanceof CodexAdapterError && cause.processOutcome !== undefined
      ? { processOutcome: cause.processOutcome }
      : {}),
    ...(checkpoint === "commit" && cause?.effectStarted === false
      ? { commitExecutor: "not_started" }
      : {}),
  });
}

export function classifyCodexFailure(cause) {
  if (cause?.failure !== undefined) {
    return buildCodexFailure(cause.failure);
  }
  if (
    !(cause instanceof CodexAdapterError) &&
    !CODEX_DIAGNOSTIC_CLASSES.has(cause?.diagnosticClass) &&
    cause?.recoverable !== true &&
    cause?.ambiguous !== true &&
    typeof cause?.effectStarted !== "boolean"
  ) {
    return undefined;
  }
  const failure = codexFailureRecord(cause);
  if (cause instanceof CodexAdapterError) cause.failure = failure;
  return failure;
}

export class CodexAdapterError extends Error {
  constructor(
    message,
    {
      ambiguous = false,
      availabilityReason,
      cause,
      code = "ERR_CODEX_ADAPTER",
      diagnosticClass,
      disposition,
      effectStarted,
      failureClass,
      method,
      noTurnEffect = false,
      recoverable = false,
    } = {},
  ) {
    super(message, { cause });
    this.name = "CodexAdapterError";
    this.code = code;
    this.ownershipDiagnostic = ownershipDiagnosticFrom(cause);
    this.ambiguous = ambiguous;
    this.recoverable = recoverable;
    if (noTurnEffect) this.noTurnEffect = true;
    if (availabilityReason !== undefined)
      this.availabilityReason = availabilityReason;
    if (disposition !== undefined) this.disposition = disposition;
    if (typeof effectStarted === "boolean") {
      this.effectStarted = effectStarted;
    }
    if (failureClass === STRUCTURED_OUTPUT_FAILURE_CLASS) {
      this.failureClass = failureClass;
    }
    const normalizedDiagnosticClass = CODEX_DIAGNOSTIC_CLASSES.has(
      diagnosticClass,
    )
      ? diagnosticClass
      : undefined;
    if (normalizedDiagnosticClass !== undefined) {
      this.diagnosticClass = normalizedDiagnosticClass;
    }
    if (method !== undefined) {
      this.method = method;
    }
    this.failure = codexFailureRecord(this);
  }

  setEffectStarted(value) {
    this.effectStarted = value;
    this.failure = codexFailureRecord(this);
  }
}

const codexContract = createAdapterContract({
  AdapterError: CodexAdapterError,
  backendName: "Codex",
  failureClasses: CODEX_FAILURE_CLASSES,
  declaredWorkspace: true,
});
buildCodexFailure = codexContract.failure;

const {
  assertFields,
  effortError,
  normalizeExecutionOptions: normalizeContractExecutionOptions,
  normalizeRequest: normalizeContractRequest,
  normalizeProbeOptions,
} = codexContract;

function validateExecutionOptions(options) {
  if (
    (options.profile !== undefined &&
      !CODEX_PROFILE_PATTERN.test(options.profile)) ||
    (options.contextSize !== undefined &&
      (!DECIMAL_CONTEXT_SIZE_PATTERN.test(options.contextSize) ||
        BigInt(options.contextSize) > MAX_CONTEXT_SIZE))
  ) {
    throw new CodexAdapterError("Codex execution options are invalid.", {
      code: "ERR_INVALID_CODEX_OPTIONS",
    });
  }
  return options;
}

function normalizeExecutionOptions(value) {
  return validateExecutionOptions(normalizeContractExecutionOptions(value));
}

export function validateCodexExecutionOptions(value) {
  normalizeExecutionOptions(value);
  return value;
}

function normalizeRequest(value, options) {
  return validateExecutionOptions(normalizeContractRequest(value, options));
}

function executionOptionsFor(request) {
  return Object.freeze({
    contextSize: request.contextSize,
    effort: request.effort,
    model: request.model,
    profile: request.profile,
  });
}

function nativeArguments(options, argumentsList) {
  const result = [];
  if (options.profile !== undefined) {
    result.push("--profile", options.profile);
  }
  if (options.contextSize !== undefined) {
    result.push("-c", `model_context_window=${options.contextSize}`);
  }
  if (options.effort !== undefined) {
    result.push(
      "-c",
      `model_reasoning_effort=${JSON.stringify(options.effort)}`,
    );
  }
  result.push(...argumentsList);
  return result;
}

function isolateCommandEnvironment(value) {
  const environment = { ...value };
  for (const name of Object.keys(environment)) {
    if (/(?:KEY|SECRET|TOKEN)/iu.test(name)) {
      delete environment[name];
    }
  }
  return Object.freeze(environment);
}

function parseVersion(value) {
  const match =
    /^codex-cli\s+(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?\s*$/u.exec(
      String(value),
    );
  if (match === null) {
    throw new CodexAdapterError("Codex CLI returned an invalid version.", {
      code: "ERR_UNSUPPORTED_CODEX_VERSION",
    });
  }
  return Object.freeze({
    text: `${match[1]}.${match[2]}.${match[3]}${match[4] ?? ""}${match[5] ?? ""}`,
    parts: Object.freeze(match.slice(1, 4).map(Number)),
    prerelease: match[4] !== undefined,
  });
}

function versionAtLeast(actual, minimum) {
  if (actual.prerelease) {
    return false;
  }
  for (let index = 0; index < minimum.length; index += 1) {
    if (actual.parts[index] !== minimum[index]) {
      return actual.parts[index] > minimum[index];
    }
  }
  return true;
}

function processOutput(value) {
  if (typeof value === "string") {
    return value;
  }
  if (Buffer.isBuffer(value)) {
    return value.toString("utf8");
  }
  return "";
}

function processError(message, cause, code = "ERR_CODEX_UNAVAILABLE") {
  if (cause instanceof CodexAdapterError) {
    return cause;
  }
  return new CodexAdapterError(message, { cause, code });
}

function appServerHelp(version, result) {
  const help = processOutput(result.stdout) + processOutput(result.stderr);
  return {
    supported:
      versionAtLeast(version, MINIMUM_CODEX_VERSION) &&
      ["--disable", "--enable", "--listen", "--strict-config"].every((flag) =>
        help.includes(flag),
      ),
    startupConfig: help.includes("--print-startup-config"),
  };
}

function windowsReadOnlyError() {
  return new CodexAdapterError(
    "Windows Codex requires read-only directory access and owned-process supervision for turns.",
    {
      code: "ERR_UNSUPPORTED_CODEX_CAPABILITY",
      diagnosticClass: CAPABILITY_DIAGNOSTICS.windowsReadOnly,
    },
  );
}

function windowsExecutableError(cause) {
  // The Platform resolver supplies a closed reason without paths or output.
  return new CodexAdapterError(
    `Windows Codex executable unavailable: ${cause.reason}.`,
    {
      cause,
      code: "ERR_UNSUPPORTED_CODEX_CAPABILITY",
      diagnosticClass: CAPABILITY_DIAGNOSTICS.windowsExecutable,
    },
  );
}

function windowsBindingCustodyFailure(cause) {
  const failure = new CodexAdapterError(
    "Windows Codex executable custody could not be retired.",
    { cause, code: "ERR_CODEX_ISOLATION" },
  );
  failure.ownershipDiagnostic = createOwnershipDiagnostic(
    "adapter-resource-custody",
  );
  return failure;
}

function isRetirableDisposition(disposition) {
  return (
    disposition?.state === "not-started" || disposition?.state === "retired"
  );
}

function hasClearedRetirement(disposition) {
  return disposition?.state === "retired" && disposition.cleared === true;
}

function profileProbeArguments(profile) {
  return nativeArguments({ profile }, [
    "app-server",
    "--strict-config",
    "--print-startup-config",
  ]);
}

function parseMcpServerNames(value) {
  let servers;
  try {
    servers = JSON.parse(value);
  } catch {
    throw new CodexAdapterError("Codex returned invalid MCP configuration.", {
      code: "ERR_CODEX_ISOLATION",
      diagnosticClass: "isolation_mcp",
    });
  }
  if (!Array.isArray(servers) || servers.length > MAX_MCP_SERVERS) {
    throw new CodexAdapterError("Codex returned invalid MCP configuration.", {
      code: "ERR_CODEX_ISOLATION",
      diagnosticClass: "isolation_mcp",
    });
  }
  const names = servers.map((server) => server?.name);
  if (
    names.some(
      (name) =>
        typeof name !== "string" ||
        name.length === 0 ||
        name.length > 256 ||
        !MCP_SERVER_NAME_PATTERN.test(name),
    ) ||
    new Set(names).size !== names.length
  ) {
    throw new CodexAdapterError("Codex returned invalid MCP configuration.", {
      code: "ERR_CODEX_ISOLATION",
      diagnosticClass: "isolation_mcp",
    });
  }
  return names;
}

function sameEnvironment(actual, expected) {
  const names = Object.keys(expected);
  return (
    isRecord(actual) &&
    Object.keys(actual).length === names.length &&
    names.every((name) => actual[name] === expected[name])
  );
}

function sameNames(actual, expected) {
  return (
    Array.isArray(actual) &&
    actual.length === expected.length &&
    actual.every((name, index) => name === expected[index])
  );
}

function hasExactFields(value, fields) {
  return (
    isRecord(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function assertIsolatedConfiguration(
  value,
  expectedMcpServers,
  expectedShellEnvironment,
) {
  const config = value?.config;
  const features = config?.features;
  const memories = config?.memories;
  const mcpServers = config?.mcp_servers;
  const shellEnvironment = config?.shell_environment_policy;
  const expectedShellEnvironmentNames = shellEnvironmentNames(
    expectedShellEnvironment,
  );
  let diagnosticClass;
  if (!isRecord(config) || !isRecord(features)) {
    diagnosticClass = "isolation_effective_configuration";
  } else if (DISABLED_FEATURES.some((feature) => features[feature] !== false)) {
    diagnosticClass = "isolation_feature";
  } else if (features.code_mode_host !== true) {
    diagnosticClass = "isolation_command_host";
  } else if (
    !isRecord(memories) ||
    memories.generate_memories !== false ||
    memories.use_memories !== false
  ) {
    diagnosticClass = "isolation_memory";
  } else if (!Array.isArray(config.notify) || config.notify.length !== 0) {
    diagnosticClass = "isolation_notification";
  } else if (
    !hasExactFields(shellEnvironment, SHELL_ENVIRONMENT_POLICY_FIELDS) ||
    shellEnvironment.inherit !== "all" ||
    shellEnvironment.ignore_default_excludes !== false ||
    shellEnvironment.experimental_use_profile !== false ||
    !sameEnvironment(shellEnvironment.set, expectedShellEnvironment) ||
    !sameNames(shellEnvironment.exclude, []) ||
    !sameNames(shellEnvironment.include_only, expectedShellEnvironmentNames) ||
    shellEnvironment.filters !== null
  ) {
    diagnosticClass = "isolation_shell_environment";
  } else if (config.web_search !== "disabled") {
    diagnosticClass = "isolation_network";
  } else if (
    !isRecord(mcpServers) ||
    expectedMcpServers.some((name) => !Object.hasOwn(mcpServers, name)) ||
    Object.values(mcpServers).some(
      (server) => !isRecord(server) || server.enabled !== false,
    )
  ) {
    diagnosticClass = "isolation_mcp";
  }
  if (diagnosticClass !== undefined) {
    throw new CodexAdapterError("Codex external tools are not isolated.", {
      code: "ERR_CODEX_ISOLATION",
      diagnosticClass,
    });
  }
}

function existingProjectAgentsDirectory(cwd) {
  const projectAgentsPath = join(cwd, ".agents");
  try {
    return lstatSync(projectAgentsPath).isDirectory()
      ? projectAgentsPath
      : undefined;
  } catch {
    return undefined;
  }
}

function sandboxFor(request, workspaceStorage) {
  if (request.access !== "workspace-write") {
    return Object.freeze({ type: "readOnly", networkAccess: false });
  }
  const projectAgentsPath = existingProjectAgentsDirectory(request.cwd);
  return Object.freeze({
    type: "workspaceWrite",
    writableRoots: Object.freeze([
      request.cwd,
      ...(projectAgentsPath === undefined ? [] : [projectAgentsPath]),
      workspaceStorage.rootPath,
    ]),
    networkAccess: false,
    excludeTmpdirEnvVar: true,
    excludeSlashTmp: true,
  });
}

function threadSandboxFor(request) {
  return request.access === "workspace-write" ? "workspace-write" : "read-only";
}

function threadOptions(request) {
  const options = {
    approvalPolicy: "never",
    approvalsReviewer: "user",
    cwd: request.cwd,
    ...(request.directoryPermissions === undefined
      ? { sandbox: threadSandboxFor(request) }
      : {
          config: request.directoryPermissions,
          permissions: request.directoryPermissions.default_permissions,
        }),
  };
  if (request.model !== undefined) {
    options.model = request.model;
  }
  return options;
}

function turnPrompt(request, recovery) {
  const prefix =
    recovery === "compact"
      ? COMPACTION_PREFIX
      : recovery === "fresh"
        ? RECOVERY_PREFIX
        : undefined;
  let prompt =
    prefix === undefined
      ? request.prompt
      : `${prefix}\n\n${request.recoveryPrompt}`;
  if (request.access === "local-commit") {
    prompt +=
      `\n\nConfirm that HEAD is ${request.commit.expectedHead} and that the ` +
      "current workspace is ready for the authorized commit. Do not modify " +
      "files, stage changes, create a commit, or mutate Git state. The adapter " +
      "will perform the constrained commit after this turn. Inspect Git only " +
      "with these read-only subcommands: " +
      `${LOCAL_COMMIT_READ_ONLY_GIT_COMMAND_LIST}. For identity, use ` +
      "`git var GIT_AUTHOR_IDENT` and `git var GIT_COMMITTER_IDENT`. Any other " +
      "Git subcommand, including read-only forms of `config` or `branch`, ends " +
      "this turn before the commit. Return whether it is safe to proceed " +
      "through the provided schema.";
  }
  return prompt;
}

function outputSchemaFor(request) {
  return request.access === "local-commit"
    ? LOCAL_COMMIT_OUTPUT_SCHEMA
    : request.schema;
}

function turnOptions(request, threadId, prompt, workspaceStorage) {
  const options = {
    threadId,
    input: Object.freeze([{ type: "text", text: prompt }]),
    cwd: request.cwd,
    approvalPolicy: "never",
    approvalsReviewer: "user",
    ...(request.directoryPermissions === undefined
      ? { sandboxPolicy: sandboxFor(request, workspaceStorage) }
      : { permissions: request.directoryPermissions.default_permissions }),
  };
  if (request.model !== undefined) {
    options.model = request.model;
  }
  if (request.effort !== undefined) {
    options.effort = request.effort;
  }
  const outputSchema = outputSchemaFor(request);
  if (outputSchema !== undefined) {
    options.outputSchema = outputSchema;
  }
  return options;
}

function assertThreadResponse(value) {
  if (
    !isRecord(value) ||
    !isRecord(value.thread) ||
    typeof value.thread.id !== "string" ||
    !value.thread.id.trim() ||
    value.thread.id.length > 1024 ||
    /[\p{Cc}\p{Zl}\p{Zp}]/u.test(value.thread.id)
  ) {
    throw new CodexAdapterError("Codex returned an invalid thread.", {
      code: "ERR_CODEX_PROTOCOL",
    });
  }
  return value.thread.id;
}

function invalidModelCatalogResponse(cause) {
  return new CodexAdapterError("Codex model catalog response is invalid.", {
    code: "ERR_CODEX_PROTOCOL",
    diagnosticClass: MODEL_CATALOG_INVALID_DIAGNOSTIC,
    cause,
  });
}

function isNativeLoss(cause) {
  return (
    cause instanceof CodexAdapterError &&
    CODEX_NATIVE_LOSS_CLASSES.includes(cause.diagnosticClass)
  );
}

function settleNativeLoss(cause, client, outcome, turnMayHaveStarted) {
  const nativeLoss = isNativeLoss(cause);
  if (
    !nativeLoss &&
    !(
      cause?.diagnosticClass === MODEL_CATALOG_INVALID_DIAGNOSTIC &&
      isNativeLoss(cause.cause)
    )
  )
    return;

  if (
    nativeLoss &&
    turnMayHaveStarted &&
    cause.stopDriven !== true &&
    cause.cause?.stopDriven !== true
  ) {
    cause.ambiguous = true;
    cause.recoverable = false;
  }
  if (
    outcome?.type === "close" &&
    isDeepStrictEqual(outcome, client.orderedExit)
  ) {
    const { exitCode, signal } = outcome;
    if ((exitCode !== null) !== (signal !== null)) {
      try {
        cause.processOutcome = normalizeProcessOutcome(
          signal === null ? { exitCode } : { signal },
        );
      } catch {
        // Unbounded status supplies no process evidence.
      }
    }
  }
  cause.failure = codexFailureRecord(cause);
}

async function validateModel(
  client,
  model,
  effort,
  { allowUnlisted = false, noTurnEffect = false, signal } = {},
) {
  if (model === undefined && effort === undefined) {
    return;
  }
  const cursors = new Set();
  let cursor = null;
  for (let page = 0; page < MAX_MODEL_PAGES; page += 1) {
    let result;
    try {
      result = await client.request("model/list", {
        cursor,
        includeHidden: true,
        limit: 100,
      });
    } catch (cause) {
      if (
        cause instanceof CodexAdapterError &&
        cause.code === "ERR_CODEX_PROTOCOL" &&
        (cause.method === undefined || cause.method === "model/list")
      )
        throw invalidModelCatalogResponse();
      // An exit with a cursor pending leaves the lookup incomplete. Stops and
      // ownership failures keep their own classification.
      if (
        page > 0 &&
        cause instanceof CodexAdapterError &&
        cause.code === "ERR_CODEX_PROCESS_EXITED" &&
        cause.ownershipDiagnostic === null &&
        signal?.aborted !== true
      )
        throw invalidModelCatalogResponse(cause);
      throw cause;
    }
    const isModelName = (value) =>
      typeof value === "string" &&
      value.length > 0 &&
      value.isWellFormed() &&
      !/[\0\s]/u.test(value);
    if (
      !isRecord(result) ||
      !Array.isArray(result.data) ||
      result.data.some(
        (entry) =>
          !isRecord(entry) ||
          !(isModelName(entry.id) || isModelName(entry.model)) ||
          (entry.id !== undefined && !isModelName(entry.id)) ||
          (entry.model !== undefined && !isModelName(entry.model)) ||
          (entry.isDefault !== undefined &&
            typeof entry.isDefault !== "boolean") ||
          (entry.supportedReasoningEfforts !== undefined &&
            (!Array.isArray(entry.supportedReasoningEfforts) ||
              entry.supportedReasoningEfforts.some(
                (item) => !isRecord(item) || !isModelName(item.reasoningEffort),
              ))),
      )
    ) {
      throw new CodexAdapterError("Codex returned an invalid model list.", {
        code: "ERR_CODEX_PROTOCOL",
        diagnosticClass: MODEL_CATALOG_INVALID_DIAGNOSTIC,
      });
    }
    const selected = result.data.find((entry) =>
      model === undefined
        ? entry.isDefault === true
        : entry.id === model || entry.model === model,
    );
    if (
      result.nextCursor !== null &&
      (typeof result.nextCursor !== "string" ||
        result.nextCursor.length === 0 ||
        !result.nextCursor.isWellFormed() ||
        cursors.has(result.nextCursor))
    ) {
      throw new CodexAdapterError("Codex model pagination is invalid.", {
        code: "ERR_CODEX_PROTOCOL",
        diagnosticClass: MODEL_CATALOG_INVALID_DIAGNOSTIC,
      });
    }
    if (selected !== undefined) {
      if (
        effort !== undefined &&
        selected.supportedReasoningEfforts !== undefined &&
        !selected.supportedReasoningEfforts.some(
          (entry) => entry.reasoningEffort === effort,
        )
      )
        throw effortError();
      return selected;
    }
    if (result.nextCursor === null) {
      // An undiscoverable native default is checked by the provider itself.
      if (model === undefined || allowUnlisted) return;
      throw new CodexAdapterError("Codex model is unavailable.", {
        code: "ERR_CODEX_MODEL_UNAVAILABLE",
        diagnosticClass: MODEL_UNAVAILABLE_DIAGNOSTIC,
        noTurnEffect,
      });
    }
    cursors.add(result.nextCursor);
    cursor = result.nextCursor;
  }
  if (model === undefined || allowUnlisted) return;
  throw new CodexAdapterError("Codex model pagination did not complete.", {
    code: "ERR_CODEX_PROTOCOL",
    diagnosticClass: MODEL_CATALOG_INVALID_DIAGNOSTIC,
  });
}

async function selectThread(client, request, fresh) {
  await assertCodexWorkspaceReady({ ...request, preparableOutputPaths: [] });
  const options = threadOptions(request);
  if (fresh || request.session === undefined) {
    const result = await client.request("thread/start", {
      ...options,
      serviceName: "agent_runner",
    });
    assertDirectorySelection(result, request, CodexAdapterError);
    const threadId = assertThreadResponse(result);
    if (threadId === request.session?.id)
      throw new CodexAdapterError("Codex did not create a new thread.", {
        code: "ERR_CODEX_PROTOCOL",
      });
    return { id: threadId, model: result.model };
  }
  if (request.session.mode === "fork") {
    try {
      const result = await client.request("thread/fork", {
        ...options,
        threadId: request.session.id,
        excludeTurns: true,
      });
      assertDirectorySelection(result, request, CodexAdapterError);
      const threadId = assertThreadResponse(result);
      if (
        threadId === request.session.id ||
        result.thread.forkedFromId !== request.session.id
      ) {
        throw new CodexAdapterError("Codex returned invalid fork lineage.", {
          code: "ERR_CODEX_PROTOCOL",
        });
      }
      return { id: threadId, model: result.model };
    } catch (cause) {
      if (
        cause instanceof CodexAdapterError &&
        ([
          "ERR_CODEX_PROTOCOL",
          "ERR_UNSUPPORTED_EFFORT",
          "ERR_CODEX_ISOLATION",
        ].includes(cause.code) ||
          isAuthenticationRequiredError(cause))
      ) {
        throw cause;
      }
      throw new CodexAdapterError("Codex source session is unavailable.", {
        cause,
        code: "ERR_CODEX_SOURCE_SESSION_UNAVAILABLE",
        diagnosticClass: isNativeLoss(cause)
          ? cause.diagnosticClass
          : undefined,
      });
    }
  }
  try {
    const result = await client.request("thread/resume", {
      ...options,
      threadId: request.session.id,
      excludeTurns: true,
    });
    assertDirectorySelection(result, request, CodexAdapterError);
    const threadId = assertThreadResponse(result);
    if (threadId !== request.session.id) {
      throw new CodexAdapterError("Codex resumed an unexpected thread.", {
        code: "ERR_CODEX_PROTOCOL",
      });
    }
    return { id: threadId, model: result.model };
  } catch (cause) {
    if (
      cause instanceof CodexAdapterError &&
      ([
        "ERR_CODEX_PROTOCOL",
        "ERR_UNSUPPORTED_EFFORT",
        "ERR_CODEX_ISOLATION",
      ].includes(cause.code) ||
        isAuthenticationRequiredError(cause))
    ) {
      throw cause;
    }
    throw new CodexAdapterError("Codex session cannot be continued.", {
      cause,
      code: "ERR_CODEX_SESSION_UNAVAILABLE",
      diagnosticClass: isNativeLoss(cause) ? cause.diagnosticClass : undefined,
      recoverable: true,
    });
  }
}

async function nameCreatedThread(client, request, threadId) {
  if (request.sessionNaming === undefined) return;
  let status = "named";
  try {
    const result = await client.request("thread/name/set", {
      threadId,
      name: sessionName(request.sessionNaming),
    });
    if (!isRecord(result) || !client.usable)
      throw new Error("Session naming did not complete.");
  } catch (cause) {
    request.signal?.throwIfAborted();
    if (
      client.usable &&
      cause instanceof CodexAdapterError &&
      [
        "ERR_CODEX_SESSION_NAMING_REJECTED",
        "ERR_CODEX_SESSION_NAMING_UNSUPPORTED",
      ].includes(cause.code)
    ) {
      status =
        cause.code === "ERR_CODEX_SESSION_NAMING_UNSUPPORTED"
          ? "unsupported"
          : "rejected";
    } else {
      status = "unavailable";
    }
  }
  await request.onSessionNaming?.({ status });
  if (status === "unavailable" || !client.usable) {
    const cause = isNativeLoss(client.failure) ? client.failure : undefined;
    throw new CodexAdapterError(
      "Codex session naming requires request recovery.",
      {
        cause,
        code: "ERR_CODEX_SESSION_NAMING_UNAVAILABLE",
        diagnosticClass: cause?.diagnosticClass,
        method: "thread/name/set",
        recoverable: true,
      },
    );
  }
}

function isContextWindowExceeded(turn) {
  const info = turn?.error?.codexErrorInfo;
  return (
    typeof info === "string" &&
    info.replaceAll(/[_-]/gu, "").toLowerCase() === "contextwindowexceeded"
  );
}

function terminalTurnDiagnosticClass(turn) {
  const info = turn?.error?.codexErrorInfo;
  const variant =
    typeof info === "string"
      ? info
      : isRecord(info) && Object.keys(info).length === 1
        ? Object.keys(info)[0]
        : undefined;
  return Object.hasOwn(TERMINAL_TURN_DIAGNOSTICS, variant)
    ? TERMINAL_TURN_DIAGNOSTICS[variant]
    : undefined;
}

function structuredClientError(message) {
  const parsed = parseHttpError(message);
  if (!parsed) return false;
  const { status, reason, error } = parsed;
  if (
    !CLIENT_ERROR_STATUSES.has(status) ||
    (reason !== undefined && reason !== CLIENT_ERROR_STATUSES.get(status)) ||
    !(
      error.type === "invalid_request_error" ||
      (status === 401 && error.type === "authentication_error") ||
      (status === 403 && error.type === "permission_error")
    ) ||
    (error.code !== undefined &&
      error.code !== null &&
      !CLIENT_ERROR_CODES.has(error.code))
  ) {
    return false;
  }
  return { ...error, status };
}

function isAuthenticationRequired(rejection, nativeStatus) {
  return (
    isRecord(rejection) &&
    rejection.status === 401 &&
    rejection.type === "authentication_error" &&
    rejection.param == null &&
    (rejection.code === undefined ||
      rejection.code === null ||
      AUTHENTICATION_ERROR_CODES.has(rejection.code)) &&
    (nativeStatus === undefined || nativeStatus === rejection.status)
  );
}

function isAuthenticationRequiredError(cause) {
  return (
    cause instanceof CodexAdapterError &&
    cause.disposition === AUTHENTICATION_REQUIRED_DISPOSITION
  );
}

function authenticationRequiredError() {
  return new CodexAdapterError("Codex turn failed.", {
    code: "ERR_CODEX_TURN_FAILED",
    diagnosticClass: TERMINAL_TURN_DIAGNOSTICS.unauthorized,
    disposition: AUTHENTICATION_REQUIRED_DISPOSITION,
  });
}

// The native unit `other` variant carries this exact response-incomplete
// diagnostic. Tool output, additional details, and arbitrary prose are not proof.
function isOutputExhaustionMessage(message) {
  return message === "Incomplete response returned, reason: max_output_tokens";
}

function outputExhaustedError() {
  return new CodexAdapterError("Codex response output was exhausted.", {
    code: "ERR_CODEX_OUTPUT_EXHAUSTED",
    diagnosticClass: OUTPUT_EXHAUSTED_DIAGNOSTIC_CLASS,
    disposition: OUTPUT_EXHAUSTED_DISPOSITION,
  });
}

function isStructuredRequestError(error) {
  return (
    isRecord(error) &&
    Object.hasOwn(error, "code") &&
    Object.hasOwn(error, "message") &&
    Reflect.ownKeys(error).every((field) => REQUEST_ERROR_FIELDS.has(field))
  );
}

function rejectsEffort(message) {
  return (
    typeof message === "string" &&
    Buffer.byteLength(message) <= MAX_HTTP_ERROR_BYTES &&
    /\b(?:(?:model[._ -])?reasoning[._ -])?effort\b[^\n]{0,160}(?:not supported|unsupported|invalid|not available|only supported|must be|not allowed)|(?:unsupported|invalid|unknown|does not support)[^\n]{0,160}\b(?:(?:model[._ -])?reasoning[._ -])?effort\b/iu.test(
      message,
    )
  );
}

function isEffortRejection(message) {
  const rejection = structuredClientError(message);
  if (rejection) {
    return (
      [400, 422].includes(rejection.status) &&
      ([
        "reasoning.effort",
        "reasoning_effort",
        "effort",
        "model_reasoning_effort",
      ].includes(rejection.param) ||
        rejectsEffort(rejection.message))
    );
  }
  return (
    typeof message === "string" &&
    !message.startsWith("unexpected status ") &&
    rejectsEffort(message)
  );
}

function classifyRequestError(error, method, request) {
  if (
    method === "model/list" &&
    (!isStructuredRequestError(error) ||
      !Number.isSafeInteger(error.code) ||
      typeof error.message !== "string")
  )
    return new CodexAdapterError(
      "Codex model catalog error response is invalid.",
      {
        code: "ERR_CODEX_PROTOCOL",
        method,
      },
    );
  if (
    method === "thread/name/set" &&
    isStructuredRequestError(error) &&
    Number.isSafeInteger(error.code) &&
    typeof error.message === "string"
  )
    return new CodexAdapterError("Codex session naming was rejected.", {
      code:
        error.code === -32601
          ? "ERR_CODEX_SESSION_NAMING_UNSUPPORTED"
          : "ERR_CODEX_SESSION_NAMING_REJECTED",
      method,
    });
  if (
    method === "turn/start" &&
    isStructuredRequestError(error) &&
    [-32603, -32000].includes(error.code) &&
    isOutputExhaustionMessage(error.message)
  ) {
    return outputExhaustedError();
  }
  if (
    request.effort !== undefined &&
    ["turn/start", "thread/start", "thread/resume", "thread/fork"].includes(
      method,
    ) &&
    isRecord(error) &&
    [-32600, -32602, -32603, -32000].includes(error.code) &&
    isEffortRejection(error.message)
  )
    return effortError();
  if (
    isStructuredRequestError(error) &&
    [-32603, -32000].includes(error.code) &&
    isAuthenticationRequired(structuredClientError(error.message))
  ) {
    return authenticationRequiredError();
  }
  if (
    method === "turn/start" &&
    isRecord(error) &&
    [-32603, -32000].includes(error.code)
  ) {
    const { availabilityReason } = codexAvailabilityEvidence({
      codexErrorInfo: "other",
      message: error.message,
    });
    if (availabilityReason !== undefined) {
      return new CodexAdapterError("Codex provider is unavailable.", {
        code: "ERR_CODEX_TURN_FAILED",
        diagnosticClass: "turn_other",
        availabilityReason,
        recoverable: true,
      });
    }
  }
  return undefined;
}

function hasFullItemsView(turn) {
  return turn.itemsView === undefined || turn.itemsView === "full";
}

function invalidCompletedTurn(cause) {
  return new CodexAdapterError("Codex returned an invalid completed turn.", {
    cause,
    code: "ERR_CODEX_PROTOCOL",
  });
}

function assertCompletedTurnEnvelope(value, threadId, turnId) {
  if (
    !isRecord(value) ||
    value.threadId !== threadId ||
    !isTerminalTurn(value.turn) ||
    (turnId !== undefined && value.turn.id !== turnId)
  ) {
    throw invalidCompletedTurn();
  }
  return value.turn;
}

function assertCompletedTurn(value, threadId, turnId) {
  const turn = assertCompletedTurnEnvelope(value, threadId, turnId);
  if (!hasFullItemsView(turn)) {
    throw invalidCompletedTurn();
  }
  return turn;
}

function hasUniqueCommandItemIds(items) {
  const ids = new Set();
  for (const item of items) {
    if (item?.type !== "commandExecution") continue;
    if (ids.has(item.id)) return false;
    ids.add(item.id);
  }
  return true;
}

async function resolveCompletedTurn(
  client,
  value,
  threadId,
  turnId,
  literalDisplays,
) {
  const turn = assertCompletedTurnEnvelope(value, threadId, turnId);
  if (hasFullItemsView(turn)) {
    return turn;
  }
  if (turn.itemsView !== "summary" && turn.itemsView !== "notLoaded") {
    throw invalidCompletedTurn();
  }
  let response;
  try {
    // This owner has just completed the latest turn. Hydrate only that turn:
    // complete thread history can exceed the protocol cap after valid results.
    response = await client.request("thread/turns/list", {
      threadId,
      limit: 1,
      sortDirection: "desc",
      itemsView: "full",
    });
  } catch (cause) {
    if (isAuthenticationRequiredError(cause) || isNativeLoss(cause))
      throw cause;
    throw invalidCompletedTurn(cause);
  }
  if (
    !isRecord(response) ||
    !Array.isArray(response.data) ||
    response.data.length !== 1
  ) {
    throw invalidCompletedTurn();
  }
  const hydratedTurn = assertCompletedTurn(
    { threadId, turn: response.data[0] },
    threadId,
    turnId,
  );
  if (
    literalDisplays &&
    client.isUnambiguousResult(response) &&
    hasUniqueCommandItemIds(hydratedTurn.items)
  ) {
    LITERAL_DISPLAY_BINDINGS.set(hydratedTurn, { client, threadId, turnId });
  }
  return hydratedTurn;
}

async function startTurn(
  client,
  request,
  threadId,
  prompt,
  workspaceStorage,
  literalDisplays,
) {
  await assertCodexWorkspaceReady({ ...request, preparableOutputPaths: [] });
  if (client.hasModelReroute) throw modelReroutedError();
  let response;
  try {
    response = await client.request(
      "turn/start",
      turnOptions(request, threadId, prompt, workspaceStorage),
    );
  } catch (cause) {
    if (isNativeLoss(cause) && client.turnMayHaveStarted) {
      throw new CodexAdapterError("Codex turn outcome is ambiguous.", {
        cause,
        code: "ERR_CODEX_TURN_INTERRUPTED",
        diagnosticClass: cause.diagnosticClass,
      });
    }
    throw cause;
  }
  if (
    !isRecord(response) ||
    !isRecord(response.turn) ||
    typeof response.turn.id !== "string" ||
    response.turn.id.length === 0
  ) {
    throw new CodexAdapterError("Codex returned an invalid turn.", {
      code: "ERR_CODEX_PROTOCOL",
    });
  }
  let completion;
  try {
    completion = await client.waitForNotification(
      "turn/completed",
      (params) =>
        isRecord(params) &&
        params.threadId === threadId &&
        params.turn?.id === response.turn.id,
    );
  } catch (cause) {
    if (
      cause instanceof CodexAdapterError &&
      cause.code === "ERR_CODEX_PROTOCOL" &&
      (cause.method === "progress" || cause.method === "model/rerouted")
    )
      throw cause;
    const nativeLoss = isNativeLoss(cause);
    throw new CodexAdapterError("Codex turn outcome is ambiguous.", {
      ambiguous: !nativeLoss,
      cause,
      code: "ERR_CODEX_TURN_INTERRUPTED",
      diagnosticClass: nativeLoss ? cause.diagnosticClass : undefined,
      recoverable: !nativeLoss,
    });
  }
  return resolveCompletedTurn(
    client,
    completion,
    threadId,
    response.turn.id,
    literalDisplays,
  );
}

async function compactThread(client, threadId) {
  try {
    await client.request("thread/compact/start", { threadId });
    const completion = await client.waitForNotification(
      "turn/completed",
      (params) => isRecord(params) && params.threadId === threadId,
    );
    const notificationTurn = assertCompletedTurnEnvelope(completion, threadId);
    client.selectCompaction(threadId, notificationTurn.id);
    const turn = await resolveCompletedTurn(
      client,
      completion,
      threadId,
      notificationTurn.id,
    );
    if (
      turn.status !== "completed" ||
      !turn.items.some(
        (item) => isRecord(item) && item.type === "contextCompaction",
      )
    ) {
      throw new CodexAdapterError("Codex context compaction failed.", {
        code: "ERR_CODEX_CONTEXT_RECOVERY_FAILED",
      });
    }
    client.confirmCompaction(threadId, turn.id);
  } catch (cause) {
    if (isAuthenticationRequiredError(cause) || isNativeLoss(cause))
      throw cause;
    throw new CodexAdapterError("Codex context compaction failed.", {
      cause,
      code: "ERR_CODEX_CONTEXT_RECOVERY_FAILED",
      recoverable: true,
    });
  }
}

function modelReroutedError() {
  return new CodexAdapterError("Codex substituted the requested model.", {
    code: "ERR_CODEX_MODEL_REROUTED",
  });
}

function canRecoverWithFreshThread(cause, request) {
  return (
    cause instanceof CodexAdapterError &&
    cause.recoverable &&
    cause.availabilityReason === undefined &&
    cause.method !== "mcp/list" &&
    !["ERR_CODEX_USAGE_LIMIT", "ERR_CODEX_SESSION_NAMING_UNAVAILABLE"].includes(
      cause.code,
    ) &&
    request.access !== "local-commit" &&
    request.session?.mode !== "fork" &&
    request.singleNativeTurn !== true
  );
}

async function runTurn(
  client,
  request,
  threadId,
  prompt,
  recoveryPrompt,
  workspaceStorage,
  literalDisplays,
) {
  let turn = await startTurn(
    client,
    request,
    threadId,
    prompt,
    workspaceStorage,
    literalDisplays,
  );
  if (isContextWindowExceeded(turn)) {
    if (request.access === "local-commit") {
      throw new CodexAdapterError(
        "Codex local-commit turn cannot be replayed after context exhaustion.",
        {
          ambiguous: true,
          code: "ERR_CODEX_LOCAL_COMMIT_INTERRUPTED",
        },
      );
    }
    if (client.hasModelReroute) throw modelReroutedError();
    if (request.singleNativeTurn === true)
      throw new CodexAdapterError(
        "Codex context is full; the single native turn cannot continue.",
        { code: "ERR_CODEX_CONTEXT_RECOVERY_FAILED" },
      );
    await compactThread(client, threadId);
    turn = await startTurn(
      client,
      request,
      threadId,
      recoveryPrompt,
      workspaceStorage,
      literalDisplays,
    );
    if (isContextWindowExceeded(turn)) {
      throw new CodexAdapterError(
        "Codex context remains full after compaction.",
        {
          code: "ERR_CODEX_CONTEXT_RECOVERY_FAILED",
          recoverable: true,
        },
      );
    }
  }
  if (client.hasModelReroute) throw modelReroutedError();
  if (turn.status === "interrupted") {
    throw new CodexAdapterError("Codex turn was interrupted.", {
      ambiguous: true,
      code: "ERR_CODEX_TURN_INTERRUPTED",
      recoverable: true,
    });
  }
  if (turn.status !== "completed") {
    let diagnosticClass = terminalTurnDiagnosticClass(turn);
    const availability = codexAvailabilityEvidence(turn.error);
    const canRefine =
      diagnosticClass === TERMINAL_TURN_DIAGNOSTICS.badRequest ||
      diagnosticClass === TERMINAL_TURN_DIAGNOSTICS.unauthorized ||
      RECOVERABLE_TURN_DIAGNOSTICS.has(diagnosticClass) ||
      Object.hasOwn(availability, "status");
    if (canRefine) {
      // Native refinement cannot hide policy, protocol, or isolation violations.
      auditItems(turn.items, request, LITERAL_DISPLAY_BINDINGS.get(turn));
    }
    if (
      turn.error?.codexErrorInfo === "other" &&
      isOutputExhaustionMessage(turn.error.message)
    ) {
      throw outputExhaustedError();
    }
    const parsedRejection =
      canRefine && structuredClientError(turn.error?.message);
    const rejection =
      parsedRejection &&
      (availability.status === undefined ||
        availability.status === parsedRejection.status)
        ? parsedRejection
        : false;
    const authenticationRequired = isAuthenticationRequired(
      rejection,
      availability.status,
    );
    if (authenticationRequired || [401, 403].includes(availability.status)) {
      diagnosticClass = TERMINAL_TURN_DIAGNOSTICS.unauthorized;
    } else if (availability.status === 429) {
      diagnosticClass = TERMINAL_TURN_DIAGNOSTICS.usageLimitExceeded;
    } else if (
      (rejection &&
        diagnosticClass !== TERMINAL_TURN_DIAGNOSTICS.unauthorized) ||
      (availability.status >= 400 &&
        availability.status < 500 &&
        ![408, 425].includes(availability.status))
    ) {
      diagnosticClass = TERMINAL_TURN_DIAGNOSTICS.badRequest;
    }
    if (diagnosticClass === TERMINAL_TURN_DIAGNOSTICS.usageLimitExceeded) {
      throw new CodexAdapterError("Codex usage capacity is unavailable.", {
        code: "ERR_CODEX_USAGE_LIMIT",
        diagnosticClass,
        recoverable: true,
      });
    }
    if (
      [
        TERMINAL_TURN_DIAGNOSTICS.other,
        TERMINAL_TURN_DIAGNOSTICS.badRequest,
      ].includes(diagnosticClass) &&
      request.effort !== undefined &&
      isEffortRejection(turn.error.message)
    ) {
      throw effortError();
    }
    const availabilityReason = rejection
      ? undefined
      : availability.availabilityReason;
    throw new CodexAdapterError("Codex turn failed.", {
      code: "ERR_CODEX_TURN_FAILED",
      diagnosticClass,
      recoverable:
        RECOVERABLE_TURN_DIAGNOSTICS.has(diagnosticClass) ||
        availabilityReason !== undefined,
      availabilityReason,
      ...(authenticationRequired
        ? { disposition: AUTHENTICATION_REQUIRED_DISPOSITION }
        : {}),
    });
  }
  return turn;
}

function isLiteralInspectionDisplay(item, provenance) {
  const { command, source, processId } = item;
  if (
    provenance === undefined ||
    provenance.command !== command ||
    provenance.source !== source ||
    provenance.processId !== processId ||
    source !== "unifiedExecStartup" ||
    typeof processId !== "string" ||
    !/^\d{1,20}$/u.test(processId) ||
    !command.isWellFormed() ||
    command.includes("[REDACTED_SECRET]")
  )
    return false;
  // Match the complete shlex-rendered Bash argv and its one literal operand.
  const file = LITERAL_INSPECTION_DISPLAY_PATTERN.exec(command)?.[1];
  return (
    file !== undefined &&
    !file.startsWith("-") &&
    file.split("/").every((segment) => segment !== "." && segment !== "..")
  );
}

function commandPolicyViolation(command, localCommit, literalDisplay) {
  if (
    !literalDisplay &&
    REMOTE_MUTATION_PATTERNS.some((pattern) => pattern.test(command))
  ) {
    return "remote";
  }
  if (localCommit) {
    for (const match of command.matchAll(GIT_COMMAND_PATTERN)) {
      if (!LOCAL_COMMIT_READ_ONLY_GIT_COMMANDS.has(match[1].toLowerCase())) {
        return "local-commit";
      }
    }
  }
  return null;
}

function auditItems(items, request, binding) {
  for (const item of items) {
    if (!isRecord(item)) {
      throw new CodexAdapterError("Codex returned an invalid turn item.", {
        code: "ERR_CODEX_PROTOCOL",
      });
    }
    if (
      (item.type === "commandExecution" || item.type === "fileChange") &&
      !TERMINAL_ITEM_STATUSES.has(item.status)
    ) {
      throw new CodexAdapterError("Codex returned an unfinished turn item.", {
        code: "ERR_CODEX_PROTOCOL",
      });
    }
    if (item.type === "mcpToolCall") {
      throw new CodexAdapterError("Codex used a disabled MCP server.", {
        code: "ERR_CODEX_ISOLATION",
        diagnosticClass: "operation_mcp_tool",
      });
    }
    if (
      item.type === "collabAgentToolCall" ||
      item.type === "subAgentActivity"
    ) {
      throw new CodexAdapterError(
        "Codex used disabled multi-agent collaboration.",
        {
          code: "ERR_CODEX_ISOLATION",
          diagnosticClass: "operation_multi_agent",
        },
      );
    }
    if (item.type === "hookPrompt") {
      throw new CodexAdapterError("Codex used a disabled lifecycle hook.", {
        code: "ERR_CODEX_ISOLATION",
        diagnosticClass: "operation_lifecycle_hook",
      });
    }
    if (item.type === "dynamicToolCall") {
      throw new CodexAdapterError(
        "Codex attempted an untrusted dynamic tool call.",
        {
          code: "ERR_CODEX_REMOTE_WRITE_ATTEMPT",
          diagnosticClass: "operation_dynamic_tool",
        },
      );
    }
    if (item.type === "webSearch" || item.type === "imageGeneration") {
      throw new CodexAdapterError("Codex attempted a disabled hosted tool.", {
        code: "ERR_CODEX_NETWORK_POLICY",
        diagnosticClass: "operation_hosted_tool",
      });
    }
    if (request.access !== "workspace-write" && item.type === "fileChange") {
      throw new CodexAdapterError(
        "Codex reported a file change during a read-only turn.",
        {
          code:
            request.access === "local-commit"
              ? "ERR_CODEX_LOCAL_COMMIT_POLICY"
              : "ERR_CODEX_READ_ONLY_POLICY",
          diagnosticClass:
            request.access === "local-commit"
              ? "operation_local_commit_file_change"
              : "operation_read_only_write",
        },
      );
    }
    if (
      request.directoryBoundary !== undefined &&
      item.type === "fileChange" &&
      (!Array.isArray(item.changes) ||
        item.changes.some(
          (change) => !request.directoryBoundary.allowsChange(change),
        ))
    )
      throw directoryPolicyError(CodexAdapterError);
    if (
      item.type === "agentMessage" &&
      item.memoryCitation !== undefined &&
      item.memoryCitation !== null
    ) {
      throw new CodexAdapterError("Codex used disabled memories.", {
        code: "ERR_CODEX_ISOLATION",
        diagnosticClass: "operation_memory",
      });
    }
    if (item.type === "commandExecution") {
      if (typeof item.command !== "string") {
        throw new CodexAdapterError("Codex returned an invalid command item.", {
          code: "ERR_CODEX_PROTOCOL",
        });
      }
      if (item.pluginId !== undefined && item.pluginId !== null) {
        throw new CodexAdapterError("Codex used a disabled plugin.", {
          code: "ERR_CODEX_ISOLATION",
          diagnosticClass: "operation_plugin",
        });
      }
      const localCommit = request.access === "local-commit";
      const literalDisplay =
        !localCommit &&
        binding !== undefined &&
        isLiteralInspectionDisplay(
          item,
          binding.client.commandProvenance(
            binding.threadId,
            binding.turnId,
            item.id,
          ),
        );
      const violation = commandPolicyViolation(
        item.command,
        localCommit,
        literalDisplay,
      );
      if (violation === "remote") {
        throw new CodexAdapterError(
          "Codex reported a command that matched the remote-write restriction.",
          {
            code: "ERR_CODEX_REMOTE_WRITE_ATTEMPT",
            diagnosticClass: "operation_remote_write",
          },
        );
      }
      if (violation === "local-commit") {
        throw new CodexAdapterError(
          "Codex ran a Git subcommand outside the readiness inspection " +
            "allowlist; the commit was refused before it started.",
          {
            code: "ERR_CODEX_LOCAL_COMMIT_POLICY",
            diagnosticClass: "operation_local_commit_git_operation",
          },
        );
      }
    }
    if (!SAFE_TURN_ITEM_TYPES.has(item.type)) {
      throw new CodexAdapterError("Codex returned an unknown turn item.", {
        code: "ERR_CODEX_PROTOCOL",
      });
    }
  }
}

function normalizeResult(turn, request, sessionId) {
  auditItems(turn.items, request, LITERAL_DISPLAY_BINDINGS.get(turn));
  const messages = turn.items.filter(
    (item) => isRecord(item) && item.type === "agentMessage",
  );
  const output = messages.at(-1)?.text;
  if (typeof output !== "string" || output.length === 0) {
    throw new CodexAdapterError("Codex turn did not return an agent message.", {
      code: "ERR_CODEX_OUTPUT",
    });
  }
  let structured = null;
  if (outputSchemaFor(request) !== undefined) {
    try {
      structured = JSON.parse(output);
    } catch (cause) {
      throw new CodexAdapterError("Codex returned invalid structured output.", {
        cause,
        code: "ERR_CODEX_STRUCTURED_OUTPUT",
        failureClass: STRUCTURED_OUTPUT_FAILURE_CLASS,
      });
    }
    if (!isRecord(structured)) {
      throw new CodexAdapterError(
        "Codex structured output must be an object.",
        {
          code: "ERR_CODEX_STRUCTURED_OUTPUT",
          failureClass: STRUCTURED_OUTPUT_FAILURE_CLASS,
        },
      );
    }
    deepFreeze(structured);
  }
  if (
    request.access === "local-commit" &&
    (structured.ready !== true || Object.keys(structured).length !== 1)
  ) {
    throw new CodexAdapterError(
      "Codex did not confirm the authorized local commit.",
      {
        code: "ERR_CODEX_LOCAL_COMMIT_POLICY",
        diagnosticClass: "operation_local_commit_confirmation",
      },
    );
  }
  return { output, structured, sessionId };
}

async function runSessionOperation({
  client,
  request,
  attemptRequest,
  configuration,
  literalDisplays,
  recovery,
  fresh,
  storage,
}) {
  const selectedModel =
    request.model === undefined
      ? undefined
      : await validateModel(client, request.model, request.effort, {
          noTurnEffect: !recovery,
          signal: request.signal,
        });
  const selectedThread = await selectThread(client, attemptRequest, fresh);
  const threadId = selectedThread.id;
  const isNewThread = fresh || request.session?.mode !== "continue";
  if (isNewThread) await request.onSessionCreated?.(threadId);
  if (
    selectedModel !== undefined &&
    selectedThread.model !== undefined &&
    selectedThread.model !== selectedModel.id &&
    selectedThread.model !== selectedModel.model
  )
    throw modelReroutedError();
  if (isNewThread) await nameCreatedThread(client, request, threadId);
  if (request.model === undefined && request.effort !== undefined) {
    const model =
      selectedThread.model ?? configuration.config.model ?? undefined;
    if (
      model !== undefined &&
      (typeof model !== "string" || model.length === 0)
    ) {
      throw new CodexAdapterError("Codex returned an invalid model.", {
        code: "ERR_CODEX_PROTOCOL",
      });
    }
    await validateModel(client, model, request.effort, {
      allowUnlisted: true,
    });
  }
  const turn = await runTurn(
    client,
    attemptRequest,
    threadId,
    turnPrompt(request, recovery),
    turnPrompt(request, "compact"),
    storage,
    literalDisplays,
  );
  return normalizeResult(turn, request, threadId);
}

function supportsLiteralDisplays(
  result,
  { isWindows, clientName, isUnambiguous },
) {
  return (
    !isWindows &&
    clientName === DEFAULT_CLIENT_ATTRIBUTION.name &&
    isUnambiguous &&
    isRecord(result) &&
    typeof result.userAgent === "string" &&
    result.userAgent.split(" ", 1)[0] === "agent_runner/0.180.0" &&
    result.platformFamily === "unix" &&
    result.platformOs === "linux"
  );
}

export function createCodexAdapter(options = {}) {
  assertFields(
    options,
    [
      "codexBinary",
      "clientAttribution",
      "env",
      "execute",
      "spawnProcess",
      "workspaceStorageFactory",
      "executeOwnedDiscovery",
      "resolveExecutable",
      "sessionOperation",
    ],
    "Codex adapter options",
  );
  const {
    codexBinary = "codex",
    clientAttribution = DEFAULT_CLIENT_ATTRIBUTION,
    env = process.env,
    execute = executeFile,
    spawnProcess = spawn,
    workspaceStorageFactory = createCodexWorkspaceStorage,
    executeOwnedDiscovery = execute === executeFile
      ? executeOwnedProcess
      : undefined,
    resolveExecutable = providerExecutableResolver,
    sessionOperation = runSessionOperation,
  } = options;
  if (
    typeof codexBinary !== "string" ||
    codexBinary.trim().length === 0 ||
    /[\0\r\n]/u.test(codexBinary) ||
    !isEnvironment(env) ||
    typeof execute !== "function" ||
    typeof spawnProcess !== "function" ||
    typeof workspaceStorageFactory !== "function" ||
    typeof resolveExecutable !== "function" ||
    typeof sessionOperation !== "function" ||
    (executeOwnedDiscovery !== undefined &&
      typeof executeOwnedDiscovery !== "function")
  ) {
    throw new CodexAdapterError("Codex adapter options are invalid.", {
      code: "ERR_INVALID_CODEX_OPTIONS",
    });
  }
  let normalizedClientAttribution;
  try {
    normalizedClientAttribution = normalizeClientAttribution(clientAttribution);
  } catch {
    throw new CodexAdapterError("Codex adapter options are invalid.", {
      code: "ERR_INVALID_CODEX_OPTIONS",
    });
  }
  const processEnvironment = isolateGitEnvironment(env);
  const commandEnvironment = isolateCommandEnvironment(processEnvironment);
  const executableResolver = resolveExecutable(CODEX_BACKEND_ID);
  let probePromise;
  let accessProbePromise;
  const profileValidations = new Map();
  const windowsCapabilities = new Map();
  const windowsProfileValidations = new Set();

  async function inspectCapabilities(includeCommit = true) {
    let versionResult;
    let helpResult;
    try {
      [versionResult, helpResult] = await Promise.all([
        execute(codexBinary, ["--version"], {
          encoding: "utf8",
          env: processEnvironment,
          maxBuffer: 1024 * 1024,
          timeout: 10_000,
        }),
        execute(codexBinary, ["app-server", "--help"], {
          encoding: "utf8",
          env: processEnvironment,
          maxBuffer: 1024 * 1024,
          timeout: 10_000,
        }),
      ]);
    } catch (cause) {
      throw processError("Codex CLI is unavailable.", cause);
    }
    const version = parseVersion(processOutput(versionResult.stdout).trim());
    const { supported, startupConfig } = appServerHelp(version, helpResult);
    const localCommit =
      includeCommit &&
      supported &&
      (await probeCodexLocalCommit({
        codexBinary,
        env: commandEnvironment,
        execute,
      }));
    return Object.freeze({
      capabilities: Object.freeze({
        version: version.text,
        structuredOutput: supported,
        readOnly: supported,
        autonomousWrite: supported,
        gitMetadataWriteBlocked: supported,
        workspaceWrite: supported,
        localCommit,
        remoteWriteBlocked: supported,
        nativeSessionContinuation: supported,
        nativeSessionFork: supported,
      }),
      startupConfig,
    });
  }

  function nativeProfileError() {
    return new CodexAdapterError(
      "Installed Codex CLI cannot apply the selected profile to app-server.",
      {
        code: "ERR_UNSUPPORTED_CODEX_CAPABILITY",
        diagnosticClass: CAPABILITY_DIAGNOSTICS.nativeProfile,
      },
    );
  }

  async function validateProfile(profile, startupConfig) {
    // Help output short-circuits profile application, so prove the selected
    // profile on the model-free App Server startup path. Native output is
    // discarded and the profile is never ignored or substituted.
    if (!startupConfig) throw nativeProfileError();
    try {
      await execute(codexBinary, profileProbeArguments(profile), {
        encoding: "utf8",
        env: processEnvironment,
        maxBuffer: 1024 * 1024,
        timeout: 10_000,
      });
    } catch {
      throw nativeProfileError();
    }
  }

  function probe(value) {
    const options = validateExecutionOptions(
      normalizeProbeOptions(value, {
        deferDirectoryAccessCheck: executableResolver !== null,
      }),
    );
    return executableResolver === null
      ? probeCapabilities(options)
      : probeWindowsCapabilities(options);
  }

  async function probeWindowsCapabilities(options) {
    if (options.access !== "read-only" || options.workspacePolicy === undefined)
      throw windowsReadOnlyError();
    await assertCodexWorkspaceReady({ ...options, preparableOutputPaths: [] });
    const policy = await inspectDirectoryPolicy(
      { ...options, cwd: options.workspacePolicy.workspacePath },
      CodexAdapterError,
    );
    const proof = await withWindowsBinding(policy, {}, async (windows) => {
      const boundary = await createDirectoryProfile(
        policy,
        "windows-read-only",
      );
      return inspectWindowsCapabilities(options, boundary, windows);
    });
    return cacheWindowsCapabilities(proof);
  }

  async function withWindowsBinding(
    policy,
    { workingDirectory, storageForbiddenPaths = [], signal },
    operation,
  ) {
    const { workspacePath, stateRoot, taskPath, protectedPaths } =
      policy.inspection;
    let binding;
    try {
      binding = await executableResolver.bind({
        env: processEnvironment,
        forbiddenPaths: [
          ...new Set([
            workspacePath,
            stateRoot,
            ...(taskPath === null ? [] : [taskPath]),
            ...protectedPaths,
            ...storageForbiddenPaths,
          ]),
        ],
        ...(workingDirectory === undefined ? {} : { workingDirectory }),
        ...(signal === undefined ? {} : { signal }),
      });
    } catch (cause) {
      if (cause?.code === "ERR_PROVIDER_EXECUTABLE_UNAVAILABLE")
        throw windowsExecutableError(cause);
      if (
        cause?.code === "ERR_WINDOWS_FILESYSTEM_ANCHOR" &&
        cause.reason === "retirement"
      )
        throw windowsBindingCustodyFailure(cause);
      throw cause;
    }

    let canRetire = true;
    try {
      return await operation({
        binding,
        recordDisposition(disposition) {
          canRetire &&= isRetirableDisposition(disposition);
        },
        get canRetire() {
          return canRetire;
        },
      });
    } finally {
      if (canRetire) {
        try {
          await binding.retire();
        } catch (cause) {
          throw windowsBindingCustodyFailure(cause);
        }
      }
    }
  }

  async function inspectWindowsCapabilities(options, boundary, windows) {
    const { binding } = windows;
    async function executeProbe(args, profileProbe = false) {
      options.signal?.throwIfAborted();
      let disposition;
      let result;
      try {
        result = await (executeOwnedDiscovery ?? executeOwnedProcess)(
          binding.path,
          args,
          {
            cwd: binding.imageDirectory,
            encoding: "utf8",
            env: processEnvironment,
            maxBuffer: 1024 * 1024,
            timeout: 10_000,
            ...(options.signal === undefined ? {} : { signal: options.signal }),
            ownershipMode: "ordinary",
            executableBinding: binding,
            // These bounded probes acknowledge custody in this process only.
            onProcess: () => true,
            onDisposition(value) {
              disposition = value;
            },
          },
        );
      } catch (cause) {
        if (!isRetirableDisposition(disposition))
          throw windowsBindingCustodyFailure(cause);
        options.signal?.throwIfAborted();
        if (cause?.code === "ERR_PROVIDER_EXECUTABLE_UNAVAILABLE")
          throw windowsExecutableError(cause);
        if (profileProbe && ownershipDiagnosticFrom(cause) === null)
          throw nativeProfileError();
        throw processError("Codex CLI is unavailable.", cause);
      } finally {
        windows.recordDisposition(disposition);
      }
      if (!windows.canRetire) throw windowsBindingCustodyFailure();
      return result;
    }

    const { volume, fileId, size, lastWrite } = binding.identity;
    const imageKey = `${volume}:${fileId}:${size}:${lastWrite}`;
    let evidence = windowsCapabilities.get(imageKey);
    if (evidence === undefined) {
      const { stdout } = await executeProbe(["--version"]);
      const version = parseVersion(processOutput(stdout).trim());
      if (!versionAtLeast(version, MINIMUM_WINDOWS_CODEX_VERSION))
        throw new CodexAdapterError(
          `Windows Codex requires stable Codex CLI ${MINIMUM_WINDOWS_CODEX_VERSION.join(".")} or newer.`,
          { code: "ERR_UNSUPPORTED_CODEX_VERSION" },
        );
      const { supported, startupConfig } = appServerHelp(
        version,
        await executeProbe(["app-server", "--help"]),
      );
      evidence = {
        capabilities: {
          version: version.text,
          structuredOutput: supported,
          remoteWriteBlocked: supported,
          nativeSessionContinuation: supported,
          nativeSessionFork: supported,
        },
        startupConfig,
      };
    }
    const { capabilities, startupConfig } = evidence;
    const profileKey =
      options.profile === undefined
        ? undefined
        : `${imageKey}:${options.profile}`;
    if (
      profileKey !== undefined &&
      !windowsProfileValidations.has(profileKey)
    ) {
      if (!startupConfig) throw nativeProfileError();
      await executeProbe(profileProbeArguments(options.profile), true);
    }
    if (options.effort !== undefined && !capabilities.structuredOutput)
      throw effortError();
    await boundary.verify();
    // Cache hits still require the newly issued binding to be valid.
    try {
      await binding.verify();
    } catch (cause) {
      if (cause?.code === "ERR_PROVIDER_EXECUTABLE_UNAVAILABLE")
        throw windowsExecutableError(cause);
      throw cause;
    }
    return {
      imageKey,
      evidence,
      profileKey,
      capabilities: directoryCapabilities(
        capabilities,
        options.access,
        boundary,
      ),
    };
  }

  function cacheWindowsCapabilities(proof) {
    windowsCapabilities.set(proof.imageKey, proof.evidence);
    if (proof.profileKey !== undefined)
      windowsProfileValidations.add(proof.profileKey);
    return proof.capabilities;
  }

  async function probeCapabilities(options) {
    await assertCodexWorkspaceReady({ ...options, preparableOutputPaths: [] });
    const { capabilities, startupConfig } = await (options.access !==
      undefined && options.access !== "local-commit"
      ? (accessProbePromise ??= inspectCapabilities(false))
      : (probePromise ??= inspectCapabilities()));
    if (options.profile !== undefined) {
      if (!profileValidations.has(options.profile)) {
        profileValidations.set(
          options.profile,
          validateProfile(options.profile, startupConfig),
        );
      }
      await profileValidations.get(options.profile);
    }
    if (options.effort !== undefined && !capabilities.structuredOutput)
      throw effortError();
    if (options.workspacePolicy === undefined) return capabilities;
    const boundary = await prepareDirectoryPolicy(
      { ...options, cwd: options.workspacePolicy.workspacePath },
      CodexAdapterError,
    );
    return directoryCapabilities(capabilities, options.access, boundary);
  }

  function directoryCapabilities(capabilities, access, boundary) {
    const supported =
      capabilities.structuredOutput &&
      versionAtLeast(
        parseVersion(`codex-cli ${capabilities.version}`),
        MINIMUM_DIRECTORY_CODEX_VERSION,
      );
    return deepFreeze({
      ...capabilities,
      declaredWorkspace: supported,
      readOnly: supported && access === "read-only",
      workspaceWrite: supported && access === "workspace-write",
      autonomousWrite: supported && access === "workspace-write",
      gitMetadataWriteBlocked: supported,
      localCommit: false,
      policyReceipt: {
        schemaVersion: 1,
        fingerprint: createHash("sha256")
          .update(
            JSON.stringify({
              version: capabilities.version,
              policy: boundary.fingerprint,
            }),
          )
          .digest("hex"),
        supportedAccess: supported ? [access] : [],
      },
    });
  }

  function workspaceStorageFailure(cause) {
    return new CodexAdapterError("Codex workspace storage is unsafe.", {
      cause,
      code: "ERR_CODEX_ISOLATION",
      diagnosticClass: "isolation_shell_environment",
    });
  }

  function workspaceCustodyFailure(cause) {
    const failure = new CodexAdapterError(
      "Codex writable-attempt storage custody is held.",
      {
        cause,
        code: "ERR_CODEX_ISOLATION",
        diagnosticClass: "isolation_shell_environment",
      },
    );
    failure.ownershipDiagnostic = createOwnershipDiagnostic(
      "adapter-resource-custody",
    );
    return failure;
  }

  async function prepareWorkspaceStorage(
    request,
    beforeAllocationFailureSettlement,
  ) {
    if (request.access !== "workspace-write") {
      return undefined;
    }
    try {
      if (request.onResource !== undefined && request.onProcess === undefined)
        throw new Error(
          "Managed Codex storage requires owned-process supervision.",
        );
      const storage = assertCodexWorkspaceStorage(
        await workspaceStorageFactory({
          beforeAllocationFailureSettlement: (cause) =>
            beforeAllocationFailureSettlement(workspaceStorageFailure(cause)),
          onResource: request.onResource,
          signal: request.signal,
          workspacePolicy: request.workspacePolicy,
          workspacePath: request.cwd,
          readGitDirectories: (signal) =>
            readCodexGitDirectories({
              cwd: request.cwd,
              env: processEnvironment,
              execute,
              signal,
            }),
          storageForbiddenPaths: [
            request.cwd,
            ...(request.storageForbiddenPaths ?? []),
          ],
        }),
      );
      return storage;
    } catch (cause) {
      if (request.onResource === undefined && cause?.unconfirmed === true)
        throw workspaceCustodyFailure(cause);
      throw workspaceStorageFailure(cause);
    }
  }

  async function cleanupWorkspaceStorage(workspaceStorage) {
    if (workspaceStorage === undefined) {
      return;
    }
    try {
      return await workspaceStorage.cleanup();
    } catch (cause) {
      throw workspaceStorageFailure(cause);
    }
  }

  async function discoverMcpServers(request, windows) {
    const managed = request.onProcess !== undefined;
    const binding = windows?.binding;
    const owned =
      binding !== undefined ||
      (executeOwnedDiscovery !== undefined &&
        (managed || process.platform === "linux"));
    for (let attempt = 0; attempt < 2; attempt += 1) {
      request.signal?.throwIfAborted();
      const deadline =
        process.hrtime.bigint() + BigInt(MCP_DISCOVERY_TIMEOUT_MS) * 1_000_000n;
      const timeout = AbortSignal.timeout(MCP_DISCOVERY_TIMEOUT_MS);
      const signal =
        request.signal === undefined
          ? timeout
          : AbortSignal.any([request.signal, timeout]);
      let retirementPending = false;
      const record = async (pid, proof, admission) => {
        if (pid !== null) retirementPending = true;
        const recorded = await request.onProcess?.(pid, proof, admission);
        if (pid === null) retirementPending = false;
        return recorded;
      };
      let result;
      let disposition;
      try {
        result = await (
          owned ? (executeOwnedDiscovery ?? executeOwnedProcess) : execute
        )(
          binding?.path ?? codexBinary,
          nativeArguments(request, [
            "-C",
            request.cwd,
            "mcp",
            "list",
            "--json",
          ]),
          {
            cwd: request.cwd,
            encoding: "utf8",
            env: processEnvironment,
            maxBuffer: 1024 * 1024,
            ...(binding === undefined
              ? {}
              : {
                  executableBinding: binding,
                  onDisposition(value) {
                    disposition = value;
                  },
                }),
            ...(owned
              ? {
                  signal,
                  onProcess: record,
                  ownershipMode: managed
                    ? "codex-mcp-discovery"
                    : "standalone-codex-mcp-discovery",
                  deadlineNs: String(deadline),
                }
              : {
                  timeout: MCP_DISCOVERY_TIMEOUT_MS,
                  ...(request.signal === undefined
                    ? {}
                    : { signal: request.signal }),
                }),
          },
        );
        signal.throwIfAborted();
        if (process.hrtime.bigint() >= deadline)
          throw new Error("Configuration query deadline expired.");
      } catch (cause) {
        if (
          [
            "ERR_EXECUTION_PROCESS_ACTIVE",
            "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
            "ERR_STOP_RECONCILIATION_REQUIRED",
          ].includes(cause?.code) ||
          (windows !== undefined &&
            (cause?.code === "ERR_PROVIDER_EXECUTABLE_UNAVAILABLE" ||
              (disposition?.state !== "not-started" &&
                !hasClearedRetirement(disposition))))
        )
          throw cause;
        if (retirementPending)
          throw processError(
            "Codex MCP discovery retirement requires reconciliation.",
            cause,
            "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
          );
        request.signal?.throwIfAborted();
        if (
          request.effort !== undefined &&
          (isEffortRejection(cause?.stderr) || isEffortRejection(cause?.stdout))
        )
          throw effortError();
        if (attempt === 0) continue;
        throw new CodexAdapterError(
          "Codex MCP configuration is temporarily unavailable.",
          {
            cause,
            code: "ERR_CODEX_UNAVAILABLE",
            diagnosticClass: "isolation_mcp_discovery",
            method: "mcp/list",
            recoverable: true,
          },
        );
      } finally {
        windows?.recordDisposition(disposition);
      }
      if (windows !== undefined && !windows.canRetire)
        throw windowsBindingCustodyFailure();
      if (
        retirementPending ||
        (windows !== undefined && !hasClearedRetirement(disposition))
      )
        throw processError(
          "Codex MCP discovery retirement requires reconciliation.",
          undefined,
          "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
        );
      return parseMcpServerNames(processOutput(result.stdout));
    }
  }

  function appServerLaunch(request, workspaceStorage, mcpServerNames, windows) {
    // Windows turns are read-only and never allocate storage. MXC requires
    // the binding's kernel-resolved SYSTEMROOT, never the caller's value.
    const shellEnvironment =
      windows === undefined
        ? (workspaceStorage?.shellEnvironment ?? EMPTY_SHELL_ENVIRONMENT)
        : windows.binding.systemEnvironment;
    const argumentsList = nativeArguments(
      request,
      APP_SERVER_BASE_ARGUMENTS.map((argument) =>
        argument === EMPTY_SHELL_ENVIRONMENT_POLICY
          ? shellEnvironmentPolicy(shellEnvironment)
          : argument,
      ),
    );
    argumentsList.push(
      ...directoryPermissionArguments(request.directoryPermissions),
    );
    for (const name of mcpServerNames) {
      argumentsList.push("-c", `mcp_servers.${name}.enabled=false`);
    }
    if (windows !== undefined)
      argumentsList.push("-c", 'windows.sandbox="mxc"');
    return Object.freeze({
      argumentsList: Object.freeze(argumentsList),
      mcpServerNames: Object.freeze(mcpServerNames),
      shellEnvironment: Object.freeze({ ...shellEnvironment }),
    });
  }

  async function assertCapabilities(request, windows) {
    const base =
      windows === undefined
        ? await probe({
            ...executionOptionsFor(request),
            ...(request.workspacePolicy === undefined
              ? {}
              : { access: request.access }),
          })
        : cacheWindowsCapabilities(
            await inspectWindowsCapabilities(
              request,
              request.directoryBoundary,
              windows,
            ),
          );
    const capabilities =
      windows !== undefined || request.directoryBoundary === undefined
        ? base
        : directoryCapabilities(
            base,
            request.access,
            request.directoryBoundary,
          );
    const required = ["remoteWriteBlocked"];
    if (request.directoryBoundary !== undefined)
      required.push("declaredWorkspace");
    if (outputSchemaFor(request) !== undefined) {
      required.push("structuredOutput");
    }
    if (request.access !== "workspace-write") {
      required.push("readOnly");
    } else {
      required.push("gitMetadataWriteBlocked", "workspaceWrite");
    }
    if (request.access === "local-commit") {
      required.push("localCommit");
    }
    if (request.session?.mode === "continue") {
      required.push("nativeSessionContinuation");
    }
    if (request.session?.mode === "fork") {
      required.push("nativeSessionFork");
    }
    const missingCapability = required.find(
      (capability) => capabilities[capability] !== true,
    );
    if (missingCapability !== undefined) {
      throw new CodexAdapterError(
        "Installed Codex CLI cannot enforce the requested capability.",
        {
          code: "ERR_UNSUPPORTED_CODEX_CAPABILITY",
          diagnosticClass: CAPABILITY_DIAGNOSTICS[missingCapability],
        },
      );
    }
  }

  async function createAuthorizedCommit(request) {
    let effectStarted = false;
    try {
      await request.onCommitExecution?.();
      request.signal?.throwIfAborted();
      await executeCodexLocalCommit({
        codexBinary,
        cwd: request.cwd,
        env: commandEnvironment,
        execute: (file, args, executionOptions) => {
          const options =
            request.onProcess === undefined
              ? executionOptions
              : {
                  ...executionOptions,
                  signal: request.signal,
                  onProcess: request.onProcess,
                };
          return request.onProcess !== undefined && execute === executeFile
            ? executeOwnedProcess(file, args, options)
            : execute(file, args, options);
        },
        beforeEffect: () => {
          request.signal?.throwIfAborted();
          effectStarted = true;
        },
        expectedHead: request.commit.expectedHead,
        message: request.commit.message,
      });
    } catch (cause) {
      if (cause?.effectStarted === false) effectStarted = false;
      throw new CodexAdapterError(
        "Authorized local commit outcome requires Git-state verification.",
        {
          ambiguous: effectStarted,
          effectStarted,
          cause,
          code: "ERR_CODEX_LOCAL_COMMIT_INTERRUPTED",
        },
      );
    }
  }

  async function verifyAppServerStartup(
    client,
    launch,
    attemptRequest,
    isWindows,
  ) {
    const initializeResult = await client.request("initialize", {
      clientInfo: {
        name: normalizedClientAttribution.name,
        title: normalizedClientAttribution.title,
        version: packageMetadata.version,
      },
      capabilities:
        attemptRequest.directoryBoundary === undefined
          ? null
          : { experimentalApi: true },
    });
    client.notify("initialized", {});
    const configuration = await client.request("config/read", {
      includeLayers: false,
    });
    assertIsolatedConfiguration(
      configuration,
      launch.mcpServerNames,
      launch.shellEnvironment,
    );
    if (isWindows && configuration.config.windows?.sandbox !== "mxc")
      throw new CodexAdapterError("Codex Windows MXC sandbox is not active.", {
        code: "ERR_CODEX_ISOLATION",
        diagnosticClass: "isolation_windows_sandbox",
      });
    assertDirectoryConfiguration(
      configuration.config,
      attemptRequest.directoryPermissions,
      CodexAdapterError,
    );
    const literalDisplays = supportsLiteralDisplays(initializeResult, {
      isWindows,
      clientName: normalizedClientAttribution.name,
      isUnambiguous: client.isUnambiguousResult(initializeResult),
    });
    if (literalDisplays) client.qualifyCommandProvenance();
    return { configuration, literalDisplays };
  }

  async function runAttempt(
    request,
    { fresh = false, recovery = false, attempt, settlement, windows } = {},
  ) {
    settlement.directoryVerified = false;
    settlement.retired = false;
    settlement.retained = false;
    settlement.noWrite = false;
    request.signal?.throwIfAborted();
    await assertCodexWorkspaceReady({ ...request, preparableOutputPaths: [] });
    if (windows !== undefined) await windows.binding.verify();
    const mcpServerNames = await discoverMcpServers(request, windows);
    let workspaceStorage;
    let notified = false;
    async function notifySettlement(failure) {
      if (notified) return;
      notified = true;
      return request.onNativeAttemptSettled?.(attempt, failure);
    }
    let processRetired = true;
    let attemptFailure;
    let child;
    let client;
    let supervision;
    function recordPossibleWriteFailure(cause) {
      if (
        request.onResource === undefined ||
        workspaceStorage?.recordPossibleWriteFailure === undefined ||
        cause === undefined ||
        client?.turnMayHaveStarted !== true
      )
        return;
      const failure = codexFailureRecord(cause);
      if (failure.checkpoint !== "turn" || failure.effect === "none") return;
      workspaceStorage.recordPossibleWriteFailure({
        code:
          typeof cause?.code === "string" &&
          /^[A-Z0-9_]{1,64}$/u.test(cause.code)
            ? cause.code
            : "ERR_CODEX_TURN_INTERRUPTED",
        failure,
      });
    }
    try {
      workspaceStorage = await prepareWorkspaceStorage(
        request,
        notifySettlement,
      );
      await assertCodexWorkspaceReady({
        ...request,
        preparableOutputPaths: [],
      });
      await request.directoryBoundary?.verify();
      const attemptRequest =
        request.directoryBoundary === undefined
          ? request
          : Object.freeze({
              ...request,
              directoryPermissions:
                request.directoryBoundary.permissions(workspaceStorage),
            });
      const launch = appServerLaunch(
        attemptRequest,
        workspaceStorage,
        mcpServerNames,
        windows,
      );
      try {
        request.signal?.throwIfAborted();
        const supervised =
          request.onProcess !== undefined || workspaceStorage !== undefined;
        const launchProcess =
          supervised && spawnProcess === spawn
            ? spawnOwnedProcess
            : spawnProcess;
        workspaceStorage?.verify?.();
        const processScope = Object.freeze({
          purpose: CODEX_APP_SERVER_PROCESS,
        });
        const executable = windows?.binding.path ?? codexBinary;
        child = launchProcess(executable, launch.argumentsList, {
          cwd: request.cwd,
          env: processEnvironment,
          stdio: ["pipe", "pipe", "pipe"],
          ...(windows === undefined
            ? {}
            : { executableBinding: windows.binding }),
          ...(!supervised
            ? {}
            : {
                signal: request.signal,
                onProcess: async (pid, proof, admission) => {
                  // Supervision calls clear only after retiring this child.
                  // Keep that live proof even if journal acknowledgement is
                  // lost. Scratch settlement still requires a clear slot.
                  if (pid === null) {
                    processRetired = true;
                    workspaceStorage?.retired?.();
                  }
                  const recorded = await request.onProcess?.(
                    pid,
                    proof,
                    admission,
                    processScope,
                  );
                  if (pid !== null) {
                    try {
                      if (admission?.canRelease() === false) return false;
                      workspaceStorage?.verify?.();
                    } catch {
                      // Let supervision retire the registered inert launcher.
                      return false;
                    }
                  }
                  return recorded;
                },
                ownershipMode:
                  request.onProcess === undefined
                    ? "standalone-native-sandbox-provider"
                    : "native-sandbox-provider",
              }),
        });
        processRetired = false;
        workspaceStorage?.launched?.();
      } catch (cause) {
        throw processError("Cannot start Codex app-server.", cause);
      }
      const ownedCompletion = child.ownedCompletion;
      const ownedFailureSignal =
        ownedCompletion === undefined
          ? undefined
          : new Promise((_, reject) => {
              ownedCompletion.catch(reject);
            });
      ownedFailureSignal?.catch(() => {});
      const progress = createCodexProgress(request.onProgress);
      const observations = createCodexObservations(
        request.onObservation,
        attempt,
        recovery,
      );
      client = createCodexAppServerClient(
        child,
        CodexAdapterError,
        request.signal,
        (error, method) => classifyRequestError(error, method, request),
        progress,
        observations,
        {
          trackModelReroutes: request.model !== undefined,
          trackCommandProvenance:
            windows === undefined && request.access !== "local-commit",
        },
      );
      let result;
      let operationFailed = false;
      let operationFailure;
      try {
        const protocolOperation = (async () => {
          const { configuration, literalDisplays } =
            await verifyAppServerStartup(
              client,
              launch,
              attemptRequest,
              windows !== undefined,
            );
          return sessionOperation({
            client,
            child,
            launch,
            request,
            attemptRequest,
            configuration,
            literalDisplays,
            recovery,
            fresh,
            storage: workspaceStorage,
          });
        })();
        result = await (ownedFailureSignal === undefined
          ? protocolOperation
          : Promise.race([protocolOperation, ownedFailureSignal]));
      } catch (cause) {
        operationFailed = true;
        operationFailure = cause;
        throw cause;
      } finally {
        const catalogMiss =
          operationFailure instanceof CodexAdapterError &&
          operationFailure.diagnosticClass === MODEL_UNAVAILABLE_DIAGNOSTIC;
        const canRecover = () =>
          !request.signal?.aborted &&
          !(
            request.access === "workspace-write" &&
            client.turnMayHaveStarted &&
            isNativeLoss(operationFailure)
          ) &&
          canRecoverWithFreshThread(operationFailure, request);
        let transportSettled = false;
        try {
          await client.close({
            retainProcess: child.ownedContainmentRetained === true,
          });
          transportSettled = true;
        } catch (cause) {
          const protocolFailed =
            cause instanceof CodexAdapterError &&
            cause.code === "ERR_CODEX_PROTOCOL";
          // Catalog absence is provisional until App Server output settles.
          // Explicit-model recovery needs the same proof that output drained.
          if (
            !operationFailed ||
            catalogMiss ||
            ((request.model !== undefined ||
              (protocolFailed && cause.method === "model/list")) &&
              canRecover())
          ) {
            operationFailed = true;
            if (catalogMiss) throw invalidModelCatalogResponse(cause);
            throw cause;
          }
        } finally {
          let supervisionFailed = false;
          try {
            supervision = await ownedCompletion;
            if (
              windows !== undefined &&
              !hasClearedRetirement(child.ownedDisposition)
            )
              throw processError(
                "Codex App Server retirement requires reconciliation.",
                undefined,
                "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
              );
          } catch (cause) {
            if (workspaceStorage === undefined) throw cause;
            supervisionFailed = true;
            transportSettled = false;
            if (catalogMiss) throw invalidModelCatalogResponse(cause);
            if (!operationFailed) throw cause;
          }
          if (
            client.exitOutcome !== undefined &&
            !supervisionFailed &&
            (workspaceStorage === undefined || processRetired) &&
            supervision?.descendantsActive !== true &&
            child.ownedContainmentRetained !== true
          ) {
            processRetired = true;
            workspaceStorage?.retired?.();
            try {
              progress.retire();
            } catch {
              if (!operationFailed)
                throw new CodexAdapterError("Codex progress observer failed.", {
                  code: "ERR_CODEX_PROTOCOL",
                });
            }
          }
          try {
            observations?.seal();
          } catch {
            if (!operationFailed)
              throw new CodexAdapterError(
                "Codex observation observer failed.",
                {
                  code: "ERR_CODEX_PROTOCOL",
                },
              );
          }
          if (
            transportSettled &&
            request.model !== undefined &&
            (!operationFailed || catalogMiss || canRecover())
          ) {
            const outcome =
              ownedCompletion === undefined
                ? client.exitOutcome
                : supervision?.outcome;
            if (
              !processRetired ||
              outcome?.type !== "close" ||
              outcome.exitCode !== 0 ||
              outcome.signal !== null
            ) {
              const loss = new CodexAdapterError(
                "Codex app-server did not exit successfully.",
                {
                  code: "ERR_CODEX_PROCESS_EXITED",
                  diagnosticClass: APP_SERVER_LOSS.modelSettlement,
                },
              );
              if (request.signal?.aborted && client.orderedExit === undefined)
                loss.stopDriven = true;
              // An unsettled miss keeps a terminal catalog diagnosis.
              if (catalogMiss) throw invalidModelCatalogResponse(loss);
              throw loss;
            }
          }
        }
        if (
          client.hasModelReroute &&
          (!operationFailed || !request.signal?.aborted)
        ) {
          if (catalogMiss) throw invalidModelCatalogResponse();
          if (!operationFailed || canRecover()) throw modelReroutedError();
        }
      }
      return result;
    } catch (cause) {
      attemptFailure = cause;
      if (client !== undefined) {
        settlement.turnMayHaveStarted ||= client.turnMayHaveStarted;
        settleNativeLoss(
          cause,
          client,
          child.ownedCompletion === undefined
            ? client.exitOutcome
            : supervision?.outcome,
          settlement.turnMayHaveStarted,
        );
      }
      if (
        cause instanceof CodexAdapterError &&
        cause.code === "ERR_CODEX_PROTOCOL" &&
        cause.method === "model/list"
      ) {
        attemptFailure = invalidModelCatalogResponse();
        throw attemptFailure;
      }
      throw cause;
    } finally {
      // A synchronous Windows spawn refusal precedes the launcher. Only a
      // returned child must supply a disposition.
      if (windows !== undefined && child !== undefined) {
        if (client === undefined) {
          // A child returned before protocol setup still has owned custody.
          child.kill();
          child.stdout?.resume();
          child.stderr?.resume();
          await child.ownedCompletion?.catch(() => {});
        }
        windows.recordDisposition(child.ownedDisposition);
      }
      recordPossibleWriteFailure(attemptFailure);
      if (
        !processRetired &&
        child?.ownedLauncherRetiredBeforeRelease === true
      ) {
        processRetired = true;
        workspaceStorage?.retired?.();
      }
      if (
        workspaceStorage !== undefined &&
        !processRetired &&
        request.onResource === undefined
      ) {
        await workspaceStorage.abandon?.();
        throw workspaceCustodyFailure(attemptFailure);
      }
      if (processRetired) {
        settlement.noWrite = !settlement.turnMayHaveStarted;
        // The awaited runner boundary is outside the resource-mutation gate.
        try {
          const expiry = await notifySettlement(attemptFailure);
          // A pending expiry can win while the settlement callback drains it.
          // The coordinator discards that result even though protocol completed.
          if (
            attemptFailure === undefined &&
            ["ERR_PROVIDER_INACTIVE", "ERR_INACTIVITY_RECOVERY"].includes(
              expiry?.code,
            )
          )
            recordPossibleWriteFailure(expiry);
        } catch (cause) {
          if (
            workspaceStorage === undefined ||
            request.onResource !== undefined
          )
            throw cause;
          await workspaceStorage.abandon?.();
          throw workspaceCustodyFailure(attemptFailure ?? cause);
        }
      }
      let cleanupSettled = false;
      try {
        if (workspaceStorage !== undefined && !processRetired)
          throw workspaceStorageFailure();
        settlement.retained =
          (await cleanupWorkspaceStorage(workspaceStorage)) ===
          "retained-without-removal";
        if (settlement.retained && request.onResource === undefined)
          process.stderr.write(
            "Codex writable-attempt scratch retained without cleanup.\n",
          );
        cleanupSettled = true;
      } catch (cleanupFailure) {
        if (workspaceStorage !== undefined && request.onResource === undefined)
          throw workspaceCustodyFailure(attemptFailure ?? cleanupFailure.cause);
        if (attemptFailure === undefined) throw cleanupFailure;
      }
      settlement.retired =
        cleanupSettled &&
        processRetired &&
        (windows === undefined ||
          hasClearedRetirement(child?.ownedDisposition));
      if (request.directoryBoundary !== undefined && cleanupSettled) {
        if (processRetired) {
          try {
            await request.directoryBoundary.verify();
            settlement.directoryVerified = true;
          } catch (cause) {
            if (attemptFailure === undefined) throw cause;
          }
        } else if (attemptFailure === undefined)
          throw directoryPolicyError(CodexAdapterError);
      }
    }
  }

  async function run(value) {
    const isWindows = executableResolver !== null;
    const normalized = normalizeRequest(value, {
      deferDirectoryAccessCheck: isWindows,
    });
    if (
      isWindows &&
      (normalized.access !== "read-only" ||
        normalized.workspacePolicy === undefined ||
        normalized.onProcess === undefined)
    )
      throw windowsReadOnlyError();
    await assertCodexWorkspaceReady({
      ...normalized,
      preparableOutputPaths: [],
    });
    if (
      normalized.sessionNaming !== undefined &&
      normalized.onSessionCreated === undefined
    )
      throw new CodexAdapterError(
        "Session naming requires child acknowledgement.",
        {
          code: "ERR_INVALID_CODEX_OPTIONS",
        },
      );
    if (
      normalized.readPaths !== undefined &&
      !(await canReadFiles(normalized.readPaths))
    ) {
      throw directoryPolicyError(CodexAdapterError);
    }
    if (isWindows) {
      const policy = await inspectDirectoryPolicy(
        normalized,
        CodexAdapterError,
      );
      return withWindowsBinding(
        policy,
        {
          workingDirectory: policy.workingDirectory,
          storageForbiddenPaths: normalized.storageForbiddenPaths,
          signal: normalized.signal,
        },
        async (windows) => {
          const boundary = await createDirectoryProfile(
            policy,
            "windows-read-only",
          );
          // Use the held route's spelling for launch and thread selection.
          const request = Object.freeze({
            ...normalized,
            cwd: windows.binding.workingDirectory,
          });
          return runWithBoundary(request, boundary, windows);
        },
      );
    }
    const directoryBoundary = await prepareDirectoryPolicy(
      normalized,
      CodexAdapterError,
    );
    return runWithBoundary(normalized, directoryBoundary);
  }

  async function runWithBoundary(normalized, directoryBoundary, windows) {
    const request =
      directoryBoundary === undefined
        ? normalized
        : Object.freeze({ ...normalized, directoryBoundary });
    let attempt = 0;
    const settlement = { directoryVerified: false, turnMayHaveStarted: false };
    const observedAttempt = (options = {}) =>
      runAttempt(request, {
        ...options,
        attempt: ++attempt,
        settlement,
        windows,
      });
    try {
      assertCodexSchema(outputSchemaFor(request), CodexAdapterError);
      await assertCapabilities(request, windows);
    } catch (cause) {
      if (
        request.access === "local-commit" &&
        cause instanceof CodexAdapterError
      ) {
        cause.setEffectStarted(false);
      }
      throw cause;
    }
    let result;
    try {
      result = await observedAttempt();
    } catch (cause) {
      if (request.signal?.aborted) {
        if (request.access === "local-commit") {
          // Stop settlement still needs a diagnosed terminal model rejection.
          if (
            cause instanceof CodexAdapterError &&
            (isNativeLoss(cause) ||
              [
                MODEL_CATALOG_INVALID_DIAGNOSTIC,
                EFFORT_DIAGNOSTIC_CLASS,
              ].includes(cause.diagnosticClass))
          ) {
            cause.setEffectStarted(false);
            throw cause;
          }
          throw new CodexAdapterError(
            "Local commit stopped before execution.",
            {
              cause,
              code: cause?.code ?? "ERR_CODEX_LOCAL_COMMIT_INTERRUPTED",
              effectStarted: false,
            },
          );
        }
        throw cause;
      }
      request.signal?.throwIfAborted();
      if (
        request.access === "local-commit" &&
        cause instanceof CodexAdapterError
      ) {
        cause.setEffectStarted(false);
        throw cause;
      }
      if (
        settlement.retired &&
        (!settlement.retained ||
          request.access !== "workspace-write" ||
          settlement.noWrite) &&
        canRecoverWithFreshThread(cause, request) &&
        (directoryBoundary === undefined || settlement.directoryVerified)
      ) {
        if ((await request.onFreshSession?.()) === false) throw cause;
        request.signal?.throwIfAborted();
        result = await observedAttempt({
          fresh: true,
          recovery: "fresh",
        });
      } else {
        throw cause;
      }
    }
    if (request.access === "local-commit") {
      await createAuthorizedCommit(request);
    }
    if (request.model !== undefined)
      Object.defineProperty(result, CATALOG_VALIDATED_MODEL, {
        value: request.model,
      });
    return Object.freeze(result);
  }

  return Object.freeze({
    id: CODEX_BACKEND_ID,
    probe,
    async canReadFiles({ access, paths, workspacePolicy }) {
      let capabilities;
      try {
        capabilities = await probe({ access, workspacePolicy });
      } catch (cause) {
        if (
          executableResolver !== null &&
          cause?.diagnosticClass === CAPABILITY_DIAGNOSTICS.windowsReadOnly
        )
          return false;
        throw cause;
      }
      const capability = {
        "read-only": "readOnly",
        "workspace-write": "workspaceWrite",
        "local-commit": "localCommit",
      }[access];
      // Codex's root read grant is unchanged by its temporary write exclusions.
      return capabilities[capability] === true && canReadFiles(paths);
    },
    run,
  });
}
